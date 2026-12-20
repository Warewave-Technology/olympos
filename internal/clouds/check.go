package clouds

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/clouds/azure"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// CheckInterval: the connection check runs every 24 h (and on save and on
// Check again).
const CheckInterval = 24 * time.Hour

// ErrCheckRunning: a check is already under way.
var ErrCheckRunning = errors.New("a connection check is running")

// Check runs the connection check (SPEC §22.4): a token and its object ID,
// the tenant's domain, the subscriptions the identity reads, and per
// subscription the role matrix and the write-capable roles. It sends
// cloud.self_write_access at most once a day when a monitored
// subscription has a write-capable role.
func (s *Service) Check(ctx context.Context) error {
	s.mu.Lock()
	if s.checking {
		s.mu.Unlock()
		return ErrCheckRunning
	}
	s.checking = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.checking = false; s.mu.Unlock() }()

	c, err := LoadConnection(ctx, s.DB)
	if err != nil {
		return err
	}
	cerr := s.check(ctx, c)
	msg := ""
	if cerr != nil {
		msg = trimErr(cerr)
	}
	if _, err := s.DB.Exec(ctx, `UPDATE cloud_connections SET last_check_at = now(), last_check_error = $2 WHERE id = $1`, c.ID, msg); err != nil {
		return err
	}
	return cerr
}

func trimErr(err error) string {
	m := err.Error()
	if len(m) > 500 {
		m = m[:500] + "…"
	}
	return m
}

func (s *Service) check(ctx context.Context, c Connection) error {
	cl, err := s.client(ctx, c)
	if err != nil {
		return err
	}
	claims, err := azure.TokenClaims(ctx, cl.Credential())
	if err != nil {
		return err
	}
	if claims.TID != "" && claims.TID != c.TenantID {
		return fmt.Errorf("the token is for tenant %s, not %s", claims.TID, c.TenantID)
	}
	if claims.OID != c.ObjectID {
		if _, err := s.DB.Exec(ctx, `UPDATE cloud_connections SET object_id = $2 WHERE id = $1`, c.ID, claims.OID); err != nil {
			return err
		}
		c.ObjectID = claims.OID
	}
	cl.SetObjectID(claims.OID)
	r := &azure.Reader{C: cl}
	tn, err := r.Tenant(ctx, c.TenantID)
	if err != nil {
		return fmt.Errorf("tenants: %w", err)
	}
	subs, err := r.Subscriptions(ctx, c.TenantID)
	if err != nil {
		return fmt.Errorf("subscriptions: %w", err)
	}
	if err := s.storeSubscriptions(ctx, c.ID, tn, subs); err != nil {
		return err
	}
	// Roles and the self-check, per subscription. A subscription whose
	// role assignments cannot be read says so and keeps its last matrix.
	defs := map[string]azure.RoleDefinition{}
	for _, sub := range subs {
		roles, writes, rerr := s.assess(ctx, r, sub.SubscriptionID, defs)
		msg := ""
		if rerr != nil {
			msg = trimErr(rerr)
		}
		rb, _ := json.Marshal(roles)
		wb, _ := json.Marshal(nonNil(writes))
		q := `UPDATE cloud_subscriptions SET roles = $3, write_roles = $4, roles_error = '' WHERE connection_id = $1 AND subscription_id = $2`
		args := []any{c.ID, sub.SubscriptionID, rb, wb}
		if rerr != nil {
			q, args = `UPDATE cloud_subscriptions SET roles_error = $3 WHERE connection_id = $1 AND subscription_id = $2`, []any{c.ID, sub.SubscriptionID, msg}
		}
		if _, err := s.DB.Exec(ctx, q, args...); err != nil {
			return err
		}
	}
	return s.selfCheck(ctx, c.ID)
}

func nonNil(w []azure.WriteRole) []azure.WriteRole {
	if w == nil {
		return []azure.WriteRole{}
	}
	return w
}

func (s *Service) assess(ctx context.Context, r *azure.Reader, subID string, defs map[string]azure.RoleDefinition) (azure.Roles, []azure.WriteRole, error) {
	as, err := r.RoleAssignments(ctx, subID)
	if err != nil {
		return azure.Roles{}, nil, fmt.Errorf("role assignments: %w", err)
	}
	for _, a := range as {
		k := strings.ToLower(a.RoleDefinitionID)
		if _, ok := defs[k]; ok || k == "" {
			continue
		}
		d, err := r.RoleDefinition(ctx, a.RoleDefinitionID)
		if err != nil {
			return azure.Roles{}, nil, fmt.Errorf("role definition: %w", err)
		}
		defs[k] = d
	}
	roles, writes := azure.Assess(subID, as, defs)
	return roles, writes, nil
}

// storeSubscriptions writes what GET /subscriptions listed: new ones are
// monitored, listed ones are no longer gone, the others become gone.
func (s *Service) storeSubscriptions(ctx context.Context, connID any, tn azure.Tenant, subs []azure.Subscription) error {
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE cloud_connections SET tenant_domain = $2, tenant_name = $3 WHERE id = $1`, connID, tn.DefaultDomain, tn.DisplayName); err != nil {
			return err
		}
		ids := make([]string, 0, len(subs))
		for _, sub := range subs {
			tags := sub.Tags
			if tags == nil {
				tags = map[string]string{}
			}
			tb, _ := json.Marshal(tags)
			if _, err := tx.Exec(ctx, `INSERT INTO cloud_subscriptions (connection_id, subscription_id, name, state, tags)
				VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT (connection_id, subscription_id) DO UPDATE SET name = EXCLUDED.name, state = EXCLUDED.state,
				  tags = EXCLUDED.tags, gone_at = NULL`, connID, sub.SubscriptionID, sub.DisplayName, sub.State, tb); err != nil {
				return err
			}
			ids = append(ids, sub.SubscriptionID)
		}
		_, err := tx.Exec(ctx, `UPDATE cloud_subscriptions SET gone_at = now()
			WHERE connection_id = $1 AND gone_at IS NULL AND NOT (subscription_id = ANY($2))`, connID, ids)
		return err
	})
}

// selfCheck gathers the write-capable roles of the monitored subscriptions
// into the connection (the banner) and sends cloud.self_write_access at
// most once a day.
func (s *Service) selfCheck(ctx context.Context, connID any) error {
	return store.Tx(ctx, s.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT write_roles FROM cloud_subscriptions
			WHERE connection_id = $1 AND monitored AND gone_at IS NULL ORDER BY subscription_id`, connID)
		if err != nil {
			return err
		}
		var all []azure.WriteRole
		seen := map[string]bool{}
		for rows.Next() {
			var w []azure.WriteRole
			if err := rows.Scan(&w); err != nil {
				rows.Close()
				return err
			}
			for _, x := range w {
				k := strings.ToLower(x.RoleDefinitionID + "|" + x.Scope)
				if !seen[k] {
					seen[k] = true
					all = append(all, x)
				}
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		b, _ := json.Marshal(nonNil(all))
		if _, err := tx.Exec(ctx, `UPDATE cloud_connections SET write_roles = $2 WHERE id = $1`, connID, b); err != nil {
			return err
		}
		if len(all) == 0 {
			return nil
		}
		first := all[0]
		fields := map[string]string{"Role": first.Role, "Scope": first.Scope}
		if len(all) > 1 {
			fields["Other roles"] = fmt.Sprintf("%d more", len(all)-1)
		}
		return notify.Emit(ctx, tx, notify.Event{
			Type:   notify.CloudSelfWriteAccess,
			Key:    fmt.Sprintf("%s:%v:%s", notify.CloudSelfWriteAccess, connID, time.Now().UTC().Format("2006-01-02")),
			Title:  "Olympos's Azure identity can write: " + first.Role,
			Link:   "/settings/clouds",
			Fields: fields,
		})
	})
}
