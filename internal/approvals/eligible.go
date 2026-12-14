package approvals

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Approver is a principal who could approve a request right now.
type Approver struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

// principalName is how approvals name a person: the display name, else the
// UPN, else the subject.
func principalName(p authz.Principal) string {
	switch {
	case p.DisplayName != "":
		return p.DisplayName
	case p.UPN != "":
		return p.UPN
	}
	return p.Subject
}

// EligibleApprovers lists who could approve a new request by maker on a
// vault whose cluster has clusterLabels. It has no rule of its own: every
// holder of an active grant is a candidate, and a candidate counts iff
// CheckDecide, the rule Approve runs, accepts them for a pending request.
// Stale grants, disabled accounts, guests, other issuers and the maker
// therefore drop out exactly as they do on approve. The result is sorted
// by name and never nil.
func EligibleApprovers(ctx context.Context, q store.Querier, maker authz.Principal, clusterLabels map[string]string,
	activeIssuer string, expiresAt, now time.Time) ([]Approver, error) {
	rows, err := q.Query(ctx, `SELECT DISTINCT principal_id FROM grants WHERE revoked_at IS NULL`)
	if err != nil {
		return nil, err
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := []Approver{}
	for _, id := range ids {
		sub, err := authz.LoadSubject(ctx, q, id, activeIssuer)
		if err != nil {
			return nil, err
		}
		if CheckDecide(sub, maker, clusterLabels, StatusPending, expiresAt, now) != nil {
			continue
		}
		out = append(out, Approver{ID: id, Name: principalName(sub.Principal)})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if a != b {
			return a < b
		}
		return out[i].ID.String() < out[j].ID.String()
	})
	return out, nil
}
