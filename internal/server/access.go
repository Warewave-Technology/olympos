package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/activity"
	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/store"
)

type meGrant struct {
	Role  authz.Role `json:"role"`
	Scope string     `json:"scope"`
}

// Me is GET /api/v1/me. Permissions drive which controls the SPA renders
// (controls a role does not allow are hidden, SPEC §15).
type Me struct {
	Principal   authz.Principal `json:"principal"`
	IsGuest     bool            `json:"is_guest"`
	Roles       []authz.Role    `json:"roles"`
	Grants      []meGrant       `json:"grants"`
	Permissions map[string]any  `json:"permissions"`
	CSRFToken   string          `json:"csrf_token"`
	DevMode     bool            `json:"dev_mode"`
	// AuthMode is the install's sign-in mode, local or entra.
	AuthMode string `json:"auth_mode"`
	// DirectoryUnavailable: entra mode without the Graph permission, so the
	// grant dialog takes a typed object ID instead of a search.
	DirectoryUnavailable bool `json:"directory_unavailable"`
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	subj := httpx.Subject(r)
	me := Me{Principal: subj.Principal, IsGuest: subj.Principal.IsGuest(), Roles: subj.Roles(), Grants: []meGrant{}, DevMode: s.DevMode,
		AuthMode: s.Mode, DirectoryUnavailable: s.entra() && s.directoryDown.Load()}
	for _, g := range subj.Grants {
		if !g.Stale {
			me.Grants = append(me.Grants, meGrant{Role: g.Role, Scope: g.Scope.String()})
		}
	}
	me.Permissions = map[string]any{
		"read":           subj.CanAny(authz.PermRead),
		"operate":        subj.CanAny(authz.PermOperate),
		"operate_global": subj.CanGlobal(authz.PermOperate),
		"vault_make":     subj.CanAny(authz.PermVaultMake),
		"vault_approve":  subj.CanAny(authz.PermVaultApprove),
		"admin":          subj.CanAny(authz.PermAdmin),
		"admin_global":   subj.CanGlobal(authz.PermAdmin),
		// synthetic_edit shows the scenario controls; whether a scenario
		// may be saved depends on the clusters it runs on (the API says).
		"synthetic_edit":        subj.CanAny(authz.PermSyntheticEdit),
		"synthetic_edit_global": subj.CanGlobal(authz.PermSyntheticEdit),
		// Runtime detection: triage (acknowledge, resolve, notes) and
		// exceptions; the API checks each incident's or exception's scope.
		"runtime_triage":            subj.CanAny(authz.PermRuntimeTriage),
		"runtime_exceptions":        subj.CanAny(authz.PermRuntimeExceptions),
		"runtime_exceptions_global": subj.CanGlobal(authz.PermRuntimeExceptions),
		// Scheduled reports: the Reports page and the editor; the API checks
		// that a report's scope lies inside the caller's report-admin scope.
		"report_edit":        subj.CanAny(authz.PermReportEdit),
		"report_edit_global": subj.CanGlobal(authz.PermReportEdit),
		// Metrics' Explore (SPEC §23.6): metrics.exploreRole on some
		// cluster; the API checks it on the cluster asked.
		"metrics_explore": subj.CanAny(s.ExplorePerm),
	}
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = s.DB.QueryRow(r.Context(), `SELECT csrf_token FROM sessions WHERE id = $1`, hashSession(c.Value)).Scan(&me.CSRFToken)
	}
	httpx.JSON(w, http.StatusOK, me)
}

func (s *Server) handleListGrants(w http.ResponseWriter, r *http.Request) {
	gs, err := authz.ListGrants(r.Context(), s.DB, s.Issuer())
	if err != nil {
		httpx.Internal(w, r, s.Log, err)
		return
	}
	type row struct {
		authz.GrantRow
		IsGuest bool `json:"is_guest"`
	}
	out := make([]row, 0, len(gs))
	for _, g := range gs {
		out = append(out, row{GrantRow: g, IsGuest: g.Principal.IsGuest()})
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": out})
}

// createGrantReq names the person by Entra object ID (entra mode) or by
// principal ID (local mode: a local user's principal).
type createGrantReq struct {
	ObjectID    string   `json:"object_id"`
	PrincipalID string   `json:"principal_id"`
	Roles       []string `json:"roles"`
	Scope       string   `json:"scope"`
}

func (s *Server) handleCreateGrant(w http.ResponseWriter, r *http.Request) {
	subj := httpx.Subject(r)
	if !subj.CanGlobal(authz.PermAdmin) {
		httpx.Forbidden(w, "")
		return
	}
	var req createGrantReq
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.Roles) == 0 {
		httpx.FieldErrors(w, "invalid grant", map[string]string{"roles": "Select at least one role."})
		return
	}
	roles := make([]authz.Role, 0, len(req.Roles))
	for _, rs := range req.Roles {
		ro, err := authz.ParseRole(rs)
		if err != nil {
			httpx.FieldErrors(w, "invalid grant", map[string]string{"roles": err.Error()})
			return
		}
		roles = append(roles, ro)
	}
	scope, err := authz.ParseScope(req.Scope)
	if err != nil {
		httpx.FieldErrors(w, "invalid grant", map[string]string{"scope": err.Error()})
		return
	}
	person, fieldErr, err := s.grantee(r, req)
	if err != nil {
		httpx.Internal(w, r, s.Log, err)
		return
	}
	if fieldErr != "" {
		field := "object_id"
		if !s.entra() {
			field = "principal_id"
		}
		httpx.FieldErrors(w, "invalid grant", map[string]string{field: fieldErr})
		return
	}
	var ids []uuid.UUID
	err = store.Tx(r.Context(), s.DB, func(tx pgx.Tx) error {
		p := person
		if s.entra() {
			var err error
			if p, err = authz.UpsertPrincipal(r.Context(), tx, person); err != nil {
				return err
			}
		}
		for _, ro := range roles {
			id, err := authz.CreateGrant(r.Context(), tx, p, ro, scope, httpx.ActorID(r))
			if err != nil {
				return err
			}
			ids = append(ids, id)
			if err := httpx.Record(r, tx, "grant.created", "grant", id.String(), nil, map[string]any{
				"principal_object_id": p.ObjectID, "principal_issuer": p.Issuer, "principal_subject": p.Subject,
				"principal": p.DisplayName, "role": ro, "scope": scope.String()}); err != nil {
				return err
			}
			if err := notify.Emit(r.Context(), tx, notify.Event{Type: notify.GrantChanged, Key: "grant.changed:created:" + id.String(),
				Title: fmt.Sprintf("Access granted: %s → %s (%s)", p.DisplayName, ro, scope.String()), Link: "/settings",
				Fields: map[string]string{"principal": p.DisplayName, "role": string(ro), "scope": scope.String(), "by": subj.Principal.DisplayName}}); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, authz.ErrGuestApprover) || (err != nil && strings.Contains(err.Error(), "guest")) {
		httpx.FieldErrors(w, "invalid grant", map[string]string{"roles": err.Error()})
		return
	}
	if err != nil {
		httpx.Internal(w, r, s.Log, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"ids": ids})
}

func (s *Server) handleRevokeGrant(w http.ResponseWriter, r *http.Request) {
	subj := httpx.Subject(r)
	if !subj.CanGlobal(authz.PermAdmin) {
		httpx.Forbidden(w, "")
		return
	}
	id, ok := httpx.UUIDParam(w, r, "id")
	if !ok {
		return
	}
	err := store.Tx(r.Context(), s.DB, func(tx pgx.Tx) error {
		pid, role, err := authz.RevokeGrant(r.Context(), tx, id, httpx.ActorID(r))
		if err != nil {
			return err
		}
		// Revoking an inactive grant of the other sign-in mode never leaves
		// this mode without an admin.
		p0, err := authz.GetPrincipal(r.Context(), tx, pid)
		if err != nil {
			return err
		}
		// Never leave Olympos without an admin.
		var admins int
		// In local mode only an active user (set up, not stale or
		// disabled) can sign in as the admin that remains; a guest's admin
		// grant gives no admin (authz.IsGuest).
		if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM grants g JOIN principals p ON p.id = g.principal_id
			LEFT JOIN local_users u ON u.principal_id = p.id
			WHERE g.role = 'admin' AND g.scope_selector = 'all' AND g.revoked_at IS NULL AND NOT g.stale AND p.account_enabled
			  AND p.issuer = $1 AND (p.issuer <> 'local' OR u.status = 'active')
			  AND lower(p.user_type) <> 'guest' AND upper(p.upn_snapshot) NOT LIKE '%#EXT#%'`, s.Issuer()).Scan(&admins); err != nil {
			return err
		}
		if admins == 0 && p0.Issuer == s.Issuer() {
			return errLastAdmin
		}
		p := p0
		if err := httpx.Record(r, tx, "grant.revoked", "grant", id.String(), nil, map[string]any{
			"principal_object_id": p.ObjectID, "principal_issuer": p.Issuer, "principal_subject": p.Subject,
			"principal": p.DisplayName, "role": role}); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM sessions WHERE principal_id = $1 AND NOT EXISTS
			(SELECT 1 FROM grants WHERE principal_id = $1 AND revoked_at IS NULL)`, pid); err != nil {
			return err
		}
		return notify.Emit(r.Context(), tx, notify.Event{Type: notify.GrantChanged, Key: "grant.changed:revoked:" + id.String(),
			Title: fmt.Sprintf("Access revoked: %s (%s)", p.DisplayName, role), Link: "/settings",
			Fields: map[string]string{"principal": p.DisplayName, "role": string(role), "by": subj.Principal.DisplayName}})
	})
	switch {
	case errors.Is(err, store.ErrNotFound):
		httpx.NotFound(w)
	case errors.Is(err, errLastAdmin):
		httpx.Error(w, http.StatusConflict, "this is the last admin grant with scope all; grant admin to someone else first")
	case err != nil:
		httpx.Internal(w, r, s.Log, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

var errLastAdmin = errors.New("last admin")

// grantee resolves the person a new grant is for. Entra mode: always from
// the directory by object ID (never trusting client-sent names; userType
// decides the guest rule), or, while Graph is unavailable, by the typed
// object ID alone (local-auth decision 12). Local mode: an existing local
// principal. fieldErr is a message for the person field.
func (s *Server) grantee(r *http.Request, req createGrantReq) (p authz.Principal, fieldErr string, err error) {
	if !s.entra() {
		id, perr := uuid.Parse(req.PrincipalID)
		if perr != nil {
			return p, "Pick a local user.", nil
		}
		p, err = authz.GetPrincipal(r.Context(), s.DB, id)
		switch {
		case errors.Is(err, store.ErrNotFound) || (err == nil && p.Issuer != authz.IssuerLocal):
			return p, "This local user does not exist.", nil
		case err != nil:
			return p, "", err
		case !p.AccountEnabled:
			return p, "This local user is disabled or stale.", nil
		}
		return p, "", nil
	}
	if _, perr := uuid.Parse(req.ObjectID); perr != nil {
		return p, "Pick a person from the directory search.", nil
	}
	du, err := s.Directory.Get(r.Context(), req.ObjectID)
	switch {
	case errors.Is(err, ErrUserNotFound):
		return p, "This person was not found in Entra ID.", nil
	case errors.Is(err, ErrDirectoryUnavailable):
		s.setDirectoryDown(true, err)
		// Names and the guest flag arrive with the person's first sign-in.
		return authz.Principal{TenantID: s.TenantID, ObjectID: strings.ToLower(req.ObjectID), AccountEnabled: true}, "", nil
	case err != nil:
		return p, "", err
	case !du.AccountEnabled:
		return p, "This account is disabled in Entra ID.", nil
	}
	return authz.Principal{TenantID: s.TenantID, ObjectID: du.ObjectID, UPN: du.UPN, DisplayName: du.DisplayName,
		UserType: du.UserType, AccountEnabled: du.AccountEnabled}, "", nil
}

func (s *Server) handlePrincipalSearch(w http.ResponseWriter, r *http.Request) {
	if !httpx.Subject(r).CanGlobal(authz.PermAdmin) {
		httpx.Forbidden(w, "")
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) < 2 {
		httpx.JSON(w, http.StatusOK, map[string]any{"items": []DirectoryUser{}})
		return
	}
	if !s.entra() {
		s.searchLocalUsers(w, r, q)
		return
	}
	if s.directoryDown.Load() {
		httpx.JSON(w, http.StatusOK, map[string]any{"items": []DirectoryUser{}, "directory_unavailable": true})
		return
	}
	users, err := s.Directory.Search(r.Context(), q)
	if errors.Is(err, ErrDirectoryUnavailable) {
		s.setDirectoryDown(true, err)
		httpx.JSON(w, http.StatusOK, map[string]any{"items": []DirectoryUser{}, "directory_unavailable": true})
		return
	}
	if err != nil {
		s.Log.Warn("directory search", "err", err)
		httpx.Error(w, http.StatusBadGateway, "Entra ID directory search failed; check the Graph permission User.ReadBasic.All")
		return
	}
	type item struct {
		DirectoryUser
		IsGuest bool `json:"is_guest"`
	}
	out := make([]item, 0, len(users))
	for _, u := range users {
		out = append(out, item{DirectoryUser: u, IsGuest: strings.EqualFold(u.UserType, "Guest") || strings.Contains(strings.ToUpper(u.UPN), "#EXT#")})
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request) {
	subj := httpx.Subject(r)
	q := r.URL.Query()
	f := activity.Filter{Action: q.Get("action"), ObjectType: q.Get("object_type"), Query: q.Get("q"), Limit: httpx.IntQuery(r, "limit", 100)}
	if v := q.Get("actor"); v != "" {
		if id, err := uuid.Parse(v); err == nil {
			f.ActorID = &id
		}
	}
	if v := q.Get("before"); v != "" {
		if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
			f.Before = &t
		}
	}
	if v := q.Get("since"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			t := time.Now().Add(-d)
			f.Since = &t
		}
	}
	if !subj.CanGlobal(authz.PermRead) {
		ids, err := httpx.ScopedClusters(r.Context(), s.DB, subj, authz.PermRead)
		if err != nil {
			httpx.Internal(w, r, s.Log, err)
			return
		}
		f.ClusterIDs = ids
	}
	// The runners' rows are for those who may see the runners: admins of
	// scope all, as Settings › Restore runners (restorerunner.admin).
	f.NoRunners = !subj.CanGlobal(authz.PermAdmin)
	es, err := activity.List(r.Context(), s.DB, f)
	if err != nil {
		httpx.Internal(w, r, s.Log, err)
		return
	}
	if es == nil {
		es = []activity.Entry{}
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": es})
}

// searchLocalUsers is the grant dialog's person picker in local mode
// (spec §5): local users by username, display name or email. Disabled users
// are listed but cannot be picked.
func (s *Server) searchLocalUsers(w http.ResponseWriter, r *http.Request, q string) {
	rows, err := s.DB.Query(r.Context(), `SELECT u.principal_id, u.username, u.display_name, COALESCE(u.email, ''), u.status
		FROM local_users u WHERE u.username ILIKE '%' || $1 || '%' OR u.display_name ILIKE '%' || $1 || '%'
		  OR COALESCE(u.email, '') ILIKE '%' || $1 || '%'
		ORDER BY u.username LIMIT 15`, q)
	if err != nil {
		httpx.Internal(w, r, s.Log, err)
		return
	}
	defer rows.Close()
	type item struct {
		DirectoryUser
		PrincipalID uuid.UUID `json:"principal_id"`
		Username    string    `json:"username"`
		Status      string    `json:"status"`
		IsGuest     bool      `json:"is_guest"`
	}
	out := []item{}
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.PrincipalID, &it.Username, &it.DisplayName, &it.Mail, &it.Status); err != nil {
			httpx.Internal(w, r, s.Log, err)
			return
		}
		it.UPN, it.UserType = it.Username, "Member"
		it.AccountEnabled = it.Status == "active" || it.Status == "invited"
		out = append(out, it)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": out})
}
