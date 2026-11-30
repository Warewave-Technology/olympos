package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/localauth"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// userRoutes are Settings › Users (admin, scope all) and the account page
// of local mode (docs/design/local-auth.md §3, §4). In entra mode they are
// 404.
func (s *Server) userRoutes(api chi.Router) {
	api.Group(func(r chi.Router) {
		r.Use(s.localOnly)
		r.Get("/users", s.handleListUsers)
		r.Post("/users", s.handleCreateUser)
		r.Get("/users/{id}", s.handleGetUser)
		r.Patch("/users/{id}", s.handleUpdateUser)
		r.Post("/users/{id}/link", s.handleUserLink)
		r.Post("/users/{id}/unlock", s.userAction(func(ctx context.Context, id uuid.UUID, by localauth.Actor) error { return s.Local.Unlock(ctx, id, by) }))
		r.Post("/users/{id}/disable", s.userAction(func(ctx context.Context, id uuid.UUID, by localauth.Actor) error { return s.Local.Disable(ctx, id, by) }))
		r.Post("/users/{id}/enable", s.userAction(func(ctx context.Context, id uuid.UUID, by localauth.Actor) error { return s.Local.Enable(ctx, id, by) }))
		r.Post("/users/{id}/sign-out", s.userAction(func(ctx context.Context, id uuid.UUID, by localauth.Actor) error {
			_, err := s.Local.SignOutEverywhere(ctx, id, by)
			return err
		}))
		r.Get("/account", s.handleAccount)
		r.Patch("/account", s.handleUpdateAccount)
		r.Post("/account/password", s.handleAccountPassword)
		r.Post("/account/recovery-codes", s.handleAccountCodes)
		r.Delete("/account/sessions/{id}", s.handleEndSession)
	})
}

func (s *Server) localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.entra() || s.Local == nil {
			httpx.NotFound(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func actorOf(r *http.Request) localauth.Actor {
	subj := httpx.Subject(r)
	return localauth.Actor{PrincipalID: httpx.ActorID(r), Name: subj.Principal.DisplayName}
}

// userError maps service errors to answers.
func (s *Server) userError(w http.ResponseWriter, r *http.Request, err error) {
	var fe *localauth.FieldError
	switch {
	case errors.As(err, &fe):
		httpx.FieldErrors(w, "invalid input", map[string]string{fe.Field: fe.Message})
	case errors.Is(err, store.ErrNotFound):
		httpx.NotFound(w)
	case errors.Is(err, localauth.ErrSelf):
		httpx.Forbidden(w, err.Error())
	case errors.Is(err, localauth.ErrLastAdmin):
		httpx.Error(w, http.StatusConflict, "This is the last active admin with scope all. Make someone else admin first.")
	case errors.Is(err, localauth.ErrState):
		httpx.Error(w, http.StatusConflict, "The user's state does not allow this; reload and try again.")
	case errors.Is(err, localauth.ErrFactors):
		httpx.Error(w, http.StatusUnprocessableEntity, err.Error())
	default:
		s.signInError(w, r, err)
	}
}

// userRow is a user with what Settings › Users shows next to it.
type userRow struct {
	localauth.User
	Roles    []authz.Role `json:"roles"`
	Sessions int          `json:"sessions"`
}

func (s *Server) userRows(ctx context.Context, users []localauth.User) ([]userRow, error) {
	rows, err := s.DB.Query(ctx, `SELECT u.id, COALESCE(array_agg(DISTINCT g.role) FILTER (WHERE g.id IS NOT NULL), '{}'),
		(SELECT count(*) FROM sessions se WHERE se.principal_id = u.principal_id AND se.expires_at > now())
		FROM local_users u LEFT JOIN grants g ON g.principal_id = u.principal_id AND g.revoked_at IS NULL
		GROUP BY u.id, u.principal_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type extra struct {
		roles []string
		n     int
	}
	ex := map[uuid.UUID]extra{}
	for rows.Next() {
		var id uuid.UUID
		var e extra
		if err := rows.Scan(&id, &e.roles, &e.n); err != nil {
			return nil, err
		}
		ex[id] = e
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]userRow, 0, len(users))
	for _, u := range users {
		e := ex[u.ID]
		row := userRow{User: u, Roles: []authz.Role{}, Sessions: e.n}
		for _, ro := range authz.Roles { // in the roles' order
			for _, x := range e.roles {
				if x == string(ro) {
					row.Roles = append(row.Roles, ro)
				}
			}
		}
		out = append(out, row)
	}
	return out, nil
}

func (s *Server) adminGlobal(w http.ResponseWriter, r *http.Request) bool {
	if !httpx.Subject(r).CanGlobal(authz.PermAdmin) {
		httpx.Forbidden(w, "")
		return false
	}
	return true
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	if !s.adminGlobal(w, r) {
		return
	}
	users, err := localauth.ListUsers(r.Context(), s.DB)
	if err != nil {
		httpx.Internal(w, r, s.Log, err)
		return
	}
	rows, err := s.userRows(r.Context(), users)
	if err != nil {
		httpx.Internal(w, r, s.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": rows, "policy": s.policy()})
}

// SignInPolicy is the sign-in policy summary Settings › Users and the
// account page show.
type SignInPolicy struct {
	MinPassword         int    `json:"min_password"`
	MaxPassword         int    `json:"max_password"`
	SessionAbsolute     string `json:"session_absolute"`
	SessionIdle         string `json:"session_idle"`
	InactivityStaleDays int    `json:"inactivity_stale_days"`
	InviteTTL           string `json:"invite_ttl"`
}

func (s *Server) policy() SignInPolicy {
	return SignInPolicy{MinPassword: localauth.MinPasswordLen, MaxPassword: localauth.MaxPasswordLen,
		SessionAbsolute: localauth.ShortDuration(s.sessionAbsolute()), SessionIdle: localauth.ShortDuration(s.sessionIdle()),
		InactivityStaleDays: int(s.Local.Cfg.InactivityStale.Hours() / 24), InviteTTL: localauth.ShortDuration(s.Local.Cfg.InviteTTL)}
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	if !s.adminGlobal(w, r) {
		return
	}
	var req struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	// Roles are given on the Access tab (spec §3.3); only the CLI's
	// --admin grants one at creation.
	u, link, err := s.Local.CreateUser(r.Context(), localauth.NewUser{Username: req.Username, DisplayName: req.DisplayName, Email: req.Email}, actorOf(r))
	if err != nil {
		s.userError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, http.StatusCreated, map[string]any{"user": u, "setup_link": link})
}

func (s *Server) userParam(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	if !s.adminGlobal(w, r) {
		return uuid.Nil, false
	}
	return httpx.UUIDParam(w, r, "id")
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	id, ok := s.userParam(w, r)
	if !ok {
		return
	}
	u, err := localauth.GetUser(r.Context(), s.DB, id)
	if err != nil {
		s.userError(w, r, err)
		return
	}
	rows, err := s.userRows(r.Context(), []localauth.User{u})
	if err != nil {
		httpx.Internal(w, r, s.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, rows[0])
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, ok := s.userParam(w, r)
	if !ok {
		return
	}
	var req struct {
		DisplayName *string `json:"display_name"`
		Email       *string `json:"email"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := s.Local.UpdateUser(r.Context(), id, localauth.Edit{DisplayName: req.DisplayName, Email: req.Email}, actorOf(r))
	if err != nil {
		s.userError(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, u)
}

// handleUserLink is New link (invited users), Reset password and Reset
// two-step verification. The link is in this answer only.
func (s *Server) handleUserLink(w http.ResponseWriter, r *http.Request) {
	id, ok := s.userParam(w, r)
	if !ok {
		return
	}
	var req struct {
		Purpose string `json:"purpose"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	switch req.Purpose {
	case "invite", "password_reset", "mfa_reset":
	default:
		httpx.FieldErrors(w, "invalid input", map[string]string{"purpose": "invite, password_reset or mfa_reset"})
		return
	}
	link, err := s.Local.IssueLink(r.Context(), id, req.Purpose, actorOf(r))
	if err != nil {
		s.userError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, http.StatusOK, map[string]any{"setup_link": link, "expires_in": localauth.ShortDuration(s.Local.Cfg.InviteTTL)})
}

func (s *Server) userAction(f func(ctx context.Context, id uuid.UUID, by localauth.Actor) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := s.userParam(w, r)
		if !ok {
			return
		}
		if err := f(r.Context(), id, actorOf(r)); err != nil {
			s.userError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// --- the account page (any local user, about themselves)

type accountSession struct {
	ID         string    `json:"id"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	UserAgent  string    `json:"user_agent"`
	IP         string    `json:"ip"`
	Current    bool      `json:"current"`
}

// sessionKey identifies a session on the account page: a prefix of the
// stored hash, never the cookie.
func sessionKey(hash string) string { return hash[:16] }

func (s *Server) currentSessionHash(r *http.Request) string {
	if c, err := r.Cookie(sessionCookie); err == nil {
		return hashSession(c.Value)
	}
	return ""
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	subj := httpx.Subject(r)
	u, err := localauth.UserByPrincipal(r.Context(), s.DB, subj.Principal.ID)
	if err != nil {
		s.userError(w, r, err)
		return
	}
	cur := s.currentSessionHash(r)
	rows, err := s.DB.Query(r.Context(), `SELECT id, created_at, last_seen_at, expires_at, user_agent, ip FROM sessions
		WHERE principal_id = $1 AND expires_at > now() AND last_seen_at > now() - $2::interval ORDER BY last_seen_at DESC`,
		subj.Principal.ID, fmt.Sprintf("%d seconds", int(s.sessionIdle().Seconds())))
	if err != nil {
		httpx.Internal(w, r, s.Log, err)
		return
	}
	defer rows.Close()
	sessions := []accountSession{}
	for rows.Next() {
		var a accountSession
		var id string
		if err := rows.Scan(&id, &a.CreatedAt, &a.LastSeenAt, &a.ExpiresAt, &a.UserAgent, &a.IP); err != nil {
			httpx.Internal(w, r, s.Log, err)
			return
		}
		a.ID, a.Current = sessionKey(id), id == cur
		sessions = append(sessions, a)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"user": u, "sessions": sessions, "policy": s.policy()})
}

func (s *Server) handleUpdateAccount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DisplayName string `json:"display_name"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.Local.SetOwnDisplayName(r.Context(), httpx.Subject(r).Principal.ID, req.DisplayName); err != nil {
		s.userError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAccountPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"current_password"`
		Code    string `json:"code"`
		New     string `json:"new_password"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	err := s.Local.ChangePassword(r.Context(), httpx.Subject(r).Principal.ID, s.currentSessionHash(r), req.Current, req.Code, req.New, s.attempt(r))
	req.Current, req.New = "", ""
	if err != nil {
		s.userError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAccountCodes(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	codes, err := s.Local.RegenerateCodes(r.Context(), httpx.Subject(r).Principal.ID, req.Password, req.Code, s.attempt(r))
	req.Password = ""
	if err != nil {
		s.userError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

func (s *Server) handleEndSession(w http.ResponseWriter, r *http.Request) {
	key := chi.URLParam(r, "id")
	if len(key) != 16 {
		httpx.NotFound(w)
		return
	}
	tag, err := s.DB.Exec(r.Context(), `DELETE FROM sessions WHERE principal_id = $1 AND left(id, 16) = $2`, httpx.Subject(r).Principal.ID, key)
	if err != nil {
		httpx.Internal(w, r, s.Log, err)
		return
	}
	if tag.RowsAffected() == 0 {
		httpx.NotFound(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
