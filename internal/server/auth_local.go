package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/activity"
	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/localauth"
)

// Cookies of local sign-in (docs/design/local-auth.md decisions 19, 20).
const (
	loginCSRFCookie = "olympos_login_csrf"
	pendingCookie   = "olympos_pending"
	setupCookie     = "olympos_setup"
)

// localRoutes are the sign-in and setup routes of local mode, all under
// /auth/local. Every POST needs the pre-session CSRF token.
func (s *Server) localRoutes(r chi.Router) {
	r.Route("/auth/local", func(lr chi.Router) {
		lr.Use(s.loginCSRF, noStore)
		lr.Get("/state", s.handleLocalState)
		lr.Post("/password", s.handleLocalPassword)
		lr.Post("/mfa", s.handleLocalMFA)
		lr.Post("/setup/claim", s.handleSetupClaim)
		lr.Post("/setup/state", s.handleSetupState)
		lr.Post("/setup/password", s.handleSetupPassword)
		lr.Post("/setup/totp", s.handleSetupTOTP)
		lr.Post("/setup/totp/confirm", s.handleSetupConfirm)
		lr.Post("/setup/recovery-codes", s.handleSetupCodes)
		lr.Post("/setup/finish", s.handleSetupFinish)
		lr.NotFound(func(w http.ResponseWriter, _ *http.Request) { httpx.NotFound(w) })
	})
}

func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// loginCSRF is the double-submit check before a session exists: a POST must
// echo the olympos_login_csrf cookie in X-CSRF-Token, and a cross-origin
// Origin is refused.
func (s *Server) loginCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			if u, err := url.Parse(o); err != nil || !strings.EqualFold(u.Host, r.Host) {
				httpx.Error(w, http.StatusForbidden, "cross-origin request refused")
				return
			}
		}
		c, err := r.Cookie(loginCSRFCookie)
		if err != nil || c.Value == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(r.Header.Get(csrfHeader))) != 1 {
			httpx.Error(w, http.StatusForbidden, "missing or invalid CSRF token; reload the page")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) setLocalCookie(w http.ResponseWriter, name, value, path string, ttl time.Duration, httpOnly bool) {
	c := &http.Cookie{Name: name, Value: value, Path: path, HttpOnly: httpOnly, Secure: !s.InsecureCookies,
		SameSite: http.SameSiteStrictMode, MaxAge: int(ttl.Seconds())}
	if value == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

// handleLocalState is GET /auth/local/state: the login page's CSRF token
// (set as a cookie, and returned) and whether any user exists yet.
func (s *Server) handleLocalState(w http.ResponseWriter, r *http.Request) {
	csrf := ""
	if c, err := r.Cookie(loginCSRFCookie); err == nil && len(c.Value) >= 32 {
		csrf = c.Value
	} else {
		csrf = randToken(24)
		s.setLocalCookie(w, loginCSRFCookie, csrf, "/", 12*time.Hour, false)
	}
	var users int
	if err := s.DB.QueryRow(r.Context(), `SELECT count(*) FROM local_users`).Scan(&users); err != nil {
		httpx.Internal(w, r, s.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"csrf_token": csrf, "has_users": users > 0})
}

func (s *Server) attempt(r *http.Request) localauth.Attempt {
	return localauth.Attempt{IP: s.clientIP(r), UserAgent: r.UserAgent()}
}

// signInError answers a sign-in or setup error: the generic messages as
// 401, limits as 429 with Retry-After.
func (s *Server) signInError(w http.ResponseWriter, r *http.Request, err error) {
	var pe *localauth.PolicyError
	switch {
	case errors.Is(err, localauth.ErrInvalid), errors.Is(err, localauth.ErrCodeInvalid), errors.Is(err, localauth.ErrPending):
		httpx.Error(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, localauth.ErrLink):
		httpx.Error(w, http.StatusGone, err.Error())
	case errors.Is(err, localauth.ErrRateLimited):
		w.Header().Set("Retry-After", "60")
		httpx.Error(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, localauth.ErrBusy):
		w.Header().Set("Retry-After", "2")
		httpx.Error(w, http.StatusTooManyRequests, err.Error())
	case errors.As(err, &pe):
		httpx.FieldErrors(w, "invalid password", map[string]string{"password": pe.Reason})
	case errors.Is(err, localauth.ErrState):
		httpx.Error(w, http.StatusConflict, "This step is not available now; reload the page.")
	case errors.Is(err, errNoAccess):
		httpx.Error(w, http.StatusForbidden, "You have no access to Olympos yet. Ask an admin to grant you a role.")
	default:
		httpx.Internal(w, r, s.Log, err)
	}
}

var errNoAccess = errors.New("no active grants")

func (s *Server) handleLocalPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	cookie, err := s.Local.PasswordStep(r.Context(), req.Username, req.Password, s.attempt(r))
	req.Password = ""
	if err != nil {
		s.signInError(w, r, err)
		return
	}
	s.setLocalCookie(w, pendingCookie, cookie, "/auth/local", s.Local.Cfg.PendingTTL, true)
	httpx.JSON(w, http.StatusOK, map[string]any{"mfa_required": true})
}

func (s *Server) handleLocalMFA(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code         string `json:"code"`
		RecoveryCode string `json:"recovery_code"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	c, err := r.Cookie(pendingCookie)
	if err != nil {
		s.signInError(w, r, localauth.ErrPending)
		return
	}
	var session, csrf string
	in, err := s.Local.MFAStep(r.Context(), c.Value, req.Code, req.RecoveryCode, s.attempt(r), func(tx pgx.Tx, in localauth.SignedIn) error {
		subj, err := authz.LoadSubject(r.Context(), tx, in.PrincipalID, s.Issuer())
		if err != nil {
			return err
		}
		if !subj.CanAny(authz.PermRead) {
			return errNoAccess
		}
		session, csrf, err = s.newSession(r.Context(), tx, in.PrincipalID, r)
		return err
	})
	if errors.Is(err, errNoAccess) {
		_ = activity.Record(r.Context(), s.DB, activity.Entry{ActorID: &in.PrincipalID, Action: "login.denied", ObjectType: "session",
			Details: map[string]any{"reason": "no active grants", "method": "local"}})
	}
	if err != nil {
		if !errors.Is(err, localauth.ErrCodeInvalid) && !errors.Is(err, localauth.ErrRateLimited) {
			s.setLocalCookie(w, pendingCookie, "", "/auth/local", 0, true)
		}
		s.signInError(w, r, err)
		return
	}
	s.setLocalCookie(w, pendingCookie, "", "/auth/local", 0, true)
	s.setCookies(w, session, csrf)
	httpx.JSON(w, http.StatusOK, map[string]any{"signed_in": true, "recovery_code_used": in.RecoveryCodeUsed})
}

// The setup flow behind a one-time link (§3.3). The page reads the token
// from the URL fragment and posts it once to claim the link; every later
// step goes by the claim cookie.

func (s *Server) handleSetupClaim(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	prev := ""
	if c, err := r.Cookie(setupCookie); err == nil {
		prev = c.Value
	}
	st, claim, err := s.Local.ClaimLink(r.Context(), strings.TrimSpace(req.Token), prev)
	if err != nil {
		s.signInError(w, r, err)
		return
	}
	s.setLocalCookie(w, setupCookie, claim, "/auth/local/setup", s.Local.Cfg.SetupClaimTTL, true)
	httpx.JSON(w, http.StatusOK, st)
}

// withClaim runs f with the setup claim cookie's value.
func (s *Server) withClaim(w http.ResponseWriter, r *http.Request, f func(ctx context.Context, claim string) (any, error)) {
	c, err := r.Cookie(setupCookie)
	if err != nil {
		s.signInError(w, r, localauth.ErrLink)
		return
	}
	out, err := f(r.Context(), c.Value)
	if err != nil {
		s.signInError(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}

func (s *Server) handleSetupState(w http.ResponseWriter, r *http.Request) {
	s.withClaim(w, r, func(ctx context.Context, claim string) (any, error) { return s.Local.SetupState(ctx, claim) })
}

func (s *Server) handleSetupPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	s.withClaim(w, r, func(ctx context.Context, claim string) (any, error) {
		done, err := s.Local.SetupPassword(ctx, claim, req.Password)
		req.Password = ""
		if err != nil || done {
			return map[string]any{"done": done}, err
		}
		return s.Local.SetupState(ctx, claim)
	})
}

func (s *Server) handleSetupTOTP(w http.ResponseWriter, r *http.Request) {
	s.withClaim(w, r, func(ctx context.Context, claim string) (any, error) { return s.Local.SetupTOTP(ctx, claim) })
}

func (s *Server) handleSetupConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	s.withClaim(w, r, func(ctx context.Context, claim string) (any, error) {
		codes, err := s.Local.ConfirmTOTP(ctx, claim, req.Code)
		return map[string]any{"recovery_codes": codes}, err
	})
}

func (s *Server) handleSetupCodes(w http.ResponseWriter, r *http.Request) {
	s.withClaim(w, r, func(ctx context.Context, claim string) (any, error) {
		codes, err := s.Local.SetupRecoveryCodes(ctx, claim)
		return map[string]any{"recovery_codes": codes}, err
	})
}

func (s *Server) handleSetupFinish(w http.ResponseWriter, r *http.Request) {
	s.withClaim(w, r, func(ctx context.Context, claim string) (any, error) {
		if err := s.Local.FinishSetup(ctx, claim); err != nil {
			return nil, err
		}
		s.setLocalCookie(w, setupCookie, "", "/auth/local/setup", 0, true)
		return map[string]any{"done": true}, nil
	})
}
