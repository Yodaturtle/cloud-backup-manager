package httpapi

import (
	"context"
	"crypto/subtle"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/auth"
	"cloudbackupmanager/internal/config"
	"cloudbackupmanager/internal/users"
)

type ctxKey int

const (
	keyIP ctxKey = iota
	keyUser
	keySession
)

func clientIP(r *http.Request) string {
	if v, ok := r.Context().Value(keyIP).(string); ok {
		return v
	}
	return ""
}

func currentUser(r *http.Request) *users.User {
	u, _ := r.Context().Value(keyUser).(*users.User)
	return u
}

func currentSession(r *http.Request) *auth.Session {
	s, _ := r.Context().Value(keySession).(*auth.Session)
	return s
}

func actor(r *http.Request) audit.Actor {
	a := audit.Actor{SourceIP: clientIP(r)}
	if u := currentUser(r); u != nil {
		a.UserID, a.Username = u.ID, u.Username
	}
	return a
}

// resolveClientIP honours X-Forwarded-For only when the direct peer is a
// configured trusted proxy. The rightmost address that is not itself a
// trusted proxy is used, so clients cannot inject arbitrary addresses.
func resolveClientIP(remoteAddr, xff string, trusted []netip.Prefix) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	isTrusted := func(a netip.Addr) bool {
		for _, p := range trusted {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	if !isTrusted(peer) || xff == "" {
		return peer.String()
	}
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			return peer.String()
		}
		a = a.Unmap()
		if !isTrusted(a) {
			return a.String()
		}
	}
	return peer.String()
}

func (a *API) withContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxies, _ := config.ParseCIDRList(strings.Join(a.settings.Get().Security.TrustedProxies, ","))
		ip := resolveClientIP(r.RemoteAddr, r.Header.Get("X-Forwarded-For"), proxies)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyIP, ip)))
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
			"font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), publickey-credentials-get=(self), publickey-credentials-create=(self)")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func (a *API) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				a.internalError(w, r, panicError{rec})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type panicError struct{ v any }

func (p panicError) Error() string {
	return "panic: " + strings.TrimSpace(strings.ReplaceAll(sprint(p.v), "\n", " "))
}

func sprint(v any) string {
	if e, ok := v.(error); ok {
		return e.Error()
	}
	if s, ok := v.(string); ok {
		return s
	}
	return "unknown panic value"
}

func isUnsafe(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

// requireRequestHeader protects unauthenticated state changing endpoints
// against cross-site requests: browsers cannot attach custom headers to
// cross-origin requests without a CORS preflight, which this server never
// approves.
func requireRequestHeader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isUnsafe(r.Method) && r.Header.Get("X-CBM-Request") != "1" {
			writeError(w, http.StatusForbidden, "CSRF_FAILED", "The request was rejected by CSRF protection.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *API) sessionPolicy() auth.SessionPolicy {
	s := a.settings.Get().Authentication
	return auth.SessionPolicy{Idle: time.Duration(s.SessionIdleHours) * time.Hour,
		Absolute: time.Duration(s.SessionAbsoluteDays) * 24 * time.Hour}
}

func (a *API) cookieName() string {
	if a.cfg.InsecureCookies {
		return auth.InsecureSessionCookieName
	}
	return auth.SessionCookieName
}

func (a *API) setSessionCookie(w http.ResponseWriter, token string, sess *auth.Session) {
	http.SetCookie(w, &http.Cookie{Name: a.cookieName(), Value: token, Path: "/", HttpOnly: true,
		Secure: !a.cfg.InsecureCookies, SameSite: http.SameSiteStrictMode, Expires: sess.ExpiresAt})
}

func (a *API) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: a.cookieName(), Value: "", Path: "/", HttpOnly: true,
		Secure: !a.cfg.InsecureCookies, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

// loadSession attaches user and session if a valid cookie is present.
func (a *API) loadSession(r *http.Request) *http.Request {
	c, err := r.Cookie(a.cookieName())
	if err != nil {
		return r
	}
	sess, err := a.sessions.Lookup(r.Context(), c.Value, a.sessionPolicy())
	if err != nil {
		return r
	}
	u, err := a.users.Get(r.Context(), sess.UserID)
	if err != nil || !u.Enabled {
		return r
	}
	if sess.AuthMethod == "oidc" {
		var ok bool
		if u, ok = a.checkSSOSession(r.Context(), sess, u); !ok {
			return r
		}
	}
	ctx := context.WithValue(r.Context(), keySession, sess)
	ctx = context.WithValue(ctx, keyUser, u)
	return r.WithContext(ctx)
}

// Role levels for authorization.
var roleLevel = map[string]int{users.RoleViewer: 1, users.RoleOperator: 2, users.RoleAdministrator: 3}

// authed wraps a handler that requires an authenticated user with at least
// minRole. The check is always performed server side; the UI only hides
// controls for convenience.
func (a *API) authed(minRole string, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.settings.Get().System.Initialized {
			writeError(w, http.StatusConflict, "SETUP_REQUIRED", "The application has not been set up yet.")
			return
		}
		r = a.loadSession(r)
		u, sess := currentUser(r), currentSession(r)
		if u == nil || sess == nil {
			a.clearSessionCookie(w)
			writeError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication is required.")
			return
		}
		if isUnsafe(r.Method) {
			token := r.Header.Get("X-CSRF-Token")
			if subtle.ConstantTimeCompare([]byte(token), []byte(sess.CSRFToken)) != 1 {
				writeError(w, http.StatusForbidden, "CSRF_FAILED", "The request was rejected by CSRF protection.")
				return
			}
		}
		if u.MustChangePassword && !passwordChangeAllowed(r) {
			writeError(w, http.StatusForbidden, "PASSWORD_CHANGE_REQUIRED", "Please set a new password first.")
			return
		}
		if roleLevel[u.Role] < roleLevel[minRole] {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "You do not have permission for this action.")
			return
		}
		h(w, r)
	})
}

// stepUpValid reports whether the session re-authenticated recently. A
// fresh login counts as re-authentication.
func (a *API) stepUpValid(sess *auth.Session) bool {
	window := time.Duration(a.settings.Get().Authentication.StepUpMinutes) * time.Minute
	now := time.Now()
	if sess.StepUpAt != nil && now.Sub(*sess.StepUpAt) <= window {
		return true
	}
	return sess.AuthMethod != "recovery_code" && now.Sub(sess.CreatedAt) <= window
}

// requireStepUp writes STEP_UP_REQUIRED and returns false if needed.
func (a *API) requireStepUp(w http.ResponseWriter, r *http.Request) bool {
	if a.stepUpValid(currentSession(r)) {
		return true
	}
	writeError(w, http.StatusForbidden, "STEP_UP_REQUIRED", "Please confirm your identity to continue.")
	return false
}

// passwordChangeAllowed lists the endpoints usable while a password change
// is enforced (for example after a recovery-code login).
func passwordChangeAllowed(r *http.Request) bool {
	switch r.Method + " " + r.URL.Path {
	case "GET /api/v1/account", "POST /api/v1/account/password", "POST /api/v1/auth/logout", "PATCH /api/v1/account":
		return true
	}
	return false
}
