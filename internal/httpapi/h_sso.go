package httpapi

import (
	"cloudbackupmanager/internal/authlog"
	"cloudbackupmanager/internal/netguard"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/auth"
	"cloudbackupmanager/internal/ids"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/sso"
	"cloudbackupmanager/internal/users"
)

// SSOCheckInterval is how often a single sign-on session is checked at the
// identity provider (account disabled, provider session ended, roles).
// Variable for tests.
var SSOCheckInterval = 5 * time.Minute

// ssoView never exposes the encrypted client secret and adds the URLs that
// have to be registered at the identity provider.
func (a *API) ssoView(x settings.SSO) map[string]any {
	ext := strings.TrimRight(a.settings.Get().General.ExternalURL, "/")
	rules := x.Rules
	if rules == nil {
		rules = []settings.SSORule{}
	}
	v := map[string]any{"enabled": x.Enabled, "issuer": x.Issuer, "client_id": x.ClientID, "has_client_secret": x.ClientSecretEnc != "",
		"button_label": x.ButtonLabel, "auto_redirect": x.AutoRedirect, "link_by_username": x.LinkByUsername, "directory": x.Directory,
		"rules": rules, "keycloak": sso.AdminBase(x.Issuer) != ""}
	if ext != "" {
		v["redirect_uri"] = sso.RedirectURI(ext)
		v["post_logout_uri"] = ext + "/login?logged_out=1"
		v["backchannel_logout_uri"] = ext + "/api/v1/auth/oidc/backchannel-logout"
		v["web_origin"] = ext
	}
	return v
}

// prepareSSOSettings converts "client_secret"/"clear_client_secret" into
// the stored form; the encrypted field cannot be set by a client.
func (a *API) prepareSSOSettings(raw json.RawMessage) (json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	for _, k := range []string{"client_secret_enc", "has_client_secret", "redirect_uri", "post_logout_uri", "backchannel_logout_uri", "web_origin", "keycloak"} {
		delete(m, k)
	}
	var secret string
	var clear bool
	if v, ok := m["client_secret"]; ok {
		json.Unmarshal(v, &secret)
		delete(m, "client_secret")
	}
	if v, ok := m["clear_client_secret"]; ok {
		json.Unmarshal(v, &clear)
		delete(m, "clear_client_secret")
	}
	switch {
	case clear:
		m["client_secret_enc"] = json.RawMessage(`""`)
	case secret != "":
		enc, _ := json.Marshal(sso.EncryptSecret(a.box, secret))
		m["client_secret_enc"] = enc
	}
	return json.Marshal(m)
}

func (a *API) stateCookieName() string {
	if a.cfg.InsecureCookies {
		return "cbm_oidc"
	}
	return "__Host-cbm_oidc"
}

// safeReturn keeps redirects inside the application.
func safeReturn(p string) string {
	if p == "" || len(p) > 500 || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") ||
		strings.HasPrefix(p, "/api/") || strings.ContainsAny(p, "\r\n") {
		return "/"
	}
	return p
}

func ssoErrorCode(err error) string {
	if netguard.IsBlocked(err) {
		return "SSO_TARGET_BLOCKED"
	}
	for _, e := range []error{sso.ErrDisabled, sso.ErrNoExternalURL, sso.ErrProvider, sso.ErrState, sso.ErrToken, sso.ErrStaleAuth, sso.ErrTooManyPending} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return "SSO_FAILED"
}

func (a *API) ssoFail(w http.ResponseWriter, r *http.Request, purpose, code string) {
	if purpose == "stepup" {
		http.Redirect(w, r, "/auth/done?result=error&code="+code, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/login?sso_error="+code, http.StatusSeeOther)
}

// oidcStart redirects the browser to the identity provider.
func (a *API) oidcStart(w http.ResponseWriter, r *http.Request) {
	purpose := r.URL.Query().Get("purpose")
	if purpose != "stepup" {
		purpose = "login"
	}
	if !a.settings.Get().System.Initialized {
		a.ssoFail(w, r, purpose, "SETUP_REQUIRED")
		return
	}
	sessionID := ""
	if purpose == "stepup" {
		r = a.loadSession(r)
		u, sess := currentUser(r), currentSession(r)
		if u == nil || sess == nil || !u.SSO {
			a.ssoFail(w, r, purpose, "UNAUTHENTICATED")
			return
		}
		sessionID = sess.ID
	}
	url, state, err := a.sso.Begin(r.Context(), purpose, safeReturn(r.URL.Query().Get("return")), sessionID)
	if err != nil {
		a.log.Warn("single sign-on cannot start", "error", err)
		a.ssoFail(w, r, purpose, ssoErrorCode(err))
		return
	}
	// The state is bound to this browser; Lax because the provider
	// redirects back with a cross-site top-level navigation.
	http.SetCookie(w, &http.Cookie{Name: a.stateCookieName(), Value: state, Path: "/", HttpOnly: true, Secure: !a.cfg.InsecureCookies,
		SameSite: http.SameSiteLaxMode, MaxAge: 600})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, url, http.StatusSeeOther)
}

var usernameUnsafe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// usernameFor derives a valid local username from the provider claims.
func usernameFor(c sso.Claims) string {
	u := c.Username
	if u == "" && c.Email != "" {
		u = c.Email[:max(strings.IndexByte(c.Email, '@'), 0)]
	}
	u = strings.Trim(usernameUnsafe.ReplaceAllString(u, "-"), "-._")
	if len(u) > 60 {
		u = u[:60]
	}
	for len(u) < 3 {
		u += "x"
	}
	return u
}

func displayNameFor(c sso.Claims, username string) string {
	n := strings.TrimSpace(c.Name)
	if n == "" {
		n = username
	}
	if r := []rune(n); len(r) > 100 {
		n = string(r[:100])
	}
	return n
}

// oidcCallback completes a sign-in or a re-authentication.
func (a *API) oidcCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")
	c, err := r.Cookie(a.stateCookieName())
	http.SetCookie(w, &http.Cookie{Name: a.stateCookieName(), Value: "", Path: "/", HttpOnly: true, Secure: !a.cfg.InsecureCookies,
		SameSite: http.SameSiteLaxMode, MaxAge: -1})
	w.Header().Set("Cache-Control", "no-store")
	purpose := "login"
	if err != nil || state == "" || c.Value != state {
		a.authLog.Write(authlog.Failed, clientIP(r), "", "method", "oidc", "reason", "invalid_state")
		a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{SourceIP: clientIP(r)}, Action: "login", Category: audit.CategorySecurity,
			EntityType: "user", Success: false, Metadata: map[string]any{"method": "oidc", "reason": "state"}})
		a.ssoFail(w, r, purpose, "SSO_STATE")
		return
	}
	if e := q.Get("error"); e != "" {
		res, _ := a.sso.Finish(r.Context(), state, "") // drops the state
		if res != nil {
			purpose = res.Purpose
		}
		code := "SSO_IDP_ERROR"
		if e == "access_denied" {
			code = "SSO_CANCELLED"
		} else {
			a.authLog.Write(authlog.Failed, clientIP(r), "", "method", "oidc", "reason", "provider_error")
		}
		a.ssoFail(w, r, purpose, code)
		return
	}
	res, err := a.sso.Finish(r.Context(), state, q.Get("code"))
	if err != nil {
		a.log.Warn("single sign-on failed", "error", err)
		a.authLog.Write(authlog.Failed, clientIP(r), "", "method", "oidc", "reason", strings.ToLower(ssoErrorCode(err)))
		a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{SourceIP: clientIP(r)}, Action: "login", Category: audit.CategorySecurity,
			EntityType: "user", Success: false, Metadata: map[string]any{"method": "oidc", "reason": ssoErrorCode(err)}})
		a.ssoFail(w, r, purpose, ssoErrorCode(err))
		return
	}
	purpose = res.Purpose
	cfg := a.settings.Get().SSO
	a.sso.RecordSeen(r.Context(), res.Claims)
	role := sso.Evaluate(cfg.Rules, res.Claims)
	if purpose == "stepup" {
		a.oidcStepUp(w, r, res, role)
		return
	}
	u, err := a.users.GetByOIDC(r.Context(), cfg.Issuer, res.Claims.Subject)
	if err != nil && !errors.Is(err, users.ErrNotFound) {
		a.internalError(w, r, err)
		return
	}
	denied := func(reason, code, username string) {
		a.authLog.Write(authlog.Failed, clientIP(r), username, "method", "oidc", "reason", reason)
		a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{Username: username, SourceIP: clientIP(r)}, Action: "login",
			Category: audit.CategorySecurity, EntityType: "user", Success: false,
			Metadata: map[string]any{"method": "oidc", "reason": reason, "subject": res.Claims.Subject}})
		a.ssoFail(w, r, purpose, code)
	}
	if role == "" {
		denied("no_role", "SSO_NO_ACCESS", res.Claims.Username)
		return
	}
	if u == nil {
		if u, err = a.provisionSSOUser(r, res.Claims, role); err != nil {
			if errors.Is(err, users.ErrUsernameTaken) {
				denied("username_taken", "SSO_USERNAME_TAKEN", res.Claims.Username)
				return
			}
			a.internalError(w, r, err)
			return
		}
	}
	if !u.Enabled {
		denied("disabled", "SSO_ACCOUNT_DISABLED", u.Username)
		return
	}
	if err := a.users.SyncFromProvider(r.Context(), u.ID, displayNameFor(res.Claims, u.Username), role); err != nil && !errors.Is(err, users.ErrLastAdmin) {
		a.internalError(w, r, err)
		return
	}
	token, sess, err := a.sessions.Create(r.Context(), u.ID, "oidc", clientIP(r), r.UserAgent(), a.sessionPolicy())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if err := a.sessions.SetOIDC(r.Context(), sess.ID, auth.OIDCState{SID: res.Claims.SessionID, RefreshEnc: a.sso.SealToken(res.Tokens.Refresh),
		IDTokenEnc: a.sso.SealToken(res.Tokens.IDToken)}); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.users.TouchLogin(r.Context(), u.ID)
	a.authLog.Write(authlog.Success, clientIP(r), u.Username, "method", "oidc")
	a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{UserID: u.ID, Username: u.Username, SourceIP: clientIP(r)},
		Action: "login", Category: audit.CategorySecurity, EntityType: "user", EntityID: u.ID, Success: true,
		Metadata: map[string]any{"method": "oidc", "role": role}})
	a.setSessionCookie(w, token, sess)
	http.Redirect(w, r, res.Return, http.StatusSeeOther)
}

// provisionSSOUser creates the account at the first sign-in or links an
// existing local account with the same username (if enabled).
func (a *API) provisionSSOUser(r *http.Request, c sso.Claims, role string) (*users.User, error) {
	cfg := a.settings.Get().SSO
	base := usernameFor(c)
	if existing, err := a.users.GetByUsername(r.Context(), base); err == nil && cfg.LinkByUsername && !existing.SSO {
		if err := a.users.LinkOIDC(r.Context(), existing.ID, cfg.Issuer, c.Subject); err != nil {
			return nil, err
		}
		a.priv.EndForUser(existing.ID)
		a.sessions.DeleteForUser(r.Context(), existing.ID, "")
		a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{UserID: existing.ID, Username: existing.Username, SourceIP: clientIP(r)},
			Action: "user.sso_linked", Category: audit.CategorySecurity, EntityType: "user", EntityID: existing.ID, Success: true,
			Metadata: map[string]any{"subject": c.Subject}})
		return a.users.Get(r.Context(), existing.ID)
	}
	for i := 1; i < 100; i++ {
		name := base
		if i > 1 {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		u := &users.User{ID: ids.New(), Username: name, DisplayName: displayNameFor(c, name), Role: role, Enabled: true,
			Theme: "system", OIDCIssuer: cfg.Issuer, OIDCSubject: c.Subject}
		err := a.users.Create(r.Context(), u)
		if errors.Is(err, users.ErrUsernameTaken) {
			continue
		}
		if err != nil {
			return nil, err
		}
		a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{UserID: u.ID, Username: u.Username, SourceIP: clientIP(r)},
			Action: "user.sso_created", Category: audit.CategorySecurity, EntityType: "user", EntityID: u.ID, Success: true,
			Metadata: map[string]any{"subject": c.Subject, "role": role}})
		return a.users.Get(r.Context(), u.ID)
	}
	return nil, users.ErrUsernameTaken
}

func (a *API) oidcStepUp(w http.ResponseWriter, r *http.Request, res *sso.Result, role string) {
	sess, err := a.sessions.ByID(r.Context(), res.SessionID)
	if err != nil {
		a.ssoFail(w, r, "stepup", "UNAUTHENTICATED")
		return
	}
	u, err := a.users.Get(r.Context(), sess.UserID)
	cfg := a.settings.Get().SSO
	if err != nil || u.OIDCSubject != res.Claims.Subject || u.OIDCIssuer != cfg.Issuer || role == "" || !u.Enabled {
		a.authLog.Write(authlog.Failed, clientIP(r), res.Claims.Username, "method", "oidc", "reason", "wrong_account", "context", "step_up")
		a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{SourceIP: clientIP(r)}, Action: "step_up", Category: audit.CategorySecurity,
			EntityType: "user", EntityID: sess.UserID, Success: false, Metadata: map[string]any{"method": "oidc"}})
		a.ssoFail(w, r, "stepup", "SSO_WRONG_ACCOUNT")
		return
	}
	a.users.SyncFromProvider(r.Context(), u.ID, displayNameFor(res.Claims, u.Username), role)
	a.sessions.MarkStepUp(r.Context(), sess.ID)
	a.sessions.SetOIDC(r.Context(), sess.ID, auth.OIDCState{SID: res.Claims.SessionID, RefreshEnc: a.sso.SealToken(res.Tokens.Refresh),
		IDTokenEnc: a.sso.SealToken(res.Tokens.IDToken)})
	a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{UserID: u.ID, Username: u.Username, SourceIP: clientIP(r)}, Action: "step_up",
		Category: audit.CategorySecurity, EntityType: "user", EntityID: u.ID, Success: true, Metadata: map[string]any{"method": "oidc"}})
	http.Redirect(w, r, "/auth/done?result=ok", http.StatusSeeOther)
}

// oidcBackchannelLogout ends the sessions of a provider session (OpenID
// Connect Back-Channel Logout). It is called by the provider directly.
func (a *API) oidcBackchannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	sid, sub, err := a.sso.VerifyLogout(r.Context(), r.PostForm.Get("logout_token"))
	if err != nil {
		a.log.Warn("back-channel logout rejected", "error", err)
		a.authLog.Write(authlog.BadToken, clientIP(r), "", "reason", "logout_token")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	var userIDs []string
	var ended int64
	if sid != "" {
		userIDs, _ = a.sessions.UsersByOIDCSID(r.Context(), sid)
		ended, _ = a.sessions.DeleteByOIDCSID(r.Context(), sid)
	} else if u, err := a.users.GetByOIDC(r.Context(), a.settings.Get().SSO.Issuer, sub); err == nil {
		userIDs = []string{u.ID}
		ended, _ = a.sessions.DeleteForUser(r.Context(), u.ID, "")
	}
	for _, id := range userIDs {
		a.priv.EndForUser(id)
		a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{UserID: id, SourceIP: clientIP(r)}, Action: "logout",
			Category: audit.CategorySecurity, EntityType: "user", EntityID: id, Success: true,
			Metadata: map[string]any{"method": "oidc_backchannel", "sessions_ended": ended}})
	}
	w.WriteHeader(http.StatusOK)
}

var ssoChecks sync.Map // session ID → *sync.Mutex

// checkSSOSession re-validates a single sign-on session at the provider at
// most every five minutes: the account must still exist and be enabled
// there, the provider session must be active and a rule must still grant a
// role. Name and role follow the provider. If the provider cannot be
// reached the session continues and the check is retried a minute later.
func (a *API) checkSSOSession(ctx context.Context, sess *auth.Session, u *users.User) (*users.User, bool) {
	st, err := a.sessions.GetOIDC(ctx, sess.ID)
	if err != nil {
		return nil, false
	}
	if st.CheckedAt != nil && time.Since(*st.CheckedAt) < SSOCheckInterval {
		return u, true
	}
	mu, _ := ssoChecks.LoadOrStore(sess.ID, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	defer mu.(*sync.Mutex).Unlock()
	defer ssoChecks.Delete(sess.ID)
	if st, err = a.sessions.GetOIDC(ctx, sess.ID); err != nil {
		return nil, false
	}
	if st.CheckedAt != nil && time.Since(*st.CheckedAt) < SSOCheckInterval {
		if u, err = a.users.Get(ctx, u.ID); err != nil || !u.Enabled {
			return nil, false
		}
		return u, true
	}
	end := func(reason string) (*users.User, bool) {
		a.sessions.Delete(ctx, sess.ID)
		a.priv.EndForUser(u.ID)
		a.audit.Record(ctx, audit.Event{Actor: audit.Actor{UserID: u.ID, Username: u.Username}, Action: "session.ended",
			Category: audit.CategorySecurity, EntityType: "user", EntityID: u.ID, Success: true,
			Metadata: map[string]any{"method": "oidc", "reason": reason}})
		return nil, false
	}
	claims, toks, err := a.sso.Refresh(ctx, a.sso.OpenToken(st.RefreshEnc))
	switch {
	case errors.Is(err, sso.ErrRevoked):
		return end("provider_session_ended")
	case errors.Is(err, sso.ErrDisabled):
		return end("sso_disabled")
	case err != nil:
		a.log.Warn("single sign-on session cannot be checked", "error", err)
		a.sessions.SetOIDCCheckedAt(ctx, sess.ID, time.Now().Add(-SSOCheckInterval+time.Minute))
		return u, true
	}
	cfg := a.settings.Get().SSO
	if claims.Subject != u.OIDCSubject || cfg.Issuer != u.OIDCIssuer {
		return end("subject_mismatch")
	}
	role := sso.Evaluate(cfg.Rules, claims)
	if role == "" {
		return end("no_role")
	}
	if role != u.Role {
		a.priv.EndForUser(u.ID)
	}
	if err := a.users.SyncFromProvider(ctx, u.ID, displayNameFor(claims, u.Username), role); err != nil && !errors.Is(err, users.ErrLastAdmin) {
		a.log.Warn("single sign-on account not updated", "error", err)
	}
	sid := claims.SessionID
	if sid == "" {
		sid = st.SID
	}
	a.sessions.SetOIDC(ctx, sess.ID, auth.OIDCState{SID: sid, RefreshEnc: a.sso.SealToken(toks.Refresh), IDTokenEnc: a.sso.SealToken(toks.IDToken)})
	if u, err = a.users.Get(ctx, u.ID); err != nil || !u.Enabled {
		return nil, false
	}
	return u, true
}

// ssoDirectory offers groups and roles for the rule editor: read from the
// provider (if enabled) and seen in sign-ins.
func (a *API) ssoDirectory(w http.ResponseWriter, r *http.Request) {
	cfg := a.settings.Get().SSO
	out := map[string]any{"entries": []sso.Entry{}, "warnings": []string{}, "directory": cfg.Directory}
	entries := []sso.Entry{}
	if cfg.Directory && cfg.Enabled {
		d, err := a.sso.ReadDirectory(r.Context(), r.URL.Query().Get("refresh") == "1")
		if err != nil {
			out["warnings"] = []string{ssoErrorCode(err) + ":" + err.Error()}
		} else {
			entries = append(entries, d.Entries...)
			out["warnings"] = d.Warnings
			if rules, changed := sso.RenameRules(cfg.Rules, d); changed {
				// Renamed or moved groups keep their rules (found by ID).
				if err := a.settings.UpdateSSORules(r.Context(), rules); err == nil {
					a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "settings.updated", Category: audit.CategorySecurity,
						EntityType: "settings", EntityID: "sso", Success: true, Metadata: map[string]any{"changed_fields": []string{"rules"}, "reason": "renamed_at_provider"}})
				}
			}
		}
	}
	seen, _ := a.sso.Seen(r.Context())
	have := map[string]bool{}
	for _, e := range entries {
		have[e.Type+"\x00"+e.Value] = true
	}
	for _, e := range seen {
		if !have[e.Type+"\x00"+e.Value] {
			entries = append(entries, e)
		}
	}
	out["entries"] = entries
	out["rules"] = a.settings.Get().SSO.Rules
	writeJSON(w, http.StatusOK, out)
}

// formSSO reads the submitted (unsaved) settings; an empty client secret
// keeps the stored one.
func (a *API) formSSO(w http.ResponseWriter, r *http.Request) (settings.SSO, bool) {
	cfg := a.settings.Get().SSO
	var raw json.RawMessage
	if !decode(w, r, &raw) {
		return cfg, false
	}
	prepared, err := a.prepareSSOSettings(raw)
	if err == nil {
		err = json.Unmarshal(prepared, &cfg)
	}
	if err != nil {
		writeFieldErrors(w, map[string]string{"body": "invalid settings"})
		return cfg, false
	}
	cfg.Issuer = strings.TrimRight(strings.TrimSpace(cfg.Issuer), "/")
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	return cfg, true
}

// ssoDirectoryForm offers groups and roles for the rule editor based on
// the entered settings: nothing has to be saved first. Rules chosen from
// the directory are returned with the current names (renamed groups).
func (a *API) ssoDirectoryForm(w http.ResponseWriter, r *http.Request) {
	cfg, ok := a.formSSO(w, r)
	if !ok {
		return
	}
	entries, warnings := []sso.Entry{}, []string{}
	rules := cfg.Rules
	if rules == nil {
		rules = []settings.SSORule{}
	}
	if cfg.Directory {
		d, err := a.sso.ReadDirectoryWith(r.Context(), cfg, r.URL.Query().Get("refresh") == "1")
		if err != nil {
			warnings = append(warnings, "PROVIDER:"+err.Error())
		} else {
			entries = append(entries, d.Entries...)
			warnings = append(warnings, d.Warnings...)
			rules, _ = sso.RenameRules(rules, d)
		}
		// Realm roles need view-realm, which is optional: no warning for it.
		logged := []string{}
		for _, w := range warnings {
			if !(strings.HasPrefix(w, "REALM_ROLES:") && strings.Contains(w, "HTTP 403")) {
				logged = append(logged, w)
			}
		}
		if len(logged) > 0 {
			a.log.Warn("single sign-on directory not fully readable", "warnings", strings.Join(logged, "; "))
		}
	}
	seen, _ := a.sso.Seen(r.Context())
	have := map[string]bool{}
	for _, e := range entries {
		have[e.Type+"\x00"+e.Value] = true
	}
	for _, e := range seen {
		if !have[e.Type+"\x00"+e.Value] {
			entries = append(entries, e)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries, "warnings": warnings, "directory": cfg.Directory, "rules": rules})
}

// ssoTest checks the entered (unsaved) settings: discovery and, if
// enabled, reading the directory.
func (a *API) ssoTest(w http.ResponseWriter, r *http.Request) {
	cfg, ok := a.formSSO(w, r)
	if !ok {
		return
	}
	info, err := a.sso.CheckWith(r.Context(), cfg)
	if err != nil {
		writeErrorDetail(w, http.StatusBadGateway, "SSO_TEST_FAILED", err.Error(), map[string]any{"reason": ssoErrorCode(err)})
		return
	}
	out := map[string]any{}
	for k, v := range info {
		out[k] = v
	}
	if cfg.Directory {
		d, err := a.sso.ReadDirectoryWith(r.Context(), cfg, true)
		groups, roles := 0, 0
		warnings := []string{}
		if err != nil {
			warnings = append(warnings, "PROVIDER:"+err.Error())
		} else {
			warnings = append(warnings, d.Warnings...)
			for _, e := range d.Entries {
				if e.Type == "group" {
					groups++
				} else {
					roles++
				}
			}
		}
		out["directory"] = map[string]any{"groups": groups, "roles": roles, "warnings": warnings}
	}
	writeJSON(w, http.StatusOK, out)
}
