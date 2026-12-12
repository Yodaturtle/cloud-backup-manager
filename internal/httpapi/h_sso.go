package httpapi

import (
	"cloudbackupmanager/internal/authlog"
	"cloudbackupmanager/internal/netguard"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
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
	ext := a.settings.Get().General.ExternalURL
	rules := x.Rules
	if rules == nil {
		rules = []settings.SSORule{}
	}
	v := map[string]any{"enabled": x.Enabled, "status": x.Status(), "provider": x.Provider, "display_name": x.DisplayName,
		"keycloak_server": x.KeycloakServer, "keycloak_realm": x.KeycloakRealm, "entra_tenant": x.EntraTenant, "issuer": x.Issuer,
		"client_id": x.ClientID, "has_client_secret": x.ClientSecretEnc != "", "client_secret_env": a.sso.EnvSecret != "",
		"client_secret_expires": x.ClientSecretExpires, "auto_redirect": x.AutoRedirect, "provider_logout": x.ProviderLogout,
		"auto_create": x.AutoCreate, "link_by_email": x.LinkByEmail, "directory": x.Directory, "directory_sync": x.DirectorySync,
		"directory_sync_minutes": x.DirectorySyncMinutes, "scopes": x.Scopes, "claim_groups": x.ClaimGroups,
		"claim_username": x.ClaimUsername, "claim_name": x.ClaimName, "claim_email": x.ClaimEmail,
		"clock_skew_seconds": x.ClockSkewSeconds, "max_session_hours": x.MaxSessionHours, "legacy_paths": x.LegacyPaths,
		"checked": x.Checked(), "checked_at": x.CheckedAt, "check_error": x.CheckError, "activation_ready": x.ActivationReady(),
		"client_auth": x.ClientAuthHash == x.ConnectionHash(), "login_tested": x.LoginTestedHash == x.ConnectionHash(),
		"rules": rules, "keycloak": sso.AdminBase(x.Issuer) != ""}
	if p := sso.PathsFor(ext, false); p.Base != "" {
		v["paths"] = p
		if x.LegacyPaths {
			v["legacy"] = sso.PathsFor(ext, true)
		}
	}
	return v
}

// ssoViewOnly are keys of the view that a client cannot set.
var ssoViewOnly = []string{"client_secret_enc", "has_client_secret", "client_secret_env", "status", "issuer_derived", "checked", "activation_ready",
	"client_auth", "login_tested", "paths", "legacy", "keycloak"}

// prepareSSOSettings converts "client_secret"/"clear_client_secret" into
// the stored form; the encrypted field and the check results cannot be set
// by a client.
func (a *API) prepareSSOSettings(raw json.RawMessage) (json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	for _, k := range append(append([]string{}, ssoViewOnly...), settings.SSOResultFields...) {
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

// ssoAfterSave applies "saving is not activating": activating requires a
// successful check (run now if needed) and, without client credentials, a
// successful test sign-in; changed connection data of an active binding
// are checked right after saving. It returns what happened for the UI.
func (a *API) ssoAfterSave(r *http.Request, prev settings.SSO) map[string]any {
	cur := a.settings.Get().SSO
	connChanged := cur.ConnectionHash() != prev.ConnectionHash()
	if !cur.Enabled || (!connChanged && prev.Enabled && cur.ActivationReady()) {
		if connChanged {
			a.sso.ResetDirectory()
		}
		return map[string]any{"result": "saved"}
	}
	res := a.recordSSOCheck(r.Context(), a.sso.Check(r.Context()))
	cur = a.settings.Get().SSO
	activating := !prev.Enabled
	switch {
	case cur.ActivationReady():
		return map[string]any{"result": "active", "check": res}
	case activating:
		a.settings.UpdateSSO(r.Context(), func(x *settings.SSO) { x.Enabled = false })
		reason := "check_failed"
		if res.OK {
			reason = "login_test_required"
		}
		return map[string]any{"result": "not_activated", "reason": reason, "check": res}
	}
	// Active binding with changed connection data that failed the check:
	// the UI asks whether to keep it active or deactivate it.
	return map[string]any{"result": "check_failed", "check": res}
}

// recordSSOCheck stores the result of a connection check for the current
// connection data.
func (a *API) recordSSOCheck(ctx context.Context, res *sso.CheckResult) *sso.CheckResult {
	errText := ""
	if !res.OK {
		for _, it := range res.Items {
			if !it.OK && it.Key == "discovery" {
				errText = it.Detail
			}
		}
		if errText == "" {
			errText = "check failed"
		}
	}
	a.settings.UpdateSSO(ctx, func(x *settings.SSO) {
		if x.ConnectionHash() != res.Hash {
			return
		}
		x.CheckedHash, x.CheckedAt, x.CheckError = res.Hash, time.Now().UTC().Format(time.RFC3339), errText
		if res.ClientAuth {
			x.ClientAuthHash = res.Hash
		} else if x.ClientAuthHash == res.Hash {
			x.ClientAuthHash = ""
		}
	})
	return res
}

// ssoCheck runs "Check connection" for the saved settings.
func (a *API) ssoCheck(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	res := a.recordSSOCheck(r.Context(), a.sso.Check(r.Context()))
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "sso.checked", Category: audit.CategorySecurity, EntityType: "settings",
		EntityID: "sso", Success: res.OK})
	writeJSON(w, http.StatusOK, map[string]any{"check": res, "sso": a.ssoView(a.settings.Get().SSO)})
}

// ssoTestStart returns the address of a test sign-in in a new window; the
// result is bound to the administrator's session.
func (a *API) ssoTestStart(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": sso.LoginPath + "?purpose=test"})
}

// ssoTestResult returns the last test sign-in of this session.
func (a *API) ssoTestResult(w http.ResponseWriter, r *http.Request) {
	res := a.sso.TakeTest(currentSession(r).ID)
	if res == nil {
		writeJSON(w, http.StatusOK, map[string]any{"result": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": res, "sso": a.ssoView(a.settings.Get().SSO)})
}

// ssoSwitchPaths moves from the addresses of versions before 0.23 to the
// current ones (after the operator updated them at the provider).
func (a *API) ssoSwitchPaths(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	if !a.requireStepUp(w, r) {
		return
	}
	if err := a.settings.UpdateSSO(r.Context(), func(x *settings.SSO) { x.LegacyPaths = false }); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.sso.ResetProvider()
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "settings.updated", Category: audit.CategorySecurity, EntityType: "settings",
		EntityID: "sso", Success: true, Metadata: map[string]any{"changed_fields": []string{"legacy_paths"}}})
	writeJSON(w, http.StatusOK, map[string]any{"sso": a.ssoView(a.settings.Get().SSO)})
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
	for _, e := range []error{sso.ErrDisabled, sso.ErrNoExternalURL, sso.ErrProvider, sso.ErrState, sso.ErrToken, sso.ErrStaleAuth, sso.ErrTooManyPending,
		sso.ErrGroupOverage, sso.ErrTenant} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return "SSO_FAILED"
}

func (a *API) ssoFail(w http.ResponseWriter, r *http.Request, purpose, code string) {
	if purpose == "test" {
		if sess := currentSession(a.loadSession(r)); sess != nil {
			a.sso.StoreTest(sess.ID, &sso.TestResult{At: time.Now(), Error: code})
		}
		http.Redirect(w, r, "/auth/done?result=test", http.StatusSeeOther)
		return
	}
	if purpose == "stepup" {
		http.Redirect(w, r, "/auth/done?result=error&code="+code, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/login?sso_error="+code, http.StatusSeeOther)
}

// oidcStart redirects the browser to the identity provider.
func (a *API) oidcStart(w http.ResponseWriter, r *http.Request) {
	purpose := r.URL.Query().Get("purpose")
	if purpose != "stepup" && purpose != "test" {
		purpose = "login"
	}
	if !a.settings.Get().System.Initialized {
		a.ssoFail(w, r, purpose, "SETUP_REQUIRED")
		return
	}
	sessionID := ""
	if purpose == "stepup" || purpose == "test" {
		r = a.loadSession(r)
		u, sess := currentUser(r), currentSession(r)
		if u == nil || sess == nil || (purpose == "stepup" && !u.SSO) || (purpose == "test" && u.Role != users.RoleAdministrator) {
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
	purpose = a.sso.Purpose(state)
	res, err := a.sso.Finish(r.Context(), state, q.Get("code"))
	if err != nil {
		if res != nil {
			purpose = res.Purpose
		}
		a.log.Warn("single sign-on failed", "error", err)
		if purpose != "test" {
			a.authLog.Write(authlog.Failed, clientIP(r), "", "method", "oidc", "reason", strings.ToLower(ssoErrorCode(err)))
			a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{SourceIP: clientIP(r)}, Action: "login", Category: audit.CategorySecurity,
				EntityType: "user", Success: false, Metadata: map[string]any{"method": "oidc", "reason": ssoErrorCode(err)}})
		}
		a.ssoFail(w, r, purpose, ssoErrorCode(err))
		return
	}
	purpose = res.Purpose
	cfg := a.settings.Get().SSO
	a.sso.RecordSeen(r.Context(), res.Claims)
	role := sso.Evaluate(cfg.Rules, res.Claims)
	switch purpose {
	case "stepup":
		a.oidcStepUp(w, r, res, role)
		return
	case "test":
		a.oidcTestResult(w, r, res, role)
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
	u, how, err := a.accountFor(r.Context(), res.Claims, false)
	switch {
	case errors.Is(err, errAmbiguousEmail):
		denied("ambiguous_email", "SSO_NO_ACCESS", res.Claims.Username)
		return
	case err != nil:
		a.internalError(w, r, err)
		return
	case u == nil && !cfg.AutoCreate:
		denied("no_account", "SSO_NO_ACCESS", res.Claims.Username)
		return
	case u == nil:
		if u, err = a.createSSOUser(r, res.Claims, role); err != nil {
			a.internalError(w, r, err)
			return
		}
	case how == "email":
		if err := a.users.LinkOIDC(r.Context(), u.ID, users.ProviderID, res.Claims.Subject); err != nil {
			denied("link_refused", "SSO_NO_ACCESS", u.Username)
			return
		}
		a.priv.EndForUser(u.ID)
		a.sessions.DeleteForUser(r.Context(), u.ID, "")
		a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{UserID: u.ID, Username: u.Username, SourceIP: clientIP(r)},
			Action: "user.sso_linked", Category: audit.CategorySecurity, EntityType: "user", EntityID: u.ID, Success: true,
			Metadata: map[string]any{"subject": res.Claims.Subject, "by": "email"}})
		if u, err = a.users.Get(r.Context(), u.ID); err != nil {
			a.internalError(w, r, err)
			return
		}
	}
	if !u.Enabled {
		denied("disabled", "SSO_ACCOUNT_DISABLED", u.Username)
		return
	}
	if err := a.users.SyncFromProvider(r.Context(), u.ID, displayNameFor(res.Claims, u.Username), emailFor(res.Claims), role); err != nil && !errors.Is(err, users.ErrLastAdmin) {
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

var errAmbiguousEmail = errors.New("several local accounts have this e-mail address")

// accountFor finds the account of a sign-in: the linked account, else
// (with "link by e-mail" and a verified address) exactly one unlinked local
// account with that address. how is "linked", "email" or "" (none).
func (a *API) accountFor(ctx context.Context, c sso.Claims, _ bool) (*users.User, string, error) {
	u, err := a.users.GetByOIDC(ctx, users.ProviderID, c.Subject)
	if err == nil {
		return u, "linked", nil
	}
	if !errors.Is(err, users.ErrNotFound) {
		return nil, "", err
	}
	cfg := a.settings.Get().SSO
	if !cfg.LinkByEmail || !c.EmailVerified || c.Email == "" {
		return nil, "", nil
	}
	cands, err := a.users.LinkCandidatesByEmail(ctx, c.Email)
	if err != nil {
		return nil, "", err
	}
	switch len(cands) {
	case 0:
		return nil, "", nil
	case 1:
		return cands[0], "email", nil
	}
	return nil, "", errAmbiguousEmail
}

func emailFor(c sso.Claims) string {
	if len(c.Email) > 254 || !strings.Contains(c.Email, "@") {
		return ""
	}
	return c.Email
}

// oidcTestResult stores the outcome of a test sign-in: claims (no tokens),
// matching rules, the resulting role and the account that would be used.
func (a *API) oidcTestResult(w http.ResponseWriter, r *http.Request, res *sso.Result, role string) {
	cfg := a.settings.Get().SSO
	tr := &sso.TestResult{At: time.Now(), OK: true, Claims: res.Claims.Raw, Subject: res.Claims.Subject, Groups: res.Claims.Groups,
		Roles: res.Claims.Roles, RealmRoles: res.Claims.RealmRoles, Matched: []settings.SSORule{}, Role: role}
	for _, rule := range cfg.Rules {
		if sso.Evaluate([]settings.SSORule{rule}, res.Claims) != "" {
			tr.Matched = append(tr.Matched, rule)
		}
	}
	for _, k := range []string{"nonce", "at_hash", "c_hash", "sid", "session_state"} {
		delete(tr.Claims, k)
	}
	u, how, err := a.accountFor(r.Context(), res.Claims, true)
	switch {
	case errors.Is(err, errAmbiguousEmail):
		tr.Account = map[string]any{"action": "ambiguous"}
	case u != nil:
		tr.Account = map[string]any{"action": how, "username": u.Username, "display_name": u.DisplayName}
	case role != "" && cfg.AutoCreate:
		tr.Account = map[string]any{"action": "create", "username": usernameFor(res.Claims)}
	default:
		tr.Account = map[string]any{"action": "denied"}
	}
	a.sso.StoreTest(res.SessionID, tr)
	// The test applies to the saved connection data.
	if hash := cfg.ConnectionHash(); true {
		a.settings.UpdateSSO(r.Context(), func(x *settings.SSO) {
			if x.ConnectionHash() == hash {
				x.LoginTestedHash = hash
			}
		})
	}
	a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{SourceIP: clientIP(r)}, Action: "sso.login_tested", Category: audit.CategorySecurity,
		EntityType: "settings", EntityID: "sso", Success: true, Metadata: map[string]any{"subject": res.Claims.Subject, "role": role}})
	http.Redirect(w, r, "/auth/done?result=test", http.StatusSeeOther)
}

// createSSOUser creates the account at the first sign-in. A taken
// username gets a digit appended; the e-mail address stays unchanged.
func (a *API) createSSOUser(r *http.Request, c sso.Claims, role string) (*users.User, error) {
	base := usernameFor(c)
	for i := 1; i < 100; i++ {
		name := base
		if i > 1 {
			name = fmt.Sprintf("%s%d", base, i)
		}
		u := &users.User{ID: ids.New(), Username: name, DisplayName: displayNameFor(c, name), Role: role, Enabled: true,
			Theme: "system", Email: emailFor(c), OIDCSubject: c.Subject}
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
	if err != nil || u.OIDCSubject != res.Claims.Subject || role == "" || !u.Enabled {
		a.authLog.Write(authlog.Failed, clientIP(r), res.Claims.Username, "method", "oidc", "reason", "wrong_account", "context", "step_up")
		a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{SourceIP: clientIP(r)}, Action: "step_up", Category: audit.CategorySecurity,
			EntityType: "user", EntityID: sess.UserID, Success: false, Metadata: map[string]any{"method": "oidc"}})
		a.ssoFail(w, r, "stepup", "SSO_WRONG_ACCOUNT")
		return
	}
	a.users.SyncFromProvider(r.Context(), u.ID, displayNameFor(res.Claims, u.Username), emailFor(res.Claims), role)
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
	} else if u, err := a.users.GetByOIDC(r.Context(), users.ProviderID, sub); err == nil {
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

// oidcFrontchannelLogout ends the sessions of a provider session (OpenID
// Connect Front-Channel Logout): called in an invisible frame of the
// provider with iss and sid, without a session of its own; idempotent.
func (a *API) oidcFrontchannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	iss, sid := r.URL.Query().Get("iss"), r.URL.Query().Get("sid")
	if a.sso.FrontChannelIssuer(iss) && sid != "" && len(sid) <= 500 {
		userIDs, _ := a.sessions.UsersByOIDCSID(r.Context(), sid)
		ended, _ := a.sessions.DeleteByOIDCSID(r.Context(), sid)
		for _, id := range userIDs {
			a.priv.EndForUser(id)
			a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{UserID: id, SourceIP: clientIP(r)}, Action: "logout",
				Category: audit.CategorySecurity, EntityType: "user", EntityID: id, Success: true,
				Metadata: map[string]any{"method": "oidc_frontchannel", "sessions_ended": ended}})
		}
	}
	// The provider shows this page in a frame of its own origin.
	if u, err := url.Parse(a.settings.Get().SSO.Issuer); err == nil && u.Host != "" {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors "+u.Scheme+"://"+u.Host)
		w.Header().Del("X-Frame-Options")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte("<!doctype html><title>Signed out</title>"))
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
	if max := time.Duration(a.settings.Get().SSO.MaxSessionHours) * time.Hour; max > 0 && time.Since(sess.CreatedAt) > max {
		a.sessions.Delete(ctx, sess.ID)
		a.priv.EndForUser(u.ID)
		a.audit.Record(ctx, audit.Event{Actor: audit.Actor{UserID: u.ID, Username: u.Username}, Action: "session.ended",
			Category: audit.CategorySecurity, EntityType: "user", EntityID: u.ID, Success: true,
			Metadata: map[string]any{"method": "oidc", "reason": "max_session_duration"}})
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
	if claims.Subject != u.OIDCSubject {
		return end("subject_mismatch")
	}
	role := sso.Evaluate(cfg.Rules, claims)
	if role == "" {
		return end("no_role")
	}
	if role != u.Role {
		a.priv.EndForUser(u.ID)
	}
	if err := a.users.SyncFromProvider(ctx, u.ID, displayNameFor(claims, u.Username), emailFor(claims), role); err != nil && !errors.Is(err, users.ErrLastAdmin) {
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
	settings.NormalizeSSO(&cfg)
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
