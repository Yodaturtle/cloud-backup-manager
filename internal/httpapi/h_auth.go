package httpapi

import (
	"cloudbackupmanager/internal/authlog"
	"cloudbackupmanager/internal/sso"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/auth"
	"cloudbackupmanager/internal/config"
	"cloudbackupmanager/internal/ids"
	"cloudbackupmanager/internal/users"
	"cloudbackupmanager/internal/version"

	"github.com/go-webauthn/webauthn/webauthn"
)

type sessionView struct {
	Authenticated      bool        `json:"authenticated"`
	Initialized        bool        `json:"initialized"`
	ApplicationName    string      `json:"application_name"`
	DefaultLanguage    string      `json:"default_language"`
	PasskeysAvailable  bool        `json:"passkeys_available"`
	User               *users.User `json:"user,omitempty"`
	CSRFToken          string      `json:"csrf_token,omitempty"`
	StepUpValid        bool        `json:"step_up_valid,omitempty"`
	MustChangePassword bool        `json:"must_change_password,omitempty"`
	SSO                *ssoPublic  `json:"sso,omitempty"`
	// Version is shown on the sign-in page and in the sidebar.
	Version string `json:"version"`
	// MailAlerts are shown to administrators (simulation, expiry).
	MailAlerts []string `json:"mail_alerts,omitempty"`
}

// ssoPublic is what the login page needs to know about single sign-on.
type ssoPublic struct {
	Label        string `json:"label"`
	AutoRedirect bool   `json:"auto_redirect"`
}

func (a *API) buildSessionView(u *users.User, sess *auth.Session) sessionView {
	s := a.settings.Get()
	v := sessionView{Initialized: s.System.Initialized, ApplicationName: s.General.ApplicationName,
		DefaultLanguage: s.General.DefaultLanguage, PasskeysAvailable: s.General.ExternalURL != "", Version: version.Version}
	if s.SSO.Enabled && s.General.ExternalURL != "" {
		v.SSO = &ssoPublic{Label: s.SSO.DisplayName, AutoRedirect: s.SSO.AutoRedirect}
	}
	if u != nil && sess != nil {
		v.Authenticated, v.User, v.CSRFToken = true, u, sess.CSRFToken
		v.StepUpValid, v.MustChangePassword = a.stepUpValid(sess), u.MustChangePassword
		if u.Role == users.RoleAdministrator && a.mail != nil {
			v.MailAlerts = a.mail.Alerts(time.Now())
		}
	}
	return v
}

func (a *API) sessionInfo(w http.ResponseWriter, r *http.Request) {
	r = a.loadSession(r)
	writeJSON(w, http.StatusOK, a.buildSessionView(currentUser(r), currentSession(r)))
}

func (a *API) throttlePolicy() auth.ThrottlePolicy {
	s := a.settings.Get().Authentication
	return auth.ThrottlePolicy{MaxFailures: s.LoginMaxFailures, Window: time.Duration(s.LoginWindowMinutes) * time.Minute}
}

// rateLimited answers 429 and records the rejected attempt.
func (a *API) rateLimited(w http.ResponseWriter, r *http.Request, username string, until time.Time) {
	a.authLog.Write(authlog.Throttled, clientIP(r), username)
	secs := int(time.Until(until).Seconds()) + 1
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeErrorDetail(w, http.StatusTooManyRequests, "RATE_LIMITED", "Too many failed attempts. Please try again later.",
		map[string]any{"retry_after_seconds": secs})
}

func (a *API) requireInitialized(w http.ResponseWriter) bool {
	if !a.settings.Get().System.Initialized {
		writeError(w, http.StatusConflict, "SETUP_REQUIRED", "The application has not been set up yet.")
		return false
	}
	return true
}

// startSession creates a session and sets the cookie.
func (a *API) startSession(w http.ResponseWriter, r *http.Request, u *users.User, method string) bool {
	token, sess, err := a.sessions.Create(r.Context(), u.ID, method, clientIP(r), r.UserAgent(), a.sessionPolicy())
	if err != nil {
		a.internalError(w, r, err)
		return false
	}
	a.users.TouchLogin(r.Context(), u.ID)
	a.authLog.Write(authlog.Success, clientIP(r), u.Username, "method", method)
	a.setSessionCookie(w, token, sess)
	writeJSON(w, http.StatusOK, a.buildSessionView(u, sess))
	return true
}

func (a *API) loginFailed(w http.ResponseWriter, r *http.Request, username, method, reason string) {
	a.authLog.Write(authlog.Failed, clientIP(r), username, "method", method, "reason", reason)
	a.throttle.Fail(r.Context(), clientIP(r), username, a.throttlePolicy())
	a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{Username: username, SourceIP: clientIP(r)},
		Action: "login", Category: audit.CategorySecurity, EntityType: "user", Success: false,
		Metadata: map[string]any{"method": method}})
	writeError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Username or password is incorrect.")
}

func (a *API) loginPassword(w http.ResponseWriter, r *http.Request) {
	if !a.requireInitialized(w) {
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decode(w, r, &body) {
		return
	}
	username := strings.TrimSpace(body.Username)
	if len(username) > 64 {
		username = username[:64]
	}
	ok, until, err := a.throttle.Allowed(r.Context(), clientIP(r), username)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !ok {
		a.rateLimited(w, r, username, until)
		return
	}
	u, err := a.users.GetByUsername(r.Context(), username)
	if err != nil {
		if !errors.Is(err, users.ErrNotFound) {
			a.internalError(w, r, err)
			return
		}
		auth.VerifyDummy(body.Password)
		a.loginFailed(w, r, username, "password", "invalid_credentials")
		return
	}
	if !auth.VerifyPassword(body.Password, u.PasswordHash) || !u.Enabled {
		a.loginFailed(w, r, username, "password", "invalid_credentials")
		return
	}
	a.throttle.Succeed(r.Context(), clientIP(r), username)
	a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{UserID: u.ID, Username: u.Username, SourceIP: clientIP(r)},
		Action: "login", Category: audit.CategorySecurity, EntityType: "user", EntityID: u.ID, Success: true,
		Metadata: map[string]any{"method": "password"}})
	a.startSession(w, r, u, "password")
}

func (a *API) loginRecovery(w http.ResponseWriter, r *http.Request) {
	if !a.requireInitialized(w) {
		return
	}
	var body struct {
		Username string `json:"username"`
		Code     string `json:"code"`
	}
	if !decode(w, r, &body) {
		return
	}
	username := strings.TrimSpace(body.Username)
	if len(username) > 64 {
		username = username[:64]
	}
	ok, until, err := a.throttle.Allowed(r.Context(), clientIP(r), username)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !ok {
		a.rateLimited(w, r, username, until)
		return
	}
	u, err := a.users.GetByUsername(r.Context(), username)
	if err != nil || !u.Enabled {
		a.loginFailed(w, r, username, "recovery_code", "invalid_credentials")
		return
	}
	redeemed, err := a.recovery.Redeem(r.Context(), u.ID, body.Code)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !redeemed {
		a.loginFailed(w, r, username, "recovery_code", "invalid_credentials")
		return
	}
	a.throttle.Succeed(r.Context(), clientIP(r), username)
	// A recovery login means the regular factors are lost: force a new password.
	u.MustChangePassword = true
	if err := a.users.Update(r.Context(), u); err != nil {
		a.internalError(w, r, err)
		return
	}
	remaining, _ := a.recovery.Remaining(r.Context(), u.ID)
	a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{UserID: u.ID, Username: u.Username, SourceIP: clientIP(r)},
		Action: "login", Category: audit.CategorySecurity, EntityType: "user", EntityID: u.ID, Success: true,
		Metadata: map[string]any{"method": "recovery_code", "remaining_codes": remaining}})
	a.startSession(w, r, u, "recovery_code")
}

// relyingParty builds the WebAuthn configuration from current settings.
func (a *API) relyingParty(w http.ResponseWriter) (*webauthn.WebAuthn, bool) {
	s := a.settings.Get().General
	rp, err := auth.RelyingParty(s.ExternalURL, s.ApplicationName)
	if err != nil {
		writeError(w, http.StatusConflict, "PASSKEY_UNAVAILABLE", "Passkeys require a configured external URL.")
		return nil, false
	}
	return rp, true
}

func (a *API) passkeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !a.requireInitialized(w) {
		return
	}
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	ok, until, err := a.throttle.Allowed(r.Context(), clientIP(r), "")
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !ok {
		a.rateLimited(w, r, "", until)
		return
	}
	rp, ok := a.relyingParty(w)
	if !ok {
		return
	}
	id, opts, err := a.passkeys.BeginLogin(rp)
	if errors.Is(err, auth.ErrTooManyCeremonies) {
		a.rateLimited(w, r, "", time.Now().Add(time.Minute))
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ceremony_id": id, "options": opts})
}

type passkeyFinishBody struct {
	CeremonyID string          `json:"ceremony_id"`
	Name       string          `json:"name,omitempty"`
	Credential json.RawMessage `json:"credential"`
}

func (a *API) passkeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	if !a.requireInitialized(w) {
		return
	}
	var body passkeyFinishBody
	if !decode(w, r, &body) {
		return
	}
	rp, ok := a.relyingParty(w)
	if !ok {
		return
	}
	userID, err := a.passkeys.FinishLogin(r.Context(), rp, body.CeremonyID, body.Credential)
	if err != nil {
		if errors.Is(err, auth.ErrCeremony) || errors.Is(err, auth.ErrPasskeyRejected) {
			a.authLog.Write(authlog.Failed, clientIP(r), "", "method", "passkey", "reason", "passkey_rejected")
			a.throttle.Fail(r.Context(), clientIP(r), "", a.throttlePolicy())
			a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{SourceIP: clientIP(r)}, Action: "login",
				Category: audit.CategorySecurity, EntityType: "user", Success: false, Metadata: map[string]any{"method": "passkey"}})
			writeError(w, http.StatusUnauthorized, "PASSKEY_REJECTED", "The passkey could not be verified.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	u, err := a.users.Get(r.Context(), userID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{UserID: u.ID, Username: u.Username, SourceIP: clientIP(r)},
		Action: "login", Category: audit.CategorySecurity, EntityType: "user", EntityID: u.ID, Success: true,
		Metadata: map[string]any{"method": "passkey"}})
	a.startSession(w, r, u, "passkey")
}

func (a *API) logout(w http.ResponseWriter, r *http.Request) {
	u, sess := currentUser(r), currentSession(r)
	// Single sign-on sessions also end at the provider (RP-initiated
	// logout); the browser is sent there afterwards.
	redirect := ""
	if sess.AuthMethod == "oidc" {
		if st, err := a.sessions.GetOIDC(r.Context(), sess.ID); err == nil {
			ext := strings.TrimRight(a.settings.Get().General.ExternalURL, "/")
			cfg := a.settings.Get().SSO
			if cfg.ProviderLogout {
				redirect = a.sso.EndSessionURL(r.Context(), a.sso.OpenToken(st.IDTokenEnc), sso.PathsFor(ext, cfg.LegacyPaths).LoggedOut)
			}
		}
	}
	a.sessions.Delete(r.Context(), sess.ID)
	ended := a.priv.EndForUser(u.ID)
	a.clearSessionCookie(w)
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "logout", Category: audit.CategorySecurity,
		EntityType: "user", EntityID: u.ID, Success: true, Metadata: map[string]any{"privileged_sessions_ended": ended}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "redirect": redirect})
}

func (a *API) stepUpPassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"`
	}
	if !decode(w, r, &body) {
		return
	}
	u, sess := currentUser(r), currentSession(r)
	if u.SSO {
		writeError(w, http.StatusConflict, "SSO_MANAGED", "Confirm your identity at the identity provider.")
		return
	}
	ok, until, err := a.throttle.Allowed(r.Context(), clientIP(r), u.Username)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !ok {
		a.rateLimited(w, r, u.Username, until)
		return
	}
	if !auth.VerifyPassword(body.Password, u.PasswordHash) {
		a.authLog.Write(authlog.Failed, clientIP(r), u.Username, "method", "password", "reason", "invalid_credentials", "context", "step_up")
		a.throttle.Fail(r.Context(), clientIP(r), u.Username, a.throttlePolicy())
		a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "step_up", Category: audit.CategorySecurity,
			EntityType: "user", EntityID: u.ID, Success: false, Metadata: map[string]any{"method": "password"}})
		writeError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "The password is incorrect.")
		return
	}
	a.completeStepUp(w, r, u, sess, "password")
}

func (a *API) completeStepUp(w http.ResponseWriter, r *http.Request, u *users.User, sess *auth.Session, method string) {
	if err := a.sessions.MarkStepUp(r.Context(), sess.ID); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "step_up", Category: audit.CategorySecurity,
		EntityType: "user", EntityID: u.ID, Success: true, Metadata: map[string]any{"method": method}})
	writeJSON(w, http.StatusOK, map[string]bool{"step_up_valid": true})
}

func (a *API) stepUpPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	rp, ok := a.relyingParty(w)
	if !ok {
		return
	}
	id, opts, err := a.passkeys.BeginStepUp(r.Context(), rp, currentUser(r).ID)
	if err != nil {
		writeError(w, http.StatusConflict, "PASSKEY_UNAVAILABLE", "No passkey is registered for this account.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ceremony_id": id, "options": opts})
}

func (a *API) stepUpPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	var body passkeyFinishBody
	if !decode(w, r, &body) {
		return
	}
	rp, ok := a.relyingParty(w)
	if !ok {
		return
	}
	u := currentUser(r)
	if err := a.passkeys.FinishStepUp(r.Context(), rp, u.ID, body.CeremonyID, body.Credential); err != nil {
		if errors.Is(err, auth.ErrCeremony) || errors.Is(err, auth.ErrPasskeyRejected) {
			a.authLog.Write(authlog.Failed, clientIP(r), u.Username, "method", "passkey", "reason", "passkey_rejected", "context", "step_up")
			a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "step_up", Category: audit.CategorySecurity,
				EntityType: "user", EntityID: u.ID, Success: false, Metadata: map[string]any{"method": "passkey"}})
			writeError(w, http.StatusUnauthorized, "PASSKEY_REJECTED", "The passkey could not be verified.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	a.completeStepUp(w, r, u, currentSession(r), "passkey")
}

// setupStatus is public. Before initialization it exposes the information
// the setup wizard needs; afterwards only that setup is complete.
func (a *API) setupStatus(w http.ResponseWriter, r *http.Request) {
	s := a.settings.Get()
	if s.System.Initialized {
		writeJSON(w, http.StatusOK, map[string]any{"initialized": true, "application_name": s.General.ApplicationName, "version": version.Version})
		return
	}
	suggested := ""
	if origin := r.Header.Get("Origin"); origin != "" {
		suggested, _ = config.NormalizeExternalURL(origin)
	}
	if suggested == "" && r.Host != "" {
		suggested, _ = config.NormalizeExternalURL("https://" + r.Host)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"initialized":            false,
		"application_name":       s.General.ApplicationName,
		"version":                version.Version,
		"external_url_locked":    a.cfg.ExternalURL != "",
		"external_url":           a.cfg.ExternalURL,
		"suggested_external_url": suggested,
		"default_timezone":       a.cfg.DefaultTimezone,
		"password_min_length":    s.Authentication.PasswordMinLength,
		"repository":             describeRepository(RepositoryDir(a.cfg.DataDir), s.Storage),
		"encryption": map[string]any{
			"master_key_loaded": a.box != nil,
			"master_key_id":     a.box.KeyID(),
		},
	})
}

func (a *API) setup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username             string `json:"username"`
		DisplayName          string `json:"display_name"`
		Password             string `json:"password"`
		ExternalURL          string `json:"external_url"`
		Timezone             string `json:"timezone"`
		Language             string `json:"language"`
		RepositoryEncryption bool   `json:"repository_encryption"`
	}
	if !decode(w, r, &body) {
		return
	}
	if a.settings.Get().System.Initialized {
		writeError(w, http.StatusConflict, "ALREADY_INITIALIZED", "The application is already set up.")
		return
	}
	fields := map[string]string{}
	body.Username = strings.TrimSpace(body.Username)
	if err := users.ValidateUsername(body.Username); err != nil {
		fields["username"] = err.Error()
	}
	if err := users.ValidateDisplayName(body.DisplayName); err != nil {
		fields["display_name"] = err.Error()
	}
	if err := auth.CheckPasswordPolicy(body.Password, body.Username, a.settings.Get().Authentication.PasswordMinLength); err != nil {
		fields["password"] = err.Error()
	}
	externalURL := a.cfg.ExternalURL
	if externalURL == "" {
		n, err := config.NormalizeExternalURL(body.ExternalURL)
		if err != nil {
			fields["external_url"] = err.Error()
		}
		externalURL = n
	}
	if body.Language != "" && body.Language != "de" && body.Language != "en" {
		fields["language"] = "must be de or en"
	}
	if len(fields) > 0 {
		writeFieldErrors(w, fields)
		return
	}
	hash, err := auth.HashPassword(body.Password)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	defer tx.Rollback()
	// The IMMEDIATE transaction serializes concurrent setup attempts; the
	// user count check inside it is the authoritative setup lock.
	var count int
	if err := tx.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		a.internalError(w, r, err)
		return
	}
	if count > 0 {
		writeError(w, http.StatusConflict, "ALREADY_INITIALIZED", "The application is already set up.")
		return
	}
	u := &users.User{ID: ids.New(), Username: body.Username, DisplayName: body.DisplayName, PasswordHash: hash,
		Role: users.RoleAdministrator, Enabled: true, Theme: "dark", Language: body.Language, Emergency: true}
	if err := users.Insert(r.Context(), tx, u); err != nil {
		a.internalError(w, r, err)
		return
	}
	commitSettings, err := a.settings.ApplyInitialSetup(r.Context(), tx, externalURL, body.Timezone, body.Language, body.RepositoryEncryption)
	if err != nil {
		var ve interface{ Error() string }
		if errors.As(err, &ve) && strings.HasPrefix(err.Error(), "invalid settings") {
			writeFieldErrors(w, map[string]string{"timezone": "unknown IANA time zone"})
			return
		}
		a.internalError(w, r, err)
		return
	}
	codes, err := a.recovery.Regenerate(r.Context(), tx, u.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	token, sess, err := a.sessions.CreateTx(r.Context(), tx, u.ID, "setup", clientIP(r), r.UserAgent(), a.sessionPolicy())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if err := tx.Commit(); err != nil {
		a.internalError(w, r, err)
		return
	}
	commitSettings()
	created, _ := a.users.Get(r.Context(), u.ID)
	a.audit.Record(r.Context(), audit.Event{Actor: audit.Actor{UserID: u.ID, Username: u.Username, SourceIP: clientIP(r)},
		Action: "setup.completed", Category: audit.CategoryConfiguration, EntityType: "user", EntityID: u.ID, Success: true,
		Metadata: map[string]any{"external_url": externalURL, "timezone": body.Timezone}})
	a.authLog.Write(authlog.Success, clientIP(r), u.Username, "method", "setup")
	a.setSessionCookie(w, token, sess)
	writeJSON(w, http.StatusOK, map[string]any{"session": a.buildSessionView(created, sess), "recovery_codes": codes})
}
