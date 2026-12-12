package httpapi

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/mail"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/users"
)

// mailView is the mail section for the API: secrets only as flags.
func (a *API) mailView(m settings.Mail) map[string]any {
	ext := strings.TrimRight(a.settings.Get().General.ExternalURL, "/")
	env := mail.Env{}
	if a.mail != nil {
		env = a.mail.Env
	}
	redirect := ""
	if ext != "" {
		redirect = ext + mail.CallbackPath
	}
	return map[string]any{
		"mode": m.Mode, "from_address": m.FromAddress, "from_name": m.FromName, "reply_to_enabled": m.ReplyToEnabled, "reply_to": m.ReplyTo,
		"transport": m.Transport,
		"smtp_host": m.SMTPHost, "smtp_port": m.SMTPPort, "smtp_encryption": m.SMTPEncryption, "smtp_auth": m.SMTPAuth,
		"smtp_username": m.SMTPUsername, "has_smtp_password": m.SMTPPasswordEnc != "" || env.SMTPPassword != "",
		"smtp_password_env": env.SMTPPassword != "", "smtp_password_expires": m.SMTPPasswordExpires,
		"app_tenant": m.AppTenant, "app_client_id": m.AppClientID, "has_app_secret": m.AppSecretEnc != "" || env.AppSecret != "",
		"app_secret_env": env.AppSecret != "", "app_secret_expires": m.AppSecretExpires, "app_object_id": m.AppObjectID,
		"account_type": m.AccountType, "account_client_id": m.AccountClientID,
		"has_account_secret": m.AccountSecretEnc != "" || env.AccountSecret != "", "account_secret_env": env.AccountSecret != "",
		"account_secret_expires": m.AccountSecretExpires, "account_route": m.AccountRoute, "account_smtp_host": m.AccountSMTPHost,
		"account_address": m.AccountAddress, "account_connected": m.AccountRefreshEnc != "", "account_route_linked": m.AccountRouteLinked,
		"account_expired": m.AccountExpired, "verified": m.Verified(), "checked_at": m.CheckedAt, "redirect_uri": redirect,
		"log_retention_days": a.settings.Get().Retention.MailLogDays,
	}
}

// prepareMailSettings converts the API form into the stored form: plain
// secrets ("smtp_password", "app_secret", "account_secret") are encrypted,
// "clear_…" removes them; flags and the connection state set by the module
// cannot be written by a client.
func (a *API) prepareMailSettings(raw json.RawMessage) (json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	for _, k := range append([]string{"has_smtp_password", "smtp_password_env", "has_app_secret", "app_secret_env", "has_account_secret",
		"account_secret_env", "account_connected", "verified", "redirect_uri", "log_retention_days", "smtp_password_enc", "app_secret_enc",
		"account_secret_enc"}, settings.MailConnectionFields...) {
		delete(m, k)
	}
	for _, s := range []struct{ field, enc, ctx string }{{"smtp_password", "smtp_password_enc", mail.PasswordContext},
		{"app_secret", "app_secret_enc", mail.AppSecretContext}, {"account_secret", "account_secret_enc", mail.AccountSecretContext}} {
		var plain string
		var clear bool
		if v, ok := m[s.field]; ok {
			json.Unmarshal(v, &plain)
			delete(m, s.field)
		}
		if v, ok := m["clear_"+s.field]; ok {
			json.Unmarshal(v, &clear)
			delete(m, "clear_"+s.field)
		}
		switch {
		case clear:
			m[s.enc] = json.RawMessage(`""`)
		case plain != "":
			enc, _ := json.Marshal(a.mail.Seal(plain, s.ctx))
			m[s.enc] = enc
		}
	}
	return json.Marshal(m)
}

func (a *API) mailError(w http.ResponseWriter, err error) {
	detail := err.Error()
	var e *mail.Error
	if x, ok := err.(*mail.Error); ok {
		e = x
		detail = e.Detail
	}
	writeErrorDetail(w, http.StatusBadGateway, "MAIL_FAILED", detail, map[string]any{"reason": mail.Code(err)})
}

// mailCheck tests the saved delivery settings without sending a message.
func (a *API) mailCheck(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	err := a.mail.Check(r.Context(), currentUser(r).Username)
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "mail.checked", Category: audit.CategoryConfiguration,
		Success: err == nil, Metadata: map[string]any{"reason": mailReason(err)}})
	if err != nil {
		a.mailError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mail": a.mailView(a.settings.Get().Mail)})
}

func mailReason(err error) string {
	if err == nil {
		return ""
	}
	return mail.Code(err)
}

// mailTest sends a real test message to one address (every mode).
func (a *API) mailTest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		To string `json:"to"`
	}
	if !decode(w, r, &body) {
		return
	}
	to := strings.TrimSpace(body.To)
	if at := strings.LastIndexByte(to, '@'); at < 1 || at > len(to)-4 || strings.ContainsAny(to, " <>,;\r\n\"") || len(to) > 254 {
		writeFieldErrors(w, map[string]string{"to": "invalid e-mail address"})
		return
	}
	subj, text := "Cloud Backup Manager: Testnachricht", "Diese Testnachricht bestätigt, dass der Versand funktioniert.\n"
	if currentUser(r).Language == "en" {
		subj, text = "Cloud Backup Manager: test message", "This test message confirms that sending works.\n"
	}
	if ext := a.settings.Get().General.ExternalURL; ext != "" {
		text += "\n" + strings.TrimRight(ext, "/") + "/\n"
	}
	err := a.mail.SendTest(r.Context(), to, currentUser(r).Username, subj, text)
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "mail.test_sent", Category: audit.CategoryConfiguration,
		Success: err == nil, Metadata: map[string]any{"reason": mailReason(err)}})
	if err != nil {
		a.mailError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) mailLog(w http.ResponseWriter, r *http.Request) {
	list, err := a.mail.List(r.Context(), 1000)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

// mailConnect returns the Microsoft sign-in URL for the saved settings.
func (a *API) mailConnect(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	if !a.requireStepUp(w, r) {
		return
	}
	u, err := a.mail.StartConnect(a.settings.Get().General.ExternalURL, currentSession(r).ID)
	if err != nil {
		a.mailError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": u})
}

func (a *API) mailDisconnect(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	if !a.requireStepUp(w, r) {
		return
	}
	if err := a.mail.Disconnect(r.Context()); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "mail.account_disconnected", Category: audit.CategorySecurity, Success: true})
	writeJSON(w, http.StatusOK, map[string]any{"mail": a.mailView(a.settings.Get().Mail)})
}

// mailCallback completes the Microsoft sign-in in the browser.
func (a *API) mailCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r = a.loadSession(r)
	u, sess := currentUser(r), currentSession(r)
	back := func(q string) { http.Redirect(w, r, "/settings/mail?"+q, http.StatusSeeOther) }
	if u == nil || sess == nil || u.Role != users.RoleAdministrator {
		back("mail_error=UNAUTHENTICATED")
		return
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		back("mail_error=MAIL_CONSENT")
		return
	}
	ctx := r.Context()
	addr, err := a.mail.FinishConnect(ctx, a.settings.Get().General.ExternalURL, sess.ID, q.Get("state"), q.Get("code"))
	a.audit.Record(ctx, audit.Event{Actor: actor(r), Action: "mail.account_connected", Category: audit.CategorySecurity,
		Success: err == nil, Metadata: map[string]any{"reason": mailReason(err)}})
	if err != nil {
		a.log.Warn("mail account not connected", "error", err)
		back("mail_error=" + url.QueryEscape(mail.Code(err)))
		return
	}
	_ = addr
	back("connected=" + url.QueryEscape(time.Now().UTC().Format(time.RFC3339)))
}
