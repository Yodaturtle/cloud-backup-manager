package httpapi

import (
	"cloudbackupmanager/internal/authlog"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/auth"
	"cloudbackupmanager/internal/users"
)

var validThemes = map[string]bool{"dark": true, "light": true, "system": true}

func (a *API) accountGet(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	remaining, err := a.recovery.Remaining(r.Context(), u.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	keys, err := a.passkeys.List(r.Context(), u.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "recovery_codes_remaining": remaining,
		"passkeys": keys, "step_up_valid": a.stepUpValid(currentSession(r))})
}

func (a *API) accountUpdate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DisplayName *string `json:"display_name"`
		Theme       *string `json:"theme"`
		Language    *string `json:"language"`
	}
	if !decode(w, r, &body) {
		return
	}
	u := *currentUser(r)
	fields := map[string]string{}
	if body.DisplayName != nil && u.SSO && *body.DisplayName != u.DisplayName {
		fields["display_name"] = "managed by the identity provider"
	} else if body.DisplayName != nil {
		if err := users.ValidateDisplayName(*body.DisplayName); err != nil {
			fields["display_name"] = err.Error()
		}
		u.DisplayName = *body.DisplayName
	}
	if body.Theme != nil {
		if !validThemes[*body.Theme] {
			fields["theme"] = "must be dark, light or system"
		}
		u.Theme = *body.Theme
	}
	if body.Language != nil {
		if *body.Language != "" && *body.Language != "de" && *body.Language != "en" {
			fields["language"] = "must be de, en or empty"
		}
		u.Language = *body.Language
	}
	if len(fields) > 0 {
		writeFieldErrors(w, fields)
		return
	}
	if err := a.users.Update(r.Context(), &u); err != nil {
		a.internalError(w, r, err)
		return
	}
	updated, err := a.users.Get(r.Context(), u.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

// accountPassword changes the own password. The current password is
// required unless a forced change follows a recovery-code login.
func (a *API) accountPassword(w http.ResponseWriter, r *http.Request) {
	if u := currentUser(r); u.SSO {
		writeError(w, http.StatusConflict, "SSO_MANAGED", "This account signs in through the identity provider.")
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if !decode(w, r, &body) {
		return
	}
	u, sess := currentUser(r), currentSession(r)
	forced := u.MustChangePassword && sess.AuthMethod == "recovery_code"
	if !forced {
		ok, until, err := a.throttle.Allowed(r.Context(), clientIP(r), u.Username)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if !ok {
			a.rateLimited(w, r, u.Username, until)
			return
		}
		if !auth.VerifyPassword(body.CurrentPassword, u.PasswordHash) {
			a.authLog.Write(authlog.Failed, clientIP(r), u.Username, "method", "password", "reason", "invalid_credentials", "context", "password_change")
			a.throttle.Fail(r.Context(), clientIP(r), u.Username, a.throttlePolicy())
			a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "account.password_changed",
				Category: audit.CategorySecurity, EntityType: "user", EntityID: u.ID, Success: false,
				Metadata: map[string]any{"reason": "current password incorrect"}})
			writeFieldErrors(w, map[string]string{"current_password": "incorrect"})
			return
		}
	}
	if err := auth.CheckPasswordPolicy(body.NewPassword, u.Username, a.settings.Get().Authentication.PasswordMinLength); err != nil {
		writeFieldErrors(w, map[string]string{"new_password": err.Error()})
		return
	}
	if auth.VerifyPassword(body.NewPassword, u.PasswordHash) {
		writeFieldErrors(w, map[string]string{"new_password": "must differ from the current password"})
		return
	}
	hash, err := auth.HashPassword(body.NewPassword)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if err := a.users.SetPassword(r.Context(), u.ID, hash, false); err != nil {
		a.internalError(w, r, err)
		return
	}
	// All other sessions of the user are ended after a password change.
	revoked, _ := a.sessions.DeleteForUser(r.Context(), u.ID, sess.ID)
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "account.password_changed",
		Category: audit.CategorySecurity, EntityType: "user", EntityID: u.ID, Success: true,
		Metadata: map[string]any{"forced": forced, "other_sessions_revoked": revoked}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "other_sessions_revoked": revoked})
}

func (a *API) passkeyList(w http.ResponseWriter, r *http.Request) {
	keys, err := a.passkeys.List(r.Context(), currentUser(r).ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": keys})
}

// passkeyRegisterBegin requires step-up: adding a login factor is a
// security relevant change.
func (a *API) passkeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if u := currentUser(r); u.SSO {
		writeError(w, http.StatusConflict, "SSO_MANAGED", "This account signs in through the identity provider.")
		return
	}
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	if !a.requireStepUp(w, r) {
		return
	}
	rp, ok := a.relyingParty(w)
	if !ok {
		return
	}
	id, opts, err := a.passkeys.BeginRegistration(r.Context(), rp, currentUser(r).ID)
	if errors.Is(err, auth.ErrTooManyCeremonies) {
		a.rateLimited(w, r, currentUser(r).Username, time.Now().Add(time.Minute))
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ceremony_id": id, "options": opts})
}

func (a *API) passkeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	var body passkeyFinishBody
	if !decode(w, r, &body) {
		return
	}
	rp, ok := a.relyingParty(w)
	if !ok {
		return
	}
	u := currentUser(r)
	info, err := a.passkeys.FinishRegistration(r.Context(), rp, u.ID, body.CeremonyID, body.Name, body.Credential)
	if err != nil {
		if errors.Is(err, auth.ErrCeremony) || errors.Is(err, auth.ErrPasskeyRejected) {
			a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "passkey.registered",
				Category: audit.CategorySecurity, EntityType: "user", EntityID: u.ID, Success: false})
			writeError(w, http.StatusBadRequest, "PASSKEY_REJECTED", "The passkey could not be registered.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "passkey.registered", Category: audit.CategorySecurity,
		EntityType: "passkey", EntityID: info.ID, Success: true, Metadata: map[string]any{"name": info.Name}})
	writeJSON(w, http.StatusCreated, info)
}

func (a *API) passkeyRename(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &body) {
		return
	}
	err := a.passkeys.Rename(r.Context(), currentUser(r).ID, r.PathValue("id"), body.Name)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "Passkey not found.")
		return
	}
	if err != nil {
		writeFieldErrors(w, map[string]string{"name": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) passkeyDelete(w http.ResponseWriter, r *http.Request) {
	if !a.requireStepUp(w, r) {
		return
	}
	name, err := a.passkeys.Delete(r.Context(), currentUser(r).ID, r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "Passkey not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "passkey.deleted", Category: audit.CategorySecurity,
		EntityType: "passkey", EntityID: r.PathValue("id"), Success: true, Metadata: map[string]any{"name": name}})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) recoveryRegenerate(w http.ResponseWriter, r *http.Request) {
	if u := currentUser(r); u.SSO {
		writeError(w, http.StatusConflict, "SSO_MANAGED", "This account signs in through the identity provider.")
		return
	}
	var body json.RawMessage
	if !decode(w, r, &body) {
		return
	}
	if !a.requireStepUp(w, r) {
		return
	}
	u := currentUser(r)
	codes, err := a.recovery.Regenerate(r.Context(), a.db, u.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "recovery_codes.regenerated",
		Category: audit.CategorySecurity, EntityType: "user", EntityID: u.ID, Success: true})
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}
