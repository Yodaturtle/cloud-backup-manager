package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/auth"
	"cloudbackupmanager/internal/ids"
	"cloudbackupmanager/internal/users"
)

func (a *API) writeUserError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, users.ErrNotFound):
		writeError(w, http.StatusNotFound, "NOT_FOUND", "User not found.")
	case errors.Is(err, users.ErrLastAdmin):
		writeError(w, http.StatusConflict, "LAST_ADMIN", "The last enabled administrator cannot be removed, disabled or demoted.")
	case errors.Is(err, users.ErrLastEmergency):
		writeError(w, http.StatusConflict, "EMERGENCY_ADMIN", "The emergency administrator must stay a local, enabled administrator. Make another local administrator the emergency administrator first.")
	case errors.Is(err, users.ErrNotEligible):
		writeError(w, http.StatusConflict, "EMERGENCY_NOT_ELIGIBLE", "Only a local, enabled administrator can be the emergency administrator.")
	case errors.Is(err, users.ErrUsernameTaken):
		writeFieldErrors(w, map[string]string{"username": "already exists"})
	default:
		a.internalError(w, r, err)
	}
}

func (a *API) userList(w http.ResponseWriter, r *http.Request) {
	list, err := a.users.List(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": orEmpty(list)})
}

func (a *API) userGet(w http.ResponseWriter, r *http.Request) {
	u, err := a.users.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		a.writeUserError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, u)
}

// userCreate creates an account with an initial password that must be
// changed at first login.
func (a *API) userCreate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Role        string `json:"role"`
		Password    string `json:"password"`
		Email       string `json:"email"`
	}
	if !decode(w, r, &body) {
		return
	}
	body.Username = strings.TrimSpace(body.Username)
	body.Email = strings.TrimSpace(body.Email)
	fields := map[string]string{}
	if body.Email != "" && !validEmail(body.Email) {
		fields["email"] = "invalid e-mail address"
	}
	if err := users.ValidateUsername(body.Username); err != nil {
		fields["username"] = err.Error()
	}
	if err := users.ValidateDisplayName(body.DisplayName); err != nil {
		fields["display_name"] = err.Error()
	}
	if !users.ValidRole(body.Role) {
		fields["role"] = "must be administrator, operator or viewer"
	}
	if err := auth.CheckPasswordPolicy(body.Password, body.Username, a.settings.Get().Authentication.PasswordMinLength); err != nil {
		fields["password"] = err.Error()
	}
	if len(fields) > 0 {
		writeFieldErrors(w, fields)
		return
	}
	if body.Role == users.RoleAdministrator && !a.requireStepUp(w, r) {
		return
	}
	hash, err := auth.HashPassword(body.Password)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	u := &users.User{ID: ids.New(), Username: body.Username, DisplayName: body.DisplayName, PasswordHash: hash,
		Role: body.Role, Enabled: true, MustChangePassword: true, Email: body.Email}
	if err := a.users.Create(r.Context(), u); err != nil {
		a.writeUserError(w, r, err)
		return
	}
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "user.created", Category: audit.CategorySecurity,
		EntityType: "user", EntityID: u.ID, Success: true, Metadata: map[string]any{"username": u.Username, "role": u.Role}})
	created, err := a.users.Get(r.Context(), u.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

// userUpdate changes display name, role or enabled state. Role and state
// changes require step-up; disabling ends all sessions of the user.
func (a *API) userUpdate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DisplayName *string `json:"display_name"`
		Role        *string `json:"role"`
		Enabled     *bool   `json:"enabled"`
		Email       *string `json:"email"`
		Emergency   *bool   `json:"emergency"`
	}
	if !decode(w, r, &body) {
		return
	}
	u, err := a.users.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		a.writeUserError(w, r, err)
		return
	}
	before := *u
	fields := map[string]string{}
	if u.SSO {
		// Name and role come from the identity provider.
		if body.DisplayName != nil && *body.DisplayName != u.DisplayName {
			fields["display_name"] = "managed by the identity provider"
		}
		if body.Role != nil && *body.Role != u.Role {
			fields["role"] = "managed by the identity provider"
		}
		if body.Email != nil && strings.TrimSpace(*body.Email) != u.Email {
			fields["email"] = "managed by the identity provider"
		}
	}
	if body.Email != nil {
		e := strings.TrimSpace(*body.Email)
		if e != "" && !validEmail(e) {
			fields["email"] = "invalid e-mail address"
		}
		u.Email = e
	}
	if body.DisplayName != nil {
		if err := users.ValidateDisplayName(*body.DisplayName); err != nil {
			fields["display_name"] = err.Error()
		}
		u.DisplayName = *body.DisplayName
	}
	if body.Role != nil {
		if !users.ValidRole(*body.Role) {
			fields["role"] = "must be administrator, operator or viewer"
		}
		u.Role = *body.Role
	}
	if body.Enabled != nil {
		u.Enabled = *body.Enabled
	}
	if len(fields) > 0 {
		writeFieldErrors(w, fields)
		return
	}
	self := u.ID == currentUser(r).ID
	if self && (u.Role != before.Role || !u.Enabled) {
		writeError(w, http.StatusConflict, "SELF_MODIFICATION", "You cannot change your own role or disable yourself.")
		return
	}
	makeEmergency := body.Emergency != nil && *body.Emergency && !u.Emergency
	authChanged := u.Role != before.Role || u.Enabled != before.Enabled || makeEmergency || u.Email != before.Email
	if authChanged && !a.requireStepUp(w, r) {
		return
	}
	if err := a.users.Update(r.Context(), u); err != nil {
		a.writeUserError(w, r, err)
		return
	}
	if makeEmergency {
		if err := a.users.SetEmergency(r.Context(), u.ID); err != nil {
			a.writeUserError(w, r, err)
			return
		}
	}
	meta := map[string]any{"username": u.Username}
	if u.Role != before.Role {
		meta["role_from"], meta["role_to"] = before.Role, u.Role
	}
	if u.Enabled != before.Enabled {
		meta["enabled"] = u.Enabled
	}
	if u.DisplayName != before.DisplayName {
		meta["display_name_changed"] = true
	}
	if u.Email != before.Email {
		meta["email_changed"] = true
	}
	if makeEmergency {
		meta["emergency"] = true
	}
	if !u.Enabled || u.Role != before.Role {
		// Sessions carry no role snapshot, but privileged sessions must not
		// survive a demotion or deactivation.
		a.priv.EndForUser(u.ID)
	}
	if !u.Enabled {
		n, _ := a.sessions.DeleteForUser(r.Context(), u.ID, "")
		meta["sessions_revoked"] = n
	}
	category := audit.CategoryConfiguration
	if authChanged {
		category = audit.CategorySecurity
	}
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "user.updated", Category: category,
		EntityType: "user", EntityID: u.ID, Success: true, Metadata: meta})
	updated, err := a.users.Get(r.Context(), u.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (a *API) userDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == currentUser(r).ID {
		writeError(w, http.StatusConflict, "SELF_MODIFICATION", "You cannot delete your own account.")
		return
	}
	u, err := a.users.Get(r.Context(), id)
	if err != nil {
		a.writeUserError(w, r, err)
		return
	}
	if !a.requireStepUp(w, r) {
		return
	}
	if err := a.users.Delete(r.Context(), id); err != nil {
		a.writeUserError(w, r, err)
		return
	}
	a.priv.EndForUser(id)
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "user.deleted", Category: audit.CategorySecurity,
		EntityType: "user", EntityID: id, Success: true, Metadata: map[string]any{"username": u.Username}})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// userResetPassword sets a temporary password that must be changed at the
// next login and ends all sessions of the user.
func (a *API) userResetPassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"`
	}
	if !decode(w, r, &body) {
		return
	}
	u, err := a.users.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		a.writeUserError(w, r, err)
		return
	}
	if u.ID == currentUser(r).ID {
		writeError(w, http.StatusConflict, "SELF_MODIFICATION", "Use the account page to change your own password.")
		return
	}
	if u.SSO {
		writeError(w, http.StatusConflict, "SSO_MANAGED", "This account signs in through the identity provider.")
		return
	}
	if err := auth.CheckPasswordPolicy(body.Password, u.Username, a.settings.Get().Authentication.PasswordMinLength); err != nil {
		writeFieldErrors(w, map[string]string{"password": err.Error()})
		return
	}
	if !a.requireStepUp(w, r) {
		return
	}
	hash, err := auth.HashPassword(body.Password)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if err := a.users.SetPassword(r.Context(), u.ID, hash, true); err != nil {
		a.writeUserError(w, r, err)
		return
	}
	n, _ := a.sessions.DeleteForUser(r.Context(), u.ID, "")
	a.priv.EndForUser(u.ID)
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "user.password_reset", Category: audit.CategorySecurity,
		EntityType: "user", EntityID: u.ID, Success: true, Metadata: map[string]any{"username": u.Username, "sessions_revoked": n}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sessions_revoked": n})
}

func (a *API) userRevokeSessions(w http.ResponseWriter, r *http.Request) {
	u, err := a.users.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		a.writeUserError(w, r, err)
		return
	}
	keep := ""
	if u.ID == currentUser(r).ID {
		keep = currentSession(r).ID
	}
	n, err := a.sessions.DeleteForUser(r.Context(), u.ID, keep)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if keep == "" {
		a.priv.EndForUser(u.ID)
	}
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "user.sessions_revoked", Category: audit.CategorySecurity,
		EntityType: "user", EntityID: u.ID, Success: true, Metadata: map[string]any{"username": u.Username, "count": n}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sessions_revoked": n})
}

// validEmail is a conservative syntax check for account e-mail addresses.
func validEmail(e string) bool {
	at := strings.LastIndexByte(e, '@')
	return len(e) <= 254 && at > 0 && at < len(e)-3 && strings.Contains(e[at:], ".") && !strings.ContainsAny(e, " \t\r\n<>,;\"")
}
