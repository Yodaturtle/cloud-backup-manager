package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/users"
)

// settingsGet returns all sections. Non-administrators only receive the
// general section, which the UI needs for display purposes.
func (a *API) settingsGet(w http.ResponseWriter, r *http.Request) { a.settingsGetWith(w, r, nil) }

func (a *API) settingsGetWith(w http.ResponseWriter, r *http.Request, extra map[string]any) {
	s := a.settings.Get()
	if currentUser(r).Role != users.RoleAdministrator {
		writeJSON(w, http.StatusOK, map[string]any{"general": s.General, "locked": a.settings.Locked()})
		return
	}
	out := map[string]any{
		"general": s.General, "authentication": s.Authentication, "security": s.Security,
		"storage": s.Storage, "retention": s.Retention, "system": s.System, "locked": a.settings.Locked(),
		"notifications": notificationView(s.Notifications), "report_mail": s.ReportMail, "mail": a.mailView(s.Mail), "sso": a.ssoView(s.SSO),
	}
	for k, v := range extra {
		out[k] = v
	}
	writeJSON(w, http.StatusOK, out)
}

// settingsUpdate patches one section. Authentication and security changes
// require step-up because they weaken or strengthen protections.
func (a *API) settingsUpdate(w http.ResponseWriter, r *http.Request) {
	section := r.PathValue("section")
	var raw json.RawMessage
	if !decode(w, r, &raw) {
		return
	}
	if section == "notifications" {
		var m map[string]json.RawMessage
		if json.Unmarshal(raw, &m) == nil {
			delete(m, "available_events")
			raw, _ = json.Marshal(m)
		}
	}
	if section == "mail" {
		var err error
		if raw, err = a.prepareMailSettings(raw); err != nil {
			writeFieldErrors(w, map[string]string{"body": "invalid JSON"})
			return
		}
	}
	if section == "sso" {
		var err error
		if raw, err = a.prepareSSOSettings(raw); err != nil {
			writeFieldErrors(w, map[string]string{"body": "invalid JSON"})
			return
		}
		var probe struct {
			Enabled bool `json:"enabled"`
		}
		json.Unmarshal(raw, &probe)
		if probe.Enabled && a.settings.Get().General.ExternalURL == "" {
			writeFieldErrors(w, map[string]string{"enabled": "requires the external URL (general settings)"})
			return
		}
	}
	prevSSO := a.settings.Get().SSO
	if section == "authentication" || section == "security" || section == "notifications" || section == "report_mail" || section == "sso" || section == "retention" || section == "mail" {
		if !a.requireStepUp(w, r) {
			return
		}
	}
	changed, err := a.settings.UpdateSection(r.Context(), section, raw)
	var ve *settings.ValidationError
	if errors.As(err, &ve) {
		if ve.Fields["section"] != "" {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "Unknown settings section.")
			return
		}
		writeFieldErrors(w, ve.Fields)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if len(changed) > 0 {
		category := audit.CategoryConfiguration
		if section == "authentication" || section == "security" || section == "notifications" || section == "report_mail" || section == "sso" || section == "retention" || section == "mail" {
			category = audit.CategorySecurity
		}
		a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "settings.updated", Category: category,
			EntityType: "settings", EntityID: section, Success: true, Metadata: map[string]any{"changed_fields": changed}})
	}
	if section == "security" {
		// Shortened privileged session timeouts apply immediately.
		a.priv.Sweep()
	}
	if section == "sso" {
		a.settingsGetWith(w, r, map[string]any{"sso_activation": a.ssoAfterSave(r, prevSSO)})
		return
	}
	a.settingsGet(w, r)
}

// retentionStatus returns the last cleanup run.
func (a *API) retentionStatus(w http.ResponseWriter, r *http.Request) {
	var next any
	if t := a.sweeper.Next(); !t.IsZero() {
		next = t.UTC()
	}
	writeJSON(w, http.StatusOK, map[string]any{"last": a.sweeper.Last(), "next": next})
}

// retentionRun removes expired data now.
func (a *API) retentionRun(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	if !a.requireStepUp(w, r) {
		return
	}
	res := a.sweeper.Run(r.Context(), time.Now(), actor(r))
	writeJSON(w, http.StatusOK, map[string]any{"last": res})
}
