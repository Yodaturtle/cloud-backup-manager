package httpapi

import (
	"errors"
	"net/http"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/sso"
)

// directoryError answers a failed directory access.
func (a *API) directoryError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, sso.ErrNoDirectory), errors.Is(err, sso.ErrDisabled):
		writeError(w, http.StatusConflict, "SSO_NO_DIRECTORY", "The directory is not enabled for the active binding.")
	default:
		a.log.Warn("directory not readable", "error", err)
		writeErrorDetail(w, http.StatusBadGateway, "SSO_DIRECTORY", "The directory of the identity provider cannot be read.",
			map[string]any{"reason": ssoErrorCode(err), "detail": err.Error()})
	}
}

// ssoSync compares the linked accounts with the directory now.
func (a *API) ssoSync(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	cfg := a.settings.Get().SSO
	if !cfg.Enabled || !cfg.Directory {
		writeError(w, http.StatusConflict, "SSO_NO_DIRECTORY", "The directory is not enabled for the active binding.")
		return
	}
	res, err := a.identity.Sync(r.Context())
	if err != nil {
		a.directoryError(w, r, err)
		return
	}
	a.audit.Record(r.Context(), audit.Event{Actor: actor(r), Action: "sso.synchronized", Category: audit.CategorySecurity, EntityType: "settings",
		EntityID: "sso", Success: true, Metadata: map[string]any{"checked": res.Checked, "orphaned": res.Orphaned, "restored": res.Restored,
			"updated": res.Updated, "failed": res.Failed}})
	writeJSON(w, http.StatusOK, map[string]any{"result": res})
}

type orphanView struct {
	ID            string     `json:"id"`
	Username      string     `json:"username"`
	DisplayName   string     `json:"display_name"`
	Email         string     `json:"email"`
	Reason        string     `json:"reason"`
	OrphanedSince *time.Time `json:"orphaned_since"`
	LastLoginAt   *time.Time `json:"last_login_at"`
}

// ssoOrphans lists the orphaned accounts; with refresh=1 (directory mode)
// a synchronization runs first.
func (a *API) ssoOrphans(w http.ResponseWriter, r *http.Request) {
	cfg := a.settings.Get().SSO
	out := map[string]any{"directory": cfg.Enabled && cfg.Directory, "auto_delete": cfg.OrphanAutoDelete, "delete_days": cfg.OrphanDeleteDays}
	if r.URL.Query().Get("refresh") == "1" && cfg.Enabled && cfg.Directory {
		if _, err := a.identity.Sync(r.Context()); err != nil {
			out["sync_error"] = ssoErrorCode(err)
		}
	}
	list, err := a.identity.Orphans(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	items := make([]orphanView, 0, len(list))
	for _, u := range list {
		items = append(items, orphanView{ID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Email: u.Email, Reason: u.OrphanReason,
			OrphanedSince: u.OrphanedSince, LastLoginAt: u.LastLoginAt})
	}
	out["items"] = items
	out["last_sync"] = a.identity.LastSync()
	writeJSON(w, http.StatusOK, out)
}

// ssoOrphansDelete deletes selected orphaned accounts.
func (a *API) ssoOrphansDelete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs []string `json:"ids"`
	}
	if !decode(w, r, &body) {
		return
	}
	if len(body.IDs) == 0 || len(body.IDs) > 1000 {
		writeFieldErrors(w, map[string]string{"ids": "select 1 to 1000 accounts"})
		return
	}
	if !a.requireStepUp(w, r) {
		return
	}
	n, err := a.identity.DeleteOrphans(r.Context(), body.IDs, actor(r), "orphaned")
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": n})
}

// precreateRules selects rules of the saved settings by index (all if
// none are given).
func precreateRules(cfg settings.SSO, idx []int) ([]settings.SSORule, bool) {
	if len(idx) == 0 {
		return cfg.Rules, len(cfg.Rules) > 0
	}
	out := []settings.SSORule{}
	seen := map[int]bool{}
	for _, i := range idx {
		if i < 0 || i >= len(cfg.Rules) || seen[i] {
			return nil, false
		}
		seen[i] = true
		out = append(out, cfg.Rules[i])
	}
	return out, true
}

// ssoPrecreatePreview shows the people of the selected rules and what
// pre-creating would do with each.
func (a *API) ssoPrecreatePreview(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Rules []int `json:"rules"`
	}
	if !decode(w, r, &body) {
		return
	}
	rules, ok := precreateRules(a.settings.Get().SSO, body.Rules)
	if !ok {
		writeFieldErrors(w, map[string]string{"rules": "invalid selection"})
		return
	}
	list, err := a.identity.Preview(r.Context(), rules)
	if err != nil {
		a.directoryError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

// ssoPrecreate creates or links the selected accounts.
func (a *API) ssoPrecreate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Rules    []int    `json:"rules"`
		Subjects []string `json:"subjects"`
	}
	if !decode(w, r, &body) {
		return
	}
	rules, ok := precreateRules(a.settings.Get().SSO, body.Rules)
	if !ok {
		writeFieldErrors(w, map[string]string{"rules": "invalid selection"})
		return
	}
	if len(body.Subjects) == 0 || len(body.Subjects) > 5000 {
		writeFieldErrors(w, map[string]string{"subjects": "select at least one account"})
		return
	}
	if !a.requireStepUp(w, r) {
		return
	}
	res, err := a.identity.Precreate(r.Context(), rules, body.Subjects, actor(r))
	if err != nil {
		a.directoryError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
