package httpapi

import (
	"net/http"
	"time"

	"cloudbackupmanager/internal/privacy"
	"cloudbackupmanager/internal/version"
)

// privacyLang is the report language: the requested one, else the
// language of the account.
func (a *API) privacyLang(r *http.Request) string {
	switch l := r.URL.Query().Get("lang"); l {
	case "de", "en":
		return l
	}
	if u := currentUser(r); u != nil && u.Language != "" {
		return u.Language
	}
	return a.settings.Get().General.DefaultLanguage
}

func (a *API) privacyReport(r *http.Request) (privacy.Report, *time.Location, string, error) {
	s := a.settings.Get()
	loc, err := time.LoadLocation(s.General.DefaultTimezone)
	if err != nil {
		loc = time.UTC
	}
	unclassified, err := privacy.Unclassified(r.Context(), a.db)
	if err != nil {
		return privacy.Report{}, nil, "", err
	}
	lang := a.privacyLang(r)
	return privacy.Build(lang, privacy.Live{Settings: s, AuthLogFile: a.cfg.AuthLogFile, Version: version.Version,
		Now: time.Now(), Location: loc, Unclassified: unclassified}), loc, lang, nil
}

// privacyGet returns the privacy report with the labels of its terms.
func (a *API) privacyGet(w http.ResponseWriter, r *http.Request) {
	rep, _, lang, err := a.privacyReport(r)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"report": rep, "labels": privacy.Labels(lang)})
}

// privacyMarkdown exports the privacy report as Markdown.
func (a *API) privacyMarkdown(w http.ResponseWriter, r *http.Request) {
	rep, loc, lang, err := a.privacyReport(r)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	created, _ := time.Parse(time.RFC3339, rep.Created)
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+privacy.FileName(privacy.Product, created.In(loc))+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Write([]byte(privacy.Markdown(rep, lang, loc)))
}
