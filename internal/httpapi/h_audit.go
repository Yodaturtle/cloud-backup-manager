package httpapi

import (
	"net/http"
	"strconv"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/users"
)

// auditFilterForRole restricts non-administrators to non-security events:
// login attempts, source addresses and account changes are administrator
// information.
func auditFilterForRole(role string, limit int) audit.Filter {
	f := audit.Filter{Limit: limit}
	if role != users.RoleAdministrator {
		f.ExcludeCategory = audit.CategorySecurity
	}
	return f
}

func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func (a *API) auditList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	f := auditFilterForRole(currentUser(r).Role, limit)
	f.Category, f.Result, f.EntityType, f.EntityID = q.Get("category"), q.Get("result"), q.Get("entity_type"), q.Get("entity_id")
	f.Search, f.Before = q.Get("q"), q.Get("before")
	if len(f.Search) > 200 {
		f.Search = f.Search[:200]
	}
	switch f.Result {
	case "", "success", "failure":
	default:
		writeFieldErrors(w, map[string]string{"result": "must be success or failure"})
		return
	}
	if f.ExcludeCategory != "" && f.Category == f.ExcludeCategory {
		writeJSON(w, http.StatusOK, map[string]any{"items": []audit.Entry{}, "next_cursor": ""})
		return
	}
	items, next, err := a.audit.List(r.Context(), f)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": orEmpty(items), "next_cursor": next})
}
