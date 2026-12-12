package sso

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/oauth2"

	"cloudbackupmanager/internal/settings"
)

const testTenant = "11111111-2222-3333-4444-555555555555"

// fakeGraph answers the Graph requests of the directory with a small
// tenant: groups g1 (u1, u2) and g2 (u3), app roles admin (user u1) and
// operator (group g2).
func fakeGraph(t *testing.T) *httptest.Server {
	var srv *httptest.Server
	user := func(id, name string) map[string]any {
		return map[string]any{"@odata.type": "#microsoft.graph.user", "id": id, "displayName": name, "mail": id + "@example.org",
			"userPrincipalName": id + "@example.org", "accountEnabled": true}
	}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			r.ParseForm()
			if r.Form.Get("scope") != "http://"+r.Host+"/.default" && !strings.HasSuffix(r.Form.Get("scope"), "/.default") {
				t.Errorf("token scope %q", r.Form.Get("scope"))
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"access_token":"graph-token","token_type":"Bearer","expires_in":3600}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer graph-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		list := func(v ...any) map[string]any { return map[string]any{"value": v} }
		var out any
		switch p := strings.TrimPrefix(r.URL.Path, "/v1.0"); p {
		case "/groups":
			if r.URL.Query().Get("page") == "2" {
				out = list(map[string]any{"id": "G2", "displayName": "Operators"})
			} else {
				out = map[string]any{"value": []any{map[string]any{"id": "G1", "displayName": "IT"}},
					"@odata.nextLink": srv.URL + "/v1.0/groups?page=2"}
			}
		case "/servicePrincipals":
			if !strings.Contains(r.URL.Query().Get("$filter"), "app-1") {
				t.Errorf("filter %q", r.URL.Query().Get("$filter"))
			}
			out = list(map[string]any{"id": "sp1", "appRoles": []any{
				map[string]any{"id": "R1", "value": "backup-admin", "displayName": "Admin", "isEnabled": true, "allowedMemberTypes": []string{"User"}},
				map[string]any{"id": "R2", "value": "backup-operator", "displayName": "Operator", "isEnabled": true},
				map[string]any{"id": "R3", "value": "old", "isEnabled": false},
			}})
		case "/servicePrincipals/sp1/appRoleAssignedTo":
			out = list(map[string]any{"principalId": "u1", "appRoleId": "R1"}, map[string]any{"principalId": "g2", "appRoleId": "R2"})
		case "/groups/g1/transitiveMembers/microsoft.graph.user":
			out = list(user("u1", "User One"), user("u2", "User Two"))
		case "/groups/g2/transitiveMembers/microsoft.graph.user":
			out = list(user("u3", "User Three"))
		case "/directoryObjects/u1":
			out = user("u1", "User One")
		case "/directoryObjects/g2":
			out = map[string]any{"@odata.type": "#microsoft.graph.group", "id": "g2"}
		case "/users/u1":
			out = user("u1", "User One")
		case "/users/u1/transitiveMemberOf/microsoft.graph.group":
			out = list(map[string]any{"id": "G1"}, map[string]any{"id": "G2"})
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(out)
	}))
	return srv
}

func TestGraphDirectory(t *testing.T) {
	srv := fakeGraph(t)
	defer srv.Close()
	s := &Service{HTTP: srv.Client(), GraphBase: srv.URL + "/v1.0"}
	p := &provider{cfg: settings.SSO{Provider: settings.ProviderEntra, EntraTenant: testTenant, Directory: true},
		oauth: oauth2.Config{ClientID: "app-1", ClientSecret: "x", Endpoint: oauth2.Endpoint{TokenURL: srv.URL + "/token"}}}
	ctx := s.ctx(context.Background())
	g, err := s.graphDirectory(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	d := &Directory{}
	g.entries(ctx, d)
	got := map[string]string{}
	for _, e := range d.Entries {
		got[e.Type+":"+e.Value] = e.Label
	}
	if len(d.Warnings) != 0 || got["group:g1"] != "IT" || got["group:g2"] != "Operators" || len(got) != 4 ||
		!strings.Contains(strings.Join(keysOf(got), ","), "app_role:backup-admin") {
		t.Fatalf("entries %v %v", got, d.Warnings)
	}
	// Members of a group and of an app role (direct user and group).
	people, err := (&DirectorySession{c: g}).Members(ctx, []settings.SSORule{{Type: "group", Value: "g1"}, {Type: "app_role", Value: "backup-operator"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(people) != 3 || people[0].Subject != testTenant+":u1" || people[0].Email != "u1@example.org" || !people[0].EmailVerified {
		t.Fatalf("members %+v", people)
	}
	for _, x := range people {
		if x.Subject == testTenant+":u3" && (len(x.Roles) != 1 || x.Roles[0] != "backup-operator") {
			t.Fatalf("u3 roles %v", x.Roles)
		}
	}
	admins, err := g.members(ctx, settings.SSORule{Type: "app_role", Value: "backup-admin"})
	if err != nil || len(admins) != 1 || admins[0].Subject != testTenant+":u1" {
		t.Fatalf("app role members %+v %v", admins, err)
	}
	// Lookup: all groups (nested) and app roles, also through groups.
	u, err := g.lookup(ctx, testTenant+":u1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(u.Groups, ",") != "g1,g2" || strings.Join(u.Roles, ",") != "backup-admin,backup-operator" {
		t.Fatalf("lookup %+v", u)
	}
	rules := []settings.SSORule{{Type: "app_role", Value: "backup-admin", Role: "administrator"}, {Type: "group", Value: "G2", Role: "viewer"}}
	if Evaluate(rules, u.Claims()) != "administrator" {
		t.Fatal("evaluate")
	}
	if _, err := g.lookup(ctx, testTenant+":gone"); !errors.Is(err, ErrNotInDirectory) {
		t.Fatalf("deleted account: %v", err)
	}
	if _, err := g.lookup(ctx, "99999999-0000-0000-0000-000000000000:u1"); !errors.Is(err, ErrNotInDirectory) {
		t.Fatalf("other tenant: %v", err)
	}
	// Group overage at sign-in is resolved from the directory.
	groups, err := s.entraGroups(ctx, p, testTenant+":u1")
	if err != nil || strings.Join(groups, ",") != "g1,g2" {
		t.Fatalf("overage groups %v %v", groups, err)
	}
}

func keysOf(m map[string]string) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestRenameRulesBindsNames(t *testing.T) {
	d := &Directory{Entries: []Entry{{Type: "group", Value: "/Company/IT", ID: "g-it"}, {Type: "group", Value: "g2", ID: "g2", Label: "Ops"},
		{Type: "role", Value: "dup", ID: "a"}, {Type: "role", Value: "dup", ID: "b"}}}
	rules := []settings.SSORule{{Type: "group", Value: "/company/it"}, {Type: "group", Value: "g2", ID: "g2"}, {Type: "role", Value: "dup"}}
	out, changed := RenameRules(rules, d)
	if !changed || out[0].ID != "g-it" || out[0].Value != "/Company/IT" || out[1].Label != "Ops" || out[2].ID != "" {
		t.Fatalf("rename %+v", out)
	}
}
