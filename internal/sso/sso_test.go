package sso

import (
	"testing"

	"cloudbackupmanager/internal/settings"
)

func TestEvaluate(t *testing.T) {
	rules := []settings.SSORule{
		{Type: "group", Value: "/Company/IT", Subgroups: true, Role: "administrator"},
		{Type: "group", Value: "/Company/Sales", Role: "viewer"},
		{Type: "role", Value: "backup-operator", Role: "operator"},
		{Type: "realm_role", Value: "auditor", Role: "viewer"},
	}
	cases := []struct {
		c    Claims
		want string
	}{
		{Claims{Groups: []string{"/Company/IT/Admins"}}, "administrator"},
		{Claims{Groups: []string{"/Company/ITX"}}, ""},
		{Claims{Groups: []string{"/Company/Sales/Inside"}}, ""}, // no subgroups for this rule
		{Claims{Groups: []string{"Sales"}}, "viewer"},                   // names without path
		{Claims{Groups: []string{"/Company/Sales"}, Roles: []string{"backup-operator"}}, "operator"},
		{Claims{RealmRoles: []string{"auditor"}}, "viewer"},
		{Claims{Roles: []string{"auditor"}}, ""}, // client role is not the realm role
		{Claims{}, ""},
	}
	for i, c := range cases {
		if got := Evaluate(rules, c.c); got != c.want {
			t.Errorf("case %d: %q, want %q", i, got, c.want)
		}
	}
}

func TestExtract(t *testing.T) {
	id := map[string]any{"sub": "s", "preferred_username": "jane", "given_name": "Jane", "family_name": "Doe", "sid": "x",
		"auth_time": float64(1700000000), "groups": []any{"/A"}}
	at := map[string]any{"realm_access": map[string]any{"roles": []any{"r1"}},
		"resource_access": map[string]any{"cbm": map[string]any{"roles": []any{"admin"}}, "other": map[string]any{"roles": []any{"foreign"}}}}
	ui := map[string]any{"roles": []any{"top"}, "groups": []any{"/B"}}
	c := extract([]map[string]any{id, at, ui}, "cbm")
	if c.Username != "jane" || c.Name != "Jane Doe" || c.SessionID != "x" || c.AuthTime.Unix() != 1700000000 {
		t.Fatalf("basic claims: %+v", c)
	}
	if len(c.Groups) != 2 || len(c.RealmRoles) != 1 || len(c.Roles) != 2 || contains(c.Roles, "foreign") {
		t.Fatalf("groups and roles: %+v", c)
	}
}

func TestAdminBaseAndRename(t *testing.T) {
	if b := AdminBase("https://id.example.org/realms/main"); b != "https://id.example.org/admin/realms/main" {
		t.Fatal(b)
	}
	if AdminBase("https://login.example.com/tenant/v2.0") != "" {
		t.Fatal("non-Keycloak issuer")
	}
	rules := []settings.SSORule{{Type: "group", Value: "/Old/IT", ID: "g1", Role: "administrator"}, {Type: "role", Value: "x", Role: "viewer"}}
	out, changed := RenameRules(rules, &Directory{Entries: []Entry{{Type: "group", Value: "/New/IT", ID: "g1"}}})
	if !changed || out[0].Value != "/New/IT" || rules[0].Value != "/Old/IT" {
		t.Fatalf("rename: %+v", out)
	}
}
