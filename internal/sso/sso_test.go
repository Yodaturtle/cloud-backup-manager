package sso

import (
	"errors"
	"strings"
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
		{Claims{Groups: []string{"Sales"}}, "viewer"},           // names without path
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
	cfg := settings.SSO{Provider: settings.ProviderKeycloak, ClientID: "cbm", ClaimGroups: "groups", ClaimUsername: "preferred_username",
		ClaimName: "name", ClaimEmail: "email"}
	c, err := extract([]map[string]any{id, at, ui}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if c.Username != "jane" || c.Name != "Jane Doe" || c.SessionID != "x" || c.AuthTime.Unix() != 1700000000 {
		t.Fatalf("basic claims: %+v", c)
	}
	if len(c.Groups) != 2 || len(c.RealmRoles) != 1 || len(c.Roles) != 2 || contains(c.Roles, "foreign") {
		t.Fatalf("groups and roles: %+v", c)
	}
}

func TestExtractEntraAndGeneric(t *testing.T) {
	tenant := "11111111-2222-3333-4444-555555555555"
	cfg := settings.SSO{Provider: settings.ProviderEntra, EntraTenant: tenant, ClaimGroups: "groups", ClaimUsername: "preferred_username",
		ClaimName: "name", ClaimEmail: "email"}
	m := map[string]any{"sub": "pairwise", "tid": strings.ToUpper(tenant), "oid": "AAAA", "preferred_username": "jane@example.org",
		"groups": []any{"G-1"}, "roles": []any{"Backup.Admin"}, "iat": float64(1700000000)}
	c, err := extract([]map[string]any{m}, cfg)
	if err != nil || c.Subject != tenant+":aaaa" || c.Email != "jane@example.org" || !c.EmailVerified || c.Groups[0] != "g-1" ||
		c.Roles[0] != "Backup.Admin" || c.AuthTime.IsZero() {
		t.Fatalf("entra: %v %+v", err, c)
	}
	if Evaluate([]settings.SSORule{{Type: "group", Value: "G-1", Role: "viewer"}, {Type: "app_role", Value: "Backup.Admin", Role: "operator"}}, c) != "operator" {
		t.Fatal("entra rules")
	}
	other := map[string]any{"tid": "99999999-2222-3333-4444-555555555555", "oid": "b"}
	if _, err := extract([]map[string]any{other}, cfg); !errors.Is(err, ErrTenant) {
		t.Fatalf("foreign tenant: %v", err)
	}
	over := map[string]any{"tid": tenant, "oid": "c", "_claim_names": map[string]any{"groups": "src1"}}
	if c, err := extract([]map[string]any{over}, cfg); err != nil || !c.GroupOverage {
		t.Fatalf("overage: %v %+v", err, c)
	}
	gen := settings.SSO{Provider: settings.ProviderGeneric, ClaimGroups: "custom.groups", ClaimUsername: "user", ClaimName: "name", ClaimEmail: "mail"}
	g := map[string]any{"user": "bob", "mail": "bob@example.org", "email_verified": true, "custom": map[string]any{"groups": []any{"ops"}}}
	c, err = extract([]map[string]any{g}, gen)
	if err != nil || c.Username != "bob" || c.Email != "bob@example.org" || !c.EmailVerified || c.Groups[0] != "ops" || c.Roles[0] != "ops" {
		t.Fatalf("generic: %v %+v", err, c)
	}
}

func TestPaths(t *testing.T) {
	p := PathsFor("https://backup.example.org/", false)
	if p.Callback != "https://backup.example.org/auth/oidc/callback" || p.Frontchannel != "https://backup.example.org/auth/oidc/frontchannel-logout" ||
		p.LoggedOut != "https://backup.example.org/logged-out" || p.LocalLogin != "https://backup.example.org/login?local=1" {
		t.Fatalf("%+v", p)
	}
	if l := PathsFor("https://backup.example.org", true); l.Callback != "https://backup.example.org/api/v1/auth/oidc/callback" {
		t.Fatalf("%+v", l)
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
