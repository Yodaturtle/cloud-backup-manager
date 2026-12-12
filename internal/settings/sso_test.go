package settings

import "testing"

func TestSSOProfilesAndMigration(t *testing.T) {
	x := SSO{Provider: ProviderKeycloak, KeycloakServer: "https://id.example.org/", KeycloakRealm: "main", ClientID: "cbm",
		Scopes: "openid profile", MaxSessionHours: 12, DirectorySyncMinutes: 60, ClockSkewSeconds: 60}
	if f := NormalizeSSO(&x); len(f) != 0 || x.Issuer != "https://id.example.org/realms/main" || x.DisplayName != "Keycloak" {
		t.Fatalf("keycloak: %v %+v", f, x)
	}
	e := SSO{Provider: ProviderEntra, EntraTenant: "common", MaxSessionHours: 12, DirectorySyncMinutes: 60}
	if f := NormalizeSSO(&e); f["entra_tenant"] == "" {
		t.Fatal("common tenant accepted")
	}
	e.EntraTenant = "11111111-2222-3333-4444-555555555555"
	if f := NormalizeSSO(&e); len(f) != 0 || e.Issuer != "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0" {
		t.Fatalf("entra: %v %+v", f, e)
	}
	if f := NormalizeSSO(&SSO{Provider: ProviderGeneric, Issuer: "https://op.example.org", Scopes: "profile", MaxSessionHours: 12,
		DirectorySyncMinutes: 60}); f["scopes"] == "" {
		t.Fatal("scopes without openid accepted")
	}
	legacy := `{"enabled":true,"issuer":"https://id.example.org/realms/main","client_id":"cbm","client_secret_enc":"ab","button_label":"Company",
		"auto_redirect":true,"link_by_username":true,"directory":true,"rules":[{"type":"group","value":"/A","role":"viewer"}]}`
	m := migrateLegacySSO(legacy)
	if m == nil || m.Provider != ProviderKeycloak || m.KeycloakServer != "https://id.example.org" || m.KeycloakRealm != "main" ||
		m.DisplayName != "Company" || !m.LegacyPaths || !m.Enabled || !m.ActivationReady() || !m.ProviderLogout || !m.AutoCreate ||
		m.LinkByEmail || len(m.Rules) != 1 || m.Status() != "active" {
		t.Fatalf("migration: %+v", m)
	}
	if migrateLegacySSO(`{"provider":"generic"}`) != nil {
		t.Fatal("current settings migrated again")
	}
	if g := migrateLegacySSO(`{"issuer":"https://op.example.org"}`); g.Provider != ProviderGeneric || g.Enabled {
		t.Fatalf("generic migration: %+v", g)
	}
}
