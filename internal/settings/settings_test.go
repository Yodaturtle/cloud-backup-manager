package settings_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"cloudbackupmanager/internal/config"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/testutil"
)

func load(t *testing.T, cfg config.Config) (*settings.Service, func() *settings.Service) {
	t.Helper()
	db := testutil.DB(t)
	if cfg.DefaultTimezone == "" {
		cfg.DefaultTimezone = "UTC"
	}
	s, err := settings.Load(context.Background(), db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	reload := func() *settings.Service {
		s2, err := settings.Load(context.Background(), db, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return s2
	}
	return s, reload
}

func TestDefaults(t *testing.T) {
	s, _ := load(t, config.Config{DefaultTimezone: "Europe/Berlin"})
	a := s.Get()
	if a.General.DefaultRetention != 3 || a.General.DefaultLanguage != "en" || a.General.DefaultTimezone != "Europe/Berlin" {
		t.Fatalf("general defaults: %+v", a.General)
	}
	if a.Authentication.SessionIdleHours != 8 || a.Authentication.SessionAbsoluteDays != 7 || a.Authentication.PasswordMinLength != 12 {
		t.Fatalf("auth defaults: %+v", a.Authentication)
	}
	if a.Security.PrivilegedIdleMinutes != 60 || a.Security.PrivilegedAbsoluteMinutes != 240 {
		t.Fatalf("security defaults: %+v", a.Security)
	}
}

func TestPartialUpdatePersistsAndReportsChanges(t *testing.T) {
	s, reload := load(t, config.Config{})
	changed, err := s.UpdateSection(context.Background(), "general", []byte(`{"default_retention": 7}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(changed, []string{"default_retention"}) {
		t.Fatalf("changed = %v", changed)
	}
	if got := reload().Get().General; got.DefaultRetention != 7 || got.ApplicationName != "Cloud Backup Manager" {
		t.Fatalf("not persisted: %+v", got)
	}
}

func TestValidation(t *testing.T) {
	s, _ := load(t, config.Config{})
	cases := map[string]string{
		"general":        `{"default_timezone": "Mars/Base"}`,
		"authentication": `{"session_idle_hours": 200, "session_absolute_days": 1}`,
		"security":       `{"trusted_proxies": ["not-a-cidr"]}`,
		"storage":        `{"warning_free_percent": 5, "critical_free_percent": 10}`,
		"system":         `{"initialized": false}`,
	}
	for section, body := range cases {
		_, err := s.UpdateSection(context.Background(), section, []byte(body))
		var ve *settings.ValidationError
		if !errors.As(err, &ve) {
			t.Errorf("%s: expected validation error, got %v", section, err)
		}
	}
	if _, err := s.UpdateSection(context.Background(), "general", []byte(`{"unknown": 1}`)); err == nil {
		t.Error("unknown field accepted")
	}
	if s.Get().General.DefaultTimezone != "UTC" {
		t.Error("failed update changed state")
	}
}

func TestEnvironmentOverridesAreLocked(t *testing.T) {
	cfg := config.Config{ExternalURL: "https://backup.example.net", TrustedProxiesSet: true,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	s, _ := load(t, cfg)
	s.UpdateSection(context.Background(), "general", []byte(`{"external_url": "https://other.example.net"}`))
	a := s.Get()
	if a.General.ExternalURL != "https://backup.example.net" {
		t.Fatalf("env override lost: %s", a.General.ExternalURL)
	}
	if !reflect.DeepEqual(a.Security.TrustedProxies, []string{"192.0.2.0/24"}) {
		t.Fatalf("proxies: %v", a.Security.TrustedProxies)
	}
	if !reflect.DeepEqual(s.Locked(), []string{"general.external_url", "security.trusted_proxies"}) {
		t.Fatalf("locked: %v", s.Locked())
	}
}

func TestEmptyListsAreNotNull(t *testing.T) {
	db := testutil.DB(t)
	s, err := settings.Load(context.Background(), db, config.Config{DefaultTimezone: "UTC"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateSection(context.Background(), "security", []byte(`{"trusted_proxies":[],"outbound_allow":[],"privileged_idle_minutes":60,"privileged_absolute_minutes":240}`)); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(s.Get().Security)
	if strings.Contains(string(raw), "null") {
		t.Fatalf("null list in %s", raw)
	}
}
