package config

import "testing"

func TestNormalizeExternalURL(t *testing.T) {
	ok := map[string]string{"https://Backup.Example.net/": "https://backup.example.net", "http://localhost:8080": "http://localhost:8080"}
	for in, want := range ok {
		if got, err := NormalizeExternalURL(in); err != nil || got != want {
			t.Errorf("%s: %s %v", in, got, err)
		}
	}
	for _, bad := range []string{"ftp://x", "https://", "https://x/path", "https://user:pw@x", "https://x?q=1"} {
		if _, err := NormalizeExternalURL(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestParseCIDRList(t *testing.T) {
	p, err := ParseCIDRList("192.0.2.0/24, 198.51.100.7\n2001:db8::/32")
	if err != nil || len(p) != 3 || p[1].Bits() != 32 {
		t.Fatalf("%v %v", p, err)
	}
	if _, err := ParseCIDRList("10.0.0.0/33"); err == nil {
		t.Fatal("invalid prefix accepted")
	}
}

func TestLoadValidation(t *testing.T) {
	t.Setenv("APP_DATA_DIR", "relative")
	t.Setenv("APP_TIMEZONE", "Nowhere/City")
	t.Setenv("APP_LOG_LEVEL", "loud")
	t.Setenv("APP_TRUSTED_PROXIES", "nope")
	if _, err := Load(); err == nil {
		t.Fatal("invalid configuration accepted")
	}
	t.Setenv("APP_DATA_DIR", "/data")
	t.Setenv("APP_TIMEZONE", "Europe/Berlin")
	t.Setenv("APP_LOG_LEVEL", "info")
	t.Setenv("APP_TRUSTED_PROXIES", "")
	c, err := Load()
	if err != nil || !c.TrustedProxiesSet || len(c.TrustedProxies) != 0 {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestAuthLogFile(t *testing.T) {
	t.Setenv("APP_DATA_DIR", "/data")
	for _, bad := range []string{"logs/auth.log", "/var/log/app/"} {
		t.Setenv("APP_AUTH_LOG_FILE", bad)
		if _, err := Load(); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	t.Setenv("APP_AUTH_LOG_FILE", "")
	if c, err := Load(); err != nil || c.AuthLogFile != "" {
		t.Fatalf("default: %v %q", err, c.AuthLogFile)
	}
	t.Setenv("APP_AUTH_LOG_FILE", "/data/logs/auth.log")
	if c, err := Load(); err != nil || c.AuthLogFile != "/data/logs/auth.log" {
		t.Fatalf("set: %v %q", err, c.AuthLogFile)
	}
}

func TestValidateOutboundAllow(t *testing.T) {
	for _, ok := range [][]string{{}, {"10.0.0.5"}, {"192.168.10.0/24", "fd00::/64"}, {"100.64.1.0/24"}} {
		if err := ValidateOutboundAllow(ok); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	for _, bad := range [][]string{{"203.0.113.5"}, {"0.0.0.0/0"}, {"10.0.0.0/7"}, {"127.0.0.1"}, {"nope"}} {
		if ValidateOutboundAllow(bad) == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	t.Setenv("APP_DATA_DIR", "/data")
	t.Setenv("APP_OUTBOUND_ALLOW", "10.0.0.5, 192.168.1.0/24")
	c, err := Load()
	if err != nil || !c.OutboundAllowSet || len(c.OutboundAllow) != 2 {
		t.Fatalf("env: %v %+v", err, c.OutboundAllow)
	}
	t.Setenv("APP_OUTBOUND_ALLOW", "198.51.100.7")
	if _, err := Load(); err == nil {
		t.Error("public address accepted")
	}
}
