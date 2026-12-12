// Package config loads infrastructure configuration from the environment.
//
// Only infrastructure parameters live here (listen address, paths, secret
// file locations). Application behaviour is configured through the UI and
// stored in the settings table. Where an environment variable and a UI
// setting describe the same value (external URL, trusted proxies), the
// environment variable wins and the UI shows the value as locked.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

// Config holds validated infrastructure configuration.
type Config struct {
	ListenAddr        string
	DataDir           string
	ExternalURL       string // optional override of the UI setting
	DefaultTimezone   string
	MasterKeyFile     string
	LogLevel          string
	TrustedProxies    []netip.Prefix // optional override of the UI setting
	TrustedProxiesSet bool
	// InsecureCookies disables the Secure cookie flag. Development only.
	InsecureCookies bool
	// OutboundAllow overrides the allowed private targets of the UI
	// setting (APP_OUTBOUND_ALLOW).
	OutboundAllow    []netip.Prefix
	OutboundAllowSet bool
	// DevAllowLoopback permits loopback targets for single sign-on and
	// mail. Development and tests only.
	DevAllowLoopback bool
	// AuthLogFile is the optional sign-in log for external tools
	// (fail2ban). Empty: no log is written.
	AuthLogFile string
}

// Load reads APP_* variables and validates them. Errors name the offending
// variable so that startup failures are actionable.
func Load() (Config, error) {
	c := Config{
		ListenAddr:       env("APP_LISTEN_ADDR", ":8080"),
		DataDir:          env("APP_DATA_DIR", "/data"),
		ExternalURL:      strings.TrimSpace(os.Getenv("APP_EXTERNAL_URL")),
		DefaultTimezone:  env("APP_TIMEZONE", "UTC"),
		MasterKeyFile:    env("APP_MASTER_KEY_FILE", "/run/secrets/app_master_key"),
		LogLevel:         strings.ToLower(env("APP_LOG_LEVEL", "info")),
		InsecureCookies:  strings.EqualFold(os.Getenv("APP_DEV_INSECURE_COOKIES"), "true"),
		AuthLogFile:      strings.TrimSpace(os.Getenv("APP_AUTH_LOG_FILE")),
		DevAllowLoopback: strings.EqualFold(os.Getenv("APP_DEV_ALLOW_LOOPBACK"), "true"),
	}
	var errs []error
	if !strings.HasPrefix(c.DataDir, "/") {
		errs = append(errs, errors.New("APP_DATA_DIR must be an absolute path"))
	}
	if c.ExternalURL != "" {
		normalized, err := NormalizeExternalURL(c.ExternalURL)
		if err != nil {
			errs = append(errs, fmt.Errorf("APP_EXTERNAL_URL: %w", err))
		}
		c.ExternalURL = normalized
	}
	if c.AuthLogFile != "" && (!strings.HasPrefix(c.AuthLogFile, "/") || strings.HasSuffix(c.AuthLogFile, "/")) {
		errs = append(errs, errors.New("APP_AUTH_LOG_FILE must be an absolute file path"))
	}
	if _, err := time.LoadLocation(c.DefaultTimezone); err != nil {
		errs = append(errs, fmt.Errorf("APP_TIMEZONE: unknown IANA time zone %q", c.DefaultTimezone))
	}
	switch c.LogLevel {
	case "debug", "info", "warning", "error":
	default:
		errs = append(errs, errors.New("APP_LOG_LEVEL must be one of debug, info, warning, error"))
	}
	if raw, ok := os.LookupEnv("APP_TRUSTED_PROXIES"); ok {
		prefixes, err := ParseCIDRList(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("APP_TRUSTED_PROXIES: %w", err))
		}
		c.TrustedProxies = prefixes
		c.TrustedProxiesSet = true
	}
	if raw, ok := os.LookupEnv("APP_OUTBOUND_ALLOW"); ok {
		list := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' })
		if err := ValidateOutboundAllow(list); err != nil {
			errs = append(errs, fmt.Errorf("APP_OUTBOUND_ALLOW: %w", err))
		}
		c.OutboundAllow, _ = ParseCIDRList(strings.Join(list, ","))
		c.OutboundAllowSet = true
	}
	return c, errors.Join(errs...)
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// NormalizeExternalURL validates an absolute http(s) origin and returns it
// without trailing slash. Paths are rejected because they would break
// WebAuthn origin matching and cookie scoping.
func NormalizeExternalURL(u string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(u), "/")
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", errors.New("not a valid URL")
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return "", errors.New("scheme must be https (http only for local testing)")
	}
	if parsed.Hostname() == "" {
		return "", errors.New("host is missing")
	}
	if parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return "", errors.New("must not contain a path, query, fragment or credentials")
	}
	return strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host), nil
}

// ParseCIDRList parses a comma or whitespace separated list of CIDRs or
// single addresses.
func ParseCIDRList(raw string) ([]netip.Prefix, error) {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r'
	})
	out := make([]netip.Prefix, 0, len(fields))
	for _, f := range fields {
		if strings.Contains(f, "/") {
			p, err := netip.ParsePrefix(f)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q", f)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q", f)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// outboundRanges are the private networks an allow list may open.
var outboundRanges = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fc00::/7")}

// ValidateOutboundAllow checks a list of allowed private targets: CIDR
// ranges or single addresses inside the private networks.
func ValidateOutboundAllow(list []string) error {
	prefixes, err := ParseCIDRList(strings.Join(list, ","))
	if err != nil {
		return err
	}
	for _, p := range prefixes {
		inside := false
		for _, r := range outboundRanges {
			if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
				inside = true
			}
		}
		if !inside {
			return fmt.Errorf("%s is not inside a private network", p)
		}
	}
	return nil
}
