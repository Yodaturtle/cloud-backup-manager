// Package settings stores validated, non-sensitive application settings.
//
// Settings are grouped into sections, each persisted as one JSON document.
// Secrets must never be stored here.
package settings

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cloudbackupmanager/internal/config"
	"cloudbackupmanager/internal/dbtime"
)

// General contains presentation and job defaults.
type General struct {
	ApplicationName      string `json:"application_name"`
	ExternalURL          string `json:"external_url"`
	DefaultTimezone      string `json:"default_timezone"`
	DefaultLanguage      string `json:"default_language"`
	DefaultRetention     int    `json:"default_retention"`
	DefaultCompression   string `json:"default_compression"`
	DefaultHashing       string `json:"default_hashing"`
	DefaultBandwidthMBps int    `json:"default_bandwidth_mbps"`
	// Concurrency limits of backup runs.
	MaxJobsPerServer int `json:"max_jobs_per_server"`
	MaxJobsGlobal    int `json:"max_jobs_global"`
	// DockerProfileRoot is the optional root of a per-project layout
	// (<root>/configs/<project>, <root>/secrets/<project>, ...). Empty disables it.
	DockerProfileRoot string `json:"docker_profile_root"`
}

// Authentication contains login and session policy.
type Authentication struct {
	PasswordMinLength   int  `json:"password_min_length"`
	SessionIdleHours    int  `json:"session_idle_hours"`
	SessionAbsoluteDays int  `json:"session_absolute_days"`
	StepUpMinutes       int  `json:"step_up_minutes"`
	StepUpForRestore    bool `json:"step_up_for_restore"`
	LoginMaxFailures    int  `json:"login_max_failures"`
	LoginWindowMinutes  int  `json:"login_window_minutes"`
}

// Security contains network trust and privileged session policy.
type Security struct {
	TrustedProxies []string `json:"trusted_proxies"`
	// OutboundAllow lists private networks (CIDR) the application may
	// contact for single sign-on and mail; other private addresses are
	// refused.
	OutboundAllow             []string `json:"outbound_allow"`
	PrivilegedIdleMinutes     int      `json:"privileged_idle_minutes"`
	PrivilegedAbsoluteMinutes int      `json:"privileged_absolute_minutes"`
}

// Storage contains repository thresholds and defaults.
type Storage struct {
	WarningFreePercent          int  `json:"warning_free_percent"`
	CriticalFreePercent         int  `json:"critical_free_percent"`
	RepositoryEncryptionDefault bool `json:"repository_encryption_default"`
	// RestoreTestDays warns when no successful test restore happened for
	// this many days; 0 disables the warning.
	RestoreTestDays int `json:"restore_test_days"`
	// Periodic full verification; 0 disables it.
	VerifyIntervalDays int  `json:"verify_interval_days"`
	VerifyAllPeriodic  bool `json:"verify_all_periodic"`
}

// Retention holds every retention period of the application in one place.
// 0 means "keep permanently". Days unless the name says otherwise.
type Retention struct {
	AuditDays          int `json:"audit_days"`
	RunHistoryDays     int `json:"run_history_days"`
	RestoreHistoryDays int `json:"restore_history_days"`
	NotificationDays   int `json:"notification_days"`
	DeletedPointDays   int `json:"deleted_point_days"`
	DirectoryCacheDays int `json:"directory_cache_days"`
	ApplicationLogDays int `json:"application_log_days"`
	MailLogDays        int `json:"mail_log_days"`
	ReportDays         int `json:"report_days"`
	ExportHours        int `json:"export_hours"`
}

// System contains internal state that is not editable through the generic
// settings endpoint.
type System struct {
	Initialized         bool   `json:"initialized"`
	InitializedAt       string `json:"initialized_at,omitempty"`
	RecoveryConfirmed   bool   `json:"recovery_confirmed"`
	RecoveryConfirmedAt string `json:"recovery_confirmed_at,omitempty"`
	RecoveryConfirmedBy string `json:"recovery_confirmed_by,omitempty"`
}

// All is the complete settings snapshot.
type All struct {
	General        General        `json:"general"`
	Authentication Authentication `json:"authentication"`
	Security       Security       `json:"security"`
	Storage        Storage        `json:"storage"`
	Retention      Retention      `json:"retention"`
	Notifications  Notifications  `json:"notifications"`
	ReportMail     ReportMail     `json:"report_mail"`
	Mail           Mail           `json:"mail"`
	SSO            SSO            `json:"sso"`
	System         System         `json:"system"`
}

// SSO configures sign-in with OpenID Connect through one identity
// provider. Secrets are stored encrypted (…Enc); the API never returns
// them. Connection data are checked before the binding can be active.
type SSO struct {
	// Enabled is the switch "binding active".
	Enabled bool `json:"enabled"`
	// Provider is the profile: keycloak, entra or generic.
	Provider string `json:"provider"`
	// DisplayName is used for "Sign in with …" and locked-field hints.
	DisplayName string `json:"display_name"`
	// Connection per profile; Issuer is derived for keycloak and entra.
	KeycloakServer string `json:"keycloak_server"`
	KeycloakRealm  string `json:"keycloak_realm"`
	EntraTenant    string `json:"entra_tenant"`
	Issuer         string `json:"issuer"`
	// ClientID of the confidential client at the identity provider.
	ClientID            string `json:"client_id"`
	ClientSecretEnc     string `json:"client_secret_enc"`
	ClientSecretExpires string `json:"client_secret_expires"`
	// AutoRedirect sends every request without a session straight to the
	// identity provider; the local sign-in stays at /login?local=1.
	AutoRedirect bool `json:"auto_redirect"`
	// ProviderLogout also ends the session at the identity provider.
	ProviderLogout bool `json:"provider_logout"`
	// AutoCreate creates accounts at the first sign-in (when a rule applies).
	AutoCreate bool `json:"auto_create"`
	// LinkByEmail links an existing local account with the same verified
	// e-mail address at the first sign-in.
	LinkByEmail bool `json:"link_by_email"`
	// OrphanAutoDelete deletes accounts of the identity provider that have
	// been orphaned (deleted there or without a matching rule) for
	// OrphanDeleteDays without interruption.
	OrphanAutoDelete bool `json:"orphan_auto_delete"`
	OrphanDeleteDays int  `json:"orphan_delete_days"`
	// Directory reads groups and roles of the identity provider (read only)
	// for the rule editor and keeps renamed entries assigned by their ID.
	Directory bool `json:"directory"`
	// DirectorySync refreshes the directory catalogue periodically.
	DirectorySync        bool `json:"directory_sync"`
	DirectorySyncMinutes int  `json:"directory_sync_minutes"`
	// Advanced: scopes, claim names (dot paths), clock skew, session length.
	Scopes           string `json:"scopes"`
	ClaimGroups      string `json:"claim_groups"`
	ClaimUsername    string `json:"claim_username"`
	ClaimName        string `json:"claim_name"`
	ClaimEmail       string `json:"claim_email"`
	ClockSkewSeconds int    `json:"clock_skew_seconds"`
	MaxSessionHours  int    `json:"max_session_hours"`
	// LegacyPaths keeps the redirect and logout addresses of versions before
	// 0.23 until the operator updated them at the identity provider.
	LegacyPaths bool `json:"legacy_paths"`
	// Results of "Check connection" and "Test sign-in" (set by the
	// application, never by the form): they apply to ConnectionHash().
	CheckedHash     string `json:"checked_hash"`
	CheckedAt       string `json:"checked_at"`
	CheckError      string `json:"check_error"`
	ClientAuthHash  string `json:"client_auth_hash"`
	LoginTestedHash string `json:"login_tested_hash"`
	// Rules grant application roles; the highest matching role applies,
	// without a match the sign-in is refused.
	Rules []SSORule `json:"rules"`
}

// SSOResultFields are set by the application, never by the form.
var SSOResultFields = []string{"checked_hash", "checked_at", "check_error", "client_auth_hash", "login_tested_hash", "legacy_paths"}

// SSO profiles.
const (
	ProviderKeycloak = "keycloak"
	ProviderEntra    = "entra"
	ProviderGeneric  = "generic"
)

// DefaultSSOScopes are requested when no scopes are configured.
const DefaultSSOScopes = "openid profile email"

// SSOSecretFromEnv is set when the client secret comes from the
// environment; it then takes precedence over the stored one.
var SSOSecretFromEnv bool

// ConnectionHash identifies the connection data; a check applies to them.
func (x SSO) ConnectionHash() string {
	h := sha256.New()
	secret := x.ClientSecretEnc
	if SSOSecretFromEnv {
		secret = "env"
	}
	for _, v := range []string{x.Provider, x.Issuer, x.ClientID, secret, x.Scopes} {
		h.Write([]byte(v))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Configured reports whether the connection data are complete.
func (x SSO) Configured() bool {
	return x.Issuer != "" && x.ClientID != "" && (x.ClientSecretEnc != "" || SSOSecretFromEnv)
}

// Checked reports whether the last connection check of the current data
// succeeded.
func (x SSO) Checked() bool { return x.CheckedHash == x.ConnectionHash() && x.CheckError == "" }

// ActivationReady reports whether the binding may be active: a successful
// check and, when the client could not be verified with client
// credentials, a successful test sign-in.
func (x SSO) ActivationReady() bool {
	h := x.ConnectionHash()
	return x.Checked() && (x.ClientAuthHash == h || x.LoginTestedHash == h)
}

// Status of the binding: not_configured, inactive, active, active_error.
func (x SSO) Status() string {
	switch {
	case !x.Configured() && !x.Enabled:
		return "not_configured"
	case !x.Enabled:
		return "inactive"
	case x.CheckError != "":
		return "active_error"
	}
	return "active"
}

// DefaultSSODisplayName is the provider name for "Sign in with …".
func DefaultSSODisplayName(provider string) string {
	switch provider {
	case ProviderEntra:
		return "Microsoft"
	case ProviderGeneric:
		return "OpenID Connect"
	}
	return "Keycloak"
}

// SSORule grants Role to members of a group or holders of a role.
type SSORule struct {
	// Type: group, role (client role or roles claim), realm_role, app_role.
	Type  string `json:"type"`
	Value string `json:"value"` // group path, object ID or role name
	// ID binds the rule to the directory entry (renames keep the rule).
	ID        string `json:"id,omitempty"`
	Label     string `json:"label,omitempty"` // free label (Entra group IDs)
	Subgroups bool   `json:"subgroups,omitempty"`
	Role      string `json:"role"`
	// Orphaned: the bound entry no longer exists in the directory.
	Orphaned bool `json:"orphaned,omitempty"`
}

// Notifications configures alerts: who receives them and for which
// events. Delivery is configured in the mail section.
// ReportMail sends backup reports by e-mail: after runs and as a periodic
// summary.
type ReportMail struct {
	Recipients []string `json:"recipients"`
	// PerRun: off, problems (warnings, failures), all.
	PerRun string `json:"per_run"`
	// Summary: off, daily, weekly.
	Summary string `json:"summary"`
	// Weekday of the weekly summary: 1 = Monday … 7 = Sunday.
	Weekday int `json:"weekday"`
	// Hour of the summary in the default time zone (0–23).
	Hour int `json:"hour"`
	// Jobs limits the mails to these jobs; empty means all jobs.
	Jobs []string `json:"jobs"`
}

type Notifications struct {
	Enabled      bool            `json:"enabled"`
	Recipients   []string        `json:"recipients"`
	Events       map[string]bool `json:"events"`
	SendRecovery bool            `json:"send_recovery"`
}

// Mail configures the central mail module. Secrets are stored encrypted
// (…Enc); the API never returns them. Expiry dates are optional
// (YYYY-MM-DD) and only used for reminders.
type Mail struct {
	Mode           string `json:"mode"` // off, simulation, live
	FromAddress    string `json:"from_address"`
	FromName       string `json:"from_name"`
	ReplyToEnabled bool   `json:"reply_to_enabled"`
	ReplyTo        string `json:"reply_to"`
	Transport      string `json:"transport"` // smtp, m365_app, ms_account

	SMTPHost            string `json:"smtp_host"`
	SMTPPort            int    `json:"smtp_port"`
	SMTPEncryption      string `json:"smtp_encryption"` // starttls, tls, none
	SMTPAuth            bool   `json:"smtp_auth"`
	SMTPUsername        string `json:"smtp_username"`
	SMTPPasswordEnc     string `json:"smtp_password_enc"`
	SMTPPasswordExpires string `json:"smtp_password_expires"`

	AppTenant        string `json:"app_tenant"`
	AppClientID      string `json:"app_client_id"`
	AppSecretEnc     string `json:"app_secret_enc"`
	AppSecretExpires string `json:"app_secret_expires"`
	AppObjectID      string `json:"app_object_id"`

	AccountType          string `json:"account_type"` // organizations, consumers, common
	AccountClientID      string `json:"account_client_id"`
	AccountSecretEnc     string `json:"account_secret_enc"`
	AccountSecretExpires string `json:"account_secret_expires"`
	AccountRoute         string `json:"account_route"` // graph, smtp
	AccountSMTPHost      string `json:"account_smtp_host"`

	// Connection of "Microsoft account (connected)", set by the sign-in.
	AccountAddress     string `json:"account_address"`
	AccountRefreshEnc  string `json:"account_refresh_enc"`
	AccountRouteLinked string `json:"account_route_linked"`
	AccountRefreshedAt string `json:"account_refreshed_at"`
	AccountExpired     bool   `json:"account_expired"`

	// CheckedHash identifies the delivery configuration that passed
	// "Check connection"; "live" requires that it matches.
	CheckedHash string `json:"checked_hash"`
	CheckedAt   string `json:"checked_at"`
}

// MailConnectionFields are set by the module itself, never by the form.
var MailConnectionFields = []string{"account_address", "account_refresh_enc", "account_route_linked", "account_refreshed_at",
	"account_expired", "checked_hash", "checked_at"}

// DeliveryHash identifies everything that decides how mail is delivered.
func (m Mail) DeliveryHash() string {
	h := sha256.New()
	for _, v := range []string{m.Transport, m.FromAddress, m.SMTPHost, strconv.Itoa(m.SMTPPort), m.SMTPEncryption, strconv.FormatBool(m.SMTPAuth),
		m.SMTPUsername, m.SMTPPasswordEnc, m.AppTenant, m.AppClientID, m.AppSecretEnc, m.AccountType, m.AccountClientID,
		m.AccountSecretEnc, m.AccountRoute, m.AccountSMTPHost, m.AccountAddress, m.AccountRouteLinked} {
		h.Write([]byte(v))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Verified reports whether the current delivery configuration passed the
// connection check.
func (m Mail) Verified() bool { return m.CheckedHash != "" && m.CheckedHash == m.DeliveryHash() }

// NotificationEvents lists the supported events.
var NotificationEvents = []string{"backup_failed", "sla", "host_key_changed", "helper_unsupported", "repository_low_space",
	"verification_failed", "verification_overdue", "restore_failed", "docker_drift"}

// Defaults returns the documented default values.
func Defaults(defaultTimezone string) All {
	return All{
		General: General{
			ApplicationName: "Cloud Backup Manager", DefaultTimezone: defaultTimezone, DefaultLanguage: "en",
			DefaultRetention: 3, DefaultCompression: "balanced", DefaultHashing: "balanced",
			MaxJobsPerServer: 1, MaxJobsGlobal: 2, DockerProfileRoot: "",
		},
		Authentication: Authentication{
			PasswordMinLength: 12, SessionIdleHours: 8, SessionAbsoluteDays: 7, StepUpMinutes: 5,
			StepUpForRestore: true, LoginMaxFailures: 10, LoginWindowMinutes: 15,
		},
		Security: Security{TrustedProxies: []string{}, OutboundAllow: []string{}, PrivilegedIdleMinutes: 60, PrivilegedAbsoluteMinutes: 240},
		Storage: Storage{WarningFreePercent: 15, CriticalFreePercent: 5, RepositoryEncryptionDefault: true,
			VerifyIntervalDays: 30},
		Retention: Retention{ReportDays: 730, AuditDays: 365, RunHistoryDays: 90, RestoreHistoryDays: 90, NotificationDays: 90,
			DeletedPointDays: 90, DirectoryCacheDays: 90, ApplicationLogDays: 90, MailLogDays: 90, ExportHours: 24},
		ReportMail:    ReportMail{Recipients: []string{}, PerRun: "off", Summary: "off", Weekday: 1, Hour: 7, Jobs: []string{}},
		Notifications: Notifications{Recipients: []string{}, Events: defaultEvents(), SendRecovery: true},
		Mail: Mail{Mode: "off", Transport: "smtp", SMTPPort: 587, SMTPEncryption: "starttls", AccountType: "organizations",
			AccountRoute: "graph", AccountSMTPHost: "smtp.office365.com"},
		SSO: defaultSSO(),
	}
}

func defaultSSO() SSO {
	return SSO{Provider: ProviderKeycloak, ProviderLogout: true, AutoCreate: true, DirectorySyncMinutes: 60, OrphanDeleteDays: 30,
		Scopes: DefaultSSOScopes, ClaimGroups: "groups", ClaimUsername: "preferred_username", ClaimName: "name", ClaimEmail: "email",
		ClockSkewSeconds: 60, MaxSessionHours: 12, Rules: []SSORule{}}
}

// migrateLegacySSO converts the single sign-on settings of versions before
// 0.23 (no provider profile). A binding that was active stays active and
// keeps the old redirect and logout addresses until the operator switches.
func migrateLegacySSO(raw string) *SSO {
	var probe map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &probe) != nil {
		return nil
	}
	if _, ok := probe["provider"]; ok {
		return nil
	}
	var old struct {
		Enabled         bool      `json:"enabled"`
		Issuer          string    `json:"issuer"`
		ClientID        string    `json:"client_id"`
		ClientSecretEnc string    `json:"client_secret_enc"`
		ButtonLabel     string    `json:"button_label"`
		AutoRedirect    bool      `json:"auto_redirect"`
		Directory       bool      `json:"directory"`
		Rules           []SSORule `json:"rules"`
	}
	if json.Unmarshal([]byte(raw), &old) != nil {
		return nil
	}
	x := defaultSSO()
	x.Enabled, x.ClientID, x.ClientSecretEnc, x.AutoRedirect, x.Directory = old.Enabled, old.ClientID, old.ClientSecretEnc, old.AutoRedirect, old.Directory
	x.Issuer = strings.TrimRight(old.Issuer, "/")
	if m := keycloakIssuer.FindStringSubmatch(x.Issuer); m != nil {
		x.KeycloakServer, x.KeycloakRealm = m[1], m[2]
	} else if x.Issuer != "" {
		x.Provider = ProviderGeneric
	}
	x.DisplayName = strings.TrimSpace(old.ButtonLabel)
	if old.Rules != nil {
		x.Rules = old.Rules
	}
	x.LegacyPaths = x.Issuer != ""
	if old.Enabled {
		h := x.ConnectionHash()
		x.CheckedHash, x.ClientAuthHash, x.LoginTestedHash = h, h, h
	}
	return &x
}

var keycloakIssuer = regexp.MustCompile(`^(https?://[^?#]+?)/realms/([^/?#]+)$`)

// ValidationError lists invalid fields.
type ValidationError struct{ Fields map[string]string }

func (e *ValidationError) Error() string {
	parts := make([]string, 0, len(e.Fields))
	for k, v := range e.Fields {
		parts = append(parts, k+": "+v)
	}
	return "invalid settings: " + strings.Join(parts, "; ")
}

// Service caches settings in memory and persists changes.
type Service struct {
	db       *sql.DB
	cfg      config.Config
	mu       sync.RWMutex
	current  All
	defaults All
	// retentionStored reports whether the retention section was ever saved.
	retentionStored bool
}

// RetentionStored reports whether the retention periods were saved at
// least once (before that, the defaults apply unconfirmed).
func (s *Service) RetentionStored() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.retentionStored
}

// Load reads all sections, filling missing values with defaults.
func Load(ctx context.Context, db *sql.DB, cfg config.Config) (*Service, error) {
	s := &Service{db: db, cfg: cfg, defaults: Defaults(cfg.DefaultTimezone)}
	cur := Defaults(cfg.DefaultTimezone)
	rows, err := db.QueryContext(ctx, `SELECT key, value_json FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	haveRetention, haveMail := false, false
	var legacyMail *Mail
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		var target any
		switch key {
		case "retention":
			target, haveRetention = &cur.Retention, true
		case "mail":
			target, haveMail = &cur.Mail, true
		case "general":
			target = &cur.General
		case "authentication":
			target = &cur.Authentication
		case "security":
			target = &cur.Security
		case "storage":
			target = &cur.Storage
			// Before the retention section existed, the export lifetime
			// was part of the storage section.
			var legacy struct {
				ExportTTLHours int `json:"export_ttl_hours"`
			}
			if json.Unmarshal([]byte(value), &legacy) == nil && legacy.ExportTTLHours > 0 && !haveRetention {
				cur.Retention.ExportHours = legacy.ExportTTLHours
			}
		case "report_mail":
			target = &cur.ReportMail
		case "notifications":
			target = &cur.Notifications
			// Before the mail module, the delivery settings were part of
			// the notifications section.
			legacyMail = migrateLegacyMail(value)
		case "sso":
			if m := migrateLegacySSO(value); m != nil {
				cur.SSO = *m
				continue
			}
			target = &cur.SSO
		case "system":
			target = &cur.System
		default:
			continue
		}
		if err := json.Unmarshal([]byte(value), target); err != nil {
			return nil, fmt.Errorf("settings section %q is corrupt: %w", key, err)
		}
	}
	if cur.Security.TrustedProxies == nil {
		cur.Security.TrustedProxies = []string{}
	}
	if cur.Security.OutboundAllow == nil {
		cur.Security.OutboundAllow = []string{}
	}
	events := defaultEvents()
	for k, v := range cur.Notifications.Events {
		events[k] = v
	}
	cur.Notifications.Events = events
	if cur.Notifications.Recipients == nil {
		cur.Notifications.Recipients = []string{}
	}
	if cur.ReportMail.Recipients == nil {
		cur.ReportMail.Recipients = []string{}
	}
	if cur.ReportMail.Jobs == nil {
		cur.ReportMail.Jobs = []string{}
	}
	if !haveMail && legacyMail != nil {
		cur.Mail = *legacyMail
	}
	if cur.SSO.Rules == nil {
		cur.SSO.Rules = []SSORule{}
	}
	s.current = cur
	s.retentionStored = haveRetention
	return s, rows.Err()
}

// Get returns the effective settings including environment overrides.
func (s *Service) Get() All {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a := s.current
	a.Security.TrustedProxies = append([]string{}, a.Security.TrustedProxies...)
	a.Security.OutboundAllow = append([]string{}, a.Security.OutboundAllow...)
	if s.cfg.OutboundAllowSet {
		a.Security.OutboundAllow = make([]string, 0, len(s.cfg.OutboundAllow))
		for _, p := range s.cfg.OutboundAllow {
			a.Security.OutboundAllow = append(a.Security.OutboundAllow, p.String())
		}
	}
	if s.cfg.ExternalURL != "" {
		a.General.ExternalURL = s.cfg.ExternalURL
	}
	if s.cfg.TrustedProxiesSet {
		a.Security.TrustedProxies = make([]string, 0, len(s.cfg.TrustedProxies))
		for _, p := range s.cfg.TrustedProxies {
			a.Security.TrustedProxies = append(a.Security.TrustedProxies, p.String())
		}
	}
	return a
}

// Locked lists settings fields that are controlled by environment variables.
func (s *Service) Locked() []string {
	var out []string
	if s.cfg.ExternalURL != "" {
		out = append(out, "general.external_url")
	}
	if s.cfg.TrustedProxiesSet {
		out = append(out, "security.trusted_proxies")
	}
	if s.cfg.OutboundAllowSet {
		out = append(out, "security.outbound_allow")
	}
	return out
}

// UpdateSection validates and stores one editable section. It returns the
// names of changed fields for auditing.
func (s *Service) UpdateSection(ctx context.Context, section string, raw json.RawMessage) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.current
	var before, after any
	var target any
	switch section {
	case "general":
		before, target = next.General, &next.General
	case "authentication":
		before, target = next.Authentication, &next.Authentication
	case "security":
		before, target = next.Security, &next.Security
	case "storage":
		before, target = next.Storage, &next.Storage
	case "retention":
		before, target = next.Retention, &next.Retention
	case "notifications":
		before, target = next.Notifications, &next.Notifications
	case "report_mail":
		before, target = next.ReportMail, &next.ReportMail
	case "mail":
		before, target = next.Mail, &next.Mail
	case "sso":
		before, target = next.SSO, &next.SSO
	default:
		return nil, &ValidationError{Fields: map[string]string{"section": "unknown or not editable"}}
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return nil, &ValidationError{Fields: map[string]string{"body": "invalid JSON or unknown field"}}
	}
	if err := validate(section, &next, s.cfg); err != nil {
		return nil, err
	}
	switch section {
	case "general":
		after = next.General
	case "authentication":
		after = next.Authentication
	case "security":
		after = next.Security
	case "storage":
		after = next.Storage
	case "retention":
		after = next.Retention
	case "notifications":
		after = next.Notifications
	case "report_mail":
		after = next.ReportMail
	case "mail":
		after = next.Mail
	case "sso":
		after = next.SSO
	}
	changed := diffFields(before, after)
	if err := s.persist(ctx, section, after); err != nil {
		return nil, err
	}
	if section == "retention" {
		s.retentionStored = true
	}
	s.current = next
	return changed, nil
}

// UpdateSSO applies fn to the single sign-on settings without validation
// (results of checks, activation state, path switch).
func (s *Service) UpdateSSO(ctx context.Context, fn func(*SSO)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.current.SSO
	fn(&next)
	if err := s.persist(ctx, "sso", next); err != nil {
		return err
	}
	s.current.SSO = next
	return nil
}

// UpdateSSORules replaces the single sign-on rules (renamed groups or
// roles at the provider) without touching the other SSO settings.
func (s *Service) UpdateSSORules(ctx context.Context, rules []SSORule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.current.SSO
	next.Rules = append([]SSORule(nil), rules...)
	if err := s.persist(ctx, "sso", next); err != nil {
		return err
	}
	s.current.SSO = next
	return nil
}

// UpdateSystem mutates the internal system section.
func (s *Service) UpdateSystem(ctx context.Context, fn func(*System)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sys := s.current.System
	fn(&sys)
	if err := s.persist(ctx, "system", sys); err != nil {
		return err
	}
	s.current.System = sys
	return nil
}

// ApplyInitialSetup stores setup values within an existing transaction and
// updates the cache after commit via the returned function.
func (s *Service) ApplyInitialSetup(ctx context.Context, tx *sql.Tx, externalURL, timezone, language string, repoEncryption bool) (func(), error) {
	s.mu.RLock()
	next := s.current
	s.mu.RUnlock()
	if next.System.Initialized {
		return nil, errors.New("already initialized")
	}
	next.General.ExternalURL = externalURL
	next.General.DefaultTimezone = timezone
	if language != "" {
		next.General.DefaultLanguage = language
	}
	next.Storage.RepositoryEncryptionDefault = repoEncryption
	next.System.Initialized = true
	next.System.InitializedAt = dbtime.Now()
	if err := validate("general", &next, s.cfg); err != nil {
		return nil, err
	}
	now := dbtime.Now()
	for key, v := range map[string]any{"general": next.General, "storage": next.Storage, "system": next.System} {
		b, _ := json.Marshal(v)
		if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value_json, updated_at) VALUES (?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`, key, string(b), now); err != nil {
			return nil, err
		}
	}
	return func() {
		s.mu.Lock()
		s.current = next
		s.mu.Unlock()
	}, nil
}

func (s *Service) persist(ctx context.Context, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO settings(key, value_json, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`,
		key, string(b), dbtime.Now())
	return err
}

func validate(section string, a *All, cfg config.Config) error {
	f := map[string]string{}
	rng := func(name string, v, lo, hi int) {
		if v < lo || v > hi {
			f[name] = fmt.Sprintf("must be between %d and %d", lo, hi)
		}
	}
	switch section {
	case "general":
		g := &a.General
		g.ApplicationName = strings.TrimSpace(g.ApplicationName)
		if g.ApplicationName == "" || len(g.ApplicationName) > 80 {
			f["application_name"] = "required, at most 80 characters"
		}
		if g.ExternalURL != "" && cfg.ExternalURL == "" {
			n, err := config.NormalizeExternalURL(g.ExternalURL)
			if err != nil {
				f["external_url"] = err.Error()
			}
			g.ExternalURL = n
		}
		if _, err := time.LoadLocation(g.DefaultTimezone); err != nil || g.DefaultTimezone == "" || g.DefaultTimezone == "Local" {
			f["default_timezone"] = "unknown IANA time zone"
		}
		if g.DefaultLanguage != "de" && g.DefaultLanguage != "en" {
			f["default_language"] = "must be de or en"
		}
		rng("default_retention", g.DefaultRetention, 1, 1000)
		if g.DefaultCompression != "fast" && g.DefaultCompression != "balanced" && g.DefaultCompression != "maximum" {
			f["default_compression"] = "must be fast, balanced or maximum"
		}
		if g.DefaultHashing != "balanced" && g.DefaultHashing != "strict" {
			f["default_hashing"] = "must be balanced or strict"
		}
		rng("default_bandwidth_mbps", g.DefaultBandwidthMBps, 0, 100000)
		rng("max_jobs_per_server", g.MaxJobsPerServer, 1, 4)
		rng("max_jobs_global", g.MaxJobsGlobal, 1, 16)
		if g.DockerProfileRoot != "" && (!strings.HasPrefix(g.DockerProfileRoot, "/") || path.Clean(g.DockerProfileRoot) != g.DockerProfileRoot) {
			f["docker_profile_root"] = "must be empty or an absolute path"
		}
	case "authentication":
		x := a.Authentication
		rng("password_min_length", x.PasswordMinLength, 8, 128)
		rng("session_idle_hours", x.SessionIdleHours, 1, 24*7)
		rng("session_absolute_days", x.SessionAbsoluteDays, 1, 90)
		rng("step_up_minutes", x.StepUpMinutes, 1, 60)
		rng("login_max_failures", x.LoginMaxFailures, 3, 100)
		rng("login_window_minutes", x.LoginWindowMinutes, 1, 1440)
		if x.SessionIdleHours > x.SessionAbsoluteDays*24 {
			f["session_idle_hours"] = "must not exceed the absolute timeout"
		}
	case "security":
		x := &a.Security
		if x.TrustedProxies == nil {
			x.TrustedProxies = []string{}
		}
		if _, err := config.ParseCIDRList(strings.Join(x.TrustedProxies, ",")); err != nil {
			f["trusted_proxies"] = err.Error()
		}
		if x.OutboundAllow == nil {
			x.OutboundAllow = []string{}
		}
		if err := config.ValidateOutboundAllow(x.OutboundAllow); err != nil {
			f["outbound_allow"] = err.Error()
		}
		rng("privileged_idle_minutes", x.PrivilegedIdleMinutes, 5, 240)
		rng("privileged_absolute_minutes", x.PrivilegedAbsoluteMinutes, 15, 24*60)
		if x.PrivilegedIdleMinutes > x.PrivilegedAbsoluteMinutes {
			f["privileged_idle_minutes"] = "must not exceed the absolute timeout"
		}
	case "storage":
		x := a.Storage
		rng("warning_free_percent", x.WarningFreePercent, 1, 90)
		rng("critical_free_percent", x.CriticalFreePercent, 1, 90)
		rng("verify_interval_days", x.VerifyIntervalDays, 0, 365)
		if x.CriticalFreePercent >= x.WarningFreePercent {
			f["critical_free_percent"] = "must be lower than the warning threshold"
		}
		rng("restore_test_days", x.RestoreTestDays, 0, 3650)
	case "retention":
		x := a.Retention
		for name, v := range map[string]int{"audit_days": x.AuditDays, "run_history_days": x.RunHistoryDays,
			"restore_history_days": x.RestoreHistoryDays, "notification_days": x.NotificationDays,
			"deleted_point_days": x.DeletedPointDays, "directory_cache_days": x.DirectoryCacheDays,
			"application_log_days": x.ApplicationLogDays, "mail_log_days": x.MailLogDays, "report_days": x.ReportDays} {
			rng(name, v, 0, 3650)
		}
		rng("export_hours", x.ExportHours, 0, 24*365)
	case "report_mail":
		x := &a.ReportMail
		if x.Recipients == nil {
			x.Recipients = []string{}
		}
		if x.Jobs == nil {
			x.Jobs = []string{}
		}
		if x.PerRun != "off" && x.PerRun != "problems" && x.PerRun != "all" {
			f["per_run"] = "off, problems or all"
		}
		if x.Summary != "off" && x.Summary != "daily" && x.Summary != "weekly" {
			f["summary"] = "off, daily or weekly"
		}
		rng("weekday", x.Weekday, 1, 7)
		rng("hour", x.Hour, 0, 23)
		if (x.PerRun != "off" || x.Summary != "off") && len(x.Recipients) == 0 {
			f["recipients"] = "add at least one recipient"
		}
		if len(x.Recipients) > 20 {
			f["recipients"] = "at most 20 recipients"
		}
		for _, r := range x.Recipients {
			if !validMail(r) {
				f["recipients"] = "invalid e-mail address: " + r
			}
		}
		if len(x.Jobs) > 500 {
			f["jobs"] = "at most 500 jobs"
		}
	case "notifications":
		x := &a.Notifications
		if x.Enabled && len(x.Recipients) == 0 {
			f["recipients"] = "add at least one recipient"
		}
		if len(x.Recipients) > 20 {
			f["recipients"] = "at most 20 recipients"
		}
		for _, r := range x.Recipients {
			if !validMail(r) {
				f["recipients"] = "invalid e-mail address: " + r
			}
		}
		if x.Events == nil {
			x.Events = defaultEvents()
		}
		for k := range x.Events {
			if !knownEvent(k) {
				f["events"] = "unknown event " + k
			}
		}
	case "mail":
		validateMail(&a.Mail, f)
	}
	if section == "sso" {
		validateSSO(&a.SSO, f)
	}
	if len(f) > 0 {
		return &ValidationError{Fields: f}
	}
	return nil
}

var groupPathPattern = regexp.MustCompile(`^/?[^\x00-\x1f]{1,500}$`)

// NormalizeSSO trims and derives values (issuer from the profile fields)
// and returns the field errors, like saving would.
func NormalizeSSO(x *SSO) map[string]string {
	f := map[string]string{}
	validateSSO(x, f)
	return f
}

func validateSSO(x *SSO, f map[string]string) {
	trim := func(p *string) { *p = strings.TrimSpace(*p) }
	for _, p := range []*string{&x.DisplayName, &x.KeycloakServer, &x.KeycloakRealm, &x.EntraTenant, &x.Issuer, &x.ClientID,
		&x.ClientSecretExpires, &x.Scopes, &x.ClaimGroups, &x.ClaimUsername, &x.ClaimName, &x.ClaimEmail} {
		trim(p)
	}
	if x.Rules == nil {
		x.Rules = []SSORule{}
	}
	switch x.Provider {
	case ProviderKeycloak:
		x.KeycloakServer = strings.TrimRight(x.KeycloakServer, "/")
		if x.KeycloakServer != "" && !validIssuerURL(x.KeycloakServer) {
			f["keycloak_server"] = "https:// URL of the server"
		}
		if x.KeycloakRealm != "" && !realmPattern.MatchString(x.KeycloakRealm) {
			f["keycloak_realm"] = "invalid realm"
		}
		x.Issuer = ""
		if x.KeycloakServer != "" && x.KeycloakRealm != "" {
			x.Issuer = x.KeycloakServer + "/realms/" + url.PathEscape(x.KeycloakRealm)
		}
	case ProviderEntra:
		x.Issuer = ""
		if x.EntraTenant != "" {
			low := strings.ToLower(x.EntraTenant)
			if !validTenant(x.EntraTenant) || low == "common" || low == "organizations" || low == "consumers" {
				f["entra_tenant"] = "directory ID or primary domain of the tenant"
			} else {
				x.Issuer = "https://login.microsoftonline.com/" + x.EntraTenant + "/v2.0"
			}
		}
	case ProviderGeneric:
		x.Issuer = strings.TrimRight(x.Issuer, "/")
		if x.Issuer != "" && !validIssuerURL(x.Issuer) {
			f["issuer"] = "https:// URL of the issuer"
		}
	default:
		f["provider"] = "provider must be keycloak, entra or generic"
	}
	if x.DisplayName == "" {
		x.DisplayName = DefaultSSODisplayName(x.Provider)
	}
	if len([]rune(x.DisplayName)) > 60 {
		f["display_name"] = "at most 60 characters"
	}
	if len(x.ClientID) > 200 {
		f["client_id"] = "at most 200 characters"
	}
	if x.ClientSecretExpires != "" {
		if _, err := time.Parse("2006-01-02", x.ClientSecretExpires); err != nil {
			f["client_secret_expires"] = "date YYYY-MM-DD"
		}
	}
	if x.Scopes == "" {
		x.Scopes = DefaultSSOScopes
	}
	if !strings.Contains(" "+x.Scopes+" ", " openid ") || len(x.Scopes) > 500 || strings.ContainsAny(x.Scopes, "\x00\r\n\"") {
		f["scopes"] = "space-separated scopes including openid"
	}
	for key, p := range map[string]*string{"claim_groups": &x.ClaimGroups, "claim_username": &x.ClaimUsername, "claim_name": &x.ClaimName,
		"claim_email": &x.ClaimEmail} {
		if *p != "" && !claimPattern.MatchString(*p) {
			f[key] = "claim name or dot path"
		}
	}
	if x.ClaimGroups == "" {
		x.ClaimGroups = "groups"
	}
	if x.ClaimUsername == "" {
		x.ClaimUsername = "preferred_username"
	}
	if x.ClaimName == "" {
		x.ClaimName = "name"
	}
	if x.ClaimEmail == "" {
		x.ClaimEmail = "email"
	}
	if x.ClockSkewSeconds < 0 || x.ClockSkewSeconds > 120 {
		f["clock_skew_seconds"] = "0 to 120 seconds"
	}
	if x.MaxSessionHours < 1 || x.MaxSessionHours > 720 {
		f["max_session_hours"] = "1 to 720 hours"
	}
	if x.DirectorySyncMinutes < 5 || x.DirectorySyncMinutes > 1440 {
		f["directory_sync_minutes"] = "5 to 1440 minutes"
	}
	if x.OrphanDeleteDays == 0 {
		x.OrphanDeleteDays = 30
	}
	if x.OrphanDeleteDays < 1 || x.OrphanDeleteDays > 3650 {
		f["orphan_delete_days"] = "1 to 3650 days"
	}
	// The directory is available for Keycloak and Entra only.
	if x.Provider == ProviderGeneric {
		x.Directory = false
	}
	if !x.Directory {
		x.DirectorySync = false
	}
	if x.Enabled {
		if x.Issuer == "" {
			switch x.Provider {
			case ProviderKeycloak:
				if x.KeycloakServer == "" {
					f["keycloak_server"] = "required"
				}
				if x.KeycloakRealm == "" {
					f["keycloak_realm"] = "required"
				}
			case ProviderEntra:
				f["entra_tenant"] = "required"
			default:
				f["issuer"] = "required"
			}
		}
		if x.ClientID == "" {
			f["client_id"] = "required"
		}
		if x.ClientSecretEnc == "" && !SSOSecretFromEnv {
			f["client_secret"] = "required"
		}
		if len(x.Rules) == 0 {
			f["rules"] = "add at least one rule"
		}
	}
	if len(x.Rules) > 200 {
		f["rules"] = "at most 200 rules"
	}
	seen := map[string]bool{}
	for i, r := range x.Rules {
		r.Value = strings.TrimSpace(r.Value)
		r.ID = strings.TrimSpace(r.ID)
		r.Label = strings.TrimSpace(r.Label)
		key := fmt.Sprintf("rules.%d", i)
		switch r.Type {
		case "group":
			if !groupPathPattern.MatchString(r.Value) {
				f[key] = "invalid group"
			}
		case "role", "realm_role", "app_role":
			r.Subgroups = false
			if r.Value == "" || len(r.Value) > 255 || strings.ContainsAny(r.Value, "\x00\r\n") {
				f[key] = "invalid role"
			}
		default:
			f[key] = "type must be group, role, realm_role or app_role"
		}
		if len(r.ID) > 100 || len([]rune(r.Label)) > 200 {
			f[key] = "invalid id"
		}
		switch r.Role {
		case "administrator", "operator", "viewer":
		default:
			f[key] = "role must be administrator, operator or viewer"
		}
		k := r.Type + "\x00" + r.Value + "\x00" + r.Role
		if seen[k] {
			f[key] = "duplicate rule"
		}
		seen[k] = true
		x.Rules[i] = r
	}
}

var (
	realmPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	claimPattern = regexp.MustCompile(`^[A-Za-z0-9_:-]+(\.[A-Za-z0-9_:-]+){0,5}$`)
)

func validIssuerURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && u.Host != "" && u.RawQuery == "" && u.Fragment == "" &&
		(u.Scheme == "https" || (u.Scheme == "http" && isLoopback(u.Hostname())))
}

func isLoopback(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

func diffFields(before, after any) []string {
	var b, a map[string]any
	bb, _ := json.Marshal(before)
	ab, _ := json.Marshal(after)
	json.Unmarshal(bb, &b)
	json.Unmarshal(ab, &a)
	var out []string
	for k, v := range a {
		if fmt.Sprint(b[k]) != fmt.Sprint(v) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func defaultEvents() map[string]bool {
	m := map[string]bool{}
	for _, e := range NotificationEvents {
		m[e] = true
	}
	return m
}

func knownEvent(e string) bool {
	for _, x := range NotificationEvents {
		if x == e {
			return true
		}
	}
	return false
}

// validMail is a conservative syntax check (no display names, no spaces,
// no header injection).
var tenantPattern = regexp.MustCompile(`^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)$`)

// validTenant accepts a Microsoft Entra tenant ID or domain.
func validTenant(s string) bool { return tenantPattern.MatchString(s) }

func validMail(s string) bool {
	at := strings.LastIndexByte(s, '@')
	return len(s) <= 254 && at > 0 && at < len(s)-3 && !strings.ContainsAny(s, " <>\r\n,;\"") && strings.Contains(s[at:], ".")
}

// UpdateMail changes fields of the mail section that the module sets
// itself (connection state, check result) without validation of the form.
func (s *Service) UpdateMail(ctx context.Context, fn func(*Mail)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.current.Mail
	fn(&next)
	if err := s.persist(ctx, "mail", next); err != nil {
		return err
	}
	s.current.Mail = next
	return nil
}

var datePattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

func validateMail(x *Mail, f map[string]string) {
	trim := func(p *string) { *p = strings.TrimSpace(*p) }
	for _, p := range []*string{&x.FromAddress, &x.FromName, &x.ReplyTo, &x.SMTPHost, &x.SMTPUsername, &x.AppTenant, &x.AppClientID,
		&x.AppObjectID, &x.AccountClientID, &x.AccountSMTPHost} {
		trim(p)
	}
	switch x.Mode {
	case "off", "simulation", "live":
	default:
		f["mode"] = "must be off, simulation or live"
	}
	if x.FromAddress != "" && !validMail(x.FromAddress) {
		f["from_address"] = "invalid e-mail address"
	}
	if len(x.FromName) > 100 || strings.ContainsAny(x.FromName, "\r\n") {
		f["from_name"] = "at most 100 characters"
	}
	if !x.ReplyToEnabled {
		x.ReplyTo = ""
	} else if !validMail(x.ReplyTo) {
		f["reply_to"] = "invalid e-mail address"
	}
	for name, v := range map[string]string{"smtp_password_expires": x.SMTPPasswordExpires, "app_secret_expires": x.AppSecretExpires,
		"account_secret_expires": x.AccountSecretExpires} {
		if v != "" && !datePattern.MatchString(v) {
			f[name] = "date YYYY-MM-DD"
		}
	}
	hostOK := func(h string) bool { return h != "" && len(h) <= 253 && !strings.ContainsAny(h, " /\\:@") }
	switch x.Transport {
	case "smtp":
		if x.SMTPPort < 1 || x.SMTPPort > 65535 {
			f["smtp_port"] = "must be between 1 and 65535"
		}
		switch x.SMTPEncryption {
		case "starttls", "tls", "none":
		default:
			f["smtp_encryption"] = "must be starttls, tls or none"
		}
		if !x.SMTPAuth {
			x.SMTPUsername, x.SMTPPasswordEnc, x.SMTPPasswordExpires = "", "", ""
		} else if x.SMTPEncryption == "none" {
			f["smtp_encryption"] = "sign-in requires TLS or STARTTLS"
		}
		if x.Mode != "off" && !hostOK(x.SMTPHost) {
			f["smtp_host"] = "required"
		}
		if x.SMTPAuth && x.SMTPUsername == "" {
			f["smtp_username"] = "required"
		}
	case "m365_app":
		if x.AppTenant != "" && !validTenant(x.AppTenant) {
			f["app_tenant"] = "tenant ID (GUID) or primary domain"
		}
		if len(x.AppClientID) > 200 {
			f["app_client_id"] = "at most 200 characters"
		}
		if len(x.AppObjectID) > 200 {
			f["app_object_id"] = "at most 200 characters"
		}
		if x.Mode != "off" && (x.AppTenant == "" || x.AppClientID == "") {
			f["app_client_id"] = "required"
		}
	case "ms_account":
		switch x.AccountType {
		case "organizations", "consumers", "common":
		default:
			f["account_type"] = "must be organizations, consumers or common"
		}
		switch x.AccountRoute {
		case "graph", "smtp":
		default:
			f["account_route"] = "must be graph or smtp"
		}
		if x.AccountRoute == "smtp" && !hostOK(x.AccountSMTPHost) {
			f["account_smtp_host"] = "required"
		}
		if len(x.AccountClientID) > 200 {
			f["account_client_id"] = "at most 200 characters"
		}
	default:
		f["transport"] = "must be smtp, m365_app or ms_account"
	}
	if x.Transport != "ms_account" || x.AccountRefreshEnc == "" {
		// The connected account is the sender.
	} else if x.AccountAddress != "" {
		x.FromAddress = x.AccountAddress
	}
	if x.Mode != "off" && x.FromAddress == "" {
		f["from_address"] = "required"
	}
	if x.Mode == "live" && !x.Verified() {
		f["mode"] = "check the connection first"
	}
}

// migrateLegacyMail takes the delivery settings of a notifications
// section written before the mail module existed. SMTP keeps working
// unchanged; the removed SMTP client-credentials variants are taken over
// as far as possible and switched off.
func migrateLegacyMail(raw string) *Mail {
	var l struct {
		Enabled        bool   `json:"enabled"`
		Host           string `json:"host"`
		Port           int    `json:"port"`
		Encryption     string `json:"encryption"`
		AuthMethod     string `json:"auth_method"`
		Username       string `json:"username"`
		PasswordEnc    string `json:"password_enc"`
		OAuthTenant    string `json:"oauth_tenant"`
		OAuthClientID  string `json:"oauth_client_id"`
		OAuthSecretEnc string `json:"oauth_secret_enc"`
		From           string `json:"from"`
	}
	if json.Unmarshal([]byte(raw), &l) != nil || (l.Host == "" && l.From == "") {
		return nil
	}
	m := Defaults("UTC").Mail
	m.FromAddress = l.From
	switch l.AuthMethod {
	case "oauth2_microsoft":
		m.Transport, m.AppTenant, m.AppClientID, m.AppSecretEnc = "m365_app", l.OAuthTenant, l.OAuthClientID, l.OAuthSecretEnc
		if l.Username != "" {
			m.FromAddress = l.Username
		}
	default:
		m.Transport, m.SMTPHost, m.SMTPEncryption = "smtp", l.Host, l.Encryption
		if l.Port > 0 {
			m.SMTPPort = l.Port
		}
		if l.AuthMethod == "" || l.AuthMethod == "password" {
			m.SMTPAuth = l.Username != ""
			m.SMTPUsername, m.SMTPPasswordEnc = l.Username, l.PasswordEnc
			if l.Enabled {
				// The configuration was in use: it stays live.
				m.Mode = "live"
				m.CheckedHash = m.DeliveryHash()
				m.CheckedAt = dbtime.Now()
			}
		}
	}
	if m.SMTPEncryption == "" {
		m.SMTPEncryption = "starttls"
	}
	return &m
}
