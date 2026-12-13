package privacy

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"strings"
	"time"

	"cloudbackupmanager/internal/settings"
)

// Live holds the current values the report is enriched with.
type Live struct {
	Settings    settings.All
	AuthLogFile string // empty: sign-in log disabled
	Version     string
	Now         time.Time
	Location    *time.Location
	// Unclassified lists database tables and columns without a place in
	// Columns (computed from the live schema).
	Unclassified []string
}

// NotPersonal marks a column that holds no personal data.
const NotPersonal = "-"

// Columns assigns every database column to a category (by id) or marks it
// as not personal. A test checks this against the migrated schema.
var Columns = map[string]map[string]string{
	"audit_events": cols("audit_log", "id:-", "created_at", "user_id", "username", "source_ip", "action", "category:-",
		"entity_type:-", "entity_id", "result", "metadata_json"),
	"backup_jobs": cols("servers_jobs", "id:-", "server_id:-", "name", "description", "enabled:-", "remote_plan_hash:-",
		"plan_revision:-", "remote_state:-", "schedule_type:-", "schedule_data_json:-", "timezone:-", "retention_restore_points:-",
		"hashing_mode:-", "compression_mode:-", "bandwidth_limit_bps:-", "next_run_at:-", "health:-", "created_at:-", "updated_at:-",
		"sla_hours:-", "health_reason", "consistency_json", "last_test_restore_at:-", "artifacts_json", "resource_priority:-",
		"last_full_verify_at:-", "follow_stacks_json"),
	"report_mail_state": cols("", "kind", "last_at"),
	"backup_reports": cols("backup_reports", "id:-", "run_id:-", "job_id:-", "job_name", "server_id:-", "server_name", "status:-", "trigger",
		"requested_by", "started_at", "finished_at", "duration_seconds:-", "transfer_type:-", "logical_bytes:-", "transferred_bytes:-",
		"new_object_bytes:-", "file_count:-", "changed_file_count:-", "warning_count:-", "error_code:-", "message", "restore_point_id:-",
		"data_json", "created_at"),
	"backup_runs": cols("run_history", "id:-", "job_id:-", "trigger", "requested_by", "started_at", "finished_at", "status:-",
		"current_phase:-", "transfer_type:-", "logical_bytes:-", "changed_bytes:-", "transferred_bytes:-", "file_count:-",
		"changed_file_count:-", "deleted_file_count:-", "new_objects:-", "new_object_bytes:-", "remote_run_id:-",
		"restore_point_id:-", "attempt:-", "error_code:-", "message", "note", "pin_result:-", "not_before:-", "stats_json",
		"created_at", "updated_at:-", "full_baseline:-"),
	"docker_scans": cols("servers_jobs", "server_id:-", "scanned_at:-", "scan_json"),
	"exports": cols("restore_history", "id:-", "restore_point_id:-", "job_id:-", "format:-", "paths_json", "status:-",
		"size_bytes:-", "sha256:-", "files:-", "message", "created_by", "created_at", "expires_at:-"),
	"job_keys":       cols("", "job_id:-", "wrapped_key:-", "created_at:-"),
	"job_sources":    cols("servers_jobs", "id:-", "job_id:-", "source_type:-", "source_config_json", "sort_order:-", "created_at:-", "updated_at:-"),
	"login_throttle": cols("login_throttle", "throttle_key", "failures", "window_start", "locked_until"),
	"mail_log": cols("mail_log", "id:-", "created_at", "updated_at", "kind:-", "trigger", "username", "from_address", "from_name",
		"to_json", "cc_json", "bcc_json", "reply_to", "subject", "message_id", "transport:-", "mode:-", "status", "attempts", "response",
		"attachments_json"),
	"mail_queue": cols("mail_queue", "log_id:-", "payload_enc", "next_attempt_at"),
	"notifications": cols("notifications", "id:-", "event_type", "entity_type:-", "entity_id:-", "title", "state:-", "opened_at",
		"last_sent_at", "resolved_at", "send_error"),
	"passkeys":       cols("login_factors", "id:-", "user_id", "credential_id", "credential_json", "sign_count", "name", "created_at", "last_used_at"),
	"recovery_codes": cols("login_factors", "id:-", "user_id", "code_hash", "used_at", "created_at"),
	"restore_events": cols("restore_history", "id:-", "restore_id:-", "created_at", "level:-", "code:-", "params_json", "message"),
	"restore_points": cols("restore_points", "id:-", "job_id:-", "run_id:-", "created_at", "status:-", "transfer_type:-",
		"logical_bytes:-", "physical_new_bytes:-", "file_count:-", "manifest_path:-", "verified_at:-", "verification_status:-",
		"pinned", "note", "created_at_db:-", "deleted_at", "verification_detail", "stored_bytes:-", "chain_prev_id:-", "stored_measured_at:-"),
	"restores": cols("restore_history", "id:-", "kind", "restore_point_id:-", "job_id:-", "target_server_id", "status:-", "phase:-",
		"options_json", "preview_json", "result_json", "error_code:-", "message", "safety_run_id:-", "created_by", "created_at",
		"started_at", "finished_at"),
	"run_events":        cols("run_history", "id:-", "run_id:-", "created_at", "level:-", "phase:-", "code:-", "params_json", "message"),
	"schema_migrations": cols("", "version:-", "name:-", "applied_at:-"),
	"servers": cols("servers_jobs", "id:-", "name", "description", "host", "ssh_port", "username", "auth_type:-",
		"encrypted_password", "encrypted_private_key", "encrypted_key_passphrase", "host_key_type:-", "host_key_fingerprint:-",
		"host_key_data:-", "host_key_trusted_at", "host_key_trusted_by", "setup_state:-", "status:-", "status_code:-",
		"status_message", "helper_version:-", "helper_status:-", "docker_detected:-", "docker_version:-", "os_name:-",
		"os_version:-", "architecture:-", "kernel:-", "systemd_detected:-", "sudo_detected:-", "clock_drift_seconds:-",
		"created_at:-", "updated_at:-", "last_seen_at:-", "last_health_check_at:-"),
	"settings": cols("configuration", "key:-", "value_json", "updated_at:-"),
	"sso_seen": cols("directory_cache", "kind:-", "value", "last_seen_at"),
	"users": cols("user_accounts", "id:-", "username", "display_name", "password_hash", "role", "enabled", "theme", "language",
		"must_change_password", "created_at", "updated_at", "last_login_at", "oidc_issuer", "oidc_subject", "email", "emergency",
		"orphaned_since", "orphan_reason"),
	"identity_links": cols("user_accounts", "provider_id:-", "subject", "user_id:-", "created_at"),
	"web_sessions": cols("web_sessions", "id:-", "token_hash", "user_id", "csrf_token", "auth_method", "created_at", "last_seen_at",
		"expires_at", "step_up_at", "source_ip", "user_agent", "oidc_sid", "oidc_refresh_enc", "oidc_id_token_enc", "oidc_checked_at"),
}

// cols maps column names to category; "name:-" marks a column as not
// personal. An empty category marks the whole table as not personal.
func cols(category string, names ...string) map[string]string {
	m := map[string]string{}
	for _, n := range names {
		if name, ok := strings.CutSuffix(n, ":-"); ok || category == "" {
			m[name] = NotPersonal
			continue
		}
		m[n] = category
	}
	return m
}

// Build creates the report in the given language with live values.
func Build(lang string, live Live) Report {
	t := translator(lang)
	s := live.Settings
	loc := live.Location
	if loc == nil {
		loc = time.UTC
	}
	app := Product
	if name := strings.TrimSpace(s.General.ApplicationName); name != "" && name != Product {
		app = Product + " (" + name + ")"
	}
	r := Report{Schema: Schema, Application: app, Kind: "application", Version: live.Version,
		Installation: s.General.ExternalURL, Created: live.Now.In(loc).Format(time.RFC3339), Scope: t("scope")}
	r.Categories = categories(t, live)
	for i := range r.Categories {
		normalize(&r.Categories[i])
	}
	assemble(&r, live.Unclassified)
	return r
}

// normalize replaces nil lists by empty ones (all keys are always present).
func normalize(c *Category) {
	if c.Persons == nil {
		c.Persons = []string{}
	}
	if c.Fields == nil {
		c.Fields = []Field{}
	}
	for i := range c.Fields {
		if c.Fields[i].Flags == nil {
			c.Fields[i].Flags = []string{}
		}
	}
	if c.Origin == nil {
		c.Origin = []Term{}
	}
	if c.Storage == nil {
		c.Storage = []Term{}
	}
	if c.Access == nil {
		c.Access = []string{}
	}
	if c.Transfer == nil {
		c.Transfer = []Transfer{}
	}
	if c.Flags == nil {
		c.Flags = []string{}
	}
	if c.State == "" {
		c.State = "active"
	}
}

// tr translates a key of the language pack.
type tr func(key string, args ...any) string

func translator(lang string) tr {
	p := pack(lang)
	return func(key string, args ...any) string {
		v, ok := p[key]
		if !ok {
			return key
		}
		if len(args) > 0 {
			return fmt.Sprintf(v, args...)
		}
		return v
	}
}

func f(name string, flags ...string) Field { return Field{Name: name, Flags: flags} }
func term(t, text string) Term             { return Term{Term: t, Text: text} }

// retentionPath is the place of a retention setting in the interface.
func retentionPath(t tr, item string) string {
	return t("path.settings") + " → " + t("path.retention") + " → " + t(item)
}

// period builds a retention value from a setting; 0 means permanent.
func period(t tr, value int, unit, from, fromText, setting string) Retention {
	if value <= 0 {
		return Retention{Kind: "forever", Setting: setting, Text: t("ret.forever", setting)}
	}
	v := value
	unitText := t("unit."+unit+".many", v)
	if v == 1 {
		unitText = t("unit." + unit + ".one")
	}
	ref := fromText
	if from != "event" {
		ref = t("from." + from)
		fromText = ""
	}
	text := t("ret.period", unitText, ref)
	if setting != "" {
		text = t("ret.period_setting", unitText, ref, setting)
	}
	return Retention{Kind: "period", Value: &v, Unit: unit, From: from, FromText: fromText, Setting: setting, Text: text}
}

func fixed(kind, text string) Retention { return Retention{Kind: kind, Text: text} }

func host(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

func categories(t tr, live Live) []Category {
	s := live.Settings
	ret := s.Retention
	op := t("access.operator")
	admins, operators, viewers, self := t("access.admins"), t("access.operators"), t("access.viewers"), t("access.self")
	backupFields := func() []Field {
		return []Field{f(t("backup.f.content"), "free_text", "special", "minors"), f(t("backup.f.names"), "free_text"),
			f(t("backup.f.owner"), "identifier")}
	}

	// Identity provider: shown as soon as it is configured.
	var idp []Transfer
	if s.SSO.Issuer != "" {
		state := "disabled"
		if s.SSO.Enabled {
			state = "active"
		}
		data := t("sso.transfer.data")
		if s.SSO.Directory {
			data = t("sso.transfer.data_directory")
		}
		idp = []Transfer{{Recipient: host(s.SSO.Issuer), Kind: "identity_provider", Data: data, Purpose: t("sso.transfer.purpose"),
			Location: "unknown", State: state}}
	}
	// Mail delivery: shown as soon as a delivery method is set up.
	notifState := "disabled"
	if s.Notifications.Enabled || s.ReportMail.PerRun != "off" || s.ReportMail.Summary != "off" {
		notifState = "active"
	}
	mailState := "disabled"
	if s.Mail.Mode == "live" {
		mailState = "active"
	}
	var mail []Transfer
	add := func(recipient, data, purpose string) {
		mail = append(mail, Transfer{Recipient: recipient, Kind: "mail_service", Data: data, Purpose: purpose, Location: "unknown", State: mailState})
	}
	switch m := s.Mail; {
	case m.Transport == "smtp" && m.SMTPHost != "":
		add(m.SMTPHost, t("notify.transfer.data"), t("notify.transfer.purpose"))
	case m.Transport == "m365_app" && m.AppClientID != "":
		add("login.microsoftonline.com", t("notify.transfer.token_data"), t("notify.transfer.token_purpose"))
		add("graph.microsoft.com", t("notify.transfer.data"), t("notify.transfer.purpose"))
	case m.Transport == "ms_account" && m.AccountClientID != "":
		add("login.microsoftonline.com", t("notify.transfer.token_data"), t("notify.transfer.token_purpose"))
		if m.AccountRoute == "smtp" {
			add(m.AccountSMTPHost, t("notify.transfer.data"), t("notify.transfer.purpose"))
		} else {
			add("graph.microsoft.com", t("notify.transfer.data"), t("notify.transfer.purpose"))
		}
	}
	mailLogNote := ""
	if s.Mail.Mode != "live" {
		mailLogNote = t("maillog.note_mode", t("mode."+s.Mail.Mode))
	}
	authLogState, authLogStorage := "disabled", []Term{term("log_file", t("authlog.storage_off"))}
	if live.AuthLogFile != "" {
		authLogState, authLogStorage = "active", []Term{term("log_file", live.AuthLogFile)}
	}
	auth := s.Authentication
	sec := s.Security

	return []Category{
		// content
		{ID: "backup_data", Title: t("backup.title"), Type: "content",
			Persons: []string{t("persons.data_subjects")}, Fields: backupFields(), Purpose: t("backup.purpose"),
			Origin:    []Term{term("external", t("backup.origin"))},
			Storage:   []Term{term("files", t("backup.storage"))},
			Retention: fixed("with_object", t("backup.retention", s.General.DefaultRetention)),
			Deletion:  term("automatic", t("backup.deletion")),
			Access:    []string{t("backup.access.admins"), t("backup.access.others"), op},
			Transfer: []Transfer{{Recipient: t("backup.transfer.recipient"), Kind: "other", Data: t("backup.transfer.data"),
				Purpose: t("backup.transfer.purpose"), Location: "operator", State: "active"}}},
		{ID: "servers_jobs", Title: t("servers.title"), Type: "content",
			Persons: []string{t("persons.admins"), t("persons.server_accounts")},
			Fields: []Field{f(t("servers.f.name"), "free_text"), f(t("servers.f.host"), "identifier"), f(t("servers.f.ssh_user"), "identifier"),
				f(t("servers.f.credentials")), f(t("servers.f.hostkey")), f(t("servers.f.system")),
				f(t("servers.f.job"), "free_text"), f(t("servers.f.sources"), "free_text"), f(t("servers.f.commands"), "free_text"),
				f(t("servers.f.docker"))},
			Purpose: t("servers.purpose"),
			Origin:  []Term{term("admin", ""), term("system", t("servers.origin.system"))},
			Storage: []Term{term("database", t("servers.storage"))}, Retention: fixed("with_object", t("servers.retention")),
			Deletion: term("manual", t("servers.deletion")), Access: []string{admins, t("servers.access.others"), op}},
		{ID: "run_history", Title: t("runs.title"), Type: "content",
			Persons: []string{t("persons.users")},
			Fields: []Field{f(t("runs.f.trigger"), "identifier"), f(t("runs.f.times")), f(t("runs.f.messages"), "free_text"),
				f(t("runs.f.note"), "free_text")},
			Purpose: t("runs.purpose"), Origin: []Term{term("system", ""), term("admin", t("runs.origin.admin"))},
			Storage:   []Term{term("database", "")},
			Retention: period(t, ret.RunHistoryDays, "days", "event", t("runs.from"), retentionPath(t, "item.run_history")),
			Deletion:  term("automatic", t("runs.deletion")), Access: []string{admins, operators, viewers, op}},
		{ID: "backup_reports", Title: t("reports.title"), Type: "content",
			Persons: []string{t("persons.users")},
			Fields: []Field{f(t("runs.f.trigger"), "identifier"), f(t("runs.f.times")), f(t("runs.f.messages"), "free_text"),
				f(t("runs.f.note"), "free_text"), f(t("reports.f.sources"))},
			Purpose: t("reports.purpose"), Origin: []Term{term("system", t("reports.origin"))},
			Storage:   []Term{term("database", "")},
			Retention: period(t, ret.ReportDays, "days", "event", t("runs.from"), retentionPath(t, "item.reports")),
			Deletion:  term("automatic", t("reports.deletion")), Access: []string{admins, operators, viewers, op}},
		{ID: "restore_points", Title: t("points.title"), Type: "content",
			Persons: []string{t("persons.users")},
			Fields:  []Field{f(t("points.f.meta")), f(t("points.f.note"), "free_text"), f(t("points.f.pinned"))},
			Purpose: t("points.purpose"), Origin: []Term{term("system", ""), term("admin", t("points.origin.admin"))},
			Storage: []Term{term("database", "")}, Retention: fixed("with_object", t("points.retention")),
			Deletion: term("automatic", t("points.deletion")), Access: []string{admins, operators, viewers, op}},
		{ID: "deleted_points", Title: t("deleted.title"), Type: "content",
			Persons: []string{t("persons.users")},
			Fields:  []Field{f(t("points.f.meta")), f(t("points.f.note"), "free_text"), f(t("deleted.f.when"))},
			Purpose: t("deleted.purpose"), Origin: []Term{term("system", "")}, Storage: []Term{term("database", "")},
			Retention: period(t, ret.DeletedPointDays, "days", "event", t("deleted.from"), retentionPath(t, "item.deleted_points")),
			Deletion:  term("automatic", t("cleanup.daily")), Access: []string{admins, operators, viewers, op}},
		{ID: "restore_history", Title: t("restores.title"), Type: "content",
			Persons: []string{t("persons.users"), t("persons.data_subjects")},
			Fields: []Field{f(t("restores.f.kind")), f(t("restores.f.selection"), "free_text"), f(t("restores.f.result"), "free_text"),
				f(t("restores.f.by"), "identifier"), f(t("restores.f.times"))},
			Purpose: t("restores.purpose"), Origin: []Term{term("admin", ""), term("system", "")}, Storage: []Term{term("database", "")},
			Retention: period(t, ret.RestoreHistoryDays, "days", "end", "", retentionPath(t, "item.restore_history")),
			Deletion:  term("automatic", t("cleanup.daily")), Access: []string{admins, t("restores.access.others"), op}},

		// accounts
		{ID: "user_accounts", Title: t("users.title"), Type: "accounts",
			Persons: []string{t("persons.users")},
			Fields: []Field{f(t("users.f.username"), "identifier"), f(t("users.f.display")), f(t("users.f.password")), f(t("users.f.role")),
				f(t("users.f.prefs")), f(t("users.f.times")), f(t("users.f.email")), f(t("users.f.oidc"), "identifier"),
				f(t("users.f.orphaned"))},
			Purpose: t("users.purpose"),
			Origin: []Term{term("admin", ""), term("self", t("users.origin.self")),
				term("identity_provider", t("users.origin.idp"))},
			Storage: []Term{term("database", "")}, Retention: usersRetention(t, live.Settings.SSO),
			Deletion: usersDeletion(t, live.Settings.SSO), Access: []string{admins, self, op}, Transfer: idp},
		{ID: "login_factors", Title: t("factors.title"), Type: "accounts",
			Persons: []string{t("persons.users")},
			Fields: []Field{f(t("factors.f.passkey"), "identifier"), f(t("factors.f.passkey_name"), "free_text"),
				f(t("factors.f.codes"))},
			Purpose: t("factors.purpose"), Origin: []Term{term("self", ""), term("system", "")}, Storage: []Term{term("database", "")},
			Retention: fixed("with_object", t("factors.retention")), Deletion: term("with_object", t("factors.deletion")),
			Access: []string{self, t("factors.access.admins"), op}},
		{ID: "directory_cache", Title: t("dir.title"), Type: "accounts",
			Persons: []string{t("persons.none")},
			Fields:  []Field{f(t("dir.f.names")), f(t("dir.f.seen"))},
			Purpose: t("dir.purpose"), Origin: []Term{term("identity_provider", "")},
			Storage:   []Term{term("database", ""), term("memory", t("dir.storage.memory"))},
			Retention: period(t, ret.DirectoryCacheDays, "days", "last_activity", "", retentionPath(t, "item.directory_cache")),
			Deletion:  term("automatic", t("cleanup.daily")), Access: []string{admins, op}},

		// communication
		{ID: "notifications", Title: t("notify.title"), Type: "communication", State: notifState,
			Persons: []string{t("persons.recipients")},
			Fields: []Field{f(t("notify.f.addresses")), f(t("notify.f.account"), "identifier"), f(t("notify.f.event")),
				f(t("notify.f.times")), f(t("notify.f.error"), "free_text")},
			Purpose: t("notify.purpose"), Origin: []Term{term("admin", t("notify.origin.admin")), term("system", "")},
			Storage:   []Term{term("database", "")},
			Retention: period(t, ret.NotificationDays, "days", "event", t("notify.from"), retentionPath(t, "item.notifications")),
			Deletion:  term("automatic", t("notify.deletion")), Access: []string{admins, op}, Transfer: mail},
		{ID: "mail_log", Title: t("maillog.title"), Type: "communication",
			Persons: []string{t("persons.recipients"), t("persons.users")},
			Fields: []Field{f(t("audit.f.time")), f(t("maillog.f.trigger"), "identifier"), f(t("maillog.f.addresses"), "identifier"),
				f(t("maillog.f.subject"), "free_text"), f(t("maillog.f.meta")), f(t("maillog.f.response"), "free_text")},
			Purpose: t("maillog.purpose"), Origin: []Term{term("system", "")}, Storage: []Term{term("database", "")},
			Retention: period(t, ret.MailLogDays, "days", "created", "", retentionPath(t, "item.mail_log")),
			Deletion:  term("automatic", t("maillog.deletion")), Access: []string{admins, op}, Note: mailLogNote},

		// files
		{ID: "exports", Title: t("exports.title"), Type: "files",
			Persons: []string{t("persons.data_subjects")}, Fields: backupFields(), Purpose: t("exports.purpose"),
			Origin: []Term{term("system", t("exports.origin"))}, Storage: []Term{term("files", t("exports.storage"))},
			Retention: period(t, ret.ExportHours, "hours", "created", "", retentionPath(t, "item.exports")),
			Deletion:  term("automatic", t("exports.deletion")), Access: []string{admins, op}},
		{ID: "recovery_bundle", Title: t("bundle.title"), Type: "files",
			Persons: []string{t("persons.users"), t("persons.recipients"), t("persons.data_subjects")},
			Fields:  []Field{f(t("bundle.f.db"), "identifier", "free_text"), f(t("bundle.f.keys"))},
			Purpose: t("bundle.purpose"), Origin: []Term{term("system", t("bundle.origin"))},
			Storage:   []Term{term("other", t("bundle.storage"))},
			Retention: fixed("none", t("bundle.retention")), Deletion: term("manual", t("bundle.deletion")),
			Access: []string{admins}},

		// logs
		{ID: "audit_log", Title: t("audit.title"), Type: "logs",
			Persons: []string{t("persons.users"), t("persons.visitors")},
			Fields: []Field{f(t("audit.f.time")), f(t("audit.f.user"), "identifier"), f(t("audit.f.ip"), "identifier"),
				f(t("audit.f.action")), f(t("audit.f.meta"), "free_text")},
			Purpose: t("audit.purpose"), Origin: []Term{term("system", "")}, Storage: []Term{term("database", "")},
			Retention: period(t, ret.AuditDays, "days", "created", "", retentionPath(t, "item.audit")),
			Deletion:  term("automatic", t("cleanup.daily")), Access: []string{t("audit.access.admins"), t("audit.access.others"), op}},
		{ID: "application_log", Title: t("applog.title"), Type: "logs",
			Persons: []string{t("persons.users"), t("persons.recipients")},
			Fields: []Field{f(t("applog.f.time")), f(t("applog.f.ids")), f(t("applog.f.errors"), "free_text"),
				f(t("applog.f.path"), "free_text")},
			Purpose: t("applog.purpose"), Origin: []Term{term("system", "")},
			Storage:   []Term{term("log_file", "logs/application.log"), term("stdout", t("applog.stdout"))},
			Retention: period(t, ret.ApplicationLogDays, "days", "event", t("applog.from"), retentionPath(t, "item.application_log")),
			Deletion:  term("automatic", t("applog.deletion")), Access: []string{op}},
		{ID: "auth_log", Title: t("authlog.title"), Type: "logs", State: authLogState,
			Persons: []string{t("persons.users"), t("persons.visitors")},
			Fields: []Field{f(t("audit.f.time")), f(t("authlog.f.event")), f(t("audit.f.ip"), "identifier"),
				f(t("authlog.f.user"), "identifier"), f(t("authlog.f.method"))},
			Purpose: t("authlog.purpose"), Origin: []Term{term("system", "")}, Storage: authLogStorage,
			Retention: fixed("environment", t("authlog.retention")), Deletion: term("environment", t("authlog.deletion")),
			Access: []string{t("authlog.access.tools"), op}},

		// sessions
		{ID: "web_sessions", Title: t("sessions.title"), Type: "sessions",
			Persons: []string{t("persons.users")},
			Fields: []Field{f(t("sessions.f.token")), f(t("sessions.f.user"), "identifier"), f(t("sessions.f.method")),
				f(t("sessions.f.times")), f(t("audit.f.ip"), "identifier"), f(t("sessions.f.agent"), "identifier"),
				f(t("sessions.f.oidc"), "identifier")},
			Purpose: t("sessions.purpose"), Origin: []Term{term("system", "")}, Storage: []Term{term("database", "")},
			Retention: period(t, auth.SessionAbsoluteDays, "days", "created", "",
				t("path.settings")+" → "+t("path.authentication")+" → "+t("item.session_absolute")),
			Deletion: term("automatic", t("sessions.deletion", auth.SessionIdleHours)), Access: []string{t("sessions.access.admins"), self, op}},
		{ID: "cookies", Title: t("cookies.title"), Type: "sessions",
			Persons: []string{t("persons.users")},
			Fields:  []Field{f(t("cookies.f.session"), "identifier"), f(t("cookies.f.sso"))},
			Purpose: t("cookies.purpose"), Origin: []Term{term("system", "")}, Storage: []Term{term("cookie", "")},
			Retention: fixed("session", t("cookies.retention")), Deletion: term("automatic", t("cookies.deletion")),
			Access: []string{self}, Note: t("cookies.note")},
		{ID: "privileged_sessions", Title: t("priv.title"), Type: "sessions",
			Persons: []string{t("persons.admins"), t("persons.server_accounts")},
			Fields:  []Field{f(t("priv.f.account"), "identifier"), f(t("priv.f.password")), f(t("priv.f.by"), "identifier"), f(t("priv.f.times"))},
			Purpose: t("priv.purpose"), Origin: []Term{term("admin", "")}, Storage: []Term{term("memory", "")},
			Retention: period(t, sec.PrivilegedAbsoluteMinutes, "minutes", "created", "",
				t("path.settings")+" → "+t("path.security")+" → "+t("item.priv_absolute")),
			Deletion: term("automatic", t("priv.deletion", sec.PrivilegedIdleMinutes)), Access: []string{admins, op}},
		{ID: "sign_in_operations", Title: t("ops.title"), Type: "sessions",
			Persons: []string{t("persons.users")},
			Fields:  []Field{f(t("ops.f.passkey")), f(t("ops.f.sso"))},
			Purpose: t("ops.purpose"), Origin: []Term{term("system", "")}, Storage: []Term{term("memory", "")},
			Retention: fixed("session", t("ops.retention")), Deletion: term("automatic", t("ops.deletion")), Access: []string{op}},

		// technical
		{ID: "configuration", Title: t("config.title"), Type: "technical",
			Persons: []string{t("persons.admins"), t("persons.recipients")},
			Fields: []Field{f(t("config.f.general")), f(t("config.f.proxies"), "identifier"), f(t("config.f.mail"), "identifier"),
				f(t("config.f.sso")), f(t("config.f.ms_account"), "identifier"), f(t("config.f.confirmation"), "identifier")},
			Purpose: t("config.purpose"), Origin: []Term{term("admin", "")}, Storage: []Term{term("database", "")},
			Retention: fixed("with_object", t("config.retention")), Deletion: term("manual", t("config.deletion")),
			Access: []string{admins, t("config.access.others"), op}},
		{ID: "login_throttle", Title: t("throttle.title"), Type: "technical",
			Persons: []string{t("persons.users"), t("persons.visitors")},
			Fields:  []Field{f(t("audit.f.ip"), "identifier"), f(t("throttle.f.user"), "identifier"), f(t("throttle.f.counts"))},
			Purpose: t("throttle.purpose"), Origin: []Term{term("system", "")}, Storage: []Term{term("database", "")},
			Retention: period(t, auth.LoginWindowMinutes, "minutes", "event", t("throttle.from"),
				t("path.settings")+" → "+t("path.authentication")+" → "+t("item.login_window")),
			Deletion: term("automatic", t("throttle.deletion")), Access: []string{op}},
		{ID: "mail_queue", Title: t("mailq.title"), Type: "technical",
			Persons: []string{t("persons.recipients")},
			Fields:  []Field{f(t("mailq.f.message"), "free_text")},
			Purpose: t("mailq.purpose"), Origin: []Term{term("system", "")}, Storage: []Term{term("database", t("mailq.storage"))},
			Retention: fixed("session", t("mailq.retention")), Deletion: term("automatic", t("mailq.deletion")), Access: []string{op}},
		{ID: "temporary_files", Title: t("temp.title"), Type: "technical",
			Persons: []string{t("persons.data_subjects")}, Fields: []Field{f(t("temp.f.parts"), "free_text", "special", "minors")},
			Purpose: t("temp.purpose"), Origin: []Term{term("system", "")}, Storage: []Term{term("files", t("temp.storage"))},
			Retention: fixed("session", t("temp.retention")), Deletion: term("automatic", t("temp.deletion")), Access: []string{op}},
		{ID: "managed_server_data", Title: t("remote.title"), Type: "technical",
			Persons: []string{t("persons.data_subjects"), t("persons.admins")},
			Fields: []Field{f(t("remote.f.jobs"), "free_text"), f(t("remote.f.staging"), "free_text", "special", "minors"),
				f(t("remote.f.outputs"), "free_text", "special", "minors"), f(t("remote.f.sudoers"), "identifier")},
			Purpose: t("remote.purpose"), Origin: []Term{term("system", ""), term("admin", t("remote.origin.admin"))},
			Storage:   []Term{term("external", t("remote.storage"))},
			Retention: fixed("with_object", t("remote.retention")), Deletion: term("with_object", t("remote.deletion")),
			Access: []string{t("remote.access"), admins}},

		// environment
		{ID: "container_output", Title: t("stdout.title"), Type: "environment",
			Persons: []string{t("persons.users"), t("persons.recipients")},
			Fields:  []Field{f(t("stdout.f.lines"), "free_text")},
			Purpose: t("applog.purpose"), Origin: []Term{term("system", "")}, Storage: []Term{term("stdout", "")},
			Retention: fixed("environment", t("env.retention")), Deletion: term("environment", t("env.deletion")), Access: []string{op}},
		{ID: "proxy_logs", Title: t("proxy.title"), Type: "environment",
			Persons: []string{t("persons.users"), t("persons.visitors")},
			Fields:  []Field{f(t("audit.f.ip"), "identifier"), f(t("proxy.f.request")), f(t("sessions.f.agent"), "identifier")},
			Purpose: t("proxy.purpose"), Origin: []Term{term("other", t("proxy.origin"))}, Storage: []Term{term("other", t("proxy.storage"))},
			Retention: fixed("environment", t("env.retention")), Deletion: term("environment", t("env.deletion")), Access: []string{op}},
		{ID: "server_logs", Title: t("srvlog.title"), Type: "environment",
			Persons: []string{t("persons.server_accounts")},
			Fields:  []Field{f(t("srvlog.f.lines"), "identifier")},
			Purpose: t("srvlog.purpose"), Origin: []Term{term("other", t("srvlog.origin"))}, Storage: []Term{term("external", t("srvlog.storage"))},
			Retention: fixed("environment", t("env.retention")), Deletion: term("environment", t("env.deletion")), Access: []string{t("srvlog.access")}},
		{ID: "external_backups", Title: t("extbak.title"), Type: "environment",
			Persons: []string{t("persons.users"), t("persons.data_subjects")},
			Fields:  []Field{f(t("extbak.f.copy"), "free_text", "special", "minors")},
			Purpose: t("extbak.purpose"), Origin: []Term{term("other", t("extbak.origin"))}, Storage: []Term{term("other", t("extbak.storage"))},
			Retention: fixed("environment", t("env.retention")), Deletion: term("environment", t("env.deletion")), Access: []string{op}},
	}
}

// Unclassified compares the live database schema with Columns and returns
// "table" or "table.column" for everything without a classification.
func Unclassified(ctx context.Context, db *sql.DB) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var tables []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, err
		}
		tables = append(tables, n)
	}
	rows.Close()
	out := []string{}
	for _, tbl := range tables {
		known, ok := Columns[tbl]
		if !ok {
			out = append(out, tbl)
			continue
		}
		cr, err := db.QueryContext(ctx, `SELECT name FROM pragma_table_info(?)`, tbl)
		if err != nil {
			return nil, err
		}
		for cr.Next() {
			var c string
			if err := cr.Scan(&c); err != nil {
				cr.Close()
				return nil, err
			}
			if _, ok := known[c]; !ok {
				out = append(out, tbl+"."+c)
			}
		}
		cr.Close()
	}
	return out, nil
}

// usersRetention: accounts are kept until they are deleted; orphaned
// accounts of the identity provider are deleted after the set period if
// automatic deletion is on.
func usersRetention(t tr, sso settings.SSO) Retention {
	if sso.OrphanAutoDelete && sso.OrphanDeleteDays > 0 {
		return Retention{Kind: "with_object", Setting: t("users.orphan_setting"), Text: t("users.retention_orphans", sso.OrphanDeleteDays)}
	}
	return fixed("with_object", t("users.retention"))
}

func usersDeletion(t tr, sso settings.SSO) Term {
	if sso.OrphanAutoDelete && sso.OrphanDeleteDays > 0 {
		return term("automatic", t("users.deletion_orphans"))
	}
	return term("manual", t("users.deletion"))
}
