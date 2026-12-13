// Package httpapi implements the REST/JSON API and serves the web UI.
package httpapi

import (
	"cloudbackupmanager/internal/authlog"
	"cloudbackupmanager/internal/mail"
	"cloudbackupmanager/internal/retention"
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/auth"
	"cloudbackupmanager/internal/config"
	"cloudbackupmanager/internal/cryptobox"
	"cloudbackupmanager/internal/docker"
	"cloudbackupmanager/internal/engine"
	"cloudbackupmanager/internal/identity"
	"cloudbackupmanager/internal/jobs"
	"cloudbackupmanager/internal/notify"
	"cloudbackupmanager/internal/privsession"
	"cloudbackupmanager/internal/repokeys"
	"cloudbackupmanager/internal/reportmail"
	"cloudbackupmanager/internal/servers"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/sso"
	"cloudbackupmanager/internal/users"
)

// Deps are the collaborators of the API.
type Deps struct {
	Config        config.Config
	DB            *sql.DB
	Log           *slog.Logger
	Box           *cryptobox.Box
	Settings      *settings.Service
	Users         *users.Store
	Sessions      *auth.SessionStore
	Throttle      *auth.Throttle
	Recovery      *auth.RecoveryCodes
	Passkeys      *auth.Passkeys
	Audit         *audit.Recorder
	Servers       *servers.Service
	Priv          *privsession.Store
	Engine        *engine.Engine
	Jobs          *jobs.Store
	Docker        *docker.Store
	Notifier      *notify.Notifier
	Keys          *repokeys.Store
	SSO           *sso.Service
	Identity      *identity.Service
	ReportMail    *reportmail.Service
	AuthLog       *authlog.Logger
	Retention     *retention.Sweeper
	Mail          *mail.Service
	SchemaVersion int
	Started       time.Time
	UI            http.Handler
}

// API holds handler state.
type API struct {
	cfg        config.Config
	db         *sql.DB
	log        *slog.Logger
	box        *cryptobox.Box
	settings   *settings.Service
	users      *users.Store
	sessions   *auth.SessionStore
	throttle   *auth.Throttle
	recovery   *auth.RecoveryCodes
	passkeys   *auth.Passkeys
	audit      *audit.Recorder
	servers    *servers.Service
	priv       *privsession.Store
	engine     *engine.Engine
	jobs       *jobs.Store
	docker     *docker.Store
	notifier   *notify.Notifier
	keys       *repokeys.Store
	sso        *sso.Service
	identity   *identity.Service
	reportMail *reportmail.Service
	authLog    *authlog.Logger
	sweeper    *retention.Sweeper
	mail       *mail.Service
	schema     int
	started    time.Time
	ops        serverOps
}

// RepositoryDir returns the repository root below the data directory.
func RepositoryDir(dataDir string) string { return filepath.Join(dataDir, "repository") }

// New builds the HTTP handler.
func New(d Deps) http.Handler {
	a := &API{cfg: d.Config, db: d.DB, log: d.Log, box: d.Box, settings: d.Settings, users: d.Users,
		sessions: d.Sessions, throttle: d.Throttle, recovery: d.Recovery, passkeys: d.Passkeys, audit: d.Audit,
		servers: d.Servers, priv: d.Priv, engine: d.Engine, jobs: d.Jobs, docker: d.Docker, notifier: d.Notifier, keys: d.Keys, sso: d.SSO, authLog: d.AuthLog, sweeper: d.Retention, mail: d.Mail, schema: d.SchemaVersion, started: d.Started}
	if a.sso == nil {
		a.sso = sso.New(d.Settings, d.Box, d.DB, d.Log)
	}
	a.reportMail = d.ReportMail
	a.identity = d.Identity
	if a.identity == nil {
		a.identity = identity.New(d.Settings, d.Users, d.Sessions, d.Priv, d.Audit, a.sso, d.Log)
	}

	api := http.NewServeMux()
	admin, operator, viewer := "administrator", "operator", "viewer"

	// Setup (unauthenticated until initialized).
	api.HandleFunc("GET /api/v1/setup/status", a.setupStatus)
	api.HandleFunc("POST /api/v1/setup", a.setup)

	// Authentication.
	api.HandleFunc("GET /api/v1/auth/session", a.sessionInfo)
	api.HandleFunc("POST /api/v1/auth/login", a.loginPassword)
	api.HandleFunc("POST /api/v1/auth/login/recovery", a.loginRecovery)
	api.HandleFunc("POST /api/v1/auth/passkey/login/begin", a.passkeyLoginBegin)
	api.HandleFunc("POST /api/v1/auth/passkey/login/finish", a.passkeyLoginFinish)
	api.Handle("POST /api/v1/auth/logout", a.authed(viewer, a.logout))
	api.Handle("POST /api/v1/auth/step-up/password", a.authed(viewer, a.stepUpPassword))
	api.Handle("POST /api/v1/auth/step-up/passkey/begin", a.authed(viewer, a.stepUpPasskeyBegin))
	api.Handle("POST /api/v1/auth/step-up/passkey/finish", a.authed(viewer, a.stepUpPasskeyFinish))
	api.HandleFunc("GET /api/v1/auth/oidc/start", a.oidcStart)
	api.HandleFunc("GET /api/v1/auth/oidc/callback", a.oidcCallback)
	api.Handle("GET /api/v1/sso/directory", a.authed(admin, a.ssoDirectory))
	api.Handle("POST /api/v1/sso/directory", a.authed(admin, a.ssoDirectoryForm))
	api.Handle("POST /api/v1/sso/check", a.authed(admin, a.ssoCheck))
	api.Handle("POST /api/v1/sso/test", a.authed(admin, a.ssoTestStart))
	api.Handle("GET /api/v1/sso/test", a.authed(admin, a.ssoTestResult))
	api.Handle("POST /api/v1/sso/switch-paths", a.authed(admin, a.ssoSwitchPaths))
	api.Handle("POST /api/v1/sso/sync", a.authed(admin, a.ssoSync))
	api.Handle("GET /api/v1/sso/orphans", a.authed(admin, a.ssoOrphans))
	api.Handle("POST /api/v1/sso/orphans/delete", a.authed(admin, a.ssoOrphansDelete))
	api.Handle("POST /api/v1/sso/precreate/preview", a.authed(admin, a.ssoPrecreatePreview))
	api.Handle("POST /api/v1/sso/precreate", a.authed(admin, a.ssoPrecreate))

	// Own account.
	api.Handle("GET /api/v1/account", a.authed(viewer, a.accountGet))
	api.Handle("PATCH /api/v1/account", a.authed(viewer, a.accountUpdate))
	api.Handle("POST /api/v1/account/password", a.authed(viewer, a.accountPassword))
	api.Handle("GET /api/v1/account/passkeys", a.authed(viewer, a.passkeyList))
	api.Handle("POST /api/v1/account/passkeys/register/begin", a.authed(viewer, a.passkeyRegisterBegin))
	api.Handle("POST /api/v1/account/passkeys/register/finish", a.authed(viewer, a.passkeyRegisterFinish))
	api.Handle("PATCH /api/v1/account/passkeys/{id}", a.authed(viewer, a.passkeyRename))
	api.Handle("DELETE /api/v1/account/passkeys/{id}", a.authed(viewer, a.passkeyDelete))
	api.Handle("POST /api/v1/account/recovery-codes", a.authed(viewer, a.recoveryRegenerate))

	// Users.
	api.Handle("GET /api/v1/users", a.authed(admin, a.userList))
	api.Handle("POST /api/v1/users", a.authed(admin, a.userCreate))
	api.Handle("GET /api/v1/users/{id}", a.authed(admin, a.userGet))
	api.Handle("PATCH /api/v1/users/{id}", a.authed(admin, a.userUpdate))
	api.Handle("DELETE /api/v1/users/{id}", a.authed(admin, a.userDelete))
	api.Handle("POST /api/v1/users/{id}/reset-password", a.authed(admin, a.userResetPassword))
	api.Handle("POST /api/v1/users/{id}/revoke-sessions", a.authed(admin, a.userRevokeSessions))

	// Settings, audit, system.
	api.Handle("GET /api/v1/settings", a.authed(viewer, a.settingsGet))
	api.Handle("PATCH /api/v1/settings/{section}", a.authed(admin, a.settingsUpdate))
	api.Handle("GET /api/v1/retention", a.authed(admin, a.retentionStatus))
	api.Handle("POST /api/v1/retention/run", a.authed(admin, a.retentionRun))
	api.Handle("GET /api/v1/privacy-report", a.authed(admin, a.privacyGet))
	api.Handle("GET /api/v1/privacy-report/markdown", a.authed(admin, a.privacyMarkdown))
	api.Handle("GET /api/v1/audit", a.authed(viewer, a.auditList))
	api.Handle("GET /api/v1/system/info", a.authed(viewer, a.systemInfo))
	api.Handle("POST /api/v1/system/self-check", a.authed(admin, a.systemSelfCheck))
	api.Handle("POST /api/v1/system/recovery-confirmation", a.authed(admin, a.systemRecoveryConfirm))
	api.Handle("GET /api/v1/repository", a.authed(viewer, a.repositoryInfo))
	api.Handle("GET /api/v1/dashboard", a.authed(viewer, a.dashboard))

	// Servers.
	api.Handle("GET /api/v1/servers", a.authed(viewer, a.serverList))
	api.Handle("POST /api/v1/servers", a.authed(admin, a.serverCreate))
	api.Handle("GET /api/v1/servers/{id}", a.authed(viewer, a.serverGet))
	api.Handle("PATCH /api/v1/servers/{id}", a.authed(admin, a.serverUpdate))
	api.Handle("DELETE /api/v1/servers/{id}", a.authed(admin, a.serverDelete))
	api.Handle("POST /api/v1/servers/{id}/test-connection", a.authed(admin, a.serverTestConnection))
	api.Handle("POST /api/v1/servers/{id}/host-key/trust", a.authed(admin, a.serverTrustHostKey))
	api.Handle("PUT /api/v1/servers/{id}/credentials", a.authed(admin, a.serverReplaceCredentials))
	api.Handle("POST /api/v1/servers/{id}/health-check", a.authed(operator, a.serverHealthCheck))
	api.Handle("POST /api/v1/servers/health-check", a.authed(operator, a.serverHealthCheckAll))
	api.Handle("GET /api/v1/servers/{id}/privileged-session", a.authed(admin, a.privilegedGet))
	api.Handle("POST /api/v1/servers/{id}/privileged-session", a.authed(admin, a.privilegedStart))
	api.Handle("DELETE /api/v1/servers/{id}/privileged-session", a.authed(admin, a.privilegedEnd))
	api.Handle("GET /api/v1/servers/{id}/helper", a.authed(viewer, a.helperInfo))
	api.Handle("GET /api/v1/servers/{id}/filesystem", a.authed(admin, a.serverFilesystem))
	api.Handle("GET /api/v1/servers/{id}/docker", a.authed(viewer, a.dockerGet))
	api.Handle("POST /api/v1/servers/{id}/docker/scan", a.authed(admin, a.dockerScan))
	api.Handle("POST /api/v1/servers/{id}/docker/compose-analyze", a.authed(admin, a.dockerComposeAnalyze))

	// Backup jobs, runs and restore points.
	api.Handle("GET /api/v1/jobs", a.authed(viewer, a.jobList))
	api.Handle("POST /api/v1/jobs", a.authed(admin, a.jobCreate))
	api.Handle("POST /api/v1/jobs/validate", a.authed(admin, a.jobValidate))
	api.Handle("POST /api/v1/jobs/preview-scan", a.authed(admin, a.jobPreviewScan))
	api.Handle("POST /api/v1/jobs/schedule-preview", a.authed(viewer, a.jobSchedulePreview))
	api.Handle("GET /api/v1/jobs/{id}", a.authed(viewer, a.jobGet))
	api.Handle("PUT /api/v1/jobs/{id}", a.authed(admin, a.jobUpdate))
	api.Handle("DELETE /api/v1/jobs/{id}", a.authed(admin, a.jobDelete))
	api.Handle("POST /api/v1/jobs/{id}/enable", a.authed(admin, a.jobEnable))
	api.Handle("POST /api/v1/jobs/{id}/disable", a.authed(admin, a.jobDisable))
	api.Handle("POST /api/v1/jobs/{id}/run", a.authed(operator, a.jobRunNow))
	api.Handle("GET /api/v1/jobs/{id}/runs", a.authed(viewer, a.jobRuns))
	api.Handle("GET /api/v1/jobs/{id}/restore-points", a.authed(viewer, a.jobRestorePoints))
	api.Handle("GET /api/v1/runs", a.authed(viewer, a.runList))
	api.Handle("GET /api/v1/runs/{id}", a.authed(viewer, a.runGet))
	api.Handle("GET /api/v1/reports", a.authed(viewer, a.reportList))
	api.Handle("GET /api/v1/reports/{id}", a.authed(viewer, a.reportGet))
	api.Handle("POST /api/v1/reports/mail-test", a.authed(admin, a.reportMailTest))
	api.Handle("POST /api/v1/runs/{id}/cancel", a.authed(operator, a.runCancel))
	api.Handle("PATCH /api/v1/restore-points/{id}", a.authed(admin, a.restorePointUpdate))
	api.Handle("GET /api/v1/restore-points", a.authed(viewer, a.pointList))
	api.Handle("POST /api/v1/restore-points/verify", a.authed(operator, a.pointVerifyScope))
	api.Handle("GET /api/v1/restore-points/{id}", a.authed(viewer, a.pointGet))
	api.Handle("DELETE /api/v1/restore-points/{id}", a.authed(admin, a.pointDelete))
	api.Handle("GET /api/v1/restore-points/{id}/entries", a.authed(viewer, a.pointEntries))
	api.Handle("GET /api/v1/restore-points/{id}/compare", a.authed(viewer, a.pointCompare))
	api.Handle("GET /api/v1/restore-points/{id}/files", a.authed(viewer, a.pointFiles))
	api.Handle("GET /api/v1/restore-points/{id}/stacks", a.authed(viewer, a.pointStacks))
	api.Handle("GET /api/v1/restore-points/{id}/stored-files", a.authed(viewer, a.pointStoredFiles))
	api.Handle("POST /api/v1/restore-points/{id}/verify", a.authed(operator, a.pointVerify))
	api.Handle("GET /api/v1/repository/summary", a.authed(viewer, a.repositorySummary))

	// Restore and export. Restores and exports expose data and
	// are reserved for administrators.
	api.Handle("POST /api/v1/restores/preview", a.authed(admin, a.restorePreview))
	api.Handle("POST /api/v1/restores", a.authed(admin, a.restoreStart))
	api.Handle("GET /api/v1/restores", a.authed(viewer, a.restoreList))
	api.Handle("GET /api/v1/restores/{id}", a.authed(viewer, a.restoreGet))
	api.Handle("POST /api/v1/restores/{id}/cancel", a.authed(admin, a.restoreCancel))
	api.Handle("POST /api/v1/jobs/{id}/test-restore", a.authed(admin, a.jobTestRestore))
	api.Handle("POST /api/v1/restore-points/{id}/exports", a.authed(admin, a.exportCreate))
	api.Handle("GET /api/v1/exports", a.authed(admin, a.exportList))
	api.Handle("GET /api/v1/exports/{id}", a.authed(admin, a.exportGet))
	api.Handle("GET /api/v1/exports/{id}/download", a.authed(admin, a.exportDownload))
	api.Handle("DELETE /api/v1/exports/{id}", a.authed(admin, a.exportDelete))

	// Notifications, encryption, recovery material.
	api.Handle("POST /api/v1/mail/check", a.authed(admin, a.mailCheck))
	api.Handle("POST /api/v1/mail/test", a.authed(admin, a.mailTest))
	api.Handle("GET /api/v1/mail/log", a.authed(admin, a.mailLog))
	api.Handle("POST /api/v1/mail/connect", a.authed(admin, a.mailConnect))
	api.Handle("POST /api/v1/mail/disconnect", a.authed(admin, a.mailDisconnect))
	api.Handle("GET /api/v1/notifications", a.authed(admin, a.notificationList))
	api.Handle("POST /api/v1/jobs/{id}/encrypt", a.authed(admin, a.jobEncrypt))
	api.Handle("POST /api/v1/jobs/{id}/gc", a.authed(admin, a.jobGC))
	api.Handle("GET /api/v1/jobs/{id}/recovery-guide", a.authed(viewer, a.jobRecoveryGuide))
	api.Handle("GET /api/v1/system/recovery-bundle", a.authed(admin, a.recoveryBundle))
	api.Handle("POST /api/v1/servers/{id}/helper/install", a.authed(admin, a.helperInstall))
	api.Handle("DELETE /api/v1/servers/{id}/helper", a.authed(admin, a.helperRemove))
	api.Handle("GET /api/v1/privileged-sessions", a.authed(admin, a.privilegedList))

	api.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "The requested endpoint does not exist.")
	})

	root := http.NewServeMux()
	root.HandleFunc("GET /health", a.health)
	root.HandleFunc("GET /ready", a.ready)
	root.Handle("/api/", requireRequestHeader(api))
	// Called by the identity provider itself, without the request header.
	root.HandleFunc("POST /api/v1/auth/oidc/backchannel-logout", a.oidcBackchannelLogout)
	root.HandleFunc("GET "+sso.LoginPath, a.oidcStart)
	root.HandleFunc("GET "+sso.CallbackPath, a.oidcCallback)
	root.HandleFunc("POST "+sso.BackchannelPath, a.oidcBackchannelLogout)
	root.HandleFunc("GET "+sso.FrontchannelPath, a.oidcFrontchannelLogout)
	root.HandleFunc("GET "+mail.CallbackPath, a.mailCallback)
	if d.UI != nil {
		root.Handle("/", d.UI)
	}
	return a.recoverer(securityHeaders(a.withContext(root)))
}

// health reports liveness: the process runs and the database answers.
func (a *API) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := a.db.PingContext(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unhealthy"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ready additionally verifies that the repository is writable. Migrations
// and the master key are guaranteed at this point because startup aborts
// otherwise.
func (a *API) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	checks := map[string]bool{"database": a.db.PingContext(ctx) == nil, "migrations": a.schema > 0,
		"master_key": a.box != nil, "repository": repositoryWritable(RepositoryDir(a.cfg.DataDir)) == nil}
	status := http.StatusOK
	for _, ok := range checks {
		if !ok {
			status = http.StatusServiceUnavailable
		}
	}
	writeJSON(w, status, map[string]any{"ready": status == http.StatusOK, "checks": checks})
}

func repositoryWritable(dir string) error {
	tmp := filepath.Join(dir, "temp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(tmp, ".ready-*")
	if err != nil {
		return err
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}
