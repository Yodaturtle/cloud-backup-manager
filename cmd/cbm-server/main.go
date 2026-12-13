// Command cbm-server runs the Cloud Backup Manager web application.
package main

import (
	"cloudbackupmanager/internal/authlog"
	"cloudbackupmanager/internal/mail"
	"cloudbackupmanager/internal/netguard"
	"cloudbackupmanager/internal/retention"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/auth"
	"cloudbackupmanager/internal/config"
	"cloudbackupmanager/internal/cryptobox"
	"cloudbackupmanager/internal/database"
	"cloudbackupmanager/internal/docker"
	"cloudbackupmanager/internal/engine"
	"cloudbackupmanager/internal/httpapi"
	"cloudbackupmanager/internal/identity"
	"cloudbackupmanager/internal/jobs"
	"cloudbackupmanager/internal/logging"
	"cloudbackupmanager/internal/notify"
	"cloudbackupmanager/internal/privsession"
	"cloudbackupmanager/internal/repo"
	"cloudbackupmanager/internal/repokeys"
	"cloudbackupmanager/internal/reportmail"
	"cloudbackupmanager/internal/rotate"
	"cloudbackupmanager/internal/servers"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/sshx"
	"cloudbackupmanager/internal/sso"
	"cloudbackupmanager/internal/transport"
	"cloudbackupmanager/internal/users"
	"cloudbackupmanager/internal/version"
	"cloudbackupmanager/internal/webui"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-v":
			fmt.Println(version.Version)
			return
		case "healthcheck":
			// Used by the container HEALTHCHECK; the runtime image has no curl.
			os.Exit(healthcheck())
		case "rotate-master-key":
			if err := rotateMasterKey(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "rotate-master-key: %v\n", err)
				os.Exit(1)
			}
			return
		}
	}
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "cloud-backup-manager: startup failed: %v\n", err)
		os.Exit(1)
	}
}

func healthcheck() int {
	addr := os.Getenv("APP_LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	if addr[0] == ':' {
		addr = "127.0.0.1" + addr
	}
	c := http.Client{Timeout: 4 * time.Second}
	resp, err := c.Get("http://" + addr + "/health")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

// dataDirs are created below APP_DATA_DIR on startup.
var dataDirs = []string{"database", "database/backups", "repository", "repository/jobs", "repository/temp", "logs", "cache"}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("invalid configuration:\n%w", err)
	}
	for _, d := range dataDirs {
		if err := os.MkdirAll(filepath.Join(cfg.DataDir, d), 0o700); err != nil {
			return fmt.Errorf("cannot create data directory %s: %w", filepath.Join(cfg.DataDir, d), err)
		}
	}
	logFile, err := logging.OpenRotating(filepath.Join(cfg.DataDir, "logs", "application.log"), 20<<20, 0)
	var out io.Writer = os.Stdout
	if err == nil {
		out = io.MultiWriter(os.Stdout, logFile)
		defer logFile.Close()
	}
	log := logging.New(out, cfg.LogLevel)
	slog.SetDefault(log)
	if err != nil {
		log.Warn("log file unavailable, logging to stdout only", "error", err)
	}

	// The master key is mandatory: without it no credential can be stored
	// or read, and there is deliberately no plaintext fallback.
	rawKey, err := cryptobox.LoadMasterKeyFile(cfg.MasterKeyFile)
	if err != nil {
		return fmt.Errorf("master key (%s): %w", cfg.MasterKeyFile, err)
	}
	box, err := cryptobox.New(rawKey)
	cryptobox.Zero(rawKey)
	if err != nil {
		return fmt.Errorf("master key: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// The lock keeps the offline key rotation from running concurrently.
	lock, err := lockDataDir(cfg.DataDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	db, err := database.Open(filepath.Join(cfg.DataDir, "database", "cloud-backup-manager.db"))
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer db.Close()
	schema, err := database.Migrate(ctx, db, filepath.Join(cfg.DataDir, "database", "backups"))
	if err != nil {
		return fmt.Errorf("database migration: %w", err)
	}
	if err := rotate.EnsureKeyCheck(ctx, db, box); err != nil {
		return fmt.Errorf("master key: %w", err)
	}

	ssoSecret := mail.ReadEnv("APP_SSO_CLIENT_SECRET")
	settings.SSOSecretFromEnv = ssoSecret != ""
	st, err := settings.Load(ctx, db, cfg)
	if err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	userStore := users.NewStore(db)
	rec := audit.NewRecorder(db, log)
	priv := privsession.NewStore(func() (time.Duration, time.Duration) {
		s := st.Get().Security
		return time.Duration(s.PrivilegedIdleMinutes) * time.Minute, time.Duration(s.PrivilegedAbsoluteMinutes) * time.Minute
	})
	sessions := auth.NewSessionStore(db)
	throttle := auth.NewThrottle(db)
	passkeys := auth.NewPasskeys(db, userStore)
	srvService := servers.NewService(servers.NewStore(db, box), priv, rec, log)
	jobStore := jobs.NewStore(db)
	eng := engine.New(engine.NewStore(db), jobStore, srvService, repo.New(filepath.Join(cfg.DataDir, "repository")), rec, st, log)
	dockerStore := docker.NewStore(db)
	eng.SetDocker(dockerStore)
	// Outgoing connections to addresses from settings (identity provider,
	// mail server, token endpoints) are checked; SSH is not affected.
	guard := netguard.New(func() []netip.Prefix {
		list, _ := config.ParseCIDRList(strings.Join(st.Get().Security.OutboundAllow, ","))
		return list
	})
	guard.AllowLoopback = cfg.DevAllowLoopback
	if cfg.DevAllowLoopback {
		log.Warn("APP_DEV_ALLOW_LOOPBACK is set: loopback targets are allowed (development only)")
	}
	notifier := notify.New(db, st, box, log)
	mailer := mail.New(db, st, box, log)
	mailer.Env = mail.EnvFromOS()
	mailer.HTTP = guard.Client(30 * time.Second)
	mailer.Dial = guard.DialContext
	notifier.Mail = mailer
	eng.SetNotifier(notifier)
	keyStore := repokeys.New(db, box)
	eng.SetKeys(keyStore)
	eng.SetTransport(transport.New(db, box))
	srvService.OnHealth = func(ctx context.Context, srv *servers.Server) {
		msg := notify.Message{Entity: srv.Name, Detail: srv.StatusMessage, Link: "/servers/" + srv.ID}
		for event, code := range map[string]string{"host_key_changed": sshx.CodeHostKeyChanged, "helper_unsupported": servers.CodeHelperUnsupported} {
			if srv.StatusCode == code {
				notifier.Raise(ctx, event, "server", srv.ID, msg)
			} else if srv.Status == servers.StatusHealthy || srv.Status == servers.StatusWarning {
				notifier.Resolve(ctx, event, "server", srv.ID, msg)
			}
		}
	}
	eng.Recover(ctx)

	var appLog retention.Rotator
	if logFile != nil {
		appLog = logFile
	}
	sweeper := retention.New(db, st, rec, log, appLog)

	authLoc, _ := time.LoadLocation(cfg.DefaultTimezone)
	authLog := authlog.Open(cfg.AuthLogFile, authLoc, log)
	defer authLog.Close()
	if cfg.AuthLogFile != "" {
		log.Info("sign-in log enabled", "path", cfg.AuthLogFile)
	}

	ssoService := sso.New(st, box, db, log)
	ssoService.HTTP = guard.Client(15 * time.Second)
	ssoService.EnvSecret = ssoSecret
	identityService := identity.New(st, userStore, sessions, priv, rec, ssoService, log)
	reportMail := reportmail.New(st, db, eng.Store(), jobStore, mailer, log)
	eng.OnReport = reportMail.OnReport

	handler := httpapi.New(httpapi.Deps{
		Config: cfg, DB: db, Log: log, Box: box, Settings: st, Users: userStore, Sessions: sessions,
		Throttle: throttle, Recovery: auth.NewRecoveryCodes(db, box), Passkeys: passkeys, Audit: rec,
		Servers: srvService, Priv: priv, Engine: eng, Jobs: jobStore, Docker: dockerStore, Notifier: notifier, Keys: keyStore, SSO: ssoService, Identity: identityService, ReportMail: reportMail, AuthLog: authLog, Retention: sweeper, Mail: mailer, SchemaVersion: schema, Started: time.Now(), UI: webui.Handler(),
	})

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	go maintenance(ctx, log, st, sessions, throttle, passkeys, priv)
	sweeper.Start(ctx)
	mailer.Start(ctx)
	eng.Start(ctx)
	eng.StartScheduler(ctx)
	go monitorServers(ctx, log, srvService)
	identityService.Start(ctx)
	reportMail.Start(ctx)

	rec.Record(ctx, audit.Event{Action: "system.started", Category: audit.CategorySystem, EntityType: "system",
		Success: true, Metadata: map[string]any{"version": version.Version, "schema_version": schema}})
	log.Info("cloud backup manager started", "version", version.Version, "listen", cfg.ListenAddr,
		"data_dir", cfg.DataDir, "schema_version", schema, "master_key_id", box.KeyID())

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("http server: %w", err)
		}
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Warn("graceful shutdown incomplete", "error", err)
	}
	// Running backups are canceled by ctx; wait until they recorded their
	// final state.
	eng.Wait()
	priv.EndAll()
	return nil
}

// maintenance periodically removes expired sessions, throttle entries,
// passkey ceremonies and privileged sessions.
func maintenance(ctx context.Context, log *slog.Logger, st *settings.Service, sessions *auth.SessionStore,
	throttle *auth.Throttle, passkeys *auth.Passkeys, priv *privsession.Store) {
	fast := time.NewTicker(30 * time.Second)
	slow := time.NewTicker(10 * time.Minute)
	defer fast.Stop()
	defer slow.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-fast.C:
			priv.Sweep()
			passkeys.CleanupCeremonies()
		case <-slow.C:
			a := st.Get().Authentication
			if err := sessions.Cleanup(ctx, auth.SessionPolicy{Idle: time.Duration(a.SessionIdleHours) * time.Hour,
				Absolute: time.Duration(a.SessionAbsoluteDays) * 24 * time.Hour}); err != nil {
				log.Warn("session cleanup failed", "error", err)
			}
			if err := throttle.Cleanup(ctx, time.Duration(a.LoginWindowMinutes)*time.Minute); err != nil {
				log.Warn("throttle cleanup failed", "error", err)
			}
		}
	}
}

// monitorServers runs health checks of all configured servers every 15
// minutes, so host key changes and helper problems are noticed
// without a backup run.
func monitorServers(ctx context.Context, log *slog.Logger, svc *servers.Service) {
	t := time.NewTicker(15 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		list, err := svc.Store().List(ctx)
		if err != nil {
			continue
		}
		for _, srv := range list {
			if srv.SetupState == servers.SetupNew || ctx.Err() != nil {
				continue
			}
			c, cancel := context.WithTimeout(ctx, 2*time.Minute)
			if _, err := svc.HealthCheck(c, srv.ID); err != nil {
				log.Debug("periodic health check failed", "server", srv.ID, "error", err)
			}
			cancel()
		}
	}
}

// lockDataDir takes an exclusive lock on the data directory; it fails if
// another process (application or rotation) holds it.
func lockDataDir(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, "database", "app.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("the data directory is in use by another cloud-backup-manager process (stop the application first)")
	}
	return f, nil
}

// rotateMasterKey re-wraps all secrets for a new master key. The
// application must be stopped; a database backup is written first.
//
//	cbm-server rotate-master-key --new-key-file /run/secrets/app_master_key_new
func rotateMasterKey(args []string) error {
	if len(args) != 2 || args[0] != "--new-key-file" {
		return fmt.Errorf("usage: cbm-server rotate-master-key --new-key-file <path>")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	lock, err := lockDataDir(cfg.DataDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	load := func(p string) (*cryptobox.Box, error) {
		raw, err := cryptobox.LoadMasterKeyFile(p)
		if err != nil {
			return nil, err
		}
		defer cryptobox.Zero(raw)
		return cryptobox.New(raw)
	}
	oldBox, err := load(cfg.MasterKeyFile)
	if err != nil {
		return fmt.Errorf("current key: %w", err)
	}
	newBox, err := load(args[1])
	if err != nil {
		return fmt.Errorf("new key: %w", err)
	}
	if oldBox.KeyID() == newBox.KeyID() {
		return fmt.Errorf("the new key is identical to the current key")
	}
	ctx := context.Background()
	db, err := database.Open(filepath.Join(cfg.DataDir, "database", "cloud-backup-manager.db"))
	if err != nil {
		return err
	}
	defer db.Close()
	backups := filepath.Join(cfg.DataDir, "database", "backups")
	if _, err := database.Migrate(ctx, db, backups); err != nil {
		return err
	}
	os.MkdirAll(backups, 0o700)
	backup := filepath.Join(backups, "before-key-rotation-"+time.Now().UTC().Format("20060102T150405Z")+".sqlite")
	if _, err := db.ExecContext(ctx, "VACUUM INTO '"+strings.ReplaceAll(backup, "'", "''")+"'"); err != nil {
		return fmt.Errorf("database backup: %w", err)
	}
	rep, err := rotate.Rotate(ctx, db, oldBox, newBox)
	if err != nil {
		return err
	}
	fmt.Printf(`Master key rotated (key ID %s -> %s).
  server credentials re-encrypted: %d
  repository keys re-wrapped:      %d
  settings secrets re-encrypted:   %d
  queued mails re-encrypted:       %d
  recovery codes removed:          %d (users must generate new ones)
  sessions ended:                  %d
Database backup (readable with the OLD key only): %s

Next steps:
  1. Replace the master key file with the new key (keep the old one until
     the application started successfully, then destroy it together with
     the backup above).
  2. Start the application and create a new recovery bundle.
`, oldBox.KeyID(), newBox.KeyID(), rep.ServerSecrets, rep.RepositoryKeys, rep.SettingsSecrets, rep.QueuedMails, rep.RecoveryCodes, rep.SessionsRemoved, backup)
	return nil
}
