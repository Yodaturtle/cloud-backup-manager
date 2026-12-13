// Package mail is the central mail module. Every message of the
// application goes through Send: the module applies the operating mode
// (off, simulation, live), queues the message persistently, delivers it
// with retries over the configured transport and writes the mail log
// (without message content).
package mail

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"cloudbackupmanager/internal/cryptobox"
	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/ids"
	"cloudbackupmanager/internal/settings"
)

// Encryption contexts of the stored secrets and of queued messages.
const (
	PasswordContext      = "smtp-password"
	AppSecretContext     = "smtp-oauth-secret"
	AccountSecretContext = "mail-account-secret"
	RefreshContext       = "mail-account-refresh"
	queueContext         = "mail-queue"
)

// Status values of the mail log.
const (
	StatusSent      = "sent"
	StatusSimulated = "simulated"
	StatusNotSent   = "not_sent"
	StatusQueued    = "queued"
	StatusFailed    = "failed"
)

// retryDelays are the waits before the second, third and fourth attempt.
var retryDelays = []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute}

// Message is one mail to one or more recipients. Personal messages are
// sent with one recipient each.
type Message struct {
	To      []string
	Subject string
	Body    string // plain text
	// HTML is an optional alternative of the body.
	HTML string
}

// Context describes who or what caused a message.
type Context struct {
	Trigger  string // stable key, e.g. "notification.backup_failed"
	Username string // empty for the system
}

// DialFunc opens a network connection (checked by the address guard).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Env holds secrets from the environment; they take precedence over the
// stored ones.
type Env struct {
	SMTPPassword  string
	AppSecret     string
	AccountSecret string
}

// EnvFromOS reads APP_MAIL_SMTP_PASSWORD, APP_MAIL_APP_SECRET and
// APP_MAIL_ACCOUNT_SECRET, each also as …_FILE.
func EnvFromOS() Env {
	read := ReadEnv
	return Env{SMTPPassword: read("APP_MAIL_SMTP_PASSWORD"), AppSecret: read("APP_MAIL_APP_SECRET"), AccountSecret: read("APP_MAIL_ACCOUNT_SECRET")}
}

// ReadEnv returns the value of an environment variable or of the file
// named by <name>_FILE.
func ReadEnv(name string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	if f := os.Getenv(name + "_FILE"); f != "" {
		if b, err := os.ReadFile(f); err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	return ""
}

// Service is the mail module.
type Service struct {
	db       *sql.DB
	settings *settings.Service
	box      *cryptobox.Box
	log      *slog.Logger
	Env      Env
	HTTP     *http.Client
	Dial     DialFunc
	// GraphBase and LoginBase are the Microsoft endpoints (replaced in tests).
	GraphBase string
	LoginBase string
	// TLSRoots replaces the system CA pool (tests).
	TLSRoots *x509.CertPool

	kick   chan struct{}
	mu     sync.Mutex
	tokens map[string]cachedToken
	states map[string]*oauthState
}

type cachedToken struct {
	token   string
	expires time.Time
}

// New creates the mail module.
func New(db *sql.DB, st *settings.Service, box *cryptobox.Box, log *slog.Logger) *Service {
	return &Service{db: db, settings: st, box: box, log: log, HTTP: &http.Client{Timeout: 30 * time.Second},
		Dial: (&net.Dialer{Timeout: 15 * time.Second}).DialContext, GraphBase: "https://graph.microsoft.com",
		LoginBase: "https://login.microsoftonline.com", kick: make(chan struct{}, 1),
		tokens: map[string]cachedToken{}, states: map[string]*oauthState{}}
}

// Seal encrypts a secret for storage in the settings.
func (s *Service) Seal(secret, context string) string {
	return hex.EncodeToString(s.box.Seal([]byte(secret), context))
}

func (s *Service) open(enc, context string) (string, error) {
	if enc == "" {
		return "", nil
	}
	raw, err := hex.DecodeString(enc)
	if err != nil {
		return "", err
	}
	b, err := s.box.Open(raw, context)
	return string(b), err
}

// Error is a delivery error with a stable reason code for the interface.
type Error struct {
	Code   string
	Detail string
}

func (e *Error) Error() string { return e.Code + ": " + e.Detail }

func fail(code string, err error) error {
	d := ""
	if err != nil {
		d = strings.TrimSpace(err.Error())
	}
	if len(d) > 500 {
		d = d[:500]
	}
	return &Error{Code: code, Detail: d}
}

// Code returns the reason code of err ("MAIL_FAILED" if unknown).
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return "MAIL_FAILED"
}

// payload is the queued message (encrypted at rest).
type payload struct {
	To        []string `json:"to"`
	Subject   string   `json:"subject"`
	Body      string   `json:"body"`
	HTML      string   `json:"html,omitempty"`
	MessageID string   `json:"message_id"`
}

func messageID(from string) string {
	b := make([]byte, 12)
	rand.Read(b)
	domain := "localhost"
	if at := strings.LastIndexByte(from, '@'); at >= 0 {
		domain = from[at+1:]
	}
	return hex.EncodeToString(b) + "@" + domain
}

func transportName(cfg settings.Mail) string {
	if cfg.Transport == "ms_account" {
		return cfg.Transport + "/" + cfg.AccountRoute
	}
	return cfg.Transport
}

// Send records and delivers a message according to the operating mode.
// Each recipient gets an own message, so addresses are not disclosed.
// The error is only set for internal failures; delivery errors end up in
// the mail log.
func (s *Service) Send(ctx context.Context, m Message, mc Context) error {
	cfg := s.settings.Get().Mail
	var firstErr error
	for _, to := range m.To {
		p := payload{To: []string{to}, Subject: m.Subject, Body: m.Body, HTML: m.HTML, MessageID: messageID(cfg.FromAddress)}
		status := StatusQueued
		switch {
		case cfg.Mode == "off":
			status = StatusNotSent
		case cfg.Mode == "simulation":
			// Everything up to the transport: the message is built but not handed over.
			if _, err := build(cfg, p); err != nil {
				status = StatusFailed
			} else {
				status = StatusSimulated
			}
		case !cfg.Verified():
			status = StatusFailed
		}
		id, err := s.record(ctx, "message", mc, cfg, p, status)
		if err != nil {
			firstErr = err
			continue
		}
		if status != StatusQueued {
			if status == StatusFailed && cfg.Mode == "live" {
				s.finish(ctx, id, StatusFailed, 0, "the delivery settings have not been checked")
			}
			continue
		}
		raw, _ := json.Marshal(p)
		if _, err := s.db.ExecContext(ctx, `INSERT INTO mail_queue (log_id, payload_enc, next_attempt_at) VALUES (?, ?, ?)`,
			id, s.box.Seal(raw, queueContext), dbtime.Now()); err != nil {
			firstErr = err
		}
	}
	select {
	case s.kick <- struct{}{}:
	default:
	}
	return firstErr
}

func (s *Service) record(ctx context.Context, kind string, mc Context, cfg settings.Mail, p payload, status string) (string, error) {
	id := ids.New()
	recipients := p.To
	if recipients == nil {
		recipients = []string{}
	}
	to, _ := json.Marshal(recipients)
	messageID := ""
	if p.MessageID != "" {
		messageID = "<" + p.MessageID + ">"
	}
	now := dbtime.Now()
	_, err := s.db.ExecContext(ctx, `INSERT INTO mail_log (id, created_at, updated_at, kind, trigger, username, from_address, from_name, to_json,
		reply_to, subject, message_id, transport, mode, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, now, now, kind, mc.Trigger, mc.Username, cfg.FromAddress, cfg.FromName, string(to), cfg.ReplyTo, p.Subject, messageID,
		transportName(cfg), cfg.Mode, status)
	return id, err
}

func (s *Service) finish(ctx context.Context, id, status string, attempts int, response string) {
	if len(response) > 1000 {
		response = response[:1000]
	}
	s.db.ExecContext(ctx, `UPDATE mail_log SET status = ?, attempts = ?, response = ?, updated_at = ? WHERE id = ?`,
		status, attempts, response, dbtime.Now(), id)
}

// Start runs the queue: due messages are delivered at once and retried
// after 1, 5 and 30 minutes. The Microsoft account connection is renewed
// weekly.
func (s *Service) Start(ctx context.Context) {
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			s.ProcessQueue(ctx, time.Now())
			s.renewIfDue(ctx, time.Now())
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-s.kick:
			}
		}
	}()
}

// ProcessQueue delivers all due messages once.
func (s *Service) ProcessQueue(ctx context.Context, now time.Time) {
	rows, err := s.db.QueryContext(ctx, `SELECT q.log_id, q.payload_enc, l.attempts FROM mail_queue q JOIN mail_log l ON l.id = q.log_id
		WHERE q.next_attempt_at <= ? ORDER BY q.next_attempt_at LIMIT 50`, dbtime.Format(now))
	if err != nil {
		s.log.Error("mail queue cannot be read", "error", err)
		return
	}
	type item struct {
		id       string
		enc      []byte
		attempts int
	}
	var items []item
	for rows.Next() {
		var it item
		if rows.Scan(&it.id, &it.enc, &it.attempts) == nil {
			items = append(items, it)
		}
	}
	rows.Close()
	cfg := s.settings.Get().Mail
	for _, it := range items {
		var p payload
		raw, err := s.box.Open(it.enc, queueContext)
		if err == nil {
			err = json.Unmarshal(raw, &p)
		}
		attempts := it.attempts + 1
		if err == nil {
			if cfg.Mode != "live" || !cfg.Verified() {
				err = fail("MAIL_NOT_LIVE", errors.New("mail delivery was switched off or changed before the message was sent"))
				attempts = len(retryDelays) + 1
			} else {
				dctx, cancel := context.WithTimeout(ctx, 90*time.Second)
				var resp string
				resp, err = s.deliver(dctx, cfg, p)
				cancel()
				if err == nil {
					s.finish(ctx, it.id, StatusSent, attempts, resp)
					s.db.ExecContext(ctx, `DELETE FROM mail_queue WHERE log_id = ?`, it.id)
					continue
				}
			}
		}
		if attempts > len(retryDelays) {
			s.finish(ctx, it.id, StatusFailed, attempts, err.Error())
			s.db.ExecContext(ctx, `DELETE FROM mail_queue WHERE log_id = ?`, it.id)
			continue
		}
		s.finish(ctx, it.id, StatusQueued, attempts, err.Error())
		s.db.ExecContext(ctx, `UPDATE mail_queue SET next_attempt_at = ? WHERE log_id = ?`,
			dbtime.Format(now.Add(retryDelays[attempts-1])), it.id)
	}
}

// Check tests the stored delivery settings without sending anything and
// marks them as verified on success.
func (s *Service) Check(ctx context.Context, username string) error {
	cfg := s.settings.Get().Mail
	err := s.check(ctx, cfg)
	status, resp := StatusSent, "OK"
	if err != nil {
		status, resp = StatusFailed, err.Error()
	}
	id, _ := s.record(ctx, "check", Context{Trigger: "mail.check", Username: username}, cfg, payload{}, status)
	s.finish(ctx, id, status, 1, resp)
	if err != nil {
		return err
	}
	hash := cfg.DeliveryHash()
	return s.settings.UpdateMail(ctx, func(m *settings.Mail) {
		m.CheckedHash, m.CheckedAt = hash, dbtime.Now()
	})
}

// SendTest delivers a test message at once, in every operating mode.
func (s *Service) SendTest(ctx context.Context, to, username, subject, body string) error {
	cfg := s.settings.Get().Mail
	p := payload{To: []string{to}, Subject: subject, Body: body, MessageID: messageID(cfg.FromAddress)}
	id, err := s.record(ctx, "test", Context{Trigger: "mail.test", Username: username}, cfg, p, StatusQueued)
	if err != nil {
		return err
	}
	resp, err := s.deliver(ctx, cfg, p)
	if err != nil {
		s.finish(ctx, id, StatusFailed, 1, err.Error())
		return err
	}
	s.finish(ctx, id, StatusSent, 1, resp)
	return nil
}

// Entry is one line of the mail log.
type Entry struct {
	ID          string    `json:"id"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	Kind        string    `json:"kind"`
	Trigger     string    `json:"trigger"`
	Username    string    `json:"username"`
	FromAddress string    `json:"from_address"`
	FromName    string    `json:"from_name"`
	To          []string  `json:"to"`
	Cc          []string  `json:"cc"`
	Bcc         []string  `json:"bcc"`
	ReplyTo     string    `json:"reply_to"`
	Subject     string    `json:"subject"`
	MessageID   string    `json:"message_id"`
	Transport   string    `json:"transport"`
	Mode        string    `json:"mode"`
	Status      string    `json:"status"`
	Attempts    int       `json:"attempts"`
	Response    string    `json:"response"`
	Attachments []string  `json:"attachments"`
}

// List returns the newest log entries.
func (s *Service) List(ctx context.Context, limit int) ([]Entry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, created_at, updated_at, kind, trigger, username, from_address, from_name, to_json, cc_json,
		bcc_json, reply_to, subject, message_id, transport, mode, status, attempts, response, attachments_json
		FROM mail_log ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		var e Entry
		var created, updated, to, cc, bcc, att string
		if err := rows.Scan(&e.ID, &created, &updated, &e.Kind, &e.Trigger, &e.Username, &e.FromAddress, &e.FromName, &to, &cc, &bcc,
			&e.ReplyTo, &e.Subject, &e.MessageID, &e.Transport, &e.Mode, &e.Status, &e.Attempts, &e.Response, &att); err != nil {
			return nil, err
		}
		e.CreatedAt, e.UpdatedAt = dbtime.Parse(created), dbtime.Parse(updated)
		for _, x := range []struct {
			raw string
			dst *[]string
		}{{to, &e.To}, {cc, &e.Cc}, {bcc, &e.Bcc}, {att, &e.Attachments}} {
			json.Unmarshal([]byte(x.raw), x.dst)
			if *x.dst == nil {
				*x.dst = []string{}
			}
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Alerts lists conditions an administrator must act on.
func (s *Service) Alerts(now time.Time) []string {
	cfg := s.settings.Get().Mail
	var out []string
	if cfg.Mode == "simulation" {
		out = append(out, "MAIL_SIMULATION")
	}
	if cfg.Transport == "ms_account" && cfg.AccountExpired {
		out = append(out, "MAIL_ACCOUNT_EXPIRED")
	}
	exp := ""
	switch cfg.Transport {
	case "smtp":
		exp = cfg.SMTPPasswordExpires
	case "m365_app":
		exp = cfg.AppSecretExpires
	case "ms_account":
		exp = cfg.AccountSecretExpires
	}
	if t, err := time.Parse("2006-01-02", exp); err == nil && cfg.Mode != "off" && t.Sub(now) < 30*24*time.Hour {
		out = append(out, "MAIL_SECRET_EXPIRES")
	}
	return out
}

func (s *Service) secret(cfg settings.Mail, kind string) (string, error) {
	var env, enc, ctx string
	switch kind {
	case "smtp":
		env, enc, ctx = s.Env.SMTPPassword, cfg.SMTPPasswordEnc, PasswordContext
	case "app":
		env, enc, ctx = s.Env.AppSecret, cfg.AppSecretEnc, AppSecretContext
	default:
		env, enc, ctx = s.Env.AccountSecret, cfg.AccountSecretEnc, AccountSecretContext
	}
	if env != "" {
		return env, nil
	}
	v, err := s.open(enc, ctx)
	if err != nil {
		return "", fail("MAIL_SECRET", errors.New("the stored secret cannot be decrypted"))
	}
	return v, nil
}

func checkDomain(cfg settings.Mail) error {
	if cfg.FromAddress == "" {
		return fail("MAIL_INCOMPLETE", errors.New("sender address missing"))
	}
	return nil
}
