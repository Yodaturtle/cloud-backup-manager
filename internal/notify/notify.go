// Package notify sends e-mail notifications with deduplication and
// recovery messages.
package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"cloudbackupmanager/internal/cryptobox"
	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/ids"
	"cloudbackupmanager/internal/mail"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/version"
)

// Message describes an event occurrence.
type Message struct {
	// Entity is shown in the subject (job, server or restore name).
	Entity string
	// Detail is a short technical reason (error code and message).
	Detail string
	// Link is a path of the web UI, e.g. /jobs/<id>.
	Link string
}

// Mailer is the central mail module.
type Mailer interface {
	Send(ctx context.Context, m mail.Message, mc mail.Context) error
}

// Notifier records notification states and sends mails.
type Notifier struct {
	db       *sql.DB
	settings *settings.Service
	box      *cryptobox.Box
	log      *slog.Logger
	// Mail delivers the messages; without it nothing is sent.
	Mail Mailer
}

// New creates a notifier; set Mail to deliver messages.
func New(db *sql.DB, st *settings.Service, box *cryptobox.Box, log *slog.Logger) *Notifier {
	return &Notifier{db: db, settings: st, box: box, log: log}
}

// Notification is an entry of the notification history.
type Notification struct {
	ID         string     `json:"id"`
	Event      string     `json:"event"`
	EntityType string     `json:"entity_type"`
	EntityID   string     `json:"entity_id"`
	Title      string     `json:"title"`
	State      string     `json:"state"`
	OpenedAt   time.Time  `json:"opened_at"`
	LastSentAt *time.Time `json:"last_sent_at"`
	ResolvedAt *time.Time `json:"resolved_at"`
	SendError  string     `json:"send_error"`
}

// Raise opens an alert for (event, entity) and sends a mail unless an
// open alert already exists (deduplication).
func (n *Notifier) Raise(ctx context.Context, event, entityType, entityID string, msg Message) {
	if n == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	var existing string
	err := n.db.QueryRowContext(ctx, `SELECT id FROM notifications WHERE event_type = ? AND entity_type = ? AND entity_id = ? AND state = 'open'`,
		event, entityType, entityID).Scan(&existing)
	if err == nil {
		return
	}
	id := ids.New()
	title := subject(n.lang(), event, false, msg.Entity)
	if _, err := n.db.ExecContext(ctx, `INSERT INTO notifications (id, event_type, entity_type, entity_id, title, state, opened_at)
		VALUES (?, ?, ?, ?, ?, 'open', ?)`, id, event, entityType, entityID, title, dbtime.Now()); err != nil {
		n.log.Warn("notification state not stored", "error", err)
		return
	}
	n.deliver(ctx, id, event, false, msg)
}

// Resolve closes an open alert and optionally sends a recovery mail.
func (n *Notifier) Resolve(ctx context.Context, event, entityType, entityID string, msg Message) {
	if n == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	var id string
	if err := n.db.QueryRowContext(ctx, `SELECT id FROM notifications WHERE event_type = ? AND entity_type = ? AND entity_id = ? AND state = 'open'`,
		event, entityType, entityID).Scan(&id); err != nil {
		return
	}
	n.db.ExecContext(ctx, `UPDATE notifications SET state = 'resolved', resolved_at = ? WHERE id = ?`, dbtime.Now(), id)
	if n.settings.Get().Notifications.SendRecovery && recoverable(event) {
		n.deliver(ctx, id, event, true, msg)
	}
}

func recoverable(event string) bool {
	return event != "restore_failed"
}

func (n *Notifier) lang() string {
	if n.settings.Get().General.DefaultLanguage == "en" {
		return "en"
	}
	return "de"
}

// deliver sends the mail if notifications and the event are enabled and
// records the result.
func (n *Notifier) deliver(ctx context.Context, id, event string, recovered bool, msg Message) {
	cfg := n.settings.Get().Notifications
	if !cfg.Enabled || !cfg.Events[event] || len(cfg.Recipients) == 0 {
		return
	}
	if n.Mail == nil {
		return
	}
	lang := n.lang()
	body := render(lang, event, recovered, msg, n.settings.Get().General.ExternalURL, n.settings.Get().General.ApplicationName)
	err := n.Mail.Send(ctx, mail.Message{To: cfg.Recipients, Subject: subject(lang, event, recovered, msg.Entity), Body: body},
		mail.Context{Trigger: "notification." + event})
	if err != nil {
		n.log.Warn("notification not sent", "event", event, "error", err)
		n.db.ExecContext(ctx, `UPDATE notifications SET send_error = ? WHERE id = ?`, truncate(err.Error(), 300), id)
		return
	}
	n.db.ExecContext(ctx, `UPDATE notifications SET last_sent_at = ?, send_error = '' WHERE id = ?`, dbtime.Now(), id)
}

// List returns recent notifications.
func (n *Notifier) List(ctx context.Context, limit int) ([]Notification, error) {
	rows, err := n.db.QueryContext(ctx, `SELECT id, event_type, entity_type, entity_id, title, state, opened_at, last_sent_at, resolved_at, send_error
		FROM notifications ORDER BY opened_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Notification{}
	for rows.Next() {
		var x Notification
		var opened string
		var sent, resolved sql.NullString
		if err := rows.Scan(&x.ID, &x.Event, &x.EntityType, &x.EntityID, &x.Title, &x.State, &opened, &sent, &resolved, &x.SendError); err != nil {
			return nil, err
		}
		x.OpenedAt, x.LastSentAt, x.ResolvedAt = dbtime.Parse(opened), dbtime.ParseNull(sent), dbtime.ParseNull(resolved)
		out = append(out, x)
	}
	return out, rows.Err()
}

var titles = map[string][2]string{ // de, en
	"backup_failed":        {"Backup fehlgeschlagen", "Backup failed"},
	"sla":                  {"Keine erfolgreiche Sicherung im erwarteten Zeitraum", "No successful backup within the SLA"},
	"host_key_changed":     {"Host-Key hat sich geändert", "Host key changed"},
	"helper_unsupported":   {"Remote-Helper muss aktualisiert werden", "Remote helper update required"},
	"repository_low_space": {"Wenig freier Speicher im Repository", "Repository low on space"},
	"verification_failed":  {"Prüfung eines Wiederherstellungspunkts fehlgeschlagen", "Restore point verification failed"},
	"verification_overdue": {"Prüfung der Wiederherstellungspunkte überfällig", "Restore point verification overdue"},
	"restore_failed":       {"Wiederherstellung fehlgeschlagen", "Restore failed"},
	"docker_drift":         {"Docker-Konfiguration geändert", "Docker configuration changed"},
}

func subject(lang, event string, recovered bool, entity string) string {
	i := 0
	if lang == "en" {
		i = 1
	}
	t := titles[event][i]
	if recovered {
		t = map[string]string{"de": "Wieder in Ordnung: ", "en": "Recovered: "}[lang] + t
	}
	if entity != "" {
		t += " – " + entity
	}
	return "[Cloud Backup Manager] " + t
}

func render(lang, event string, recovered bool, msg Message, externalURL, appName string) string {
	var b strings.Builder
	i := 0
	if lang == "en" {
		i = 1
	}
	title := titles[event][i]
	if recovered {
		if lang == "en" {
			fmt.Fprintf(&b, "The following problem has been resolved:\n%s\n", title)
		} else {
			fmt.Fprintf(&b, "Das folgende Problem ist behoben:\n%s\n", title)
		}
	} else {
		fmt.Fprintf(&b, "%s\n", title)
	}
	if msg.Entity != "" {
		fmt.Fprintf(&b, "\n%s: %s\n", map[string]string{"de": "Betroffen", "en": "Affected"}[lang], msg.Entity)
	}
	if msg.Detail != "" && !recovered {
		fmt.Fprintf(&b, "%s: %s\n", map[string]string{"de": "Details", "en": "Details"}[lang], msg.Detail)
	}
	fmt.Fprintf(&b, "%s: %s\n", map[string]string{"de": "Zeit", "en": "Time"}[lang], time.Now().UTC().Format("2006-01-02 15:04 UTC"))
	b.WriteString("\n" + footer(lang, externalURL, msg.Link))
	_ = appName
	return b.String()
}

func footer(lang, externalURL, link string) string {
	var b strings.Builder
	if externalURL != "" {
		fmt.Fprintf(&b, "%s: %s%s\n", map[string]string{"de": "Öffnen", "en": "Open"}[lang], strings.TrimSuffix(externalURL, "/"), link)
	}
	fmt.Fprintf(&b, "-- \nCloud Backup Manager %s\n", version.Version)
	return b.String()
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
