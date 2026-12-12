package notify

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"cloudbackupmanager/internal/config"
	"cloudbackupmanager/internal/mail"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/testutil"
)

type sent struct{ to, subject, body string }

type fakeMailer struct{ mails *[]sent }

func (f fakeMailer) Send(_ context.Context, m mail.Message, mc mail.Context) error {
	*f.mails = append(*f.mails, sent{strings.Join(m.To, ","), m.Subject, m.Body})
	return nil
}

func setup(t *testing.T) (*Notifier, *[]sent) {
	t.Helper()
	db := testutil.DB(t)
	st, err := settings.Load(context.Background(), db, config.Config{DefaultTimezone: "UTC"})
	if err != nil {
		t.Fatal(err)
	}
	n := New(db, st, testutil.Box(t), slog.New(slog.NewTextHandler(io.Discard, nil)))
	var mails []sent
	n.Mail = fakeMailer{&mails}
	raw := `{"enabled":true,"recipients":["ops@example.org"],"send_recovery":true}`
	if _, err := st.UpdateSection(context.Background(), "notifications", []byte(raw)); err != nil {
		t.Fatal(err)
	}
	return n, &mails
}

func TestRaiseDeduplicatesAndRecovers(t *testing.T) {
	n, mails := setup(t)
	ctx := context.Background()
	msg := Message{Entity: "Mail (srv1)", Detail: "SOURCE_MISSING: /var/mail", Link: "/runs/x"}
	n.Raise(ctx, "backup_failed", "job", "j1", msg)
	n.Raise(ctx, "backup_failed", "job", "j1", msg) // still open: no second mail
	if len(*mails) != 1 || !strings.Contains((*mails)[0].subject, "Backup failed – Mail (srv1)") ||
		!strings.Contains((*mails)[0].body, "SOURCE_MISSING") {
		t.Fatalf("raise: %+v", *mails)
	}
	n.Resolve(ctx, "backup_failed", "job", "j1", msg)
	n.Resolve(ctx, "backup_failed", "job", "j1", msg) // nothing open anymore
	if len(*mails) != 2 || !strings.Contains((*mails)[1].subject, "Recovered") {
		t.Fatalf("recovery: %+v", *mails)
	}
	// A new failure opens a new alert.
	n.Raise(ctx, "backup_failed", "job", "j1", msg)
	if len(*mails) != 3 {
		t.Fatalf("new failure: %d mails", len(*mails))
	}
	list, _ := n.List(ctx, 10)
	if len(list) != 2 || list[0].State != "open" || list[1].State != "resolved" {
		t.Fatalf("history: %+v", list)
	}
	// Disabled event: state is recorded, no mail.
	cfg := n.settings.Get().Notifications
	cfg.Events["sla"] = false
	n.settings.UpdateSection(ctx, "notifications", mustJSON(cfg))
	n.Raise(ctx, "sla", "job", "j1", msg)
	if len(*mails) != 3 {
		t.Fatal("disabled event sent")
	}
}
