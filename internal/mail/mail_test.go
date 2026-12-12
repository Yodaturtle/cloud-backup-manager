package mail

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"cloudbackupmanager/internal/config"
	"cloudbackupmanager/internal/netguard"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/testutil"
)

// smtpServer is a fake SMTP server with STARTTLS and AUTH PLAIN/LOGIN/
// XOAUTH2. It records the commands and the message data.
type smtpServer struct {
	host  string
	port  int
	roots *x509.CertPool
	mu    sync.Mutex
	cmds  []string
	data  []string
	auth  func(mech, payload string) bool
}

func newSMTP(t *testing.T, mechs string) *smtpServer {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	cert := srv.TLS.Certificates[0]
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	srv.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s := &smtpServer{roots: pool, auth: func(string, string) bool { return true }}
	host, port, _ := net.SplitHostPort(l.Addr().String())
	s.host = host
	s.port, _ = strconv.Atoi(port)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(conn, cert, mechs)
		}
	}()
	return s
}

func (s *smtpServer) serve(conn net.Conn, cert tls.Certificate, mechs string) {
	defer conn.Close()
	var c net.Conn = conn
	r := bufio.NewReader(c)
	w := func(x string) { c.Write([]byte(x + "\r\n")) }
	w("220 fake ESMTP")
	tlsOn := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimSpace(line)
		s.mu.Lock()
		s.cmds = append(s.cmds, cmd)
		s.mu.Unlock()
		up := strings.ToUpper(cmd)
		switch {
		case strings.HasPrefix(up, "EHLO"):
			w("250-fake")
			if !tlsOn {
				w("250-STARTTLS")
			} else if mechs != "" {
				w("250-AUTH " + mechs)
			}
			w("250 8BITMIME")
		case up == "STARTTLS":
			w("220 go")
			tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
			if tc.Handshake() != nil {
				return
			}
			c, r, tlsOn = tc, bufio.NewReader(tc), true
		case strings.HasPrefix(up, "AUTH "):
			f := strings.Fields(cmd)
			payload := ""
			if len(f) > 2 {
				b, _ := base64.StdEncoding.DecodeString(f[2])
				payload = string(b)
			}
			if s.auth(strings.ToUpper(f[1]), payload) {
				w("235 2.7.0 Authentication successful")
			} else {
				w("535 5.7.8 Error: authentication failed")
			}
		case strings.HasPrefix(up, "MAIL"), strings.HasPrefix(up, "RCPT"), up == "RSET", up == "NOOP":
			w("250 ok")
		case up == "DATA":
			w("354 go ahead")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			s.mu.Lock()
			s.data = append(s.data, b.String())
			s.mu.Unlock()
			w("250 queued")
		case up == "QUIT":
			w("221 bye")
			return
		default:
			w("502 unsupported")
		}
	}
}

func (s *smtpServer) messages() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.data...)
}

func newService(t *testing.T) (*Service, *settings.Service) {
	t.Helper()
	db := testutil.DB(t)
	st, err := settings.Load(context.Background(), db, config.Config{DefaultTimezone: "UTC"})
	if err != nil {
		t.Fatal(err)
	}
	s := New(db, st, testutil.Box(t), slog.New(slog.NewTextHandler(io.Discard, nil)))
	return s, st
}

func saveMail(t *testing.T, st *settings.Service, m settings.Mail) {
	t.Helper()
	raw, _ := json.Marshal(m)
	if _, err := st.UpdateSection(context.Background(), "mail", raw); err != nil {
		t.Fatal(err)
	}
}

func smtpSettings(s *Service, srv *smtpServer) settings.Mail {
	m := settings.Defaults("UTC").Mail
	m.Mode, m.Transport, m.SMTPHost, m.SMTPPort, m.SMTPEncryption = "simulation", "smtp", srv.host, srv.port, "starttls"
	m.SMTPAuth, m.SMTPUsername, m.SMTPPasswordEnc = true, "sender@example.org", s.Seal("pw", PasswordContext)
	m.FromAddress, m.FromName = "sender@example.org", "Backup Manager"
	m.ReplyToEnabled, m.ReplyTo = true, "ops@example.org"
	return m
}

func logEntries(t *testing.T, s *Service) []Entry {
	t.Helper()
	l, err := s.List(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestModesQueueAndLog(t *testing.T) {
	ctx := context.Background()
	s, st := newService(t)
	srv := newSMTP(t, "PLAIN LOGIN")
	s.TLSRoots = srv.roots
	srv.auth = func(mech, payload string) bool { return payload == "\x00sender@example.org\x00pw" }
	m := smtpSettings(s, srv)

	// Off: nothing is sent, but logged.
	m.Mode = "off"
	saveMail(t, st, m)
	s.Send(ctx, Message{To: []string{"a@example.org"}, Subject: "S", Body: "B"}, Context{Trigger: "test.off", Username: "admin"})
	// Simulation: built but not handed over.
	m.Mode = "simulation"
	saveMail(t, st, m)
	s.Send(ctx, Message{To: []string{"a@example.org", "b@example.org"}, Subject: "S", Body: "B"}, Context{Trigger: "test.sim"})
	s.ProcessQueue(ctx, time.Now())
	if len(srv.messages()) != 0 {
		t.Fatal("simulation must not send")
	}
	// Live requires a successful check.
	m.Mode = "live"
	raw, _ := json.Marshal(m)
	if _, err := st.UpdateSection(ctx, "mail", raw); err == nil {
		t.Fatal("live accepted without check")
	}
	if err := s.Check(ctx, "admin"); err != nil {
		t.Fatalf("check: %v", err)
	}
	if len(srv.messages()) != 0 {
		t.Fatal("check must not send")
	}
	if l, _ := s.List(ctx, 10); len(l) == 0 || l[0].To == nil || l[0].Cc == nil || l[0].MessageID != "" {
		t.Fatalf("check entry: %+v", l)
	}
	m = st.Get().Mail
	m.Mode = "live"
	saveMail(t, st, m)
	s.Send(ctx, Message{To: []string{"c@example.org", "d@example.org"}, Subject: "Größe geprüft", Body: "Zeile 1\nÄnderung\n"},
		Context{Trigger: "notification.backup_failed"})
	s.ProcessQueue(ctx, time.Now())
	msgs := srv.messages()
	if len(msgs) != 2 {
		t.Fatalf("live: %d messages", len(msgs))
	}
	for _, want := range []string{"Auto-Submitted: auto-generated", `From: "Backup Manager" <sender@example.org>`, "Reply-To: <ops@example.org>"} {
		if !strings.Contains(msgs[0], want) {
			t.Errorf("missing %q in\n%s", want, msgs[0])
		}
	}
	if strings.Contains(msgs[0], "d@example.org") {
		t.Error("each recipient must get an own message")
	}
	counts := map[string]int{}
	for _, e := range logEntries(t, s) {
		counts[e.Kind+":"+e.Status]++
		if e.Kind == "message" && e.Status == "sent" && (e.Attempts != 1 || e.MessageID == "" || e.Transport != "smtp") {
			t.Errorf("entry: %+v", e)
		}
	}
	if counts["message:not_sent"] != 1 || counts["message:simulated"] != 2 || counts["message:sent"] != 2 || counts["check:sent"] != 1 {
		t.Fatalf("log: %v", counts)
	}
	var queued int
	s.db.QueryRow(`SELECT COUNT(*) FROM mail_queue`).Scan(&queued)
	if queued != 0 {
		t.Fatal("delivered messages must leave the queue")
	}
	// Changing the delivery settings ends live until checked again.
	m = st.Get().Mail
	m.SMTPPort = srv.port + 1
	raw, _ = json.Marshal(m)
	if _, err := st.UpdateSection(ctx, "mail", raw); err == nil {
		t.Fatal("changed settings accepted as live without check")
	}
}

func TestRetriesAndFailure(t *testing.T) {
	ctx := context.Background()
	s, st := newService(t)
	srv := newSMTP(t, "PLAIN")
	s.TLSRoots = srv.roots
	m := smtpSettings(s, srv)
	saveMail(t, st, m)
	if err := s.Check(ctx, ""); err != nil {
		t.Fatal(err)
	}
	m = st.Get().Mail
	m.Mode = "live"
	saveMail(t, st, m)
	srv.auth = func(string, string) bool { return false } // server now rejects
	s.Send(ctx, Message{To: []string{"a@example.org"}, Subject: "S", Body: "B"}, Context{Trigger: "x"})
	now := time.Now()
	for i, d := range []time.Duration{0, time.Minute, 5 * time.Minute, 30 * time.Minute} {
		now = now.Add(d)
		s.ProcessQueue(ctx, now.Add(time.Second))
		e := logEntries(t, s)[0]
		want := "queued"
		if i == 3 {
			want = "failed"
		}
		if e.Status != want || e.Attempts != i+1 || !strings.Contains(e.Response, "SMTP_AUTH") {
			t.Fatalf("attempt %d: %+v", i+1, e)
		}
	}
	var queued int
	s.db.QueryRow(`SELECT COUNT(*) FROM mail_queue`).Scan(&queued)
	if queued != 0 {
		t.Fatal("failed message must leave the queue")
	}
}

func TestQueuedContentIsEncryptedAndSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	s, st := newService(t)
	srv := newSMTP(t, "PLAIN")
	s.TLSRoots = srv.roots
	saveMail(t, st, smtpSettings(s, srv))
	s.Check(ctx, "")
	m := st.Get().Mail
	m.Mode = "live"
	saveMail(t, st, m)
	s.Send(ctx, Message{To: []string{"a@example.org"}, Subject: "Geheim", Body: "secret body"}, Context{})
	var enc []byte
	s.db.QueryRow(`SELECT payload_enc FROM mail_queue`).Scan(&enc)
	if len(enc) == 0 || strings.Contains(string(enc), "secret body") {
		t.Fatal("queued content not encrypted")
	}
	// A new module instance (restart) delivers it.
	s2 := New(s.db, st, s.box, s.log)
	s2.TLSRoots = srv.roots
	s2.ProcessQueue(ctx, time.Now())
	if len(srv.messages()) != 1 || !strings.Contains(srv.messages()[0], "secret body") {
		t.Fatal("queued message not delivered after restart")
	}
}

func TestTestMailAlwaysSends(t *testing.T) {
	ctx := context.Background()
	s, st := newService(t)
	srv := newSMTP(t, "PLAIN")
	s.TLSRoots = srv.roots
	m := smtpSettings(s, srv)
	m.Mode = "off"
	saveMail(t, st, m)
	if err := s.SendTest(ctx, "ops@example.org", "admin", "Test", "Body"); err != nil {
		t.Fatal(err)
	}
	if len(srv.messages()) != 1 {
		t.Fatal("test mail not sent in mode off")
	}
	if e := logEntries(t, s)[0]; e.Kind != "test" || e.Status != "sent" || e.Username != "admin" {
		t.Fatalf("log: %+v", e)
	}
}

func TestEnvironmentSecretWins(t *testing.T) {
	ctx := context.Background()
	s, st := newService(t)
	srv := newSMTP(t, "PLAIN")
	s.TLSRoots = srv.roots
	srv.auth = func(mech, payload string) bool { return payload == "\x00sender@example.org\x00from-env" }
	saveMail(t, st, smtpSettings(s, srv))
	if err := s.Check(ctx, ""); err == nil {
		t.Fatal("stored password must be rejected by the fake server")
	}
	s.Env.SMTPPassword = "from-env"
	if err := s.Check(ctx, ""); err != nil {
		t.Fatalf("environment password not used: %v", err)
	}
}

func TestGuardBlocksLocalMailServer(t *testing.T) {
	s, st := newService(t)
	srv := newSMTP(t, "PLAIN")
	s.TLSRoots = srv.roots
	s.Dial = netguard.New(nil).DialContext
	saveMail(t, st, smtpSettings(s, srv))
	if err := s.Check(context.Background(), ""); Code(err) != "TARGET_BLOCKED" {
		t.Fatalf("local mail server not refused: %v", err)
	}
}

// graphFake emulates the Microsoft token endpoint and Graph.
func graphFake(t *testing.T) (*httptest.Server, *[]string) {
	var calls []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			r.ParseForm()
			if r.Form.Get("grant_type") == "refresh_token" && r.Form.Get("refresh_token") == "dead" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(400)
				w.Write([]byte(`{"error":"invalid_grant"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"access_token":"at-` + r.Form.Get("grant_type") + `","token_type":"Bearer","expires_in":3600,"refresh_token":"rt-2"}`))
		case r.URL.Path == "/v1.0/me":
			w.Write([]byte(`{"mail":"me@example.org"}`))
		case strings.HasSuffix(r.URL.Path, "/sendMail"):
			b, _ := io.ReadAll(r.Body)
			mime, _ := base64.StdEncoding.DecodeString(string(b))
			if r.Header.Get("Authorization") == "" || !strings.Contains(string(mime), "Auto-Submitted: auto-generated") {
				w.WriteHeader(400)
				return
			}
			mu.Lock()
			calls = append(calls, "MIME "+string(mime))
			mu.Unlock()
			w.WriteHeader(202)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestMicrosoftApplication(t *testing.T) {
	ctx := context.Background()
	s, st := newService(t)
	srv, calls := graphFake(t)
	s.GraphBase, s.LoginBase = srv.URL, srv.URL
	m := settings.Defaults("UTC").Mail
	m.Mode, m.Transport, m.FromAddress, m.FromName = "simulation", "m365_app", "mailbox@example.org", "Backup"
	m.AppTenant, m.AppClientID, m.AppSecretEnc = "example.onmicrosoft.com", "client", s.Seal("secret", AppSecretContext)
	saveMail(t, st, m)
	if err := s.Check(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SendTest(ctx, "ops@example.org", "", "Test", "Body"); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(*calls, "\n")
	if !strings.Contains(joined, "POST /v1.0/users/mailbox@example.org/sendMail") || !strings.Contains(joined, `From: "Backup" <mailbox@example.org>`) {
		t.Fatalf("graph calls:\n%s", joined)
	}
}

func TestMicrosoftAccountConnection(t *testing.T) {
	ctx := context.Background()
	s, st := newService(t)
	srv, calls := graphFake(t)
	s.GraphBase, s.LoginBase = srv.URL, srv.URL
	m := settings.Defaults("UTC").Mail
	m.Mode, m.Transport, m.AccountType, m.AccountRoute = "off", "ms_account", "consumers", "graph"
	m.AccountClientID, m.AccountSecretEnc = "client", s.Seal("secret", AccountSecretContext)
	saveMail(t, st, m)
	u, err := s.StartConnect("https://backup.example.org", "session-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(u, "/consumers/oauth2/v2.0/authorize") || !strings.Contains(u, "code_challenge=") ||
		!strings.Contains(u, "redirect_uri=https%3A%2F%2Fbackup.example.org%2Fmail%2Foauth%2Fcallback") || !strings.Contains(u, "Mail.Send") {
		t.Fatalf("auth url: %s", u)
	}
	state := u[strings.Index(u, "state=")+6:]
	if i := strings.IndexByte(state, '&'); i >= 0 {
		state = state[:i]
	}
	if _, err := s.FinishConnect(ctx, "https://backup.example.org", "other-session", state, "code"); Code(err) != "MAIL_STATE" {
		t.Fatalf("foreign session accepted: %v", err)
	}
	u, _ = s.StartConnect("https://backup.example.org", "session-1")
	state = u[strings.Index(u, "state=")+6:]
	if i := strings.IndexByte(state, '&'); i >= 0 {
		state = state[:i]
	}
	addr, err := s.FinishConnect(ctx, "https://backup.example.org", "session-1", state, "code")
	if err != nil || addr != "me@example.org" {
		t.Fatalf("connect: %q %v", addr, err)
	}
	got := st.Get().Mail
	if got.FromAddress != "me@example.org" || got.AccountRefreshEnc == "" || strings.Contains(got.AccountRefreshEnc, "rt-2") {
		t.Fatalf("connection: %+v", got)
	}
	if err := s.Check(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SendTest(ctx, "ops@example.org", "", "T", "B"); err != nil || !strings.Contains(strings.Join(*calls, "\n"), "POST /v1.0/me/sendMail") {
		t.Fatalf("send: %v", err)
	}
	// An invalid refresh token marks the connection as expired.
	s.settings.UpdateMail(ctx, func(m *settings.Mail) { m.AccountRefreshEnc = s.Seal("dead", RefreshContext) })
	s.tokens = map[string]cachedToken{}
	if _, err := s.refreshAccount(ctx, st.Get().Mail); Code(err) != "MAIL_ACCOUNT_EXPIRED" || !st.Get().Mail.AccountExpired {
		t.Fatalf("expiry: %v", err)
	}
	if a := s.Alerts(time.Now()); len(a) != 1 || a[0] != "MAIL_ACCOUNT_EXPIRED" {
		t.Fatalf("alerts: %v", a)
	}
}

func TestLegacyMigration(t *testing.T) {
	db := testutil.DB(t)
	db.Exec(`INSERT INTO settings (key, value_json, updated_at) VALUES ('notifications', '{"enabled":true,"host":"smtp.example.org","port":465,"encryption":"tls","auth_method":"password","username":"u","password_enc":"abc","from":"backup@example.org","recipients":["ops@example.org"]}', 'x')`)
	st, err := settings.Load(context.Background(), db, config.Config{DefaultTimezone: "UTC"})
	if err != nil {
		t.Fatal(err)
	}
	m := st.Get().Mail
	if m.Transport != "smtp" || m.SMTPHost != "smtp.example.org" || m.SMTPPort != 465 || m.SMTPEncryption != "tls" || !m.SMTPAuth ||
		m.SMTPPasswordEnc != "abc" || m.FromAddress != "backup@example.org" || m.Mode != "live" || !m.Verified() {
		t.Fatalf("migrated: %+v", m)
	}
	if n := st.Get().Notifications; !n.Enabled || len(n.Recipients) != 1 {
		t.Fatalf("notifications: %+v", n)
	}
}
