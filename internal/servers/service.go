package servers

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/cryptobox"
	"cloudbackupmanager/internal/ids"
	"cloudbackupmanager/internal/privsession"
	"cloudbackupmanager/internal/sshx"
)

// ClockDriftWarning is the threshold for a clock drift warning.
const ClockDriftWarning = 5 * time.Minute

// Service implements server management use cases.
type Service struct {
	store *Store
	priv  *privsession.Store
	audit *audit.Recorder
	log   *slog.Logger
	// Timeout for SSH connection establishment; overridable in tests.
	DialTimeout time.Duration
	// OnHealth is called after every health check (notifications).
	OnHealth func(ctx context.Context, srv *Server)
}

// NewService creates the service.
func NewService(store *Store, priv *privsession.Store, rec *audit.Recorder, log *slog.Logger) *Service {
	return &Service{store: store, priv: priv, audit: rec, log: log, DialTimeout: sshx.DefaultTimeout}
}

// Store exposes the store for read-only handlers.
func (s *Service) Store() *Store { return s.store }

func (s *Service) record(ctx context.Context, a audit.Actor, action, id string, ok bool, meta map[string]any) {
	s.audit.Record(ctx, audit.Event{Actor: a, Action: action, Category: audit.CategorySecurity, EntityType: "server",
		EntityID: id, Success: ok, Metadata: meta})
}

// validateKey checks the private key and converts PuTTY keys (.ppk) to the
// OpenSSH format, so users can paste or upload the file they already have.
// The converted key keeps the original passphrase. It reports whether a
// conversion took place.
func validateKey(in *Input, f FieldErrors) bool {
	if in.AuthType != AuthSSHKey || f["private_key"] != "" {
		return false
	}
	converted := false
	if sshx.IsPuTTYKey([]byte(in.PrivateKey)) {
		out, err := sshx.ConvertPuTTYKey([]byte(in.PrivateKey), []byte(in.KeyPassphrase))
		if err != nil {
			keyFieldError(err, f)
			return false
		}
		in.PrivateKey, converted = string(out), true
	}
	if _, err := sshx.ParseSigner([]byte(in.PrivateKey), []byte(in.KeyPassphrase)); err != nil {
		keyFieldError(err, f)
		return false
	}
	return converted
}

func keyFieldError(err error, f FieldErrors) {
	switch sshx.Code(err) {
	case sshx.CodeKeyPassphrase:
		f["key_passphrase"] = "the private key requires a passphrase"
	case sshx.CodeKeyPassphraseWrong:
		f["key_passphrase"] = "the passphrase is incorrect"
	case sshx.CodeKeyUnsupported:
		f["private_key"] = shortMessage(err)
	default:
		f["private_key"] = "unknown or damaged key format (supported: OpenSSH, PEM, PuTTY .ppk)"
	}
}

// Create validates and stores a new server. The connection is verified in a
// separate step because the host key must be confirmed first.
func (s *Service) Create(ctx context.Context, a audit.Actor, in Input) (*Server, error) {
	f := FieldErrors{}
	in.validateBasics(f)
	in.validateCredentials(f)
	converted := validateKey(&in, f)
	if len(f) > 0 {
		return nil, f
	}
	id := ids.New()
	if err := s.store.Insert(ctx, id, in); err != nil {
		return nil, err
	}
	meta := map[string]any{"name": in.Name, "host": in.Host, "port": in.SSHPort, "auth_type": in.AuthType}
	if converted {
		meta["key_converted_from"] = "putty"
	}
	s.record(ctx, a, "server.created", id, true, meta)
	return s.store.Get(ctx, id)
}

// UpdateBasics changes non-credential attributes.
func (s *Service) UpdateBasics(ctx context.Context, a audit.Actor, id string, in Input) (*Server, error) {
	cur, err := s.store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	f := FieldErrors{}
	in.validateBasics(f)
	if len(f) > 0 {
		return nil, f
	}
	endpointChanged := !strings.EqualFold(cur.Host, in.Host) || cur.SSHPort != in.SSHPort
	if err := s.store.UpdateBasics(ctx, id, in, endpointChanged); err != nil {
		return nil, err
	}
	if endpointChanged {
		s.priv.EndForServer(id)
	}
	s.audit.Record(ctx, audit.Event{Actor: a, Action: "server.updated", Category: audit.CategoryConfiguration,
		EntityType: "server", EntityID: id, Success: true,
		Metadata: map[string]any{"name": in.Name, "host": in.Host, "port": in.SSHPort, "host_key_reset": endpointChanged}})
	return s.store.Get(ctx, id)
}

// Delete removes the server locally. Remote cleanup requires the remote
// helper and is added together with it.
func (s *Service) Delete(ctx context.Context, a audit.Actor, id string) error {
	srv, err := s.store.Get(ctx, id)
	if err != nil {
		return err
	}
	if err := s.store.Delete(ctx, id); err != nil {
		return err
	}
	s.priv.EndForServer(id)
	s.record(ctx, a, "server.deleted", id, true, map[string]any{"name": srv.Name, "host": srv.Host})
	return nil
}

// connector implements privsession.Connector for one server.
type connector struct {
	svc *Service
	srv *Server
}

func (c *connector) target() sshx.Target { return sshx.Target{Host: c.srv.Host, Port: c.srv.SSHPort} }

func (c *connector) Normal(ctx context.Context) (*sshx.Client, error) {
	known := c.srv.KnownHostKey()
	if known == nil {
		return nil, &sshx.Error{Code: sshx.CodeHostKeyUnknown, Message: ErrHostKeyMissing.Error()}
	}
	creds, err := c.svc.store.Credentials(ctx, c.srv.ID)
	if err != nil {
		return nil, fmt.Errorf("stored credentials cannot be decrypted: %w", err)
	}
	defer wipe(creds)
	return sshx.Dial(ctx, c.target(), creds, sshx.DialOptions{Known: known, Timeout: c.svc.DialTimeout})
}

func (c *connector) As(ctx context.Context, username string, password []byte) (*sshx.Client, error) {
	known := c.srv.KnownHostKey()
	if known == nil {
		return nil, &sshx.Error{Code: sshx.CodeHostKeyUnknown, Message: ErrHostKeyMissing.Error()}
	}
	return sshx.Dial(ctx, c.target(), sshx.Credentials{Username: username, Password: password},
		sshx.DialOptions{Known: known, Timeout: c.svc.DialTimeout})
}

func wipe(c sshx.Credentials) {
	cryptobox.Zero(c.Password)
	cryptobox.Zero(c.PrivateKey)
	cryptobox.Zero(c.Passphrase)
}

// Connector returns a privsession.Connector for the server.
func (s *Service) Connector(ctx context.Context, id string) (privsession.Connector, *Server, error) {
	srv, err := s.store.Get(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	return &connector{svc: s, srv: srv}, srv, nil
}

// ConnectionResult is returned by connection tests.
type ConnectionResult struct {
	Result  string         `json:"result"` // CONNECTED or an error code
	Message string         `json:"message"`
	HostKey *sshx.HostKey  `json:"host_key,omitempty"`
	Known   *sshx.HostKey  `json:"known_host_key,omitempty"`
	Server  *Server        `json:"server"`
	Extra   map[string]any `json:"extra,omitempty"`
}

// ResultConnected marks a successful test.
const ResultConnected = "CONNECTED"

// TestConnection verifies host key and login with the stored credentials.
// An unknown host key is reported with its fingerprint for confirmation.
func (s *Service) TestConnection(ctx context.Context, a audit.Actor, id string) (*ConnectionResult, error) {
	srv, err := s.store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	res := &ConnectionResult{}
	known := srv.KnownHostKey()
	if known == nil {
		hk, err := sshx.ProbeHostKey(ctx, sshx.Target{Host: srv.Host, Port: srv.SSHPort}, s.DialTimeout)
		if err != nil {
			res.Result, res.Message = codeOrUnreachable(err), "host unreachable"
			s.store.SetStatus(ctx, id, StatusUpdate{Status: StatusError, Code: res.Result, Message: shortMessage(err)})
		} else {
			res.Result, res.Message, res.HostKey = sshx.CodeHostKeyUnknown, "host key unknown", hk
		}
		res.Server, _ = s.store.Get(ctx, id)
		return res, nil
	}
	conn := &connector{svc: s, srv: srv}
	client, err := conn.Normal(ctx)
	if err != nil {
		res.Result, res.Message = codeOrUnreachable(err), shortMessage(err)
		var se *sshx.Error
		if errors.As(err, &se) && se.Code == sshx.CodeHostKeyChanged {
			res.HostKey, res.Known = se.Presented, known
			s.priv.EndForServer(id)
			s.record(ctx, a, "server.host_key_mismatch", id, false, map[string]any{
				"expected": known.Fingerprint, "presented": se.Presented.Fingerprint})
		}
		s.store.SetStatus(ctx, id, StatusUpdate{Status: StatusError, Code: res.Result, Message: res.Message})
		res.Server, _ = s.store.Get(ctx, id)
		return res, nil
	}
	defer client.Close()
	out, err := client.Run(ctx, "true", nil)
	if err != nil || out.ExitCode != 0 {
		res.Result, res.Message = sshx.CodeCommandFailed, "a test command could not be executed"
		s.store.SetStatus(ctx, id, StatusUpdate{Status: StatusError, Code: res.Result, Message: res.Message, Reachable: true})
	} else {
		res.Result, res.Message = ResultConnected, "connection successful"
		s.store.SetStatus(ctx, id, StatusUpdate{Status: srvStatusAfterConnect(srv), Code: statusCodeAfterConnect(srv),
			Message: "", Reachable: true, SetupState: SetupConnected})
	}
	res.Server, _ = s.store.Get(ctx, id)
	return res, nil
}

func srvStatusAfterConnect(srv *Server) string {
	if srv.SetupState != SetupReady {
		return StatusWarning
	}
	return StatusHealthy
}

func statusCodeAfterConnect(srv *Server) string {
	if srv.SetupState != SetupReady {
		return CodeHelperMissing
	}
	return ""
}

func codeOrUnreachable(err error) string {
	if c := sshx.Code(err); c != "" {
		return c
	}
	return sshx.CodeUnreachable
}

func shortMessage(err error) string {
	var se *sshx.Error
	if errors.As(err, &se) {
		return se.Message
	}
	var pe *privsession.ExecError
	if errors.As(err, &pe) {
		return pe.Message
	}
	return "unexpected error"
}

// TrustHostKey stores the host key after the administrator compared the
// fingerprint. The key is fetched again and must still match the confirmed
// fingerprint, so a key swapped in between is never trusted.
func (s *Service) TrustHostKey(ctx context.Context, a audit.Actor, id, fingerprint string) (*Server, error) {
	srv, err := s.store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	hk, err := sshx.ProbeHostKey(ctx, sshx.Target{Host: srv.Host, Port: srv.SSHPort}, s.DialTimeout)
	if err != nil {
		return nil, err
	}
	if hk.Fingerprint != fingerprint {
		s.record(ctx, a, "server.host_key_trusted", id, false, map[string]any{"reason": "fingerprint changed during confirmation"})
		return nil, &sshx.Error{Code: sshx.CodeHostKeyChanged, Message: "the host key changed during confirmation", Presented: hk}
	}
	previous := srv.HostKeyFingerprint
	if err := s.store.TrustHostKey(ctx, id, hk, a.Username); err != nil {
		return nil, err
	}
	s.priv.EndForServer(id)
	action := "server.host_key_trusted"
	if previous != "" && previous != hk.Fingerprint {
		action = "server.host_key_retrusted"
	}
	s.record(ctx, a, action, id, true, map[string]any{"fingerprint": hk.Fingerprint, "type": hk.Type, "previous_fingerprint": previous})
	s.store.SetStatus(ctx, id, StatusUpdate{Status: StatusUnknown})
	return s.store.Get(ctx, id)
}

// ReplaceCredentials tests new credentials first and only stores them after a
// successful login with host key verification.
func (s *Service) ReplaceCredentials(ctx context.Context, a audit.Actor, id string, in Input) (*ConnectionResult, error) {
	srv, err := s.store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	f := FieldErrors{}
	in.validateCredentials(f)
	converted := validateKey(&in, f)
	if len(f) > 0 {
		return nil, f
	}
	known := srv.KnownHostKey()
	if known == nil {
		return nil, &sshx.Error{Code: sshx.CodeHostKeyUnknown, Message: ErrHostKeyMissing.Error()}
	}
	creds := sshx.Credentials{Username: in.Username}
	if in.AuthType == AuthPassword {
		creds.Password = []byte(in.Password)
	} else {
		creds.PrivateKey, creds.Passphrase = []byte(in.PrivateKey), []byte(in.KeyPassphrase)
	}
	defer wipe(creds)
	// Changing the SSH user of a server with installed helper also changes
	// the sudo rule; that needs a privileged session.
	userChanged := in.Username != srv.Username && srv.HelperStatus != HelperNotInstalled
	var grant privsession.Grant
	if userChanged {
		if grant, err = s.priv.Use(a.UserID, id); err != nil {
			return nil, err
		}
	}
	client, err := sshx.Dial(ctx, sshx.Target{Host: srv.Host, Port: srv.SSHPort}, creds, sshx.DialOptions{Known: known, Timeout: s.DialTimeout})
	if err != nil {
		s.record(ctx, a, "server.credentials_changed", id, false, map[string]any{"reason": codeOrUnreachable(err)})
		return &ConnectionResult{Result: codeOrUnreachable(err), Message: shortMessage(err), Server: srv}, nil
	}
	defer client.Close()
	if userChanged {
		conn := &connector{svc: s, srv: srv}
		res, err := privsession.Run(ctx, conn, grant, updateSudoersScript(in.Username))
		if err != nil || res.ExitCode != 0 {
			s.record(ctx, a, "server.credentials_changed", id, false, map[string]any{"reason": "sudo rule for the new user could not be written"})
			return &ConnectionResult{Result: CodeHelperInstall, Message: "the sudo rule for the new user could not be written", Server: srv}, nil
		}
		if _, err := probeHelper(ctx, client); err != nil {
			// Restore the previous rule; the old credentials stay active.
			privsession.Run(ctx, conn, grant, updateSudoersScript(srv.Username))
			s.record(ctx, a, "server.credentials_changed", id, false, map[string]any{"reason": "runner test with the new user failed"})
			return &ConnectionResult{Result: CodeHelperBroken, Message: "the new user cannot run the remote helper: " + shortMessage(err), Server: srv}, nil
		}
	}
	if err := s.store.ReplaceCredentials(ctx, id, in); err != nil {
		return nil, err
	}
	s.priv.EndForServer(id)
	s.record(ctx, a, "server.credentials_changed", id, true, map[string]any{"username": in.Username, "auth_type": in.AuthType,
		"previous_username": srv.Username, "key_converted_from_putty": converted})
	updated, _ := s.store.Get(ctx, id)
	return &ConnectionResult{Result: ResultConnected, Message: "credentials replaced", Server: updated}, nil
}

// healthScript collects facts with the unprivileged user. It is a constant
// and contains no user input.
const healthScript = `LC_ALL=C; export LC_ALL
if [ -r /etc/os-release ]; then . /etc/os-release; fi
echo "os_name=${NAME:-}"
echo "os_version=${VERSION_ID:-}"
echo "arch=$(uname -m)"
echo "kernel=$(uname -r)"
echo "epoch=$(date +%s)"
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then echo systemd=1; else echo systemd=0; fi
if command -v sudo >/dev/null 2>&1; then echo sudo=1; else echo sudo=0; fi
if command -v docker >/dev/null 2>&1; then echo docker=1; else echo docker=0; fi
if [ -x /usr/local/lib/cloud-backup-manager/backup-runner ]; then echo helper=1; else echo helper=0; fi
`

// ParseFacts parses key=value lines, dropping control characters and
// limiting value length because the output is attacker controllable.
var factKey = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

func ParseFacts(out []byte) map[string]string {
	m := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	sc.Buffer(make([]byte, 4096), 64<<10)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok || !factKey.MatchString(k) {
			continue
		}
		v = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, v)
		if len(v) > 200 {
			v = v[:200]
		}
		m[k] = strings.TrimSpace(v)
	}
	return m
}

// HealthCheck connects with the normal credentials and refreshes facts.
func (s *Service) HealthCheck(ctx context.Context, id string) (*Server, error) {
	srv, err := s.healthCheck(ctx, id)
	if err == nil && srv != nil && s.OnHealth != nil {
		s.OnHealth(ctx, srv)
	}
	return srv, err
}

func (s *Service) healthCheck(ctx context.Context, id string) (*Server, error) {
	conn, srv, err := s.Connector(ctx, id)
	if err != nil {
		return nil, err
	}
	client, err := conn.Normal(ctx)
	if err != nil {
		code := codeOrUnreachable(err)
		if code == sshx.CodeHostKeyChanged {
			s.priv.EndForServer(id)
		}
		s.store.SetStatus(ctx, id, StatusUpdate{Status: StatusError, Code: code, Message: shortMessage(err)})
		return s.store.Get(ctx, id)
	}
	defer client.Close()
	before := time.Now()
	out, err := client.Run(ctx, "/bin/sh -c "+sshx.ShellQuote(healthScript), nil)
	after := time.Now()
	if err != nil || out.ExitCode != 0 {
		s.store.SetStatus(ctx, id, StatusUpdate{Status: StatusError, Code: sshx.CodeCommandFailed,
			Message: "the health probe could not be executed", Reachable: true})
		return s.store.Get(ctx, id)
	}
	facts := ParseFacts(out.Stdout)
	f := Facts{OSName: facts["os_name"], OSVersion: facts["os_version"], Arch: NormalizeArch(facts["arch"]),
		Kernel: facts["kernel"], Systemd: facts["systemd"] == "1", Sudo: facts["sudo"] == "1",
		Docker: facts["docker"] == "1", Helper: facts["helper"] == "1"}
	if epoch, err := strconv.ParseInt(facts["epoch"], 10, 64); err == nil {
		mid := before.Add(after.Sub(before) / 2).Unix()
		f.ClockDrift = epoch - mid
	}
	if err := s.store.SetFacts(ctx, id, f); err != nil {
		return nil, err
	}
	st := StatusUpdate{Status: StatusHealthy, Reachable: true, SetupState: SetupConnected}
	var helperUpdate *StatusUpdate
	if f.Helper {
		helperUpdate, _ = s.checkHelper(ctx, client, id)
	} else if srv.SetupState == SetupReady || srv.HelperStatus != HelperNotInstalled {
		// The helper disappeared (removed manually or reinstalled system).
		s.store.SetHelper(ctx, id, "", HelperNotInstalled, SetupConnected)
	}
	switch {
	case !SupportedArch(f.Arch):
		st.Status, st.Code, st.Message = StatusError, CodeUnsupportedOS, "architecture "+f.Arch+" is not supported"
	case !f.Helper:
		st.Status, st.Code, st.Message = StatusWarning, CodeHelperMissing, "the remote helper is not installed"
	case helperUpdate != nil:
		st = *helperUpdate
	case abs(f.ClockDrift) > int64(ClockDriftWarning/time.Second):
		st.Status, st.Code, st.Message = StatusWarning, CodeClockDrift, fmt.Sprintf("clock differs by %d seconds", f.ClockDrift)
	}
	if err := s.store.SetStatus(ctx, id, st); err != nil {
		return nil, err
	}
	return s.store.Get(ctx, id)
}

func abs(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// Check is a single step of the privileged preflight.
type Check struct {
	ID     string `json:"id"`
	Status string `json:"status"` // ok, warning, error
	Detail string `json:"detail"`
}

// PrivilegedResult is returned when a privileged session is started.
type PrivilegedResult struct {
	Session privsession.Info `json:"session"`
	Checks  []Check          `json:"checks"`
}

// preflightScript runs as root. It only reads system information.
const preflightScript = `LC_ALL=C; export LC_ALL
echo "uid=$(id -u)"
echo "free_usr_local_kb=$(df -Pk /usr/local 2>/dev/null | awk 'NR==2{print $4}')"
echo "free_var_lib_kb=$(df -Pk /var/lib 2>/dev/null | awk 'NR==2{print $4}')"
if command -v visudo >/dev/null 2>&1; then echo visudo=1; else echo visudo=0; fi
if [ -d /etc/sudoers.d ]; then echo sudoers_d=1; else echo sudoers_d=0; fi
if command -v docker >/dev/null 2>&1; then
  echo "docker_version=$(docker version --format '{{.Server.Version}}' 2>/dev/null)"
  echo "compose_version=$(docker compose version --short 2>/dev/null)"
fi
`

// minFreeKB is the minimum free space for helper binaries and state.
const minFreeKB = 200 * 1024

// StartPrivileged verifies the grant (root shell obtained) and runs a
// read-only preflight. The grant is stored in memory only on success.
func (s *Service) StartPrivileged(ctx context.Context, a audit.Actor, id string, g privsession.Grant) (*PrivilegedResult, error) {
	conn, srv, err := s.Connector(ctx, id)
	if err != nil {
		return nil, err
	}
	if g.Method == privsession.MethodSudo && g.SameUser {
		g.Username = srv.Username
	}
	if g.Method == privsession.MethodSu {
		g.Username = "root"
	}
	res, err := privsession.Run(ctx, conn, g, preflightScript)
	if err != nil {
		cryptobox.Zero(g.Password)
		s.record(ctx, a, "privileged_session.started", id, false, map[string]any{"method": g.Method, "privileged_user": g.Username, "reason": shortMessage(err)})
		return nil, err
	}
	facts := ParseFacts(res.Stdout)
	if facts["uid"] != "0" {
		cryptobox.Zero(g.Password)
		s.record(ctx, a, "privileged_session.started", id, false, map[string]any{"method": g.Method, "reason": "not root"})
		return nil, &privsession.ExecError{Code: privsession.CodeSudoFailed, Message: "elevation did not result in root privileges"}
	}
	checks := []Check{{ID: "root", Status: "ok", Detail: "uid 0"}}
	checks = append(checks, spaceCheck("free_usr_local", facts["free_usr_local_kb"]), spaceCheck("free_var_lib", facts["free_var_lib_kb"]))
	if facts["visudo"] == "1" && facts["sudoers_d"] == "1" {
		checks = append(checks, Check{ID: "sudoers", Status: "ok"})
	} else {
		checks = append(checks, Check{ID: "sudoers", Status: "error", Detail: "visudo or /etc/sudoers.d is missing"})
	}
	if srv.SystemdDetected != nil {
		st := "ok"
		if !*srv.SystemdDetected {
			st = "warning"
		}
		checks = append(checks, Check{ID: "systemd", Status: st})
	}
	if srv.Architecture != "" {
		st := "ok"
		if !SupportedArch(srv.Architecture) {
			st = "error"
		}
		checks = append(checks, Check{ID: "architecture", Status: st, Detail: srv.Architecture})
	}
	if v := facts["docker_version"]; v != "" {
		s.store.SetDockerVersion(ctx, id, v)
		checks = append(checks, Check{ID: "docker", Status: "ok", Detail: strings.TrimSpace(v + " / compose " + facts["compose_version"])})
	} else {
		checks = append(checks, Check{ID: "docker", Status: "ok", Detail: "not installed"})
	}
	info := s.priv.Start(a.UserID, id, g)
	s.record(ctx, a, "privileged_session.started", id, true, map[string]any{"method": g.Method, "privileged_user": g.Username, "same_user": g.SameUser})
	return &PrivilegedResult{Session: info, Checks: checks}, nil
}

func spaceCheck(id, kb string) Check {
	v, err := strconv.ParseInt(kb, 10, 64)
	if err != nil {
		return Check{ID: id, Status: "warning", Detail: "unknown"}
	}
	c := Check{ID: id, Status: "ok", Detail: strconv.FormatInt(v/1024, 10) + " MiB"}
	if v < minFreeKB {
		c.Status = "error"
	}
	return c
}

// EndPrivileged ends a privileged session.
func (s *Service) EndPrivileged(ctx context.Context, a audit.Actor, id string) bool {
	ended := s.priv.End(a.UserID, id)
	if ended {
		s.record(ctx, a, "privileged_session.ended", id, true, nil)
	}
	return ended
}
