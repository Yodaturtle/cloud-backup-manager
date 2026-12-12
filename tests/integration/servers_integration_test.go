//go:build integration

// Package integration runs the SSH layer against a real OpenSSH server.
// Prepare the server with tests/integration/setup-local-sshd.sh and run
//
//	CBM_IT_DIR=/tmp/cbm-it go test -tags integration ./tests/integration/ -v
package integration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/privsession"
	"cloudbackupmanager/internal/servers"
	"cloudbackupmanager/internal/sshx"
	"cloudbackupmanager/internal/testutil"
)

const host = "127.0.0.1"

func port(t *testing.T, offset int) int {
	p := 2222
	if v, err := strconv.Atoi(os.Getenv("CBM_IT_PORT")); err == nil {
		p = v
	}
	return p + offset
}

func setup(t *testing.T) (*servers.Service, *privsession.Store, string, func(string, ...any)) {
	t.Helper()
	dir := os.Getenv("CBM_IT_DIR")
	if dir == "" {
		t.Skip("CBM_IT_DIR not set; run tests/integration/setup-local-sshd.sh first")
	}
	db := testutil.DB(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	priv := privsession.NewStore(func() (time.Duration, time.Duration) { return time.Hour, 4 * time.Hour })
	svc := servers.NewService(servers.NewStore(db, testutil.Box(t)), priv, audit.NewRecorder(db, log), log)
	svc.DialTimeout = 10 * time.Second
	exec := func(q string, args ...any) {
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	return svc, priv, dir, exec
}

var actor = audit.Actor{UserID: "01900000-0000-7000-8000-000000000001", Username: "it-admin", SourceIP: "127.0.0.1"}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return c
}

// trusted creates a server and trusts its host key.
func trusted(t *testing.T, svc *servers.Service, in servers.Input) *servers.Server {
	t.Helper()
	if in.Name == "" {
		in.Name = "it-" + in.Username
	}
	in.Host = host
	if in.SSHPort == 0 {
		in.SSHPort = port(t, 0)
	}
	srv, err := svc.Create(ctx(t), actor, in)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	res, err := svc.TestConnection(ctx(t), actor, srv.ID)
	if err != nil || res.Result != sshx.CodeHostKeyUnknown || res.HostKey == nil {
		t.Fatalf("expected unknown host key, got %v %+v", err, res)
	}
	if !strings.HasPrefix(res.HostKey.Fingerprint, "SHA256:") {
		t.Fatalf("fingerprint: %s", res.HostKey.Fingerprint)
	}
	if _, err := svc.TrustHostKey(ctx(t), actor, srv.ID, "SHA256:wrong"); sshx.Code(err) != sshx.CodeHostKeyChanged {
		t.Fatalf("wrong fingerprint must be rejected: %v", err)
	}
	if _, err := svc.TrustHostKey(ctx(t), actor, srv.ID, res.HostKey.Fingerprint); err != nil {
		t.Fatalf("trust: %v", err)
	}
	return srv
}

func TestPasswordLoginAndHealthCheck(t *testing.T) {
	svc, _, _, _ := setup(t)
	srv := trusted(t, svc, servers.Input{Username: "cbmpass", AuthType: servers.AuthPassword, Password: "pass-Word-1"})
	res, err := svc.TestConnection(ctx(t), actor, srv.ID)
	if err != nil || res.Result != servers.ResultConnected {
		t.Fatalf("connect: %v %+v", err, res)
	}
	s, err := svc.HealthCheck(ctx(t), srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if s.OSName == "" || s.Kernel == "" || s.Architecture == "" || s.ClockDriftSeconds == nil {
		t.Fatalf("facts missing: %+v", s)
	}
	if s.Status != servers.StatusWarning || s.StatusCode != servers.CodeHelperMissing || s.SetupState != servers.SetupConnected {
		t.Fatalf("status: %s %s %s", s.Status, s.StatusCode, s.SetupState)
	}
}

func TestWrongPassword(t *testing.T) {
	svc, _, _, _ := setup(t)
	srv := trusted(t, svc, servers.Input{Username: "cbmpass", AuthType: servers.AuthPassword, Password: "wrong"})
	res, err := svc.TestConnection(ctx(t), actor, srv.ID)
	if err != nil || res.Result != sshx.CodeAuthFailed {
		t.Fatalf("expected auth failure: %v %+v", err, res)
	}
}

func TestKeyWithPassphrase(t *testing.T) {
	svc, _, dir, _ := setup(t)
	key, err := os.ReadFile(filepath.Join(dir, "id_ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Create(ctx(t), actor, servers.Input{Name: "k", Host: host, SSHPort: port(t, 0), Username: "cbmkey",
		AuthType: servers.AuthSSHKey, PrivateKey: string(key)})
	var fe servers.FieldErrors
	if !errors.As(err, &fe) || fe["key_passphrase"] == "" {
		t.Fatalf("missing passphrase must be reported: %v", err)
	}
	srv := trusted(t, svc, servers.Input{Username: "cbmkey", AuthType: servers.AuthSSHKey, PrivateKey: string(key), KeyPassphrase: "key-phrase-1"})
	res, err := svc.TestConnection(ctx(t), actor, srv.ID)
	if err != nil || res.Result != servers.ResultConnected {
		t.Fatalf("key login: %v %+v", err, res)
	}
}

func TestPuTTYKeyIsConverted(t *testing.T) {
	svc, _, dir, _ := setup(t)
	key, err := os.ReadFile(filepath.Join(dir, "id_ed25519.ppk"))
	if err != nil {
		t.Skip("PuTTY key not generated (puttygen missing)")
	}
	_, err = svc.Create(ctx(t), actor, servers.Input{Name: "ppk", Host: host, SSHPort: port(t, 0), Username: "cbmkey",
		AuthType: servers.AuthSSHKey, PrivateKey: string(key), KeyPassphrase: "wrong"})
	var fe servers.FieldErrors
	if !errors.As(err, &fe) || fe["key_passphrase"] != "the passphrase is incorrect" {
		t.Fatalf("wrong passphrase must be reported precisely: %v", err)
	}
	srv := trusted(t, svc, servers.Input{Username: "cbmkey", AuthType: servers.AuthSSHKey, PrivateKey: string(key), KeyPassphrase: "key-phrase-1"})
	res, err := svc.TestConnection(ctx(t), actor, srv.ID)
	if err != nil || res.Result != servers.ResultConnected {
		t.Fatalf("login with converted PuTTY key: %v %+v", err, res)
	}
}

func TestChangedHostKeyIsRejected(t *testing.T) {
	svc, priv, _, exec := setup(t)
	srv := trusted(t, svc, servers.Input{Username: "cbmpass", AuthType: servers.AuthPassword, Password: "pass-Word-1"})
	priv.Start(actor.UserID, srv.ID, privsession.Grant{Method: privsession.MethodSudo, SameUser: true})
	// Point the server to the second daemon without resetting the trusted
	// key, as if the host key of the machine had changed.
	exec(`UPDATE servers SET ssh_port = ? WHERE id = ?`, port(t, 1), srv.ID)
	res, err := svc.TestConnection(ctx(t), actor, srv.ID)
	if err != nil || res.Result != sshx.CodeHostKeyChanged || res.HostKey == nil || res.Known == nil {
		t.Fatalf("expected host key change: %v %+v", err, res)
	}
	if res.HostKey.Fingerprint == res.Known.Fingerprint {
		t.Fatal("fingerprints must differ")
	}
	if _, ok := priv.Get(actor.UserID, srv.ID); ok {
		t.Fatal("privileged session must end on host key change")
	}
	s, _ := svc.HealthCheck(ctx(t), srv.ID)
	if s.Status != servers.StatusError || s.StatusCode != sshx.CodeHostKeyChanged {
		t.Fatalf("health status: %s %s", s.Status, s.StatusCode)
	}
}

func TestEndpointChangeResetsHostKey(t *testing.T) {
	svc, _, _, _ := setup(t)
	srv := trusted(t, svc, servers.Input{Username: "cbmpass", AuthType: servers.AuthPassword, Password: "pass-Word-1"})
	s, err := svc.UpdateBasics(ctx(t), actor, srv.ID, servers.Input{Name: srv.Name, Host: host, SSHPort: port(t, 1)})
	if err != nil {
		t.Fatal(err)
	}
	if s.HostKeyFingerprint != "" {
		t.Fatal("trusted key kept after endpoint change")
	}
}

func assertRoot(t *testing.T, res *servers.PrivilegedResult, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("privileged start: %v", err)
	}
	if res.Checks[0].ID != "root" || res.Checks[0].Status != "ok" {
		t.Fatalf("checks: %+v", res.Checks)
	}
	for _, c := range res.Checks {
		if c.ID == "sudoers" && c.Status != "ok" {
			t.Fatalf("sudoers check: %+v", c)
		}
	}
}

func TestPrivilegedMethods(t *testing.T) {
	svc, priv, _, _ := setup(t)

	sudoSrv := trusted(t, svc, servers.Input{Username: "cbmsudo", AuthType: servers.AuthPassword, Password: "sudo-Word-1"})
	_, err := svc.StartPrivileged(ctx(t), actor, sudoSrv.ID, privsession.Grant{Method: privsession.MethodSudo, SameUser: true, Password: []byte("wrong")})
	var pe *privsession.ExecError
	if !errors.As(err, &pe) || pe.Code != privsession.CodeSudoFailed {
		t.Fatalf("wrong sudo password: %v", err)
	}
	if _, ok := priv.Get(actor.UserID, sudoSrv.ID); ok {
		t.Fatal("failed elevation must not create a session")
	}
	res, err := svc.StartPrivileged(ctx(t), actor, sudoSrv.ID, privsession.Grant{Method: privsession.MethodSudo, SameUser: true, Password: []byte("sudo-Word-1")})
	assertRoot(t, res, err)
	if _, ok := priv.Get(actor.UserID, sudoSrv.ID); !ok {
		t.Fatal("session not stored")
	}

	nopass := trusted(t, svc, servers.Input{Username: "cbmnopass", AuthType: servers.AuthPassword, Password: "nopass-Word-1"})
	res, err = svc.StartPrivileged(ctx(t), actor, nopass.ID, privsession.Grant{Method: privsession.MethodSudo, SameUser: true})
	assertRoot(t, res, err)

	plain := trusted(t, svc, servers.Input{Username: "cbmpass", AuthType: servers.AuthPassword, Password: "pass-Word-1"})
	_, err = svc.StartPrivileged(ctx(t), actor, plain.ID, privsession.Grant{Method: privsession.MethodSudo, SameUser: true, Password: []byte("pass-Word-1")})
	if !errors.As(err, &pe) {
		t.Fatalf("user without sudo rights must fail: %v", err)
	}
	res, err = svc.StartPrivileged(ctx(t), actor, plain.ID, privsession.Grant{Method: privsession.MethodSudo, Username: "cbmsudo", Password: []byte("sudo-Word-1")})
	assertRoot(t, res, err)
	res, err = svc.StartPrivileged(ctx(t), actor, plain.ID, privsession.Grant{Method: privsession.MethodSu, Password: []byte("root-Word-1")})
	assertRoot(t, res, err)
	_, err = svc.StartPrivileged(ctx(t), actor, plain.ID, privsession.Grant{Method: privsession.MethodSu, Password: []byte("wrong")})
	if !errors.As(err, &pe) {
		t.Fatalf("wrong su password: %v", err)
	}
	res, err = svc.StartPrivileged(ctx(t), actor, plain.ID, privsession.Grant{Method: privsession.MethodRoot, Username: "root", Password: []byte("root-Word-1")})
	assertRoot(t, res, err)

	if !svc.EndPrivileged(ctx(t), actor, plain.ID) {
		t.Fatal("end reported no session")
	}
}

func TestPrivilegedScriptOutputIsolation(t *testing.T) {
	svc, priv, _, _ := setup(t)
	srv := trusted(t, svc, servers.Input{Username: "cbmsudo", AuthType: servers.AuthPassword, Password: "sudo-Word-1"})
	g := privsession.Grant{Method: privsession.MethodSudo, SameUser: true, Password: []byte("sudo-Word-1")}
	if _, err := svc.StartPrivileged(ctx(t), actor, srv.ID, g); err != nil {
		t.Fatal(err)
	}
	grant, err := priv.Use(actor.UserID, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	conn, _, _ := svc.Connector(ctx(t), srv.ID)
	out, err := privsession.Run(ctx(t), conn, grant, "id -u; echo 'line two'; exit 3")
	if err != nil {
		t.Fatal(err)
	}
	if out.ExitCode != 3 || string(out.Stdout) != "0\nline two\n" {
		t.Fatalf("unexpected output %q exit %d", out.Stdout, out.ExitCode)
	}
	if strings.Contains(string(out.Stdout)+string(out.Stderr), "sudo-Word-1") {
		t.Fatal("password leaked into output")
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
