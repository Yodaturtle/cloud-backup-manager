//go:build integration

package integration

import (
	"errors"
	"filippo.io/age"
	"os"
	"strings"
	"testing"

	"cloudbackupmanager/internal/helperbin"
	"cloudbackupmanager/internal/privsession"
	"cloudbackupmanager/internal/remote"
	"cloudbackupmanager/internal/servers"
	"cloudbackupmanager/internal/sshx"
	"cloudbackupmanager/internal/version"
)

// runAs runs a command as the given test user over SSH.
func runAs(t *testing.T, user, pass, cmd string) *sshx.Result {
	t.Helper()
	k, err := sshx.ProbeHostKey(ctx(t), sshx.Target{Host: host, Port: port(t, 0)}, 0)
	if err != nil {
		t.Fatal(err)
	}
	c, err := sshx.Dial(ctx(t), sshx.Target{Host: host, Port: port(t, 0)}, sshx.Credentials{Username: user, Password: []byte(pass)},
		sshx.DialOptions{Known: k})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	res, err := c.Run(ctx(t), cmd, nil)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestHelperLifecycle(t *testing.T) {
	if !helperbin.Available("amd64") && !helperbin.Available("arm64") {
		t.Skip("helper binaries not built; run scripts/build-helpers.sh")
	}
	svc, priv, _, _ := setup(t)
	srv := trusted(t, svc, servers.Input{Username: "cbmsudo", AuthType: servers.AuthPassword, Password: "sudo-Word-1"})
	if _, err := svc.HealthCheck(ctx(t), srv.ID); err != nil {
		t.Fatal(err)
	}
	// Without privileged session the installation is refused.
	if _, err := svc.InstallHelper(ctx(t), actor, srv.ID, "install"); !errors.Is(err, privsession.ErrNoSession) {
		t.Fatalf("install without privileged session: %v", err)
	}
	if _, err := svc.StartPrivileged(ctx(t), actor, srv.ID, privsession.Grant{Method: privsession.MethodSudo, SameUser: true, Password: []byte("sudo-Word-1")}); err != nil {
		t.Fatal(err)
	}
	res, err := svc.InstallHelper(ctx(t), actor, srv.ID, "install")
	if err != nil {
		var he *servers.HelperError
		errors.As(err, &he)
		t.Fatalf("install: %v %+v", err, he)
	}
	if res.Server.SetupState != servers.SetupReady || res.Server.HelperStatus != servers.HelperCurrent ||
		res.Server.HelperVersion != version.Version || res.Server.Status != servers.StatusHealthy {
		t.Fatalf("server after install: %s %s %s %s %s", res.Server.SetupState, res.Server.HelperStatus, res.Server.HelperVersion, res.Server.Status, res.Server.StatusMessage)
	}
	ids := map[string]string{}
	for _, s := range res.Steps {
		ids[s.ID] = s.Status
	}
	for _, want := range []string{"upload", "verify", "install", "sudoers", "verify_installation", "runner_version", "runner_health", "selftest"} {
		if ids[want] != "ok" {
			t.Errorf("step %s: %q (steps %+v)", want, ids[want], res.Steps)
		}
	}
	if ids["admin_restricted"] != "ok" {
		t.Errorf("backup-admin must not be reachable through the sudo rule: %+v", res.Steps)
	}

	// Files and permissions.
	for p, mode := range map[string]os.FileMode{remote.RunnerPath: 0o755, remote.AdminPath: 0o700, remote.ConfigDir: 0o700 | os.ModeDir,
		remote.StateDir: 0o700 | os.ModeDir, remote.SudoersPath: 0o440} {
		st, err := os.Stat(p)
		if err != nil || st.Mode() != mode {
			t.Errorf("%s: %v %v", p, err, st.Mode())
		}
	}
	rule, _ := os.ReadFile(remote.SudoersPath)
	if !strings.Contains(string(rule), "cbmsudo ALL=(root) NOPASSWD: "+remote.RunnerPath+"\n") {
		t.Errorf("sudoers rule: %q", rule)
	}
	if entries, _ := os.ReadDir("/tmp"); true {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "cbm-upload.") {
				t.Errorf("upload directory left behind: %s", e.Name())
			}
		}
	}

	// The runner accepts only UUIDs; paths and extra options are rejected.
	for _, bad := range []string{"run --job ../../etc/shadow --run 0192f0a2-0000-7000-8000-000000000001", "status --run /etc/passwd",
		"status --run 0192f0a2-0000-7000-8000-000000000001 --command id", "health --verbose", "shell"} {
		r := runAs(t, "cbmsudo", "sudo-Word-1", "sudo -n "+remote.RunnerPath+" "+bad)
		resp, err := remote.ParseResponse(r.Stdout)
		if err != nil || resp.OK || resp.Error.Code != remote.CodeUsage || r.ExitCode != 2 {
			t.Errorf("%q must be rejected as usage error: exit %d %s", bad, r.ExitCode, r.Stdout)
		}
	}
	r := runAs(t, "cbmsudo", "sudo-Word-1", "sudo -n "+remote.RunnerPath+" status --run 0192f0a2-0000-7000-8000-000000000001")
	if resp, _ := remote.ParseResponse(r.Stdout); resp == nil || resp.Error == nil || resp.Error.Code != remote.CodeRunNotFound {
		t.Errorf("unknown run: %s", r.Stdout)
	}
	// Another user has no sudo rule for the runner.
	if r := runAs(t, "cbmpass", "pass-Word-1", "sudo -n "+remote.RunnerPath+" version"); r.ExitCode == 0 {
		t.Error("user without rule could run the helper")
	}

	// Job installation through backup-admin in the privileged context.
	grant, _ := priv.Use(actor.UserID, srv.ID)
	conn, _, _ := svc.Connector(ctx(t), srv.ID)
	jobID := "0192f0a2-0000-7000-8000-00000000000a"
	plan := `{"sources":[]}`
	ident, _ := age.GenerateX25519Identity()
	script := `set -eu
F=$(mktemp /var/lib/cloud-backup-manager/staging/job.XXXXXX)
printf '%s' '{"format":1,"job_id":"` + jobID + `","revision":1,"plan_hash":"` + sha256Hex(plan) + `","recipient":"` + ident.Recipient().String() + `","plan":` + plan + `}' > "$F"
` + remote.AdminPath + ` install-job --file "$F"
` + remote.AdminPath + ` list-jobs`
	out, err := privsession.Run(ctx(t), conn, grant, script)
	if err != nil || out.ExitCode != 0 || !strings.Contains(string(out.Stdout), jobID) {
		t.Fatalf("install-job: %v %s %s", err, out.Stdout, out.Stderr)
	}
	if st, err := os.Stat(remote.ConfigDir + "/jobs/" + jobID + ".json"); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("job file: %v", err)
	}
	r = runAs(t, "cbmsudo", "sudo-Word-1", "sudo -n "+remote.RunnerPath+" run --job "+jobID+" --run 0192f0a2-0000-7000-8000-00000000000b --recipient "+
		ident.Recipient().String()+" --plan "+strings.Repeat("c", 64))
	if resp, _ := remote.ParseResponse(r.Stdout); resp == nil || resp.Error == nil || resp.Error.Code != remote.CodePlanMismatch {
		t.Errorf("installed job must be found and its plan hash checked: %s", r.Stdout)
	}
	// A plan hash mismatch is refused.
	bad := strings.Replace(script, sha256Hex(plan), strings.Repeat("0", 64), 1)
	if out, _ := privsession.Run(ctx(t), conn, grant, bad); out == nil || out.ExitCode == 0 {
		t.Error("job with wrong plan hash accepted")
	}

	// Update keeps the previous binary.
	if _, err := svc.InstallHelper(ctx(t), actor, srv.ID, "update"); err != nil {
		t.Fatalf("update: %v", err)
	}
	if _, err := os.Stat(remote.RunnerPath + ".previous"); err != nil {
		t.Error("previous runner not kept")
	}

	// Changing the SSH user rewrites the sudo rule.
	cr, err := svc.ReplaceCredentials(ctx(t), actor, srv.ID, servers.Input{Username: "cbmpass", AuthType: servers.AuthPassword, Password: "pass-Word-1"})
	if err != nil || cr.Result != servers.ResultConnected {
		t.Fatalf("user change: %v %+v", err, cr)
	}
	rule, _ = os.ReadFile(remote.SudoersPath)
	if !strings.Contains(string(rule), "cbmpass ALL=(root)") || strings.Contains(string(rule), "cbmsudo") {
		t.Errorf("sudo rule after user change: %q", rule)
	}
	if s, _ := svc.HealthCheck(ctx(t), srv.ID); s.HelperStatus != servers.HelperCurrent || s.Status != servers.StatusHealthy {
		t.Errorf("health after user change: %s %s %s", s.HelperStatus, s.Status, s.StatusMessage)
	}

	// Removing the rule externally is detected as broken helper.
	os.Rename(remote.SudoersPath, remote.SudoersPath+".bak")
	if s, _ := svc.HealthCheck(ctx(t), srv.ID); s.HelperStatus != servers.HelperBroken || s.StatusCode != servers.CodeHelperBroken {
		t.Errorf("missing sudo rule not detected: %s %s", s.HelperStatus, s.StatusCode)
	}
	os.Rename(remote.SudoersPath+".bak", remote.SudoersPath)

	// Removal (privileged session was ended by the credential change).
	if _, err := svc.StartPrivileged(ctx(t), actor, srv.ID, privsession.Grant{Method: privsession.MethodSu, Password: []byte("root-Word-1")}); err != nil {
		t.Fatal(err)
	}
	rm, err := svc.RemoveHelper(ctx(t), actor, srv.ID)
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	for _, p := range []string{remote.InstallDir, remote.ConfigDir, remote.StateDir, remote.SudoersPath} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s still exists", p)
		}
	}
	if rm.Server.SetupState != servers.SetupConnected || rm.Server.StatusCode != servers.CodeHelperMissing {
		t.Errorf("after removal: %s %s", rm.Server.SetupState, rm.Server.StatusCode)
	}
}

func TestHelperWarnsAboutBroadSudo(t *testing.T) {
	if !helperbin.Available("amd64") && !helperbin.Available("arm64") {
		t.Skip("helper binaries not built")
	}
	svc, _, _, _ := setup(t)
	srv := trusted(t, svc, servers.Input{Username: "cbmnopass", AuthType: servers.AuthPassword, Password: "nopass-Word-1"})
	svc.HealthCheck(ctx(t), srv.ID)
	if _, err := svc.StartPrivileged(ctx(t), actor, srv.ID, privsession.Grant{Method: privsession.MethodSudo, SameUser: true}); err != nil {
		t.Fatal(err)
	}
	res, err := svc.InstallHelper(ctx(t), actor, srv.ID, "install")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range res.Steps {
		found = found || (s.ID == "admin_restricted" && s.Status == "warning")
	}
	if !found {
		t.Errorf("broad sudo rights not reported: %+v", res.Steps)
	}
	if _, err := svc.RemoveHelper(ctx(t), actor, srv.ID); err != nil {
		t.Fatal(err)
	}
}
