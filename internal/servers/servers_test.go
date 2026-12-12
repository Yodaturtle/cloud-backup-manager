package servers

import "testing"

func TestValidHost(t *testing.T) {
	for h, ok := range map[string]bool{"backup01.example.net": true, "192.0.2.4": true, "2001:db8::1": true,
		"": false, "-bad.example.net": false, "a..b": false, "host name": false, "x;rm -rf": false} {
		if ValidHost(h) != ok {
			t.Errorf("%q: want %v", h, ok)
		}
	}
}

func TestNormalizeArch(t *testing.T) {
	for in, want := range map[string]string{"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64", "armv7l": "arm"} {
		if got := NormalizeArch(in); got != want {
			t.Errorf("%s: got %s", in, got)
		}
	}
	if SupportedArch("arm") || !SupportedArch("amd64") {
		t.Error("supported architectures wrong")
	}
}

func TestParseFacts(t *testing.T) {
	out := []byte("os_name=Debian GNU/Linux\nkernel=6.1.0\ngarbage line\n=novalue\nbad key=1\nsudo=1\x1b[31m\n")
	f := ParseFacts(out)
	if f["os_name"] != "Debian GNU/Linux" || f["kernel"] != "6.1.0" {
		t.Fatalf("facts: %v", f)
	}
	if _, ok := f["bad key"]; ok {
		t.Error("invalid key accepted")
	}
	if f["sudo"] == "1\x1b[31m" {
		t.Error("control characters not removed")
	}
}

func TestInputValidation(t *testing.T) {
	in := Input{Name: " Web ", Host: "web.example.net", Username: "backup", AuthType: AuthPassword, Password: "secret"}
	f := FieldErrors{}
	in.validateBasics(f)
	in.validateCredentials(f)
	if len(f) != 0 || in.SSHPort != 22 || in.Name != "Web" {
		t.Fatalf("valid input rejected: %v %+v", f, in)
	}
	bad := Input{Name: "", Host: "bad host", SSHPort: 70000, Username: "no/slash", AuthType: "kerberos"}
	f = FieldErrors{}
	bad.validateBasics(f)
	bad.validateCredentials(f)
	for _, k := range []string{"name", "host", "ssh_port", "username", "auth_type"} {
		if f[k] == "" {
			t.Errorf("missing error for %s", k)
		}
	}
	key := Input{Username: "backup", AuthType: AuthSSHKey, PrivateKey: "not a key"}
	f = FieldErrors{}
	key.validateCredentials(f)
	validateKey(&key, f)
	if f["private_key"] == "" {
		t.Error("invalid key accepted")
	}
}
