// Keys in testdata/ppk: Throw-away keys generated with puttygen 0.81 exclusively for unit tests.
// They are not used anywhere else. Passphrase of encrypted files: `test-phrase-1`.
package sshx

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

const ppkPass = "test-phrase-1"

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "ppk", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestConvertPuTTYKeys(t *testing.T) {
	types := []string{"ed25519", "rsa", "ecdsa256", "ecdsa384", "ecdsa521"}
	variants := []struct {
		suffix    string
		encrypted bool
	}{{"v3-plain", false}, {"v3-argon2id", true}, {"v2-plain", false}, {"v2-enc", true}}
	for _, typ := range types {
		wantPub := strings.Fields(string(readFixture(t, typ+".pub")))
		for _, v := range variants {
			name := typ + "-" + v.suffix + ".ppk"
			t.Run(name, func(t *testing.T) {
				data := readFixture(t, name)
				if !IsPuTTYKey(data) {
					t.Fatal("not detected as PuTTY key")
				}
				pass := []byte(nil)
				if v.encrypted {
					pass = []byte(ppkPass)
				}
				out, err := ConvertPuTTYKey(data, pass)
				if err != nil {
					t.Fatalf("convert: %v", err)
				}
				if !strings.HasPrefix(string(out), "-----BEGIN OPENSSH PRIVATE KEY-----") {
					t.Fatalf("unexpected output: %.40s", out)
				}
				if v.encrypted {
					var missing *ssh.PassphraseMissingError
					if _, err := ssh.ParsePrivateKey(out); !errors.As(err, &missing) {
						t.Fatalf("converted key must stay encrypted, got %v", err)
					}
				}
				signer, err := ParseSigner(out, pass)
				if err != nil {
					t.Fatalf("parse converted key: %v", err)
				}
				got := strings.Fields(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
				if got[0] != wantPub[0] || got[1] != wantPub[1] {
					t.Fatalf("public key mismatch:\n got %v\nwant %v", got[:2], wantPub[:2])
				}
				// ParseSigner accepts the PuTTY file directly as well.
				if _, err := ParseSigner(data, pass); err != nil {
					t.Fatalf("ParseSigner on ppk: %v", err)
				}
			})
		}
	}
}

func TestConvertPuTTYKeyArgon2i(t *testing.T) {
	if _, err := ConvertPuTTYKey(readFixture(t, "ed25519-v3-argon2i.ppk"), []byte(ppkPass)); err != nil {
		t.Fatal(err)
	}
}

func TestConvertPuTTYKeyErrors(t *testing.T) {
	cases := []struct {
		name, file, pass, code string
	}{
		{"wrong passphrase v3", "ed25519-v3-argon2id.ppk", "wrong", CodeKeyPassphraseWrong},
		{"wrong passphrase v2", "rsa-v2-enc.ppk", "wrong", CodeKeyPassphraseWrong},
		{"missing passphrase", "ecdsa256-v3-argon2id.ppk", "", CodeKeyPassphrase},
		{"argon2d", "ed25519-v3-argon2d.ppk", ppkPass, CodeKeyUnsupported},
	}
	for _, c := range cases {
		_, err := ConvertPuTTYKey(readFixture(t, c.file), []byte(c.pass))
		if Code(err) != c.code {
			t.Errorf("%s: got %v, want %s", c.name, err, c.code)
		}
	}
	// A passphrase given for an unencrypted key is ignored.
	if _, err := ConvertPuTTYKey(readFixture(t, "rsa-v3-plain.ppk"), []byte("unused")); err != nil {
		t.Errorf("plain key with passphrase: %v", err)
	}
	// Tampering with an unencrypted key is detected by the MAC.
	data := string(readFixture(t, "ed25519-v3-plain.ppk"))
	data = strings.Replace(data, "Comment: cbm-test-ed25519", "Comment: tampered", 1)
	if _, err := ConvertPuTTYKey([]byte(data), nil); Code(err) != CodeKeyInvalid {
		t.Errorf("tampered: %v", err)
	}
	if _, err := ConvertPuTTYKey([]byte("PuTTY-User-Key-File-1: ssh-rsa\n"), nil); Code(err) != CodeKeyUnsupported {
		t.Errorf("v1: %v", err)
	}
}

func TestConvertPuTTYKeyNeverPanicsOnTruncation(t *testing.T) {
	data := readFixture(t, "rsa-v2-enc.ppk")
	for i := 0; i < len(data); i += 7 {
		ConvertPuTTYKey(data[:i], []byte(ppkPass))
	}
	lines := strings.Split(string(readFixture(t, "ecdsa384-v3-plain.ppk")), "\n")
	for i := range lines {
		mod := append([]string(nil), lines...)
		mod[i] = strings.Repeat("A", len(mod[i]))
		ConvertPuTTYKey([]byte(strings.Join(mod, "\n")), nil)
	}
}

func TestParseSignerPassphraseClassification(t *testing.T) {
	out, err := ConvertPuTTYKey(readFixture(t, "ed25519-v3-argon2id.ppk"), []byte(ppkPass))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSigner(out, []byte("wrong")); Code(err) != CodeKeyPassphraseWrong {
		t.Fatalf("wrong passphrase on OpenSSH key: %v", err)
	}
	if _, err := ParseSigner([]byte("garbage"), []byte("x")); Code(err) != CodeKeyInvalid {
		t.Fatalf("garbage: %v", err)
	}
}
