package cryptobox

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func newBox(t *testing.T) *Box {
	t.Helper()
	k := make([]byte, KeySize)
	rand.Read(k)
	b, err := New(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealOpenRoundTrip(t *testing.T) {
	b := newBox(t)
	ct := b.Seal([]byte("s3cret"), "server:1:password")
	if bytes.Contains(ct, []byte("s3cret")) {
		t.Fatal("ciphertext contains plaintext")
	}
	pt, err := b.Open(ct, "server:1:password")
	if err != nil || string(pt) != "s3cret" {
		t.Fatalf("round trip failed: %v %q", err, pt)
	}
}

func TestOpenRejectsWrongContextTamperingAndWrongKey(t *testing.T) {
	b := newBox(t)
	ct := b.Seal([]byte("value"), "server:1:password")
	if _, err := b.Open(ct, "server:2:password"); err != ErrDecrypt {
		t.Fatal("ciphertext must be bound to its context")
	}
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 1
	if _, err := b.Open(tampered, "server:1:password"); err != ErrDecrypt {
		t.Fatal("tampering must be detected")
	}
	if _, err := newBox(t).Open(ct, "server:1:password"); err != ErrDecrypt {
		t.Fatal("other key must not decrypt")
	}
	if _, err := b.Open([]byte{1, 2}, "x"); err != ErrDecrypt {
		t.Fatal("short input must fail")
	}
}

func TestNonceUniqueness(t *testing.T) {
	b := newBox(t)
	x, y := b.Seal([]byte("a"), "c"), b.Seal([]byte("a"), "c")
	if bytes.Equal(x, y) {
		t.Fatal("identical plaintexts must produce different ciphertexts")
	}
}

func TestParseMasterKeyEncodings(t *testing.T) {
	k := make([]byte, KeySize)
	rand.Read(k)
	for name, input := range map[string][]byte{
		"raw":    k,
		"hex":    []byte(hex.EncodeToString(k) + "\n"),
		"base64": []byte(base64.StdEncoding.EncodeToString(k) + "\n"),
	} {
		got, err := ParseMasterKey(input)
		if err != nil || !bytes.Equal(got, k) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, bad := range [][]byte{nil, []byte("short"), make([]byte, 31), []byte("zz" + hex.EncodeToString(k)[2:])} {
		if _, err := ParseMasterKey(bad); err == nil {
			t.Errorf("expected rejection of %d byte input", len(bad))
		}
	}
}

func TestLoadMasterKeyFileErrors(t *testing.T) {
	if _, err := LoadMasterKeyFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing file must fail")
	}
	p := filepath.Join(t.TempDir(), "key")
	os.WriteFile(p, []byte("too short"), 0o600)
	if _, err := LoadMasterKeyFile(p); err == nil {
		t.Fatal("invalid key must fail")
	}
}

func TestMACIsPurposeSeparated(t *testing.T) {
	b := newBox(t)
	if bytes.Equal(b.MAC("a", []byte("x")), b.MAC("b", []byte("x"))) {
		t.Fatal("MAC must depend on purpose")
	}
}
