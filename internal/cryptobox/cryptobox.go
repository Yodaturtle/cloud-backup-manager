// Package cryptobox implements authenticated encryption of persisted secrets
// with keys derived from the application master key.
//
// Envelope format (version 1): 0x01 || nonce(12) || AES-256-GCM(ciphertext||tag).
// Every ciphertext is bound to a context string (additional authenticated
// data) such as "server:<id>:password" so that ciphertexts cannot be moved
// between rows or columns without detection.
package cryptobox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/hkdf"
)

const (
	envelopeV1 byte = 0x01
	nonceSize       = 12
	// KeySize is the required master key length in bytes.
	KeySize = 32
)

// ErrDecrypt is returned for any authentication or format failure. Details
// are intentionally not exposed.
var ErrDecrypt = errors.New("cryptobox: decryption failed")

// Box encrypts and authenticates application secrets.
type Box struct {
	aead    cipher.AEAD
	macKey  []byte
	keyHint string
}

// LoadMasterKeyFile reads the master key. Accepted encodings: 32 raw bytes,
// 64 hexadecimal characters or standard base64 of 32 bytes (surrounding
// whitespace ignored). Anything else is rejected; there is no plaintext
// fallback.
func LoadMasterKeyFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("master key file %s is not accessible: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("master key path %s is a directory", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("master key file %s cannot be read: %w", path, err)
	}
	return ParseMasterKey(raw)
}

// ParseMasterKey decodes key material as described in LoadMasterKeyFile.
func ParseMasterKey(raw []byte) ([]byte, error) {
	if len(raw) == KeySize {
		return append([]byte(nil), raw...), nil
	}
	text := strings.TrimSpace(string(raw))
	if len(text) == 2*KeySize {
		if k, err := hex.DecodeString(text); err == nil {
			return k, nil
		}
	}
	if k, err := base64.StdEncoding.DecodeString(text); err == nil && len(k) == KeySize {
		return k, nil
	}
	return nil, fmt.Errorf("master key must be exactly %d random bytes (raw, hex or base64); got %d bytes of input", KeySize, len(raw))
}

// New derives purpose-specific subkeys from the master key.
func New(master []byte) (*Box, error) {
	if len(master) != KeySize {
		return nil, fmt.Errorf("cryptobox: master key must be %d bytes", KeySize)
	}
	encKey := derive(master, "cloud-backup-manager/credential-encryption/v1")
	macKey := derive(master, "cloud-backup-manager/mac/v1")
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	hint := sha256.Sum256(derive(master, "cloud-backup-manager/key-id/v1"))
	return &Box{aead: aead, macKey: macKey, keyHint: hex.EncodeToString(hint[:4])}, nil
}

func derive(master []byte, info string) []byte {
	out := make([]byte, KeySize)
	r := hkdf.New(sha256.New, master, nil, []byte(info))
	if _, err := io.ReadFull(r, out); err != nil {
		panic("cryptobox: hkdf failure: " + err.Error())
	}
	return out
}

// KeyID returns a short non-secret identifier of the master key. It lets
// operators verify that the expected key is mounted.
func (b *Box) KeyID() string { return b.keyHint }

// Seal encrypts plaintext bound to context.
func (b *Box) Seal(plaintext []byte, context string) []byte {
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		panic("cryptobox: random source failure: " + err.Error())
	}
	out := make([]byte, 0, 1+nonceSize+len(plaintext)+b.aead.Overhead())
	out = append(out, envelopeV1)
	out = append(out, nonce...)
	return b.aead.Seal(out, nonce, plaintext, []byte(context))
}

// Open decrypts an envelope produced by Seal with the same context.
func (b *Box) Open(envelope []byte, context string) ([]byte, error) {
	if len(envelope) < 1+nonceSize+b.aead.Overhead() || envelope[0] != envelopeV1 {
		return nil, ErrDecrypt
	}
	nonce := envelope[1 : 1+nonceSize]
	pt, err := b.aead.Open(nil, nonce, envelope[1+nonceSize:], []byte(context))
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// MAC computes a keyed hash for purpose-separated lookups of high entropy
// values (recovery codes, session tokens).
func (b *Box) MAC(purpose string, data []byte) []byte {
	m := hmac.New(sha256.New, b.macKey)
	m.Write([]byte(purpose))
	m.Write([]byte{0})
	m.Write(data)
	return m.Sum(nil)
}

// Zero overwrites a byte slice. Best effort only: Go may have copied the
// data before, but it shortens the lifetime of secrets in memory.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
