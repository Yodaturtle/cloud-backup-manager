// Package helperbin embeds the remote helper binaries (backup-runner,
// backup-admin) for every supported architecture. They are built by
// scripts/build-helpers.sh (and the Dockerfile) into internal/helperbin/bin
// before the central binary is compiled.
package helperbin

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
)

//go:embed all:bin
var files embed.FS

// ErrMissing means the helper binaries were not built into this release.
var ErrMissing = errors.New("remote helper binaries for this architecture are not included in this build")

// Binary is one embedded helper executable.
type Binary struct {
	Name   string
	Data   []byte
	SHA256 string
}

// Get returns runner and admin binaries for a Go architecture name
// (amd64, arm64).
func Get(arch string) (runner, admin Binary, err error) {
	load := func(name string) (Binary, error) {
		b, err := files.ReadFile("bin/" + name + "-linux-" + arch)
		if err != nil || len(b) == 0 {
			return Binary{}, ErrMissing
		}
		sum := sha256.Sum256(b)
		return Binary{Name: name, Data: b, SHA256: hex.EncodeToString(sum[:])}, nil
	}
	if runner, err = load("backup-runner"); err != nil {
		return
	}
	admin, err = load("backup-admin")
	return
}

// Available reports whether binaries for arch are embedded.
func Available(arch string) bool {
	_, _, err := Get(arch)
	return err == nil
}
