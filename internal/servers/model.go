// Package servers manages remote Linux servers: encrypted SSH credentials,
// host key trust, connection tests, health checks and privileged sessions.
package servers

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Setup states.
const (
	SetupNew       = "new"       // created, connection not yet verified
	SetupConnected = "connected" // SSH login verified, remote helper missing
	SetupReady     = "ready"     // remote helper installed
)

// Status values.
const (
	StatusUnknown = "unknown"
	StatusHealthy = "healthy"
	StatusWarning = "warning"
	StatusError   = "error"
)

// Auth types.
const (
	AuthPassword = "password"
	AuthSSHKey   = "ssh_key"
)

// Status codes that are not SSH errors.
const (
	CodeHelperMissing = "REMOTE_HELPER_MISSING"
	CodeClockDrift    = "CLOCK_DRIFT"
	CodeUnsupportedOS = "UNSUPPORTED_ARCHITECTURE"
)

var (
	ErrNotFound       = errors.New("server not found")
	ErrHostKeyMissing = errors.New("the host key has not been trusted yet")
)

// Server is the API representation. Secret values are never included; only
// their presence is reported.
type Server struct {
	ID                 string     `json:"id"`
	Name               string     `json:"name"`
	Description        string     `json:"description"`
	Host               string     `json:"host"`
	SSHPort            int        `json:"ssh_port"`
	Username           string     `json:"username"`
	AuthType           string     `json:"auth_type"`
	HasPassword        bool       `json:"has_password"`
	HasPrivateKey      bool       `json:"has_private_key"`
	HasKeyPassphrase   bool       `json:"has_key_passphrase"`
	HostKeyType        string     `json:"host_key_type"`
	HostKeyFingerprint string     `json:"host_key_fingerprint"`
	HostKeyTrustedAt   *time.Time `json:"host_key_trusted_at"`
	HostKeyTrustedBy   string     `json:"host_key_trusted_by"`
	SetupState         string     `json:"setup_state"`
	Status             string     `json:"status"`
	StatusCode         string     `json:"status_code"`
	StatusMessage      string     `json:"status_message"`
	HelperVersion      string     `json:"helper_version"`
	HelperStatus       string     `json:"helper_status"`
	DockerDetected     *bool      `json:"docker_detected"`
	DockerVersion      string     `json:"docker_version"`
	OSName             string     `json:"os_name"`
	OSVersion          string     `json:"os_version"`
	Architecture       string     `json:"architecture"`
	Kernel             string     `json:"kernel"`
	SystemdDetected    *bool      `json:"systemd_detected"`
	SudoDetected       *bool      `json:"sudo_detected"`
	ClockDriftSeconds  *int64     `json:"clock_drift_seconds"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
	LastSeenAt         *time.Time `json:"last_seen_at"`
	LastHealthCheckAt  *time.Time `json:"last_health_check_at"`

	hostKeyData []byte
}

// Input is used to create a server or change its connection settings.
// Secret fields are write-only.
type Input struct {
	Name          string `json:"name"`
	Description   string `json:"description"`
	Host          string `json:"host"`
	SSHPort       int    `json:"ssh_port"`
	Username      string `json:"username"`
	AuthType      string `json:"auth_type"`
	Password      string `json:"password"`
	PrivateKey    string `json:"private_key"`
	KeyPassphrase string `json:"key_passphrase"`
}

// FieldErrors maps field names to messages.
type FieldErrors map[string]string

func (f FieldErrors) Error() string {
	var parts []string
	for k, v := range f {
		parts = append(parts, k+": "+v)
	}
	return "validation failed: " + strings.Join(parts, "; ")
}

var (
	hostnameLabel   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,31}$`)
)

// ValidHost accepts IP addresses and RFC 1123 host names.
func ValidHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	for _, label := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if !hostnameLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// ValidUsername accepts common Linux account names.
func ValidUsername(u string) bool { return usernamePattern.MatchString(u) }

const maxPrivateKey = 32 << 10

// validateBasics checks non-secret fields.
func (in *Input) validateBasics(f FieldErrors) {
	in.Name = strings.TrimSpace(in.Name)
	in.Description = strings.TrimSpace(in.Description)
	in.Host = strings.TrimSpace(in.Host)
	in.Username = strings.TrimSpace(in.Username)
	if in.Name == "" || len([]rune(in.Name)) > 100 {
		f["name"] = "required, at most 100 characters"
	}
	if len([]rune(in.Description)) > 500 {
		f["description"] = "at most 500 characters"
	}
	if !ValidHost(in.Host) {
		f["host"] = "must be a valid host name or IP address"
	}
	if in.SSHPort == 0 {
		in.SSHPort = 22
	}
	if in.SSHPort < 1 || in.SSHPort > 65535 {
		f["ssh_port"] = "must be between 1 and 65535"
	}
}

// validateCredentials checks the credential fields. requireSecrets is false
// when existing stored secrets may be kept.
func (in *Input) validateCredentials(f FieldErrors) {
	if !ValidUsername(in.Username) {
		f["username"] = "must be a valid Linux user name"
	}
	switch in.AuthType {
	case AuthPassword:
		if in.Password == "" {
			f["password"] = "required"
		}
		if len(in.Password) > 1024 {
			f["password"] = "too long"
		}
	case AuthSSHKey:
		if strings.TrimSpace(in.PrivateKey) == "" {
			f["private_key"] = "required"
		}
		if len(in.PrivateKey) > maxPrivateKey {
			f["private_key"] = "too large"
		}
		if len(in.KeyPassphrase) > 1024 {
			f["key_passphrase"] = "too long"
		}
	default:
		f["auth_type"] = "must be password or ssh_key"
	}
}

// NormalizeArch maps uname -m output to Go/Docker architecture names.
func NormalizeArch(m string) string {
	switch m {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	case "armv7l", "armv6l":
		return "arm"
	}
	return m
}

// SupportedArch reports whether the remote helper can be built for arch.
func SupportedArch(arch string) bool { return arch == "amd64" || arch == "arm64" }
