// Package remote contains the remote helper (backup-runner, backup-admin)
// and the protocol shared with the central application.
//
// Security boundary: backup-runner is executable by the normal SSH user via
// a NOPASSWD sudo rule. It therefore accepts no paths, commands or other
// free-form values – only fixed sub-commands and UUIDs that are resolved to
// root-owned state. backup-admin is only reachable in a privileged session.
package remote

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Remote file system layout.
const (
	InstallDir  = "/usr/local/lib/cloud-backup-manager"
	RunnerPath  = InstallDir + "/backup-runner"
	AdminPath   = InstallDir + "/backup-admin"
	ConfigDir   = "/etc/cloud-backup-manager"
	StateDir    = "/var/lib/cloud-backup-manager"
	SudoersPath = "/etc/sudoers.d/cloud-backup-manager"
)

// Error codes reported by the helper.
const (
	CodeUsage          = "USAGE"
	CodeNotRoot        = "NOT_ROOT"
	CodeInstallation   = "INSTALLATION_INVALID"
	CodeJobNotFound    = "JOB_NOT_FOUND"
	CodeRunNotFound    = "RUN_NOT_FOUND"
	CodeInvalidJob     = "JOB_DEFINITION_INVALID"
	CodeNotImplemented = "NOT_IMPLEMENTED"
	CodeIO             = "IO_ERROR"
)

// ErrorInfo describes a failed helper command.
type ErrorInfo struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Response is the single JSON object a helper command prints on stdout.
type Response struct {
	OK       bool            `json:"ok"`
	Command  string          `json:"command"`
	Version  string          `json:"version"`
	Protocol int             `json:"protocol"`
	Data     json.RawMessage `json:"data,omitempty"`
	Error    *ErrorInfo      `json:"error,omitempty"`
}

// VersionInfo is the data of the "version" command.
type VersionInfo struct {
	Version  string `json:"version"`
	Protocol int    `json:"protocol"`
	Arch     string `json:"arch"`
	OS       string `json:"os"`
}

// HealthCheck is one item of the helper health report.
type HealthCheck struct {
	ID     string `json:"id"`
	Status string `json:"status"` // ok, warning, error
	Detail string `json:"detail,omitempty"`
}

// HealthInfo is the data of the "health" command.
type HealthInfo struct {
	Status           string        `json:"status"`
	Checks           []HealthCheck `json:"checks"`
	JobCount         int           `json:"job_count"`
	StagingFreeBytes uint64        `json:"staging_free_bytes"`
	DockerAvailable  bool          `json:"docker_available"`
}

// SelfTestInfo is the data of the "selftest" command: random data written
// to, read back from and removed from the staging area, returned to the
// caller so the transfer path through sudo is verified as well.
type SelfTestInfo struct {
	Bytes   int    `json:"bytes"`
	SHA256  string `json:"sha256"`
	Payload []byte `json:"payload"`
}

// Error is a helper error with a code.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// Errf creates an Error.
func Errf(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// write prints a response as one JSON line.
func write(w io.Writer, command, version string, protocol int, data any, err error) {
	r := Response{OK: err == nil, Command: command, Version: version, Protocol: protocol}
	if err != nil {
		var he *Error
		if errors.As(err, &he) {
			r.Error = &ErrorInfo{Code: he.Code, Message: he.Message}
		} else {
			r.Error = &ErrorInfo{Code: CodeIO, Message: err.Error()}
		}
	} else if data != nil {
		b, merr := json.Marshal(data)
		if merr != nil {
			r.OK, r.Error = false, &ErrorInfo{Code: CodeIO, Message: merr.Error()}
		} else {
			r.Data = b
		}
	}
	b, _ := json.Marshal(r)
	w.Write(append(b, '\n'))
}

// ParseResponse extracts the last JSON line of helper output. Anything
// printed before it (for example sudo warnings) is ignored.
func ParseResponse(out []byte) (*Response, error) {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var r Response
		if err := json.Unmarshal([]byte(line), &r); err == nil && r.Command != "" {
			return &r, nil
		}
	}
	return nil, errors.New("no helper response found in output")
}

// Decode unmarshals the response data into v.
func (r *Response) Decode(v any) error {
	if !r.OK {
		if r.Error != nil {
			return &Error{Code: r.Error.Code, Message: r.Error.Message}
		}
		return Errf(CodeIO, "helper reported an unspecified error")
	}
	if len(r.Data) == 0 || v == nil {
		return nil
	}
	return json.Unmarshal(r.Data, v)
}

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidUUID accepts only canonical lower-case UUIDs, so an argument can
// never be interpreted as a path or option.
func ValidUUID(s string) bool { return uuidPattern.MatchString(s) }

// parseFlags parses "--name value" pairs. Every flag must be listed in
// allowed together with a validator; unknown flags, duplicates, missing
// values and positional arguments are rejected.
func parseFlags(args []string, allowed map[string]func(string) bool) (map[string]string, error) {
	out := map[string]string{}
	for i := 0; i < len(args); i++ {
		name, ok := strings.CutPrefix(args[i], "--")
		valid, known := allowed[name]
		if !ok || !known {
			return nil, Errf(CodeUsage, "unexpected argument %q", args[i])
		}
		if _, dup := out[name]; dup {
			return nil, Errf(CodeUsage, "duplicate flag --%s", name)
		}
		if i+1 >= len(args) {
			return nil, Errf(CodeUsage, "flag --%s needs a value", name)
		}
		if !valid(args[i+1]) {
			return nil, Errf(CodeUsage, "invalid value for --%s", name)
		}
		out[name] = args[i+1]
		i++
	}
	for name := range allowed {
		if _, ok := out[name]; !ok {
			return nil, Errf(CodeUsage, "missing flag --%s", name)
		}
	}
	return out, nil
}
