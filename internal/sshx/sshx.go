// Package sshx wraps golang.org/x/crypto/ssh with strict host key checking,
// typed errors and context aware command execution.
//
// There is deliberately no option to disable host key verification: an
// unknown key is reported to the caller (ErrHostKeyUnknown) so that an
// administrator can inspect and explicitly trust it.
package sshx

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Error codes shared with the API and UI.
const (
	CodeUnreachable     = "SSH_UNREACHABLE"
	CodeHostKeyUnknown  = "SSH_HOST_KEY_UNKNOWN"
	CodeHostKeyChanged  = "SSH_HOST_KEY_CHANGED"
	CodeAuthFailed      = "SSH_AUTH_FAILED"
	CodeHandshakeFailed = "SSH_HANDSHAKE_FAILED"
	CodeKeyInvalid      = "SSH_KEY_INVALID"
	CodeKeyPassphrase   = "SSH_KEY_PASSPHRASE_REQUIRED"
	CodeCommandFailed   = "SSH_COMMAND_FAILED"
)

// Error is a classified SSH failure.
type Error struct {
	Code      string
	Message   string
	Presented *HostKey // set for host key errors
	Err       error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return e.Code + ": " + e.Message + ": " + e.Err.Error()
	}
	return e.Code + ": " + e.Message
}

func (e *Error) Unwrap() error { return e.Err }

// Code extracts the classification code of err, or "" if unclassified.
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// HostKey describes a server host key.
type HostKey struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	Data        []byte `json:"-"`
}

// NewHostKey builds a HostKey from a public key.
func NewHostKey(k ssh.PublicKey) *HostKey {
	return &HostKey{Type: k.Type(), Fingerprint: ssh.FingerprintSHA256(k), Data: k.Marshal()}
}

// Equal compares type and key material in constant time.
func (h *HostKey) Equal(o *HostKey) bool {
	return h != nil && o != nil && h.Type == o.Type && subtle.ConstantTimeCompare(h.Data, o.Data) == 1
}

// Credentials used for authentication. Byte slices allow callers to wipe them.
type Credentials struct {
	Username   string
	Password   []byte
	PrivateKey []byte
	Passphrase []byte
}

// Target identifies an SSH endpoint.
type Target struct {
	Host string
	Port int
}

func (t Target) addr() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

// DefaultTimeout bounds connection establishment including handshake.
const DefaultTimeout = 20 * time.Second

// ParseSigner parses an OpenSSH/PEM private key, handling passphrases.
func ParseSigner(key, passphrase []byte) (ssh.Signer, error) {
	if len(key) == 0 {
		return nil, &Error{Code: CodeKeyInvalid, Message: "private key is empty"}
	}
	if IsPuTTYKey(key) {
		converted, err := ConvertPuTTYKey(key, passphrase)
		if err != nil {
			return nil, err
		}
		key = converted
	}
	var signer ssh.Signer
	var err error
	if len(passphrase) > 0 {
		signer, err = ssh.ParsePrivateKeyWithPassphrase(key, passphrase)
		if err != nil && strings.Contains(err.Error(), "not password protected") {
			signer, err = ssh.ParsePrivateKey(key)
		}
	} else {
		signer, err = ssh.ParsePrivateKey(key)
	}
	if err != nil {
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			return nil, &Error{Code: CodeKeyPassphrase, Message: "the private key is protected by a passphrase"}
		}
		if errors.Is(err, x509IncorrectPassword) || strings.Contains(err.Error(), "decryption password incorrect") {
			return nil, &Error{Code: CodeKeyPassphraseWrong, Message: "the key passphrase is incorrect"}
		}
		return nil, &Error{Code: CodeKeyInvalid, Message: "the private key could not be parsed"}
	}
	return signer, nil
}

var x509IncorrectPassword = errors.New("x509: decryption password incorrect")

func authMethods(c Credentials) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if len(c.PrivateKey) > 0 {
		signer, err := ParseSigner(c.PrivateKey, c.Passphrase)
		if err != nil {
			return nil, err
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if len(c.Password) > 0 {
		pw := string(c.Password)
		methods = append(methods, ssh.Password(pw),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					// Only answer hidden prompts; never send the password to
					// a visible (echoing) prompt.
					if !echos[i] {
						answers[i] = pw
					}
				}
				return answers, nil
			}))
	}
	if len(methods) == 0 {
		return nil, &Error{Code: CodeAuthFailed, Message: "no credentials configured"}
	}
	return methods, nil
}

// Client is an authenticated SSH connection.
type Client struct {
	*ssh.Client
	HostKey *HostKey
}

// DialOptions controls host key verification for Dial.
type DialOptions struct {
	// Known is the trusted host key. Nil means no key is trusted yet; the
	// connection then fails with CodeHostKeyUnknown unless AcceptFingerprint
	// matches the presented key.
	Known *HostKey
	// AcceptFingerprint allows a first connection to a key the administrator
	// has just confirmed in the UI. It is only honoured when Known is nil.
	AcceptFingerprint string
	Timeout           time.Duration
}

type hostKeyGuard struct {
	mu        sync.Mutex
	presented *HostKey
	opts      DialOptions
}

func (g *hostKeyGuard) callback(_ string, _ net.Addr, key ssh.PublicKey) error {
	hk := NewHostKey(key)
	g.mu.Lock()
	g.presented = hk
	g.mu.Unlock()
	if g.opts.Known != nil {
		if g.opts.Known.Equal(hk) {
			return nil
		}
		return &Error{Code: CodeHostKeyChanged, Message: "the server presented a different host key", Presented: hk}
	}
	if g.opts.AcceptFingerprint != "" && subtle.ConstantTimeCompare([]byte(g.opts.AcceptFingerprint), []byte(hk.Fingerprint)) == 1 {
		return nil
	}
	return &Error{Code: CodeHostKeyUnknown, Message: "the host key is not trusted yet", Presented: hk}
}

// Dial connects and authenticates. Host key algorithms are restricted to the
// trusted key type so that a server offering several keys is compared
// against the right one.
func Dial(ctx context.Context, t Target, creds Credentials, opts DialOptions) (*Client, error) {
	methods, err := authMethods(creds)
	if err != nil {
		return nil, err
	}
	return dial(ctx, t, creds.Username, methods, opts)
}

// ProbeHostKey fetches the presented host key without authenticating.
func ProbeHostKey(ctx context.Context, t Target, timeout time.Duration) (*HostKey, error) {
	return probeKey(ctx, t, DialOptions{Timeout: timeout})
}

func probeKey(ctx context.Context, t Target, opts DialOptions) (*HostKey, error) {
	_, err := dial(ctx, t, "probe", []ssh.AuthMethod{ssh.Password("")}, opts)
	var e *Error
	if errors.As(err, &e) && e.Presented != nil {
		return e.Presented, nil
	}
	if err == nil {
		return nil, errors.New("unexpected successful probe")
	}
	return nil, err
}

func dial(ctx context.Context, t Target, user string, methods []ssh.AuthMethod, opts DialOptions) (*Client, error) {
	if opts.Timeout == 0 {
		opts.Timeout = DefaultTimeout
	}
	guard := &hostKeyGuard{opts: opts}
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            methods,
		HostKeyCallback: guard.callback,
		Timeout:         opts.Timeout,
		ClientVersion:   "SSH-2.0-CloudBackupManager",
	}
	if opts.Known != nil {
		cfg.HostKeyAlgorithms = algorithmsFor(opts.Known.Type)
	}
	dctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	conn, err := (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext(dctx, "tcp", t.addr())
	if err != nil {
		return nil, &Error{Code: CodeUnreachable, Message: "connection to " + t.addr() + " failed", Err: err}
	}
	deadline, _ := dctx.Deadline()
	conn.SetDeadline(deadline)
	c, chans, reqs, err := ssh.NewClientConn(conn, t.addr(), cfg)
	if err != nil {
		conn.Close()
		var e *Error
		if errors.As(err, &e) {
			return nil, e
		}
		msg := err.Error()
		switch {
		case strings.Contains(msg, "unable to authenticate") || strings.Contains(msg, "no supported methods remain"):
			return nil, &Error{Code: CodeAuthFailed, Message: "authentication failed"}
		case errors.Is(err, io.EOF) || isTimeout(err):
			return nil, &Error{Code: CodeUnreachable, Message: "the connection was closed during the handshake", Err: err}
		default:
			// With a trusted key the algorithms are restricted to its type. A
			// server that no longer offers that type has changed its host key
			// and must be reported as such, not as a generic failure.
			if opts.Known != nil && strings.Contains(msg, "no common algorithm for host key") {
				probeOpts := DialOptions{Timeout: opts.Timeout}
				if hk, perr := probeKey(ctx, t, probeOpts); perr == nil && !opts.Known.Equal(hk) {
					return nil, &Error{Code: CodeHostKeyChanged, Message: "the server no longer offers the trusted host key type", Presented: hk}
				}
			}
			return nil, &Error{Code: CodeHandshakeFailed, Message: "SSH handshake failed", Err: err}
		}
	}
	conn.SetDeadline(time.Time{})
	client := &Client{Client: ssh.NewClient(c, chans, reqs)}
	guard.mu.Lock()
	client.HostKey = guard.presented
	guard.mu.Unlock()
	return client, nil
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// algorithmsFor maps a key type to acceptable signature algorithms.
func algorithmsFor(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{keyType}
}

// Result of a remote command.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// MaxOutput limits captured output to protect against hostile servers.
const MaxOutput = 8 << 20

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.limit - l.buf.Len(); room > 0 {
		if len(p) > room {
			l.buf.Write(p[:room])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

// Run executes cmd and waits for completion or context cancellation. A
// non-zero exit status is returned in Result.ExitCode, not as error.
func (c *Client) Run(ctx context.Context, cmd string, stdin io.Reader) (*Result, error) {
	s, err := c.NewSession()
	if err != nil {
		return nil, &Error{Code: CodeCommandFailed, Message: "cannot open session", Err: err}
	}
	defer s.Close()
	var out, errb = &limitedBuffer{limit: MaxOutput}, &limitedBuffer{limit: MaxOutput}
	s.Stdout, s.Stderr, s.Stdin = out, errb, stdin
	done := make(chan error, 1)
	if err := s.Start(cmd); err != nil {
		return nil, &Error{Code: CodeCommandFailed, Message: "cannot start command", Err: err}
	}
	go func() { done <- s.Wait() }()
	select {
	case <-ctx.Done():
		s.Signal(ssh.SIGKILL)
		s.Close()
		return nil, ctx.Err()
	case err := <-done:
		res := &Result{Stdout: out.buf.Bytes(), Stderr: errb.buf.Bytes()}
		if err != nil {
			var exit *ssh.ExitError
			if errors.As(err, &exit) {
				res.ExitCode = exit.ExitStatus()
				return res, nil
			}
			var missing *ssh.ExitMissingError
			if errors.As(err, &missing) {
				res.ExitCode = -1
				return res, nil
			}
			return nil, &Error{Code: CodeCommandFailed, Message: "command failed", Err: err}
		}
		return res, nil
	}
}

// ShellQuote quotes s for POSIX shells.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// Describe formats a Result for diagnostics without secrets.
func (r *Result) Describe() string {
	return fmt.Sprintf("exit=%d stderr=%q", r.ExitCode, truncate(string(r.Stderr), 400))
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// Stream runs cmd and copies its stdout to w without buffering the whole
// output (used for transport packages). Stderr is captured (capped).
func (c *Client) Stream(ctx context.Context, cmd string, w io.Writer) (*Result, error) {
	s, err := c.NewSession()
	if err != nil {
		return nil, &Error{Code: CodeCommandFailed, Message: "cannot open session", Err: err}
	}
	defer s.Close()
	errb := &limitedBuffer{limit: 1 << 20}
	s.Stdout, s.Stderr = w, errb
	if err := s.Start(cmd); err != nil {
		return nil, &Error{Code: CodeCommandFailed, Message: "cannot start command", Err: err}
	}
	done := make(chan error, 1)
	go func() { done <- s.Wait() }()
	select {
	case <-ctx.Done():
		s.Signal(ssh.SIGKILL)
		s.Close()
		return nil, ctx.Err()
	case err := <-done:
		res := &Result{Stderr: errb.buf.Bytes()}
		if err != nil {
			var exit *ssh.ExitError
			if errors.As(err, &exit) {
				res.ExitCode = exit.ExitStatus()
				return res, nil
			}
			var missing *ssh.ExitMissingError
			if errors.As(err, &missing) {
				res.ExitCode = -1
				return res, nil
			}
			return nil, &Error{Code: CodeCommandFailed, Message: "stream failed", Err: err}
		}
		return res, nil
	}
}
