package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/ids"
	"cloudbackupmanager/internal/users"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

var (
	// ErrPasskeyUnavailable means no external URL is configured.
	ErrPasskeyUnavailable = errors.New("passkeys require a configured external URL")
	// ErrCeremony means the ceremony is unknown, expired or belongs to someone else.
	ErrCeremony = errors.New("passkey ceremony expired or invalid")
	// ErrPasskeyRejected means the authenticator response did not validate.
	ErrPasskeyRejected = errors.New("passkey verification failed")
	// ErrTooManyCeremonies protects memory against unauthenticated floods.
	ErrTooManyCeremonies = errors.New("too many pending passkey ceremonies")
)

const (
	ceremonyTTL      = 5 * time.Minute
	maxCeremonies    = 5000
	maxPasskeyName   = 80
	ceremonyRegister = "register"
	ceremonyLogin    = "login"
	ceremonyStepUp   = "step_up"
)

// PasskeyInfo is the public view of a registered passkey.
type PasskeyInfo struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

type ceremony struct {
	kind    string
	userID  string
	data    webauthn.SessionData
	expires time.Time
}

// Passkeys implements WebAuthn registration and authentication.
type Passkeys struct {
	db    *sql.DB
	users *users.Store
	mu    sync.Mutex
	cer   map[string]*ceremony
}

// NewPasskeys creates the passkey service.
func NewPasskeys(db *sql.DB, us *users.Store) *Passkeys {
	return &Passkeys{db: db, users: us, cer: map[string]*ceremony{}}
}

type waUser struct {
	u     *users.User
	creds []webauthn.Credential
}

func (w *waUser) WebAuthnID() []byte                         { return []byte(w.u.ID) }
func (w *waUser) WebAuthnName() string                       { return w.u.Username }
func (w *waUser) WebAuthnDisplayName() string                { return w.u.DisplayName }
func (w *waUser) WebAuthnCredentials() []webauthn.Credential { return w.creds }

// RelyingParty derives the WebAuthn configuration from the external URL.
func RelyingParty(externalURL, appName string) (*webauthn.WebAuthn, error) {
	if externalURL == "" {
		return nil, ErrPasskeyUnavailable
	}
	u, err := url.Parse(externalURL)
	if err != nil || u.Hostname() == "" {
		return nil, ErrPasskeyUnavailable
	}
	return webauthn.New(&webauthn.Config{
		RPID:          u.Hostname(),
		RPDisplayName: appName,
		RPOrigins:     []string{externalURL},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferNoAttestation,
	})
}

func (p *Passkeys) storeCeremony(c *ceremony) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if len(p.cer) >= maxCeremonies {
		for id, x := range p.cer {
			if now.After(x.expires) {
				delete(p.cer, id)
			}
		}
		if len(p.cer) >= maxCeremonies {
			return "", ErrTooManyCeremonies
		}
	}
	id := randomToken(24)
	c.expires = now.Add(ceremonyTTL)
	p.cer[id] = c
	return id, nil
}

// takeCeremony removes and returns a ceremony; each ceremony is single use.
func (p *Passkeys) takeCeremony(id, kind, userID string) (*ceremony, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.cer[id]
	if !ok {
		return nil, ErrCeremony
	}
	delete(p.cer, id)
	if c.kind != kind || c.userID != userID || time.Now().After(c.expires) {
		return nil, ErrCeremony
	}
	return c, nil
}

// CleanupCeremonies drops expired ceremonies.
func (p *Passkeys) CleanupCeremonies() {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for id, c := range p.cer {
		if now.After(c.expires) {
			delete(p.cer, id)
		}
	}
}

func (p *Passkeys) credentials(ctx context.Context, userID string) ([]webauthn.Credential, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT credential_json FROM passkeys WHERE user_id = ?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []webauthn.Credential
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var c webauthn.Credential
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p *Passkeys) loadUser(ctx context.Context, userID string) (*waUser, error) {
	u, err := p.users.Get(ctx, userID)
	if err != nil {
		return nil, err
	}
	creds, err := p.credentials(ctx, userID)
	if err != nil {
		return nil, err
	}
	return &waUser{u: u, creds: creds}, nil
}

// BeginRegistration starts registering a new passkey for user.
func (p *Passkeys) BeginRegistration(ctx context.Context, rp *webauthn.WebAuthn, userID string) (string, any, error) {
	wu, err := p.loadUser(ctx, userID)
	if err != nil {
		return "", nil, err
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(wu.creds))
	for _, c := range wu.creds {
		exclude = append(exclude, c.Descriptor())
	}
	opts, data, err := rp.BeginRegistration(wu, webauthn.WithExclusions(exclude),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired))
	if err != nil {
		return "", nil, err
	}
	id, err := p.storeCeremony(&ceremony{kind: ceremonyRegister, userID: userID, data: *data})
	return id, opts, err
}

// FinishRegistration validates the attestation and stores the passkey.
func (p *Passkeys) FinishRegistration(ctx context.Context, rp *webauthn.WebAuthn, userID, ceremonyID, name string, response []byte) (*PasskeyInfo, error) {
	// The authenticator has already stored the passkey at this point, so
	// the name never makes the registration fail.
	name, err := p.RegistrationName(ctx, userID, name)
	if err != nil {
		return nil, err
	}
	c, err := p.takeCeremony(ceremonyID, ceremonyRegister, userID)
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return nil, ErrPasskeyRejected
	}
	wu, err := p.loadUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	cred, err := rp.CreateCredential(wu, c.data, parsed)
	if err != nil {
		return nil, ErrPasskeyRejected
	}
	raw, err := json.Marshal(cred)
	if err != nil {
		return nil, err
	}
	info := &PasskeyInfo{ID: ids.New(), Name: name, CreatedAt: time.Now().UTC()}
	if _, err := p.db.ExecContext(ctx, `INSERT INTO passkeys(id, user_id, credential_id, credential_json, sign_count, name, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, info.ID, userID, cred.ID, string(raw), cred.Authenticator.SignCount, name,
		dbtime.Format(info.CreatedAt)); err != nil {
		return nil, err
	}
	return info, nil
}

// BeginLogin starts a discoverable (username-less) passkey login.
func (p *Passkeys) BeginLogin(rp *webauthn.WebAuthn) (string, any, error) {
	opts, data, err := rp.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return "", nil, err
	}
	id, err := p.storeCeremony(&ceremony{kind: ceremonyLogin, data: *data})
	return id, opts, err
}

// FinishLogin validates a discoverable assertion and returns the user id.
func (p *Passkeys) FinishLogin(ctx context.Context, rp *webauthn.WebAuthn, ceremonyID string, response []byte) (string, error) {
	c, err := p.takeCeremony(ceremonyID, ceremonyLogin, "")
	if err != nil {
		return "", err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return "", ErrPasskeyRejected
	}
	var found *waUser
	handler := func(_, userHandle []byte) (webauthn.User, error) {
		wu, err := p.loadUser(ctx, string(userHandle))
		if err != nil {
			return nil, err
		}
		if !wu.u.Enabled {
			return nil, errors.New("user disabled")
		}
		found = wu
		return wu, nil
	}
	cred, err := rp.ValidateDiscoverableLogin(handler, c.data, parsed)
	if err != nil || found == nil {
		return "", ErrPasskeyRejected
	}
	if err := p.recordUse(ctx, found.u.ID, cred); err != nil {
		return "", err
	}
	return found.u.ID, nil
}

// BeginStepUp starts a user-bound assertion for re-authentication.
func (p *Passkeys) BeginStepUp(ctx context.Context, rp *webauthn.WebAuthn, userID string) (string, any, error) {
	wu, err := p.loadUser(ctx, userID)
	if err != nil {
		return "", nil, err
	}
	if len(wu.creds) == 0 {
		return "", nil, errors.New("no passkey registered")
	}
	opts, data, err := rp.BeginLogin(wu, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return "", nil, err
	}
	id, err := p.storeCeremony(&ceremony{kind: ceremonyStepUp, userID: userID, data: *data})
	return id, opts, err
}

// FinishStepUp validates a user-bound assertion.
func (p *Passkeys) FinishStepUp(ctx context.Context, rp *webauthn.WebAuthn, userID, ceremonyID string, response []byte) error {
	c, err := p.takeCeremony(ceremonyID, ceremonyStepUp, userID)
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return ErrPasskeyRejected
	}
	wu, err := p.loadUser(ctx, userID)
	if err != nil {
		return err
	}
	cred, err := rp.ValidateLogin(wu, c.data, parsed)
	if err != nil {
		return ErrPasskeyRejected
	}
	return p.recordUse(ctx, userID, cred)
}

// recordUse persists the new sign counter. A clone warning (counter went
// backwards) rejects the authentication.
func (p *Passkeys) recordUse(ctx context.Context, userID string, cred *webauthn.Credential) error {
	if cred.Authenticator.CloneWarning {
		return ErrPasskeyRejected
	}
	raw, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	res, err := p.db.ExecContext(ctx, `UPDATE passkeys SET credential_json = ?, sign_count = ?, last_used_at = ?
		WHERE user_id = ? AND credential_id = ?`, string(raw), cred.Authenticator.SignCount, dbtime.Now(), userID, cred.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrPasskeyRejected
	}
	return nil
}

// List returns the passkeys of a user.
func (p *Passkeys) List(ctx context.Context, userID string) ([]PasskeyInfo, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT id, name, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PasskeyInfo{}
	for rows.Next() {
		var i PasskeyInfo
		var created string
		var last sql.NullString
		if err := rows.Scan(&i.ID, &i.Name, &created, &last); err != nil {
			return nil, err
		}
		i.CreatedAt, i.LastUsedAt = dbtime.Parse(created), dbtime.ParseNull(last)
		out = append(out, i)
	}
	return out, rows.Err()
}

// RegistrationName returns the name for a new passkey: the given one
// (shortened to the maximum length) or, when empty, "Passkey <n>" with the
// next number not yet used by the user.
func (p *Passkeys) RegistrationName(ctx context.Context, userID, name string) (string, error) {
	name = strings.TrimSpace(name)
	if r := []rune(name); len(r) > maxPasskeyName {
		return strings.TrimSpace(string(r[:maxPasskeyName])), nil
	}
	if name != "" {
		return name, nil
	}
	existing, err := p.List(ctx, userID)
	if err != nil {
		return "", err
	}
	used := map[string]bool{}
	for _, e := range existing {
		used[e.Name] = true
	}
	for n := len(existing) + 1; ; n++ {
		if candidate := fmt.Sprintf("Passkey %d", n); !used[candidate] {
			return candidate, nil
		}
	}
}

// Rename changes the display name of a passkey owned by userID.
func (p *Passkeys) Rename(ctx context.Context, userID, id, name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > maxPasskeyName {
		return errors.New("passkey name must be 1-80 characters")
	}
	res, err := p.db.ExecContext(ctx, `UPDATE passkeys SET name = ? WHERE id = ? AND user_id = ?`, name, id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// Delete removes a passkey owned by userID and returns its name.
func (p *Passkeys) Delete(ctx context.Context, userID, id string) (string, error) {
	var name string
	if err := p.db.QueryRowContext(ctx, `SELECT name FROM passkeys WHERE id = ? AND user_id = ?`, id, userID).Scan(&name); err != nil {
		return "", err
	}
	_, err := p.db.ExecContext(ctx, `DELETE FROM passkeys WHERE id = ? AND user_id = ?`, id, userID)
	return name, err
}
