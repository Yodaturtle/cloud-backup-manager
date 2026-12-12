// Package sso implements sign-in with OpenID Connect (authorization code
// flow with PKCE): discovery, login states, token verification, the rules
// that map groups and roles to application roles, the periodic session
// check with the refresh token and back-channel logout.
package sso

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"cloudbackupmanager/internal/cryptobox"
	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/settings"
)

// Cryptobox contexts.
const (
	SecretContext       = "oidc-client-secret"
	SessionTokenContext = "oidc-session-token"
)

// CallbackPath is the redirect URI path registered at the provider.
const CallbackPath = "/api/v1/auth/oidc/callback"

// Errors with a stable code for the login page.
var (
	ErrDisabled       = errors.New("SSO_DISABLED")
	ErrNoExternalURL  = errors.New("SSO_EXTERNAL_URL")
	ErrProvider       = errors.New("SSO_PROVIDER")
	ErrState          = errors.New("SSO_STATE")
	ErrToken          = errors.New("SSO_TOKEN")
	ErrStaleAuth      = errors.New("SSO_STALE")
	ErrRevoked        = errors.New("SSO_REVOKED")
	ErrTooManyPending = errors.New("SSO_BUSY")
)

// Claims are the facts about a person that the application uses.
type Claims struct {
	Subject    string
	Username   string
	Name       string
	Email      string
	SessionID  string
	AuthTime   time.Time
	Groups     []string
	Roles      []string // client roles and a top-level "roles" claim
	RealmRoles []string
}

// Tokens are kept (encrypted) with the session.
type Tokens struct {
	Refresh string
	IDToken string
}

// Result of a completed authorization code flow.
type Result struct {
	Claims    Claims
	Tokens    Tokens
	Purpose   string
	Return    string
	SessionID string
}

type loginState struct {
	nonce     string
	verifier  string
	purpose   string
	ret       string
	sessionID string
	created   time.Time
}

type provider struct {
	key        string
	p          *oidc.Provider
	oauth      oauth2.Config
	idv        *oidc.IDTokenVerifier
	atv        *oidc.IDTokenVerifier
	endSession string
	created    time.Time
}

// Service holds provider metadata, pending logins and the directory cache.
type Service struct {
	settings *settings.Service
	box      *cryptobox.Box
	db       *sql.DB
	log      *slog.Logger
	// HTTP is used for all requests to the identity provider.
	HTTP *http.Client

	mu      sync.Mutex
	prov    *provider
	states  map[string]*loginState
	jtis    map[string]time.Time
	dir     *Directory
	dirKey  string
	dirTime time.Time
}

// New creates the service.
func New(st *settings.Service, box *cryptobox.Box, db *sql.DB, log *slog.Logger) *Service {
	return &Service{settings: st, box: box, db: db, log: log, HTTP: &http.Client{Timeout: 15 * time.Second},
		states: map[string]*loginState{}, jtis: map[string]time.Time{}}
}

// EncryptSecret returns the stored form of the client secret.
func EncryptSecret(box *cryptobox.Box, secret string) string {
	return hex.EncodeToString(box.Seal([]byte(secret), SecretContext))
}

func (s *Service) open(enc, context string) (string, error) {
	if enc == "" {
		return "", nil
	}
	raw, err := hex.DecodeString(enc)
	if err != nil {
		return "", err
	}
	b, err := s.box.Open(raw, context)
	return string(b), err
}

// SealToken encrypts a token for the session table.
func (s *Service) SealToken(t string) string {
	if t == "" {
		return ""
	}
	return hex.EncodeToString(s.box.Seal([]byte(t), SessionTokenContext))
}

// OpenToken decrypts a token of the session table.
func (s *Service) OpenToken(enc string) string {
	t, _ := s.open(enc, SessionTokenContext)
	return t
}

// RedirectURI is the callback URL for the configured external URL.
func RedirectURI(externalURL string) string {
	if externalURL == "" {
		return ""
	}
	return strings.TrimRight(externalURL, "/") + CallbackPath
}

func (s *Service) ctx(ctx context.Context) context.Context {
	return oidc.ClientContext(ctx, s.HTTP)
}

// provider returns the cached provider for the current settings. Discovery
// results are kept for an hour; failures are not cached.
func (s *Service) provider(ctx context.Context) (*provider, error) {
	all := s.settings.Get()
	if !all.SSO.Enabled {
		return nil, ErrDisabled
	}
	return s.providerFor(ctx, all.SSO, all.General.ExternalURL, true)
}

func (s *Service) providerFor(ctx context.Context, cfg settings.SSO, externalURL string, cache bool) (*provider, error) {
	redirect := RedirectURI(externalURL)
	if redirect == "" {
		return nil, ErrNoExternalURL
	}
	key := cfg.Issuer + "\x00" + cfg.ClientID + "\x00" + cfg.ClientSecretEnc + "\x00" + redirect
	s.mu.Lock()
	if p := s.prov; cache && p != nil && p.key == key && time.Since(p.created) < time.Hour {
		s.mu.Unlock()
		return p, nil
	}
	s.mu.Unlock()
	secret, err := s.open(cfg.ClientSecretEnc, SecretContext)
	if err != nil {
		return nil, fmt.Errorf("%w: client secret cannot be decrypted", ErrProvider)
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	op, err := oidc.NewProvider(s.ctx(dctx), cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProvider, err)
	}
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
	}
	op.Claims(&meta)
	p := &provider{key: key, p: op, created: time.Now(), endSession: meta.EndSession,
		oauth: oauth2.Config{ClientID: cfg.ClientID, ClientSecret: secret, Endpoint: op.Endpoint(), RedirectURL: redirect,
			Scopes: []string{oidc.ScopeOpenID, "profile", "email"}},
		idv: op.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		// Access tokens of Keycloak are JWTs signed with the same keys but
		// with another audience; they carry the client roles.
		atv: op.Verifier(&oidc.Config{SkipClientIDCheck: true}),
	}
	if cache {
		s.mu.Lock()
		s.prov = p
		s.mu.Unlock()
	}
	return p, nil
}

// CheckWith performs discovery with the given (unsaved) settings.
func (s *Service) CheckWith(ctx context.Context, cfg settings.SSO) (map[string]string, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" {
		return nil, fmt.Errorf("%w: issuer and client ID are required", ErrProvider)
	}
	p, err := s.providerFor(ctx, cfg, s.settings.Get().General.ExternalURL, false)
	if err != nil {
		return nil, err
	}
	return map[string]string{"authorization_endpoint": p.oauth.Endpoint.AuthURL, "token_endpoint": p.oauth.Endpoint.TokenURL,
		"end_session_endpoint": p.endSession, "userinfo_endpoint": p.p.UserInfoEndpoint()}, nil
}

func random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("sso: random source failure: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Begin starts a login (purpose "login") or a re-authentication of an
// existing session (purpose "stepup") and returns the authorization URL and
// the state, which the caller binds to the browser with a cookie.
func (s *Service) Begin(ctx context.Context, purpose, ret, sessionID string) (string, string, error) {
	p, err := s.provider(ctx)
	if err != nil {
		return "", "", err
	}
	st := &loginState{nonce: random(24), verifier: oauth2.GenerateVerifier(), purpose: purpose, ret: ret,
		sessionID: sessionID, created: time.Now()}
	state := random(32)
	s.mu.Lock()
	for k, v := range s.states {
		if time.Since(v.created) > 10*time.Minute {
			delete(s.states, k)
		}
	}
	if len(s.states) >= 1000 {
		s.mu.Unlock()
		return "", "", ErrTooManyPending
	}
	s.states[state] = st
	s.mu.Unlock()
	opts := []oauth2.AuthCodeOption{oidc.Nonce(st.nonce), oauth2.S256ChallengeOption(st.verifier)}
	if purpose == "stepup" {
		// Force a fresh authentication at the provider.
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	}
	return p.oauth.AuthCodeURL(state, opts...), state, nil
}

// Finish completes the flow: state, code exchange, ID token, nonce.
func (s *Service) Finish(ctx context.Context, state, code string) (*Result, error) {
	s.mu.Lock()
	st := s.states[state]
	delete(s.states, state)
	s.mu.Unlock()
	if st == nil || time.Since(st.created) > 10*time.Minute {
		return nil, ErrState
	}
	p, err := s.provider(ctx)
	if err != nil {
		return nil, err
	}
	ectx, cancel := context.WithTimeout(s.ctx(ctx), 20*time.Second)
	defer cancel()
	tok, err := p.oauth.Exchange(ectx, code, oauth2.VerifierOption(st.verifier))
	if err != nil {
		return nil, fmt.Errorf("%w: code exchange: %v", ErrToken, err)
	}
	c, idToken, err := s.claims(ectx, p, tok, st.nonce)
	if err != nil {
		return nil, err
	}
	if st.purpose == "stepup" && (c.AuthTime.IsZero() || c.AuthTime.Before(st.created.Add(-time.Minute))) {
		return nil, ErrStaleAuth
	}
	return &Result{Claims: c, Tokens: Tokens{Refresh: tok.RefreshToken, IDToken: idToken}, Purpose: st.purpose, Return: st.ret,
		SessionID: st.sessionID}, nil
}

// claims verifies the ID token and merges its claims with those of the
// access token (when it is a verifiable JWT) and of the userinfo endpoint,
// so roles and groups are found wherever the provider puts them.
func (s *Service) claims(ctx context.Context, p *provider, tok *oauth2.Token, nonce string) (Claims, string, error) {
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return Claims{}, "", fmt.Errorf("%w: no ID token", ErrToken)
	}
	idt, err := p.idv.Verify(ctx, raw)
	if err != nil {
		return Claims{}, "", fmt.Errorf("%w: %v", ErrToken, err)
	}
	if nonce != "" && idt.Nonce != nonce {
		return Claims{}, "", fmt.Errorf("%w: nonce mismatch", ErrToken)
	}
	var sources []map[string]any
	var m map[string]any
	idt.Claims(&m)
	sources = append(sources, m)
	if at, err := p.atv.Verify(ctx, tok.AccessToken); err == nil && at.Subject == idt.Subject {
		var am map[string]any
		at.Claims(&am)
		if azp, _ := am["azp"].(string); azp == "" || azp == p.oauth.ClientID {
			sources = append(sources, am)
		}
	}
	if p.p.UserInfoEndpoint() != "" {
		if ui, err := p.p.UserInfo(ctx, oauth2.StaticTokenSource(tok)); err == nil && ui.Subject == idt.Subject {
			var um map[string]any
			ui.Claims(&um)
			sources = append(sources, um)
		}
	}
	c := extract(sources, p.oauth.ClientID)
	c.Subject = idt.Subject
	if c.Subject == "" {
		return Claims{}, "", fmt.Errorf("%w: no subject", ErrToken)
	}
	return c, raw, nil
}

func str(ms []map[string]any, k string) string {
	for _, m := range ms {
		if v, ok := m[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

func strs(v any) []string {
	var out []string
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok && s != "" {
				out = append(out, s)
			}
		}
	case string:
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

func extract(ms []map[string]any, clientID string) Claims {
	c := Claims{Username: str(ms, "preferred_username"), Name: str(ms, "name"), Email: str(ms, "email"), SessionID: str(ms, "sid")}
	if c.Name == "" {
		c.Name = strings.TrimSpace(str(ms, "given_name") + " " + str(ms, "family_name"))
	}
	if t, ok := ms[0]["auth_time"].(float64); ok {
		c.AuthTime = time.Unix(int64(t), 0)
	}
	groups, roles, realm := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, m := range ms {
		for _, g := range strs(m["groups"]) {
			groups[g] = true
		}
		for _, r := range strs(m["roles"]) {
			roles[r] = true
		}
		if ra, ok := m["realm_access"].(map[string]any); ok {
			for _, r := range strs(ra["roles"]) {
				realm[r] = true
			}
		}
		if res, ok := m["resource_access"].(map[string]any); ok {
			if cl, ok := res[clientID].(map[string]any); ok {
				for _, r := range strs(cl["roles"]) {
					roles[r] = true
				}
			}
		}
	}
	c.Groups, c.Roles, c.RealmRoles = keys(groups), keys(roles), keys(realm)
	return c
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var roleLevel = map[string]int{"viewer": 1, "operator": 2, "administrator": 3}

// MatchGroup compares a rule's group with a groups claim entry: full paths
// exactly (or below with subgroups), plain names with the last segment.
func MatchGroup(r settings.SSORule, claim string) bool {
	v := r.Value
	if !strings.HasPrefix(claim, "/") {
		if strings.HasPrefix(v, "/") {
			return claim == v[strings.LastIndexByte(v, '/')+1:]
		}
		return claim == v
	}
	if !strings.HasPrefix(v, "/") {
		v = "/" + v
	}
	return claim == v || (r.Subgroups && strings.HasPrefix(claim, strings.TrimRight(v, "/")+"/"))
}

// Evaluate returns the highest application role granted by the rules, or
// "" when none applies.
func Evaluate(rules []settings.SSORule, c Claims) string {
	best := ""
	for _, r := range rules {
		ok := false
		switch r.Type {
		case "group":
			for _, g := range c.Groups {
				if MatchGroup(r, g) {
					ok = true
					break
				}
			}
		case "role":
			ok = contains(c.Roles, r.Value)
		case "realm_role":
			ok = contains(c.RealmRoles, r.Value)
		}
		if ok && roleLevel[r.Role] > roleLevel[best] {
			best = r.Role
		}
	}
	return best
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// Refresh checks a session at the provider. ErrRevoked means the session
// or the account ended there (or the token is no longer valid); other
// errors are transient (provider unreachable).
func (s *Service) Refresh(ctx context.Context, refresh string) (Claims, Tokens, error) {
	p, err := s.provider(ctx)
	if err != nil {
		return Claims{}, Tokens{}, err
	}
	if refresh == "" {
		return Claims{}, Tokens{}, ErrRevoked
	}
	rctx, cancel := context.WithTimeout(s.ctx(ctx), 15*time.Second)
	defer cancel()
	tok, err := p.oauth.TokenSource(rctx, &oauth2.Token{RefreshToken: refresh, Expiry: time.Unix(1, 0)}).Token()
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && (re.ErrorCode == "invalid_grant" || (re.ErrorCode == "" && re.Response != nil && re.Response.StatusCode == http.StatusBadRequest)) {
			return Claims{}, Tokens{}, fmt.Errorf("%w: %s", ErrRevoked, re.ErrorDescription)
		}
		return Claims{}, Tokens{}, err
	}
	c, idToken, err := s.claims(rctx, p, tok, "")
	if err != nil {
		return Claims{}, Tokens{}, err
	}
	next := tok.RefreshToken
	if next == "" {
		next = refresh
	}
	return c, Tokens{Refresh: next, IDToken: idToken}, nil
}

// VerifyLogout validates a back-channel logout token and returns the
// provider session ID and subject.
func (s *Service) VerifyLogout(ctx context.Context, raw string) (string, string, error) {
	p, err := s.provider(ctx)
	if err != nil {
		return "", "", err
	}
	lt, err := p.idv.VerifyLogout(s.ctx(ctx), raw)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrToken, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, exp := range s.jtis {
		if time.Now().After(exp) {
			delete(s.jtis, k)
		}
	}
	if _, dup := s.jtis[lt.TokenID]; dup {
		return "", "", fmt.Errorf("%w: logout token replayed", ErrToken)
	}
	s.jtis[lt.TokenID] = lt.Expiry.Add(time.Minute)
	return lt.SessionID, lt.Subject, nil
}

// EndSessionURL is the provider's logout URL (RP-initiated logout) or "".
func (s *Service) EndSessionURL(ctx context.Context, idToken, postLogout string) string {
	p, err := s.provider(ctx)
	if err != nil || p.endSession == "" {
		return ""
	}
	u := p.endSession + "?client_id=" + urlQuery(p.oauth.ClientID)
	if idToken != "" {
		u += "&id_token_hint=" + urlQuery(idToken)
	}
	if postLogout != "" {
		u += "&post_logout_redirect_uri=" + urlQuery(postLogout)
	}
	return u
}

// RecordSeen remembers groups and roles of a sign-in for the rule editor.
func (s *Service) RecordSeen(ctx context.Context, c Claims) {
	now := dbtime.Now()
	add := func(kind string, values []string) {
		for i, v := range values {
			if i >= 200 || len(v) > 500 {
				break
			}
			s.db.ExecContext(ctx, `INSERT INTO sso_seen (kind, value, last_seen_at) VALUES (?, ?, ?)
				ON CONFLICT(kind, value) DO UPDATE SET last_seen_at = excluded.last_seen_at`, kind, v, now)
		}
	}
	add("group", c.Groups)
	add("role", c.Roles)
	add("realm_role", c.RealmRoles)
}

// Entry is a group or role offered in the rule editor.
type Entry struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	ID    string `json:"id,omitempty"`
	// Source: directory (read from the provider) or seen (in a sign-in).
	Source string `json:"source"`
}

// Seen lists the groups and roles seen in sign-ins.
func (s *Service) Seen(ctx context.Context) ([]Entry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kind, value FROM sso_seen ORDER BY kind, value LIMIT 2000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.Type, &e.Value); err != nil {
			return nil, err
		}
		e.Source = "seen"
		out = append(out, e)
	}
	return out, rows.Err()
}
