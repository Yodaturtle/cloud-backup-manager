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
	"golang.org/x/oauth2/clientcredentials"

	"cloudbackupmanager/internal/cryptobox"
	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/settings"
)

// Cryptobox contexts.
const (
	SecretContext       = "oidc-client-secret"
	SessionTokenContext = "oidc-session-token"
)

// Endpoint paths relative to the public address.
const (
	LoginPath        = "/auth/oidc/login"
	CallbackPath     = "/auth/oidc/callback"
	BackchannelPath  = "/auth/oidc/backchannel-logout"
	FrontchannelPath = "/auth/oidc/frontchannel-logout"
	LoggedOutPath    = "/logged-out"
	LocalLoginPath   = "/login?local=1"
	// Addresses of versions before 0.23, kept until the operator switched.
	LegacyCallbackPath    = "/api/v1/auth/oidc/callback"
	LegacyBackchannelPath = "/api/v1/auth/oidc/backchannel-logout"
	LegacyLoggedOutPath   = "/login?logged_out=1"
)

// Paths are the absolute addresses for the provider (empty without a
// public address).
type Paths struct {
	Base, Callback, Backchannel, Frontchannel, LoggedOut, LocalLogin string
}

// PathsFor returns the addresses for the public address; legacy selects the
// addresses of versions before 0.23.
func PathsFor(externalURL string, legacy bool) Paths {
	ext := strings.TrimRight(externalURL, "/")
	if ext == "" {
		return Paths{}
	}
	p := Paths{Base: ext, Callback: ext + CallbackPath, Backchannel: ext + BackchannelPath, Frontchannel: ext + FrontchannelPath,
		LoggedOut: ext + LoggedOutPath, LocalLogin: ext + LocalLoginPath}
	if legacy {
		p.Callback, p.Backchannel, p.LoggedOut = ext+LegacyCallbackPath, ext+LegacyBackchannelPath, ext+LegacyLoggedOutPath
	}
	return p
}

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
	ErrGroupOverage   = errors.New("SSO_GROUP_OVERAGE")
	ErrTenant         = errors.New("SSO_TENANT")
)

// Claims are the facts about a person that the application uses.
type Claims struct {
	Subject string
	// Email and whether it counts as verified (Keycloak/generic:
	// email_verified; Entra: account of the configured tenant).
	EmailVerified bool
	Username      string
	Name          string
	Email         string
	SessionID     string
	AuthTime      time.Time
	Groups        []string
	Roles         []string // client roles, app roles or a "roles" claim
	RealmRoles    []string
	// GroupOverage: the token carries no groups because there are too many
	// (Entra); they are read from the directory or the sign-in is refused.
	GroupOverage bool
	// Raw are the received claims without tokens (for "Test sign-in").
	Raw map[string]any `json:"-"`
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
	cfgHash   string
	nonce     string
	verifier  string
	purpose   string
	ret       string
	sessionID string
	created   time.Time
}

type provider struct {
	key        string
	cfg        settings.SSO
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
	// EnvSecret is the client secret from the environment; it takes
	// precedence over the stored one.
	EnvSecret string
	// GraphBase overrides the Microsoft Graph endpoint (tests).
	GraphBase string

	mu      sync.Mutex
	prov    *provider
	states  map[string]*loginState
	jtis    map[string]time.Time
	dir     *Directory
	dirKey  string
	dirTime time.Time
	tests   map[string]*TestResult
}

// New creates the service.
func New(st *settings.Service, box *cryptobox.Box, db *sql.DB, log *slog.Logger) *Service {
	return &Service{settings: st, box: box, db: db, log: log, HTTP: &http.Client{Timeout: 15 * time.Second},
		states: map[string]*loginState{}, jtis: map[string]time.Time{}, tests: map[string]*TestResult{}}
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

// RedirectURI is the callback URL for the public address.
func RedirectURI(externalURL string, legacy bool) string {
	return PathsFor(externalURL, legacy).Callback
}

func (s *Service) ctx(ctx context.Context) context.Context {
	return oidc.ClientContext(ctx, s.HTTP)
}

// provider returns the cached provider for the current settings; the
// binding must be active. Discovery results are kept for an hour;
// failures are not cached.
func (s *Service) provider(ctx context.Context) (*provider, error) {
	all := s.settings.Get()
	if !all.SSO.Enabled {
		return nil, ErrDisabled
	}
	return s.providerFor(ctx, all.SSO, all.General.ExternalURL, true)
}

// savedProvider uses the saved settings whether active or not (connection
// check and test sign-in).
func (s *Service) savedProvider(ctx context.Context) (*provider, error) {
	all := s.settings.Get()
	return s.providerFor(ctx, all.SSO, all.General.ExternalURL, true)
}

func (s *Service) providerFor(ctx context.Context, cfg settings.SSO, externalURL string, cache bool) (*provider, error) {
	redirect := RedirectURI(externalURL, cfg.LegacyPaths)
	if redirect == "" {
		return nil, ErrNoExternalURL
	}
	if cfg.Issuer == "" || cfg.ClientID == "" {
		return nil, fmt.Errorf("%w: issuer and client ID are required", ErrProvider)
	}
	key := cfg.ConnectionHash() + "\x00" + redirect + "\x00" + s.EnvSecret + "\x00" + fmt.Sprint(cfg.ClockSkewSeconds) + "\x00" +
		cfg.ClaimGroups + cfg.ClaimUsername + cfg.ClaimName + cfg.ClaimEmail
	s.mu.Lock()
	if p := s.prov; cache && p != nil && p.key == key && time.Since(p.created) < time.Hour {
		s.mu.Unlock()
		return p, nil
	}
	s.mu.Unlock()
	secret := s.EnvSecret
	if secret == "" {
		var err error
		if secret, err = s.open(cfg.ClientSecretEnc, SecretContext); err != nil {
			return nil, fmt.Errorf("%w: client secret cannot be decrypted", ErrProvider)
		}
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
	skew := time.Duration(cfg.ClockSkewSeconds) * time.Second
	now := func() time.Time { return time.Now().Add(-skew) }
	scopes := strings.Fields(cfg.Scopes)
	if len(scopes) == 0 {
		scopes = strings.Fields(settings.DefaultSSOScopes)
	}
	p := &provider{key: key, cfg: cfg, p: op, created: time.Now(), endSession: meta.EndSession,
		oauth: oauth2.Config{ClientID: cfg.ClientID, ClientSecret: secret, Endpoint: op.Endpoint(), RedirectURL: redirect, Scopes: scopes},
		idv:   op.Verifier(&oidc.Config{ClientID: cfg.ClientID, Now: now}),
		// Access tokens of Keycloak are JWTs signed with the same keys but
		// with another audience; they carry the client roles (azp checked).
		atv: op.Verifier(&oidc.Config{SkipClientIDCheck: true, Now: now}),
	}
	if cache {
		s.mu.Lock()
		s.prov = p
		s.mu.Unlock()
	}
	return p, nil
}

// CheckItem is one result of "Check connection".
type CheckItem struct {
	Key    string `json:"key"` // discovery, client_auth, directory
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
	Count  int    `json:"count,omitempty"`
}

// CheckResult of "Check connection" for the saved settings.
type CheckResult struct {
	OK bool `json:"ok"`
	// ClientAuth: the client signed in with client credentials. Without it
	// a test sign-in is required before activation.
	ClientAuth bool        `json:"client_auth"`
	Items      []CheckItem `json:"items"`
	Hash       string      `json:"-"`
}

// Check runs discovery, a client-credentials sign-in and (in directory
// mode) the directory read for the saved settings.
func (s *Service) Check(ctx context.Context) *CheckResult {
	all := s.settings.Get()
	cfg := all.SSO
	res := &CheckResult{Hash: cfg.ConnectionHash(), Items: []CheckItem{}}
	p, err := s.providerFor(ctx, cfg, all.General.ExternalURL, false)
	if err != nil {
		res.Items = append(res.Items, CheckItem{Key: "discovery", Detail: errorText(err)})
		return res
	}
	res.Items = append(res.Items, CheckItem{Key: "discovery", OK: true})
	cc := clientcredentials.Config{ClientID: p.oauth.ClientID, ClientSecret: p.oauth.ClientSecret, TokenURL: p.oauth.Endpoint.TokenURL}
	if cfg.Provider == settings.ProviderEntra {
		cc.Scopes = []string{"https://graph.microsoft.com/.default"}
	}
	cctx, cancel := context.WithTimeout(s.ctx(ctx), 15*time.Second)
	defer cancel()
	if _, err := cc.Token(cctx); err != nil {
		res.Items = append(res.Items, CheckItem{Key: "client_auth", Detail: errorText(err)})
	} else {
		res.ClientAuth = true
		res.Items = append(res.Items, CheckItem{Key: "client_auth", OK: true})
	}
	if cfg.Directory && cfg.Provider != settings.ProviderGeneric {
		d, err := s.readDirectory(ctx, p, true)
		switch {
		case err != nil:
			res.Items = append(res.Items, CheckItem{Key: "directory", Detail: errorText(err)})
		default:
			item := CheckItem{Key: "directory", OK: true, Count: len(d.Entries)}
			if len(d.Warnings) > 0 {
				item.Detail = strings.Join(d.Warnings, "; ")
				item.OK = len(d.Entries) > 0
			}
			res.Items = append(res.Items, item)
		}
	}
	res.OK = true
	for _, it := range res.Items {
		if it.Key == "discovery" && !it.OK {
			res.OK = false
		}
	}
	return res
}

func errorText(err error) string {
	t := err.Error()
	if len(t) > 300 {
		t = t[:300]
	}
	return t
}

func random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("sso: random source failure: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Begin starts a login (purpose "login"), a re-authentication of an
// existing session ("stepup") or a test sign-in by an administrator
// ("test", also while the binding is inactive) and returns the
// authorization URL and the state, which the caller binds to the browser.
func (s *Service) Begin(ctx context.Context, purpose, ret, sessionID string) (string, string, error) {
	var p *provider
	var err error
	if purpose == "test" {
		p, err = s.savedProvider(ctx)
	} else {
		p, err = s.provider(ctx)
	}
	if err != nil {
		return "", "", err
	}
	st := &loginState{cfgHash: p.cfg.ConnectionHash(), nonce: random(24), verifier: oauth2.GenerateVerifier(), purpose: purpose, ret: ret,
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
	if purpose == "stepup" || purpose == "test" {
		// Force a fresh authentication at the provider.
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	}
	return p.oauth.AuthCodeURL(state, opts...), state, nil
}

// Purpose returns the purpose of a pending state without consuming it.
func (s *Service) Purpose(state string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.states[state]; st != nil {
		return st.purpose
	}
	return ""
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
	res := &Result{Purpose: st.purpose, Return: st.ret, SessionID: st.sessionID}
	if code == "" {
		return res, ErrState
	}
	var p *provider
	var err error
	if st.purpose == "test" {
		p, err = s.savedProvider(ctx)
	} else {
		p, err = s.provider(ctx)
	}
	if err != nil {
		return res, err
	}
	if p.cfg.ConnectionHash() != st.cfgHash {
		return res, fmt.Errorf("%w: settings changed during the sign-in", ErrState)
	}
	ectx, cancel := context.WithTimeout(s.ctx(ctx), 20*time.Second)
	defer cancel()
	tok, err := p.oauth.Exchange(ectx, code, oauth2.VerifierOption(st.verifier))
	if err != nil {
		return res, fmt.Errorf("%w: code exchange: %v", ErrToken, err)
	}
	c, idToken, err := s.claims(ectx, p, tok, st.nonce)
	if err != nil {
		return res, err
	}
	if (st.purpose == "stepup" || st.purpose == "test") && (c.AuthTime.IsZero() || c.AuthTime.Before(st.created.Add(-time.Minute))) {
		return res, ErrStaleAuth
	}
	res.Claims, res.Tokens = c, Tokens{Refresh: tok.RefreshToken, IDToken: idToken}
	return res, nil
}

// claims verifies the ID token and merges its claims with those of the
// access token (when it is a verifiable JWT for this client) and of the
// userinfo endpoint, so roles and groups are found wherever the provider
// puts them. The subject is the permanent link key of the profile.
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
	var m map[string]any
	idt.Claims(&m)
	if azp, ok := m["azp"].(string); ok && azp != "" && azp != p.oauth.ClientID {
		return Claims{}, "", fmt.Errorf("%w: azp is not this client", ErrToken)
	}
	if iat, ok := m["iat"].(float64); ok && time.Unix(int64(iat), 0).After(time.Now().Add(time.Duration(p.cfg.ClockSkewSeconds)*time.Second+5*time.Second)) {
		return Claims{}, "", fmt.Errorf("%w: issued in the future", ErrToken)
	}
	sources := []map[string]any{m}
	if p.cfg.Provider != settings.ProviderEntra {
		if at, err := p.atv.Verify(ctx, tok.AccessToken); err == nil && at.Subject == idt.Subject {
			var am map[string]any
			at.Claims(&am)
			if azp, _ := am["azp"].(string); azp == p.oauth.ClientID {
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
	}
	c, err := extract(sources, p.cfg)
	if err != nil {
		return Claims{}, "", err
	}
	if p.cfg.Provider != settings.ProviderEntra {
		c.Subject = idt.Subject
	}
	if c.Subject == "" {
		return Claims{}, "", fmt.Errorf("%w: no subject", ErrToken)
	}
	if c.GroupOverage {
		if !p.cfg.Directory {
			return Claims{}, "", ErrGroupOverage
		}
		groups, err := s.entraGroups(ctx, p, c.Subject)
		if err != nil {
			return Claims{}, "", fmt.Errorf("%w: %v", ErrGroupOverage, err)
		}
		c.Groups = groups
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

// path returns the value at a dot path ("realm_access.roles").
func path(m map[string]any, p string) any {
	var cur any = m
	for _, part := range strings.Split(p, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[part]
	}
	return cur
}

func strPath(ms []map[string]any, p string) string {
	for _, m := range ms {
		if v, ok := path(m, p).(string); ok && v != "" {
			return v
		}
	}
	return ""
}

func extract(ms []map[string]any, cfg settings.SSO) (Claims, error) {
	c := Claims{Username: strPath(ms, cfg.ClaimUsername), Name: strPath(ms, cfg.ClaimName), Email: strPath(ms, cfg.ClaimEmail),
		SessionID: str(ms, "sid"), Raw: map[string]any{}}
	for k, v := range ms[0] {
		c.Raw[k] = v
	}
	if c.Name == "" {
		c.Name = strings.TrimSpace(str(ms, "given_name") + " " + str(ms, "family_name"))
	}
	if t, ok := ms[0]["auth_time"].(float64); ok {
		c.AuthTime = time.Unix(int64(t), 0)
	} else if cfg.Provider == settings.ProviderEntra {
		// Entra sends no auth_time; the token's issue time is the sign-in.
		if t, ok := ms[0]["iat"].(float64); ok {
			c.AuthTime = time.Unix(int64(t), 0)
		}
	}
	groups, roles, realm := map[string]bool{}, map[string]bool{}, map[string]bool{}
	switch cfg.Provider {
	case settings.ProviderEntra:
		m := ms[0]
		tid, _ := m["tid"].(string)
		oid, _ := m["oid"].(string)
		if tid == "" || oid == "" {
			return c, fmt.Errorf("%w: tid or oid missing", ErrToken)
		}
		if !strings.EqualFold(tid, cfg.EntraTenant) {
			return c, fmt.Errorf("%w: account of another tenant", ErrTenant)
		}
		c.Subject = strings.ToLower(tid) + ":" + strings.ToLower(oid)
		if names, ok := m["_claim_names"].(map[string]any); ok {
			if _, over := names["groups"]; over {
				c.GroupOverage = true
			}
		}
		for _, g := range strs(m["groups"]) {
			groups[strings.ToLower(g)] = true
		}
		for _, r := range strs(m["roles"]) {
			roles[r] = true
		}
		if c.Email == "" && strings.Contains(c.Username, "@") {
			c.Email = c.Username
		}
		c.EmailVerified = c.Email != ""
	case settings.ProviderGeneric:
		for _, m := range ms {
			for _, v := range strs(path(m, cfg.ClaimGroups)) {
				groups[v], roles[v] = true, true
			}
		}
		c.EmailVerified = emailVerified(ms)
	default:
		for _, m := range ms {
			for _, g := range strs(path(m, cfg.ClaimGroups)) {
				groups[g] = true
			}
			for _, r := range strs(m["roles"]) {
				roles[r] = true
			}
			for _, r := range strs(path(m, "realm_access.roles")) {
				realm[r] = true
			}
			if res, ok := m["resource_access"].(map[string]any); ok {
				if cl, ok := res[cfg.ClientID].(map[string]any); ok {
					for _, r := range strs(cl["roles"]) {
						roles[r] = true
					}
				}
			}
		}
		c.EmailVerified = emailVerified(ms)
	}
	c.Groups, c.Roles, c.RealmRoles = keys(groups), keys(roles), keys(realm)
	return c, nil
}

func emailVerified(ms []map[string]any) bool {
	for _, m := range ms {
		if v, ok := m["email_verified"].(bool); ok {
			return v
		}
	}
	return false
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
	if !strings.Contains(v, "/") && !strings.Contains(claim, "/") {
		return strings.EqualFold(claim, v)
	}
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
		case "role", "app_role":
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

// ResetProvider drops the cached provider (paths or secret changed).
func (s *Service) ResetProvider() {
	s.mu.Lock()
	s.prov = nil
	s.mu.Unlock()
}

// ResetDirectory drops the cached directory.
func (s *Service) ResetDirectory() {
	s.mu.Lock()
	s.dir = nil
	s.mu.Unlock()
}

// TestResult is the outcome of a test sign-in (no tokens, no session).
type TestResult struct {
	At      time.Time      `json:"at"`
	OK      bool           `json:"ok"`
	Error   string         `json:"error,omitempty"`
	Claims  map[string]any `json:"claims,omitempty"`
	Subject string         `json:"subject,omitempty"`
	// Filled in by the caller: evaluation and the account that would be used.
	Groups     []string           `json:"groups"`
	Roles      []string           `json:"roles"`
	RealmRoles []string           `json:"realm_roles"`
	Matched    []settings.SSORule `json:"matched"`
	Role       string             `json:"role"`
	Account    map[string]any     `json:"account,omitempty"`
}

// StoreTest keeps the result of a test sign-in for the administrator's
// session (10 minutes).
func (s *Service) StoreTest(sessionID string, r *TestResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.tests {
		if time.Since(v.At) > 10*time.Minute {
			delete(s.tests, k)
		}
	}
	s.tests[sessionID] = r
}

// TakeTest returns the stored test result of a session.
func (s *Service) TakeTest(sessionID string) *TestResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.tests[sessionID]
	if r != nil && time.Since(r.At) > 10*time.Minute {
		return nil
	}
	return r
}

// FrontChannelIssuer reports whether iss is the issuer of the active
// binding (front-channel logout requests carry iss and sid).
func (s *Service) FrontChannelIssuer(iss string) bool {
	cfg := s.settings.Get().SSO
	return cfg.Enabled && iss != "" && iss == cfg.Issuer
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
	// Label is the display name of entries whose value is an ID (Entra
	// groups) or the display name of an app role.
	Label string `json:"label,omitempty"`
	// Source: directory (read from the provider) or seen (in a sign-in).
	Source string `json:"source"`
}

func (e Entry) display() string {
	if e.Label != "" {
		return e.Label
	}
	return e.Value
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
