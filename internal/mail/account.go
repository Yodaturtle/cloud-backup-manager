package mail

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"cloudbackupmanager/internal/dbtime"
	"cloudbackupmanager/internal/settings"
)

// CallbackPath is the redirect URI path of "Microsoft account (connected)".
const CallbackPath = "/mail/oauth/callback"

type oauthState struct {
	verifier  string
	sessionID string
	route     string
	expires   time.Time
}

// Scopes returns the delegated permissions of a transfer route.
func (s *Service) Scopes(route string) []string {
	if route == "smtp" {
		return []string{"https://outlook.office.com/SMTP.Send", "offline_access", "openid", "email"}
	}
	return []string{s.GraphBase + "/Mail.Send", "offline_access", s.GraphBase + "/User.Read"}
}

func (s *Service) accountConfig(cfg settings.Mail, secret, externalURL string) oauth2.Config {
	authority := cfg.AccountType
	if authority == "" {
		authority = "organizations"
	}
	base := s.LoginBase + "/" + url.PathEscape(authority) + "/oauth2/v2.0/"
	return oauth2.Config{ClientID: cfg.AccountClientID, ClientSecret: secret, RedirectURL: strings.TrimRight(externalURL, "/") + CallbackPath,
		Endpoint: oauth2.Endpoint{AuthURL: base + "authorize", TokenURL: base + "token", AuthStyle: oauth2.AuthStyleInParams},
		Scopes:   s.Scopes(cfg.AccountRoute)}
}

// StartConnect returns the Microsoft sign-in URL for the stored settings.
// The state is bound to the session that started the sign-in.
func (s *Service) StartConnect(externalURL, sessionID string) (string, error) {
	cfg := s.settings.Get().Mail
	if externalURL == "" {
		return "", fail("MAIL_NO_EXTERNAL_URL", errors.New("set the external URL first"))
	}
	secret, err := s.secret(cfg, "account")
	if err != nil {
		return "", err
	}
	if cfg.AccountClientID == "" || secret == "" {
		return "", fail("MAIL_INCOMPLETE", errors.New("client ID and client secret are required"))
	}
	b := make([]byte, 24)
	rand.Read(b)
	state := hex.EncodeToString(b)
	verifier := oauth2.GenerateVerifier()
	now := time.Now()
	s.mu.Lock()
	for k, v := range s.states {
		if now.After(v.expires) {
			delete(s.states, k)
		}
	}
	if len(s.states) > 20 {
		s.mu.Unlock()
		return "", fail("MAIL_TOO_MANY", errors.New("too many pending sign-ins"))
	}
	s.states[state] = &oauthState{verifier: verifier, sessionID: sessionID, route: cfg.AccountRoute, expires: now.Add(10 * time.Minute)}
	s.mu.Unlock()
	oc := s.accountConfig(cfg, secret, externalURL)
	return oc.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("prompt", "select_account")), nil
}

// FinishConnect completes the sign-in and stores the connection.
func (s *Service) FinishConnect(ctx context.Context, externalURL, sessionID, state, code string) (string, error) {
	s.mu.Lock()
	st, ok := s.states[state]
	delete(s.states, state)
	s.mu.Unlock()
	if !ok || time.Now().After(st.expires) || st.sessionID != sessionID {
		return "", fail("MAIL_STATE", errors.New("the sign-in is invalid or expired"))
	}
	cfg := s.settings.Get().Mail
	if cfg.AccountRoute != st.route {
		return "", fail("MAIL_STATE", errors.New("the settings changed during the sign-in"))
	}
	secret, err := s.secret(cfg, "account")
	if err != nil {
		return "", err
	}
	oc := s.accountConfig(cfg, secret, externalURL)
	tok, err := oc.Exchange(s.httpCtx(ctx), code, oauth2.VerifierOption(st.verifier))
	if err != nil {
		return "", tokenError(err)
	}
	if tok.RefreshToken == "" {
		return "", fail("OAUTH_TOKEN", errors.New("no refresh token received (offline_access missing)"))
	}
	var address string
	if cfg.AccountRoute == "smtp" {
		address = idTokenAddress(tok)
	} else {
		address, err = s.graphMe(ctx, tok.AccessToken)
		if err != nil {
			return "", err
		}
	}
	if address == "" {
		return "", fail("MAIL_ACCOUNT", errors.New("the account has no e-mail address"))
	}
	refresh := s.Seal(tok.RefreshToken, RefreshContext)
	s.cache(accountKey(cfg, address), tok)
	err = s.settings.UpdateMail(ctx, func(m *settings.Mail) {
		m.AccountRefreshEnc, m.AccountAddress, m.AccountRouteLinked = refresh, address, cfg.AccountRoute
		m.AccountRefreshedAt, m.AccountExpired, m.FromAddress = dbtime.Now(), false, address
	})
	return address, err
}

// Disconnect removes the stored connection.
func (s *Service) Disconnect(ctx context.Context) error {
	return s.settings.UpdateMail(ctx, func(m *settings.Mail) {
		m.AccountRefreshEnc, m.AccountAddress, m.AccountRouteLinked, m.AccountRefreshedAt, m.AccountExpired = "", "", "", "", false
		if m.Transport == "ms_account" && m.Mode == "live" {
			m.Mode = "off"
		}
	})
}

// idTokenAddress reads the address from the ID token of the token
// response (received directly from the token endpoint over TLS).
func idTokenAddress(tok *oauth2.Token) string {
	raw, _ := tok.Extra("id_token").(string)
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c struct {
		Email string `json:"email"`
		PUN   string `json:"preferred_username"`
	}
	json.Unmarshal(b, &c)
	if c.Email != "" {
		return c.Email
	}
	if strings.Contains(c.PUN, "@") {
		return c.PUN
	}
	return ""
}

func accountKey(cfg settings.Mail, address string) string {
	return "account\x00" + cfg.AccountClientID + "\x00" + cfg.AccountRoute + "\x00" + address
}

// accountToken returns an access token of the connected account.
func (s *Service) accountToken(ctx context.Context, cfg settings.Mail) (string, error) {
	if t := s.cached(accountKey(cfg, cfg.AccountAddress)); t != "" {
		return t, nil
	}
	return s.refreshAccount(ctx, cfg)
}

func (s *Service) refreshAccount(ctx context.Context, cfg settings.Mail) (string, error) {
	if cfg.AccountRefreshEnc == "" {
		return "", fail("MAIL_NOT_CONNECTED", errors.New("connect the Microsoft account first"))
	}
	refresh, err := s.open(cfg.AccountRefreshEnc, RefreshContext)
	if err != nil {
		return "", fail("MAIL_SECRET", errors.New("the stored connection cannot be decrypted"))
	}
	secret, err := s.secret(cfg, "account")
	if err != nil {
		return "", err
	}
	oc := s.accountConfig(cfg, secret, "https://invalid.example")
	tok, err := oc.TokenSource(s.httpCtx(ctx), &oauth2.Token{RefreshToken: refresh, Expiry: time.Unix(1, 0)}).Token()
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && re.ErrorCode == "invalid_grant" {
			s.settings.UpdateMail(ctx, func(m *settings.Mail) { m.AccountExpired = true })
			return "", fail("MAIL_ACCOUNT_EXPIRED", errors.New("the connection expired: connect the account again"))
		}
		return "", tokenError(err)
	}
	s.cache(accountKey(cfg, cfg.AccountAddress), tok)
	update := func(m *settings.Mail) { m.AccountRefreshedAt, m.AccountExpired = dbtime.Now(), false }
	if tok.RefreshToken != "" && tok.RefreshToken != refresh {
		enc := s.Seal(tok.RefreshToken, RefreshContext)
		update = func(m *settings.Mail) {
			m.AccountRefreshEnc, m.AccountRefreshedAt, m.AccountExpired = enc, dbtime.Now(), false
		}
	}
	s.settings.UpdateMail(ctx, update)
	return tok.AccessToken, nil
}

// renewIfDue renews the connection weekly, so that it does not lapse when
// mail is sent rarely.
func (s *Service) renewIfDue(ctx context.Context, now time.Time) {
	cfg := s.settings.Get().Mail
	if cfg.Transport != "ms_account" || cfg.AccountRefreshEnc == "" || cfg.AccountExpired {
		return
	}
	if t := dbtime.Parse(cfg.AccountRefreshedAt); !t.IsZero() && now.Sub(t) < 7*24*time.Hour {
		return
	}
	if _, err := s.refreshAccount(ctx, cfg); err != nil {
		s.log.Warn("mail account connection not renewed", "error", err)
	}
}
