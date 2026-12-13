package mail

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	gomail "github.com/wneessen/go-mail"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"cloudbackupmanager/internal/settings"
)

const helo = "cloud-backup-manager.localdomain"

// build creates the MIME message with sender name, reply address,
// Message-ID and Auto-Submitted.
func build(cfg settings.Mail, p payload) (*gomail.Msg, error) {
	m := gomail.NewMsg()
	if err := m.FromFormat(cfg.FromName, cfg.FromAddress); err != nil {
		return nil, fail("MAIL_SENDER", err)
	}
	if err := m.To(p.To...); err != nil {
		return nil, fail("MAIL_RECIPIENT", err)
	}
	if cfg.ReplyToEnabled && cfg.ReplyTo != "" {
		if err := m.ReplyTo(cfg.ReplyTo); err != nil {
			return nil, fail("MAIL_SENDER", err)
		}
	}
	m.Subject(p.Subject)
	m.SetBodyString(gomail.TypeTextPlain, p.Body)
	if p.HTML != "" {
		m.AddAlternativeString(gomail.TypeTextHTML, p.HTML)
	}
	m.SetGenHeader(gomail.Header("Auto-Submitted"), "auto-generated")
	m.SetGenHeader(gomail.HeaderXAutoResponseSuppress, "All")
	if p.MessageID != "" {
		m.SetMessageIDWithValue(p.MessageID)
	}
	m.SetDate()
	return m, nil
}

// deliver hands one message to the configured transport.
func (s *Service) deliver(ctx context.Context, cfg settings.Mail, p payload) (string, error) {
	if err := checkDomain(cfg); err != nil {
		return "", err
	}
	m, err := build(cfg, p)
	if err != nil {
		return "", err
	}
	switch cfg.Transport {
	case "smtp":
		c, err := s.smtpClient(cfg)
		if err != nil {
			return "", err
		}
		if err := c.DialAndSendWithContext(ctx, m); err != nil {
			return "", classifySMTP(err)
		}
		return "accepted by " + cfg.SMTPHost, nil
	case "m365_app":
		token, err := s.appToken(ctx, cfg)
		if err != nil {
			return "", err
		}
		return s.graphSend(ctx, token, "/v1.0/users/"+url.PathEscape(cfg.FromAddress)+"/sendMail", m)
	case "ms_account":
		token, err := s.accountToken(ctx, cfg)
		if err != nil {
			return "", err
		}
		if cfg.AccountRoute == "smtp" {
			c, err := s.oauthSMTPClient(cfg, token)
			if err != nil {
				return "", err
			}
			if err := c.DialAndSendWithContext(ctx, m); err != nil {
				return "", classifySMTP(err)
			}
			return "accepted by " + cfg.AccountSMTPHost, nil
		}
		return s.graphSend(ctx, token, "/v1.0/me/sendMail", m)
	}
	return "", fail("MAIL_INCOMPLETE", errors.New("no delivery method configured"))
}

// check connects and signs in without sending anything.
func (s *Service) check(ctx context.Context, cfg settings.Mail) error {
	if err := checkDomain(cfg); err != nil {
		return err
	}
	switch cfg.Transport {
	case "smtp":
		c, err := s.smtpClient(cfg)
		if err != nil {
			return err
		}
		if err := c.DialWithContext(ctx); err != nil {
			return classifySMTP(err)
		}
		c.Close()
		return nil
	case "m365_app":
		_, err := s.appToken(ctx, cfg)
		return err
	case "ms_account":
		if cfg.AccountRefreshEnc == "" {
			return fail("MAIL_NOT_CONNECTED", errors.New("connect the Microsoft account first"))
		}
		if cfg.AccountRouteLinked != cfg.AccountRoute {
			return fail("MAIL_RECONNECT", errors.New("the transfer route changed: connect the account again"))
		}
		token, err := s.accountToken(ctx, cfg)
		if err != nil {
			return err
		}
		if cfg.AccountRoute == "smtp" {
			c, err := s.oauthSMTPClient(cfg, token)
			if err != nil {
				return err
			}
			if err := c.DialWithContext(ctx); err != nil {
				return classifySMTP(err)
			}
			c.Close()
			return nil
		}
		_, err = s.graphMe(ctx, token)
		return err
	}
	return fail("MAIL_INCOMPLETE", errors.New("no delivery method configured"))
}

func (s *Service) tlsConfig(host string) *tls.Config {
	return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: s.TLSRoots}
}

func (s *Service) smtpClient(cfg settings.Mail) (*gomail.Client, error) {
	if cfg.SMTPHost == "" {
		return nil, fail("MAIL_INCOMPLETE", errors.New("SMTP server missing"))
	}
	opts := []gomail.Option{gomail.WithPort(cfg.SMTPPort), gomail.WithTimeout(30 * time.Second), gomail.WithHELO(helo),
		gomail.WithTLSConfig(s.tlsConfig(cfg.SMTPHost)), gomail.WithDialContextFunc(gomail.DialContextFunc(s.Dial))}
	switch cfg.SMTPEncryption {
	case "tls":
		opts = append(opts, gomail.WithSSL())
	case "none":
		opts = append(opts, gomail.WithTLSPolicy(gomail.NoTLS))
	default:
		opts = append(opts, gomail.WithTLSPolicy(gomail.TLSMandatory))
	}
	if cfg.SMTPAuth {
		pw, err := s.secret(cfg, "smtp")
		if err != nil {
			return nil, err
		}
		opts = append(opts, gomail.WithSMTPAuth(gomail.SMTPAuthAutoDiscover), gomail.WithUsername(cfg.SMTPUsername), gomail.WithPassword(pw))
	}
	c, err := gomail.NewClient(cfg.SMTPHost, opts...)
	if err != nil {
		return nil, fail("MAIL_INCOMPLETE", err)
	}
	return c, nil
}

func (s *Service) oauthSMTPClient(cfg settings.Mail, token string) (*gomail.Client, error) {
	c, err := gomail.NewClient(cfg.AccountSMTPHost, gomail.WithPort(587), gomail.WithTLSPolicy(gomail.TLSMandatory),
		gomail.WithTimeout(30*time.Second), gomail.WithHELO(helo), gomail.WithTLSConfig(s.tlsConfig(cfg.AccountSMTPHost)),
		gomail.WithDialContextFunc(gomail.DialContextFunc(s.Dial)), gomail.WithSMTPAuth(gomail.SMTPAuthXOAUTH2),
		gomail.WithUsername(cfg.AccountAddress), gomail.WithPassword(token))
	if err != nil {
		return nil, fail("MAIL_INCOMPLETE", err)
	}
	return c, nil
}

// classifySMTP maps SMTP errors to reason codes.
func classifySMTP(err error) error {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "refused: "):
		return fail("TARGET_BLOCKED", err)
	case strings.Contains(msg, "x509") || strings.Contains(msg, "certificate") || strings.Contains(msg, "tls"):
		return fail("SMTP_TLS", err)
	case strings.Contains(msg, "535") || strings.Contains(msg, "auth"):
		return fail("SMTP_AUTH", err)
	case strings.Contains(msg, "dial") || strings.Contains(msg, "connect") || strings.Contains(msg, "timeout"):
		return fail("SMTP_CONNECT", err)
	case strings.Contains(msg, "mail from") || strings.Contains(msg, "sender"):
		return fail("SMTP_SENDER", err)
	case strings.Contains(msg, "rcpt") || strings.Contains(msg, "recipient"):
		return fail("SMTP_RECIPIENT", err)
	}
	return fail("SMTP_FAILED", err)
}

func (s *Service) httpCtx(ctx context.Context) context.Context {
	return context.WithValue(ctx, oauth2.HTTPClient, s.HTTP)
}

// appToken returns an application token for Microsoft Graph.
func (s *Service) appToken(ctx context.Context, cfg settings.Mail) (string, error) {
	if cfg.AppTenant == "" || cfg.AppClientID == "" {
		return "", fail("MAIL_INCOMPLETE", errors.New("tenant and client ID are required"))
	}
	secret, err := s.secret(cfg, "app")
	if err != nil {
		return "", err
	}
	if secret == "" {
		return "", fail("MAIL_SECRET", errors.New("client secret missing"))
	}
	key := "app\x00" + cfg.AppTenant + "\x00" + cfg.AppClientID + "\x00" + secret
	if t := s.cached(key); t != "" {
		return t, nil
	}
	cc := clientcredentials.Config{ClientID: cfg.AppClientID, ClientSecret: secret,
		TokenURL: s.LoginBase + "/" + url.PathEscape(cfg.AppTenant) + "/oauth2/v2.0/token", Scopes: []string{s.GraphBase + "/.default"}}
	tok, err := cc.Token(s.httpCtx(ctx))
	if err != nil {
		return "", tokenError(err)
	}
	s.cache(key, tok)
	return tok.AccessToken, nil
}

func tokenError(err error) error {
	if strings.Contains(err.Error(), "refused: ") {
		return fail("TARGET_BLOCKED", err)
	}
	return fail("OAUTH_TOKEN", err)
}

func (s *Service) cached(key string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.tokens[key]; ok && time.Now().Before(t.expires) {
		return t.token
	}
	return ""
}

func (s *Service) cache(key string, tok *oauth2.Token) {
	exp := tok.Expiry
	if exp.IsZero() {
		exp = time.Now().Add(30 * time.Minute)
	}
	s.mu.Lock()
	s.tokens[key] = cachedToken{token: tok.AccessToken, expires: exp.Add(-2 * time.Minute)}
	s.mu.Unlock()
}

// graphSend posts the MIME message to Microsoft Graph.
func (s *Service) graphSend(ctx context.Context, token, path string, m *gomail.Msg) (string, error) {
	var buf bytes.Buffer
	if _, err := m.WriteTo(&buf); err != nil {
		return "", fail("MAIL_FAILED", err)
	}
	body := base64.StdEncoding.EncodeToString(buf.Bytes())
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.GraphBase+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "text/plain")
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return "", tokenErrorOr(err, "GRAPH_FAILED")
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		return "", fail(graphCode(resp.StatusCode), fmt.Errorf("HTTP %d: %s", resp.StatusCode, graphMessage(raw)))
	}
	return fmt.Sprintf("HTTP %d from Microsoft Graph", resp.StatusCode), nil
}

func tokenErrorOr(err error, code string) error {
	if strings.Contains(err.Error(), "refused: ") {
		return fail("TARGET_BLOCKED", err)
	}
	return fail(code, err)
}

func graphCode(status int) string {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return "GRAPH_DENIED"
	case http.StatusNotFound:
		return "GRAPH_MAILBOX"
	}
	return "GRAPH_FAILED"
}

func graphMessage(raw []byte) string {
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &e) == nil && e.Error.Code != "" {
		return e.Error.Code + ": " + e.Error.Message
	}
	return strings.TrimSpace(string(raw))
}

// graphMe returns the address of the signed-in account.
func (s *Service) graphMe(ctx context.Context, token string) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, s.GraphBase+"/v1.0/me?$select=mail,userPrincipalName", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return "", tokenErrorOr(err, "GRAPH_FAILED")
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return "", fail(graphCode(resp.StatusCode), fmt.Errorf("HTTP %d: %s", resp.StatusCode, graphMessage(raw)))
	}
	var me struct {
		Mail string `json:"mail"`
		UPN  string `json:"userPrincipalName"`
	}
	json.Unmarshal(raw, &me)
	if me.Mail != "" {
		return me.Mail, nil
	}
	return me.UPN, nil
}
