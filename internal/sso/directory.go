package sso

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/oauth2/clientcredentials"

	"cloudbackupmanager/internal/settings"
)

// Directory lists groups and roles of a Keycloak realm, read with the
// service account of the client (admin API, GET requests only).
type Directory struct {
	Entries  []Entry   `json:"entries"`
	Warnings []string  `json:"warnings"`
	Fetched  time.Time `json:"fetched_at"`
}

var realmIssuer = regexp.MustCompile(`^(https?://[^?#]+)/realms/([^/?#]+)$`)

// AdminBase derives the admin API base of a Keycloak issuer ("" for other
// providers).
func AdminBase(issuer string) string {
	m := realmIssuer.FindStringSubmatch(issuer)
	if m == nil {
		return ""
	}
	return m[1] + "/admin/realms/" + m[2]
}

func urlQuery(s string) string { return url.QueryEscape(s) }

// ReadDirectory fetches groups, realm roles and the client's roles. Parts
// that cannot be read (missing service account roles) become warnings.
// Results are cached for five minutes.
func (s *Service) ReadDirectory(ctx context.Context, force bool) (*Directory, error) {
	p, err := s.provider(ctx)
	if err != nil {
		return nil, err
	}
	return s.readDirectory(ctx, p, s.settings.Get().SSO.Issuer, force)
}

// ReadDirectoryWith reads the directory with the given (possibly unsaved)
// settings, so groups and roles can be chosen before anything is saved.
func (s *Service) ReadDirectoryWith(ctx context.Context, cfg settings.SSO, force bool) (*Directory, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" {
		return nil, fmt.Errorf("%w: issuer and client ID are required", ErrProvider)
	}
	p, err := s.providerFor(ctx, cfg, s.settings.Get().General.ExternalURL, false)
	if err != nil {
		return nil, err
	}
	return s.readDirectory(ctx, p, cfg.Issuer, force)
}

func (s *Service) readDirectory(ctx context.Context, p *provider, issuer string, force bool) (*Directory, error) {
	base := AdminBase(issuer)
	if base == "" {
		return &Directory{Entries: []Entry{}, Warnings: []string{"NOT_KEYCLOAK"}, Fetched: time.Now()}, nil
	}
	s.mu.Lock()
	if !force && s.dir != nil && s.dirKey == p.key && time.Since(s.dirTime) < 5*time.Minute {
		d := s.dir
		s.mu.Unlock()
		return d, nil
	}
	s.mu.Unlock()
	dctx, cancel := context.WithTimeout(s.ctx(ctx), 60*time.Second)
	defer cancel()
	// Keycloak 26.8.2 and newer accept admin API tokens only with the
	// built-in client scope kc-admin-api; older versions do not know it.
	cc := clientcredentials.Config{ClientID: p.oauth.ClientID, ClientSecret: p.oauth.ClientSecret, TokenURL: p.oauth.Endpoint.TokenURL,
		Scopes: []string{"kc-admin-api"}}
	if _, err := cc.Token(dctx); err != nil {
		cc.Scopes = nil
		if _, err := cc.Token(dctx); err != nil {
			return &Directory{Entries: []Entry{}, Warnings: []string{"TOKEN:" + err.Error()}, Fetched: time.Now()}, nil
		}
	}
	client := cc.Client(dctx)
	d := &Directory{Entries: []Entry{}, Warnings: []string{}, Fetched: time.Now()}
	get := func(path string, v any) error {
		req, _ := http.NewRequestWithContext(dctx, http.MethodGet, base+path, nil)
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
			return fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(v)
	}
	// Groups, recursively (newer Keycloak versions return children only
	// on request).
	type group struct {
		ID            string  `json:"id"`
		Path          string  `json:"path"`
		SubGroupCount int     `json:"subGroupCount"`
		SubGroups     []group `json:"subGroups"`
	}
	var walk func(gs []group, depth int) error
	walk = func(gs []group, depth int) error {
		for _, g := range gs {
			if len(d.Entries) >= 5000 {
				return nil
			}
			d.Entries = append(d.Entries, Entry{Type: "group", Value: g.Path, ID: g.ID, Source: "directory"})
			children := g.SubGroups
			if len(children) == 0 && g.SubGroupCount > 0 && depth < 12 {
				if err := get("/groups/"+url.PathEscape(g.ID)+"/children?briefRepresentation=true&max=1000", &children); err != nil {
					return err
				}
			}
			if err := walk(children, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	var top []group
	if err := get("/groups?briefRepresentation=true&max=1000", &top); err != nil {
		d.Warnings = append(d.Warnings, "GROUPS:"+err.Error())
	} else if err := walk(top, 0); err != nil {
		d.Warnings = append(d.Warnings, "GROUPS:"+err.Error())
	}
	type role struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	var realm []role
	if err := get("/roles?briefRepresentation=true&max=1000", &realm); err != nil {
		d.Warnings = append(d.Warnings, "REALM_ROLES:"+err.Error())
	}
	for _, r := range realm {
		// Built-in roles every account has.
		if r.Name == "offline_access" || r.Name == "uma_authorization" || strings.HasPrefix(r.Name, "default-roles-") {
			continue
		}
		d.Entries = append(d.Entries, Entry{Type: "realm_role", Value: r.Name, ID: r.ID, Source: "directory"})
	}
	var clients []struct {
		ID string `json:"id"`
	}
	if err := get("/clients?clientId="+url.QueryEscape(p.oauth.ClientID), &clients); err != nil || len(clients) == 0 {
		msg := "not found"
		if err != nil {
			msg = err.Error()
		}
		d.Warnings = append(d.Warnings, "CLIENT_ROLES:"+msg)
	} else {
		var roles []role
		if err := get("/clients/"+url.PathEscape(clients[0].ID)+"/roles?briefRepresentation=true", &roles); err != nil {
			d.Warnings = append(d.Warnings, "CLIENT_ROLES:"+err.Error())
		}
		for _, r := range roles {
			d.Entries = append(d.Entries, Entry{Type: "role", Value: r.Name, ID: r.ID, Source: "directory"})
		}
	}
	sort.SliceStable(d.Entries, func(i, j int) bool {
		if d.Entries[i].Type != d.Entries[j].Type {
			return d.Entries[i].Type < d.Entries[j].Type
		}
		return strings.ToLower(d.Entries[i].Value) < strings.ToLower(d.Entries[j].Value)
	})
	s.mu.Lock()
	s.dir, s.dirKey, s.dirTime = d, p.key, time.Now()
	s.mu.Unlock()
	return d, nil
}

// RenameRules updates rules chosen from the directory to the current name
// or path of their group or role (found by ID). It reports whether a rule
// changed; rules whose ID is gone stay as they are.
func RenameRules(rules []settings.SSORule, d *Directory) ([]settings.SSORule, bool) {
	byID := map[string]Entry{}
	for _, e := range d.Entries {
		if e.ID != "" {
			byID[e.Type+"\x00"+e.ID] = e
		}
	}
	changed := false
	out := make([]settings.SSORule, len(rules))
	for i, r := range rules {
		out[i] = r
		if r.ID == "" {
			continue
		}
		if e, ok := byID[r.Type+"\x00"+r.ID]; ok && e.Value != r.Value {
			out[i].Value = e.Value
			changed = true
		}
	}
	return out, changed
}
