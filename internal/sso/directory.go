package sso

import (
	"context"
	"encoding/json"
	"errors"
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

// Directory lists groups and roles of the provider's directory, read with
// the client's own credentials (read only).
type Directory struct {
	Entries  []Entry   `json:"entries"`
	Warnings []string  `json:"warnings"`
	Fetched  time.Time `json:"fetched_at"`
}

// Person is an account in the provider's directory with the memberships
// that the rules are evaluated against.
type Person struct {
	Subject       string   `json:"subject"`
	Username      string   `json:"username"`
	Name          string   `json:"name"`
	Email         string   `json:"email"`
	EmailVerified bool     `json:"-"`
	Enabled       bool     `json:"enabled"`
	Groups        []string `json:"-"`
	Roles         []string `json:"-"`
	RealmRoles    []string `json:"-"`
}

// Claims returns the person as sign-in claims (for Evaluate and account
// names).
func (p *Person) Claims() Claims {
	return Claims{Subject: p.Subject, Username: p.Username, Name: p.Name, Email: p.Email, EmailVerified: p.EmailVerified,
		Groups: p.Groups, Roles: p.Roles, RealmRoles: p.RealmRoles}
}

// ErrNotInDirectory means the account no longer exists at the provider.
var ErrNotInDirectory = errors.New("SSO_NOT_IN_DIRECTORY")

// ErrNoDirectory means the profile has no directory (generic provider).
var ErrNoDirectory = errors.New("SSO_NO_DIRECTORY")

// directoryClient reads the directory of one provider profile.
type directoryClient interface {
	// entries lists groups and roles; unreadable parts become warnings.
	entries(ctx context.Context, d *Directory)
	// members lists the people a rule applies to, each with the
	// membership that matched.
	members(ctx context.Context, r settings.SSORule) ([]*Person, error)
	// lookup reads one person with all memberships; ErrNotInDirectory if
	// the account is gone.
	lookup(ctx context.Context, subject string) (*Person, error)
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

// statusError is a non-200 answer of the directory API.
type statusError int

func (e statusError) Error() string { return fmt.Sprintf("HTTP %d", int(e)) }

func isStatus(err error, code int) bool {
	var se statusError
	return errors.As(err, &se) && int(se) == code
}

// getJSON performs a GET request and decodes the JSON answer.
func getJSON(ctx context.Context, c *http.Client, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return statusError(resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(v)
}

// directory returns the directory client of the provider.
func (s *Service) directory(ctx context.Context, p *provider) (directoryClient, error) {
	switch p.cfg.Provider {
	case settings.ProviderKeycloak:
		return s.keycloakDirectory(ctx, p)
	case settings.ProviderEntra:
		return s.graphDirectory(ctx, p)
	}
	return nil, ErrNoDirectory
}

// ReadDirectory fetches groups and roles. Results are cached for five
// minutes.
func (s *Service) ReadDirectory(ctx context.Context, force bool) (*Directory, error) {
	p, err := s.provider(ctx)
	if err != nil {
		return nil, err
	}
	return s.readDirectory(ctx, p, force)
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
	return s.readDirectory(ctx, p, force)
}

func (s *Service) readDirectory(ctx context.Context, p *provider, force bool) (*Directory, error) {
	if p.cfg.Provider == settings.ProviderGeneric {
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
	d := &Directory{Entries: []Entry{}, Warnings: []string{}, Fetched: time.Now()}
	dc, err := s.directory(dctx, p)
	if err != nil {
		d.Warnings = append(d.Warnings, "TOKEN:"+err.Error())
		return d, nil
	}
	dc.entries(dctx, d)
	sort.SliceStable(d.Entries, func(i, j int) bool {
		if d.Entries[i].Type != d.Entries[j].Type {
			return d.Entries[i].Type < d.Entries[j].Type
		}
		return strings.ToLower(d.Entries[i].display()) < strings.ToLower(d.Entries[j].display())
	})
	s.mu.Lock()
	s.dir, s.dirKey, s.dirTime = d, p.key, time.Now()
	s.mu.Unlock()
	return d, nil
}

// DirectorySession reads people from the directory of the active binding;
// one session serves one synchronization or preview.
type DirectorySession struct {
	c directoryClient
}

// OpenDirectory starts a directory session (binding active, directory
// enabled, Keycloak or Entra).
func (s *Service) OpenDirectory(ctx context.Context) (*DirectorySession, error) {
	p, err := s.provider(ctx)
	if err != nil {
		return nil, err
	}
	if !p.cfg.Directory {
		return nil, ErrNoDirectory
	}
	c, err := s.directory(s.ctx(ctx), p)
	if err != nil {
		return nil, err
	}
	return &DirectorySession{c: c}, nil
}

// maxPeople limits the number of people read for one preview.
const maxPeople = 5000

// Members lists the people the given rules apply to. A person found
// through several rules carries all matching memberships.
func (d *DirectorySession) Members(ctx context.Context, rules []settings.SSORule) ([]*Person, error) {
	byID := map[string]*Person{}
	order := []string{}
	for _, r := range rules {
		list, err := d.c.members(ctx, r)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", r.Type, r.Value, err)
		}
		for _, p := range list {
			if have, ok := byID[p.Subject]; ok {
				have.Groups = union(have.Groups, p.Groups)
				have.Roles = union(have.Roles, p.Roles)
				have.RealmRoles = union(have.RealmRoles, p.RealmRoles)
				continue
			}
			if len(order) >= maxPeople {
				continue
			}
			byID[p.Subject] = p
			order = append(order, p.Subject)
		}
	}
	out := make([]*Person, 0, len(order))
	for _, id := range order {
		out = append(out, byID[id])
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

// Lookup reads one person; ErrNotInDirectory if the account is gone.
func (d *DirectorySession) Lookup(ctx context.Context, subject string) (*Person, error) {
	return d.c.lookup(ctx, subject)
}

func union(a, b []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, l := range [][]string{a, b} {
		for _, v := range l {
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	sort.Strings(out)
	return out
}

// RenameRules updates rules chosen from the directory to the current name,
// path or label of their group or role (found by ID). Rules entered by name
// get the ID of the entry with that name (then "linked"). It reports
// whether a rule changed; rules whose ID is gone stay as they are.
func RenameRules(rules []settings.SSORule, d *Directory) ([]settings.SSORule, bool) {
	byID := map[string]Entry{}
	byName := map[string][]Entry{}
	for _, e := range d.Entries {
		if e.ID != "" {
			byID[e.Type+"\x00"+e.ID] = e
			k := e.Type + "\x00" + strings.ToLower(e.Value)
			byName[k] = append(byName[k], e)
		}
	}
	changed := false
	out := make([]settings.SSORule, len(rules))
	for i, r := range rules {
		out[i] = r
		if r.ID == "" {
			// Only an unambiguous name is bound to an ID.
			if l := byName[r.Type+"\x00"+strings.ToLower(r.Value)]; len(l) == 1 {
				out[i].ID, out[i].Value = l[0].ID, l[0].Value
				if l[0].Label != "" && r.Label == "" {
					out[i].Label = l[0].Label
				}
				changed = true
			}
			continue
		}
		if e, ok := byID[r.Type+"\x00"+r.ID]; ok {
			if e.Value != r.Value {
				out[i].Value = e.Value
				changed = true
			}
			if e.Label != "" && e.Label != r.Label {
				out[i].Label = e.Label
				changed = true
			}
		}
	}
	return out, changed
}

// ---- Keycloak (admin API, GET requests only) -------------------------

type keycloakDirectory struct {
	base     string
	client   *http.Client
	clientID string
	cid      string // internal ID of the client, resolved on demand
}

func (s *Service) keycloakDirectory(ctx context.Context, p *provider) (*keycloakDirectory, error) {
	base := AdminBase(p.cfg.Issuer)
	if base == "" {
		return nil, ErrNoDirectory
	}
	// Keycloak 26.8.2 and newer accept admin API tokens only with the
	// built-in client scope kc-admin-api; older versions do not know it.
	cc := clientcredentials.Config{ClientID: p.oauth.ClientID, ClientSecret: p.oauth.ClientSecret, TokenURL: p.oauth.Endpoint.TokenURL,
		Scopes: []string{"kc-admin-api"}}
	if _, err := cc.Token(ctx); err != nil {
		cc.Scopes = nil
		if _, err := cc.Token(ctx); err != nil {
			return nil, err
		}
	}
	return &keycloakDirectory{base: base, client: cc.Client(ctx), clientID: p.oauth.ClientID}, nil
}

func (k *keycloakDirectory) get(ctx context.Context, path string, v any) error {
	return getJSON(ctx, k.client, k.base+path, v)
}

// clientUUID resolves the internal ID of the configured client.
func (k *keycloakDirectory) clientUUID(ctx context.Context) (string, error) {
	if k.cid != "" {
		return k.cid, nil
	}
	var clients []struct {
		ID string `json:"id"`
	}
	if err := k.get(ctx, "/clients?clientId="+url.QueryEscape(k.clientID), &clients); err != nil {
		return "", err
	}
	if len(clients) == 0 {
		return "", errors.New("client not found")
	}
	k.cid = clients[0].ID
	return k.cid, nil
}

type kcGroup struct {
	ID            string    `json:"id"`
	Path          string    `json:"path"`
	SubGroupCount int       `json:"subGroupCount"`
	SubGroups     []kcGroup `json:"subGroups"`
}

type kcRole struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type kcUser struct {
	ID            string `json:"id"`
	Username      string `json:"username"`
	FirstName     string `json:"firstName"`
	LastName      string `json:"lastName"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"emailVerified"`
	Enabled       bool   `json:"enabled"`
}

func (u kcUser) person() *Person {
	return &Person{Subject: u.ID, Username: u.Username, Name: strings.TrimSpace(u.FirstName + " " + u.LastName), Email: u.Email,
		EmailVerified: u.EmailVerified, Enabled: u.Enabled}
}

// children returns the subgroups of a group (newer versions return them
// only on request).
func (k *keycloakDirectory) children(ctx context.Context, g kcGroup) ([]kcGroup, error) {
	if len(g.SubGroups) > 0 || g.SubGroupCount == 0 {
		return g.SubGroups, nil
	}
	var out []kcGroup
	err := k.get(ctx, "/groups/"+url.PathEscape(g.ID)+"/children?briefRepresentation=true&max=1000", &out)
	return out, err
}

func (k *keycloakDirectory) entries(ctx context.Context, d *Directory) {
	var walk func(gs []kcGroup, depth int) error
	walk = func(gs []kcGroup, depth int) error {
		for _, g := range gs {
			if len(d.Entries) >= maxPeople {
				return nil
			}
			d.Entries = append(d.Entries, Entry{Type: "group", Value: g.Path, ID: g.ID, Source: "directory"})
			if depth >= 12 {
				continue
			}
			children, err := k.children(ctx, g)
			if err != nil {
				return err
			}
			if err := walk(children, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	var top []kcGroup
	if err := k.get(ctx, "/groups?briefRepresentation=true&max=1000", &top); err != nil {
		d.Warnings = append(d.Warnings, "GROUPS:"+err.Error())
	} else if err := walk(top, 0); err != nil {
		d.Warnings = append(d.Warnings, "GROUPS:"+err.Error())
	}
	var realm []kcRole
	if err := k.get(ctx, "/roles?briefRepresentation=true&max=1000", &realm); err != nil {
		d.Warnings = append(d.Warnings, "REALM_ROLES:"+err.Error())
	}
	for _, r := range realm {
		// Built-in roles every account has.
		if r.Name == "offline_access" || r.Name == "uma_authorization" || strings.HasPrefix(r.Name, "default-roles-") {
			continue
		}
		d.Entries = append(d.Entries, Entry{Type: "realm_role", Value: r.Name, ID: r.ID, Source: "directory"})
	}
	cid, err := k.clientUUID(ctx)
	if err != nil {
		d.Warnings = append(d.Warnings, "CLIENT_ROLES:"+err.Error())
		return
	}
	var roles []kcRole
	if err := k.get(ctx, "/clients/"+url.PathEscape(cid)+"/roles?briefRepresentation=true", &roles); err != nil {
		d.Warnings = append(d.Warnings, "CLIENT_ROLES:"+err.Error())
	}
	for _, r := range roles {
		d.Entries = append(d.Entries, Entry{Type: "role", Value: r.Name, ID: r.ID, Source: "directory"})
	}
}

// pagedUsers reads a paged user list (first/max).
func (k *keycloakDirectory) pagedUsers(ctx context.Context, path string, each func(kcUser)) error {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	const page = 500
	for first := 0; first < maxPeople; first += page {
		var list []kcUser
		if err := k.get(ctx, fmt.Sprintf("%s%sbriefRepresentation=true&first=%d&max=%d", path, sep, first, page), &list); err != nil {
			return err
		}
		for _, u := range list {
			each(u)
		}
		if len(list) < page {
			return nil
		}
	}
	return nil
}

// groupMembers adds the members of a group (and its subgroups) with the
// path of the group they belong to.
func (k *keycloakDirectory) groupMembers(ctx context.Context, g kcGroup, subgroups bool, depth int, add func(kcUser, string)) error {
	if err := k.pagedUsers(ctx, "/groups/"+url.PathEscape(g.ID)+"/members", func(u kcUser) { add(u, g.Path) }); err != nil {
		return err
	}
	if !subgroups || depth >= 12 {
		return nil
	}
	children, err := k.children(ctx, g)
	if err != nil {
		return err
	}
	for _, c := range children {
		if err := k.groupMembers(ctx, c, true, depth+1, add); err != nil {
			return err
		}
	}
	return nil
}

func (k *keycloakDirectory) group(ctx context.Context, r settings.SSORule) (kcGroup, error) {
	var g kcGroup
	if r.ID != "" {
		err := k.get(ctx, "/groups/"+url.PathEscape(r.ID), &g)
		return g, err
	}
	p := strings.TrimPrefix(r.Value, "/")
	parts := strings.Split(p, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	err := k.get(ctx, "/group-by-path/"+strings.Join(parts, "/"), &g)
	return g, err
}

func (k *keycloakDirectory) members(ctx context.Context, r settings.SSORule) ([]*Person, error) {
	people := map[string]*Person{}
	order := []string{}
	add := func(u kcUser, set func(*Person)) {
		p, ok := people[u.ID]
		if !ok {
			p = u.person()
			people[u.ID] = p
			order = append(order, u.ID)
		}
		set(p)
	}
	switch r.Type {
	case "group":
		g, err := k.group(ctx, r)
		if err != nil {
			return nil, err
		}
		if err := k.groupMembers(ctx, g, r.Subgroups, 0, func(u kcUser, path string) {
			add(u, func(p *Person) { p.Groups = union(p.Groups, []string{path}) })
		}); err != nil {
			return nil, err
		}
	case "realm_role", "role":
		base := "/roles/" + url.PathEscape(r.Value)
		if r.Type == "role" {
			cid, err := k.clientUUID(ctx)
			if err != nil {
				return nil, err
			}
			base = "/clients/" + url.PathEscape(cid) + "/roles/" + url.PathEscape(r.Value)
		}
		set := func(p *Person) {
			if r.Type == "role" {
				p.Roles = union(p.Roles, []string{r.Value})
			} else {
				p.RealmRoles = union(p.RealmRoles, []string{r.Value})
			}
		}
		if err := k.pagedUsers(ctx, base+"/users", func(u kcUser) { add(u, set) }); err != nil {
			return nil, err
		}
		// Groups with the role pass it on to their members and subgroups.
		var groups []kcGroup
		if err := k.get(ctx, base+"/groups?briefRepresentation=true&max=1000", &groups); err != nil && !isStatus(err, http.StatusNotFound) {
			return nil, err
		}
		for _, g := range groups {
			if err := k.groupMembers(ctx, g, true, 0, func(u kcUser, _ string) { add(u, set) }); err != nil {
				return nil, err
			}
		}
	default:
		return nil, fmt.Errorf("rule type %s is not available for Keycloak", r.Type)
	}
	out := make([]*Person, 0, len(order))
	for _, id := range order {
		out = append(out, people[id])
	}
	return out, nil
}

func (k *keycloakDirectory) lookup(ctx context.Context, subject string) (*Person, error) {
	var u kcUser
	if err := k.get(ctx, "/users/"+url.PathEscape(subject), &u); err != nil {
		if isStatus(err, http.StatusNotFound) {
			return nil, ErrNotInDirectory
		}
		return nil, err
	}
	p := u.person()
	var groups []kcGroup
	if err := k.get(ctx, "/users/"+url.PathEscape(subject)+"/groups?briefRepresentation=false&max=1000", &groups); err != nil {
		return nil, err
	}
	for _, g := range groups {
		p.Groups = append(p.Groups, g.Path)
	}
	// Effective roles, including those of groups and composite roles.
	var realm []kcRole
	if err := k.get(ctx, "/users/"+url.PathEscape(subject)+"/role-mappings/realm/composite", &realm); err != nil {
		return nil, err
	}
	for _, r := range realm {
		p.RealmRoles = append(p.RealmRoles, r.Name)
	}
	cid, err := k.clientUUID(ctx)
	if err != nil {
		return nil, err
	}
	var roles []kcRole
	if err := k.get(ctx, "/users/"+url.PathEscape(subject)+"/role-mappings/clients/"+url.PathEscape(cid)+"/composite", &roles); err != nil {
		return nil, err
	}
	for _, r := range roles {
		p.Roles = append(p.Roles, r.Name)
	}
	p.Groups, p.Roles, p.RealmRoles = union(p.Groups, nil), union(p.Roles, nil), union(p.RealmRoles, nil)
	return p, nil
}
