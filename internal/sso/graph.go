package sso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/oauth2/clientcredentials"

	"cloudbackupmanager/internal/settings"
)

// DefaultGraphBase is the Microsoft Graph endpoint for the directory of
// Entra ID.
const DefaultGraphBase = "https://graph.microsoft.com/v1.0"

const graphUserFields = "id,displayName,mail,userPrincipalName,accountEnabled"

// graphDirectory reads the Entra directory through Microsoft Graph with
// the application's own credentials (application permissions
// User.Read.All, GroupMember.Read.All, Application.Read.All).
type graphDirectory struct {
	base   string
	client *http.Client
	appID  string
	tenant string
	// Service principal of the application and its app roles, read once.
	spID        string
	roleValue   map[string]string // app role ID → value
	assignments map[string][]string
}

func (s *Service) graphBase() string {
	if s.GraphBase != "" {
		return strings.TrimRight(s.GraphBase, "/")
	}
	return DefaultGraphBase
}

func (s *Service) graphDirectory(ctx context.Context, p *provider) (*graphDirectory, error) {
	base := s.graphBase()
	u, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	cc := clientcredentials.Config{ClientID: p.oauth.ClientID, ClientSecret: p.oauth.ClientSecret, TokenURL: p.oauth.Endpoint.TokenURL,
		Scopes: []string{u.Scheme + "://" + u.Host + "/.default"}}
	if _, err := cc.Token(ctx); err != nil {
		return nil, err
	}
	return &graphDirectory{base: base, client: cc.Client(ctx), appID: p.oauth.ClientID, tenant: strings.ToLower(p.cfg.EntraTenant)}, nil
}

// all reads every page of a Graph collection.
func (g *graphDirectory) all(ctx context.Context, path string, each func(json.RawMessage) error) error {
	next := g.base + path
	for pages := 0; next != "" && pages < 100; pages++ {
		var page struct {
			Value []json.RawMessage `json:"value"`
			Next  string            `json:"@odata.nextLink"`
		}
		if err := getJSON(ctx, g.client, next, &page); err != nil {
			return err
		}
		for _, v := range page.Value {
			if err := each(v); err != nil {
				return err
			}
		}
		// Follow only links to the same endpoint.
		next = ""
		if strings.HasPrefix(page.Next, g.base+"/") {
			next = page.Next
		}
	}
	return nil
}

type graphUser struct {
	ID             string `json:"id"`
	DisplayName    string `json:"displayName"`
	Mail           string `json:"mail"`
	UPN            string `json:"userPrincipalName"`
	AccountEnabled bool   `json:"accountEnabled"`
	Type           string `json:"@odata.type"`
}

func (g *graphDirectory) person(u graphUser) *Person {
	email := u.Mail
	if email == "" && strings.Contains(u.UPN, "@") {
		email = u.UPN
	}
	// Accounts of the configured tenant count as verified, as at sign-in.
	return &Person{Subject: g.tenant + ":" + strings.ToLower(u.ID), Username: u.UPN, Name: u.DisplayName, Email: email,
		EmailVerified: email != "", Enabled: u.AccountEnabled}
}

// servicePrincipal reads the application's service principal and app roles.
func (g *graphDirectory) servicePrincipal(ctx context.Context) error {
	if g.spID != "" {
		return nil
	}
	var res struct {
		Value []struct {
			ID       string `json:"id"`
			AppRoles []struct {
				ID                 string   `json:"id"`
				Value              string   `json:"value"`
				DisplayName        string   `json:"displayName"`
				IsEnabled          bool     `json:"isEnabled"`
				AllowedMemberTypes []string `json:"allowedMemberTypes"`
			} `json:"appRoles"`
		} `json:"value"`
	}
	q := url.Values{"$filter": {"appId eq '" + strings.ReplaceAll(g.appID, "'", "''") + "'"}, "$select": {"id,appRoles"}}
	if err := getJSON(ctx, g.client, g.base+"/servicePrincipals?"+q.Encode(), &res); err != nil {
		return err
	}
	if len(res.Value) == 0 {
		return errors.New("service principal of the application not found")
	}
	g.spID = res.Value[0].ID
	g.roleValue = map[string]string{}
	for _, r := range res.Value[0].AppRoles {
		if r.IsEnabled && r.Value != "" {
			g.roleValue[strings.ToLower(r.ID)] = r.Value
		}
	}
	return nil
}

// roleAssignments maps principal IDs (users and groups) to the values of
// their app roles of this application.
func (g *graphDirectory) roleAssignments(ctx context.Context) (map[string][]string, error) {
	if g.assignments != nil {
		return g.assignments, nil
	}
	if err := g.servicePrincipal(ctx); err != nil {
		return nil, err
	}
	out := map[string][]string{}
	err := g.all(ctx, "/servicePrincipals/"+url.PathEscape(g.spID)+"/appRoleAssignedTo?$top=999", func(raw json.RawMessage) error {
		var a struct {
			PrincipalID string `json:"principalId"`
			AppRoleID   string `json:"appRoleId"`
		}
		if json.Unmarshal(raw, &a) != nil {
			return nil
		}
		if v, ok := g.roleValue[strings.ToLower(a.AppRoleID)]; ok {
			id := strings.ToLower(a.PrincipalID)
			out[id] = union(out[id], []string{v})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	g.assignments = out
	return out, nil
}

func (g *graphDirectory) entries(ctx context.Context, d *Directory) {
	err := g.all(ctx, "/groups?$select=id,displayName&$top=999", func(raw json.RawMessage) error {
		var x struct {
			ID          string `json:"id"`
			DisplayName string `json:"displayName"`
		}
		if json.Unmarshal(raw, &x) == nil && x.ID != "" && len(d.Entries) < maxPeople {
			id := strings.ToLower(x.ID)
			d.Entries = append(d.Entries, Entry{Type: "group", Value: id, ID: id, Label: x.DisplayName, Source: "directory"})
		}
		return nil
	})
	if err != nil {
		d.Warnings = append(d.Warnings, "GROUPS:"+err.Error())
	}
	if err := g.servicePrincipal(ctx); err != nil {
		d.Warnings = append(d.Warnings, "APP_ROLES:"+err.Error())
		return
	}
	for id, v := range g.roleValue {
		d.Entries = append(d.Entries, Entry{Type: "app_role", Value: v, ID: id, Source: "directory"})
	}
}

// groupUsers lists the users of a group, including nested groups.
func (g *graphDirectory) groupUsers(ctx context.Context, groupID string, each func(graphUser)) error {
	return g.all(ctx, "/groups/"+url.PathEscape(groupID)+"/transitiveMembers/microsoft.graph.user?$select="+graphUserFields+"&$top=999",
		func(raw json.RawMessage) error {
			var u graphUser
			if json.Unmarshal(raw, &u) == nil && u.ID != "" {
				each(u)
			}
			return nil
		})
}

func (g *graphDirectory) members(ctx context.Context, r settings.SSORule) ([]*Person, error) {
	people := map[string]*Person{}
	order := []string{}
	add := func(u graphUser, set func(*Person)) {
		p, ok := people[u.ID]
		if !ok {
			p = g.person(u)
			people[u.ID] = p
			order = append(order, u.ID)
		}
		set(p)
	}
	switch r.Type {
	case "group":
		id := strings.ToLower(r.Value)
		if err := g.groupUsers(ctx, id, func(u graphUser) {
			add(u, func(p *Person) { p.Groups = union(p.Groups, []string{id}) })
		}); err != nil {
			return nil, err
		}
	case "app_role":
		assigned, err := g.roleAssignments(ctx)
		if err != nil {
			return nil, err
		}
		set := func(p *Person) { p.Roles = union(p.Roles, []string{r.Value}) }
		for principal, values := range assigned {
			if !contains(values, r.Value) {
				continue
			}
			// The principal is a user or a group.
			var u graphUser
			err := getJSON(ctx, g.client, g.base+"/directoryObjects/"+url.PathEscape(principal)+"?$select="+graphUserFields, &u)
			if err != nil {
				if isStatus(err, http.StatusNotFound) {
					continue
				}
				return nil, err
			}
			if u.Type == "#microsoft.graph.group" {
				if err := g.groupUsers(ctx, principal, func(m graphUser) { add(m, set) }); err != nil {
					return nil, err
				}
			} else if u.Type == "#microsoft.graph.user" {
				add(u, set)
			}
		}
	default:
		return nil, fmt.Errorf("rule type %s is not available for Entra ID", r.Type)
	}
	out := make([]*Person, 0, len(order))
	for _, id := range order {
		out = append(out, people[id])
	}
	return out, nil
}

// userGroups lists the IDs of all groups of a user, including nested ones.
func (g *graphDirectory) userGroups(ctx context.Context, oid string) ([]string, error) {
	out := []string{}
	err := g.all(ctx, "/users/"+url.PathEscape(oid)+"/transitiveMemberOf/microsoft.graph.group?$select=id&$top=999", func(raw json.RawMessage) error {
		var x struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(raw, &x) == nil && x.ID != "" {
			out = append(out, strings.ToLower(x.ID))
		}
		return nil
	})
	return out, err
}

func (g *graphDirectory) lookup(ctx context.Context, subject string) (*Person, error) {
	tid, oid, ok := strings.Cut(subject, ":")
	if !ok || tid != g.tenant {
		return nil, ErrNotInDirectory
	}
	var u graphUser
	if err := getJSON(ctx, g.client, g.base+"/users/"+url.PathEscape(oid)+"?$select="+graphUserFields, &u); err != nil {
		if isStatus(err, http.StatusNotFound) {
			return nil, ErrNotInDirectory
		}
		return nil, err
	}
	p := g.person(u)
	groups, err := g.userGroups(ctx, oid)
	if err != nil {
		return nil, err
	}
	p.Groups = union(groups, nil)
	assigned, err := g.roleAssignments(ctx)
	if err != nil {
		return nil, err
	}
	roles := assigned[strings.ToLower(oid)]
	for _, gid := range groups {
		roles = union(roles, assigned[gid])
	}
	p.Roles = union(roles, nil)
	return p, nil
}

// entraGroups resolves the groups of a sign-in whose token carries too many
// groups (group overage); only in directory mode.
func (s *Service) entraGroups(ctx context.Context, p *provider, subject string) ([]string, error) {
	g, err := s.graphDirectory(ctx, p)
	if err != nil {
		return nil, err
	}
	_, oid, _ := strings.Cut(subject, ":")
	return g.userGroups(ctx, oid)
}
