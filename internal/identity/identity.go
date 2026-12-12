// Package identity keeps the accounts of the identity provider in line with
// its directory: synchronization, orphaned accounts and pre-created
// accounts.
package identity

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"cloudbackupmanager/internal/audit"
	"cloudbackupmanager/internal/auth"
	"cloudbackupmanager/internal/ids"
	"cloudbackupmanager/internal/privsession"
	"cloudbackupmanager/internal/settings"
	"cloudbackupmanager/internal/sso"
	"cloudbackupmanager/internal/users"
)

// Service synchronizes the accounts of the identity provider.
type Service struct {
	settings *settings.Service
	users    *users.Store
	sessions *auth.SessionStore
	priv     *privsession.Store
	audit    *audit.Recorder
	sso      *sso.Service
	log      *slog.Logger

	run      sync.Mutex // one synchronization at a time
	mu       sync.Mutex
	last     *SyncResult
	lastAuto time.Time
}

// New creates the service.
func New(st *settings.Service, us *users.Store, sessions *auth.SessionStore, priv *privsession.Store, rec *audit.Recorder,
	ssoService *sso.Service, log *slog.Logger) *Service {
	return &Service{settings: st, users: us, sessions: sessions, priv: priv, audit: rec, sso: ssoService, log: log}
}

var systemActor = audit.Actor{Username: "system"}

// ---- account names --------------------------------------------------

var usernameUnsafe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// UsernameFor derives a valid local username from the provider claims.
func UsernameFor(c sso.Claims) string {
	u := c.Username
	if u == "" && c.Email != "" {
		u = c.Email[:max(strings.IndexByte(c.Email, '@'), 0)]
	}
	u = strings.Trim(usernameUnsafe.ReplaceAllString(u, "-"), "-._")
	if len(u) > 60 {
		u = u[:60]
	}
	for len(u) < 3 {
		u += "x"
	}
	return u
}

// DisplayNameFor is the display name of an account of the provider.
func DisplayNameFor(c sso.Claims, username string) string {
	n := strings.TrimSpace(c.Name)
	if n == "" {
		n = username
	}
	if r := []rune(n); len(r) > 100 {
		n = string(r[:100])
	}
	return n
}

// EmailFor is the e-mail address stored for an account of the provider.
func EmailFor(c sso.Claims) string {
	if len(c.Email) > 254 || !strings.Contains(c.Email, "@") {
		return ""
	}
	return c.Email
}

// ---- orphaned accounts ----------------------------------------------

// MarkOrphaned marks a linked account as orphaned; it loses access at once
// (sessions end). Reasons: users.OrphanDeleted, users.OrphanNoMapping.
func (s *Service) MarkOrphaned(ctx context.Context, u *users.User, reason string) {
	fresh, err := s.users.MarkOrphaned(ctx, u.ID, reason)
	if err != nil {
		s.log.Warn("account not marked as orphaned", "user", u.ID, "error", err)
		return
	}
	n, _ := s.sessions.DeleteForUser(ctx, u.ID, "")
	s.priv.EndForUser(u.ID)
	if fresh {
		s.audit.Record(ctx, audit.Event{Actor: systemActor, Action: "user.orphaned", Category: audit.CategorySecurity, EntityType: "user",
			EntityID: u.ID, Success: true, Metadata: map[string]any{"username": u.Username, "reason": reason, "sessions_ended": n}})
	}
}

// ClearOrphaned ends the orphaned state of an account that is back in the
// directory or matches a rule again.
func (s *Service) ClearOrphaned(ctx context.Context, u *users.User) {
	if was, err := s.users.ClearOrphaned(ctx, u.ID); err == nil && was {
		s.audit.Record(ctx, audit.Event{Actor: systemActor, Action: "user.orphan_ended", Category: audit.CategorySecurity, EntityType: "user",
			EntityID: u.ID, Success: true, Metadata: map[string]any{"username": u.Username}})
	}
}

// Orphans lists the orphaned accounts.
func (s *Service) Orphans(ctx context.Context) ([]*users.User, error) {
	return s.users.ListOrphaned(ctx)
}

// DeleteOrphans deletes the given accounts if they are still orphaned.
// Data linked to an account (audit records) keep the account name.
func (s *Service) DeleteOrphans(ctx context.Context, ids []string, actor audit.Actor, reason string) (int, error) {
	n := 0
	for _, id := range ids {
		u, err := s.users.Get(ctx, id)
		if errors.Is(err, users.ErrNotFound) {
			continue
		}
		if err != nil {
			return n, err
		}
		if u.OrphanedSince == nil || !u.SSO {
			continue
		}
		s.priv.EndForUser(u.ID)
		if err := s.users.Delete(ctx, u.ID); err != nil {
			s.audit.Record(ctx, audit.Event{Actor: actor, Action: "user.deleted", Category: audit.CategorySecurity, EntityType: "user",
				EntityID: u.ID, Success: false, Metadata: map[string]any{"username": u.Username, "reason": reason, "error": err.Error()}})
			continue
		}
		n++
		s.audit.Record(ctx, audit.Event{Actor: actor, Action: "user.deleted", Category: audit.CategorySecurity, EntityType: "user",
			EntityID: u.ID, Success: true, Metadata: map[string]any{"username": u.Username, "reason": reason, "orphan_reason": u.OrphanReason,
				"orphaned_since": u.OrphanedSince.UTC().Format(time.RFC3339)}})
	}
	return n, nil
}

// AutoDelete deletes accounts orphaned for longer than the configured
// period (if enabled).
func (s *Service) AutoDelete(ctx context.Context) (int, error) {
	cfg := s.settings.Get().SSO
	if !cfg.OrphanAutoDelete || cfg.OrphanDeleteDays < 1 {
		return 0, nil
	}
	list, err := s.users.ListOrphaned(ctx)
	if err != nil {
		return 0, err
	}
	limit := time.Now().Add(-time.Duration(cfg.OrphanDeleteDays) * 24 * time.Hour)
	due := []string{}
	for _, u := range list {
		if u.OrphanedSince != nil && u.OrphanedSince.Before(limit) {
			due = append(due, u.ID)
		}
	}
	if len(due) == 0 {
		return 0, nil
	}
	return s.DeleteOrphans(ctx, due, systemActor, "orphaned_auto")
}

// ---- synchronization ------------------------------------------------

// SyncResult summarizes a synchronization with the directory.
type SyncResult struct {
	At        time.Time `json:"at"`
	Checked   int       `json:"checked"`
	Orphaned  int       `json:"orphaned"`
	Restored  int       `json:"restored"`
	Updated   int       `json:"updated"`
	Failed    int       `json:"failed"`
	Renamed   bool      `json:"renamed"`
	Directory bool      `json:"directory"`
	Error     string    `json:"error,omitempty"`
}

// LastSync returns the result of the last synchronization (nil if none).
func (s *Service) LastSync() *SyncResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

// Sync compares all linked accounts with the directory: accounts deleted
// there or without a matching rule become orphaned, accounts back in the
// directory or matching again are restored, name, e-mail address and role
// follow the directory. Rules follow renamed groups. Without directory
// mode nothing is read (orphaned states then come from sign-ins).
func (s *Service) Sync(ctx context.Context) (*SyncResult, error) {
	s.run.Lock()
	defer s.run.Unlock()
	res := &SyncResult{At: time.Now()}
	cfg := s.settings.Get().SSO
	if !cfg.Enabled || !cfg.Directory {
		return res, nil
	}
	res.Directory = true
	defer func() {
		s.mu.Lock()
		s.last = res
		s.mu.Unlock()
	}()
	d, err := s.sso.ReadDirectory(ctx, true)
	if err != nil {
		res.Error = err.Error()
		return res, err
	}
	if rules, changed := sso.RenameRules(cfg.Rules, d); changed {
		if err := s.settings.UpdateSSORules(ctx, rules); err == nil {
			res.Renamed = true
			s.audit.Record(ctx, audit.Event{Actor: systemActor, Action: "settings.updated", Category: audit.CategorySecurity, EntityType: "settings",
				EntityID: "sso", Success: true, Metadata: map[string]any{"changed_fields": []string{"rules"}, "reason": "directory_sync"}})
		}
		cfg = s.settings.Get().SSO
	}
	dir, err := s.sso.OpenDirectory(ctx)
	if err != nil {
		res.Error = err.Error()
		return res, err
	}
	linked, err := s.users.ListLinked(ctx)
	if err != nil {
		return res, err
	}
	for _, u := range linked {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		res.Checked++
		p, err := dir.Lookup(ctx, u.OIDCSubject)
		switch {
		case errors.Is(err, sso.ErrNotInDirectory):
			if u.OrphanedSince == nil || u.OrphanReason != users.OrphanDeleted {
				res.Orphaned++
			}
			s.MarkOrphaned(ctx, u, users.OrphanDeleted)
			continue
		case err != nil:
			// When in doubt nothing changes.
			res.Failed++
			s.log.Warn("account not checked in the directory", "user", u.ID, "error", err)
			continue
		}
		c := p.Claims()
		role := sso.Evaluate(cfg.Rules, c)
		if role == "" {
			if u.OrphanedSince == nil || u.OrphanReason != users.OrphanNoMapping {
				res.Orphaned++
			}
			s.MarkOrphaned(ctx, u, users.OrphanNoMapping)
			continue
		}
		if u.OrphanedSince != nil {
			res.Restored++
			s.ClearOrphaned(ctx, u)
		}
		name, email := DisplayNameFor(c, u.Username), EmailFor(c)
		if name != u.DisplayName || email != u.Email || role != u.Role {
			if err := s.users.SyncFromProvider(ctx, u.ID, name, email, role); err == nil {
				res.Updated++
				if role != u.Role {
					s.priv.EndForUser(u.ID)
				}
			}
		}
	}
	return res, nil
}

// Start runs the automatic synchronization (directory mode, if enabled)
// and the automatic deletion of orphaned accounts (at least daily).
func (s *Service) Start(ctx context.Context) {
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			s.tick(ctx)
		}
	}()
}

func (s *Service) tick(ctx context.Context) {
	cfg := s.settings.Get().SSO
	synced := false
	if cfg.Enabled && cfg.Directory && cfg.DirectorySync {
		last := s.LastSync()
		if last == nil || time.Since(last.At) >= time.Duration(cfg.DirectorySyncMinutes)*time.Minute {
			c, cancel := context.WithTimeout(ctx, 10*time.Minute)
			if _, err := s.Sync(c); err != nil {
				s.log.Warn("directory synchronization failed", "error", err)
			} else {
				synced = true
			}
			cancel()
		}
	}
	s.mu.Lock()
	due := synced || time.Since(s.lastAuto) >= 24*time.Hour
	if due {
		s.lastAuto = time.Now()
	}
	s.mu.Unlock()
	if due {
		if n, err := s.AutoDelete(ctx); err != nil {
			s.log.Warn("orphaned accounts not deleted", "error", err)
		} else if n > 0 {
			s.log.Info("orphaned accounts deleted", "count", n)
		}
	}
}

// ---- pre-created accounts -------------------------------------------

// Candidate is a person of the directory in the preview of "pre-create
// accounts".
type Candidate struct {
	Subject  string `json:"subject"`
	Name     string `json:"name"`
	Email    string `json:"email"`
	Username string `json:"username"`
	Role     string `json:"role"`
	// Status: new (account is created), link (existing local account with
	// the same verified e-mail address is linked), exists (already
	// linked).
	Status string `json:"status"`
	UserID string `json:"user_id,omitempty"`
}

// Preview lists the people of the given rules and what pre-creating would
// do with each. Accounts disabled at the provider are left out.
func (s *Service) Preview(ctx context.Context, rules []settings.SSORule) ([]Candidate, error) {
	cfg := s.settings.Get().SSO
	dir, err := s.sso.OpenDirectory(ctx)
	if err != nil {
		return nil, err
	}
	people, err := dir.Members(ctx, rules)
	if err != nil {
		return nil, err
	}
	reserved := map[string]bool{}
	out := []Candidate{}
	for _, p := range people {
		if !p.Enabled {
			continue
		}
		c := p.Claims()
		role := sso.Evaluate(cfg.Rules, c)
		if role == "" {
			continue
		}
		cand := Candidate{Subject: p.Subject, Name: p.Name, Email: p.Email, Role: role}
		if u, err := s.users.GetByOIDC(ctx, users.ProviderID, p.Subject); err == nil {
			cand.Status, cand.Username, cand.UserID = "exists", u.Username, u.ID
			out = append(out, cand)
			continue
		} else if !errors.Is(err, users.ErrNotFound) {
			return nil, err
		}
		if cfg.LinkByEmail && c.EmailVerified && c.Email != "" {
			cands, err := s.users.LinkCandidatesByEmail(ctx, c.Email)
			if err != nil {
				return nil, err
			}
			if len(cands) == 1 && !reserved["id:"+cands[0].ID] {
				reserved["id:"+cands[0].ID] = true
				cand.Status, cand.Username, cand.UserID = "link", cands[0].Username, cands[0].ID
				out = append(out, cand)
				continue
			}
		}
		name, err := s.freeUsername(ctx, UsernameFor(c), reserved)
		if err != nil {
			return nil, err
		}
		reserved[strings.ToLower(name)] = true
		cand.Status, cand.Username = "new", name
		if cand.Name == "" {
			cand.Name = name
		}
		out = append(out, cand)
	}
	return out, nil
}

// freeUsername appends a digit to a taken username.
func (s *Service) freeUsername(ctx context.Context, base string, reserved map[string]bool) (string, error) {
	for i := 1; i < 100; i++ {
		name := base
		if i > 1 {
			name = fmt.Sprintf("%s%d", base, i)
		}
		if reserved[strings.ToLower(name)] {
			continue
		}
		_, err := s.users.GetByUsername(ctx, name)
		if errors.Is(err, users.ErrNotFound) {
			return name, nil
		}
		if err != nil {
			return "", err
		}
	}
	return "", users.ErrUsernameTaken
}

// PrecreateResult counts what pre-creating did.
type PrecreateResult struct {
	Created int `json:"created"`
	Linked  int `json:"linked"`
	Skipped int `json:"skipped"`
}

// Precreate creates (or links) the accounts of the given subjects as the
// preview of the rules shows them; the preview is computed again here.
// Created accounts carry the link key at once and sign in through the
// provider only.
func (s *Service) Precreate(ctx context.Context, rules []settings.SSORule, subjects []string, actor audit.Actor) (*PrecreateResult, error) {
	want := map[string]bool{}
	for _, x := range subjects {
		want[x] = true
	}
	list, err := s.Preview(ctx, rules)
	if err != nil {
		return nil, err
	}
	res := &PrecreateResult{}
	for _, c := range list {
		if !want[c.Subject] {
			continue
		}
		switch c.Status {
		case "new":
			u := &users.User{ID: ids.New(), Username: c.Username, DisplayName: DisplayNameFor(sso.Claims{Name: c.Name}, c.Username),
				Role: c.Role, Enabled: true, Theme: "system", Email: EmailFor(sso.Claims{Email: c.Email}), OIDCSubject: c.Subject}
			if err := s.users.Create(ctx, u); err != nil {
				res.Skipped++
				continue
			}
			res.Created++
			s.audit.Record(ctx, audit.Event{Actor: actor, Action: "user.sso_created", Category: audit.CategorySecurity, EntityType: "user",
				EntityID: u.ID, Success: true, Metadata: map[string]any{"subject": c.Subject, "role": c.Role, "by": "precreate", "username": u.Username}})
		case "link":
			if err := s.users.LinkOIDC(ctx, c.UserID, users.ProviderID, c.Subject); err != nil {
				res.Skipped++
				continue
			}
			s.priv.EndForUser(c.UserID)
			s.sessions.DeleteForUser(ctx, c.UserID, "")
			res.Linked++
			s.audit.Record(ctx, audit.Event{Actor: actor, Action: "user.sso_linked", Category: audit.CategorySecurity, EntityType: "user",
				EntityID: c.UserID, Success: true, Metadata: map[string]any{"subject": c.Subject, "by": "precreate", "username": c.Username}})
		default:
			res.Skipped++
		}
	}
	return res, nil
}
