// Package privsession keeps temporary privileged credentials in memory only
// and executes commands with elevated rights.
//
// Privileged passwords are never persisted: not in SQLite, files, logs,
// cookies or browser storage. A process restart discards all sessions.
package privsession

import (
	"errors"
	"sync"
	"time"

	"cloudbackupmanager/internal/cryptobox"
)

// Elevation methods.
const (
	MethodSudo = "sudo"
	MethodSu   = "su"
	MethodRoot = "root"
)

// ValidMethod reports whether m is supported.
func ValidMethod(m string) bool { return m == MethodSudo || m == MethodSu || m == MethodRoot }

// Grant describes how elevation is achieved.
type Grant struct {
	Method string
	// SameUser: sudo is performed by the persistent SSH user. Otherwise a
	// separate SSH login with Username/Password is used (sudo by an admin
	// account or direct root login). For su, the persistent SSH user runs
	// su and Password is the root password.
	SameUser bool
	Username string
	Password []byte
}

// Info is the non-secret description of an active session.
type Info struct {
	ServerID          string    `json:"server_id"`
	Method            string    `json:"method"`
	Username          string    `json:"username"`
	SameUser          bool      `json:"same_user"`
	StartedAt         time.Time `json:"started_at"`
	LastUsedAt        time.Time `json:"last_used_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	AbsoluteExpiresAt time.Time `json:"absolute_expires_at"`
}

// ErrNoSession means no valid privileged session exists.
var ErrNoSession = errors.New("no active privileged session")

type entry struct {
	userID, serverID string
	grant            Grant
	started, used    time.Time
}

// Policy returns the current idle and absolute timeouts.
type Policy func() (idle, absolute time.Duration)

// Store holds sessions keyed by web user and server.
type Store struct {
	mu     sync.Mutex
	m      map[string]*entry
	policy Policy
	now    func() time.Time
}

// NewStore creates an empty store.
func NewStore(p Policy) *Store {
	return &Store{m: map[string]*entry{}, policy: p, now: time.Now}
}

func key(userID, serverID string) string { return userID + "|" + serverID }

func (s *Store) info(e *entry) Info {
	idle, abs := s.policy()
	exp := e.used.Add(idle)
	absExp := e.started.Add(abs)
	if absExp.Before(exp) {
		exp = absExp
	}
	return Info{ServerID: e.serverID, Method: e.grant.Method, Username: e.grant.Username, SameUser: e.grant.SameUser,
		StartedAt: e.started, LastUsedAt: e.used, ExpiresAt: exp, AbsoluteExpiresAt: absExp}
}

func (s *Store) expired(e *entry) bool {
	idle, abs := s.policy()
	now := s.now()
	return now.After(e.used.Add(idle)) || now.After(e.started.Add(abs))
}

// Start stores a verified grant, replacing any previous session. The store
// takes ownership of grant.Password and wipes it on end.
func (s *Store) Start(userID, serverID string, g Grant) Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.m[key(userID, serverID)]; ok {
		cryptobox.Zero(old.grant.Password)
	}
	now := s.now()
	e := &entry{userID: userID, serverID: serverID, grant: g, started: now, used: now}
	s.m[key(userID, serverID)] = e
	return s.info(e)
}

// Use returns a copy of the grant and refreshes the idle timer. The caller
// must wipe the returned password after use.
func (s *Store) Use(userID, serverID string) (Grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[key(userID, serverID)]
	if !ok {
		return Grant{}, ErrNoSession
	}
	if s.expired(e) {
		s.remove(key(userID, serverID))
		return Grant{}, ErrNoSession
	}
	e.used = s.now()
	g := e.grant
	g.Password = append([]byte(nil), e.grant.Password...)
	return g, nil
}

// Get returns session info without refreshing it.
func (s *Store) Get(userID, serverID string) (Info, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[key(userID, serverID)]
	if !ok || s.expired(e) {
		if ok {
			s.remove(key(userID, serverID))
		}
		return Info{}, false
	}
	return s.info(e), true
}

// ListForUser returns all active sessions of a web user.
func (s *Store) ListForUser(userID string) []Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Info{}
	for k, e := range s.m {
		if e.userID != userID {
			continue
		}
		if s.expired(e) {
			s.remove(k)
			continue
		}
		out = append(out, s.info(e))
	}
	return out
}

// End removes one session. It reports whether a session existed.
func (s *Store) End(userID, serverID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.m[key(userID, serverID)]
	s.remove(key(userID, serverID))
	return ok
}

// EndForUser removes all sessions of a web user (logout, user disabled).
func (s *Store) EndForUser(userID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, e := range s.m {
		if e.userID == userID {
			s.remove(k)
			n++
		}
	}
	return n
}

// EndForServer removes all sessions for a server (server deleted, host key changed).
func (s *Store) EndForServer(serverID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, e := range s.m {
		if e.serverID == serverID {
			s.remove(k)
		}
	}
}

// Sweep removes expired sessions.
func (s *Store) Sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, e := range s.m {
		if s.expired(e) {
			s.remove(k)
		}
	}
}

func (s *Store) remove(k string) {
	if e, ok := s.m[k]; ok {
		cryptobox.Zero(e.grant.Password)
		delete(s.m, k)
	}
}

// EndAll wipes every session (shutdown).
func (s *Store) EndAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.m {
		s.remove(k)
	}
}
