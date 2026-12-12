package privsession

import (
	"testing"
	"time"
)

func TestStoreTimeoutsAndWipe(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s := NewStore(func() (time.Duration, time.Duration) { return time.Hour, 4 * time.Hour })
	s.now = func() time.Time { return now }
	pw := []byte("secret")
	s.Start("u1", "s1", Grant{Method: MethodSudo, SameUser: true, Password: pw})

	now = now.Add(50 * time.Minute)
	if _, err := s.Use("u1", "s1"); err != nil {
		t.Fatalf("use within idle timeout: %v", err)
	}
	if _, err := s.Use("u2", "s1"); err == nil {
		t.Fatal("session must be bound to the web user")
	}
	now = now.Add(61 * time.Minute)
	if _, err := s.Use("u1", "s1"); err == nil {
		t.Fatal("idle timeout ignored")
	}
	if string(pw) == "secret" {
		t.Fatal("password not wiped after expiry")
	}

	// Absolute timeout applies even with continuous use.
	s.Start("u1", "s2", Grant{Method: MethodRoot, Password: []byte("x")})
	for i := 0; i < 5; i++ {
		now = now.Add(55 * time.Minute)
		s.Use("u1", "s2")
	}
	if _, ok := s.Get("u1", "s2"); ok {
		t.Fatal("absolute timeout ignored")
	}
}

func TestEndVariants(t *testing.T) {
	s := NewStore(func() (time.Duration, time.Duration) { return time.Hour, time.Hour })
	a, b, c := []byte("a"), []byte("b"), []byte("c")
	s.Start("u1", "s1", Grant{Method: MethodSu, Password: a})
	s.Start("u1", "s2", Grant{Method: MethodSu, Password: b})
	s.Start("u2", "s1", Grant{Method: MethodSu, Password: c})
	if n := s.EndForUser("u1"); n != 2 {
		t.Fatalf("EndForUser = %d", n)
	}
	s.EndForServer("s1")
	if len(s.ListForUser("u2")) != 0 {
		t.Fatal("EndForServer left a session")
	}
	for _, p := range [][]byte{a, b, c} {
		if p[0] != 0 {
			t.Fatal("password not wiped")
		}
	}
}
