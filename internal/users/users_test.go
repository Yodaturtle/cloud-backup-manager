package users_test

import (
	"context"
	"errors"
	"testing"

	"cloudbackupmanager/internal/ids"
	"cloudbackupmanager/internal/testutil"
	"cloudbackupmanager/internal/users"
)

func TestLastAdminGuard(t *testing.T) {
	ctx := context.Background()
	s := users.NewStore(testutil.DB(t))
	admin := &users.User{ID: ids.New(), Username: "admin", DisplayName: "Admin", PasswordHash: "x", Role: users.RoleAdministrator, Enabled: true}
	if err := s.Create(ctx, admin); err != nil {
		t.Fatal(err)
	}
	demoted := *admin
	demoted.Role = users.RoleViewer
	if err := s.Update(ctx, &demoted); !errors.Is(err, users.ErrLastAdmin) {
		t.Fatalf("demote: %v", err)
	}
	disabled := *admin
	disabled.Enabled = false
	if err := s.Update(ctx, &disabled); !errors.Is(err, users.ErrLastAdmin) {
		t.Fatalf("disable: %v", err)
	}
	if err := s.Delete(ctx, admin.ID); !errors.Is(err, users.ErrLastAdmin) {
		t.Fatalf("delete: %v", err)
	}
	second := &users.User{ID: ids.New(), Username: "admin2", DisplayName: "Admin 2", PasswordHash: "x", Role: users.RoleAdministrator, Enabled: true}
	s.Create(ctx, second)
	if err := s.Delete(ctx, admin.ID); err != nil {
		t.Fatalf("delete with second admin: %v", err)
	}
}

func TestUsernameUniqueCaseInsensitive(t *testing.T) {
	ctx := context.Background()
	s := users.NewStore(testutil.DB(t))
	s.Create(ctx, &users.User{ID: ids.New(), Username: "Alice", DisplayName: "A", PasswordHash: "x", Role: users.RoleViewer, Enabled: true})
	err := s.Create(ctx, &users.User{ID: ids.New(), Username: "alice", DisplayName: "A", PasswordHash: "x", Role: users.RoleViewer, Enabled: true})
	if !errors.Is(err, users.ErrUsernameTaken) {
		t.Fatalf("got %v", err)
	}
	if u, err := s.GetByUsername(ctx, "ALICE"); err != nil || u.Username != "Alice" {
		t.Fatalf("case-insensitive lookup: %v", err)
	}
}

func TestValidateUsername(t *testing.T) {
	for name, ok := range map[string]bool{"ab": false, "abc": true, "a.b-c_d": true, "-abc": false, "with space": false, "ümlaut": false} {
		if (users.ValidateUsername(name) == nil) != ok {
			t.Errorf("%q: want ok=%v", name, ok)
		}
	}
}
