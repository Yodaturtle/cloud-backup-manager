package transport

import (
	"context"
	"testing"

	"cloudbackupmanager/internal/cryptobox"
	"cloudbackupmanager/internal/testutil"
)

func TestIdentityIsStableAndRewrappable(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	key1 := make([]byte, 32)
	key2 := make([]byte, 32)
	key2[0] = 1
	box1, _ := cryptobox.New(key1)
	box2, _ := cryptobox.New(key2)

	s := New(db, box1)
	r1, err := s.Recipient(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if r2, _ := New(db, box1).Recipient(ctx); r2 != r1 {
		t.Fatalf("recipient changed between loads: %s vs %s", r1, r2)
	}
	if _, err := New(db, box2).Identity(ctx); err == nil {
		t.Fatal("a different master key must not unwrap the identity")
	}
	if ok, err := Rewrap(ctx, db, box1, box2); err != nil || !ok {
		t.Fatalf("rewrap: %v %v", ok, err)
	}
	if r3, err := New(db, box2).Recipient(ctx); err != nil || r3 != r1 {
		t.Fatalf("after rotation: %s %v", r3, err)
	}
}
