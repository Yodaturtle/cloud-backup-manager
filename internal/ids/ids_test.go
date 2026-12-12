package ids

import "testing"

func TestNewIsValidAndSortable(t *testing.T) {
	a, b := New(), New()
	if !Valid(a) || !Valid(b) {
		t.Fatalf("generated ids invalid: %s %s", a, b)
	}
	if a >= b {
		t.Fatalf("UUIDv7 must be monotonic within process: %s >= %s", a, b)
	}
	for _, bad := range []string{"", "../../etc/passwd", "0199", "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz"} {
		if Valid(bad) {
			t.Errorf("Valid(%q) = true", bad)
		}
	}
}
