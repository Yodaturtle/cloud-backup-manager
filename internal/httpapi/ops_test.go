package httpapi

import "testing"

func TestServerOps(t *testing.T) {
	var o serverOps
	if _, ok := o.get("s1"); ok {
		t.Fatal("empty tracker reports an action")
	}
	if !o.begin("s1", "update") || o.begin("s1", "repair") {
		t.Fatal("a second action on the same server must be refused")
	}
	if !o.begin("s2", "remove") {
		t.Fatal("actions on other servers are independent")
	}
	if op, ok := o.get("s1"); !ok || op.Kind != "update" || op.StartedAt == nil {
		t.Fatalf("get: %+v %v", op, ok)
	}
	o.end("s1")
	if _, ok := o.get("s1"); ok || !o.begin("s1", "repair") {
		t.Fatal("end must free the server")
	}
}
