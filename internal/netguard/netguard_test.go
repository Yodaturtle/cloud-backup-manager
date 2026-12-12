package netguard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestCheck(t *testing.T) {
	var allow []netip.Prefix
	g := New(func() []netip.Prefix { return allow })
	cases := map[string]bool{ // address → allowed
		"127.0.0.1": false, "127.8.8.8": false, "::1": false, "169.254.169.254": false, "fe80::1": false,
		"0.0.0.0": false, "::": false, "::ffff:127.0.0.1": false, "224.0.0.1": false,
		"10.1.2.3": false, "172.16.5.4": false, "192.168.1.1": false, "100.64.0.1": false, "fd00::1": false,
		"203.0.113.5": true, "2001:db8::1": true, "172.32.0.1": true,
	}
	for a, want := range cases {
		err := g.Check("x", netip.MustParseAddr(a))
		if (err == nil) != want {
			t.Errorf("%s: allowed=%v, want %v (%v)", a, err == nil, want, err)
		}
	}
	allow = []netip.Prefix{netip.MustParsePrefix("10.1.2.0/24"), netip.MustParsePrefix("fd00::/64")}
	if g.Check("x", netip.MustParseAddr("10.1.2.3")) != nil || g.Check("x", netip.MustParseAddr("fd00::1")) != nil {
		t.Error("allow list not applied")
	}
	if g.Check("x", netip.MustParseAddr("10.1.3.3")) == nil {
		t.Error("allow list too wide")
	}
	// The allow list never opens local or reserved addresses.
	allow = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	for _, a := range []string{"127.0.0.1", "169.254.169.254", "::1"} {
		if g.Check("x", netip.MustParseAddr(a)) == nil {
			t.Errorf("%s allowed through the allow list", a)
		}
	}
}

func TestClientRefusesBlockedTargetsAndRedirects(t *testing.T) {
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redirect.Close()
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer ok.Close()

	g := New(nil)
	if _, err := g.Client(5 * time.Second).Get(ok.URL); !IsBlocked(err) {
		t.Fatalf("loopback target: %v", err)
	}
	g.AllowLoopback = true
	res, err := g.Client(5 * time.Second).Get(ok.URL)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("allowed target: %v", err)
	}
	res.Body.Close()
	if _, err := g.Client(5 * time.Second).Get(redirect.URL); !IsBlocked(err) {
		t.Fatalf("redirect to a blocked target: %v", err)
	}
	if _, err := g.Client(5 * time.Second).Get("ftp://203.0.113.5/x"); err == nil {
		t.Fatal("unsupported scheme accepted")
	}
}

func TestDialPrivateTarget(t *testing.T) {
	var allow []netip.Prefix
	g := New(func() []netip.Prefix { return allow })
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := g.DialContext(ctx, "tcp", "10.255.255.1:25"); !IsBlocked(err) {
		t.Fatalf("private target: %v", err)
	}
	allow = []netip.Prefix{netip.MustParsePrefix("10.255.255.1/32")}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel2()
	if _, err := g.DialContext(ctx2, "tcp", "10.255.255.1:25"); IsBlocked(err) {
		t.Fatalf("allowed private target refused: %v", err)
	}
}
