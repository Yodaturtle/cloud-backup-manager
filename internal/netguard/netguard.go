// Package netguard restricts outgoing connections to addresses that come
// from settings (identity provider, mail server, token endpoints). The
// resolved address is checked on every connection, which also covers
// redirects:
//
//   - always blocked: loopback, link-local (including cloud metadata),
//     unspecified and multicast addresses;
//   - blocked unless listed in the allow list: private networks
//     (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7).
//
// SSH connections to managed servers do not use this package.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

var (
	alwaysBlocked = prefixes("127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10", "0.0.0.0/8", "::/128",
		"224.0.0.0/4", "ff00::/8", "255.255.255.255/32")
	private = prefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
)

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// BlockedError reports a refused target address.
type BlockedError struct {
	Host    string
	Addr    netip.Addr
	Private bool // the address may be allowed in the allow list
}

func (e *BlockedError) Error() string {
	if e.Private {
		return fmt.Sprintf("connection to %s (%s) refused: private address not in the allowed targets", e.Host, e.Addr)
	}
	return fmt.Sprintf("connection to %s (%s) refused: local or reserved address", e.Host, e.Addr)
}

// IsBlocked reports whether err is or wraps a BlockedError.
func IsBlocked(err error) bool {
	var b *BlockedError
	return errors.As(err, &b)
}

// Guard checks targets against the current allow list.
type Guard struct {
	allow func() []netip.Prefix
	// AllowLoopback permits loopback targets. Development and tests only.
	AllowLoopback bool
	resolver      *net.Resolver
	proxies       map[string]bool
}

// New creates a guard; allow returns the current allow list of private
// targets.
func New(allow func() []netip.Prefix) *Guard {
	g := &Guard{allow: allow, resolver: net.DefaultResolver, proxies: map[string]bool{}}
	// Proxies configured by the operator in the environment are trusted
	// themselves; the target behind them is checked before the request.
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if u, err := url.Parse(os.Getenv(k)); err == nil && u.Host != "" {
			port := u.Port()
			if port == "" {
				port = map[string]string{"https": "443"}[u.Scheme]
				if port == "" {
					port = "80"
				}
			}
			g.proxies[net.JoinHostPort(u.Hostname(), port)] = true
		}
	}
	return g
}

// Check returns an error when addr may not be contacted.
func (g *Guard) Check(host string, addr netip.Addr) error {
	addr = addr.Unmap()
	if g.AllowLoopback && addr.IsLoopback() {
		return nil
	}
	for _, p := range alwaysBlocked {
		if p.Contains(addr) {
			return &BlockedError{Host: host, Addr: addr}
		}
	}
	for _, p := range private {
		if !p.Contains(addr) {
			continue
		}
		if g.allow != nil {
			for _, a := range g.allow() {
				if a.Contains(addr) {
					return nil
				}
			}
		}
		return &BlockedError{Host: host, Addr: addr, Private: true}
	}
	return nil
}

// resolve returns the checked addresses of host.
func (g *Guard) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		addrs = []netip.Addr{a}
	} else {
		ips, err := g.resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		addrs = ips
	}
	var firstErr error
	allowed := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if err := g.Check(host, a); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		allowed = append(allowed, a.Unmap())
	}
	// A name with one refused address is refused as a whole, so that an
	// attacker cannot mix allowed and refused records.
	if firstErr != nil {
		return nil, firstErr
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("%s: no address", host)
	}
	return allowed, nil
}

// DialContext connects to a checked address of addr ("host:port").
func (g *Guard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	if g.proxies[addr] {
		return d.DialContext(ctx, network, addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := g.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ip := range ips {
		c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// Client returns an HTTP client for http and https targets with the given
// timeout. Redirects are followed at most five times, each target is
// checked again when it is connected.
func (g *Guard) Client(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = g.DialContext
	tr.Proxy = func(req *http.Request) (*url.URL, error) {
		p, err := http.ProxyFromEnvironment(req)
		if err != nil || p == nil {
			return p, err
		}
		// Through a proxy the target is not dialed here: check it first.
		if _, err := g.resolve(req.Context(), req.URL.Hostname()); err != nil {
			return nil, err
		}
		return p, nil
	}
	return &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
			return fmt.Errorf("redirect to unsupported scheme %q", req.URL.Scheme)
		}
		return nil
	}}
}
