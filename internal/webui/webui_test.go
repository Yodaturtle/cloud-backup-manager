package webui

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
)

func TestSPAFallbackAndCaching(t *testing.T) {
	h := New(fstest.MapFS{
		"index.html":         {Data: []byte("<html>app</html>")},
		"assets/app-1a2b.js": {Data: []byte("js")},
		"favicon.svg":        {Data: []byte("<svg/>")},
	})
	get := func(p string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		return rec
	}
	if r := get("/servers/123"); r.Code != 200 || r.Body.String() != "<html>app</html>" || r.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("fallback: %d %q", r.Code, r.Body.String())
	}
	if r := get("/assets/app-1a2b.js"); r.Code != 200 || r.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("asset: %d %v", r.Code, r.Header())
	}
	if r := get("/assets/missing.js"); r.Code != http.StatusNotFound {
		t.Fatalf("missing asset: %d", r.Code)
	}
	if r := get("/../../etc/passwd"); r.Code != 200 || r.Body.String() != "<html>app</html>" {
		t.Fatalf("traversal: %d", r.Code)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("post: %d", rec.Code)
	}
}
