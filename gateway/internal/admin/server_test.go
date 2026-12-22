package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"compliance-gateway/gateway/internal/adminui"
)

func serveAdmin(srv *Server, method, target string, cookie *http.Cookie) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, adminReq(method, target, "", cookie))
	return rec
}

func assertSecurityHeaders(t *testing.T, rec *httptest.ResponseRecorder, target string) {
	t.Helper()
	h := rec.Header()
	if got := h.Get("Content-Security-Policy"); got != adminui.StrictCSP {
		t.Fatalf("%s: CSP = %q, want StrictCSP", target, got)
	}
	if strings.Contains(h.Get("Content-Security-Policy"), "unsafe-inline") {
		t.Fatalf("%s: CSP must not allow unsafe-inline", target)
	}
	for k, want := range map[string]string{
		"X-Frame-Options":        "DENY",
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "no-referrer",
		"Cache-Control":          "no-store",
	} {
		if got := h.Get(k); got != want {
			t.Fatalf("%s: %s = %q, want %q", target, k, got, want)
		}
	}
}

func TestAdminSPAMountRedirectAndStaticAssets(t *testing.T) {
	srv, _, _, cleanup := setupAdminTestFixture(t)
	defer cleanup()

	// GET /admin -> 308 /admin/ so relative ./styles.css and ./app.js resolve under /admin/.
	rec := serveAdmin(srv, http.MethodGet, "/admin", nil)
	if rec.Code != http.StatusPermanentRedirect && rec.Code != http.StatusMovedPermanently {
		t.Fatalf("GET /admin status = %d, want 301/308", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/admin/" {
		t.Fatalf("GET /admin Location = %q, want /admin/", loc)
	}

	// GET /admin/ -> 200 with the embedded SPA HTML + strict security headers.
	rec = serveAdmin(srv, http.MethodGet, "/admin/", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /admin/ status = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"<!doctype html>", "./styles.css", "./app.js", "Zero-Egress LLM Gateway"} {
		if !strings.Contains(strings.ToLower(body), strings.ToLower(want)) {
			t.Fatalf("GET /admin/ body missing %q", want)
		}
	}
	if strings.Contains(body, "Embed the built SPA bundle") {
		t.Fatal("GET /admin/ still serves the placeholder stub")
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("GET /admin/ Content-Type = %q", ct)
	}
	assertSecurityHeaders(t, rec, "/admin/")

	for _, tc := range []struct{ path, ct string }{
		{"/admin/styles.css", "text/css"},
		{"/admin/app.js", "application/javascript"},
		{"/admin/charts.js", "application/javascript"},
		{"/admin/fixtures.js", "application/javascript"},
	} {
		rec = serveAdmin(srv, http.MethodGet, tc.path, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", tc.path, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, tc.ct) {
			t.Fatalf("GET %s Content-Type = %q, want %s", tc.path, ct, tc.ct)
		}
		if rec.Body.Len() == 0 {
			t.Fatalf("GET %s returned empty body", tc.path)
		}
		assertSecurityHeaders(t, rec, tc.path)
	}
}

func TestAdminAPIRoutesNotSwallowedBySPAMount(t *testing.T) {
	srv, _, _, cleanup := setupAdminTestFixture(t)
	defer cleanup()

	// Unauthenticated API calls must reach API handlers: JSON 401, never SPA HTML.
	for _, p := range []string{"/admin/api/session", "/admin/api/v1/summary", "/admin/api/v1/keys", "/admin/api/v1/does-not-exist"} {
		rec := serveAdmin(srv, http.MethodGet, p, nil)
		ct := rec.Header().Get("Content-Type")
		if strings.HasPrefix(ct, "text/html") || strings.Contains(rec.Body.String(), "<!doctype html>") {
			t.Fatalf("GET %s was swallowed by the SPA mount (status %d, ct %q)", p, rec.Code, ct)
		}
		if p == "/admin/api/v1/does-not-exist" {
			if rec.Code != http.StatusNotFound {
				t.Fatalf("GET %s status = %d, want 404 from mux (not SPA fallback)", p, rec.Code)
			}
			continue
		}
		if rec.Code != http.StatusUnauthorized || !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("GET %s status = %d ct = %q, want 401 JSON", p, rec.Code, ct)
		}
	}

	cookie := loginCookie(t, srv)
	for _, p := range []string{"/admin/api/session", "/admin/api/v1/summary?window=24h"} {
		rec := serveAdmin(srv, http.MethodGet, p, cookie)
		if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("GET %s status = %d ct = %q, want 200 JSON", p, rec.Code, rec.Header().Get("Content-Type"))
		}
	}
}
