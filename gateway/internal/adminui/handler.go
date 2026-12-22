package adminui

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// StrictCSP is the locked Content-Security-Policy header enforced on every Admin Console response.
// Zero unsafe-inline, zero unsafe-eval, zero external origins.
const StrictCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'"

// ApplySecurityHeaders sets the locked CSP, anti-framing, anti-sniffing,
// referrer, and no-store cache headers on an Admin Console response.
func ApplySecurityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", StrictCSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

// NewHandler returns an http.Handler serving the embedded static Admin Console SPA from dist/.
// Mount on the loopback admin listener (127.0.0.1:8081) with http.StripPrefix("/admin", adminui.NewHandler()).
func NewHandler() http.Handler {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		// dist/ is embedded at compile time via //go:embed dist/*.
		panic("adminui: failed to open embedded dist filesystem: " + err.Error())
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ApplySecurityHeaders(w.Header())

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		clean := path.Clean("/" + r.URL.Path)
		rel := strings.TrimPrefix(clean, "/")
		if rel == "" || rel == "." {
			rel = "index.html"
		}

		// Never fall back to index.html for API paths.
		if lower := strings.ToLower(rel); strings.HasPrefix(lower, "api/") || lower == "api" {
			http.NotFound(w, r)
			return
		}

		if info, statErr := fs.Stat(sub, rel); statErr == nil && !info.IsDir() {
			serveEmbeddedFile(w, r, sub, rel)
			return
		}

		// Missing file with an explicit asset extension -> 404 (not SPA fallback).
		if strings.Contains(path.Base(rel), ".") {
			http.NotFound(w, r)
			return
		}

		// Clean SPA route fallback to index.html.
		serveEmbeddedFile(w, r, sub, "index.html")
	})
}

func serveEmbeddedFile(w http.ResponseWriter, r *http.Request, fsys fs.FS, name string) {
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	switch strings.ToLower(path.Ext(name)) {
	case ".html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	case ".css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case ".js":
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case ".svg":
		w.Header().Set("Content-Type", "image/svg+xml")
	case ".json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	default:
		w.Header().Set("Content-Type", "application/octet-stream")
	}

	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	// #nosec G705 -- compile-time embedded static asset, fixed Content-Type + nosniff
	_, _ = w.Write(data)
}
