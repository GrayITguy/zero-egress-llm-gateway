package adminui

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestHandlerServesIndexAndStrictSecurityHeaders(t *testing.T) {
	h := NewHandler()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("Content-Type = %q, want text/html", ct)
	}

	csp := rec.Header().Get("Content-Security-Policy")
	if csp != StrictCSP {
		t.Fatalf("CSP = %q, want %q", csp, StrictCSP)
	}
	for _, mustHave := range []string{
		"default-src 'none'",
		"script-src 'self'",
		"style-src 'self'",
		"img-src 'self' data:",
		"font-src 'self'",
		"connect-src 'self'",
		"base-uri 'none'",
		"form-action 'self'",
		"frame-ancestors 'none'",
		"object-src 'none'",
	} {
		if !strings.Contains(csp, mustHave) {
			t.Errorf("CSP missing %q: %s", mustHave, csp)
		}
	}
	for _, forbidden := range []string{"unsafe-inline", "unsafe-eval"} {
		if strings.Contains(csp, forbidden) {
			t.Errorf("CSP contains forbidden directive %q: %s", forbidden, csp)
		}
	}

	wantHeaders := map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
		"Cache-Control":          "no-store",
	}
	for k, want := range wantHeaders {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}
}

func TestHandlerStaticAssetsAndRouting(t *testing.T) {
	h := NewHandler()

	cases := []struct {
		method   string
		target   string
		wantCode int
		wantCT   string
	}{
		{http.MethodGet, "/styles.css", http.StatusOK, "text/css"},
		{http.MethodGet, "/fixtures.js", http.StatusOK, "application/javascript"},
		{http.MethodGet, "/charts.js", http.StatusOK, "application/javascript"},
		{http.MethodGet, "/app.js", http.StatusOK, "application/javascript"},
		{http.MethodHead, "/", http.StatusOK, "text/html"},
		{http.MethodGet, "/policies", http.StatusOK, "text/html"},
		{http.MethodGet, "/missing.js", http.StatusNotFound, ""},
		{http.MethodGet, "/api/v1/summary", http.StatusNotFound, ""},
		{http.MethodPost, "/", http.StatusMethodNotAllowed, ""},
	}

	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.target, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != tc.wantCode {
			t.Errorf("%s %s status = %d, want %d", tc.method, tc.target, rec.Code, tc.wantCode)
		}
		if tc.wantCT != "" && !strings.HasPrefix(rec.Header().Get("Content-Type"), tc.wantCT) {
			t.Errorf("%s %s Content-Type = %q, want prefix %q", tc.method, tc.target, rec.Header().Get("Content-Type"), tc.wantCT)
		}
		if rec.Header().Get("Content-Security-Policy") != StrictCSP {
			t.Errorf("%s %s missing strict CSP header", tc.method, tc.target)
		}
		if tc.method == http.MethodHead && rec.Body.Len() != 0 {
			t.Errorf("HEAD %s returned non-empty body (%d bytes)", tc.target, rec.Body.Len())
		}
	}
}

func TestStaticAssetHygiene(t *testing.T) {
	reURL := regexp.MustCompile(`https?://[^\s"'<>)]+`)
	reScriptTag := regexp.MustCompile(`(?i)<script\b[^>]*>`)
	reStyleTag := regexp.MustCompile(`(?i)<style\b`)
	reStyleAttr := regexp.MustCompile(`(?i)\bstyle\s*=`)
	reInlineEvent := regexp.MustCompile(`(?i)\bon[a-z]+\s*=`)

	forbiddenJSSinks := []string{
		"innerHTML",
		"outerHTML",
		"insertAdjacentHTML",
		"eval(",
		"new Function",
		"localStorage",
		"sessionStorage",
		"document.write",
		".style.",
	}
	forbiddenPlaceholders := []string{
		"[PERSON_1]",
		"[MRN_1]",
	}

	var sawPerReqPlaceholder, sawSessionPlaceholder bool
	fileCount := 0

	err := fs.WalkDir(distFS, "dist", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		fileCount++
		raw, readErr := fs.ReadFile(distFS, p)
		if readErr != nil {
			t.Fatalf("read %s: %v", p, readErr)
		}
		body := string(raw)
		ext := strings.ToLower(path.Ext(p))

		if strings.Contains(body, "§P1") {
			sawPerReqPlaceholder = true
		}
		if strings.Contains(body, "§a7f3c910") {
			sawSessionPlaceholder = true
		}

		// Zero external URLs (allow only the W3C SVG XML namespace identifier in charts.js).
		for _, match := range reURL.FindAllString(body, -1) {
			if match == "http://www.w3.org/2000/svg" && ext == ".js" {
				continue
			}
			t.Errorf("%s contains forbidden external URL %q", p, match)
		}

		for _, badPh := range forbiddenPlaceholders {
			if strings.Contains(body, badPh) {
				t.Errorf("%s contains forbidden non-canonical placeholder %q", p, badPh)
			}
		}

		if ext == ".html" {
			for _, tag := range reScriptTag.FindAllString(body, -1) {
				if !strings.Contains(strings.ToLower(tag), "src=") {
					t.Errorf("%s contains inline <script> without src=: %s", p, tag)
				}
			}
			if reStyleTag.MatchString(body) {
				t.Errorf("%s contains inline <style> tag", p)
			}
			if reStyleAttr.MatchString(body) {
				t.Errorf("%s contains inline style= attribute", p)
			}
			if reInlineEvent.MatchString(body) {
				t.Errorf("%s contains inline on*= event handler", p)
			}
		}

		if ext == ".html" {
			for _, store := range []string{"localStorage", "sessionStorage"} {
				if strings.Contains(body, store) {
					t.Errorf("%s contains forbidden browser storage reference %q", p, store)
				}
			}
			// Neutral static defaults: no optimistic compliance claims before live data loads.
			for _, optimistic := range []string{"Zero-Egress Verified", "Audit: PASS", "gateway-audit-verify: PASS"} {
				if strings.Contains(body, optimistic) {
					t.Errorf("%s hard-codes optimistic default %q; use neutral defaults", p, optimistic)
				}
			}
			if !strings.Contains(body, "FIXTURE / DEMO DATA") {
				t.Errorf("%s missing visible FIXTURE / DEMO DATA banner label", p)
			}
		}

		if ext == ".svg" {
			if strings.Contains(strings.ToLower(body), "<script") {
				t.Errorf("%s contains <script> in SVG", p)
			}
			if reInlineEvent.MatchString(body) {
				t.Errorf("%s contains inline on*= event handler in SVG", p)
			}
		}

		if ext == ".css" {
			lower := strings.ToLower(body)
			if strings.Contains(lower, "url(") {
				t.Errorf("%s contains url( (external resource risk)", p)
			}
			if strings.Contains(lower, "@import") {
				t.Errorf("%s contains @import (external resource risk)", p)
			}
		}

		if ext == ".js" {
			if reStyleAttr.MatchString(body) {
				t.Errorf("%s contains style= attribute string", p)
			}
			for _, sink := range forbiddenJSSinks {
				if strings.Contains(body, sink) {
					t.Errorf("%s contains forbidden unsafe DOM/storage sink %q", p, sink)
				}
			}
		}

		if ext == ".js" {
			checkJSStructure(t, p, body)
			if nodePath, lookErr := exec.LookPath("node"); lookErr == nil {
				disk := filepath.Join("dist", strings.TrimPrefix(p, "dist/"))
				if _, statErr := os.Stat(disk); statErr == nil {
					if out, runErr := exec.Command(nodePath, "--check", disk).CombinedOutput(); runErr != nil {
						t.Errorf("node --check %s failed: %v\n%s", disk, runErr, out)
					}
				}
			}
		}

		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(dist): %v", err)
	}
	if fileCount < 5 {
		t.Fatalf("expected at least 5 embedded files in dist/, got %d", fileCount)
	}
	if !sawPerReqPlaceholder || !sawSessionPlaceholder {
		t.Errorf("expected canonical placeholders §P1 and §a7f3c910 in SPA assets (saw §P1=%v, §a7f3c910=%v)",
			sawPerReqPlaceholder, sawSessionPlaceholder)
	}
}

// checkJSStructure is a Go-native guard against truncated or structurally broken JS
// (works even when node is not installed): balanced (), [], {} outside strings,
// comments, template literals and regex literals; ends with the IIFE terminator
// "})(window);"; and app.js must contain the DOMContentLoaded bootstrap.
func checkJSStructure(t *testing.T, name, src string) {
	t.Helper()
	type frame struct {
		ch   byte
		line int
	}
	var stack []frame
	line := 1
	pairs := map[byte]byte{')': '(', ']': '[', '}': '{'}
	prevSig := byte(0)
	prevWord := ""
	i := 0
	n := len(src)
	const bt = '\x60'
	isIdent := func(c byte) bool {
		return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
	}
	for i < n {
		c := src[i]
		if c == '\n' {
			line++
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '/' {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '*' {
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				if src[i] == '\n' {
					line++
				}
				i++
			}
			i += 2
			continue
		}
		if c == '"' || c == '\'' || c == bt {
			quote := c
			i++
			for i < n && src[i] != quote {
				if src[i] == '\\' {
					i++
				} else if src[i] == '\n' {
					line++
					if quote != bt {
						t.Errorf("%s:%d: unterminated string literal", name, line)
						return
					}
				}
				i++
			}
			if i >= n {
				t.Errorf("%s:%d: unterminated string literal (possible truncation)", name, line)
				return
			}
			i++
			prevSig = 'x'
			prevWord = ""
			continue
		}
		if c == '/' {
			regexAllowed := prevSig == 0 || strings.IndexByte("(,=:[!&|?{};+-*%<>~^", prevSig) >= 0 ||
				prevWord == "return" || prevWord == "typeof" || prevWord == "case"
			if regexAllowed {
				i++
				inClass := false
				for i < n && (inClass || src[i] != '/') {
					if src[i] == '\\' {
						i++
					} else if src[i] == '[' {
						inClass = true
					} else if src[i] == ']' {
						inClass = false
					} else if src[i] == '\n' {
						break
					}
					i++
				}
				i++
				prevSig = 'x'
				prevWord = ""
				continue
			}
		}
		switch c {
		case '(', '[', '{':
			stack = append(stack, frame{c, line})
		case ')', ']', '}':
			if len(stack) == 0 || stack[len(stack)-1].ch != pairs[c] {
				t.Errorf("%s:%d: unbalanced %q", name, line, string(c))
				return
			}
			stack = stack[:len(stack)-1]
		}
		if isIdent(c) {
			j := i
			for j < n && isIdent(src[j]) {
				j++
			}
			prevWord = src[i:j]
			prevSig = 'w'
			i = j
			continue
		}
		prevSig = c
		prevWord = ""
		i++
	}
	if len(stack) > 0 {
		top := stack[len(stack)-1]
		t.Errorf("%s: %d unclosed delimiter(s); topmost %q opened at line %d (possible truncation)", name, len(stack), string(top.ch), top.line)
	}
	trimmed := strings.TrimSpace(src)
	if !strings.HasSuffix(trimmed, "})(window);") {
		t.Errorf("%s: does not end with IIFE terminator %q (possible truncation)", name, "})(window);")
	}
	if strings.HasSuffix(name, "app.js") && !strings.Contains(src, "DOMContentLoaded") {
		t.Errorf("%s: missing DOMContentLoaded bootstrap", name)
	}
}
