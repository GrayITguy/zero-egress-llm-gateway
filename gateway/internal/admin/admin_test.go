package admin

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/auditverify"
	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/proxy"
	"compliance-gateway/gateway/internal/redact"
)

const (
	testAdminToken = "test-admin-console-token-at-least-32-bytes-0123456789"
	testAuditKey   = "test-audit-hmac-signing-key-at-least-32-bytes-abcdefg"
)

func setupAdminTestFixture(t *testing.T) (*Server, *proxy.Gateway, string, func()) {
	t.Helper()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"id\":\"chatcmpl-1\",\"usage\":{\"prompt_tokens\":42,\"completion_tokens\":12},\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"reply §P1\"}}]}"))
	}))

	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.ndjson")
	auditFile, err := os.OpenFile(auditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	al, err := audit.NewLogger(auditFile, []byte(testAuditKey), true)
	if err != nil {
		t.Fatal(err)
	}

	packReg, err := policy.NewPackRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	hipaaPol, err := packReg.Compose([]string{"hipaa-phi"})
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.AllowInsecureUpstreams = true
	cfg.OpenAIUpstreamURL = upstream.URL
	cfg.AuditLogPath = auditPath
	cfg.APIKeys = []config.APIKeyConfig{
		{
			KeyID:    "k_hipaa_1",
			Label:    "Clinical Prod",
			Secret:   "sec_hipaa_raw_secret_never_leak",
			TenantID: "med-prod",
			Packs:    []string{"hipaa-phi"},
			Mode:     config.KeyModeRedact,
		},
		{
			KeyID:    "k_legal_1",
			Label:    "Legal Shadow",
			Secret:   "sec_legal_raw_secret_never_leak",
			TenantID: "legal-team",
			Packs:    []string{"legal-nda"},
			Mode:     config.KeyModeShadowAudit,
		},
	}

	km, err := proxy.NewKeyManager(cfg, hipaaPol, packReg)
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}

	// Pipeline for proxy tests (legal-nda doesn't require NER sidecar; hipaa-phi is regulated)
	entPol, _ := policy.LoadDefault("enterprise-general")
	pipe := redact.NewPipelineWithPolicy(2*time.Second, nil, nil, entPol)
	gw := proxy.NewWithAudit(cfg, pipe, nil, metrics.New(), nil, al)
	gw.SetPackRegistry(packReg)
	gw.SetKeyManager(km)
	gw.SwapActivePolicy(hipaaPol)

	srv, err := NewServer(Deps{
		Config:       cfg,
		Gateway:      gw,
		AuditLogger:  al,
		AuditHMACKey: []byte(testAuditKey),
		AdminToken:   []byte(testAdminToken),
		TLSEnabled:   false,
		ImageDigest:  "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		CosignOK:     true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	cleanup := func() {
		srv.Close()
		_ = auditFile.Close()
		upstream.Close()
	}
	return srv, gw, auditPath, cleanup
}

func adminReq(method, target, body string, cookie *http.Cookie) *http.Request {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, r)
	req.Host = "127.0.0.1:8081"
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://127.0.0.1:8081")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	return req
}

func loginCookie(t *testing.T, srv *Server) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, adminReq(http.MethodPost, "/admin/api/login", "{\"token\":\""+testAdminToken+"\"}", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookieName {
			if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/admin" {
				t.Fatalf("cookie flags violation: HttpOnly=%v SameSite=%v Path=%q", c.HttpOnly, c.SameSite, c.Path)
			}
			return c
		}
	}
	t.Fatal("missing gateway_admin_session cookie")
	return nil
}

func TestM3AuthSessionLifecycleIdleAndMaxTTL(t *testing.T) {
	srv, _, _, cleanup := setupAdminTestFixture(t)
	defer cleanup()

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	srv.Sessions().now = func() time.Time { return now }

	// Unauthenticated API call -> 401
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, adminReq(http.MethodGet, "/admin/api/v1/summary", "", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without session, got %d", rec.Code)
	}

	// Wrong token -> 401
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, adminReq(http.MethodPost, "/admin/api/login", "{\"token\":\"wrong-token\"}", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong token, got %d", rec.Code)
	}

	// Valid login -> HttpOnly SameSite=Strict Path=/admin cookie
	cookie := loginCookie(t, srv)

	// Session check -> 200
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, adminReq(http.MethodGet, "/admin/api/session", "", cookie))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /admin/api/session, got %d", rec.Code)
	}

	// Advance 31 minutes without activity -> idle TTL (30m) expires -> 401 + RAM zeroed!
	now = now.Add(31 * time.Minute)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, adminReq(http.MethodGet, "/admin/api/v1/summary", "", cookie))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after 30m idle expiry, got %d", rec.Code)
	}
	if srv.Sessions().ActiveCount() != 0 {
		t.Fatalf("expected expired session evicted, got %d", srv.Sessions().ActiveCount())
	}

	// Max TTL (8h) expiry even with continuous activity
	cookie2 := loginCookie(t, srv)
	for i := 0; i < 20; i++ {
		now = now.Add(20 * time.Minute)
		r2 := httptest.NewRecorder()
		srv.Handler().ServeHTTP(r2, adminReq(http.MethodGet, "/admin/api/session", "", cookie2))
		if i < 23 && now.Sub(time.Date(2026, 12, 22, 12, 31, 0, 0, time.UTC)) < 8*time.Hour {
			if r2.Code != http.StatusOK {
				t.Fatalf("expected session active before 8h max TTL at step %d, got %d", i, r2.Code)
			}
		}
	}
	now = now.Add(2 * time.Hour) // past 8h absolute max
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, adminReq(http.MethodGet, "/admin/api/session", "", cookie2))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after 8h max TTL, got %d", rec.Code)
	}

	// Logout zeroes RAM session -> subsequent call returns 401
	cookie3 := loginCookie(t, srv)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, adminReq(http.MethodPost, "/admin/api/logout", "{}", cookie3))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on logout, got %d", rec.Code)
	}
	if srv.Sessions().ActiveCount() != 0 {
		t.Fatalf("expected 0 active sessions after logout, got %d", srv.Sessions().ActiveCount())
	}
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, adminReq(http.MethodGet, "/admin/api/v1/summary", "", cookie3))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", rec.Code)
	}
}

func TestM3CSRFOriginAndContentTypeGuards(t *testing.T) {
	srv, _, _, cleanup := setupAdminTestFixture(t)
	defer cleanup()
	cookie := loginCookie(t, srv)

	// 1. Missing Content-Type -> 415
	req := httptest.NewRequest(http.MethodPut, "/admin/api/v1/keys/k_legal_1/mode", strings.NewReader("{\"mode\":\"redact\"}"))
	req.Host = "127.0.0.1:8081"
	req.Header.Set("Origin", "http://127.0.0.1:8081")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 on missing Content-Type, got %d", rec.Code)
	}

	// 2. Wrong Origin -> 403
	req = adminReq(http.MethodPut, "/admin/api/v1/keys/k_legal_1/mode", "{\"mode\":\"redact\"}", cookie)
	req.Header.Set("Origin", "https://evil.example.com")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on wrong Origin, got %d", rec.Code)
	}

	// 3. Missing both Sec-Fetch-Site and X-Gateway-Admin-CSRF -> 403
	req = adminReq(http.MethodPut, "/admin/api/v1/keys/k_legal_1/mode", "{\"mode\":\"redact\"}", cookie)
	req.Header.Del("Sec-Fetch-Site")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without Sec-Fetch-Site or X-Gateway-Admin-CSRF, got %d", rec.Code)
	}

	// 4. X-Gateway-Admin-CSRF: 1 accepted even without Sec-Fetch-Site!
	req = adminReq(http.MethodPut, "/admin/api/v1/keys/k_legal_1/mode", "{\"mode\":\"redact\"}", cookie)
	req.Header.Del("Sec-Fetch-Site")
	req.Header.Set("X-Gateway-Admin-CSRF", "1")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with X-Gateway-Admin-CSRF: 1, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestM3EndpointsLiveTelemetryRegulatedLocksAndZeroSecrets(t *testing.T) {
	srv, gw, _, cleanup := setupAdminTestFixture(t)
	defer cleanup()
	cookie := loginCookie(t, srv)

	// Drive a real proxied shadow-audit request on k_legal_1 so live rings + audit log populate!
	pReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader("{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"Email counsel@firm.com\"}]}"))
	pReq.Header.Set(proxy.HeaderGatewayAPIKey, "sec_legal_raw_secret_never_leak")
	pRec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(pRec, pReq)
	if pRec.Code != http.StatusOK {
		t.Fatalf("proxy shadow request failed: %d %s", pRec.Code, pRec.Body.String())
	}

	// 1. GET /admin/api/v1/summary + security headers + live audit_verify_status == PASS
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, adminReq(http.MethodGet, "/admin/api/v1/summary?window=24h", "", cookie))
	if rec.Code != http.StatusOK {
		t.Fatalf("summary failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers on admin response")
	}
	var sum map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	latMap, _ := sum["latency_ms"].(map[string]any)
	healthMap, _ := sum["health"].(map[string]any)
	if sum["total_requests"].(float64) != 1 || sum["shadow_requests"].(float64) != 1 || latMap["exact"] != true {
		t.Fatalf("unexpected summary telemetry: %+v", sum)
	}
	if healthMap["vault_mode"] != "ram-only" || healthMap["audit_verify_status"] != "PASS" || !strings.HasPrefix(healthMap["audit_chain_head"].(string), "sha256:") {
		t.Fatalf("unexpected summary health: %+v", healthMap)
	}

	// 2. GET /admin/api/v1/entities, /usage, /shadow-roi, /keys, /policies (zero raw secrets!)
	for _, ep := range []string{"/admin/api/v1/entities?window=24h", "/admin/api/v1/usage?window=24h", "/admin/api/v1/shadow-roi?window=48h", "/admin/api/v1/keys", "/admin/api/v1/policies"} {
		r := httptest.NewRecorder()
		srv.Handler().ServeHTTP(r, adminReq(http.MethodGet, ep, "", cookie))
		if r.Code != http.StatusOK {
			t.Fatalf("GET %s failed: %d %s", ep, r.Code, r.Body.String())
		}
		body := r.Body.String()
		if strings.Contains(body, "sec_hipaa_raw_secret") || strings.Contains(body, "sec_legal_raw_secret") || strings.Contains(body, testAdminToken) || strings.Contains(body, testAuditKey) {
			t.Fatalf("secret leaked in %s response: %s", ep, body)
		}
	}

	// 3. Regulated key downgrade to shadow-audit -> 409 Conflict!
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, adminReq(http.MethodPut, "/admin/api/v1/keys/k_hipaa_1/mode", "{\"mode\":\"shadow-audit\"}", cookie))
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on regulated key shadow-audit downgrade, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 4. Regulated active policy downgrade (hipaa-phi -> legal-nda) -> 409 Conflict!
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, adminReq(http.MethodPut, "/admin/api/v1/policies/active", "{\"pack\":\"legal-nda\"}", cookie))
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on regulated policy downgrade, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 5. Regulated active policy composition upgrade (hipaa-phi + finserv-pci) -> 200 OK!
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, adminReq(http.MethodPut, "/admin/api/v1/policies/active", "{\"packs\":[\"hipaa-phi\",\"finserv-pci\"]}", cookie))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on regulated multi-pack swap, got %d (%s)", rec.Code, rec.Body.String())
	}
	if len(gw.ActivePolicy().PackIDs) != 2 {
		t.Fatalf("expected 2 active packs after swap, got %v", gw.ActivePolicy().PackIDs)
	}

	// 6. Embedded SPA seam serves /admin/ with strict CSP
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, adminReq(http.MethodGet, "/admin/", "", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Zero-Egress LLM Gateway — Admin Console") {
		t.Fatalf("expected /admin/ embedded SPA, got %d", rec.Code)
	}
}

func TestM3EvidencePackDeterministicAndOfflineVerifyAndTamperDetection(t *testing.T) {
	srv, gw, _, cleanup := setupAdminTestFixture(t)
	defer cleanup()
	cookie := loginCookie(t, srv)

	for i := 0; i < 2; i++ {
		pReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader("{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"Email counsel@firm.com\"}]}"))
		pReq.Header.Set(proxy.HeaderGatewayAPIKey, "sec_legal_raw_secret_never_leak")
		pRec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(pRec, pReq)
		if pRec.Code != http.StatusOK {
			t.Fatalf("proxy req %d failed: %d", i, pRec.Code)
		}
	}

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, adminReq(http.MethodPost, "/admin/api/v1/evidence-pack", "{}", cookie))
	if rec.Code != http.StatusOK {
		t.Fatalf("evidence-pack failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("expected application/zip, got %q", rec.Header().Get("Content-Type"))
	}
	zipBytes := rec.Body.Bytes()

	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatalf("open returned zip: %v", err)
	}
	for _, zf := range zr.File {
		rc, _ := zf.Open()
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		s := string(b)
		if strings.Contains(s, "sec_hipaa_raw_secret") || strings.Contains(s, testAdminToken) || strings.Contains(s, testAuditKey) {
			t.Fatalf("secret leaked inside evidence pack file %s", zf.Name)
		}
	}

	zipPath := filepath.Join(t.TempDir(), "evidence-pack.zip")
	if err := os.WriteFile(zipPath, zipBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUDIT_SIGNING_KEY", testAuditKey)

	var stdout, stderr bytes.Buffer
	exitCode := auditverify.Run([]string{"--evidence-pack", zipPath, "--format", "json"}, nil, &stdout, &stderr)
	if exitCode != auditverify.ExitPass {
		t.Fatalf("offline --evidence-pack failed (exit %d): stdout=%s stderr=%s", exitCode, stdout.String(), stderr.String())
	}

	fixedNow := time.Now().UTC().Add(1 * time.Minute)
	z1, err := BuildEvidencePack(EvidenceOptions{
		From:         fixedNow.Add(-2 * time.Hour),
		To:           fixedNow,
		GeneratedAt:  fixedNow,
		AuditLogPath: srv.cfg.AuditLogPath,
		HMACKey:      []byte(testAuditKey),
		Config:       srv.cfg,
		ActivePolicy: gw.ActivePolicy(),
	})
	if err != nil {
		t.Fatal(err)
	}
	z2, err := BuildEvidencePack(EvidenceOptions{
		From:         fixedNow.Add(-2 * time.Hour),
		To:           fixedNow,
		GeneratedAt:  fixedNow,
		AuditLogPath: srv.cfg.AuditLogPath,
		HMACKey:      []byte(testAuditKey),
		Config:       srv.cfg,
		ActivePolicy: gw.ActivePolicy(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(z1, z2) {
		t.Fatal("evidence pack ZIP is not deterministic across identical inputs")
	}

	for _, targetFile := range []string{"manifest.json", "manifest.sig", "audit-slice.ndjson", "policy-snapshot.yaml"} {
		t.Run("tamper_"+targetFile, func(t *testing.T) {
			tamperedPath := filepath.Join(t.TempDir(), "tampered.zip")
			if err := writeTamperedZip(zipBytes, targetFile, tamperedPath); err != nil {
				t.Fatal(err)
			}
			var out, errBuf bytes.Buffer
			code := auditverify.Run([]string{"--evidence-pack", tamperedPath, "--format", "json"}, nil, &out, &errBuf)
			if code == auditverify.ExitPass {
				t.Fatalf("expected offline verifier to FAIL when %s is tampered, got PASS: %s", targetFile, out.String())
			}
		})
	}
}

func writeTamperedZip(orig []byte, target string, dstPath string) error {
	zr, err := zip.NewReader(bytes.NewReader(orig), int64(len(orig)))
	if err != nil {
		return err
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			return err
		}
		if zf.Name == target && len(data) > 0 {
			data[0] ^= 0x01
		}
		w, err := zw.Create(zf.Name)
		if err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return os.WriteFile(dstPath, out.Bytes(), 0o600)
}
