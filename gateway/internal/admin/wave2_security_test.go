package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/proxy"
	"compliance-gateway/gateway/internal/redact"
)

var secHMACKey = []byte("0123456789abcdef0123456789abcdef")

func secEmit(t *testing.T, path string, n int) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	al, err := audit.NewLogger(f, secHMACKey, true)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := al.Emit(audit.Entry{
			TenantID: "clinic-a", ActorIDHash: audit.SHA256Prefixed([]byte("k")),
			RequestID: fmt.Sprintf("req-%d", i), UpstreamProvider: "openai", UpstreamModel: "gpt-4o",
			PolicyID: "hipaa-strict", PolicyVersionHash: audit.SHA256Prefixed([]byte("v1")),
			ActionTaken: audit.ActionRedactedAndForwarded, HTTPStatus: 200,
		}); err != nil {
			t.Fatal(err)
		}
	}
	_ = f.Close()
}

func secServer(t *testing.T, auditPath string, pol *policy.ActivePolicy, pipeline *redact.Pipeline, mut func(*config.Config)) (*Server, *http.Cookie) {
	t.Helper()
	cfg := config.Default()
	cfg.AuditLogPath = auditPath
	cfg.AuditRequired = false
	if mut != nil {
		mut(cfg)
	}
	if pipeline == nil {
		pipeline = redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, nil, pol)
	}
	gw := proxy.NewWithAudit(cfg, pipeline, nil, metrics.New(), nil, nil)
	srv, err := NewServer(Deps{Config: cfg, Gateway: gw, AuditHMACKey: secHMACKey, AdminToken: []byte(testAdminToken)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return srv, loginCookie(t, srv)
}

func secGet(srv *Server, c *http.Cookie, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8081"+path, nil)
	req.AddCookie(c)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

// Security gate: EMPTY only for genuinely empty logs; tampered line 1 => FAIL.
func TestSecurity_AuditVerifyStatusEmptyVsTamperedLine1(t *testing.T) {
	pol, _ := policy.LoadDefault("enterprise-general")
	statuses := func(t *testing.T, path string) (string, string) {
		srv, c := secServer(t, path, pol, nil, nil)
		sr := secGet(srv, c, "/admin/api/v1/summary")
		var sum struct {
			Health struct {
				AuditVerifyStatus string `json:"audit_verify_status"`
			} `json:"health"`
		}
		if err := json.Unmarshal(sr.Body.Bytes(), &sum); err != nil {
			t.Fatalf("summary decode: %v %s", err, sr.Body.String())
		}
		ar := secGet(srv, c, "/admin/api/v1/audit?limit=100")
		var aud auditInspectorResponse
		if err := json.Unmarshal(ar.Body.Bytes(), &aud); err != nil {
			t.Fatalf("audit decode: %v %s", err, ar.Body.String())
		}
		return sum.Health.AuditVerifyStatus, aud.AuditVerifyStatus
	}

	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.ndjson")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.ndjson")
	valid := filepath.Join(dir, "valid.ndjson")
	secEmit(t, valid, 3)
	tampered := filepath.Join(dir, "tampered.ndjson")
	secEmit(t, tampered, 3)
	raw, _ := os.ReadFile(tampered)
	lines := strings.SplitN(string(raw), "\n", 2)
	if err := os.WriteFile(tampered, []byte("{tampered-not-json\n"+lines[1]), 0o600); err != nil {
		t.Fatal(err)
	}
	tamperedOnly := filepath.Join(dir, "tampered-only.ndjson")
	if err := os.WriteFile(tamperedOnly, []byte("{tampered-not-json\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, path, want string }{
		{"empty file", empty, "EMPTY"},
		{"missing file", missing, "EMPTY"},
		{"valid chain", valid, "PASS"},
		{"tampered line 1 of 3", tampered, "FAIL"},
		{"tampered single line", tamperedOnly, "FAIL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, a := statuses(t, tc.path)
			if s != tc.want || a != tc.want {
				t.Fatalf("summary=%q audit=%q, want %q", s, a, tc.want)
			}
		})
	}
}

// Security gate: streaming audit inspector returns newest-first bounded items + correct total.
func TestSecurity_AuditInspectorRingNewestFirstBounded(t *testing.T) {
	pol, _ := policy.LoadDefault("enterprise-general")
	path := filepath.Join(t.TempDir(), "audit.ndjson")
	secEmit(t, path, 25)
	srv, c := secServer(t, path, pol, nil, nil)
	rec := secGet(srv, c, "/admin/api/v1/audit?limit=5")
	var aud auditInspectorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &aud); err != nil {
		t.Fatal(err)
	}
	if aud.AuditVerifyStatus != "PASS" || aud.Total != 25 || len(aud.Items) != 5 {
		t.Fatalf("unexpected: status=%s total=%d items=%d", aud.AuditVerifyStatus, aud.Total, len(aud.Items))
	}
	for i, it := range aud.Items {
		if want := int64(25 - i); it.Seq != want {
			t.Fatalf("items[%d].seq=%d want %d", i, it.Seq, want)
		}
	}
	// Oversized line (> 1 MiB) must not OOM or hang; scanner error surfaces as 500 or is skipped safely.
	big := filepath.Join(t.TempDir(), "big.ndjson")
	secEmit(t, big, 2)
	f, _ := os.OpenFile(big, os.O_WRONLY|os.O_APPEND, 0o600)
	_, _ = f.WriteString(strings.Repeat("x", 2*1024*1024) + "\n")
	_ = f.Close()
	srv2, c2 := secServer(t, big, pol, nil, nil)
	r2 := secGet(srv2, c2, "/admin/api/v1/audit?limit=100")
	if r2.Code != http.StatusOK && r2.Code != http.StatusInternalServerError {
		t.Fatalf("unexpected status %d for oversized line", r2.Code)
	}
}

// Security gate: dry-run re-applies GATEWAY_NER_REQUIRED floor after WithPolicy.
func TestSecurity_DryRunReappliesNERRequiredFloor(t *testing.T) {
	tru := true
	hipaa, _ := policy.LoadDefault("hipaa-strict")
	general, _ := policy.LoadDefault("enterprise-general")
	if general.NERRequired || general.Regulated {
		t.Skip("enterprise-general unexpectedly requires NER")
	}
	pipeline := redact.NewPipelineWithPolicy(0, nil, nil, hipaa) // nil NER = sidecar down
	srv, c := secServer(t, filepath.Join(t.TempDir(), "a.ndjson"), hipaa, pipeline, func(cfg *config.Config) {
		cfg.NER.Required = &tru
	})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8081/admin/api/v1/dry-run",
		strings.NewReader(`{"pack":"enterprise-general","input":"Patient Sarah Connor visited the clinic."}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:8081")
	req.Header.Set("X-Gateway-Admin-CSRF", "1")
	req.AddCookie(c)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("dry-run with GATEWAY_NER_REQUIRED=true and NER down must fail closed 503, got %d: %s", rec.Code, rec.Body.String())
	}
}
