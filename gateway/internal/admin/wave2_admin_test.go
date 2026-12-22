package admin

import (
	"bytes"
	"encoding/json"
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

func TestWave2_AdminDryRunAuditInspectorAndKeysBudget(t *testing.T) {
	tmpDir := t.TempDir()
	auditPath := filepath.Join(tmpDir, "audit.ndjson")
	hmacKey := []byte("0123456789abcdef0123456789abcdef")
	adminToken := []byte("admin-token-0123456789abcdef0123456789abcdef")

	auditFile, err := os.OpenFile(auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open audit file: %v", err)
	}
	al, err := audit.NewLogger(auditFile, hmacKey, true)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	// Write 3 signed hash-chained audit entries
	for i, tc := range []struct {
		tenant string
		action string
		byType map[string]int
	}{
		{"clinic-a", audit.ActionRedactedAndForwarded, map[string]int{"MRN": 1, "EMAIL": 1}},
		{"clinic-b", audit.ActionBlocked, map[string]int{"API_SECRET_TOKEN": 1}},
		{"clinic-a", audit.ActionRedactedAndForwarded, map[string]int{"SSN": 1}},
	} {
		if _, err := al.Emit(audit.Entry{
			TenantID:          tc.tenant,
			ActorIDHash:       audit.SHA256Prefixed([]byte("key-" + tc.tenant)),
			RequestID:         "req-" + string(rune('1'+i)),
			UpstreamProvider:  "openai",
			UpstreamModel:     "gpt-4o",
			PolicyID:          "hipaa-strict",
			PolicyVersionHash: audit.SHA256Prefixed([]byte("v1")),
			ActionTaken:       tc.action,
			RedactionSummary:  audit.RedactionSummary{TotalEntitiesDetected: 1, ByType: tc.byType},
			HTTPStatus:        200,
		}); err != nil {
			t.Fatalf("Emit audit[%d]: %v", i, err)
		}
	}
	_ = auditFile.Close()

	cfg := config.Default()
	cfg.AuditLogPath = auditPath
	cfg.AuditRequired = false
	cfg.APIKeys = []config.APIKeyConfig{{
		KeyID:         "k_budgeted",
		Label:         "ehr-triage",
		Secret:        "gw-secret-key-budget-1234567890",
		TenantID:      "clinic-a",
		Mode:          config.KeyModeRedact,
		DailyTokenCap: 10000,
		DailyUSDCap:   5.0,
	}}

	pol, _ := policy.LoadDefault("enterprise-general")
	km, err := proxy.NewKeyManager(cfg, pol, nil)
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	gw := proxy.NewWithAudit(cfg, redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, nil, pol), nil, metrics.New(), nil, al)
	gw.SetKeyManager(km)
	gw.BudgetTracker().RecordUsage("k_budgeted", 250, 150, "gpt-4o")

	srv, err := NewServer(Deps{
		Config:       cfg,
		Gateway:      gw,
		AuditLogger:  al,
		AuditHMACKey: hmacKey,
		AdminToken:   adminToken,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	// Login to get HttpOnly session cookie
	loginBody, _ := json.Marshal(map[string]string{"token": string(adminToken)})
	loginReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8081/admin/api/login", bytes.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("Origin", "http://127.0.0.1:8081")
	loginReq.Header.Set("X-Gateway-Admin-CSRF", "1")
	loginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("expected session cookie")
	}
	sessCookie := cookies[0]

	// 1. POST /admin/api/v1/dry-run without CSRF -> 403
	noCSRF := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8081/admin/api/v1/dry-run", strings.NewReader("{\"input\":\"SSN 123-45-6789\"}"))
	noCSRF.Header.Set("Content-Type", "application/json")
	noCSRF.Header.Set("Origin", "http://127.0.0.1:8081")
	noCSRF.AddCookie(sessCookie)
	noCSRFRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(noCSRFRec, noCSRF)
	if noCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF header, got %d", noCSRFRec.Code)
	}

	// 2. POST /admin/api/v1/dry-run valid redaction + clinical code preservation + zero raw PHI in ephemeral_map
	dryReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8081/admin/api/v1/dry-run",
		strings.NewReader("{\"pack\":\"enterprise-general\",\"input\":\"Patient MRN: 4829104 | Email: alice@example.com | ICD-10 E11.65 | LOINC: 4548-4\"}"))
	dryReq.Header.Set("Content-Type", "application/json")
	dryReq.Header.Set("Origin", "http://127.0.0.1:8081")
	dryReq.Header.Set("X-Gateway-Admin-CSRF", "1")
	dryReq.AddCookie(sessCookie)
	dryRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(dryRec, dryReq)
	if dryRec.Code != http.StatusOK {
		t.Fatalf("dry-run expected 200, got %d: %s", dryRec.Code, dryRec.Body.String())
	}
	if strings.Contains(dryRec.Body.String(), "4829104") || strings.Contains(dryRec.Body.String(), "alice@example.com") {
		t.Fatalf("raw PHI leaked in dry-run response: %s", dryRec.Body.String())
	}
	var dryResp dryRunResponse
	if err := json.Unmarshal(dryRec.Body.Bytes(), &dryResp); err != nil {
		t.Fatalf("decode dry-run response: %v", err)
	}
	if dryResp.Metrics.TotalEntities < 2 || len(dryResp.PreservedClinicalCodes) < 2 {
		t.Fatalf("unexpected dry-run metrics/codes: %+v", dryResp)
	}

	// 3. POST /admin/api/v1/dry-run with BLOCK secret -> blocked=true, secret not echoed
	blkReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8081/admin/api/v1/dry-run",
		strings.NewReader("{\"pack\":\"enterprise-general\",\"input\":\"key sk-proj-abcdefghijklmnopqrstuvwxyz123456\"}"))
	blkReq.Header.Set("Content-Type", "application/json")
	blkReq.Header.Set("Origin", "http://127.0.0.1:8081")
	blkReq.Header.Set("X-Gateway-Admin-CSRF", "1")
	blkReq.AddCookie(sessCookie)
	blkRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(blkRec, blkReq)
	if blkRec.Code != http.StatusOK || strings.Contains(blkRec.Body.String(), "sk-proj-") {
		t.Fatalf("dry-run block response unexpected: %d %s", blkRec.Code, blkRec.Body.String())
	}
	var blkResp dryRunResponse
	_ = json.Unmarshal(blkRec.Body.Bytes(), &blkResp)
	if !blkResp.Blocked || blkResp.BlockedEntity != "API_SECRET_TOKEN" {
		t.Fatalf("expected blocked=true API_SECRET_TOKEN, got %+v", blkResp)
	}

	// 4. GET /admin/api/v1/audit?limit=100&action=REDACT&tenant=clinic-a
	audReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8081/admin/api/v1/audit?limit=100&action=REDACT&tenant=clinic-a", nil)
	audReq.AddCookie(sessCookie)
	audRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(audRec, audReq)
	if audRec.Code != http.StatusOK {
		t.Fatalf("audit inspector expected 200, got %d: %s", audRec.Code, audRec.Body.String())
	}
	var audResp auditInspectorResponse
	if err := json.Unmarshal(audRec.Body.Bytes(), &audResp); err != nil {
		t.Fatalf("decode audit response: %v", err)
	}
	if audResp.AuditVerifyStatus != "PASS" || audResp.AuditChainHead == "" || audResp.Total != 2 || len(audResp.Items) != 2 {
		t.Fatalf("unexpected audit inspector response: %+v", audResp)
	}
	if audResp.Items[0].HMACStatus != "VERIFIED" || audResp.Items[0].KeyLabel != "ehr-triage" {
		t.Fatalf("unexpected audit item metadata: %+v", audResp.Items[0])
	}

	// 5. GET /admin/api/v1/keys surfaces budget snapshot
	keysReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8081/admin/api/v1/keys", nil)
	keysReq.AddCookie(sessCookie)
	keysRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(keysRec, keysReq)
	if keysRec.Code != http.StatusOK {
		t.Fatalf("keys expected 200, got %d", keysRec.Code)
	}
	if !strings.Contains(keysRec.Body.String(), "\"daily_tokens_used\":400") || !strings.Contains(keysRec.Body.String(), "\"daily_token_cap\":10000") {
		t.Fatalf("expected budget snapshot on /admin/api/v1/keys, got %s", keysRec.Body.String())
	}
}
