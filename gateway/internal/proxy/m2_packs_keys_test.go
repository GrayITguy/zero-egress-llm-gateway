package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/redact"
)

func TestM2KeyRecordNeverExposesSecretsAndLegacyCompat(t *testing.T) {
	t.Setenv("TEST_KEY_SECRET_ENV", "gw_env_secret_value_999")
	cfg := config.Default()
	cfg.APIKeys = []config.APIKeyConfig{
		{
			KeyID:     "k_legal_1",
			Label:     "Legal Team",
			SecretEnv: "TEST_KEY_SECRET_ENV",
			TenantID:  "acme-legal",
			Packs:     []string{"legal-nda"},
			Mode:      config.KeyModeRedact,
		},
	}
	cfg.TenantAPIKeys = map[string]string{
		"gw_legacy_secret_123": "acme-legacy",
	}

	packReg, err := policy.NewPackRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	defPol, _ := policy.LoadDefault("enterprise-general")
	km, err := NewKeyManager(cfg, defPol, packReg)
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}

	keys := km.ListKeys()
	if len(keys) != 2 {
		t.Fatalf("expected 2 keys (1 structured + 1 legacy), got %d", len(keys))
	}
	rawJSON, _ := json.Marshal(keys)
	if strings.Contains(string(rawJSON), "gw_env_secret_value_999") || strings.Contains(string(rawJSON), "gw_legacy_secret_123") {
		t.Fatalf("raw API key secret leaked into KeyRecord JSON: %s", string(rawJSON))
	}
	expectedLegacyID := config.SynthesizeKeyID("gw_legacy_secret_123")
	if !strings.HasPrefix(expectedLegacyID, "k_") || !strings.Contains(string(rawJSON), expectedLegacyID) {
		t.Fatalf("expected deterministic synthesized legacy key_id %q in %s", expectedLegacyID, string(rawJSON))
	}
}

func TestM2PerKeyModesRedactBlockShadowAuditAndRegulatedGuardrail(t *testing.T) {
	var upstreamCalls atomic.Int32
	var lastUpstreamBody atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		b, _ := io.ReadAll(r.Body)
		lastUpstreamBody.Store(string(b))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","choices":[{"message":{"role":"assistant","content":"echo §P1"}}]}`))
	}))
	defer upstream.Close()

	packReg, err := policy.NewPackRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	defPol, _ := policy.LoadDefault("enterprise-general")

	// 1. Regulated key in shadow-audit MUST be rejected at startup without SHADOW_ACK_UNPROTECTED=true.
	t.Run("regulated_shadow_rejected_at_startup", func(t *testing.T) {
		cfg := config.Default()
		cfg.APIKeys = []config.APIKeyConfig{{
			KeyID:    "k_hipaa_bad",
			Secret:   "secret_hipaa_bad",
			TenantID: "med-a",
			Packs:    []string{"hipaa-phi"},
			Mode:     config.KeyModeShadowAudit,
		}}
		if _, err := NewKeyManager(cfg, defPol, packReg); err == nil {
			t.Fatal("expected regulated hipaa-phi key in shadow-audit to be rejected at startup")
		}
	})

	// 2. Regulated non-downgrade lock rejects audit_required=false.
	t.Run("regulated_audit_required_lock", func(t *testing.T) {
		cfg := config.Default()
		cfg.AuditRequired = false
		cfg.APIKeys = []config.APIKeyConfig{{
			KeyID:    "k_pci_no_audit",
			Secret:   "secret_pci",
			TenantID: "fin-a",
			Packs:    []string{"finserv-pci"},
			Mode:     config.KeyModeRedact,
		}}
		if _, err := NewKeyManager(cfg, defPol, packReg); err == nil {
			t.Fatal("expected regulated finserv-pci key with audit_required=false to fail closed")
		}
	})

	// 3. Live proxy per-key modes: redact, block, shadow-audit (still blocking credentials!), and runtime SetKeyMode lock.
	var auditBuf bytes.Buffer
	al, _ := audit.NewLogger(&auditBuf, nil, true)
	cfg := config.Default()
	cfg.AllowInsecureUpstreams = true
	cfg.OpenAIUpstreamURL = upstream.URL
	cfg.APIKeys = []config.APIKeyConfig{
		{
			KeyID:    "k_redact_fin",
			Secret:   "sec_fin",
			TenantID: "fin",
			Packs:    []string{"finserv-pci"},
			Mode:     config.KeyModeRedact,
		},
		{
			KeyID:    "k_block_legal",
			Secret:   "sec_block",
			TenantID: "legal-b",
			Packs:    []string{"legal-nda"},
			Mode:     config.KeyModeBlock,
		},
		{
			KeyID:    "k_shadow_legal",
			Secret:   "sec_shadow",
			TenantID: "legal-s",
			Packs:    []string{"legal-nda"},
			Mode:     config.KeyModeShadowAudit,
		},
	}

	km, err := NewKeyManager(cfg, defPol, packReg)
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	// Note: finserv-pci has ner_required=true; use an enterprise pipeline for unit test without UDS sidecar on legal keys,
	// and verify runtime SetKeyMode guardrail on the regulated finserv-pci key.
	pipe := redact.NewPipelineWithPolicy(2*time.Second, nil, nil, defPol)
	gw := NewWithAudit(cfg, pipe, nil, metrics.New(), nil, al)
	gw.SetPackRegistry(packReg)
	gw.SetKeyManager(km)

	// Runtime SetKeyMode MUST ALWAYS reject shadow-audit on regulated finserv-pci key (even if SHADOW_ACK_UNPROTECTED=true).
	t.Setenv("SHADOW_ACK_UNPROTECTED", "true")
	if _, err := km.SetKeyMode("k_redact_fin", config.KeyModeShadowAudit); err == nil {
		t.Fatal("expected runtime SetKeyMode to reject shadow-audit on regulated key")
	}
	// Regulated key CAN tighten to block and return to redact.
	if rec, err := km.SetKeyMode("k_redact_fin", config.KeyModeBlock); err != nil || rec.Mode != config.KeyModeBlock {
		t.Fatalf("expected regulated key to allow mode=block, got rec=%+v err=%v", rec, err)
	}

	// Block mode key: email detected -> HTTP 422 + BLOCKED audit + 0 upstream calls!
	upstreamCalls.Store(0)
	auditBuf.Reset()
	reqBlock := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"Contact counsel@firm.com"}]}`))
	reqBlock.Header.Set(HeaderGatewayAPIKey, "sec_block")
	recBlock := httptest.NewRecorder()
	gw.Handler().ServeHTTP(recBlock, reqBlock)
	if recBlock.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 in block mode, got %d (%s)", recBlock.Code, recBlock.Body.String())
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("expected 0 upstream calls in block mode, got %d", upstreamCalls.Load())
	}
	if !strings.Contains(auditBuf.String(), `"action_taken":"BLOCKED"`) {
		t.Fatalf("expected BLOCKED audit record, got: %s", auditBuf.String())
	}

	// Shadow-audit mode key (non-regulated legal-nda): email forwarded unchanged + SHADOW_LOGGED audit!
	upstreamCalls.Store(0)
	auditBuf.Reset()
	reqShadow := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"Contact counsel@firm.com"}]}`))
	reqShadow.Header.Set(HeaderGatewayAPIKey, "sec_shadow")
	recShadow := httptest.NewRecorder()
	gw.Handler().ServeHTTP(recShadow, reqShadow)
	if recShadow.Code != http.StatusOK {
		t.Fatalf("expected 200 in shadow-audit mode, got %d (%s)", recShadow.Code, recShadow.Body.String())
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("expected 1 upstream call in shadow-audit mode, got %d", upstreamCalls.Load())
	}
	if gotUp, _ := lastUpstreamBody.Load().(string); !strings.Contains(gotUp, "counsel@firm.com") {
		t.Fatalf("expected shadow-audit to forward email unchanged upstream, got: %s", gotUp)
	}
	if !strings.Contains(auditBuf.String(), `"action_taken":"SHADOW_LOGGED"`) {
		t.Fatalf("expected SHADOW_LOGGED audit record, got: %s", auditBuf.String())
	}

	// Shadow-audit mode MUST STILL BLOCK hard credentials (AWS_ACCESS_KEY) -> HTTP 422 + 0 upstream calls!
	upstreamCalls.Store(0)
	reqShadowCred := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"Key AKIAIOSFODNN7EXAMPLE"}]}`))
	reqShadowCred.Header.Set(HeaderGatewayAPIKey, "sec_shadow")
	recShadowCred := httptest.NewRecorder()
	gw.Handler().ServeHTTP(recShadowCred, reqShadowCred)
	if recShadowCred.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected shadow-audit to still BLOCK AWS key with 422, got %d", recShadowCred.Code)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("expected 0 upstream calls when credential blocked in shadow-audit, got %d", upstreamCalls.Load())
	}

	// Runtime switch of non-regulated key from shadow-audit -> redact must immediately enforce redaction & rehydration!
	if _, err := km.SetKeyMode("k_shadow_legal", config.KeyModeRedact); err != nil {
		t.Fatalf("SetKeyMode(redact): %v", err)
	}
	upstreamCalls.Store(0)
	reqRedact := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"Contact counsel@firm.com"}]}`))
	reqRedact.Header.Set(HeaderGatewayAPIKey, "sec_shadow")
	recRedact := httptest.NewRecorder()
	gw.Handler().ServeHTTP(recRedact, reqRedact)
	if recRedact.Code != http.StatusOK {
		t.Fatalf("expected 200 in redact mode, got %d", recRedact.Code)
	}
	if gotUp, _ := lastUpstreamBody.Load().(string); strings.Contains(gotUp, "counsel@firm.com") || !strings.Contains(gotUp, "§P1") {
		t.Fatalf("expected redacted §P1 upstream, got: %s", gotUp)
	}
	if !strings.Contains(recRedact.Body.String(), "counsel@firm.com") {
		t.Fatalf("expected rehydrated email in client response, got: %s", recRedact.Body.String())
	}
}
