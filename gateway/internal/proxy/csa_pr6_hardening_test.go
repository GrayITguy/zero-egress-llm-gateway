package proxy

import (
	"bytes"
	"encoding/json"
	"log/slog"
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

// TestCarryForward1_ExactEngineAndPinnedModelSHA256 verifies CSA Carry-Forward #1:
// under hipaa-strict (ner_required: true), loose "onnx-*" prefixes and missing or
// mismatched model_sha256 digests MUST fail closed (HTTP 503 + FAILED_CLOSED audit + 0 upstream calls).
func TestCarryForward1_ExactEngineAndPinnedModelSHA256(t *testing.T) {
	goodSHA := config.DefaultNERExpectedModelSHA256
	wrongSHA := strings.Repeat("a", 64)

	cases := []struct {
		name           string
		engine         string
		modelSHA       string
		wantStatus     int
		wantUpstream   int32
		wantFailClosed bool
	}{
		{
			name:           "loose onnx-* prefix rejected even with valid sha256",
			engine:         "onnx-deberta-v3-int8",
			modelSHA:       goodSHA,
			wantStatus:     http.StatusServiceUnavailable,
			wantUpstream:   0,
			wantFailClosed: true,
		},
		{
			name:           "exact engine rejected when model_sha256 missing",
			engine:         config.DefaultNERAllowedEngine,
			modelSHA:       "",
			wantStatus:     http.StatusServiceUnavailable,
			wantUpstream:   0,
			wantFailClosed: true,
		},
		{
			name:           "exact engine rejected when model_sha256 mismatched",
			engine:         config.DefaultNERAllowedEngine,
			modelSHA:       wrongSHA,
			wantStatus:     http.StatusServiceUnavailable,
			wantUpstream:   0,
			wantFailClosed: true,
		},
		{
			name:           "exact engine + pinned model_sha256 accepted",
			engine:         config.DefaultNERAllowedEngine,
			modelSHA:       goodSHA,
			wantStatus:     http.StatusOK,
			wantUpstream:   1,
			wantFailClosed: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var upstreamCalls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				upstreamCalls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"chatcmpl-cf1","choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
			}))
			defer upstream.Close()

			sock := startCountingMockSidecar(t, func(w http.ResponseWriter, r *http.Request) {
				var req redact.NERBatchRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				results := make([]redact.NERSegmentResult, len(req.Segments))
				for i, seg := range req.Segments {
					results[i] = redact.NERSegmentResult{ID: seg.ID, Spans: []redact.NERSpanWire{}}
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(redact.NERBatchResponse{
					Engine:        tc.engine,
					ModelSHA256:   tc.modelSHA,
					MinConfidence: ptrFloat64(config.DefaultNERMinConfidence),
					Results:       results,
				})
			})

			cfg := config.Default()
			cfg.AllowInsecureUpstreams = true
			cfg.OpenAIUpstreamURL = upstream.URL
			cfg.PolicyProfile = "hipaa-strict"
			cfg.NER.Enabled = true
			cfg.NER.SocketPath = sock
			cfg.NER.Timeout = 150 * time.Millisecond
			cfg.NER.MinConfidence = 0.40

			nerClient, err := redact.NewUDSNERClient(cfg.NER)
			if err != nil {
				t.Fatalf("NewUDSNERClient: %v", err)
			}
			pol, err := policy.LoadDefault("hipaa-strict")
			if err != nil {
				t.Fatalf("LoadDefault: %v", err)
			}
			pipe := redact.NewPipelineWithPolicy(cfg.RedactionTimeout, cfg.TenantDictionaries, nerClient, pol)

			var auditBuf bytes.Buffer
			auditLog, err := audit.NewLogger(&auditBuf, nil, true)
			if err != nil {
				t.Fatalf("audit.NewLogger: %v", err)
			}

			gw := NewWithAudit(cfg, pipe, nil, metrics.New(), nil, auditLog)
			body := `{"model":"gpt-4o","messages":[{"role":"user","content":"Patient Jane Doe visited Mercy Hospital."}]}`
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			gw.Handler().ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status=%d want=%d body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if upstreamCalls.Load() != tc.wantUpstream {
				t.Fatalf("upstreamCalls=%d want=%d", upstreamCalls.Load(), tc.wantUpstream)
			}
			if tc.wantFailClosed {
				if !strings.Contains(auditBuf.String(), `"action_taken":"FAILED_CLOSED"`) {
					t.Fatalf("expected FAILED_CLOSED in audit log, got: %s", auditBuf.String())
				}
			}
		})
	}
}

// TestCarryForward2_EnterpriseGeneralMalformedDropLogsWarningAndMetric verifies CSA Carry-Forward #2:
// when non-regulated enterprise-general drops a malformed NER response, it emits a structured
// warning log (with zero PII) AND increments gateway_ner_degraded_total{reason="malformed_response"}.
func TestCarryForward2_EnterpriseGeneralMalformedDropLogsWarningAndMetric(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-cf2","choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer upstream.Close()

	sock := startCountingMockSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{not-valid-json"))
	})

	cfg := config.Default()
	cfg.AllowInsecureUpstreams = true
	cfg.OpenAIUpstreamURL = upstream.URL
	cfg.PolicyProfile = "enterprise-general"
	cfg.NER.Enabled = true
	cfg.NER.SocketPath = sock
	cfg.NER.Timeout = 150 * time.Millisecond

	nerClient, err := redact.NewUDSNERClient(cfg.NER)
	if err != nil {
		t.Fatalf("NewUDSNERClient: %v", err)
	}
	pol, err := policy.LoadDefault("enterprise-general")
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	pipe := redact.NewPipelineWithPolicy(cfg.RedactionTimeout, cfg.TenantDictionaries, nerClient, pol)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	reg := metrics.New()

	gw := New(cfg, pipe, nil, reg, logger)
	secretName := "XylophoneUniquePatientName"
	body := `{"model":"gpt-4o","messages":[{"role":"user","content":"Patient ` + secretName + ` SSN 123-45-6789."}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 degraded passthrough for enterprise-general, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify structured warning log with zero PII
	logs := logBuf.String()
	if !strings.Contains(logs, "ner_response_dropped") || !strings.Contains(logs, "malformed_response") {
		t.Fatalf("expected structured ner_response_dropped warning with reason=malformed_response, got: %s", logs)
	}
	if strings.Contains(logs, secretName) || strings.Contains(logs, "123-45-6789") {
		t.Fatalf("PII leaked into warning log: %s", logs)
	}

	// Verify Prometheus counter gateway_ner_degraded_total{reason="malformed_response"} 1
	mRec := httptest.NewRecorder()
	reg.Handler().ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	mBody := mRec.Body.String()
	if !strings.Contains(mBody, `gateway_ner_degraded_total{reason="malformed_response"} 1`) {
		t.Fatalf("expected gateway_ner_degraded_total{reason=\"malformed_response\"} 1 in metrics, got:\n%s", mBody)
	}
}
