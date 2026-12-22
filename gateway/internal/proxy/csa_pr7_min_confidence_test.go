package proxy

import (
	"bytes"
	"encoding/json"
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

// TestCSA_PR7_SidecarMinConfidenceValidation verifies CSA's PR #6 carry-forward polish:
// ner-sidecar echoes its effective min_confidence, and under hipaa-strict (ner_required: true),
// the gateway fails closed (HTTP 503 + FAILED_CLOSED audit + 0 upstream calls) whenever
// min_confidence is missing, <= 0, > 0.40, or invalid.
func TestCSA_PR7_SidecarMinConfidenceValidation(t *testing.T) {
	cases := []struct {
		name            string
		minConf         *float64
		wantStatus      int
		wantUpstreamCnt int32
		wantAuditAction string
	}{
		{
			name:            "valid_0.40_passes",
			minConf:         ptrFloat64(0.40),
			wantStatus:      http.StatusOK,
			wantUpstreamCnt: 1,
			wantAuditAction: "REDACTED_AND_FORWARDED",
		},
		{
			name:            "valid_stricter_0.30_passes",
			minConf:         ptrFloat64(0.30),
			wantStatus:      http.StatusOK,
			wantUpstreamCnt: 1,
			wantAuditAction: "REDACTED_AND_FORWARDED",
		},
		{
			name:            "above_floor_0.41_fails_closed",
			minConf:         ptrFloat64(0.41),
			wantStatus:      http.StatusServiceUnavailable,
			wantUpstreamCnt: 0,
			wantAuditAction: "FAILED_CLOSED",
		},
		{
			name:            "above_floor_0.70_fails_closed",
			minConf:         ptrFloat64(0.70),
			wantStatus:      http.StatusServiceUnavailable,
			wantUpstreamCnt: 0,
			wantAuditAction: "FAILED_CLOSED",
		},
		{
			name:            "zero_fails_closed",
			minConf:         ptrFloat64(0.0),
			wantStatus:      http.StatusServiceUnavailable,
			wantUpstreamCnt: 0,
			wantAuditAction: "FAILED_CLOSED",
		},
		{
			name:            "missing_min_confidence_fails_closed",
			minConf:         nil,
			wantStatus:      http.StatusServiceUnavailable,
			wantUpstreamCnt: 0,
			wantAuditAction: "FAILED_CLOSED",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var upstreamCalls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				upstreamCalls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"chatcmpl-mc","choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
			}))
			defer upstream.Close()

			sock := startCountingMockSidecar(t, func(w http.ResponseWriter, r *http.Request) {
				var req redact.NERBatchRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				results := make([]redact.NERSegmentResult, len(req.Segments))
				for i, seg := range req.Segments {
					var spans []redact.NERSpanWire
					if idx := strings.Index(seg.Text, "Jane Doe"); idx >= 0 {
						spans = append(spans, redact.NERSpanWire{
							Start:      idx,
							End:        idx + len("Jane Doe"),
							EntityType: "PERSON",
							Score:      0.91,
						})
					}
					results[i] = redact.NERSegmentResult{ID: seg.ID, Spans: spans}
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(redact.NERBatchResponse{
					Engine:        config.DefaultNERAllowedEngine,
					ModelSHA256:   config.DefaultNERExpectedModelSHA256,
					MinConfidence: tc.minConf,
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

			body := `{"model":"gpt-4o","messages":[{"role":"user","content":"Patient Jane Doe needs follow-up."}]}`
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer test-token")
			rec := httptest.NewRecorder()
			gw.Handler().ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status=%d want=%d body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if got := upstreamCalls.Load(); got != tc.wantUpstreamCnt {
				t.Fatalf("upstreamCalls=%d want=%d", got, tc.wantUpstreamCnt)
			}
			if !strings.Contains(auditBuf.String(), tc.wantAuditAction) {
				t.Fatalf("expected audit action %q in %s", tc.wantAuditAction, auditBuf.String())
			}
		})
	}
}
