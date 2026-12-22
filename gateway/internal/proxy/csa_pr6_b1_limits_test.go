package proxy

import (
	"bytes"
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

// CSA B1: HTTP 413 / 422 from the sidecar are hard NER failures; under
// hipaa-strict the gateway fails closed (503 + FAILED_CLOSED audit + 0 upstream).
func TestCSAB1Sidecar413And422FailClosedUnderHIPAAStrict(t *testing.T) {
	for _, status := range []int{http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var upstreamCalls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				upstreamCalls.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer upstream.Close()

			sock := startCountingMockSidecar(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":"segment_too_large"}`))
			})

			cfg := config.Default()
			cfg.AllowInsecureUpstreams = true
			cfg.OpenAIUpstreamURL = upstream.URL
			cfg.PolicyProfile = "hipaa-strict"
			cfg.NER.Enabled = true
			cfg.NER.SocketPath = sock
			cfg.NER.Timeout = 500 * time.Millisecond

			client, err := redact.NewUDSNERClient(cfg.NER)
			if err != nil {
				t.Fatal(err)
			}
			pol, err := policy.LoadDefault("hipaa-strict")
			if err != nil {
				t.Fatal(err)
			}
			var auditBuf bytes.Buffer
			al, err := audit.NewLogger(&auditBuf, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			gw := NewWithAudit(cfg, redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, client, pol), nil, metrics.New(), nil, al)
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"Patient Jane Doe visited Mercy Hospital."}]}`))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			gw.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status=%d want 503 body=%s", rec.Code, rec.Body.String())
			}
			if upstreamCalls.Load() != 0 {
				t.Fatalf("upstream calls=%d want 0", upstreamCalls.Load())
			}
			if !strings.Contains(auditBuf.String(), `"action_taken":"FAILED_CLOSED"`) {
				t.Fatalf("expected FAILED_CLOSED audit, got %s", auditBuf.String())
			}
		})
	}
}
