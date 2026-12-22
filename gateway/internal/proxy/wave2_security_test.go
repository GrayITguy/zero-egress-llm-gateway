package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/redact"
)

// Security gate (HTTP level): prose + "<Patient" / {"resourceType":"x"} must return
// HTTP 503 with zero upstream egress when GATEWAY_NER_REQUIRED=true and the NER sidecar is down.
func TestSecurity_StructuredSuffixSmugglingHTTP503ZeroEgress(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	tru := true
	cfg := config.Default()
	cfg.AllowInsecureUpstreams = true
	cfg.OpenAIUpstreamURL = upstream.URL
	cfg.NER.Required = &tru
	pol, _ := policy.LoadDefault("enterprise-general")
	pipeline := redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, nil, pol) // sidecar down => nil NER
	pipeline.SetNERRequired(cfg.EffectiveNERRequired(pol.NERRequired || pol.Regulated))
	gw := New(cfg, pipeline, nil, metrics.New(), nil)

	for name, content := range map[string]string{
		"xml <Patient suffix":      "Referral note: patient Sarah Connor was seen today. <Patient",
		"json resourceType suffix": "Referral note: patient Sarah Connor was seen today. " + `{"resourceType":"x"}`,
	} {
		t.Run(name, func(t *testing.T) {
			upstreamCalls.Store(0)
			body, _ := json.Marshal(map[string]any{
				"model":    "gpt-4o",
				"messages": []map[string]any{{"role": "user", "content": content}},
			})
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
			rec := httptest.NewRecorder()
			gw.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("expected 503 fail-closed, got %d: %s", rec.Code, rec.Body.String())
			}
			if upstreamCalls.Load() != 0 {
				t.Fatalf("expected 0 upstream egress, got %d", upstreamCalls.Load())
			}
		})
	}
}

// Security gate: Gemini route fails closed (403) when the Gemini host is not
// allowlisted, and Gemini errors are JSON-marshaled with X-Content-Type-Options: nosniff.
func TestSecurity_GeminiHostNotAllowlistedAndNoSniff(t *testing.T) {
	cfg := config.Default()
	cfg.AllowInsecureUpstreams = false
	cfg.AllowedUpstreamHosts = []string{"api.openai.com", "api.anthropic.com"}
	pol, _ := policy.LoadDefault("enterprise-general")
	gw := New(cfg, redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, nil, pol), nil, metrics.New(), nil)

	req := httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini-2.0-flash:generateContent",
		bytes.NewReader([]byte(`{"contents":[{"parts":[{"text":"hello"}]}]}`)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when Gemini host not allowlisted, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected nosniff on Gemini 403")
	}

	bad := httptest.NewRequest(http.MethodPost, "/v1beta/models/..%2Fetc:generateContent", bytes.NewReader([]byte("{}")))
	badRec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(badRec, bad)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid model path, got %d: %s", badRec.Code, badRec.Body.String())
	}
	if badRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected nosniff on Gemini 400")
	}
	var errBody map[string]any
	if err := json.Unmarshal(badRec.Body.Bytes(), &errBody); err != nil {
		t.Fatalf("Gemini error must be valid JSON: %v (%s)", err, badRec.Body.String())
	}
}
