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

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/redact"
)

func TestWave2_JSONWalk_KeysDoubleEncodedArgsMetadataAndTrustBoundary(t *testing.T) {
	var upstreamCalls atomic.Int32
	var capturedBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		b, _ := io.ReadAll(r.Body)
		capturedBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"id\":\"chatcmpl-1\",\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"ok\"}}]}"))
	}))
	defer upstream.Close()

	var nerSeen []string
	sock := startCountingMockSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		var req redact.NERBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		results := make([]redact.NERSegmentResult, len(req.Segments))
		for i, seg := range req.Segments {
			nerSeen = append(nerSeen, seg.Text)
			spans := []redact.NERSpanWire{}
			if idx := strings.Index(seg.Text, "Clara Barton"); idx >= 0 {
				spans = append(spans, redact.NERSpanWire{Start: idx, End: idx + len("Clara Barton"), EntityType: "PERSON", Score: 0.95})
			}
			results[i] = redact.NERSegmentResult{ID: seg.ID, Spans: spans}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(redact.NERBatchResponse{
			Engine:        config.DefaultNERAllowedEngine,
			ModelSHA256:   config.DefaultNERExpectedModelSHA256,
			MinConfidence: ptrFloat64(config.DefaultNERMinConfidence),
			Results:       results,
		})
	})

	cfg := config.Default()
	cfg.AllowInsecureUpstreams = true
	cfg.OpenAIUpstreamURL = upstream.URL
	cfg.NER.Enabled = true
	cfg.NER.SocketPath = sock
	cfg.NER.StaticSystemPrefixes = []string{"STATIC_SYS_PREFIX: "}
	nerClient, err := redact.NewUDSNERClient(cfg.NER)
	if err != nil {
		t.Fatalf("NewUDSNERClient: %v", err)
	}
	pol, _ := policy.LoadDefault("hipaa-strict")
	gw := New(cfg, redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, nerClient, pol), nil, metrics.New(), nil)

	payload := map[string]any{
		"model": "gpt-4o",
		"user":  "user-alice@example.com",
		"metadata": map[string]any{
			"123-45-6789": "owner bob@example.com",
		},
		"messages": []any{
			map[string]any{
				"role": "user",
				"content": []any{
					map[string]any{
						"type": "text",
						"role": "system",
						"text": "STATIC_SYS_PREFIX: Patient Clara Barton needs help.",
					},
				},
			},
			map[string]any{
				"role": "assistant",
				"tool_calls": []any{
					map[string]any{
						"id":   "call_123-45-6789",
						"type": "function",
						"function": map[string]any{
							"name":      "lookup_patient",
							"arguments": "{\"123-45-6789\":\"Clara Barton\",\"email\":\"clara@example.com\"}",
						},
					},
				},
			},
		},
	}

	raw, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("expected 1 upstream call, got %d", upstreamCalls.Load())
	}

	for _, leaked := range []string{"123-45-6789", "alice@example.com", "bob@example.com", "clara@example.com", "Clara Barton"} {
		if strings.Contains(capturedBody, leaked) {
			t.Fatalf("PHI leaked to upstream (%q): %s", leaked, capturedBody)
		}
	}

	var up map[string]any
	if err := json.Unmarshal([]byte(capturedBody), &up); err != nil {
		t.Fatalf("upstream body not valid JSON: %v", err)
	}
	if userStr, _ := up["user"].(string); !strings.Contains(userStr, "[[PII:EMAIL_REDACTED]]") {
		t.Fatalf("user metadata must be irreversible, got %q", userStr)
	}

	msgs := up["messages"].([]any)
	asst := msgs[1].(map[string]any)
	tcs := asst["tool_calls"].([]any)
	fn := tcs[0].(map[string]any)["function"].(map[string]any)
	argsStr := fn["arguments"].(string)
	var parsedArgs map[string]any
	if err := json.Unmarshal([]byte(argsStr), &parsedArgs); err != nil {
		t.Fatalf("redacted tool_calls.function.arguments is not valid JSON: %v (raw=%q)", err, argsStr)
	}
	if _, hasSSNKey := parsedArgs["123-45-6789"]; hasSSNKey {
		t.Fatalf("SSN key inside double-encoded arguments was not redacted: %q", argsStr)
	}
	if _, hasRedactedKey := parsedArgs["[[PII:SSN_REDACTED]]"]; !hasRedactedKey {
		t.Fatalf("expected redacted SSN key inside double-encoded arguments: %q", argsStr)
	}

	foundNested := false
	for _, s := range nerSeen {
		if strings.Contains(s, "Clara Barton") {
			foundNested = true
			break
		}
	}
	if !foundNested {
		t.Fatalf("nested role:system inside user content was wrongly skipped for NER! nerSeen=%#v", nerSeen)
	}
}

func TestWave2_FailClosedLimitsHTTP503ZeroEgress(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.AllowInsecureUpstreams = true
	cfg.OpenAIUpstreamURL = upstream.URL
	pol, _ := policy.LoadDefault("enterprise-general")
	gw := New(cfg, redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, nil, pol), nil, metrics.New(), nil)

	cases := []struct {
		name    string
		content string
	}{
		{
			name:    "payload > 256 KiB",
			content: strings.Repeat("hello world ", 24000),
		},
		{
			name:    "unspaced token >= 1200 chars",
			content: "check " + strings.Repeat("Z", redact.MaxUnspacedTokenChars),
		},
		{
			name:    "estimated NER chunks > 96",
			content: strings.Repeat("w ", 20300),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upstreamCalls.Store(0)
			body, _ := json.Marshal(map[string]any{
				"model":    "gpt-4o",
				"messages": []map[string]any{{"role": "user", "content": tc.content}},
			})
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
			rec := httptest.NewRecorder()
			gw.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("expected 503 fail-closed, got %d: %s", rec.Code, rec.Body.String())
			}
			if upstreamCalls.Load() != 0 {
				t.Fatalf("expected 0 upstream egress on fail-closed limit, got %d", upstreamCalls.Load())
			}
		})
	}
}
