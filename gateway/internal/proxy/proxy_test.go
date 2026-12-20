package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/redact"
	"compliance-gateway/gateway/internal/vault"
)

func TestOpenAIChatNonStreamingPreservesFieldsAndRestores(t *testing.T) {
	var upstreamReceived string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-upstream-token" {
			t.Errorf("missing pass-through Authorization header")
		}
		body, _ := io.ReadAll(r.Body)
		upstreamReceived = string(body)

		var req map[string]any
		_ = json.Unmarshal(body, &req)
		msgs := req["messages"].([]any)
		msg0 := msgs[0].(map[string]any)
		content := msg0["content"].(string)

		if req["response_format"] == nil || req["tools"] == nil || req["metadata"] == nil {
			t.Errorf("provider fields were stripped: %s", upstreamReceived)
		}

		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{
			"id": "chatcmpl-1",
			"choices": []any{
				map[string]any{
					"index": 0,
					"message": map[string]any{
						"role":    "assistant",
						"content": "Echo: " + content,
					},
				},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer upstream.Close()

	var logBuf bytes.Buffer
	cfg := config.Default()
	cfg.OpenAIUpstreamURL = upstream.URL
	cfg.PlaceholderFormat = config.FormatAngle
	reg := metrics.New()
	pipe := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	gw := New(cfg, pipe, nil, reg, logger)

	payload, _ := json.Marshal(map[string]any{
		"model":           "gpt-4o",
		"response_format": map[string]any{"type": "json_object"},
		"tools":           []any{map[string]any{"type": "function", "function": map[string]any{"name": "lookup"}}},
		"metadata":        map[string]any{"trace": "abc"},
		"messages": []any{
			map[string]any{"role": "user", "content": "Contact alice@clinic.org about SSN 123-45-6789 and ICD-10 E11.9"},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer test-upstream-token")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(HeaderRedactedCount) != "2" {
		t.Fatalf("expected X-Gateway-Redacted-Count=2, got %q", rec.Header().Get(HeaderRedactedCount))
	}
	if rec.Header().Get(HeaderLatencyMs) == "" {
		t.Fatalf("expected X-Gateway-Latency-Ms header")
	}

	if strings.Contains(upstreamReceived, "alice@clinic.org") || strings.Contains(upstreamReceived, "123-45-6789") {
		t.Fatalf("PII leaked to upstream: %s", upstreamReceived)
	}
	if !strings.Contains(upstreamReceived, "E11.9") {
		t.Fatalf("ICD-10 code was wrongly stripped: %s", upstreamReceived)
	}

	respStr := rec.Body.String()
	if !strings.Contains(respStr, "alice@clinic.org") || !strings.Contains(respStr, "[REDACTED:SSN]") || !strings.Contains(respStr, "E11.9") {
		t.Fatalf("unexpected client response: %s", respStr)
	}

	logs := logBuf.String()
	for _, forbidden := range []string{"alice@clinic.org", "123-45-6789", "test-upstream-token"} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("sensitive data %q leaked into structured logs: %s", forbidden, logs)
		}
	}
}

func TestAnthropicStreamingSSEPreservesThinkingAndRestoresPartialJSON(t *testing.T) {
	trickyCompany := "Acme \"Alpha\" \\ Labs"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		if req["thinking"] == nil {
			t.Errorf("Anthropic thinking config stripped")
		}
		msgs := req["messages"].([]any)
		content := msgs[0].(map[string]any)["content"].([]any)
		blk0 := content[0].(map[string]any)
		if blk0["cache_control"] == nil {
			t.Errorf("cache_control stripped from Anthropic block")
		}
		text := blk0["text"].(string)
		idx := strings.Index(text, "<P:")
		if idx == -1 {
			t.Errorf("expected <P:xxxx> placeholder in %q", text)
			return
		}
		seenPlaceholder := text[idx : idx+8]

		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)

		jsonArgs := "{\"company\":\"" + seenPlaceholder + "\"}"
		for i := 0; i < len(jsonArgs); i++ {
			ev, _ := json.Marshal(map[string]any{
				"type":  "content_block_delta",
				"index": 0,
				"delta": map[string]any{
					"type":         "input_json_delta",
					"partial_json": jsonArgs[i : i+1],
				},
			})
			_, _ = io.WriteString(w, "event: content_block_delta\ndata: "+string(ev)+"\n\n")
			flusher.Flush()
		}
		_, _ = io.WriteString(w, "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.AnthropicUpstreamURL = upstream.URL
	cfg.TenantDictionaries = map[string]config.TenantDictionary{
		"default": {Literals: []string{trickyCompany}},
	}
	reg := metrics.New()
	pipe := redact.NewPipeline(cfg.RedactionTimeout, cfg.TenantDictionaries, nil)
	gw := New(cfg, pipe, nil, reg, nil)

	payload, _ := json.Marshal(map[string]any{
		"model":    "claude-sonnet-4-6",
		"thinking": map[string]any{"type": "enabled", "budget_tokens": 1024},
		"stream":   true,
		"messages": []any{
			map[string]any{
				"role": "user",
				"content": []any{
					map[string]any{
						"type":          "text",
						"text":          "Lookup " + trickyCompany,
						"cache_control": map[string]any{"type": "ephemeral"},
					},
				},
			},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader(payload))
	req.Header.Set("x-api-key", "sk-ant-test")
	req.Header.Set("anthropic-version", "2023-06-01")
	rec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var reassembled strings.Builder
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &ev); err == nil {
			if ev["type"] == "content_block_delta" {
				if delta, ok := ev["delta"].(map[string]any); ok && delta["type"] == "input_json_delta" {
					if pj, ok := delta["partial_json"].(string); ok {
						reassembled.WriteString(pj)
					}
				}
			}
		}
	}

	var parsed map[string]string
	if err := json.Unmarshal([]byte(reassembled.String()), &parsed); err != nil {
		t.Fatalf("reassembled partial_json is invalid JSON %q: %v", reassembled.String(), err)
	}
	if parsed["company"] != trickyCompany {
		t.Fatalf("unexpected restored company: got %q want %q", parsed["company"], trickyCompany)
	}
}

func TestOpenAIResponsesPassThroughAndSessionMode(t *testing.T) {
	var seenTokens []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		inp := req["input"].(string)
		seenTokens = append(seenTokens, inp)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "resp-1",
			"output": []any{
				map[string]any{
					"type": "message",
					"content": []any{
						map[string]any{"type": "output_text", "text": "Got: " + inp},
					},
				},
			},
		})
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.OpenAIUpstreamURL = upstream.URL
	reg := metrics.New()
	sm := vault.NewSessionManager(cfg.PlaceholderFormat, cfg.SessionTTL, 10, 100, reg.SetActiveSessions)
	defer sm.Shutdown()
	pipe := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
	gw := New(cfg, pipe, sm, reg, nil)

	for i := 0; i < 2; i++ {
		payload, _ := json.Marshal(map[string]any{"model": "gpt-4o", "input": "Email bob@corp.io"})
		req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(payload))
		req.Header.Set(HeaderTenantID, "tenant-x")
		req.Header.Set(HeaderSessionID, "sess-42")
		rec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "bob@corp.io") {
			t.Fatalf("turn %d failed: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if len(seenTokens) != 2 || seenTokens[0] != seenTokens[1] {
		t.Fatalf("expected deterministic placeholder across session turns, got %v", seenTokens)
	}
}

func TestFailClosedReturns503AndZeroUpstreamCalls(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.OpenAIUpstreamURL = upstream.URL
	reg := metrics.New()
	pipe := redact.NewPipeline(20*time.Millisecond, nil, nil)
	gw := New(cfg, pipe, nil, reg, nil)

	cases := []struct {
		name string
		hook func(context.Context) error
	}{
		{"error", func(context.Context) error { return errors.New("boom") }},
		{"panic", func(context.Context) error { panic("kaboom") }},
		{"timeout", func(ctx context.Context) error {
			select {
			case <-time.After(100 * time.Millisecond):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pipe.SetBeforeHook(tc.hook)
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader("{\"messages\":[{\"role\":\"user\",\"content\":\"alice@example.com\"}]}"))
			rec := httptest.NewRecorder()
			gw.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("expected 503, got %d: %s", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "gateway_redaction_unavailable") {
				t.Fatalf("expected fail-closed error body, got %s", rec.Body.String())
			}
		})
	}

	if upstreamCalls.Load() != 0 {
		t.Fatalf("fail-closed violated: upstream received %d calls", upstreamCalls.Load())
	}
}

func TestHealthzAndMetricsEndpoints(t *testing.T) {
	cfg := config.Default()
	reg := metrics.New()
	sm := vault.NewSessionManager(cfg.PlaceholderFormat, cfg.SessionTTL, 10, 100, reg.SetActiveSessions)
	defer sm.Shutdown()
	pipe := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
	gw := New(cfg, pipe, sm, reg, nil)

	hReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hRec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(hRec, hReq)
	if hRec.Code != http.StatusOK || !strings.Contains(hRec.Body.String(), "\"status\":\"ok\"") {
		t.Fatalf("unexpected /healthz: %d %s", hRec.Code, hRec.Body.String())
	}

	mReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mRec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusOK || !strings.Contains(mRec.Body.String(), "gateway_active_sse_streams") {
		t.Fatalf("unexpected /metrics: %d %s", mRec.Code, mRec.Body.String())
	}
}
