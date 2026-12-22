package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/redact"
	"compliance-gateway/gateway/internal/siem"
)

func TestWave2_PerKeyBudgetCaps429AndUTCRollover(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"id\":\"chatcmpl-1\",\"usage\":{\"prompt_tokens\":300,\"completion_tokens\":300},\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"ok\"}}]}"))
	}))
	defer upstream.Close()

	var siemCount atomic.Int32
	siemSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		siemCount.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer siemSrv.Close()

	cfg := config.Default()
	cfg.AllowInsecureUpstreams = true
	cfg.OpenAIUpstreamURL = upstream.URL
	cfg.AuditRequired = false
	cfg.APIKeys = []config.APIKeyConfig{{
		KeyID:           "k_capped",
		Label:           "capped-key",
		Secret:          "gw-secret-capped-1234567890",
		TenantID:        "clinic-budget",
		Mode:            config.KeyModeRedact,
		DailyTokenCap:   500,
		MonthlyTokenCap: 1000,
	}}

	pol, _ := policy.LoadDefault("enterprise-general")
	km, err := NewKeyManager(cfg, pol, nil)
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	gw := New(cfg, redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, nil, pol), nil, metrics.New(), nil)
	gw.SetKeyManager(km)

	alerter, err := siem.New(config.SIEMConfig{
		Enabled: true, WebhookURL: siemSrv.URL, Format: "generic", AllowInsecureLoopback: true,
	})
	if err != nil {
		t.Fatalf("siem.New: %v", err)
	}
	gw.SetSIEMAlerter(alerter)

	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	gw.BudgetTracker().SetClock(func() time.Time { return now })

	sendReq := func() *httptest.ResponseRecorder {
		body := []byte("{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"Hello\"}]}")
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
		req.Header.Set(HeaderGatewayAPIKey, "gw-secret-capped-1234567890")
		rec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Request 1 succeeds and records 600 tokens (> 500 daily cap)
	r1 := sendReq()
	if r1.Code != http.StatusOK {
		t.Fatalf("request 1 expected 200, got %d: %s", r1.Code, r1.Body.String())
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("expected 1 upstream call, got %d", upstreamCalls.Load())
	}

	// Request 2 MUST return 429 budget_exceeded with 0 additional upstream calls
	r2 := sendReq()
	if r2.Code != http.StatusTooManyRequests {
		t.Fatalf("request 2 expected 429, got %d: %s", r2.Code, r2.Body.String())
	}
	if !strings.Contains(r2.Body.String(), "budget_exceeded") {
		t.Fatalf("expected budget_exceeded error type, got %s", r2.Body.String())
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("expected 0 upstream calls on 429, got %d total", upstreamCalls.Load())
	}

	// Verify KeyManager.ListKeys exposes budget snapshot
	listed := km.ListKeys()
	if len(listed) != 1 || listed[0].Budget == nil || !listed[0].Budget.Exceeded || listed[0].Budget.DailyTokensUsed != 600 {
		t.Fatalf("unexpected ListKeys budget snapshot: %+v", listed)
	}

	// Advance clock to next UTC day -> daily resets to 0, monthly stays at 600 (< 1000) -> request 3 succeeds!
	now = now.Add(24 * time.Hour)
	r3 := sendReq()
	if r3.Code != http.StatusOK {
		t.Fatalf("request 3 after UTC day rollover expected 200, got %d: %s", r3.Code, r3.Body.String())
	}
	// Now monthly is 1200 (> 1000 monthly cap) -> request 4 returns 429!
	r4 := sendReq()
	if r4.Code != http.StatusTooManyRequests {
		t.Fatalf("request 4 exceeding monthly cap expected 429, got %d", r4.Code)
	}

	// Advance clock to next UTC month -> monthly resets -> request 5 succeeds!
	now = time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	r5 := sendReq()
	if r5.Code != http.StatusOK {
		t.Fatalf("request 5 after UTC month rollover expected 200, got %d", r5.Code)
	}

	alerter.Close()
	if siemCount.Load() < 2 {
		t.Fatalf("expected >= 2 SIEM budget_exceeded alerts, got %d", siemCount.Load())
	}
}

func TestWave2_GeminiNonStreamingAnd1ByteSplitSSE(t *testing.T) {
	var gotAPIKey string
	var gotPath string
	var gotQuery string
	var capturedBody string
	var upstreamCalls atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		gotAPIKey = r.Header.Get("x-goog-api-key")
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		b, _ := io.ReadAll(r.Body)
		capturedBody = string(b)

		// Extract first placeholder §P1 to echo back in Gemini response
		ph := "§P1"
		if strings.HasSuffix(r.URL.Path, ":streamGenerateContent") {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			// Split "Contact " + "§P1" + " today" into 1-byte chunks!
			msg := "Contact " + ph + " today"
			for _, r := range msg {
				ch := string(r)
				chunk := map[string]any{
					"candidates": []any{
						map[string]any{
							"content": map[string]any{
								"role":  "model",
								"parts": []any{map[string]any{"text": ch}},
							},
						},
					},
				}
				cb, _ := json.Marshal(chunk)
				_, _ = fmt.Fprintf(w, "data: %s\n\n", cb)
				if fl != nil {
					fl.Flush()
				}
			}
			// Final chunk with finishReason
			fin := "{\"candidates\":[{\"finishReason\":\"STOP\",\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"!\"}]}}]}"
			_, _ = fmt.Fprintf(w, "data: %s\n\n", fin)
			if fl != nil {
				fl.Flush()
			}
			return
		}

		w.Header().Set("Content-Type", "application/json")
		resp := fmt.Sprintf("{\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Confirmed email %s\"},{\"functionCall\":{\"name\":\"notify\",\"args\":{\"recipient\":\"%s\"}}}]}}],\"usageMetadata\":{\"promptTokenCount\":42,\"candidatesTokenCount\":17}}", ph, ph)
		_, _ = w.Write([]byte(resp))
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.AllowInsecureUpstreams = true
	cfg.GeminiUpstreamURL = upstream.URL
	cfg.AuditRequired = false
	pol, _ := policy.LoadDefault("enterprise-general")
	gw := New(cfg, redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, nil, pol), nil, metrics.New(), nil)

	// 1. Path traversal / invalid action -> 400 + 0 upstream calls
	badReq := httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini..bad:generateContent", bytes.NewReader([]byte("{}")))
	badRec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest || upstreamCalls.Load() != 0 {
		t.Fatalf("expected 400 + 0 upstream calls for bad model, got %d / %d", badRec.Code, upstreamCalls.Load())
	}

	// 2. Non-streaming :generateContent
	gemPayload := "{\"systemInstruction\":{\"parts\":[{\"text\":\"Assist clinic staff\"}]},\"contents\":[{\"role\":\"user\",\"parts\":[{\"text\":\"Reach alice@example.com about SSN 123-45-6789\"}]}]}"
	req := httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini-2.0-flash:generateContent", bytes.NewReader([]byte(gemPayload)))
	req.Header.Set("x-goog-api-key", "goog-test-key-xyz")
	rec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Gemini generateContent expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if gotAPIKey != "goog-test-key-xyz" || gotPath != "/v1beta/models/gemini-2.0-flash:generateContent" {
		t.Fatalf("unexpected upstream headers/path: key=%q path=%q", gotAPIKey, gotPath)
	}
	if strings.Contains(capturedBody, "alice@example.com") || strings.Contains(capturedBody, "123-45-6789") {
		t.Fatalf("PHI leaked to Gemini upstream: %s", capturedBody)
	}
	if !strings.Contains(rec.Body.String(), "Confirmed email alice@example.com") || !strings.Contains(rec.Body.String(), "\"recipient\":\"alice@example.com\"") {
		t.Fatalf("Gemini response re-hydration failed: %s", rec.Body.String())
	}

	// Verify telemetry recorded provider="google", model="gemini-2.0-flash", and real usageMetadata tokens
	usage := gw.Telemetry().Usage("24h")
	foundGoogle := false
	for _, row := range usage.ByModel {
		if row.Provider == "google" && row.Model == "gemini-2.0-flash" && row.PromptTokens >= 42 && row.CompletionTokens >= 17 {
			foundGoogle = true
		}
	}
	if !foundGoogle {
		t.Fatalf("expected Gemini telemetry recorded (provider=google, prompt>=42, completion>=17), got %+v", usage.ByModel)
	}

	// 3. Streaming :streamGenerateContent?alt=sse with 1-byte split placeholder!
	sReq := httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini-2.0-flash:streamGenerateContent?alt=sse", bytes.NewReader([]byte(gemPayload)))
	sReq.Header.Set("x-goog-api-key", "goog-test-key-xyz")
	sRec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(sRec, sReq)

	if sRec.Code != http.StatusOK {
		t.Fatalf("Gemini streamGenerateContent expected 200, got %d: %s", sRec.Code, sRec.Body.String())
	}
	if gotQuery != "alt=sse" {
		t.Fatalf("expected upstream query alt=sse, got %q", gotQuery)
	}
	// Reassemble streamed text across all SSE data: events
	var assembled strings.Builder
	for _, line := range strings.Split(sRec.Body.String(), "\n") {
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var chunk struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &chunk); err == nil {
			for _, c := range chunk.Candidates {
				for _, p := range c.Content.Parts {
					assembled.WriteString(p.Text)
				}
			}
		}
	}
	if assembled.String() != "Contact alice@example.com today!" {
		t.Fatalf("Gemini 1-byte-split SSE re-hydration mismatch: got %q", assembled.String())
	}
}
