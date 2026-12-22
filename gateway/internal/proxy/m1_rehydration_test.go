package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"compliance-gateway/gateway/internal/sse"
	"compliance-gateway/gateway/internal/vault"
)

func TestM1UnknownSSEProviderFailsClosed(t *testing.T) {
	sr := sse.NewStreamReInjector(config.FormatSectionSeq, func(string) ([]byte, bool) { return nil, false })
	_, _, err := rewriteSSEData(Provider("unknown_vendor"), "{\"delta\":\"hello\"}", sr)
	if !errors.Is(err, ErrUnsupportedSSEProvider) {
		t.Fatalf("expected ErrUnsupportedSSEProvider on unknown provider, got: %v", err)
	}
}

func TestM1OneByteSSEChunkSplitsAndToolArgsAcrossProviders(t *testing.T) {
	v, err := vault.NewPerRequestVault(context.Background(), config.FormatSectionSeq, 64, 4096, 60*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	specialVal := "quote\"slash\\line\n日本語"
	var p1, p12 string
	for i := 1; i <= 12; i++ {
		val := fmt.Sprintf("val-%d@example.com", i)
		if i == 1 {
			val = specialVal
		}
		tok, err := v.Put("EMAIL", []byte(val))
		if err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			p1 = tok
		}
		if i == 12 {
			p12 = tok
		}
	}
	if p1 != "§P1" || p12 != "§P12" {
		t.Fatalf("expected §P1 and §P12, got %q and %q", p1, p12)
	}

	contentStream := "Hi §P12 and literal §~P1 end §P1"
	toolStream := "{\"note\":\"§P1\",\"email\":\"§P12\"}"

	// Also verify raw 1-byte UTF-8 splits (splitting 0xC2 / 0xA7 of §) directly on sse.NewReInjector.
	ri := sse.NewReInjector(config.FormatSectionSeq, v.Lookup, false)
	var rawOneByte strings.Builder
	for i := 0; i < len(contentStream); i++ {
		rawOneByte.WriteString(ri.Feed(contentStream[i : i+1]))
	}
	rawOneByte.WriteString(ri.Flush())
	if rawOneByte.String() != "Hi val-12@example.com and literal §P1 end "+specialVal {
		t.Fatalf("raw 1-byte ReInjector mismatch: got %q", rawOneByte.String())
	}

	var sseBody strings.Builder
	for _, r := range contentStream {
		ev, _ := json.Marshal(map[string]any{
			"id": "chatcmpl-1",
			"choices": []map[string]any{{
				"index": 0,
				"delta": map[string]any{"content": string(r)},
			}},
		})
		sseBody.WriteString("data: " + string(ev) + "\n\n")
	}
	for _, r := range toolStream {
		ev, _ := json.Marshal(map[string]any{
			"id": "chatcmpl-1",
			"choices": []map[string]any{{
				"index": 0,
				"delta": map[string]any{
					"tool_calls": []map[string]any{{
						"index": 0,
						"function": map[string]any{
							"arguments": string(r),
						},
					}},
				},
			}},
		})
		sseBody.WriteString("data: " + string(ev) + "\n\n")
	}
	sseBody.WriteString("data: [DONE]\n\n")

	rec := httptest.NewRecorder()
	n, err := streamSSE(context.Background(), ProviderOpenAIChat, strings.NewReader(sseBody.String()), rec, v, 1<<20)
	if err != nil {
		t.Fatalf("streamSSE: %v", err)
	}
	if n != 4 {
		t.Fatalf("expected 4 rehydrated placeholders, got %d", n)
	}

	var gotContent, gotToolArgs strings.Builder
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		payload := strings.TrimPrefix(line, "data: ")
		if payload == "[DONE]" {
			continue
		}
		var chunk map[string]any
		if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
			t.Fatalf("invalid emitted SSE JSON %q: %v", payload, err)
		}
		choices, _ := chunk["choices"].([]any)
		for _, rawC := range choices {
			c, _ := rawC.(map[string]any)
			delta, _ := c["delta"].(map[string]any)
			if s, ok := delta["content"].(string); ok {
				gotContent.WriteString(s)
			}
			if tcs, ok := delta["tool_calls"].([]any); ok {
				for _, rawTC := range tcs {
					tc, _ := rawTC.(map[string]any)
					fn, _ := tc["function"].(map[string]any)
					if a, ok := fn["arguments"].(string); ok {
						gotToolArgs.WriteString(a)
					}
				}
			}
		}
	}

	wantContent := "Hi val-12@example.com and literal §P1 end " + specialVal
	if gotContent.String() != wantContent {
		t.Fatalf("content mismatch:\n got: %q\nwant: %q", gotContent.String(), wantContent)
	}
	var parsedArgs map[string]string
	if err := json.Unmarshal([]byte(gotToolArgs.String()), &parsedArgs); err != nil {
		t.Fatalf("tool arguments not valid JSON (%q): %v", gotToolArgs.String(), err)
	}
	if parsedArgs["note"] != specialVal || parsedArgs["email"] != "val-12@example.com" {
		t.Fatalf("unexpected parsed tool args: %+v", parsedArgs)
	}
}

func TestM1ProxyEntryCapAndByteCapFailClosedWithZeroUpstreamCalls(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	t.Run("entry_cap", func(t *testing.T) {
		var auditBuf bytes.Buffer
		al, _ := audit.NewLogger(&auditBuf, nil, true)
		cfg := config.Default()
		cfg.AllowInsecureUpstreams = true
		cfg.OpenAIUpstreamURL = upstream.URL
		cfg.Vault.MaxPerRequestEntries = 3
		pol, _ := policy.LoadDefault("enterprise-general")
		pipe := redact.NewPipelineWithPolicy(2*time.Second, nil, nil, pol)
		gw := NewWithAudit(cfg, pipe, nil, metrics.New(), nil, al)

		body := "{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"a@x.co b@x.co c@x.co d@x.co\"}]}"
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
		rec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 on entry cap overflow, got %d (%s)", rec.Code, rec.Body.String())
		}
		if upstreamCalls.Load() != 0 {
			t.Fatalf("expected 0 upstream calls, got %d", upstreamCalls.Load())
		}
		if !strings.Contains(auditBuf.String(), "\"action_taken\":\"FAILED_CLOSED\"") {
			t.Fatalf("expected FAILED_CLOSED audit entry, got: %s", auditBuf.String())
		}
		if gw.VaultLimiter().ActiveVaults() != 0 || gw.VaultLimiter().ActiveBytes() != 0 {
			t.Fatalf("vault limiter leaked after fail-closed: vaults=%d bytes=%d", gw.VaultLimiter().ActiveVaults(), gw.VaultLimiter().ActiveBytes())
		}
	})

	t.Run("byte_cap", func(t *testing.T) {
		var auditBuf bytes.Buffer
		al, _ := audit.NewLogger(&auditBuf, nil, true)
		cfg := config.Default()
		cfg.AllowInsecureUpstreams = true
		cfg.OpenAIUpstreamURL = upstream.URL
		cfg.Vault.MaxPerRequestBytes = 20
		pol, _ := policy.LoadDefault("enterprise-general")
		pipe := redact.NewPipelineWithPolicy(2*time.Second, nil, nil, pol)
		gw := NewWithAudit(cfg, pipe, nil, metrics.New(), nil, al)

		body := "{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"very-long-patient-email-address@example.com\"}]}"
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
		rec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 on byte cap overflow, got %d", rec.Code)
		}
		if upstreamCalls.Load() != 0 {
			t.Fatalf("expected 0 upstream calls, got %d", upstreamCalls.Load())
		}
		if !strings.Contains(auditBuf.String(), "\"action_taken\":\"FAILED_CLOSED\"") {
			t.Fatalf("expected FAILED_CLOSED audit entry, got: %s", auditBuf.String())
		}
		if gw.VaultLimiter().ActiveVaults() != 0 || gw.VaultLimiter().ActiveBytes() != 0 {
			t.Fatalf("vault limiter leaked after byte cap fail-closed")
		}
	})

	t.Run("global_inflight_cap", func(t *testing.T) {
		var auditBuf bytes.Buffer
		al, _ := audit.NewLogger(&auditBuf, nil, true)
		cfg := config.Default()
		cfg.AllowInsecureUpstreams = true
		cfg.OpenAIUpstreamURL = upstream.URL
		cfg.Vault.MaxInFlightVaults = 1
		pol, _ := policy.LoadDefault("enterprise-general")
		pipe := redact.NewPipelineWithPolicy(2*time.Second, nil, nil, pol)
		gw := NewWithAudit(cfg, pipe, nil, metrics.New(), nil, al)

		if err := gw.VaultLimiter().AcquireVault(); err != nil {
			t.Fatal(err)
		}
		defer gw.VaultLimiter().ReleaseVault(0)

		body := "{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"alice@example.com\"}]}"
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
		rec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 on global in-flight cap, got %d", rec.Code)
		}
		if upstreamCalls.Load() != 0 {
			t.Fatalf("expected 0 upstream calls, got %d", upstreamCalls.Load())
		}
		if !strings.Contains(auditBuf.String(), "\"action_taken\":\"FAILED_CLOSED\"") {
			t.Fatalf("expected FAILED_CLOSED audit entry, got: %s", auditBuf.String())
		}
	})
}

func TestM1RunawaySSELineFailsClosedAndClientDisconnectZeroesVault(t *testing.T) {
	t.Run("runaway_sse_line", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: "+strings.Repeat("x", 4096))
		}))
		defer upstream.Close()

		var auditBuf bytes.Buffer
		al, _ := audit.NewLogger(&auditBuf, nil, true)
		cfg := config.Default()
		cfg.AllowInsecureUpstreams = true
		cfg.OpenAIUpstreamURL = upstream.URL
		cfg.MaxSSELineBytes = 512
		pol, _ := policy.LoadDefault("enterprise-general")
		reg := metrics.New()
		pipe := redact.NewPipelineWithPolicy(2*time.Second, nil, nil, pol)
		gw := NewWithAudit(cfg, pipe, nil, reg, nil, al)

		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader("{\"model\":\"gpt-4o\",\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"alice@example.com\"}]}"))
		rec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(rec, req)

		if rec.Body.Len() != 0 {
			t.Fatalf("expected 0 bytes forwarded on runaway SSE line, got %d bytes", rec.Body.Len())
		}
		mRec := httptest.NewRecorder()
		reg.Handler().ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		if !strings.Contains(mRec.Body.String(), `gateway_fail_closed_total{reason="sse_stream_error"} 1`) {
			t.Fatalf("expected sse_stream_error fail-closed metric, got: %s", mRec.Body.String())
		}
		if gw.VaultLimiter().ActiveVaults() != 0 || gw.VaultLimiter().ActiveBytes() != 0 {
			t.Fatalf("vault limiter leaked after runaway SSE line")
		}
	})

	t.Run("client_disconnect_mid_stream", func(t *testing.T) {
		started := make(chan struct{})
		releaseUpstream := make(chan struct{})
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"§P\"}}]}\n\n")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			close(started)
			select {
			case <-r.Context().Done():
			case <-releaseUpstream:
			case <-time.After(2 * time.Second):
			}
		}))
		defer func() {
			close(releaseUpstream)
			upstream.Close()
		}()

		cfg := config.Default()
		cfg.AllowInsecureUpstreams = true
		cfg.OpenAIUpstreamURL = upstream.URL
		pol, _ := policy.LoadDefault("enterprise-general")
		pipe := redact.NewPipelineWithPolicy(2*time.Second, nil, nil, pol)
		gw := NewWithAudit(cfg, pipe, nil, metrics.New(), nil, nil)

		ctx, cancel := context.WithCancel(context.Background())
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader("{\"model\":\"gpt-4o\",\"stream\":true,\"messages\":[{\"role\":\"user\",\"content\":\"midstream@example.com\"}]}")).WithContext(ctx)
		rec := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			defer close(done)
			gw.Handler().ServeHTTP(rec, req)
		}()

		<-started
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("handler did not return promptly on client disconnect")
		}
		if gw.VaultLimiter().ActiveVaults() != 0 || gw.VaultLimiter().ActiveBytes() != 0 {
			t.Fatalf("vault limiter not released on disconnect: vaults=%d bytes=%d", gw.VaultLimiter().ActiveVaults(), gw.VaultLimiter().ActiveBytes())
		}
	})
}

func TestM1BlockAndIrreversibleNeverInsertedIntoVault(t *testing.T) {
	pol, err := policy.LoadDefault("hipaa-strict")
	if err != nil {
		t.Fatal(err)
	}
	pipe := redact.NewPipelineWithPolicy(2*time.Second, nil, nil, pol)
	pipe.SetNERRequired(false)

	v1, _ := vault.NewPerRequestVault(context.Background(), config.FormatSectionSeq, 64, 4096, 60*time.Second, nil)
	defer v1.Close()
	res, err := pipe.Redact(context.Background(), "default", "Patient SSN 123-45-6789", v1)
	if err != nil {
		t.Fatalf("RedactText SSN: %v", err)
	}
	if !strings.Contains(res.Text, "[[PII:SSN_REDACTED]]") {
		t.Fatalf("expected irreversible SSN marker, got %q", res.Text)
	}
	if v1.Len() != 0 || v1.TotalBytes() != 0 {
		t.Fatalf("REDACT_IRREVERSIBLE entity leaked into vault: len=%d bytes=%d", v1.Len(), v1.TotalBytes())
	}

	v2, _ := vault.NewPerRequestVault(context.Background(), config.FormatSectionSeq, 64, 4096, 60*time.Second, nil)
	defer v2.Close()
	res2, err := pipe.RedactIrreversible(context.Background(), "default", "meta-user-alice@example.com")
	if err != nil {
		t.Fatalf("RedactIrreversible: %v", err)
	}
	if !strings.Contains(res2.Text, "[[PII:EMAIL_REDACTED]]") {
		t.Fatalf("expected irreversible EMAIL marker, got %q", res2.Text)
	}
	if v2.Len() != 0 {
		t.Fatalf("metadata leaked into vault")
	}

	v3, _ := vault.NewPerRequestVault(context.Background(), config.FormatSectionSeq, 64, 4096, 60*time.Second, nil)
	defer v3.Close()
	_, err = pipe.Redact(context.Background(), "default", "Email alice@example.com with AKIAIOSFODNN7EXAMPLE", v3)
	var blockedErr *redact.BlockedError
	if !errors.As(err, &blockedErr) {
		t.Fatalf("expected BlockedError for AWS key, got: %v", err)
	}
	if v3.Len() != 0 || v3.TotalBytes() != 0 {
		t.Fatalf("BLOCK request inserted entries into vault: len=%d bytes=%d", v3.Len(), v3.TotalBytes())
	}
}
