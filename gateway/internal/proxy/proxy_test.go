package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/auditverify"
	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/redact"
	"compliance-gateway/gateway/internal/vault"
)

func newTestConfig(openAIURL, anthropicURL string) *config.Config {
	cfg := config.Default()
	cfg.AllowInsecureUpstreams = true
	if openAIURL != "" {
		cfg.OpenAIUpstreamURL = openAIURL
	}
	if anthropicURL != "" {
		cfg.AnthropicUpstreamURL = anthropicURL
	}
	cfg.PlaceholderFormat = config.FormatSectionSeq
	return cfg
}

func TestOpenAIChatNonStreamingPreservesFieldsAndRestores(t *testing.T) {
	var upstreamBody []byte
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamBody, _ = io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(upstreamBody, &req)
		msgs := req["messages"].([]any)
		msg0 := msgs[0].(map[string]any)["content"].(string)

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "up-req-123")
		w.Header().Set("Set-Cookie", "session=evil")
		w.Header().Set("X-Evil-Header", "leak")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl-1",
			"choices": []any{
				map[string]any{
					"index":   0,
					"message": map[string]any{"role": "assistant", "content": "Echo: " + msg0},
				},
			},
		})
	}))
	defer up.Close()

	var auditBuf bytes.Buffer
	al, _ := audit.NewLogger(&auditBuf, nil, true)
	cfg := newTestConfig(up.URL, up.URL)
	reg := metrics.New()
	gw := NewWithAudit(cfg, func() *redact.Pipeline {
		p := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
		p.SetNERRequired(false)
		return p
	}(), nil, reg, nil, al)

	payload := `{"model":"gpt-4o","messages":[{"role":"user","content":"Email alice@clinic.org and SSN 123-45-6789"}],"tools":[{"type":"function","function":{"name":"lookup","description":"Safe lookup"}}]}`
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	gw.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(string(upstreamBody), "alice@clinic.org") || strings.Contains(string(upstreamBody), "123-45-6789") {
		t.Fatalf("raw PII leaked upstream: %s", string(upstreamBody))
	}
	if !strings.Contains(rec.Body.String(), "alice@clinic.org") {
		t.Fatalf("expected reversible email to be restored in response: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "123-45-6789") {
		t.Fatalf("irreversible SSN must NEVER be restored: %s", rec.Body.String())
	}
	if rec.Header().Get("Set-Cookie") != "" || rec.Header().Get("X-Evil-Header") != "" {
		t.Fatalf("forbidden upstream response headers leaked: %+v", rec.Header())
	}
	if rec.Header().Get("X-Request-Id") != "up-req-123" {
		t.Fatalf("allowlisted X-Request-Id missing: %+v", rec.Header())
	}
	rep := auditverify.Verify(&auditBuf, auditverify.Options{Input: "-", StrictSchema: true, ExpectCount: 1}, nil)
	if rep.ExitCode != auditverify.ExitPass {
		t.Fatalf("audit verification failed: %+v", rep)
	}
}

// P0 #1: CSA live-probe regression tests for all JSON leak vectors.
func TestCSALiveProbeRecursiveJSONRedactionAndFailClosed(t *testing.T) {
	var upstreamCalls atomic.Int32
	var lastUpstream string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		b, _ := io.ReadAll(r.Body)
		lastUpstream = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok","choices":[]}`))
	}))
	defer up.Close()

	cfg := newTestConfig(up.URL, up.URL)
	gw := New(cfg, func() *redact.Pipeline {
		p := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
		p.SetNERRequired(false)
		return p
	}(), nil, metrics.New(), nil)

	t.Run("tools_metadata_user_nontext_content", func(t *testing.T) {
		lastUpstream = ""
		body := `{
			"model":"gpt-4o",
			"user":"patient.user@hospital.org SSN 123-45-6789",
			"metadata":{"note":"Contact bob@clinic.org SSN 234-56-7890"},
			"tools":[{"type":"function","function":{"name":"lookup","description":"Find record for carol@clinic.org SSN 345-67-8901","parameters":{"type":"object","properties":{"hint":{"type":"string","description":"dave@clinic.org"}}}}}],
			"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.com/u?email=eve@clinic.org&ssn=456-78-9012"}}]}]
		}`
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
		gw.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		for _, leaked := range []string{
			"patient.user@hospital.org", "123-45-6789",
			"bob@clinic.org", "234-56-7890",
			"carol@clinic.org", "345-67-8901",
			"dave@clinic.org",
			"eve@clinic.org", "456-78-9012",
		} {
			if strings.Contains(lastUpstream, leaked) {
				t.Fatalf("P0 LEAK: %q reached upstream in %s", leaked, lastUpstream)
			}
		}
	})

	t.Run("anthropic_thinking_and_redacted_thinking", func(t *testing.T) {
		lastUpstream = ""
		body := `{
			"model":"claude-3-7-sonnet",
			"messages":[{
				"role":"assistant",
				"content":[
					{"type":"thinking","thinking":"Patient frank@clinic.org has SSN 567-89-0123"},
					{"type":"redacted_thinking","data":"grace@clinic.org SSN 678-90-1234"}
				]
			}]
		}`
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body))
		gw.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		for _, leaked := range []string{"frank@clinic.org", "567-89-0123", "grace@clinic.org", "678-90-1234"} {
			if strings.Contains(lastUpstream, leaked) {
				t.Fatalf("P0 LEAK in Anthropic thinking block: %q reached upstream in %s", leaked, lastUpstream)
			}
		}
	})

	t.Run("malformed_messages_object_rejected_400", func(t *testing.T) {
		before := upstreamCalls.Load()
		body := `{"model":"gpt-4o","messages":{"role":"user","content":"SSN 123-45-6789"}}`
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
		gw.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for malformed messages object, got %d", rec.Code)
		}
		if upstreamCalls.Load() != before {
			t.Fatal("malformed request must NEVER reach upstream")
		}
	})

	t.Run("non_object_root_rejected_400", func(t *testing.T) {
		before := upstreamCalls.Load()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`["SSN 123-45-6789"]`))
		gw.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for array root, got %d", rec.Code)
		}
		if upstreamCalls.Load() != before {
			t.Fatal("non-object root must NEVER reach upstream")
		}
	})
}

// P0 #2: SSRF, redirect refusal, HTTPS enforcement, IP denylist.
func TestSSRFRedirectAndHTTPSHardening(t *testing.T) {
	var redirectTargetHit atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHit.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	cfg := newTestConfig(redirector.URL, redirector.URL)
	gw := New(cfg, func() *redact.Pipeline {
		p := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
		p.SetNERRequired(false)
		return p
	}(), nil, metrics.New(), nil)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer top-secret-provider-key")
	gw.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 when upstream attempts 307 redirect, got %d", rec.Code)
	}
	if redirectTargetHit.Load() != 0 {
		t.Fatal("redirect target MUST NOT be contacted")
	}

	for _, ipStr := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "172.16.5.4", "192.168.1.1", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fc00::1"} {
		if !IsBlockedIP(net.ParseIP(ipStr)) {
			t.Fatalf("expected %s to be blocked by SSRF IP denylist", ipStr)
		}
	}
	if IsBlockedIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("public IP 8.8.8.8 should not be blocked")
	}

	strictCfg := config.Default()
	strictCfg.OpenAIUpstreamURL = redirector.URL
	strictGW := New(strictCfg, func() *redact.Pipeline {
		p := redact.NewPipeline(strictCfg.RedactionTimeout, nil, nil)
		p.SetNERRequired(false)
		return p
	}(), nil, metrics.New(), nil)
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","messages":[]}`))
	strictGW.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when AllowInsecureUpstreams=false with http:// upstream, got %d", rec2.Code)
	}
}

// P0 #3: Policy BLOCK returns HTTP 422, 0 upstream calls, valid BLOCKED audit entry.
func TestPolicyBlockActionReturns422AndEmitsAudit(t *testing.T) {
	var upstreamCalls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()

	var auditBuf bytes.Buffer
	al, _ := audit.NewLogger(&auditBuf, nil, true)
	cfg := newTestConfig(up.URL, up.URL)
	gw := NewWithAudit(cfg, func() *redact.Pipeline {
		p := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
		p.SetNERRequired(false)
		return p
	}(), nil, metrics.New(), nil, al)

	secret := "sk-" + "proj-" + strings.Repeat("Xy98", 6)
	body := "{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"use key " + secret + "\"}]}"
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	gw.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 BLOCKED, got %d: %s", rec.Code, rec.Body.String())
	}
	if upstreamCalls.Load() != 0 {
		t.Fatal("blocked request MUST NOT reach upstream")
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Fatal("blocked response MUST NOT echo secret")
	}
	if !strings.Contains(rec.Body.String(), "API_SECRET_TOKEN") {
		t.Fatalf("expected blocked category in error response, got %s", rec.Body.String())
	}

	rep := auditverify.Verify(&auditBuf, auditverify.Options{Input: "-", StrictSchema: true, ExpectCount: 1}, nil)
	if rep.ExitCode != auditverify.ExitPass {
		t.Fatalf("BLOCKED audit entry failed strict schema verify: %+v", rep)
	}
}

// P0 #6: SSE bounded line memory, non-JSON data: fail-closed, EOF tail flush for Anthropic & Responses.
func TestSSEHardeningAndAllProviderEOFFlush(t *testing.T) {
	t.Run("oversized_sse_line_fails_closed", func(t *testing.T) {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: "+strings.Repeat("A", 2048)+"\n\n")
		}))
		defer up.Close()

		cfg := newTestConfig(up.URL, up.URL)
		cfg.MaxSSELineBytes = 512
		reg := metrics.New()
		gw := New(cfg, func() *redact.Pipeline {
			p := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
			p.SetNERRequired(false)
			return p
		}(), nil, reg, nil)

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","stream":true,"messages":[]}`))
		gw.Handler().ServeHTTP(rec, req)

		if strings.Contains(rec.Body.String(), strings.Repeat("A", 2048)) {
			t.Fatal("oversized SSE line should not have been forwarded")
		}
	})

	t.Run("non_json_sse_data_fails_closed", func(t *testing.T) {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: NOT_JSON_RAW_LEAK\n\n")
		}))
		defer up.Close()

		cfg := newTestConfig(up.URL, up.URL)
		gw := New(cfg, func() *redact.Pipeline {
			p := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
			p.SetNERRequired(false)
			return p
		}(), nil, metrics.New(), nil)

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","stream":true,"messages":[]}`))
		gw.Handler().ServeHTTP(rec, req)

		if strings.Contains(rec.Body.String(), "NOT_JSON_RAW_LEAK") {
			t.Fatal("non-JSON SSE data line MUST NOT be forwarded")
		}
	})

	t.Run("anthropic_and_responses_eof_tail_flush", func(t *testing.T) {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			if r.URL.Path == "/v1/messages" {
				_, _ = io.WriteString(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"tail §P1\"}}\n\n")
			} else {
				_, _ = io.WriteString(w, "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"tail §P1\"}\n\n")
			}
		}))
		defer up.Close()

		cfg := newTestConfig(up.URL, up.URL)
		gw := New(cfg, func() *redact.Pipeline {
			p := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
			p.SetNERRequired(false)
			return p
		}(), nil, metrics.New(), nil)

		for _, path := range []string{"/v1/messages", "/v1/responses"} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"model":"m","stream":true,"messages":[]}`))
			gw.Handler().ServeHTTP(rec, req)
			if !strings.Contains(rec.Body.String(), "§P1") {
				t.Fatalf("expected EOF tail flush for %s to emit held tail '§P1', got %s", path, rec.Body.String())
			}
		}
	})
}

// P0 #6: Admin /metrics separation, unauthenticated X-Gateway-Tenant-Id rejection, and panic recovery.
func TestTenantAuthAdminMetricsAndPanicRecovery(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok"}`))
	}))
	defer up.Close()

	cfg := newTestConfig(up.URL, up.URL)
	cfg.AdminBearerToken = "admin-secret-token"
	cfg.VaultLifecycle = config.VaultLifecycleSession
	cfg.PlaceholderFormat = config.FormatSectionHex
	cfg.TenantAPIKeys = map[string]string{"key-acme": "acme"}
	sessions := vault.NewSessionManager(cfg.PlaceholderFormat, cfg.SessionTTL, 10, 100, nil)
	defer sessions.Shutdown()

	gw := New(cfg, func() *redact.Pipeline {
		p := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
		p.SetNERRequired(false)
		return p
	}(), sessions, metrics.New(), nil)

	recPub := httptest.NewRecorder()
	gw.Handler().ServeHTTP(recPub, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recPub.Code != http.StatusNotFound {
		t.Fatalf("expected /metrics to be 404 on public proxy listener, got %d", recPub.Code)
	}

	recAdminNoAuth := httptest.NewRecorder()
	gw.AdminHandler().ServeHTTP(recAdminNoAuth, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recAdminNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on admin /metrics without token, got %d", recAdminNoAuth.Code)
	}
	reqAdminOK := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqAdminOK.Header.Set("Authorization", "Bearer admin-secret-token")
	recAdminOK := httptest.NewRecorder()
	gw.AdminHandler().ServeHTTP(recAdminOK, reqAdminOK)
	if recAdminOK.Code != http.StatusOK || !strings.Contains(recAdminOK.Body.String(), "gateway_fail_closed_total") {
		t.Fatalf("expected 200 metrics on admin listener, got %d", recAdminOK.Code)
	}

	recNoKey := httptest.NewRecorder()
	reqNoKey := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-4o","input":"hi"}`))
	gw.Handler().ServeHTTP(recNoKey, reqNoKey)
	if recNoKey.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without gateway API key, got %d", recNoKey.Code)
	}

	recSpoof := httptest.NewRecorder()
	reqSpoof := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-4o","input":"hi"}`))
	reqSpoof.Header.Set(HeaderGatewayAPIKey, "key-acme")
	reqSpoof.Header.Set(HeaderTenantID, "other-tenant")
	gw.Handler().ServeHTTP(recSpoof, reqSpoof)
	if recSpoof.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on mismatched tenant header, got %d", recSpoof.Code)
	}

	noKeyCfg := newTestConfig(up.URL, up.URL)
	noKeyGW := New(noKeyCfg, func() *redact.Pipeline {
		p := redact.NewPipeline(noKeyCfg.RedactionTimeout, nil, nil)
		p.SetNERRequired(false)
		return p
	}(), nil, metrics.New(), nil)
	recUntrusted := httptest.NewRecorder()
	reqUntrusted := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{"model":"gpt-4o","input":"hi"}`))
	reqUntrusted.Header.Set(HeaderTenantID, "spoofed-tenant")
	noKeyGW.Handler().ServeHTTP(recUntrusted, reqUntrusted)
	if recUntrusted.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on untrusted X-Gateway-Tenant-Id, got %d", recUntrusted.Code)
	}

	var auditBuf bytes.Buffer
	al, _ := audit.NewLogger(&auditBuf, nil, true)
	noKeyGW.SetAuditLogger(al)
	panicHandler := noKeyGW.recoverMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		panic("simulated handler panic")
	}))
	recPanic := httptest.NewRecorder()
	panicHandler.ServeHTTP(recPanic, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil))
	if recPanic.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on panic recovery, got %d", recPanic.Code)
	}
	rep := auditverify.Verify(&auditBuf, auditverify.Options{Input: "-", StrictSchema: true, ExpectCount: 1}, nil)
	if rep.ExitCode != auditverify.ExitPass {
		t.Fatalf("FAILED_CLOSED panic audit record failed strict verify: %+v", rep)
	}
}

func TestFailClosedReturns503AndZeroUpstreamCalls(t *testing.T) {
	var upstreamCalls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()

	for _, tc := range []struct {
		name string
		hook func(context.Context) error
	}{
		{"error", func(context.Context) error { return errors.New("detector down") }},
		{"panic", func(context.Context) error { panic("boom") }},
		{"timeout", func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newTestConfig(up.URL, up.URL)
			cfg.RedactionTimeout = 10 * time.Millisecond
			p := func() *redact.Pipeline {
				p := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
				p.SetNERRequired(false)
				return p
			}()
			p.SetBeforeHook(tc.hook)
			gw := New(cfg, p, nil, metrics.New(), nil)

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"SSN 123-45-6789"}]}`))
			gw.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("expected 503, got %d", rec.Code)
			}
			if upstreamCalls.Load() != 0 {
				t.Fatal("fail-closed request MUST NOT reach upstream")
			}
		})
	}
}
