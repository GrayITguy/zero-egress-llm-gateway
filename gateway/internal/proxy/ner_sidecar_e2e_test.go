package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/nersidecar"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/redact"
)

func startRealNERSidecar(t *testing.T) string {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "ner.sock")
	srv, err := nersidecar.NewServer(nersidecar.ServerConfig{
		SocketPath: sockPath,
	}, nersidecar.NewBaselineEngine())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, err := srv.Listen()
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return sockPath
}

func startCountingMockSidecar(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "mock-ner.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	_ = os.Chmod(sockPath, 0o600)
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 2 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return sockPath
}

func TestLiveUDSNERSidecarE2ERedactionAndRehydration(t *testing.T) {
	// Mock sidecar over a real UDS that runs the baseline detection logic but reports a
	// verified ML engine id, standing in for the PR #6 ONNX engine under hipaa-strict.
	sockPath := startCountingMockSidecar(t, verifiedMLEngineHandler)

	var upstreamBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		upstreamBody = string(raw)
		// Echo back the sanitized prompt so gateway rehydrates reversible placeholders.
		var req map[string]any
		_ = json.Unmarshal(raw, &req)
		msgs := req["messages"].([]any)
		userMsg := msgs[0].(map[string]any)["content"].(string)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl-test",
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": "Summary: " + userMsg}},
			},
		})
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.AllowInsecureUpstreams = true
	cfg.OpenAIUpstreamURL = upstream.URL
	cfg.NER.Enabled = true
	cfg.NER.SocketPath = sockPath

	nerClient, err := redact.NewUDSNERClient(cfg.NER)
	if err != nil {
		t.Fatalf("NewUDSNERClient: %v", err)
	}
	pol, err := policy.LoadDefault("hipaa-strict")
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	if !pol.NERRequired {
		t.Fatalf("hipaa-strict MUST default to ner_required: true")
	}

	var auditBuf bytes.Buffer
	al, err := audit.NewLogger(&auditBuf, nil, true)
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	pipeline := redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, nerClient, pol)
	gw := NewWithAudit(cfg, pipeline, nil, metrics.New(), nil, al)

	body := `{"model":"gpt-4o","messages":[{"role":"user","content":"Patient: Robert Vance, SSN 123-45-6789, email robert@example.com, DOB: 03/14/1975 at Cedar Valley Medical Center"}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	rec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify ZERO raw Tier 1 or Tier 2 PHI reached upstream.
	for _, secret := range []string{"123-45-6789", "robert@example.com", "Robert Vance", "03/14/1975", "Cedar Valley Medical Center"} {
		if strings.Contains(upstreamBody, secret) {
			t.Fatalf("raw PHI %q leaked upstream: %s", secret, upstreamBody)
		}
	}
	if !strings.Contains(upstreamBody, "[[PII:SSN_REDACTED]]") {
		t.Fatalf("expected irreversible SSN marker upstream: %s", upstreamBody)
	}

	// Verify reversible Tier 1 + Tier 2 placeholders were restored in response, while SSN stayed redacted.
	respBody := rec.Body.String()
	for _, restored := range []string{"robert@example.com", "Robert Vance", "03/14/1975", "Cedar Valley Medical Center"} {
		if !strings.Contains(respBody, restored) {
			t.Fatalf("expected %q to be rehydrated in response, got: %s", restored, respBody)
		}
	}
	if strings.Contains(respBody, "123-45-6789") {
		t.Fatalf("irreversible SSN must NEVER be rehydrated: %s", respBody)
	}

	// Verify audit entry recorded Tier 2 NER detections and zero raw PHI.
	auditLine := strings.TrimSpace(auditBuf.String())
	if !strings.Contains(auditLine, `"ner":`) || strings.Contains(auditLine, "Robert Vance") {
		t.Fatalf("unexpected audit line: %s", auditLine)
	}
}

func TestSafeStaticSystemPrefixSkippingNeverSkipsUserOrTool(t *testing.T) {
	staticPrefix := "You are a clinical assistant for Dr. Elena Rostova at Metro Memorial Hospital. "
	exactStaticSystem := "Static system policy for Dr. Marcus Vance at Pine Ridge Clinic."
	exactSum := sha256.Sum256([]byte(exactStaticSystem))
	exactHex := hex.EncodeToString(exactSum[:])

	var rpcCount atomic.Int32
	var seenTexts []string

	sock := startCountingMockSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		rpcCount.Add(1)
		var req redact.NERBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		eng := nersidecar.NewBaselineEngine()
		results := make([]redact.NERSegmentResult, len(req.Segments))
		for i, seg := range req.Segments {
			seenTexts = append(seenTexts, seg.Text)
			spans, _ := eng.Detect(r.Context(), seg.Text)
			if spans == nil {
				spans = []redact.NERSpanWire{}
			}
			results[i] = redact.NERSegmentResult{ID: seg.ID, Spans: spans}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(redact.NERBatchResponse{Engine: config.DefaultNERAllowedEngine, ModelSHA256: config.DefaultNERExpectedModelSHA256, MinConfidence: ptrFloat64(config.DefaultNERMinConfidence), Results: results})
	})

	var upstreamBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		upstreamBody = string(raw)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok","choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.AllowInsecureUpstreams = true
	cfg.OpenAIUpstreamURL = upstream.URL
	cfg.NER.Enabled = true
	cfg.NER.SocketPath = sock
	cfg.NER.StaticSystemPrefixes = []string{staticPrefix}
	cfg.NER.StaticSystemSHA256s = []string{exactHex}

	nerClient, err := redact.NewUDSNERClient(cfg.NER)
	if err != nil {
		t.Fatalf("NewUDSNERClient: %v", err)
	}
	pol, _ := policy.LoadDefault("hipaa-strict")
	gw := New(cfg, redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, nerClient, pol), nil, metrics.New(), nil)

	// Request has:
	// 1. system message matching exact SHA-256 -> MUST be skipped for NER
	// 2. system message matching prefix -> prefix skipped for NER
	// 3. user message containing the EXACT same staticPrefix -> MUST NOT be skipped!
	// 4. tool result containing the EXACT same staticPrefix -> MUST NOT be skipped!
	payload := map[string]any{
		"model": "gpt-4o",
		"messages": []map[string]any{
			{"role": "system", "content": exactStaticSystem},
			{"role": "system", "content": staticPrefix},
			{"role": "user", "content": staticPrefix + "Help Patient: Alice Mercer."},
			{"role": "tool", "content": staticPrefix + "Tool saw Patient: David Kim."},
		},
	}
	rawReq, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(rawReq))
	rec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	// Condition #3: All eligible segments batched into ONE RPC.
	if got := rpcCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 batched NER RPC, got %d", got)
	}
	// Condition #6: Only user + tool segments should have been sent (2 segments, NOT the 2 static system messages).
	if len(seenTexts) != 2 {
		t.Fatalf("expected 2 segments (user + tool) sent to NER, got %d: %#v", len(seenTexts), seenTexts)
	}
	// Parse upstream messages to verify system messages stayed intact while user + tool had Elena Rostova / Metro Memorial Hospital redacted!
	var upParsed struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(upstreamBody), &upParsed); err != nil {
		t.Fatalf("unmarshal upstream: %v", err)
	}
	if upParsed.Messages[0].Content != exactStaticSystem {
		t.Fatalf("verified static system (sha256) should have been skipped: got %q", upParsed.Messages[0].Content)
	}
	if upParsed.Messages[1].Content != staticPrefix {
		t.Fatalf("verified static system (prefix) should have been skipped: got %q", upParsed.Messages[1].Content)
	}
	for _, idx := range []int{2, 3} {
		msg := upParsed.Messages[idx]
		if strings.Contains(msg.Content, "Elena Rostova") || strings.Contains(msg.Content, "Metro Memorial Hospital") {
			t.Fatalf("untrusted %s message MUST NEVER skip NER even when matching static system prefix: %q", msg.Role, msg.Content)
		}
	}
}

func TestHIPAAStrictFailsClosedWhenNERSidecarUnavailableOrMalicious(t *testing.T) {
	hipaaPol, err := policy.LoadDefault("hipaa-strict")
	if err != nil {
		t.Fatalf("load hipaa-strict: %v", err)
	}
	if !hipaaPol.NERRequired {
		t.Fatalf("hipaa-strict must default to ner_required=true")
	}
	genPol, err := policy.LoadDefault("enterprise-general")
	if err != nil {
		t.Fatalf("load enterprise-general: %v", err)
	}
	if genPol.NERRequired {
		t.Fatalf("enterprise-general must default to ner_required=false")
	}

	slowSock := startCountingMockSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(250 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"results":[{"id":0,"spans":[]}]}`))
	})
	maliciousSock := startCountingMockSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		// Disallowed entity_type + out-of-bounds span
		_, _ = w.Write([]byte(`{"results":[{"id":0,"spans":[{"start":0,"end":999,"entity_type":"EVIL_INJECTION","score":0.99}]}]}`))
	})
	errSock := startCountingMockSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"internal_error"}`))
	})

	cases := []struct {
		name       string
		socketPath string
		timeout    time.Duration
		nilClient  bool
	}{
		{name: "missing_socket", socketPath: filepath.Join(t.TempDir(), "does-not-exist.sock"), timeout: 150 * time.Millisecond},
		{name: "nil_client_configured", nilClient: true, timeout: 150 * time.Millisecond},
		{name: "slow_sidecar_timeout", socketPath: slowSock, timeout: 50 * time.Millisecond},
		{name: "malicious_corrupt_spans", socketPath: maliciousSock, timeout: 150 * time.Millisecond},
		{name: "sidecar_http_500", socketPath: errSock, timeout: 150 * time.Millisecond},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var upstreamCalls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				upstreamCalls.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer upstream.Close()

			cfg := config.Default()
			cfg.AllowInsecureUpstreams = true
			cfg.OpenAIUpstreamURL = upstream.URL
			cfg.NER.Timeout = tc.timeout

			var nerClient redact.NERDetector
			if !tc.nilClient {
				cfg.NER.Enabled = true
				cfg.NER.SocketPath = tc.socketPath
				c, err := redact.NewUDSNERClient(cfg.NER)
				if err != nil {
					t.Fatalf("NewUDSNERClient: %v", err)
				}
				nerClient = c
			}

			var auditBuf bytes.Buffer
			al, err := audit.NewLogger(&auditBuf, nil, true)
			if err != nil {
				t.Fatalf("audit.NewLogger: %v", err)
			}

			pipeline := redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, nerClient, hipaaPol)
			gw := NewWithAudit(cfg, pipeline, nil, metrics.New(), nil, al)

			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
				strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"Patient: Jane Doe"}]}`))
			rec := httptest.NewRecorder()
			gw.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("expected HTTP 503 fail-closed, got %d: %s", rec.Code, rec.Body.String())
			}
			if upstreamCalls.Load() != 0 {
				t.Fatalf("expected 0 upstream calls on fail-closed, got %d", upstreamCalls.Load())
			}
			if !strings.Contains(auditBuf.String(), `"action_taken":"FAILED_CLOSED"`) {
				t.Fatalf("expected FAILED_CLOSED audit record, got: %s", auditBuf.String())
			}
		})
	}

	// Verify enterprise-general (ner_required: false) does NOT fail closed when sidecar is absent.
	t.Run("enterprise_general_allows_deterministic_only", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"ok","choices":[{"message":{"role":"assistant","content":"done"}}]}`))
		}))
		defer upstream.Close()

		cfg := config.Default()
		cfg.AllowInsecureUpstreams = true
		cfg.OpenAIUpstreamURL = upstream.URL
		cfg.PolicyProfile = "enterprise-general"

		pipeline := redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, nil, genPol)
		gw := New(cfg, pipeline, nil, metrics.New(), nil)

		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"Email me at user@example.com"}]}`))
		rec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 under enterprise-general without NER sidecar, got %d: %s", rec.Code, rec.Body.String())
		}
	})
}

// verifiedMLEngineHandler serves NER over UDS using the baseline detection logic while
// reporting engine "onnx-deberta-v3-int8" (stand-in for the PR #6 ONNX INT8 runtime).
func verifiedMLEngineHandler(w http.ResponseWriter, r *http.Request) {
	var req redact.NERBatchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	eng := nersidecar.NewBaselineEngine()
	results := make([]redact.NERSegmentResult, len(req.Segments))
	for k, seg := range req.Segments {
		spans, _ := eng.Detect(r.Context(), seg.Text)
		if spans == nil {
			spans = []redact.NERSpanWire{}
		}
		results[k] = redact.NERSegmentResult{ID: seg.ID, Spans: spans}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(redact.NERBatchResponse{Engine: config.DefaultNERAllowedEngine, ModelSHA256: config.DefaultNERExpectedModelSHA256, MinConfidence: ptrFloat64(config.DefaultNERMinConfidence), Results: results})
}
