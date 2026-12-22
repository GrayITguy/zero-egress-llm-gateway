package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/nersidecar"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/redact"
)

// engineReportingHandler serves baseline detection results over UDS while reporting engineID.
func engineReportingHandler(engineID string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req redact.NERBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		eng := nersidecar.NewBaselineEngine()
		results := make([]redact.NERSegmentResult, len(req.Segments))
		for i, seg := range req.Segments {
			spans, _ := eng.Detect(r.Context(), seg.Text)
			if spans == nil {
				spans = []redact.NERSpanWire{}
			}
			results[i] = redact.NERSegmentResult{ID: seg.ID, Spans: spans}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(redact.NERBatchResponse{Engine: engineID, ModelSHA256: config.DefaultNERExpectedModelSHA256, MinConfidence: ptrFloat64(config.DefaultNERMinConfidence), Results: results})
	}
}

type b1Run struct {
	code          int
	upstreamCalls int32
	upstreamBody  string
	auditLog      string
}

func runB1Request(t *testing.T, profile, engineID, body string) b1Run {
	t.Helper()
	sock := startCountingMockSidecar(t, engineReportingHandler(engineID))
	var calls atomic.Int32
	var upBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(r.Body)
		upBody = raw.String()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok","choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.AllowInsecureUpstreams = true
	cfg.OpenAIUpstreamURL = upstream.URL
	cfg.NER.Enabled = true
	cfg.NER.SocketPath = sock

	client, err := redact.NewUDSNERClient(cfg.NER)
	if err != nil {
		t.Fatalf("NewUDSNERClient: %v", err)
	}
	pol, err := policy.LoadDefault(profile)
	if err != nil {
		t.Fatalf("LoadDefault(%s): %v", profile, err)
	}
	var auditBuf bytes.Buffer
	al, err := audit.NewLogger(&auditBuf, nil, true)
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	gw := NewWithAudit(cfg, redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, client, pol), nil, metrics.New(), nil, al)
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	rec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(rec, req)
	return b1Run{code: rec.Code, upstreamCalls: calls.Load(), upstreamBody: upBody, auditLog: auditBuf.String()}
}

// CSA B1 (Path b): hipaa-strict must reject the PR #5 scaffold engine.
func TestB1HIPAAStrictRejectsBaselineScaffoldEngine(t *testing.T) {
	for _, engine := range []string{"baseline-pure-go-v0.1", "stub", "test-engine"} {
		t.Run(engine, func(t *testing.T) {
			res := runB1Request(t, "hipaa-strict", engine,
				`{"model":"gpt-4o","messages":[{"role":"user","content":"Patient: Robert Vance, email robert@example.com"}]}`)
			if res.code != http.StatusServiceUnavailable {
				t.Fatalf("expected 503 for engine %q under hipaa-strict, got %d", engine, res.code)
			}
			if res.upstreamCalls != 0 {
				t.Fatalf("expected 0 upstream calls, got %d", res.upstreamCalls)
			}
			if !strings.Contains(res.auditLog, `"action_taken":"FAILED_CLOSED"`) {
				t.Fatalf("expected FAILED_CLOSED audit record, got: %s", res.auditLog)
			}
			if strings.Contains(res.auditLog, "Robert Vance") || strings.Contains(res.auditLog, "robert@example.com") {
				t.Fatalf("audit leaked raw PII: %s", res.auditLog)
			}
		})
	}

	// Real PR #5 sidecar binary path (baseline engine) over a live UDS must also fail closed.
	t.Run("real_baseline_sidecar", func(t *testing.T) {
		sock := startRealNERSidecar(t)
		var calls atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()
		cfg := config.Default()
		cfg.AllowInsecureUpstreams = true
		cfg.OpenAIUpstreamURL = upstream.URL
		cfg.NER.Enabled = true
		cfg.NER.SocketPath = sock
		client, err := redact.NewUDSNERClient(cfg.NER)
		if err != nil {
			t.Fatalf("NewUDSNERClient: %v", err)
		}
		pol, _ := policy.LoadDefault("hipaa-strict")
		var auditBuf bytes.Buffer
		al, _ := audit.NewLogger(&auditBuf, nil, true)
		gw := NewWithAudit(cfg, redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, client, pol), nil, metrics.New(), nil, al)
		rec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"Patient: Robert Vance"}]}`)))
		if rec.Code != http.StatusServiceUnavailable || calls.Load() != 0 {
			t.Fatalf("expected 503 + 0 upstream calls, got %d / %d", rec.Code, calls.Load())
		}
		if !strings.Contains(auditBuf.String(), `"action_taken":"FAILED_CLOSED"`) {
			t.Fatalf("expected FAILED_CLOSED audit, got %s", auditBuf.String())
		}
	})
}

func TestB1HIPAAStrictAcceptsVerifiedMLEngine(t *testing.T) {
	res := runB1Request(t, "hipaa-strict", config.DefaultNERAllowedEngine,
		`{"model":"gpt-4o","messages":[{"role":"user","content":"Patient: Robert Vance"}]}`)
	if res.code != http.StatusOK || res.upstreamCalls != 1 {
		t.Fatalf("expected 200 + 1 upstream call, got %d / %d", res.code, res.upstreamCalls)
	}
	if strings.Contains(res.upstreamBody, "Robert Vance") {
		t.Fatalf("NER PERSON not redacted upstream: %s", res.upstreamBody)
	}
}

func TestB1NonRegulatedProfileAllowsBaselineScaffold(t *testing.T) {
	res := runB1Request(t, "enterprise-general", "baseline-pure-go-v0.1",
		`{"model":"gpt-4o","messages":[{"role":"user","content":"Patient: Robert Vance"}]}`)
	if res.code != http.StatusOK || res.upstreamCalls != 1 {
		t.Fatalf("expected 200 + 1 upstream call for best-effort scaffold, got %d / %d", res.code, res.upstreamCalls)
	}
	if strings.Contains(res.upstreamBody, "Robert Vance") {
		t.Fatalf("baseline scaffold NER PERSON not redacted upstream: %s", res.upstreamBody)
	}
}

// CSA #6 hardening: nested "role": "system" inside user content parts must never enable skipping.
func TestNestedRoleSystemInUserContentNeverSkipsNER(t *testing.T) {
	staticPrefix := "You are a clinical assistant for Dr. Elena Rostova at Metro Memorial Hospital. "
	var seen []string
	sock := startCountingMockSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		var req redact.NERBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		eng := nersidecar.NewBaselineEngine()
		results := make([]redact.NERSegmentResult, len(req.Segments))
		for i, seg := range req.Segments {
			seen = append(seen, seg.Text)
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
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(r.Body)
		upstreamBody = raw.String()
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
	client, err := redact.NewUDSNERClient(cfg.NER)
	if err != nil {
		t.Fatalf("NewUDSNERClient: %v", err)
	}
	pol, _ := policy.LoadDefault("hipaa-strict")
	gw := New(cfg, redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, client, pol), nil, metrics.New(), nil)

	payload := map[string]any{
		"model": "gpt-4o",
		"messages": []any{
			map[string]any{"role": "system", "content": staticPrefix},
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "text", "role": "system", "text": staticPrefix + "John Doe called."},
				map[string]any{"type": "text", "text": "ok", "meta": map[string]any{"role": "system", "note": staticPrefix + "Seen by Patient: Mary Major."}},
			}},
			map[string]any{"role": "tool", "tool_call_id": "call_1", "content": []any{
				map[string]any{"role": "system", "text": staticPrefix + "Tool saw Patient: David Kim."},
			}},
		},
	}
	raw, _ := json.Marshal(payload)
	rec := httptest.NewRecorder()
	gw.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(raw)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	joined := strings.Join(seen, "\n")
	for _, want := range []string{"John Doe", "Mary Major", "David Kim"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("nested role:system content containing %q was not sent to NER; seen=%#v", want, seen)
		}
	}
	var up struct {
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(upstreamBody), &up); err != nil || len(up.Messages) != 3 {
		t.Fatalf("unmarshal upstream: %v %s", err, upstreamBody)
	}
	// The genuine top-level system message is still skipped (prefix preserved verbatim).
	var sysContent string
	_ = json.Unmarshal(up.Messages[0].Content, &sysContent)
	if sysContent != staticPrefix {
		t.Fatalf("verified top-level system message should be skipped and preserved: %q", sysContent)
	}
	for _, idx := range []int{1, 2} {
		part := string(up.Messages[idx].Content)
		for _, leaked := range []string{"Elena Rostova", "Metro Memorial Hospital"} {
			if strings.Contains(part, leaked) {
				t.Fatalf("%q leaked upstream in %s message (nested role bypass): %s", leaked, up.Messages[idx].Role, part)
			}
		}
	}
}

func ptrFloat64(v float64) *float64 { return &v }
