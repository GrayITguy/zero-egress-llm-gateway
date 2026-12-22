package proxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/redact"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("audit sink down") }

func echoUpstream(calls *atomic.Int32, last *string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		*last = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"id\":\"ok\",\"choices\":[],\"secret_upstream_body\":\"UPSTREAM_BODY_MARKER\"}"))
	}))
}

func post(gw *Gateway, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	gw.Handler().ServeHTTP(rec, req)
	return rec
}

func TestCSAPIIInModelNeverLeaksToAuditOrUpstream(t *testing.T) {
	for _, model := range []string{"bob@example.com", "123-45-6789"} {
		var calls atomic.Int32
		var last string
		up := echoUpstream(&calls, &last)
		var auditBuf bytes.Buffer
		al, _ := audit.NewLogger(&auditBuf, nil, true)
		cfg := newTestConfig(up.URL, up.URL)
		gw := NewWithAudit(cfg, func() *redact.Pipeline {
			p := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
			p.SetNERRequired(false)
			return p
		}(), nil, metrics.New(), nil, al)

		rec := post(gw, "/v1/chat/completions", "{\"model\":\""+model+"\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}")
		if rec.Code != http.StatusOK {
			t.Fatalf("model %q: expected 200, got %d: %s", model, rec.Code, rec.Body.String())
		}
		if strings.Contains(last, model) {
			t.Fatalf("model %q leaked raw upstream: %s", model, last)
		}
		if strings.Contains(auditBuf.String(), model) {
			t.Fatalf("model %q leaked raw into audit log: %s", model, auditBuf.String())
		}
		if !strings.Contains(auditBuf.String(), "\"upstream_model\":\"unknown\"") {
			t.Fatalf("model %q: expected upstream_model unknown, audit: %s", model, auditBuf.String())
		}
		up.Close()
	}

	// Legitimate dated model slug must still be recorded and forwarded untouched.
	var calls atomic.Int32
	var last string
	up := echoUpstream(&calls, &last)
	defer up.Close()
	var auditBuf bytes.Buffer
	al, _ := audit.NewLogger(&auditBuf, nil, true)
	cfg := newTestConfig(up.URL, up.URL)
	gw := NewWithAudit(cfg, func() *redact.Pipeline {
		p := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
		p.SetNERRequired(false)
		return p
	}(), nil, metrics.New(), nil, al)
	rec := post(gw, "/v1/chat/completions", "{\"model\":\"gpt-4o-2024-08-06\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}")
	if rec.Code != http.StatusOK || !strings.Contains(last, "\"model\":\"gpt-4o-2024-08-06\"") {
		t.Fatalf("dated model slug must pass through untouched: %d %s", rec.Code, last)
	}
	if !strings.Contains(auditBuf.String(), "\"upstream_model\":\"gpt-4o-2024-08-06\"") {
		t.Fatalf("dated model slug should be recorded in audit: %s", auditBuf.String())
	}
}

func TestCSAJSONKeysAndIDFieldNeverLeakUpstream(t *testing.T) {
	var calls atomic.Int32
	var last string
	up := echoUpstream(&calls, &last)
	defer up.Close()
	cfg := newTestConfig(up.URL, up.URL)
	gw := New(cfg, func() *redact.Pipeline {
		p := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
		p.SetNERRequired(false)
		return p
	}(), nil, metrics.New(), nil)

	body := "{\"model\":\"gpt-4o\",\"id\":\"123-45-6789\",\"metadata\":{\"bob@example.com\":\"x\",\"123-45-6789\":\"y\",\"safe_key\":\"z\"},\"messages\":[{\"role\":\"user\",\"content\":\"hi\",\"id\":\"alice@example.com\"}]}"
	rec := post(gw, "/v1/chat/completions", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	for _, leaked := range []string{"bob@example.com", "123-45-6789", "alice@example.com"} {
		if strings.Contains(last, leaked) {
			t.Fatalf("P0 LEAK: %q reached upstream: %s", leaked, last)
		}
	}
	if !strings.Contains(last, "\"safe_key\":\"z\"") {
		t.Fatalf("benign keys must be preserved: %s", last)
	}

	// Secret used as an object key must BLOCK with 0 upstream calls.
	before := calls.Load()
	secret := "sk-" + "proj-" + strings.Repeat("Qz81", 6)
	rec = post(gw, "/v1/chat/completions", "{\"model\":\"gpt-4o\",\"metadata\":{\""+secret+"\":\"x\"},\"messages\":[]}")
	if rec.Code != http.StatusUnprocessableEntity || calls.Load() != before {
		t.Fatalf("secret key must be blocked 422 with no upstream call, got %d calls delta %d", rec.Code, calls.Load()-before)
	}
}

func TestCSAAuditRequiredFailsClosedOnWriteFailure(t *testing.T) {
	var calls atomic.Int32
	var last string
	up := echoUpstream(&calls, &last)
	defer up.Close()

	alReq, _ := audit.NewLogger(failingWriter{}, nil, true)
	cfg := newTestConfig(up.URL, up.URL)
	gw := NewWithAudit(cfg, func() *redact.Pipeline {
		p := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
		p.SetNERRequired(false)
		return p
	}(), nil, metrics.New(), nil, alReq)
	rec := post(gw, "/v1/chat/completions", "{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("audit_required=true with failing sink: expected 503, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "gateway_audit_unavailable") || strings.Contains(rec.Body.String(), "UPSTREAM_BODY_MARKER") {
		t.Fatalf("expected audit-unavailable error and no upstream body, got %s", rec.Body.String())
	}

	// Blocked request path must also fail closed when its audit write fails.
	secret := "sk-" + "proj-" + strings.Repeat("Qz81", 6)
	rec = post(gw, "/v1/chat/completions", "{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\""+secret+"\"}]}")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("blocked path with failing required audit: expected 503, got %d", rec.Code)
	}

	// audit_required=false degrades gracefully.
	alOpt, _ := audit.NewLogger(failingWriter{}, nil, false)
	gw2 := NewWithAudit(cfg, func() *redact.Pipeline {
		p := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
		p.SetNERRequired(false)
		return p
	}(), nil, metrics.New(), nil, alOpt)
	rec = post(gw2, "/v1/chat/completions", "{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "UPSTREAM_BODY_MARKER") {
		t.Fatalf("audit_required=false should degrade gracefully, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestCSAAuditRequiredStreamingPreflightAndSuccessPath(t *testing.T) {
	sseUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"STREAM_MARKER\"}}]}\n\ndata: [DONE]\n\n")
	}))
	defer sseUp.Close()
	cfg := newTestConfig(sseUp.URL, sseUp.URL)

	alReq, _ := audit.NewLogger(failingWriter{}, nil, true)
	gw := NewWithAudit(cfg, func() *redact.Pipeline {
		p := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
		p.SetNERRequired(false)
		return p
	}(), nil, metrics.New(), nil, alReq)
	rec := post(gw, "/v1/chat/completions", "{\"model\":\"gpt-4o\",\"stream\":true,\"messages\":[]}")
	if rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), "STREAM_MARKER") {
		t.Fatalf("SSE with failing required audit must 503 before streaming, got %d: %s", rec.Code, rec.Body.String())
	}

	var auditBuf bytes.Buffer
	alOK, _ := audit.NewLogger(&auditBuf, nil, true)
	gwOK := NewWithAudit(cfg, func() *redact.Pipeline {
		p := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
		p.SetNERRequired(false)
		return p
	}(), nil, metrics.New(), nil, alOK)
	rec = post(gwOK, "/v1/chat/completions", "{\"model\":\"gpt-4o\",\"stream\":true,\"messages\":[]}")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "STREAM_MARKER") || !strings.Contains(rec.Body.String(), "[DONE]") {
		t.Fatalf("SSE with healthy required audit must stream, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Count(strings.TrimSpace(auditBuf.String()), "\n")+1 != 1 {
		t.Fatalf("expected exactly one audit record for SSE, got: %s", auditBuf.String())
	}
}

func TestCSAShortSignatureJWTBlocked(t *testing.T) {
	var calls atomic.Int32
	var last string
	up := echoUpstream(&calls, &last)
	defer up.Close()
	cfg := newTestConfig(up.URL, up.URL)
	gw := New(cfg, func() *redact.Pipeline {
		p := redact.NewPipeline(cfg.RedactionTimeout, nil, nil)
		p.SetNERRequired(false)
		return p
	}(), nil, metrics.New(), nil)

	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abc"
	rec := post(gw, "/v1/chat/completions", "{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"tok "+jwt+"\"}]}")
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("short-signature JWT must be BLOCKED 422, got %d: %s", rec.Code, rec.Body.String())
	}
	if calls.Load() != 0 {
		t.Fatal("blocked JWT request must not reach upstream")
	}
	if !strings.Contains(rec.Body.String(), "JWT_TOKEN") || strings.Contains(rec.Body.String(), jwt) {
		t.Fatalf("expected JWT_TOKEN category without echoing token: %s", rec.Body.String())
	}
}
