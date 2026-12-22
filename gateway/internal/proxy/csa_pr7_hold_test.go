package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/redact"
)

// phraseSpanningSidecar returns a mock sidecar that labels each occurrence of any phrase
// in phrases as one PERSON span (verified ML engine id + pinned digest + min_confidence 0.40).
func phraseSpanningSidecar(t *testing.T, phrases []string) string {
	return startCountingMockSidecar(t, func(w http.ResponseWriter, r *http.Request) {
		var req redact.NERBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]redact.NERSegmentResult, len(req.Segments))
		for i, seg := range req.Segments {
			spans := []redact.NERSpanWire{}
			for _, ph := range phrases {
				from := 0
				for {
					idx := strings.Index(seg.Text[from:], ph)
					if idx < 0 {
						break
					}
					s := from + idx
					spans = append(spans, redact.NERSpanWire{Start: s, End: s + len(ph), EntityType: "PERSON", Score: 0.93})
					from = s + len(ph)
				}
			}
			results[i] = redact.NERSegmentResult{ID: seg.ID, Spans: spans}
		}
		mc := config.DefaultNERMinConfidence
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(redact.NERBatchResponse{
			Engine: config.DefaultNERAllowedEngine, ModelSHA256: config.DefaultNERExpectedModelSHA256,
			MinConfidence: &mc, Results: results,
		})
	})
}

type holdHarness struct {
	gw       *Gateway
	upstream *[]string
}

func newHoldHarness(t *testing.T, sock string) *holdHarness {
	t.Helper()
	var bodies []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(raw))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"x","choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	t.Cleanup(upstream.Close)

	cfg := config.Default()
	cfg.AllowInsecureUpstreams = true
	cfg.OpenAIUpstreamURL = upstream.URL
	cfg.AnthropicUpstreamURL = upstream.URL
	cfg.PolicyProfile = "hipaa-strict"
	cfg.NER.Enabled = true
	cfg.NER.SocketPath = sock
	cfg.NER.Timeout = 2 * time.Second
	cfg.NER.MinConfidence = 0.40

	nerClient, err := redact.NewUDSNERClient(cfg.NER)
	if err != nil {
		t.Fatalf("NewUDSNERClient: %v", err)
	}
	pol, err := policy.LoadDefault("hipaa-strict")
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	pipe := redact.NewPipelineWithPolicy(2*time.Second, cfg.TenantDictionaries, nerClient, pol)
	var auditBuf bytes.Buffer
	al, err := audit.NewLogger(&auditBuf, nil, true)
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	return &holdHarness{gw: NewWithAudit(cfg, pipe, nil, metrics.New(), nil, al), upstream: &bodies}
}

func (h *holdHarness) post(t *testing.T, path, body string) string {
	t.Helper()
	before := len(*h.upstream)
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.gw.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s status=%d body=%s", path, rec.Code, rec.Body.String())
	}
	if len(*h.upstream) != before+1 {
		t.Fatalf("expected exactly one upstream call")
	}
	return (*h.upstream)[len(*h.upstream)-1]
}

func TestCSAPR7Hold_B1_ProxyPartialOverlapPHIRedacted(t *testing.T) {
	sock := phraseSpanningSidecar(t, []string{"Johnathan E11.9 Mercer", "Robert M54.5 Chen", "Jane Z99.9 Doe"})
	h := newHoldHarness(t, sock)
	cases := []struct {
		text     string
		names    []string
		clinical string
	}{
		{"Johnathan E11.9 Mercer", []string{"Johnathan", "Mercer"}, "E11.9"},
		{"Patient Robert M54.5 Chen was discharged.", []string{"Robert", "Chen"}, "M54.5"},
		{"Jane Z99.9 Doe", []string{"Jane", "Doe"}, "Z99.9"},
	}
	for _, tc := range cases {
		body, _ := json.Marshal(map[string]any{"model": "gpt-4o", "messages": []map[string]any{{"role": "user", "content": tc.text}}})
		up := h.post(t, "/v1/chat/completions", string(body))
		for _, n := range tc.names {
			if strings.Contains(up, n) {
				t.Errorf("%q: PHI %q leaked upstream: %s", tc.text, n, up)
			}
		}
		if !strings.Contains(up, tc.clinical) {
			t.Errorf("%q: clinical code %q must remain verbatim upstream: %s", tc.text, tc.clinical, up)
		}
	}
}

var reSeqPlaceholder = regexp.MustCompile(`§P[0-9]+`)

func TestCSAPR7Hold_B3_RequestScopedMRNCoreference(t *testing.T) {
	sock := phraseSpanningSidecar(t, nil)
	h := newHoldHarness(t, sock)

	checkBoth := func(label, up string) {
		t.Helper()
		if strings.Contains(up, "61230987") {
			t.Fatalf("%s: MRN 61230987 leaked upstream: %s", label, up)
		}
		ph := reSeqPlaceholder.FindAllString(up, -1)
		if len(ph) < 2 || ph[0] != ph[1] {
			t.Fatalf("%s: expected the MRN in both fields to share one placeholder, got %v in %s", label, ph, up)
		}
	}

	// OpenAI chat: labeled in msg 1, bare in msg 2.
	up := h.post(t, "/v1/chat/completions", `{"model":"gpt-4o","messages":[{"role":"user","content":"MRN 61230987 admitted."},{"role":"user","content":"recheck 61230987"}]}`)
	checkBoth("openai forward", up)

	// Reverse order: bare in msg 1, labeled in msg 2.
	up = h.post(t, "/v1/chat/completions", `{"model":"gpt-4o","messages":[{"role":"user","content":"recheck 61230987"},{"role":"user","content":"MRN 61230987 admitted."}]}`)
	checkBoth("openai reverse", up)

	// Anthropic content blocks across messages.
	up = h.post(t, "/v1/messages", `{"model":"claude-3-5-sonnet","max_tokens":16,"messages":[{"role":"user","content":[{"type":"text","text":"recheck 61230987"}]},{"role":"user","content":[{"type":"text","text":"MRN 61230987 admitted."}]}]}`)
	checkBoth("anthropic reverse", up)

	// OpenAI Responses input items.
	up = h.post(t, "/v1/responses", `{"model":"gpt-4o","input":[{"role":"user","content":"MRN 61230987 admitted."},{"role":"user","content":[{"type":"input_text","text":"recheck 61230987"}]}]}`)
	checkBoth("responses forward", up)

	// Separate subsequent request with only the bare MRN: zero cross-request bleed.
	up = h.post(t, "/v1/chat/completions", `{"model":"gpt-4o","messages":[{"role":"user","content":"recheck 61230987"}]}`)
	if !strings.Contains(up, "61230987") {
		t.Fatalf("cross-request bleed: bare MRN in a later request was redacted from a previous request's label: %s", up)
	}
}
