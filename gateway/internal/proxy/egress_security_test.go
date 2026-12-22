package proxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/metrics"
	"compliance-gateway/gateway/internal/policy"
	"compliance-gateway/gateway/internal/redact"
)

// TestB2GatewayNERRequiredFloorSurvivesWithPolicy proves GATEWAY_NER_REQUIRED=true is not
// silently dropped when the request pipeline is re-bound (WithPolicy) to a non-regulated pack.
func TestB2GatewayNERRequiredFloorSurvivesWithPolicy(t *testing.T) {
	tru, fls := true, false

	run := func(t *testing.T, nerRequired *bool, perKey bool) (int, int32, string) {
		var upstreamCalls atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstreamCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{\"id\":\"ok\",\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"done\"}}]}"))
		}))
		defer upstream.Close()

		reg, err := policy.NewPackRegistry("")
		if err != nil {
			t.Fatal(err)
		}
		hipaaPol, err := reg.Compose([]string{"hipaa-phi"})
		if err != nil {
			t.Fatal(err)
		}
		legalPol, err := reg.Compose([]string{"legal-nda"})
		if err != nil {
			t.Fatal(err)
		}
		if legalPol.NERRequired || legalPol.Regulated {
			t.Fatal("legal-nda must be non-regulated with ner_required=false")
		}

		cfg := config.Default()
		cfg.AllowInsecureUpstreams = true
		cfg.OpenAIUpstreamURL = upstream.URL
		cfg.NER.Enabled = true
		cfg.NER.SocketPath = filepath.Join(t.TempDir(), "ner-down.sock")
		cfg.NER.Required = nerRequired

		startupPol := legalPol
		if perKey {
			startupPol = hipaaPol
			cfg.APIKeys = []config.APIKeyConfig{{
				KeyID: "k_legal_b2", Secret: "sec_legal_b2_secret", TenantID: "legal", Packs: []string{"legal-nda"}, Mode: config.KeyModeRedact,
			}}
		}
		nerClient, err := redact.NewUDSNERClient(cfg.NER)
		if err != nil {
			t.Fatal(err)
		}
		pipeline := redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, nerClient, startupPol)
		pipeline.SetNERRequired(cfg.EffectiveNERRequired(startupPol.NERRequired || startupPol.Regulated))

		var auditBuf bytes.Buffer
		al, err := audit.NewLogger(&auditBuf, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		gw := NewWithAudit(cfg, pipeline, nil, metrics.New(), nil, al)
		gw.SetPackRegistry(reg)
		if perKey {
			km, err := NewKeyManager(cfg, hipaaPol, reg)
			if err != nil {
				t.Fatal(err)
			}
			gw.SetKeyManager(km)
		} else {
			// Live admin swap to legal-nda: active policy differs from the startup pipeline policy.
			gw.SwapActivePolicy(legalPol)
			if startupPol == legalPol {
				gw.pipeline = redact.NewPipelineWithPolicy(cfg.RedactionTimeout, nil, nerClient, hipaaPol)
			}
		}

		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
			bytes.NewBufferString("{\"model\":\"gpt-4o\",\"messages\":[{\"role\":\"user\",\"content\":\"Counsel Jane Doe signed the NDA.\"}]}"))
		req.Header.Set("Content-Type", "application/json")
		if perKey {
			req.Header.Set(HeaderGatewayAPIKey, "sec_legal_b2_secret")
		}
		rec := httptest.NewRecorder()
		gw.Handler().ServeHTTP(rec, req)
		return rec.Code, upstreamCalls.Load(), auditBuf.String()
	}

	for _, perKey := range []bool{false, true} {
		name := "active_policy_swap_to_legal_nda"
		if perKey {
			name = "per_key_legal_nda"
		}
		t.Run(name+"/ner_required_true_fails_closed_503", func(t *testing.T) {
			code, calls, auditLog := run(t, &tru, perKey)
			if code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503", code)
			}
			if calls != 0 {
				t.Fatalf("upstream calls = %d, want 0", calls)
			}
			if !bytes.Contains([]byte(auditLog), []byte("\"action_taken\":\"FAILED_CLOSED\"")) {
				t.Fatalf("expected FAILED_CLOSED audit record, got %s", auditLog)
			}
		})
		t.Run(name+"/ner_required_unset_keeps_policy_default", func(t *testing.T) {
			code, calls, _ := run(t, nil, perKey)
			if code != http.StatusOK || calls != 1 {
				t.Fatalf("status = %d upstream calls = %d, want 200/1 (legal-nda default ner_required=false)", code, calls)
			}
		})
		t.Run(name+"/ner_required_false_keeps_policy_default", func(t *testing.T) {
			code, _, _ := run(t, &fls, perKey)
			if code != http.StatusOK {
				t.Fatalf("status = %d, want 200", code)
			}
		})
	}
}
