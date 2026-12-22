package config

import (
	"os"
	"path/filepath"
	"testing"

	"compliance-gateway/gateway/internal/policy"
)

// CSA B2: under hipaa-strict (ner_required: true) any weakening override of
// allowed_engines, expected_model_sha256, or min_confidence must be rejected at
// startup, whether it comes from YAML or GATEWAY_NER_* env vars.
func TestCSAB2RegulatedNERVerificationLocked(t *testing.T) {
	hipaa, err := policy.LoadDefault("hipaa-strict")
	if err != nil {
		t.Fatal(err)
	}
	gen, err := policy.LoadDefault("enterprise-general")
	if err != nil {
		t.Fatal(err)
	}
	if !hipaa.NERRequired || gen.NERRequired {
		t.Fatalf("unexpected policy ner_required flags: hipaa=%v general=%v", hipaa.NERRequired, gen.NERRequired)
	}
	writeCfg := func(t *testing.T, body string) string {
		p := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	clearEnv := func(t *testing.T) {
		for _, k := range []string{"GATEWAY_NER_ALLOWED_ENGINES", "GATEWAY_NER_EXPECTED_MODEL_SHA256", "GATEWAY_NER_MIN_CONFIDENCE"} {
			t.Setenv(k, "")
			os.Unsetenv(k)
		}
	}
	wrongSHA := "0000000000000000000000000000000000000000000000000000000000000001"

	type tc struct {
		name string
		yaml string
		env  map[string]string
	}
	rejected := []tc{
		{"yaml_allowed_engines_empty", "ner:\n  allowed_engines: []\n", nil},
		{"yaml_allowed_engines_foreign", "ner:\n  allowed_engines: [\"onnx-deberta-v3-int8\"]\n", nil},
		{"yaml_allowed_engines_extra", "ner:\n  allowed_engines: [\"onnx-gliner-small-v2.1-int8\", \"baseline-pure-go-v0.1\"]\n", nil},
		{"yaml_expected_sha_mismatch", "ner:\n  expected_model_sha256: \"" + wrongSHA + "\"\n", nil},
		{"yaml_min_confidence_above_floor", "ner:\n  min_confidence: 0.70\n", nil},
		{"env_allowed_engines_foreign", "", map[string]string{"GATEWAY_NER_ALLOWED_ENGINES": "onnx-deberta-v3-int8"}},
		{"env_allowed_engines_extra", "", map[string]string{"GATEWAY_NER_ALLOWED_ENGINES": "onnx-gliner-small-v2.1-int8,baseline-pure-go-v0.1"}},
		{"env_expected_sha_mismatch", "", map[string]string{"GATEWAY_NER_EXPECTED_MODEL_SHA256": wrongSHA}},
		{"env_min_confidence_above_floor", "", map[string]string{"GATEWAY_NER_MIN_CONFIDENCE": "0.55"}},
	}
	for _, c := range rejected {
		t.Run("hipaa_rejects_"+c.name, func(t *testing.T) {
			clearEnv(t)
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			cfg, err := Load(writeCfg(t, c.yaml))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if err := cfg.ValidateNERVerificationAgainstPolicy(hipaa.ProfileID, hipaa.NERRequired); err == nil {
				t.Fatalf("expected startup rejection for %s (engines=%v sha=%s min=%v)", c.name, cfg.NER.AllowedEngines, cfg.NER.ExpectedModelSHA256, cfg.NER.MinConfidence)
			}
		})
		t.Run("enterprise_general_allows_"+c.name, func(t *testing.T) {
			clearEnv(t)
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			cfg, err := Load(writeCfg(t, c.yaml))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if err := cfg.ValidateNERVerificationAgainstPolicy(gen.ProfileID, gen.NERRequired); err != nil {
				t.Fatalf("enterprise-general must remain configurable: %v", err)
			}
		})
	}

	t.Run("hipaa_defaults_accepted", func(t *testing.T) {
		clearEnv(t)
		cfg, err := Load("")
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.ValidateNERVerificationAgainstPolicy(hipaa.ProfileID, hipaa.NERRequired); err != nil {
			t.Fatalf("defaults must be accepted: %v", err)
		}
	})
	t.Run("hipaa_lower_min_confidence_accepted", func(t *testing.T) {
		clearEnv(t)
		cfg, err := Load(writeCfg(t, "ner:\n  min_confidence: 0.30\n"))
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.ValidateNERVerificationAgainstPolicy(hipaa.ProfileID, hipaa.NERRequired); err != nil {
			t.Fatalf("lowering min_confidence is stricter, not weaker: %v", err)
		}
	})
}
