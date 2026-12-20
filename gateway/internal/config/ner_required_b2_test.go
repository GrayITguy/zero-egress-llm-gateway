package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"compliance-gateway/gateway/internal/policy"
)

func TestB2RegulatedNERRequiredCannotBeDowngraded(t *testing.T) {
	hipaa, err := policy.LoadDefault("hipaa-strict")
	if err != nil {
		t.Fatalf("load hipaa-strict: %v", err)
	}
	if !hipaa.NERRequired {
		t.Fatalf("hipaa-strict must set ner_required: true")
	}
	gen, err := policy.LoadDefault("enterprise-general")
	if err != nil {
		t.Fatalf("load enterprise-general: %v", err)
	}

	writeCfg := func(t *testing.T, body string) string {
		p := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("unset_inherits_policy_true", func(t *testing.T) {
		os.Unsetenv("GATEWAY_NER_REQUIRED")
		cfg, err := Load(writeCfg(t, "ner:\n  enabled: true\n"))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.NER.Required != nil {
			t.Fatalf("unset ner.required must stay nil, got %v", *cfg.NER.Required)
		}
		if err := cfg.ValidateNERRequiredAgainstPolicy(hipaa.ProfileID, hipaa.NERRequired); err != nil {
			t.Fatalf("unset must inherit policy true: %v", err)
		}
		if !cfg.EffectiveNERRequired(hipaa.NERRequired) {
			t.Fatalf("effective ner_required must be true")
		}
	})

	t.Run("yaml_false_rejected_under_hipaa", func(t *testing.T) {
		os.Unsetenv("GATEWAY_NER_REQUIRED")
		cfg, err := Load(writeCfg(t, "ner:\n  required: false\n"))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		err = cfg.ValidateNERRequiredAgainstPolicy(hipaa.ProfileID, hipaa.NERRequired)
		if err == nil || !strings.Contains(err.Error(), "ner_required: true") {
			t.Fatalf("expected startup rejection, got %v", err)
		}
		if !cfg.EffectiveNERRequired(hipaa.NERRequired) {
			t.Fatalf("defense in depth: explicit false must not downgrade policy true")
		}
	})

	t.Run("env_false_rejected_under_hipaa", func(t *testing.T) {
		t.Setenv("GATEWAY_NER_REQUIRED", "false")
		cfg, err := Load(writeCfg(t, "ner:\n  enabled: true\n"))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if err := cfg.ValidateNERRequiredAgainstPolicy(hipaa.ProfileID, hipaa.NERRequired); err == nil {
			t.Fatalf("expected startup rejection for GATEWAY_NER_REQUIRED=false")
		}
	})

	t.Run("env_false_allowed_under_non_regulated", func(t *testing.T) {
		t.Setenv("GATEWAY_NER_REQUIRED", "false")
		cfg, err := Load("")
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if err := cfg.ValidateNERRequiredAgainstPolicy(gen.ProfileID, gen.NERRequired); err != nil {
			t.Fatalf("non-regulated profile may set false: %v", err)
		}
		if cfg.EffectiveNERRequired(gen.NERRequired) {
			t.Fatalf("enterprise-general with explicit false stays false")
		}
	})

	t.Run("explicit_true_tightens_non_regulated", func(t *testing.T) {
		t.Setenv("GATEWAY_NER_REQUIRED", "true")
		cfg, err := Load("")
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if !cfg.EffectiveNERRequired(gen.NERRequired) {
			t.Fatalf("explicit true must tighten non-regulated profile")
		}
	})
}
