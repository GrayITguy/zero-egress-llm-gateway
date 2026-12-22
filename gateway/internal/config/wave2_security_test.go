package config

import (
	"os"
	"path/filepath"
	"testing"
)

// Security gate: existing configs omitting generativelanguage.googleapis.com from
// allowed_upstream_hosts must still start; explicit Gemini config or allowlisted host enforce it.
func TestSecurity_GeminiAllowlistStartupCompatibility(t *testing.T) {
	write := func(t *testing.T, body string) string {
		p := filepath.Join(t.TempDir(), "gw.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	t.Setenv("GATEWAY_GEMINI_UPSTREAM_URL", "")
	t.Setenv("GATEWAY_ALLOWED_UPSTREAM_HOSTS", "")

	cfg, err := Load(write(t, "allowed_upstream_hosts:\n  - api.openai.com\n  - api.anthropic.com\n"))
	if err != nil {
		t.Fatalf("legacy allowlist without Gemini host must start: %v", err)
	}
	if cfg.GeminiUpstreamAllowed() {
		t.Fatalf("Gemini host not allowlisted => route must be disallowed")
	}

	if _, err := Load(write(t, "allowed_upstream_hosts:\n  - api.openai.com\ngemini_upstream_url: https://gemini.example.com\n")); err == nil {
		t.Fatalf("explicit gemini_upstream_url with non-allowlisted host must fail startup")
	}

	cfg2, err := Load(write(t, "allowed_upstream_hosts:\n  - api.openai.com\n  - api.anthropic.com\n  - generativelanguage.googleapis.com\n"))
	if err != nil || !cfg2.GeminiUpstreamAllowed() {
		t.Fatalf("allowlisted Gemini host should start and be allowed: %v", err)
	}
}
