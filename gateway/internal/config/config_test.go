package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultConfigValid(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Default() should be valid, got %v", err)
	}
}

func TestSessionTTLBounds(t *testing.T) {
	cfg := Default()
	cfg.SessionTTL = 5 * time.Minute
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected error for session_ttl < 15m")
	}
	cfg.SessionTTL = 90 * time.Minute
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected error for session_ttl > 60m")
	}
	cfg.SessionTTL = 15 * time.Minute
	if err := cfg.Validate(); err != nil {
		t.Fatalf("15m should be valid, got %v", err)
	}
	cfg.SessionTTL = 60 * time.Minute
	if err := cfg.Validate(); err != nil {
		t.Fatalf("60m should be valid, got %v", err)
	}
}

func TestLoadYAMLAndEnvOverride(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	content := `
listen_addr: ":9090"
placeholder_format: "bracket"
session_ttl: 45m
tenant_dictionaries:
  acme:
    case_insensitive: true
    literals:
      - "Project Nighthawk"
`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENAI_UPSTREAM_URL", "http://127.0.0.1:18080/")
	t.Setenv("GATEWAY_PLACEHOLDER_FORMAT", "section")

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.ListenAddr != ":9090" {
		t.Fatalf("expected :9090, got %s", cfg.ListenAddr)
	}
	if cfg.OpenAIUpstreamURL != "http://127.0.0.1:18080" {
		t.Fatalf("expected trimmed upstream URL, got %s", cfg.OpenAIUpstreamURL)
	}
	if cfg.PlaceholderFormat != FormatSection {
		t.Fatalf("expected env override section, got %s", cfg.PlaceholderFormat)
	}
	if len(cfg.TenantDictionaries["acme"].Literals) != 1 {
		t.Fatalf("expected acme tenant dictionary")
	}
}
