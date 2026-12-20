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
	cfg.SessionTTL = 500 * time.Millisecond
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected error for session_ttl < 1s")
	}
	cfg.SessionTTL = 121 * time.Second
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected error for session_ttl > 120s")
	}
	cfg.SessionTTL = 1 * time.Second
	if err := cfg.Validate(); err != nil {
		t.Fatalf("1s should be valid, got %v", err)
	}
	cfg.SessionTTL = 120 * time.Second
	if err := cfg.Validate(); err != nil {
		t.Fatalf("120s should be valid, got %v", err)
	}
}

func TestUpstreamURLHardening(t *testing.T) {
	cfg := Default()
	cfg.OpenAIUpstreamURL = "http://api.openai.com"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected http:// upstream to be rejected when AllowInsecureUpstreams=false")
	}
	cfg.OpenAIUpstreamURL = "https://evil.example.com"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected non-allowlisted host to be rejected")
	}
	cfg.AllowInsecureUpstreams = true
	cfg.OpenAIUpstreamURL = "http://127.0.0.1:18080"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected http:// localhost allowed when AllowInsecureUpstreams=true, got %v", err)
	}
}

func TestLoadYAMLAndEnvOverride(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	content := "listen_addr: \":9090\"\nplaceholder_format: \"bracket\"\nsession_ttl: 90s\nallow_insecure_upstreams: true\ntenant_dictionaries:\n  acme:\n    case_insensitive: true\n    literals:\n      - \"Project Nighthawk\"\n"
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
