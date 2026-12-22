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
	if cfg.VaultLifecycle != VaultLifecyclePerRequest {
		t.Fatalf("expected default vault_lifecycle=per_request, got %s", cfg.VaultLifecycle)
	}
	if cfg.PlaceholderFormat != FormatSectionSeq {
		t.Fatalf("expected default placeholder_format=section_seq, got %s", cfg.PlaceholderFormat)
	}
	if cfg.PerRequestVaultTTL > MaxPerRequestVaultTTL {
		t.Fatalf("default per_request_vault_ttl %s exceeds hard cap %s", cfg.PerRequestVaultTTL, MaxPerRequestVaultTTL)
	}
}

func TestPerRequestVaultTTLBounds(t *testing.T) {
	cfg := Default()
	cfg.PerRequestVaultTTL = 500 * time.Millisecond
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected error for per_request_vault_ttl < 1s")
	}
	cfg.PerRequestVaultTTL = 121 * time.Second
	if err := cfg.Validate(); err == nil {
		t.Fatalf("expected error for per_request_vault_ttl > 120s")
	}
	cfg.PerRequestVaultTTL = 1 * time.Second
	if err := cfg.Validate(); err != nil {
		t.Fatalf("1s should be valid, got %v", err)
	}
	cfg.PerRequestVaultTTL = 120 * time.Second
	if err := cfg.Validate(); err != nil {
		t.Fatalf("120s should be valid, got %v", err)
	}
}

func TestRetiredPlaceholderFormatsRejected(t *testing.T) {
	for _, retired := range []PlaceholderFormat{"angle", "bracket", "section", "<P:8hex>", "[[PII_TYPE_4HEX]]"} {
		cfg := Default()
		cfg.PlaceholderFormat = retired
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected retired/unsupported placeholder_format %q to be rejected", retired)
		}
	}
}

func TestSessionModeHardValidation(t *testing.T) {
	// 1. Sequential §P<seq> MUST be rejected when session mode is enabled.
	cfg := Default()
	cfg.SessionModeEnabled = true
	cfg.PlaceholderFormat = FormatSectionSeq
	cfg.TenantAPIKeys = map[string]string{"key-acme": "acme"}
	cfg.SessionTTL = 30 * time.Minute
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected section_seq (§P<seq>) to be rejected in session mode")
	}

	// Also rejected when enabled via vault_lifecycle: "session".
	cfg2 := Default()
	cfg2.VaultLifecycle = VaultLifecycleSession
	cfg2.PlaceholderFormat = FormatSectionSeq
	cfg2.TenantAPIKeys = map[string]string{"key-acme": "acme"}
	cfg2.SessionTTL = 30 * time.Minute
	if err := cfg2.Validate(); err == nil {
		t.Fatal("expected section_seq to be rejected when vault_lifecycle=session")
	}

	// 2. Session mode MUST be rejected when no tenant API keys are configured.
	cfgNoKeys := Default()
	cfgNoKeys.SessionModeEnabled = true
	cfgNoKeys.PlaceholderFormat = FormatSectionHex
	cfgNoKeys.TenantAPIKeys = map[string]string{}
	cfgNoKeys.SessionTTL = 30 * time.Minute
	if err := cfgNoKeys.Validate(); err == nil {
		t.Fatal("expected session mode without tenant_api_keys to be rejected")
	}

	// 3. Session TTL must be within [15m, 60m].
	cfgShortTTL := Default()
	cfgShortTTL.SessionModeEnabled = true
	cfgShortTTL.PlaceholderFormat = FormatSectionHex
	cfgShortTTL.TenantAPIKeys = map[string]string{"key-acme": "acme"}
	cfgShortTTL.SessionTTL = 14 * time.Minute
	if err := cfgShortTTL.Validate(); err == nil {
		t.Fatal("expected session_ttl < 15m to be rejected")
	}

	cfgLongTTL := Default()
	cfgLongTTL.SessionModeEnabled = true
	cfgLongTTL.PlaceholderFormat = FormatSectionHex
	cfgLongTTL.TenantAPIKeys = map[string]string{"key-acme": "acme"}
	cfgLongTTL.SessionTTL = 61 * time.Minute
	if err := cfgLongTTL.Validate(); err == nil {
		t.Fatal("expected session_ttl > 60m to be rejected")
	}

	// 4. Valid session mode passes.
	cfgValid := Default()
	cfgValid.VaultLifecycle = VaultLifecycleSession
	cfgValid.PlaceholderFormat = FormatSectionHex
	cfgValid.TenantAPIKeys = map[string]string{"key-acme": "acme"}
	cfgValid.SessionTTL = 15 * time.Minute
	if err := cfgValid.Validate(); err != nil {
		t.Fatalf("expected valid 15m session config to pass, got %v", err)
	}
	cfgValid.SessionTTL = 60 * time.Minute
	if err := cfgValid.Validate(); err != nil {
		t.Fatalf("expected valid 60m session config to pass, got %v", err)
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
	content := "listen_addr: \":9090\"\nplaceholder_format: \"section_seq\"\nper_request_vault_ttl: 90s\nallow_insecure_upstreams: true\ntenant_dictionaries:\n  acme:\n    case_insensitive: true\n    literals:\n      - \"Project Nighthawk\"\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENAI_UPSTREAM_URL", "http://127.0.0.1:18080/")
	t.Setenv("GATEWAY_PLACEHOLDER_FORMAT", "section_hex")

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
	if cfg.PlaceholderFormat != FormatSectionHex {
		t.Fatalf("expected env override section_hex, got %s", cfg.PlaceholderFormat)
	}
	if len(cfg.TenantDictionaries["acme"].Literals) != 1 {
		t.Fatalf("expected acme tenant dictionary")
	}
}
