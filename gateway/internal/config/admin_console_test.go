package config

import (
	"strings"
	"testing"
)

func TestM3AdminConsoleFailClosedAndKeyReuseAndLoopback(t *testing.T) {
	// 1. Unset token -> disabled (enabled=false, err=nil)
	t.Setenv("GATEWAY_ADMIN_TOKEN", "")
	cfg := Default()
	tok, enabled, err := cfg.ValidateAdminConsole()
	if err != nil || enabled || tok != nil {
		t.Fatalf("expected disabled when token unset, got enabled=%v err=%v", enabled, err)
	}

	// 2. Short token (< 32 bytes) -> disabled
	t.Setenv("GATEWAY_ADMIN_TOKEN", "too-short-token-31-bytes-123456")
	tok, enabled, err = cfg.ValidateAdminConsole()
	if err != nil || enabled || tok != nil {
		t.Fatalf("expected disabled when token < 32 bytes, got enabled=%v err=%v", enabled, err)
	}

	validTok := "admin-token-with-32-plus-bytes-secret-value-0123456789"
	t.Setenv("GATEWAY_ADMIN_TOKEN", validTok)

	// 3. Valid token on default 127.0.0.1:8081 -> enabled
	tok, enabled, err = cfg.ValidateAdminConsole()
	if err != nil || !enabled || string(tok) != validTok {
		t.Fatalf("expected enabled on loopback, got enabled=%v err=%v", enabled, err)
	}

	// 4. Key reuse against AUDIT_SIGNING_KEY -> rejected!
	t.Setenv("AUDIT_SIGNING_KEY", validTok)
	if _, _, err := cfg.ValidateAdminConsole(); err == nil || !strings.Contains(err.Error(), "must not reuse") {
		t.Fatalf("expected error on AUDIT_SIGNING_KEY reuse, got: %v", err)
	}
	t.Setenv("AUDIT_SIGNING_KEY", "distinct-audit-signing-key-32-bytes-minimum-abcdef")

	// 5. Key reuse against tenant_api_keys -> rejected!
	cfg.TenantAPIKeys = map[string]string{validTok: "acme"}
	if _, _, err := cfg.ValidateAdminConsole(); err == nil || !strings.Contains(err.Error(), "must not reuse") {
		t.Fatalf("expected error on tenant_api_keys reuse, got: %v", err)
	}
	cfg.TenantAPIKeys = map[string]string{}

	// 6. Key reuse against structured api_keys -> rejected!
	cfg.APIKeys = []APIKeyConfig{{KeyID: "k1", Secret: validTok, TenantID: "acme"}}
	if _, _, err := cfg.ValidateAdminConsole(); err == nil || !strings.Contains(err.Error(), "must not reuse") {
		t.Fatalf("expected error on api_keys reuse, got: %v", err)
	}
	cfg.APIKeys = nil

	// 7. Non-loopback 0.0.0.0:8081 without allow_non_loopback -> rejected!
	cfg.Admin.ListenAddr = "0.0.0.0:8081"
	cfg.Admin.AllowNonLoopback = false
	if _, _, err := cfg.ValidateAdminConsole(); err == nil {
		t.Fatal("expected non-loopback bind without allow_non_loopback to be rejected")
	}

	// 8. Non-loopback with allow_non_loopback=true but NO TLS -> rejected!
	cfg.Admin.AllowNonLoopback = true
	if _, _, err := cfg.ValidateAdminConsole(); err == nil {
		t.Fatal("expected non-loopback bind without TLS cert/key to be rejected")
	}

	// 9. Non-loopback with allow_non_loopback=true AND TLS cert+key -> accepted!
	cfg.Admin.TLS.CertFile = "/etc/certs/admin.crt"
	cfg.Admin.TLS.KeyFile = "/etc/certs/admin.key"
	if _, enabled, err := cfg.ValidateAdminConsole(); err != nil || !enabled {
		t.Fatalf("expected non-loopback + TLS to succeed, got enabled=%v err=%v", enabled, err)
	}
}
