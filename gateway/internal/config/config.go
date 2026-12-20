package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	MinSessionTTL          = 1 * time.Second
	MaxSessionTTL          = 120 * time.Second // Aligned with CSA vault_max_ttl_seconds: 120
	DefaultMaxSSELineBytes = 1 << 20           // 1 MiB
)

// PlaceholderFormat identifies the reversible placeholder syntax.
type PlaceholderFormat string

const (
	FormatAngle   PlaceholderFormat = "angle"   // <P:a7f3c91e>
	FormatBracket PlaceholderFormat = "bracket" // [[PII_EMAIL_A7F3C91E]]
	FormatSection PlaceholderFormat = "section" // §Pa7f3c91e
)

// TenantDictionary defines per-tenant exact-literal redaction rules.
type TenantDictionary struct {
	CaseInsensitive bool     `yaml:"case_insensitive"`
	Literals        []string `yaml:"literals"`
}

// Config holds all runtime gateway configuration.
type Config struct {
	ListenAddr             string                      `yaml:"listen_addr"`
	AdminListenAddr        string                      `yaml:"admin_listen_addr"`
	AdminBearerToken       string                      `yaml:"admin_bearer_token"`
	OpenAIUpstreamURL      string                      `yaml:"openai_upstream_url"`
	AnthropicUpstreamURL   string                      `yaml:"anthropic_upstream_url"`
	AllowedUpstreamHosts   []string                    `yaml:"allowed_upstream_hosts"`
	AllowInsecureUpstreams bool                        `yaml:"allow_insecure_upstreams"`
	UpstreamTimeout        time.Duration               `yaml:"upstream_timeout"`
	RedactionTimeout       time.Duration               `yaml:"redaction_timeout"`
	MaxBodyBytes           int64                       `yaml:"max_body_bytes"`
	MaxSSELineBytes        int                         `yaml:"max_sse_line_bytes"`
	PlaceholderFormat      PlaceholderFormat           `yaml:"placeholder_format"`
	SessionTTL             time.Duration               `yaml:"session_ttl"`
	MaxSessions            int                         `yaml:"max_sessions"`
	MaxEntriesPerSession   int                         `yaml:"max_entries_per_session"`
	PolicyFile             string                      `yaml:"policy_file"`
	PolicyProfile          string                      `yaml:"policy_profile"`
	AuditLogPath           string                      `yaml:"audit_log_path"`
	AuditSigningKeyEnv     string                      `yaml:"audit_signing_key_env"`
	AuditRequired          bool                        `yaml:"audit_required"`
	TenantAPIKeys          map[string]string           `yaml:"tenant_api_keys"`
	TenantDictionaries     map[string]TenantDictionary `yaml:"tenant_dictionaries"`
	LogLevel               string                      `yaml:"log_level"`
}

// Default returns a production-safe zero-persistence default configuration.
func Default() *Config {
	return &Config{
		ListenAddr:             ":8080",
		AdminListenAddr:        "127.0.0.1:9090",
		OpenAIUpstreamURL:      "https://api.openai.com",
		AnthropicUpstreamURL:   "https://api.anthropic.com",
		AllowedUpstreamHosts:   []string{"api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com"},
		AllowInsecureUpstreams: false,
		UpstreamTimeout:        5 * time.Minute,
		RedactionTimeout:       250 * time.Millisecond,
		MaxBodyBytes:           16 << 20, // 16 MiB
		MaxSSELineBytes:        DefaultMaxSSELineBytes,
		PlaceholderFormat:      FormatAngle,
		SessionTTL:             60 * time.Second,
		MaxSessions:            1000,
		MaxEntriesPerSession:   10000,
		PolicyProfile:          "hipaa-strict",
		AuditSigningKeyEnv:     "AUDIT_SIGNING_KEY",
		AuditRequired:          true,
		TenantAPIKeys:          map[string]string{},
		TenantDictionaries:     map[string]TenantDictionary{},
		LogLevel:               "info",
	}
}

// Load reads optional YAML config from path, overlays environment variables, and validates.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config %q: %w", path, err)
		}
		if err := yaml.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", path, err)
		}
	}
	if err := applyEnv(cfg); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func applyEnv(cfg *Config) error {
	if v := strings.TrimSpace(os.Getenv("GATEWAY_LISTEN_ADDR")); v != "" {
		cfg.ListenAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_ADMIN_LISTEN_ADDR")); v != "" {
		cfg.AdminListenAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_ADMIN_BEARER_TOKEN")); v != "" {
		cfg.AdminBearerToken = v
	}
	if v := strings.TrimSpace(os.Getenv("OPENAI_UPSTREAM_URL")); v != "" {
		cfg.OpenAIUpstreamURL = strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(os.Getenv("ANTHROPIC_UPSTREAM_URL")); v != "" {
		cfg.AnthropicUpstreamURL = strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_ALLOWED_UPSTREAM_HOSTS")); v != "" {
		parts := strings.Split(v, ",")
		hosts := make([]string, 0, len(parts))
		for _, p := range parts {
			if h := strings.ToLower(strings.TrimSpace(p)); h != "" {
				hosts = append(hosts, h)
			}
		}
		cfg.AllowedUpstreamHosts = hosts
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_ALLOW_INSECURE_UPSTREAMS")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid GATEWAY_ALLOW_INSECURE_UPSTREAMS: %w", err)
		}
		cfg.AllowInsecureUpstreams = b
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_PLACEHOLDER_FORMAT")); v != "" {
		cfg.PlaceholderFormat = PlaceholderFormat(strings.ToLower(v))
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_REDACTION_TIMEOUT")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid GATEWAY_REDACTION_TIMEOUT: %w", err)
		}
		cfg.RedactionTimeout = d
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_SESSION_TTL")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid GATEWAY_SESSION_TTL: %w", err)
		}
		cfg.SessionTTL = d
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_MAX_SESSIONS")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid GATEWAY_MAX_SESSIONS: %w", err)
		}
		cfg.MaxSessions = n
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_MAX_ENTRIES_PER_SESSION")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid GATEWAY_MAX_ENTRIES_PER_SESSION: %w", err)
		}
		cfg.MaxEntriesPerSession = n
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_MAX_SSE_LINE_BYTES")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid GATEWAY_MAX_SSE_LINE_BYTES: %w", err)
		}
		cfg.MaxSSELineBytes = n
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_POLICY_FILE")); v != "" {
		cfg.PolicyFile = v
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_POLICY_PROFILE")); v != "" {
		cfg.PolicyProfile = v
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_AUDIT_LOG_PATH")); v != "" {
		cfg.AuditLogPath = v
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_LOG_LEVEL")); v != "" {
		cfg.LogLevel = v
	}
	return nil
}

// Validate enforces all security and operational invariants.
func (c *Config) Validate() error {
	if c.ListenAddr == "" {
		return errors.New("listen_addr must not be empty")
	}
	if c.UpstreamTimeout <= 0 {
		return errors.New("upstream_timeout must be positive")
	}
	if c.RedactionTimeout <= 0 {
		return errors.New("redaction_timeout must be positive")
	}
	if c.MaxBodyBytes <= 0 {
		return errors.New("max_body_bytes must be positive")
	}
	if c.MaxSSELineBytes <= 0 {
		c.MaxSSELineBytes = DefaultMaxSSELineBytes
	}
	switch c.PlaceholderFormat {
	case FormatAngle, FormatBracket, FormatSection:
	default:
		return fmt.Errorf("unsupported placeholder_format %q (must be angle, bracket, or section)", c.PlaceholderFormat)
	}
	if c.SessionTTL < MinSessionTTL || c.SessionTTL > MaxSessionTTL {
		return fmt.Errorf("session_ttl must be between %s and %s (got %s)", MinSessionTTL, MaxSessionTTL, c.SessionTTL)
	}
	if c.MaxSessions <= 0 {
		return errors.New("max_sessions must be positive")
	}
	if c.MaxEntriesPerSession <= 0 {
		return errors.New("max_entries_per_session must be positive")
	}
	if err := c.ValidateUpstreamURL("openai_upstream_url", c.OpenAIUpstreamURL); err != nil {
		return err
	}
	if err := c.ValidateUpstreamURL("anthropic_upstream_url", c.AnthropicUpstreamURL); err != nil {
		return err
	}
	return nil
}

// ValidateUpstreamURL enforces HTTPS-only (unless AllowInsecureUpstreams is true)
// and verifies the host is in AllowedUpstreamHosts (unless AllowInsecureUpstreams is true).
func (c *Config) ValidateUpstreamURL(name, raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("%s must not be empty", name)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", name, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" {
		if !(c.AllowInsecureUpstreams && scheme == "http") {
			return fmt.Errorf("%s must use https scheme (got %q)", name, u.Scheme)
		}
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return fmt.Errorf("%s must include a host", name)
	}
	if !c.AllowInsecureUpstreams && !c.IsAllowedUpstreamHost(host) {
		return fmt.Errorf("%s host %q is not in allowed_upstream_hosts", name, host)
	}
	return nil
}

// IsAllowedUpstreamHost checks whether host matches AllowedUpstreamHosts (case-insensitive).
func (c *Config) IsAllowedUpstreamHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	for _, allowed := range c.AllowedUpstreamHosts {
		if strings.ToLower(strings.TrimSpace(allowed)) == h {
			return true
		}
	}
	return false
}
