package config

import (
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	MinPerRequestVaultTTL         = 1 * time.Second
	MaxPerRequestVaultTTL         = 120 * time.Second                                                  // Hard cap per CSA vault_max_ttl_seconds: 120
	MinSessionTTL                 = 15 * time.Minute                                                   // CSA session_ttl_min_minutes: 15 (absolute, non-sliding)
	MaxSessionTTL                 = 60 * time.Minute                                                   // CSA session_ttl_max_minutes: 60 (absolute, non-sliding)
	DefaultMaxSSELineBytes        = 1 << 20                                                            // 1 MiB
	DefaultNERTimeout             = 150 * time.Millisecond                                             // End-to-end connect + write + read deadline
	MaxNERTimeout                 = 2 * time.Second                                                    // Hard upper bound for NER RPC deadline
	DefaultNERMaxRequestBytes     = 256 << 10                                                          // 256 KiB max UDS request body
	DefaultNERMaxResponseBytes    = 256 << 10                                                          // 256 KiB max UDS response body
	DefaultNERMaxSpansPerSegment  = 512                                                                // Max spans accepted per segment
	DefaultNERMinConfidence       = 0.40                                                               // Default NER confidence threshold (aligned with hipaa-strict & ML Eval)
	DefaultNERExpectedModelSHA256 = "c76c90920547fd937aaf505e7f2de5ec73168bf1c25abbb55a298104cb061400" // Pinned gliner_small-v2.1 model_int8.onnx
	DefaultNERAllowedEngine       = "onnx-gliner-small-v2.1-int8"
)

// PlaceholderFormat identifies the canonical reversible placeholder syntax.
// Retired formats (angle, bracket) are rejected by config validation.
type PlaceholderFormat string

const (
	FormatSectionSeq PlaceholderFormat = "section_seq" // §P<seq> (e.g. §P1, §P2) — default for per_request
	FormatSectionHex PlaceholderFormat = "section_hex" // §<8hex> (e.g. §a7f3c910) — required for session mode
)

// VaultLifecycle identifies whether the ephemeral RAM vault is scoped to a single request or an opt-in session.
type VaultLifecycle string

const (
	VaultLifecyclePerRequest VaultLifecycle = "per_request"
	VaultLifecycleSession    VaultLifecycle = "session"
)

// NERConfig configures the optional/regulated Tier 2 NER Unix-domain-socket sidecar.
type NERConfig struct {
	Enabled              bool          `yaml:"enabled"`
	Required             *bool         `yaml:"required"` // nil = inherit from active policy profile (true for hipaa-strict)
	SocketPath           string        `yaml:"socket_path"`
	Timeout              time.Duration `yaml:"timeout"`
	MaxRequestBytes      int64         `yaml:"max_request_bytes"`
	MaxResponseBytes     int64         `yaml:"max_response_bytes"`
	MaxSpansPerSegment   int           `yaml:"max_spans_per_segment"`
	MinConfidence        float64       `yaml:"min_confidence"`
	AllowedEntityTypes   []string      `yaml:"allowed_entity_types"`
	StaticSystemPrefixes []string      `yaml:"static_system_prefixes"`
	StaticSystemSHA256s  []string      `yaml:"static_system_sha256s"`
	AllowedEngines       []string      `yaml:"allowed_engines"`
	ExpectedModelSHA256  string        `yaml:"expected_model_sha256"`
}

// DefaultNERConfig returns production-safe defaults for the Tier 2 NER sidecar client.
func DefaultNERConfig() NERConfig {
	return NERConfig{
		Enabled:             false,
		Required:            nil, // inherit from policy profile (true for hipaa-strict)
		SocketPath:          "",
		Timeout:             DefaultNERTimeout,
		MaxRequestBytes:     DefaultNERMaxRequestBytes,
		MaxResponseBytes:    DefaultNERMaxResponseBytes,
		MaxSpansPerSegment:  DefaultNERMaxSpansPerSegment,
		MinConfidence:       DefaultNERMinConfidence,
		AllowedEngines:      []string{DefaultNERAllowedEngine},
		ExpectedModelSHA256: DefaultNERExpectedModelSHA256,
	}
}

// EffectiveNERRequired returns whether Tier 2 NER failures must fail closed (HTTP 503).
// An explicit ner.required / GATEWAY_NER_REQUIRED value may only make enforcement stricter:
// it can never downgrade a policy profile that sets ner_required: true (see
// ValidateNERRequiredAgainstPolicy, which rejects such downgrades at startup).
func (c *Config) EffectiveNERRequired(policyNERRequired bool) bool {
	if policyNERRequired {
		return true
	}
	if c != nil && c.NER.Required != nil {
		return *c.NER.Required
	}
	return policyNERRequired
}

// ValidateNERRequiredAgainstPolicy fails closed at startup when the active policy requires
// Tier 2 NER (e.g. hipaa-strict) but the operator explicitly set ner.required: false in YAML
// or GATEWAY_NER_REQUIRED=false. Unset values inherit the policy's ner_required: true.
func (c *Config) ValidateNERRequiredAgainstPolicy(profileID string, policyNERRequired bool) error {
	if policyNERRequired && c != nil && c.NER.Required != nil && !*c.NER.Required {
		return fmt.Errorf("ner.required=false (config ner.required or GATEWAY_NER_REQUIRED) is forbidden: policy profile %q sets ner_required: true and cannot be downgraded to Tier-1-only", profileID)
	}
	return nil
}

// ValidateNERVerificationAgainstPolicy locks the regulated Tier 2 verification
// settings at startup (CSA B2). When the active policy sets ner_required: true
// (e.g. hipaa-strict), any config/env override that weakens verification fails
// closed with a startup error:
//   - ner.allowed_engines empty, or containing anything other than the approved
//     regulated engine(s) (DefaultNERAllowedEngine);
//   - ner.expected_model_sha256 not equal to the pinned regulated model digest;
//   - ner.min_confidence above the regulated floor (DefaultNERMinConfidence).
//
// Non-regulated profiles (ner_required: false, e.g. enterprise-general) remain
// fully configurable.
func (c *Config) ValidateNERVerificationAgainstPolicy(profileID string, policyNERRequired bool) error {
	if !policyNERRequired || c == nil {
		return nil
	}
	if len(c.NER.AllowedEngines) == 0 {
		return fmt.Errorf("ner.allowed_engines is empty: policy profile %q (ner_required: true) requires exactly the approved regulated engine %q", profileID, DefaultNERAllowedEngine)
	}
	for _, eng := range c.NER.AllowedEngines {
		if strings.TrimSpace(eng) != DefaultNERAllowedEngine {
			return fmt.Errorf("ner.allowed_engines contains %q: policy profile %q (ner_required: true) permits only the approved regulated engine %q", eng, profileID, DefaultNERAllowedEngine)
		}
	}
	got := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(c.NER.ExpectedModelSHA256)), "sha256:")
	if subtle.ConstantTimeCompare([]byte(got), []byte(DefaultNERExpectedModelSHA256)) != 1 {
		return fmt.Errorf("ner.expected_model_sha256 does not match the pinned regulated model digest: policy profile %q (ner_required: true) forbids overriding it", profileID)
	}
	if c.NER.MinConfidence > DefaultNERMinConfidence {
		return fmt.Errorf("ner.min_confidence=%v exceeds the regulated floor %v: policy profile %q (ner_required: true) forbids raising the Tier 2 confidence threshold", c.NER.MinConfidence, DefaultNERMinConfidence, profileID)
	}
	return nil
}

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
	VaultLifecycle         VaultLifecycle              `yaml:"vault_lifecycle"`
	SessionModeEnabled     bool                        `yaml:"session_mode_enabled"`
	PlaceholderFormat      PlaceholderFormat           `yaml:"placeholder_format"`
	PerRequestVaultTTL     time.Duration               `yaml:"per_request_vault_ttl"`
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
	NER                    NERConfig                   `yaml:"ner"`
	LogLevel               string                      `yaml:"log_level"`
}

// Default returns a production-safe zero-persistence default configuration.
// Default lifecycle is per_request with §P<seq> placeholders and a <=120s RAM vault.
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
		VaultLifecycle:         VaultLifecyclePerRequest,
		SessionModeEnabled:     false,
		PlaceholderFormat:      FormatSectionSeq,
		PerRequestVaultTTL:     60 * time.Second,
		SessionTTL:             30 * time.Minute,
		MaxSessions:            1000,
		MaxEntriesPerSession:   10000,
		PolicyProfile:          "hipaa-strict",
		AuditSigningKeyEnv:     "AUDIT_SIGNING_KEY",
		AuditRequired:          true,
		TenantAPIKeys:          map[string]string{},
		TenantDictionaries:     map[string]TenantDictionary{},
		NER:                    DefaultNERConfig(),
		LogLevel:               "info",
	}
}

// IsSessionMode reports whether opt-in multi-turn session vaults are enabled.
func (c *Config) IsSessionMode() bool {
	return c.SessionModeEnabled || c.VaultLifecycle == VaultLifecycleSession
}

// Load reads optional YAML config from path, overlays environment variables, and validates.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path != "" {
		// #nosec G304 -- operator-configured startup config file path.
		raw, err := os.ReadFile(filepath.Clean(path))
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

func normalizePlaceholderFormat(f PlaceholderFormat) PlaceholderFormat {
	s := strings.TrimSpace(string(f))
	switch strings.ToLower(s) {
	case "section_seq", "§p<seq>":
		return FormatSectionSeq
	case "section_hex", "§<8hex>":
		return FormatSectionHex
	default:
		return PlaceholderFormat(strings.ToLower(s))
	}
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
	if v := strings.TrimSpace(os.Getenv("GATEWAY_VAULT_LIFECYCLE")); v != "" {
		cfg.VaultLifecycle = VaultLifecycle(strings.ToLower(v))
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_SESSION_MODE_ENABLED")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid GATEWAY_SESSION_MODE_ENABLED: %w", err)
		}
		cfg.SessionModeEnabled = b
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_PLACEHOLDER_FORMAT")); v != "" {
		cfg.PlaceholderFormat = normalizePlaceholderFormat(PlaceholderFormat(v))
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_REDACTION_TIMEOUT")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid GATEWAY_REDACTION_TIMEOUT: %w", err)
		}
		cfg.RedactionTimeout = d
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_PER_REQUEST_VAULT_TTL")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid GATEWAY_PER_REQUEST_VAULT_TTL: %w", err)
		}
		cfg.PerRequestVaultTTL = d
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
	if v := strings.TrimSpace(os.Getenv("GATEWAY_NER_ENABLED")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid GATEWAY_NER_ENABLED: %w", err)
		}
		cfg.NER.Enabled = b
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_NER_REQUIRED")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid GATEWAY_NER_REQUIRED: %w", err)
		}
		cfg.NER.Required = &b
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_NER_SOCKET_PATH")); v != "" {
		cfg.NER.SocketPath = v
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_NER_TIMEOUT")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid GATEWAY_NER_TIMEOUT: %w", err)
		}
		cfg.NER.Timeout = d
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_NER_MAX_REQUEST_BYTES")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid GATEWAY_NER_MAX_REQUEST_BYTES: %w", err)
		}
		cfg.NER.MaxRequestBytes = n
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_NER_MAX_RESPONSE_BYTES")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid GATEWAY_NER_MAX_RESPONSE_BYTES: %w", err)
		}
		cfg.NER.MaxResponseBytes = n
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_NER_MAX_SPANS_PER_SEGMENT")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid GATEWAY_NER_MAX_SPANS_PER_SEGMENT: %w", err)
		}
		cfg.NER.MaxSpansPerSegment = n
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_NER_MIN_CONFIDENCE")); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return fmt.Errorf("invalid GATEWAY_NER_MIN_CONFIDENCE: %w", err)
		}
		cfg.NER.MinConfidence = f
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_NER_EXPECTED_MODEL_SHA256")); v != "" {
		cfg.NER.ExpectedModelSHA256 = v
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_NER_ALLOWED_ENGINES")); v != "" {
		parts := strings.Split(v, ",")
		var out []string
		for _, part := range parts {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		cfg.NER.AllowedEngines = out
	}
	return nil
}

// Validate enforces all security, placeholder-lock, and operational invariants.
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

	if c.VaultLifecycle == "" {
		if c.SessionModeEnabled {
			c.VaultLifecycle = VaultLifecycleSession
		} else {
			c.VaultLifecycle = VaultLifecyclePerRequest
		}
	}
	switch c.VaultLifecycle {
	case VaultLifecyclePerRequest, VaultLifecycleSession:
	default:
		return fmt.Errorf("unsupported vault_lifecycle %q (must be per_request or session)", c.VaultLifecycle)
	}

	c.PlaceholderFormat = normalizePlaceholderFormat(c.PlaceholderFormat)
	switch c.PlaceholderFormat {
	case FormatSectionSeq, FormatSectionHex:
	default:
		return fmt.Errorf("unsupported or retired placeholder_format %q (must be section_seq or section_hex)", c.PlaceholderFormat)
	}

	if c.PerRequestVaultTTL < MinPerRequestVaultTTL || c.PerRequestVaultTTL > MaxPerRequestVaultTTL {
		return fmt.Errorf("per_request_vault_ttl must be between %s and %s (got %s)", MinPerRequestVaultTTL, MaxPerRequestVaultTTL, c.PerRequestVaultTTL)
	}

	if c.IsSessionMode() {
		// Gate 1.9 / 4.12: sequential §P<seq> MUST be rejected when session mode is enabled.
		if c.PlaceholderFormat == FormatSectionSeq {
			return errors.New("placeholder_format section_seq (§P<seq>) is forbidden in session mode; use section_hex (§<8hex>)")
		}
		// Gate 1.9 / 4.12: authenticated tenant API keys are mandatory in session mode (no default tenant fallback).
		if len(c.TenantAPIKeys) == 0 {
			return errors.New("session mode requires at least one entry in tenant_api_keys (unauthenticated default tenant is forbidden)")
		}
		for k, tenant := range c.TenantAPIKeys {
			if strings.TrimSpace(k) == "" || strings.TrimSpace(tenant) == "" {
				return errors.New("tenant_api_keys must not contain empty keys or tenant IDs")
			}
		}
		// Gate 1.9 / 4.12: absolute session TTL must be within [15m, 60m].
		if c.SessionTTL < MinSessionTTL || c.SessionTTL > MaxSessionTTL {
			return fmt.Errorf("session_ttl must be between %s and %s in session mode (got %s)", MinSessionTTL, MaxSessionTTL, c.SessionTTL)
		}
	} else if c.SessionTTL != 0 && (c.SessionTTL < MinSessionTTL || c.SessionTTL > MaxSessionTTL) {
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
	if err := c.validateNER(); err != nil {
		return err
	}
	return nil
}

func (c *Config) validateNER() error {
	if c.NER.Timeout == 0 {
		c.NER.Timeout = DefaultNERTimeout
	}
	if c.NER.Timeout < 0 || c.NER.Timeout > MaxNERTimeout {
		return fmt.Errorf("ner.timeout must be between 1ms and %s (got %s)", MaxNERTimeout, c.NER.Timeout)
	}
	if c.NER.MaxRequestBytes == 0 {
		c.NER.MaxRequestBytes = DefaultNERMaxRequestBytes
	}
	if c.NER.MaxRequestBytes < 0 {
		return errors.New("ner.max_request_bytes must be positive")
	}
	if c.NER.MaxResponseBytes == 0 {
		c.NER.MaxResponseBytes = DefaultNERMaxResponseBytes
	}
	if c.NER.MaxResponseBytes < 0 {
		return errors.New("ner.max_response_bytes must be positive")
	}
	if c.NER.MaxSpansPerSegment == 0 {
		c.NER.MaxSpansPerSegment = DefaultNERMaxSpansPerSegment
	}
	if c.NER.MaxSpansPerSegment < 0 {
		return errors.New("ner.max_spans_per_segment must be positive")
	}
	if math.IsNaN(c.NER.MinConfidence) || math.IsInf(c.NER.MinConfidence, 0) || c.NER.MinConfidence < 0 || c.NER.MinConfidence > 1 {
		return fmt.Errorf("ner.min_confidence must be in [0, 1] (got %v)", c.NER.MinConfidence)
	}
	if strings.TrimSpace(c.NER.ExpectedModelSHA256) != "" {
		clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(c.NER.ExpectedModelSHA256)), "sha256:")
		if len(clean) != 64 {
			return fmt.Errorf("invalid ner.expected_model_sha256 %q: expected 64 hex chars", c.NER.ExpectedModelSHA256)
		}
		if _, err := hex.DecodeString(clean); err != nil {
			return fmt.Errorf("invalid ner.expected_model_sha256 %q: %w", c.NER.ExpectedModelSHA256, err)
		}
		c.NER.ExpectedModelSHA256 = clean
	}
	for _, h := range c.NER.StaticSystemSHA256s {
		clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "sha256:")
		if len(clean) != 64 {
			return fmt.Errorf("invalid ner.static_system_sha256s entry %q: expected 64 hex chars", h)
		}
		if _, err := hex.DecodeString(clean); err != nil {
			return fmt.Errorf("invalid ner.static_system_sha256s entry %q: %w", h, err)
		}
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
