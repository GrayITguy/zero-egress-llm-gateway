package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	MinSessionTTL = 15 * time.Minute
	MaxSessionTTL = 60 * time.Minute
)

// PlaceholderFormat identifies the reversible placeholder syntax.
type PlaceholderFormat string

const (
	FormatAngle   PlaceholderFormat = "angle"   // <P:a7f3>
	FormatBracket PlaceholderFormat = "bracket" // [[PII_EMAIL_A7F3]]
	FormatSection PlaceholderFormat = "section" // §Pa7f3
)

// TenantDictionary defines per-tenant exact-literal redaction rules.
type TenantDictionary struct {
	CaseInsensitive bool     `yaml:"case_insensitive"`
	Literals        []string `yaml:"literals"`
}

// Config holds all runtime gateway configuration.
type Config struct {
	ListenAddr           string                      `yaml:"listen_addr"`
	OpenAIUpstreamURL    string                      `yaml:"openai_upstream_url"`
	AnthropicUpstreamURL string                      `yaml:"anthropic_upstream_url"`
	UpstreamTimeout      time.Duration               `yaml:"upstream_timeout"`
	RedactionTimeout     time.Duration               `yaml:"redaction_timeout"`
	MaxBodyBytes         int64                       `yaml:"max_body_bytes"`
	PlaceholderFormat    PlaceholderFormat           `yaml:"placeholder_format"`
	SessionTTL           time.Duration               `yaml:"session_ttl"`
	MaxSessions          int                         `yaml:"max_sessions"`
	MaxEntriesPerSession int                         `yaml:"max_entries_per_session"`
	TenantDictionaries   map[string]TenantDictionary `yaml:"tenant_dictionaries"`
	LogLevel             string                      `yaml:"log_level"`
}

// Default returns a production-safe zero-persistence default configuration.
func Default() *Config {
	return &Config{
		ListenAddr:           ":8080",
		OpenAIUpstreamURL:    "https://api.openai.com",
		AnthropicUpstreamURL: "https://api.anthropic.com",
		UpstreamTimeout:      5 * time.Minute,
		RedactionTimeout:     250 * time.Millisecond,
		MaxBodyBytes:         16 << 20, // 16 MiB
		PlaceholderFormat:    FormatAngle,
		SessionTTL:           30 * time.Minute,
		MaxSessions:          1000,
		MaxEntriesPerSession: 10000,
		TenantDictionaries:   map[string]TenantDictionary{},
		LogLevel:             "info",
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
	if v := strings.TrimSpace(os.Getenv("OPENAI_UPSTREAM_URL")); v != "" {
		cfg.OpenAIUpstreamURL = strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(os.Getenv("ANTHROPIC_UPSTREAM_URL")); v != "" {
		cfg.AnthropicUpstreamURL = strings.TrimRight(v, "/")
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
	if v := strings.TrimSpace(os.Getenv("GATEWAY_LOG_LEVEL")); v != "" {
		cfg.LogLevel = strings.ToLower(v)
	}
	return nil
}

// Validate enforces hard security and operational bounds.
func (c *Config) Validate() error {
	if c.ListenAddr == "" {
		return errors.New("listen_addr must not be empty")
	}
	if c.OpenAIUpstreamURL == "" || c.AnthropicUpstreamURL == "" {
		return errors.New("upstream URLs must not be empty")
	}
	if c.RedactionTimeout <= 0 {
		return errors.New("redaction_timeout must be > 0")
	}
	if c.SessionTTL < MinSessionTTL || c.SessionTTL > MaxSessionTTL {
		return fmt.Errorf("session_ttl %s out of allowed range [%s, %s]", c.SessionTTL, MinSessionTTL, MaxSessionTTL)
	}
	if c.MaxSessions <= 0 {
		return errors.New("max_sessions must be > 0")
	}
	if c.MaxEntriesPerSession <= 0 {
		return errors.New("max_entries_per_session must be > 0")
	}
	if c.MaxBodyBytes <= 0 {
		return errors.New("max_body_bytes must be > 0")
	}
	switch c.PlaceholderFormat {
	case FormatAngle, FormatBracket, FormatSection:
	default:
		return fmt.Errorf("unsupported placeholder_format %q (must be angle, bracket, or section)", c.PlaceholderFormat)
	}
	return nil
}
