package policy

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed defaults.yaml
var defaultPolicyYAML []byte

// DefaultPolicySHA256 returns the "sha256:<hex>" digest of the embedded defaults.yaml.
func DefaultPolicySHA256() string {
	sum := sha256.Sum256(defaultPolicyYAML)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Action represents the policy action for an entity type.
type Action string

const (
	ActionRedactIrreversible Action = "REDACT_IRREVERSIBLE"
	ActionRedactReversible   Action = "REDACT_REVERSIBLE"
	ActionAllow              Action = "ALLOW"
	ActionBlock              Action = "BLOCK"
	ActionAuditOnly          Action = "AUDIT_ONLY"
)

var validActions = map[Action]bool{
	ActionRedactIrreversible: true,
	ActionRedactReversible:   true,
	ActionAllow:              true,
	ActionBlock:              true,
	ActionAuditOnly:          true,
}

type EntityRule struct {
	Action          Action  `yaml:"action"`
	MinConfidence   float64 `yaml:"min_confidence"`
	ContextRequired bool    `yaml:"context_required"`
}

type Profile struct {
	Description           string                `yaml:"description"`
	Regulated             bool                  `yaml:"regulated"`
	NERRequired           bool                  `yaml:"ner_required"`
	ShadowMode            bool                  `yaml:"shadow_mode"`
	RequireExplicitAckEnv string                `yaml:"require_explicit_ack_env"`
	StartupWarning        string                `yaml:"startup_warning"`
	Tier1Deterministic    map[string]EntityRule `yaml:"tier1_deterministic"`
	Tier2NER              map[string]EntityRule `yaml:"tier2_ner"`
}

type EntityTiers struct {
	Tier1Deterministic []string `yaml:"tier1_deterministic"`
	Tier2NER           []string `yaml:"tier2_ner"`
}

type Invariants struct {
	FailClosed           bool `yaml:"fail_closed"`
	FailClosedHTTPStatus int  `yaml:"fail_closed_http_status"`
	VaultMaxTTLSeconds   int  `yaml:"vault_max_ttl_seconds"`
}

type Document struct {
	SchemaVersion     string             `yaml:"schema_version"`
	PolicyFileVersion string             `yaml:"policy_file_version"`
	DefaultProfile    string             `yaml:"default_profile"`
	Invariants        Invariants         `yaml:"invariants"`
	EntityTiers       EntityTiers        `yaml:"entity_tiers"`
	Profiles          map[string]Profile `yaml:"profiles"`
}

// ActivePolicy is the validated runtime policy for a selected profile or composed policy pack(s).
type ActivePolicy struct {
	ProfileID     string
	PackIDs       []string
	VersionHash   string
	Regulated     bool
	ShadowMode    bool
	NERRequired   bool
	AuditRequired bool
	MinConfidence float64
	Warning       string
	VaultMaxTTL   int
	Rules         map[string]Action
	KnownTypes    map[string]bool
}

// ActionPrecedence returns the strictness rank for multi-pack composition:
// BLOCK (5) > REDACT_IRREVERSIBLE (4) > REDACT_REVERSIBLE (3) > AUDIT_ONLY (2) > ALLOW (1).
func ActionPrecedence(a Action) int {
	switch a {
	case ActionBlock:
		return 5
	case ActionRedactIrreversible:
		return 4
	case ActionRedactReversible:
		return 3
	case ActionAuditOnly:
		return 2
	case ActionAllow:
		return 1
	default:
		return 0
	}
}

// WithKeyMode derives a per-key ActivePolicy copy enforcing mode ("redact", "block", or "shadow-audit").
// In "block" mode, every non-ALLOW entity rule becomes BLOCK.
// In "shadow-audit" mode, REDACT_REVERSIBLE / REDACT_IRREVERSIBLE become AUDIT_ONLY while
// BLOCK rules (hard credentials/secrets) remain strictly BLOCK.
func (p *ActivePolicy) WithKeyMode(mode string) *ActivePolicy {
	if p == nil || mode == "" || mode == "redact" {
		return p
	}
	clonedRules := make(map[string]Action, len(p.Rules))
	for et, act := range p.Rules {
		switch mode {
		case "block":
			if act != ActionAllow {
				clonedRules[et] = ActionBlock
			} else {
				clonedRules[et] = ActionAllow
			}
		case "shadow-audit":
			switch act {
			case ActionBlock:
				clonedRules[et] = ActionBlock
			case ActionAllow:
				clonedRules[et] = ActionAllow
			default:
				clonedRules[et] = ActionAuditOnly
			}
		default:
			clonedRules[et] = act
		}
	}
	cp := *p
	cp.Rules = clonedRules
	if mode == "shadow-audit" {
		cp.ShadowMode = true
	}
	return &cp
}

// LoadDefault loads the embedded redaction-policy-defaults.yaml for the requested profile
// (or default_profile when profileID is empty).
func LoadDefault(profileID string) (*ActivePolicy, error) {
	return Parse(defaultPolicyYAML, profileID)
}

// LoadFile loads a policy YAML file from disk (or embedded defaults when path is empty).
func LoadFile(path, profileID string) (*ActivePolicy, error) {
	if strings.TrimSpace(path) == "" {
		return LoadDefault(profileID)
	}
	// #nosec G304 -- operator-configured startup policy file path.
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("read policy file %q: %w", path, err)
	}
	return Parse(raw, profileID)
}

// Parse validates raw policy YAML and builds an ActivePolicy.
// Unknown entity types, unknown actions, or missing default_profile fail closed (return error).
func Parse(raw []byte, profileID string) (*ActivePolicy, error) {
	var doc Document
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse policy yaml: %w", err)
	}
	if strings.TrimSpace(doc.DefaultProfile) == "" {
		return nil, errors.New("policy missing default_profile")
	}
	selected := strings.TrimSpace(profileID)
	if selected == "" {
		selected = doc.DefaultProfile
	}
	prof, ok := doc.Profiles[selected]
	if !ok {
		return nil, fmt.Errorf("unknown policy profile %q", selected)
	}
	if prof.RequireExplicitAckEnv != "" {
		if strings.ToLower(strings.TrimSpace(os.Getenv(prof.RequireExplicitAckEnv))) != "true" {
			return nil, fmt.Errorf("profile %q requires %s=true", selected, prof.RequireExplicitAckEnv)
		}
	}

	known := make(map[string]bool, len(doc.EntityTiers.Tier1Deterministic)+len(doc.EntityTiers.Tier2NER))
	for _, et := range doc.EntityTiers.Tier1Deterministic {
		known[et] = true
	}
	for _, et := range doc.EntityTiers.Tier2NER {
		known[et] = true
	}
	if len(known) == 0 {
		return nil, errors.New("policy defines no entity_tiers")
	}

	rules := make(map[string]Action, len(known))
	for et, rule := range prof.Tier1Deterministic {
		if !known[et] {
			return nil, fmt.Errorf("unknown entity type %q in profile %q tier1_deterministic", et, selected)
		}
		if !validActions[rule.Action] {
			return nil, fmt.Errorf("unknown action %q for entity %q in profile %q", rule.Action, et, selected)
		}
		rules[et] = rule.Action
	}
	for et, rule := range prof.Tier2NER {
		if !known[et] {
			return nil, fmt.Errorf("unknown entity type %q in profile %q tier2_ner", et, selected)
		}
		if !validActions[rule.Action] {
			return nil, fmt.Errorf("unknown action %q for entity %q in profile %q", rule.Action, et, selected)
		}
		rules[et] = rule.Action
	}

	sum := sha256.Sum256(raw)
	maxTTL := doc.Invariants.VaultMaxTTLSeconds
	if maxTTL <= 0 {
		maxTTL = 120
	}

	return &ActivePolicy{
		ProfileID:     selected,
		VersionHash:   "sha256:" + hex.EncodeToString(sum[:]),
		Regulated:     prof.Regulated,
		ShadowMode:    prof.ShadowMode,
		NERRequired:   prof.NERRequired,
		AuditRequired: prof.Regulated,
		Warning:       prof.StartupWarning,
		VaultMaxTTL:   maxTTL,
		Rules:         rules,
		KnownTypes:    known,
	}, nil
}

// ActionFor returns the configured action for entityType, defaulting to REDACT_REVERSIBLE
// for safe fallback on unlisted types (or caller can check KnownTypes).
func (p *ActivePolicy) ActionFor(entityType string) (Action, bool) {
	if p == nil {
		return ActionRedactReversible, false
	}
	a, ok := p.Rules[entityType]
	return a, ok
}
