package policy

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"

	"gopkg.in/yaml.v3"
)

//go:embed packs/*.yaml
var embeddedPacksFS embed.FS

const regulatedMaxMinConfidence = 0.40

var rePackID = regexp.MustCompile("^[a-z0-9][a-z0-9._-]{0,63}$")

// PackEntityRule defines a single entity rule inside a Policy Pack.
type PackEntityRule struct {
	Action                     Action   `yaml:"action" json:"action"`
	MinConfidence              float64  `yaml:"min_confidence" json:"min_confidence,omitempty"`
	ContextRequired            bool     `yaml:"context_required" json:"context_required,omitempty"`
	Validators                 []string `yaml:"validators" json:"validators,omitempty"`
	Rationale                  string   `yaml:"rationale" json:"rationale,omitempty"`
	Source                     string   `yaml:"source" json:"source,omitempty"`
	CaseSensitive              bool     `yaml:"case_sensitive" json:"case_sensitive,omitempty"`
	CustomerPatternRecommended bool     `yaml:"customer_pattern_recommended" json:"customer_pattern_recommended,omitempty"`
}

// PolicyPack is a pluggable YAML/JSON policy pack schema.
// Parsed strictly with KnownFields(true) (YAML) or DisallowUnknownFields() (JSON).
type PolicyPack struct {
	SchemaVersion         string                    `yaml:"schema_version" json:"schema_version"`
	PackVersion           string                    `yaml:"pack_version" json:"pack_version"`
	ID                    string                    `yaml:"id" json:"id"`
	Name                  string                    `yaml:"name" json:"name"`
	Brand                 string                    `yaml:"brand" json:"brand,omitempty"`
	Description           string                    `yaml:"description" json:"description,omitempty"`
	Regulated             bool                      `yaml:"regulated" json:"regulated"`
	NERRequired           bool                      `yaml:"ner_required" json:"ner_required"`
	AuditRequired         bool                      `yaml:"audit_required" json:"audit_required"`
	ShadowMode            bool                      `yaml:"shadow_mode" json:"shadow_mode,omitempty"`
	RequireExplicitAckEnv string                    `yaml:"require_explicit_ack_env" json:"require_explicit_ack_env,omitempty"`
	StartupWarning        string                    `yaml:"startup_warning" json:"startup_warning,omitempty"`
	MinConfidence         float64                   `yaml:"min_confidence" json:"min_confidence,omitempty"`
	Tier1Deterministic    map[string]PackEntityRule `yaml:"tier1_deterministic" json:"tier1_deterministic"`
	Tier2NER              map[string]PackEntityRule `yaml:"tier2_ner" json:"tier2_ner"`

	// VersionHash is the SHA-256 digest of the canonical pack source bytes (computed on load).
	VersionHash string `yaml:"-" json:"version_hash"`
}

// canonicalKnownEntities extracts the closed set of canonical entity types from embedded defaults.yaml.
func canonicalKnownEntities() (map[string]bool, error) {
	var doc Document
	if err := yaml.Unmarshal(defaultPolicyYAML, &doc); err != nil {
		return nil, fmt.Errorf("parse embedded defaults entity_tiers: %w", err)
	}
	known := make(map[string]bool, len(doc.EntityTiers.Tier1Deterministic)+len(doc.EntityTiers.Tier2NER))
	for _, et := range doc.EntityTiers.Tier1Deterministic {
		known[et] = true
	}
	for _, et := range doc.EntityTiers.Tier2NER {
		known[et] = true
	}
	if len(known) == 0 {
		return nil, errors.New("embedded defaults define no entity_tiers")
	}
	return known, nil
}

// ParsePackYAML strictly decodes a YAML policy pack with KnownFields(true) and validates all invariants.
func ParsePackYAML(raw []byte) (*PolicyPack, error) {
	var pack PolicyPack
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&pack); err != nil {
		return nil, fmt.Errorf("strict yaml decode policy pack: %w", err)
	}
	// Reject trailing YAML documents.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("policy pack YAML must contain exactly one document")
	}
	if err := validatePack(&pack, raw); err != nil {
		return nil, err
	}
	return &pack, nil
}

// ParsePackJSON strictly decodes a JSON policy pack with DisallowUnknownFields() and validates all invariants.
func ParsePackJSON(raw []byte) (*PolicyPack, error) {
	var pack PolicyPack
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pack); err != nil {
		return nil, fmt.Errorf("strict json decode policy pack: %w", err)
	}
	// Reject trailing JSON tokens.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("policy pack JSON must contain a single JSON object")
	}
	if err := validatePack(&pack, raw); err != nil {
		return nil, err
	}
	return &pack, nil
}

// ParsePack dispatches to strict JSON or YAML decoding based on filename extension or leading byte.
func ParsePack(filename string, raw []byte) (*PolicyPack, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("policy pack %q is empty", filename)
	}
	ext := strings.ToLower(filepath.Ext(filename))
	if ext == ".json" || (ext == "" && trimmed[0] == '{') {
		return ParsePackJSON(raw)
	}
	return ParsePackYAML(raw)
}

func validatePack(pack *PolicyPack, raw []byte) error {
	if pack == nil {
		return errors.New("nil policy pack")
	}
	pack.ID = strings.TrimSpace(pack.ID)
	if !rePackID.MatchString(pack.ID) {
		return fmt.Errorf("invalid policy pack id %q (must match ^[a-z0-9][a-z0-9._-]{0,63}$)", pack.ID)
	}
	if strings.TrimSpace(pack.SchemaVersion) == "" {
		return fmt.Errorf("policy pack %q missing schema_version", pack.ID)
	}
	if strings.TrimSpace(pack.Name) == "" {
		return fmt.Errorf("policy pack %q missing name", pack.ID)
	}
	if math.IsNaN(pack.MinConfidence) || math.IsInf(pack.MinConfidence, 0) || pack.MinConfidence < 0 || pack.MinConfidence > 1 {
		return fmt.Errorf("policy pack %q has invalid min_confidence %v", pack.ID, pack.MinConfidence)
	}

	// Regulated non-downgrade invariants inside the pack schema itself.
	if pack.Regulated {
		if !pack.NERRequired {
			return fmt.Errorf("regulated policy pack %q cannot set ner_required: false", pack.ID)
		}
		if !pack.AuditRequired {
			return fmt.Errorf("regulated policy pack %q cannot set audit_required: false", pack.ID)
		}
		if pack.ShadowMode {
			return fmt.Errorf("regulated policy pack %q cannot enable shadow_mode: true", pack.ID)
		}
		if pack.MinConfidence > regulatedMaxMinConfidence {
			return fmt.Errorf("regulated policy pack %q min_confidence=%v exceeds regulated floor %v", pack.ID, pack.MinConfidence, regulatedMaxMinConfidence)
		}
	}

	known, err := canonicalKnownEntities()
	if err != nil {
		return err
	}
	if len(pack.Tier1Deterministic) == 0 && len(pack.Tier2NER) == 0 {
		return fmt.Errorf("policy pack %q defines no entity rules", pack.ID)
	}
	for et, rule := range pack.Tier1Deterministic {
		if !known[et] {
			return fmt.Errorf("unknown entity type %q in pack %q tier1_deterministic", et, pack.ID)
		}
		if !validActions[rule.Action] {
			return fmt.Errorf("unknown action %q for entity %q in pack %q", rule.Action, et, pack.ID)
		}
		if math.IsNaN(rule.MinConfidence) || math.IsInf(rule.MinConfidence, 0) || rule.MinConfidence < 0 || rule.MinConfidence > 1 {
			return fmt.Errorf("invalid min_confidence %v for entity %q in pack %q", rule.MinConfidence, et, pack.ID)
		}
	}
	for et, rule := range pack.Tier2NER {
		if !known[et] {
			return fmt.Errorf("unknown entity type %q in pack %q tier2_ner", et, pack.ID)
		}
		if !validActions[rule.Action] {
			return fmt.Errorf("unknown action %q for entity %q in pack %q", rule.Action, et, pack.ID)
		}
		if math.IsNaN(rule.MinConfidence) || math.IsInf(rule.MinConfidence, 0) || rule.MinConfidence < 0 || rule.MinConfidence > 1 {
			return fmt.Errorf("invalid min_confidence %v for entity %q in pack %q", rule.MinConfidence, et, pack.ID)
		}
	}

	sum := sha256.Sum256(raw)
	pack.VersionHash = "sha256:" + hex.EncodeToString(sum[:])
	return nil
}

// ComposePacks merges one or more validated PolicyPacks into a single ActivePolicy using
// deterministic strictest-wins precedence:
//
//	BLOCK > REDACT_IRREVERSIBLE > REDACT_REVERSIBLE > AUDIT_ONLY > ALLOW
//
// Regulated, NERRequired, and AuditRequired are OR'd; MinConfidence takes the strictest (minimum) floor.
func ComposePacks(packs []*PolicyPack) (*ActivePolicy, error) {
	if len(packs) == 0 {
		return nil, errors.New("at least one policy pack is required for composition")
	}
	known, err := canonicalKnownEntities()
	if err != nil {
		return nil, err
	}

	// Sort deterministically by pack ID so composition and version hash are order-independent.
	sorted := make([]*PolicyPack, len(packs))
	copy(sorted, packs)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })

	rules := make(map[string]Action, len(known))
	var (
		regulated     bool
		nerRequired   bool
		auditRequired bool
		shadowMode    bool
		minConf       float64
		warnings      []string
		ids           = make([]string, 0, len(sorted))
		hashInput     strings.Builder
	)

	mergeRule := func(et string, act Action) {
		if existing, ok := rules[et]; ok {
			if ActionPrecedence(act) > ActionPrecedence(existing) {
				rules[et] = act
			}
		} else {
			rules[et] = act
		}
	}

	for _, p := range sorted {
		if p == nil {
			return nil, errors.New("cannot compose nil policy pack")
		}
		if p.RequireExplicitAckEnv != "" {
			if strings.ToLower(strings.TrimSpace(os.Getenv(p.RequireExplicitAckEnv))) != "true" {
				return nil, fmt.Errorf("policy pack %q requires %s=true", p.ID, p.RequireExplicitAckEnv)
			}
		}
		ids = append(ids, p.ID)
		hashInput.WriteString(p.ID)
		hashInput.WriteByte('=')
		hashInput.WriteString(p.VersionHash)
		hashInput.WriteByte('\n')

		if p.Regulated {
			regulated = true
			nerRequired = true
			auditRequired = true
		}
		if p.NERRequired {
			nerRequired = true
		}
		if p.AuditRequired {
			auditRequired = true
		}
		if p.ShadowMode {
			shadowMode = true
		}
		if p.MinConfidence > 0 && (minConf == 0 || p.MinConfidence < minConf) {
			minConf = p.MinConfidence
		}
		if p.StartupWarning != "" {
			warnings = append(warnings, p.StartupWarning)
		}
		for et, r := range p.Tier1Deterministic {
			mergeRule(et, r.Action)
		}
		for et, r := range p.Tier2NER {
			mergeRule(et, r.Action)
		}
	}

	if regulated {
		shadowMode = false
		if minConf == 0 || minConf > regulatedMaxMinConfidence {
			minConf = regulatedMaxMinConfidence
		}
	}

	profileID := strings.Join(ids, "+")
	if len(profileID) > 64 {
		profileID = profileID[:64]
	}

	var versionHash string
	if len(sorted) == 1 {
		versionHash = sorted[0].VersionHash
	} else {
		sum := sha256.Sum256([]byte(hashInput.String()))
		versionHash = "sha256:" + hex.EncodeToString(sum[:])
	}

	return &ActivePolicy{
		ProfileID:     profileID,
		PackIDs:       ids,
		VersionHash:   versionHash,
		Regulated:     regulated,
		ShadowMode:    shadowMode,
		NERRequired:   nerRequired,
		AuditRequired: auditRequired,
		MinConfidence: minConf,
		Warning:       strings.Join(warnings, "; "),
		VaultMaxTTL:   120,
		Rules:         rules,
		KnownTypes:    known,
	}, nil
}

// checkRegulatedEntityFloor rejects an overlay that weakens any entity rule of the
// built-in regulated pack it replaces.
func checkRegulatedEntityFloor(builtin, overlay *PolicyPack) error {
	for _, tier := range []struct {
		name          string
		base, overlay map[string]PackEntityRule
	}{
		{"tier1_deterministic", builtin.Tier1Deterministic, overlay.Tier1Deterministic},
		{"tier2_ner", builtin.Tier2NER, overlay.Tier2NER},
	} {
		for et, base := range tier.base {
			got, ok := tier.overlay[et]
			if !ok {
				return fmt.Errorf("policy pack %q overlay drops %s entity %q required by the built-in regulated pack", overlay.ID, tier.name, et)
			}
			if ActionPrecedence(got.Action) < ActionPrecedence(base.Action) {
				return fmt.Errorf("policy pack %q overlay downgrades %s entity %q from %s to %s below the built-in regulated floor",
					overlay.ID, tier.name, et, base.Action, got.Action)
			}
		}
	}
	return nil
}

type packSnapshot struct {
	packs map[string]*PolicyPack
}

// PackRegistry provides thread-safe, lock-free reads and atomic validate-then-swap reloads
// of Policy Packs.
type PackRegistry struct {
	snap atomic.Pointer[packSnapshot]
}

// NewPackRegistry initializes a PackRegistry with the built-in embedded policy packs
// (hipaa-phi, legal-nda, finserv-pci) and optionally overlays custom YAML/JSON packs from dir.
func NewPackRegistry(dir string) (*PackRegistry, error) {
	reg := &PackRegistry{}
	snap, err := buildPackSnapshot(dir)
	if err != nil {
		return nil, err
	}
	reg.snap.Store(snap)
	return reg, nil
}

// ReloadFromDir parses and validates all embedded + directory policy packs into a fresh snapshot,
// optionally runs validator(composedChecks), and atomically swaps the live registry ONLY if
// every single pack and lock check succeeds. On any error, the previous snapshot stays active.
func (r *PackRegistry) ReloadFromDir(dir string, validator func(packs map[string]*PolicyPack) error) error {
	next, err := buildPackSnapshot(dir)
	if err != nil {
		return err
	}
	if validator != nil {
		if err := validator(next.packs); err != nil {
			return err
		}
	}
	r.snap.Store(next)
	return nil
}

// Get returns a pack by ID from the current atomic snapshot.
func (r *PackRegistry) Get(id string) (*PolicyPack, bool) {
	if r == nil {
		return nil, false
	}
	s := r.snap.Load()
	if s == nil {
		return nil, false
	}
	p, ok := s.packs[strings.TrimSpace(id)]
	return p, ok
}

// List returns all packs in the current atomic snapshot, sorted by ID.
func (r *PackRegistry) List() []*PolicyPack {
	if r == nil {
		return nil
	}
	s := r.snap.Load()
	if s == nil {
		return nil
	}
	out := make([]*PolicyPack, 0, len(s.packs))
	for _, p := range s.packs {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Compose resolves pack IDs from the current atomic snapshot and composes them with strictest-wins precedence.
// Any unknown pack ID fails closed with an error.
func (r *PackRegistry) Compose(ids []string) (*ActivePolicy, error) {
	if r == nil {
		return nil, errors.New("policy pack registry is nil")
	}
	s := r.snap.Load()
	if s == nil {
		return nil, errors.New("policy pack registry has no loaded snapshot")
	}
	if len(ids) == 0 {
		return nil, errors.New("at least one policy pack ID is required")
	}
	resolved := make([]*PolicyPack, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, rawID := range ids {
		id := strings.TrimSpace(rawID)
		if id == "" {
			return nil, errors.New("empty policy pack ID")
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		p, ok := s.packs[id]
		if !ok {
			return nil, fmt.Errorf("unknown policy pack %q", id)
		}
		resolved = append(resolved, p)
	}
	return ComposePacks(resolved)
}

func buildPackSnapshot(dir string) (*packSnapshot, error) {
	packs := make(map[string]*PolicyPack)
	builtins := make(map[string]*PolicyPack)

	entries, err := embeddedPacksFS.ReadDir("packs")
	if err != nil {
		return nil, fmt.Errorf("read embedded policy packs: %w", err)
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		raw, err := embeddedPacksFS.ReadFile("packs/" + ent.Name())
		if err != nil {
			return nil, fmt.Errorf("read embedded pack %q: %w", ent.Name(), err)
		}
		p, err := ParsePack(ent.Name(), raw)
		if err != nil {
			return nil, fmt.Errorf("embedded pack %q: %w", ent.Name(), err)
		}
		packs[p.ID] = p
		builtins[p.ID] = p
	}

	if strings.TrimSpace(dir) != "" {
		cleanDir := filepath.Clean(dir)
		dirEntries, err := os.ReadDir(cleanDir)
		if err != nil {
			return nil, fmt.Errorf("read policy_packs_dir %q: %w", cleanDir, err)
		}
		for _, ent := range dirEntries {
			if ent.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(ent.Name()))
			if ext != ".yaml" && ext != ".yml" && ext != ".json" {
				continue
			}
			fullPath := filepath.Join(cleanDir, ent.Name())
			// #nosec G304 -- operator-configured policy_packs_dir entry.
			raw, err := os.ReadFile(fullPath)
			if err != nil {
				return nil, fmt.Errorf("read policy pack %q: %w", fullPath, err)
			}
			p, err := ParsePack(ent.Name(), raw)
			if err != nil {
				return nil, fmt.Errorf("policy pack %q: %w", fullPath, err)
			}
			// Regulated non-downgrade check: a custom overlay cannot downgrade a built-in regulated pack.
			if existing, ok := packs[p.ID]; ok && existing.Regulated && !p.Regulated {
				return nil, fmt.Errorf("policy pack %q cannot downgrade built-in regulated pack to regulated: false", p.ID)
			}
			packs[p.ID] = p
		}
	}

	// Regulated entity floor: a directory overlay of a built-in regulated pack may only
	// keep or strengthen each built-in entity rule (never lower its ActionPrecedence,
	// and never drop the entity).
	for id, builtin := range builtins {
		if !builtin.Regulated {
			continue
		}
		overlay, ok := packs[id]
		if !ok || overlay == builtin {
			continue
		}
		if err := checkRegulatedEntityFloor(builtin, overlay); err != nil {
			return nil, err
		}
	}

	return &packSnapshot{packs: packs}, nil
}
