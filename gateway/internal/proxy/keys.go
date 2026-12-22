package proxy

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"

	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/policy"
)

// KeyRecord is the non-secret metadata view of an authenticated gateway API key.
// Raw secrets are never exposed on this struct.
type KeyRecord struct {
	KeyID     string          `json:"key_id"`
	Label     string          `json:"label"`
	TenantID  string          `json:"tenant_id"`
	Packs     []string        `json:"packs"`
	Regulated bool            `json:"regulated"`
	Mode      config.KeyMode  `json:"mode"`
	Budget    *BudgetSnapshot `json:"budget,omitempty"`
}

type resolvedKey struct {
	secret          string
	rec             KeyRecord
	basePolicy      *policy.ActivePolicy
	effectivePolicy *policy.ActivePolicy
	shadowAckEnv    string
}

// KeyManager authenticates gateway API keys in constant time and manages per-key
// composed policy packs and enforcement modes (redact, block, shadow-audit).
type KeyManager struct {
	mu      sync.RWMutex
	entries []*resolvedKey
	byID    map[string]*resolvedKey
	budget  *BudgetTracker
}

// SetBudgetTracker attaches a BudgetTracker so ListKeys surfaces live spend snapshots.
func (km *KeyManager) SetBudgetTracker(bt *BudgetTracker) {
	if km == nil {
		return
	}
	km.mu.Lock()
	km.budget = bt
	km.mu.Unlock()
}

// ValidateKeyMode enforces the regulated shadow-audit guardrail at startup and on runtime updates.
//   - At runtime (isRuntimeChange=true), a regulated key can NEVER be switched to shadow-audit.
//   - At startup (isRuntimeChange=false), a regulated key in shadow-audit is rejected unless its
//     explicit shadow_ack_env (or SHADOW_ACK_UNPROTECTED) is set to "true".
func ValidateKeyMode(keyID string, mode config.KeyMode, regulated bool, shadowAckEnv string, isRuntimeChange bool) error {
	if !config.ValidKeyMode(mode) {
		return fmt.Errorf("key %q: unsupported mode %q (must be redact, block, or shadow-audit)", keyID, mode)
	}
	if mode != config.KeyModeShadowAudit {
		return nil
	}
	if regulated {
		if isRuntimeChange {
			return fmt.Errorf("key %q: regulated policy pack cannot be downgraded to shadow-audit at runtime", keyID)
		}
		ackVar := strings.TrimSpace(shadowAckEnv)
		if ackVar == "" {
			ackVar = "SHADOW_ACK_UNPROTECTED"
		}
		if strings.ToLower(strings.TrimSpace(os.Getenv(ackVar))) != "true" {
			return fmt.Errorf("key %q: regulated policy pack forbids shadow-audit without %s=true", keyID, ackVar)
		}
		return nil
	}
	if !isRuntimeChange && strings.TrimSpace(shadowAckEnv) != "" {
		ackVar := strings.TrimSpace(shadowAckEnv)
		if strings.ToLower(strings.TrimSpace(os.Getenv(ackVar))) != "true" {
			return fmt.Errorf("key %q: shadow-audit requires %s=true", keyID, ackVar)
		}
	}
	return nil
}

// NewKeyManager builds a validated KeyManager from structured cfg.APIKeys and legacy cfg.TenantAPIKeys.
func NewKeyManager(cfg *config.Config, defaultPolicy *policy.ActivePolicy, packs *policy.PackRegistry) (*KeyManager, error) {
	km := &KeyManager{
		byID: make(map[string]*resolvedKey),
	}
	if cfg == nil {
		return km, nil
	}

	// 1. Structured api_keys
	for i, k := range cfg.APIKeys {
		secret := strings.TrimSpace(k.Secret)
		if secret == "" && strings.TrimSpace(k.SecretEnv) != "" {
			secret = strings.TrimSpace(os.Getenv(strings.TrimSpace(k.SecretEnv)))
		}
		if secret == "" {
			return nil, fmt.Errorf("api_keys[%d] (%q): empty secret", i, k.KeyID)
		}
		tenantID := strings.TrimSpace(k.TenantID)
		if tenantID == "" {
			return nil, fmt.Errorf("api_keys[%d] (%q): empty tenant_id", i, k.KeyID)
		}
		keyID := strings.TrimSpace(k.KeyID)
		if keyID == "" {
			keyID = config.SynthesizeKeyID(secret)
		}
		if _, dup := km.byID[keyID]; dup {
			return nil, fmt.Errorf("duplicate key_id %q", keyID)
		}

		mode := k.Mode
		if mode == "" {
			mode = config.KeyModeRedact
		}

		basePol := defaultPolicy
		packIDs := append([]string(nil), k.Packs...)
		if len(packIDs) > 0 {
			if packs == nil {
				return nil, fmt.Errorf("key %q specifies packs %v but no policy pack registry is initialized", keyID, packIDs)
			}
			composed, err := packs.Compose(packIDs)
			if err != nil {
				return nil, fmt.Errorf("key %q compose packs: %w", keyID, err)
			}
			basePol = composed
			packIDs = append([]string(nil), composed.PackIDs...)
		} else if defaultPolicy != nil && len(defaultPolicy.PackIDs) > 0 {
			packIDs = append([]string(nil), defaultPolicy.PackIDs...)
		}

		regulated := basePol != nil && basePol.Regulated
		nerReq := basePol != nil && basePol.NERRequired
		auditReq := basePol != nil && basePol.AuditRequired
		polName := keyID
		if basePol != nil && basePol.ProfileID != "" {
			polName = basePol.ProfileID
		}
		if err := cfg.ValidateRegulatedLocks(polName, regulated, nerReq, auditReq); err != nil {
			return nil, fmt.Errorf("key %q: %w", keyID, err)
		}
		if err := ValidateKeyMode(keyID, mode, regulated, k.ShadowAckEnv, false); err != nil {
			return nil, err
		}

		label := strings.TrimSpace(k.Label)
		if label == "" {
			label = tenantID
		}

		var effPol *policy.ActivePolicy
		if basePol != nil {
			effPol = basePol.WithKeyMode(string(mode))
		}
		entry := &resolvedKey{
			secret: secret,
			rec: KeyRecord{
				KeyID:     keyID,
				Label:     label,
				TenantID:  tenantID,
				Packs:     packIDs,
				Regulated: regulated,
				Mode:      mode,
			},
			basePolicy:      basePol,
			effectivePolicy: effPol,
			shadowAckEnv:    strings.TrimSpace(k.ShadowAckEnv),
		}
		km.entries = append(km.entries, entry)
		km.byID[keyID] = entry
	}

	// 2. Backwards-compatible legacy tenant_api_keys map (sorted for deterministic order)
	if len(cfg.TenantAPIKeys) > 0 {
		secrets := make([]string, 0, len(cfg.TenantAPIKeys))
		for sec := range cfg.TenantAPIKeys {
			secrets = append(secrets, sec)
		}
		sort.Strings(secrets)
		for _, sec := range secrets {
			tenantID := strings.TrimSpace(cfg.TenantAPIKeys[sec])
			keyID := config.SynthesizeKeyID(sec)
			if _, exists := km.byID[keyID]; exists {
				continue
			}
			var packIDs []string
			if defaultPolicy != nil && len(defaultPolicy.PackIDs) > 0 {
				packIDs = append([]string(nil), defaultPolicy.PackIDs...)
			}
			regulated := defaultPolicy != nil && defaultPolicy.Regulated
			entry := &resolvedKey{
				secret: sec,
				rec: KeyRecord{
					KeyID:     keyID,
					Label:     tenantID,
					TenantID:  tenantID,
					Packs:     packIDs,
					Regulated: regulated,
					Mode:      config.KeyModeRedact,
				},
				basePolicy:      defaultPolicy,
				effectivePolicy: defaultPolicy,
			}
			km.entries = append(km.entries, entry)
			km.byID[keyID] = entry
		}
	}

	return km, nil
}

// HasKeys reports whether any API keys are registered.
func (km *KeyManager) HasKeys() bool {
	if km == nil {
		return false
	}
	km.mu.RLock()
	defer km.mu.RUnlock()
	return len(km.entries) > 0
}

// Authenticate validates apiKey in constant time and verifies claimedTenant matches.
func (km *KeyManager) Authenticate(apiKey, claimedTenant string) (KeyRecord, *policy.ActivePolicy, int, string) {
	km.mu.RLock()
	defer km.mu.RUnlock()

	if len(km.entries) == 0 {
		if claimedTenant != "" {
			return KeyRecord{}, nil, http.StatusForbidden, "unauthenticated X-Gateway-Tenant-Id header is not permitted"
		}
		return KeyRecord{TenantID: "default", Mode: config.KeyModeRedact}, nil, 0, ""
	}

	if apiKey == "" {
		return KeyRecord{}, nil, http.StatusUnauthorized, "missing gateway API key"
	}

	var matched *resolvedKey
	for _, entry := range km.entries {
		if subtle.ConstantTimeCompare([]byte(apiKey), []byte(entry.secret)) == 1 {
			matched = entry
		}
	}
	if matched == nil {
		return KeyRecord{}, nil, http.StatusUnauthorized, "invalid gateway API key"
	}
	if claimedTenant != "" && claimedTenant != matched.rec.TenantID {
		return KeyRecord{}, nil, http.StatusForbidden, "tenant header does not match authenticated principal"
	}
	recCopy := matched.rec
	recCopy.Packs = append([]string(nil), matched.rec.Packs...)
	return recCopy, matched.effectivePolicy, 0, ""
}

// ListKeys returns sorted non-secret metadata for all registered API keys.
func (km *KeyManager) ListKeys() []KeyRecord {
	if km == nil {
		return nil
	}
	km.mu.RLock()
	defer km.mu.RUnlock()
	out := make([]KeyRecord, 0, len(km.entries))
	for _, entry := range km.entries {
		cp := entry.rec
		cp.Packs = append([]string(nil), entry.rec.Packs...)
		if km.budget != nil {
			cp.Budget = km.budget.Snapshot(entry.rec.KeyID)
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].KeyID < out[j].KeyID })
	return out
}

// SetKeyMode updates a key's enforcement mode at runtime while strictly enforcing
// the regulated shadow-audit non-downgrade guardrail.
func (km *KeyManager) SetKeyMode(keyID string, mode config.KeyMode) (KeyRecord, error) {
	if km == nil {
		return KeyRecord{}, fmt.Errorf("key manager is not initialized")
	}
	km.mu.Lock()
	defer km.mu.Unlock()

	entry, ok := km.byID[strings.TrimSpace(keyID)]
	if !ok {
		return KeyRecord{}, fmt.Errorf("unknown key_id %q", keyID)
	}
	if err := ValidateKeyMode(entry.rec.KeyID, mode, entry.rec.Regulated, entry.shadowAckEnv, true); err != nil {
		return KeyRecord{}, err
	}
	entry.rec.Mode = mode
	if entry.basePolicy != nil {
		entry.effectivePolicy = entry.basePolicy.WithKeyMode(string(mode))
	}
	cp := entry.rec
	cp.Packs = append([]string(nil), entry.rec.Packs...)
	return cp, nil
}

// ActorIndex maps each registered key's audit actor_id_hash (sha256 of the key
// secret, as written by the proxy) to its non-secret metadata. Raw secrets are
// never returned.
func (km *KeyManager) ActorIndex() map[string]KeyRecord {
	out := map[string]KeyRecord{}
	if km == nil {
		return out
	}
	km.mu.RLock()
	defer km.mu.RUnlock()
	for _, entry := range km.entries {
		cp := entry.rec
		cp.Packs = append([]string(nil), entry.rec.Packs...)
		out[audit.SHA256Prefixed([]byte(entry.secret))] = cp
	}
	return out
}
