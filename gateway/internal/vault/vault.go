package vault

import (
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"compliance-gateway/gateway/internal/config"
)

var (
	ErrVaultClosed          = errors.New("vault is closed")
	ErrVaultExpired         = errors.New("vault TTL expired")
	ErrVaultCapacity        = errors.New("vault entry limit exceeded")
	ErrInvalidSession       = errors.New("session id must not be empty")
	ErrInvalidTenant        = errors.New("tenant id must not be empty")
	ErrInvalidSessionFormat = errors.New("session mode forbids sequential section_seq placeholders; use section_hex")
)

// Store is the minimal interface used by redaction and re-injection.
type Store interface {
	Format() config.PlaceholderFormat
	Put(entityType string, plain []byte) (string, error)
	Lookup(placeholder string) ([]byte, bool)
	Close()
}

// EphemeralVault is a RAM-only vault storing plaintext values strictly as []byte
// so every secret and the ephemeral HMAC key are explicitly zeroed on eviction or expiry.
type EphemeralVault struct {
	mu                 sync.RWMutex
	format             config.PlaceholderFormat
	maxEntries         int
	key                []byte
	tenantID           string
	sessionID          string
	seq                uint64
	expiresAt          time.Time
	now                func() time.Time
	closed             bool
	placeholderToPlain map[string][]byte
	hashToPlaceholder  map[[32]byte]string
}

// NewEphemeral creates a per-request ephemeral RAM vault with a fresh 256-bit HMAC key
// and the default 120s hard TTL cap.
func NewEphemeral(format config.PlaceholderFormat, maxEntries int) (*EphemeralVault, error) {
	return NewEphemeralWithTTL(format, maxEntries, config.MaxPerRequestVaultTTL)
}

// NewEphemeralWithTTL creates a per-request ephemeral RAM vault enforcing a hard TTL <= 120s.
func NewEphemeralWithTTL(format config.PlaceholderFormat, maxEntries int, ttl time.Duration) (*EphemeralVault, error) {
	if maxEntries <= 0 {
		maxEntries = 10000
	}
	if ttl <= 0 || ttl > config.MaxPerRequestVaultTTL {
		ttl = config.MaxPerRequestVaultTTL
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate ephemeral vault key: %w", err)
	}
	nowFn := time.Now
	return &EphemeralVault{
		format:             format,
		maxEntries:         maxEntries,
		key:                key,
		expiresAt:          nowFn().Add(ttl),
		now:                nowFn,
		placeholderToPlain: make(map[string][]byte),
		hashToPlaceholder:  make(map[[32]byte]string),
	}, nil
}

func newSessionVault(format config.PlaceholderFormat, maxEntries int, tenantID, sessionID string, expiresAt time.Time, nowFn func() time.Time) (*EphemeralVault, error) {
	if maxEntries <= 0 {
		maxEntries = 10000
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate session vault key: %w", err)
	}
	return &EphemeralVault{
		format:             format,
		maxEntries:         maxEntries,
		key:                key,
		tenantID:           tenantID,
		sessionID:          sessionID,
		expiresAt:          expiresAt,
		now:                nowFn,
		placeholderToPlain: make(map[string][]byte),
		hashToPlaceholder:  make(map[[32]byte]string),
	}, nil
}

func (v *EphemeralVault) Format() config.PlaceholderFormat {
	return v.format
}

// Put stores plain in RAM and returns a deterministic placeholder token.
// Identical (entityType, plain) pairs in the same vault/session always map to the same token.
func (v *EphemeralVault) Put(entityType string, plain []byte) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.closed {
		return "", ErrVaultClosed
	}
	if !v.expiresAt.IsZero() && !v.now().Before(v.expiresAt) {
		v.zeroLocked()
		v.closed = true
		return "", ErrVaultExpired
	}

	digest := v.computeHMAC(entityType, plain, 0)
	if existing, ok := v.hashToPlaceholder[digest]; ok {
		return existing, nil
	}

	if len(v.placeholderToPlain) >= v.maxEntries {
		return "", ErrVaultCapacity
	}

	var placeholder string
	switch v.format {
	case config.FormatSectionSeq:
		v.seq++
		placeholder = FormatSeqPlaceholder(v.seq)
	case config.FormatSectionHex:
		// Derive a 32-bit (8 lowercase hex) random HMAC tag; probe with counter on collision.
		for attempt := byte(0); attempt < 255; attempt++ {
			d := digest
			if attempt > 0 {
				d = v.computeHMAC(entityType, plain, attempt)
			}
			hex8 := hex.EncodeToString(d[:4])
			candidate := FormatHexPlaceholder(hex8)
			if _, collision := v.placeholderToPlain[candidate]; !collision {
				placeholder = candidate
				break
			}
		}
	default:
		return "", fmt.Errorf("unsupported vault placeholder format %q", v.format)
	}
	if placeholder == "" {
		return "", ErrVaultCapacity
	}

	// Copy plaintext into an owned []byte so we control its lifetime and zeroing.
	owned := make([]byte, len(plain))
	copy(owned, plain)

	v.placeholderToPlain[placeholder] = owned
	v.hashToPlaceholder[digest] = placeholder
	return placeholder, nil
}

// Lookup returns a copy of the stored plaintext bytes for placeholder.
func (v *EphemeralVault) Lookup(placeholder string) ([]byte, bool) {
	v.mu.RLock()
	if v.closed {
		v.mu.RUnlock()
		return nil, false
	}
	expired := !v.expiresAt.IsZero() && !v.now().Before(v.expiresAt)
	if expired {
		v.mu.RUnlock()
		v.Close()
		return nil, false
	}
	plain, ok := v.placeholderToPlain[placeholder]
	if !ok {
		v.mu.RUnlock()
		return nil, false
	}
	out := make([]byte, len(plain))
	copy(out, plain)
	v.mu.RUnlock()
	return out, true
}

// Len returns the number of stored reversible entries.
func (v *EphemeralVault) Len() int {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.placeholderToPlain)
}

// Close explicitly zeroes all plaintext byte slices and the HMAC key, then releases maps.
func (v *EphemeralVault) Close() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return
	}
	v.zeroLocked()
	v.closed = true
}

func (v *EphemeralVault) zeroLocked() {
	for k, buf := range v.placeholderToPlain {
		clear(buf)
		delete(v.placeholderToPlain, k)
	}
	for k := range v.hashToPlaceholder {
		delete(v.hashToPlaceholder, k)
	}
	clear(v.key)
	v.key = nil
}

// computeHMAC computes HMAC-SHA256(key, tenant_id || session_id || entityType || plain).
func (v *EphemeralVault) computeHMAC(entityType string, plain []byte, attempt byte) [32]byte {
	mac := hmac.New(sha256.New, v.key)
	if v.tenantID != "" {
		mac.Write([]byte(v.tenantID))
		mac.Write([]byte{0})
	}
	if v.sessionID != "" {
		mac.Write([]byte(v.sessionID))
		mac.Write([]byte{0})
	}
	mac.Write([]byte(entityType))
	mac.Write([]byte{0})
	mac.Write(plain)
	if attempt > 0 {
		mac.Write([]byte{0, attempt})
	}
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

type sessionEntry struct {
	compositeKey string
	vault        *EphemeralVault
	expiresAt    time.Time
	elem         *list.Element
}

type sessionVaultHandle struct {
	vault *EphemeralVault
}

func (h *sessionVaultHandle) Format() config.PlaceholderFormat { return h.vault.Format() }
func (h *sessionVaultHandle) Put(entityType string, plain []byte) (string, error) {
	return h.vault.Put(entityType, plain)
}
func (h *sessionVaultHandle) Lookup(placeholder string) ([]byte, bool) {
	return h.vault.Lookup(placeholder)
}
func (h *sessionVaultHandle) Close() {}

// SessionManager manages opt-in, tenant-isolated, bounded-LRU, absolute-TTL RAM vaults.
type SessionManager struct {
	mu                   sync.Mutex
	format               config.PlaceholderFormat
	ttl                  time.Duration
	maxSessions          int
	maxEntriesPerSession int
	now                  func() time.Time
	onCountChange        func(int64)

	sessions map[string]*sessionEntry
	lru      *list.List

	stopCh   chan struct{}
	doneCh   chan struct{}
	stopOnce sync.Once
}

// NewSessionManager creates a bounded session vault manager with a background reaper.
// Session TTL is strictly absolute (non-sliding).
func NewSessionManager(
	format config.PlaceholderFormat,
	ttl time.Duration,
	maxSessions int,
	maxEntriesPerSession int,
	onCountChange func(int64),
) *SessionManager {
	if maxSessions <= 0 {
		maxSessions = 1000
	}
	if maxEntriesPerSession <= 0 {
		maxEntriesPerSession = 10000
	}
	sm := &SessionManager{
		format:               format,
		ttl:                  ttl,
		maxSessions:          maxSessions,
		maxEntriesPerSession: maxEntriesPerSession,
		now:                  time.Now,
		onCountChange:        onCountChange,
		sessions:             make(map[string]*sessionEntry),
		lru:                  list.New(),
		stopCh:               make(chan struct{}),
		doneCh:               make(chan struct{}),
	}
	go sm.reapLoop()
	return sm
}

// GetOrCreate returns the tenant-scoped session vault for (tenantID, sessionID).
// Cross-tenant isolation is strictly enforced via composite key tenantID + "\x00" + sessionID.
// Both tenantID and sessionID are mandatory (no "default" tenant fallback).
// Session TTL is absolute: expiresAt is set on creation and is NEVER extended on access.
func (sm *SessionManager) GetOrCreate(tenantID, sessionID string) (Store, error) {
	if tenantID == "" {
		return nil, ErrInvalidTenant
	}
	if sessionID == "" {
		return nil, ErrInvalidSession
	}
	if sm.format != config.FormatSectionHex {
		return nil, ErrInvalidSessionFormat
	}
	compositeKey := tenantID + "\x00" + sessionID

	sm.mu.Lock()
	defer sm.mu.Unlock()

	now := sm.now()
	if entry, ok := sm.sessions[compositeKey]; ok {
		if now.Before(entry.expiresAt) {
			// Absolute TTL: do NOT extend entry.expiresAt on access.
			sm.lru.MoveToFront(entry.elem)
			return &sessionVaultHandle{vault: entry.vault}, nil
		}
		sm.evictLocked(entry)
	}

	for len(sm.sessions) >= sm.maxSessions {
		oldest := sm.lru.Back()
		if oldest == nil {
			break
		}
		sm.evictLocked(oldest.Value.(*sessionEntry))
	}

	expiresAt := now.Add(sm.ttl)
	v, err := newSessionVault(sm.format, sm.maxEntriesPerSession, tenantID, sessionID, expiresAt, sm.now)
	if err != nil {
		return nil, err
	}
	entry := &sessionEntry{
		compositeKey: compositeKey,
		vault:        v,
		expiresAt:    expiresAt,
	}
	entry.elem = sm.lru.PushFront(entry)
	sm.sessions[compositeKey] = entry
	sm.notifyCountLocked()
	return &sessionVaultHandle{vault: v}, nil
}

func (sm *SessionManager) ActiveSessions() int {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	return len(sm.sessions)
}

func (sm *SessionManager) ReapExpired() int {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	now := sm.now()
	reaped := 0
	for elem := sm.lru.Back(); elem != nil; {
		prev := elem.Prev()
		entry := elem.Value.(*sessionEntry)
		if !now.Before(entry.expiresAt) {
			sm.evictLocked(entry)
			reaped++
		}
		elem = prev
	}
	if reaped > 0 {
		sm.notifyCountLocked()
	}
	return reaped
}

func (sm *SessionManager) Shutdown() {
	sm.stopOnce.Do(func() {
		close(sm.stopCh)
	})
	<-sm.doneCh

	sm.mu.Lock()
	defer sm.mu.Unlock()
	for _, entry := range sm.sessions {
		entry.vault.Close()
	}
	clear(sm.sessions)
	sm.lru.Init()
	sm.notifyCountLocked()
}

func (sm *SessionManager) evictLocked(entry *sessionEntry) {
	entry.vault.Close()
	delete(sm.sessions, entry.compositeKey)
	if entry.elem != nil {
		sm.lru.Remove(entry.elem)
		entry.elem = nil
	}
}

func (sm *SessionManager) notifyCountLocked() {
	if sm.onCountChange != nil {
		sm.onCountChange(int64(len(sm.sessions)))
	}
}

func (sm *SessionManager) reapLoop() {
	defer close(sm.doneCh)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-sm.stopCh:
			return
		case <-ticker.C:
			sm.ReapExpired()
		}
	}
}
