package vault

import (
	"bytes"
	"errors"
	"regexp"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/config"
)

func TestEphemeralVaultDeterministicAndZeroing(t *testing.T) {
	reHex := regexp.MustCompile("^§[0-9a-f]{8}$")

	// 1. Canonical per_request format: §P<seq> (§P1, §P2, ...)
	vSeq, err := NewEphemeral(config.FormatSectionSeq, 100)
	if err != nil {
		t.Fatalf("NewEphemeral(section_seq): %v", err)
	}
	p1, err := vSeq.Put("EMAIL", []byte("alice@example.com"))
	if err != nil {
		t.Fatalf("Put 1: %v", err)
	}
	if p1 != "§P1" {
		t.Fatalf("expected §P1, got %q", p1)
	}
	// Identical entity gets identical placeholder (KV-cache & relationship stability).
	p1Repeat, err := vSeq.Put("EMAIL", []byte("alice@example.com"))
	if err != nil || p1Repeat != "§P1" {
		t.Fatalf("expected deterministic repeat §P1, got %q err=%v", p1Repeat, err)
	}
	p2, err := vSeq.Put("EMAIL", []byte("bob@example.com"))
	if err != nil || p2 != "§P2" {
		t.Fatalf("expected §P2, got %q err=%v", p2, err)
	}

	vSeq.mu.RLock()
	rawBuf := vSeq.placeholderToPlain[p1]
	keyBuf := vSeq.key
	vSeq.mu.RUnlock()

	got, ok := vSeq.Lookup(p1)
	if !ok || string(got) != "alice@example.com" {
		t.Fatalf("Lookup failed: ok=%v got=%q", ok, string(got))
	}

	vSeq.Close()
	for i, b := range rawBuf {
		if b != 0 {
			t.Fatalf("plaintext byte %d was not zeroed after Close(): %x", i, b)
		}
	}
	for i, b := range keyBuf {
		if b != 0 {
			t.Fatalf("HMAC key byte %d was not zeroed after Close(): %x", i, b)
		}
	}
	if _, ok := vSeq.Lookup(p1); ok {
		t.Fatalf("Lookup after Close() must return false")
	}

	// 2. Canonical session format: §<8hex> (no P prefix)
	vHex, err := NewEphemeral(config.FormatSectionHex, 100)
	if err != nil {
		t.Fatalf("NewEphemeral(section_hex): %v", err)
	}
	h1, err := vHex.Put("EMAIL", []byte("alice@example.com"))
	if err != nil {
		t.Fatalf("Put hex: %v", err)
	}
	if !reHex.MatchString(h1) {
		t.Fatalf("expected §<8hex> matching ^§[0-9a-f]{8}$, got %q", h1)
	}
	h1Repeat, err := vHex.Put("EMAIL", []byte("alice@example.com"))
	if err != nil || h1Repeat != h1 {
		t.Fatalf("expected deterministic repeat %q, got %q", h1, h1Repeat)
	}
	vHex.Close()
}

func TestPerRequestVaultHardTTLExpiryZeroesBytes(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	v, err := NewEphemeralWithTTL(config.FormatSectionSeq, 100, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	v.now = func() time.Time { return now }
	v.expiresAt = now.Add(60 * time.Second)

	tok, err := v.Put("EMAIL", []byte("ttl@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	v.mu.RLock()
	rawBuf := v.placeholderToPlain[tok]
	v.mu.RUnlock()

	now = now.Add(61 * time.Second)
	if _, ok := v.Lookup(tok); ok {
		t.Fatal("expected Lookup to return false after per-request TTL expiry")
	}
	if !bytes.Equal(rawBuf, make([]byte, len(rawBuf))) {
		t.Fatal("plaintext was not zeroed on TTL expiry")
	}
	if _, err := v.Put("EMAIL", []byte("after@example.com")); !errors.Is(err, ErrVaultClosed) && !errors.Is(err, ErrVaultExpired) {
		t.Fatalf("expected closed/expired error on Put after TTL, got %v", err)
	}
}

func TestSessionManagerRejectsEmptyTenantAndSeqFormat(t *testing.T) {
	smHex := NewSessionManager(config.FormatSectionHex, 30*time.Minute, 10, 100, nil)
	defer smHex.Shutdown()

	if _, err := smHex.GetOrCreate("", "sess-1"); !errors.Is(err, ErrInvalidTenant) {
		t.Fatalf("expected ErrInvalidTenant for empty tenantID (no default fallback), got %v", err)
	}
	if _, err := smHex.GetOrCreate("tenant-a", ""); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("expected ErrInvalidSession for empty sessionID, got %v", err)
	}

	smSeq := NewSessionManager(config.FormatSectionSeq, 30*time.Minute, 10, 100, nil)
	defer smSeq.Shutdown()
	if _, err := smSeq.GetOrCreate("tenant-a", "sess-1"); !errors.Is(err, ErrInvalidSessionFormat) {
		t.Fatalf("expected ErrInvalidSessionFormat when session manager uses section_seq, got %v", err)
	}
}

func TestSessionManagerAbsoluteNonSlidingTTL(t *testing.T) {
	sm := NewSessionManager(config.FormatSectionHex, 15*time.Minute, 10, 100, nil)
	defer sm.Shutdown()

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	sm.now = func() time.Time { return now }

	s1, err := sm.GetOrCreate("tenant-a", "sess-abs")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s1.Put("EMAIL", []byte("abs@corp.com"))
	if err != nil {
		t.Fatal(err)
	}

	handle := s1.(*sessionVaultHandle)
	handle.vault.mu.RLock()
	buf := handle.vault.placeholderToPlain[tok]
	handle.vault.mu.RUnlock()

	// Access repeatedly at t=10m and t=14m — absolute TTL MUST NOT slide/extend!
	now = now.Add(10 * time.Minute)
	if _, err := sm.GetOrCreate("tenant-a", "sess-abs"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(4 * time.Minute) // t=14m
	sStill, err := sm.GetOrCreate("tenant-a", "sess-abs")
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := sStill.Lookup(tok); !ok || string(got) != "abs@corp.com" {
		t.Fatalf("expected session still valid at t=14m, got ok=%v val=%q", ok, string(got))
	}

	// Advance to t=15m01s (past original creation + 15m). Must be expired and zeroed!
	now = now.Add(61 * time.Second)
	if _, ok := sStill.Lookup(tok); ok {
		t.Fatal("session MUST expire at absolute TTL (15m) even after recent access at 14m")
	}
	if reaped := sm.ReapExpired(); reaped != 1 {
		t.Fatalf("expected 1 reaped expired session, got %d", reaped)
	}
	if !bytes.Equal(buf, make([]byte, len(buf))) {
		t.Fatal("expired session plaintext was not zeroed")
	}
}

func TestSessionManagerTenantIsolationAndLRUEviction(t *testing.T) {
	sm := NewSessionManager(config.FormatSectionHex, 15*time.Minute, 2, 100, nil)
	defer sm.Shutdown()

	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	sm.now = func() time.Time { return now }

	sA, err := sm.GetOrCreate("tenant-a", "sess-1")
	if err != nil {
		t.Fatal(err)
	}
	sB, err := sm.GetOrCreate("tenant-b", "sess-1") // Same session ID, different tenant!
	if err != nil {
		t.Fatal(err)
	}

	tokA, err := sA.Put("EMAIL", []byte("secret-a@corp.com"))
	if err != nil {
		t.Fatal(err)
	}

	// Tenant B must NEVER be able to look up Tenant A's placeholder.
	if val, ok := sB.Lookup(tokA); ok {
		t.Fatalf("cross-tenant isolation violated! tenant-b read %q", string(val))
	}

	// Capture Tenant A's underlying plaintext slice to verify zeroing upon LRU eviction.
	handleA := sA.(*sessionVaultHandle)
	handleA.vault.mu.RLock()
	bufA := handleA.vault.placeholderToPlain[tokA]
	handleA.vault.mu.RUnlock()

	// Creating a 3rd session with maxSessions=2 must evict tenant-a (LRU) and zero its bytes.
	if _, err := sm.GetOrCreate("tenant-c", "sess-1"); err != nil {
		t.Fatal(err)
	}
	if sm.ActiveSessions() != 2 {
		t.Fatalf("expected 2 active sessions, got %d", sm.ActiveSessions())
	}
	if !bytes.Equal(bufA, make([]byte, len(bufA))) {
		t.Fatalf("evicted session plaintext was not zeroed")
	}

	// Advance clock past TTL and verify ReapExpired zeroes and removes remaining sessions.
	now = now.Add(16 * time.Minute)
	if reaped := sm.ReapExpired(); reaped != 2 {
		t.Fatalf("expected 2 reaped sessions, got %d", reaped)
	}
	if sm.ActiveSessions() != 0 {
		t.Fatalf("expected 0 active sessions after reap, got %d", sm.ActiveSessions())
	}
}
