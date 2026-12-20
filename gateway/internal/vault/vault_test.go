package vault

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/config"
)

func TestEphemeralVaultDeterministicAndZeroing(t *testing.T) {
	formats := []struct {
		fmt    config.PlaceholderFormat
		prefix string
	}{
		{config.FormatAngle, "<P:"},
		{config.FormatBracket, "[[PII_EMAIL_"},
		{config.FormatSection, "§P"},
	}

	for _, tc := range formats {
		v, err := NewEphemeral(tc.fmt, 100)
		if err != nil {
			t.Fatalf("NewEphemeral(%s): %v", tc.fmt, err)
		}
		p1, err := v.Put("EMAIL", []byte("alice@example.com"))
		if err != nil {
			t.Fatalf("Put: %v", err)
		}
		if !strings.HasPrefix(p1, tc.prefix) {
			t.Fatalf("format %s: expected prefix %q, got %q", tc.fmt, tc.prefix, p1)
		}

		// Deterministic multi-turn mapping for identical literal.
		p2, err := v.Put("EMAIL", []byte("alice@example.com"))
		if err != nil {
			t.Fatalf("Put repeat: %v", err)
		}
		if p1 != p2 {
			t.Fatalf("expected deterministic placeholder, got %q vs %q", p1, p2)
		}

		// Grab internal backing slice reference before Close() to verify explicit byte-zeroing.
		v.mu.RLock()
		rawBuf := v.placeholderToPlain[p1]
		keyBuf := v.key
		v.mu.RUnlock()

		got, ok := v.Lookup(p1)
		if !ok || string(got) != "alice@example.com" {
			t.Fatalf("Lookup failed: ok=%v got=%q", ok, string(got))
		}

		v.Close()

		// Verify explicit byte-zeroing of both plaintext buffer and HMAC key.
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
		if _, ok := v.Lookup(p1); ok {
			t.Fatalf("Lookup after Close() must return false")
		}
	}
}

func TestSessionManagerTenantIsolationAndLRUEviction(t *testing.T) {
	sm := NewSessionManager(config.FormatAngle, 15*time.Minute, 2, 100, nil)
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
