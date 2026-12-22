package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/config"
)

func TestM1PerRequestVaultHardEntryCap1024(t *testing.T) {
	// Even if caller requests > 1024 entries, per-request vault clamps hard cap to 1024.
	v, err := NewPerRequestVault(context.Background(), config.FormatSectionSeq, 5000, config.MaxPerRequestVaultBytes, 60*time.Second, nil)
	if err != nil {
		t.Fatalf("NewPerRequestVault: %v", err)
	}
	defer v.Close()

	for i := 0; i < config.MaxPerRequestVaultEntries; i++ {
		if _, err := v.Put("EMAIL", []byte(fmt.Sprintf("u%04d@e.co", i))); err != nil {
			t.Fatalf("Put %d unexpectedly failed: %v", i, err)
		}
	}
	// Duplicate entry must still succeed without consuming extra slot.
	if _, err := v.Put("EMAIL", []byte("u0000@e.co")); err != nil {
		t.Fatalf("duplicate Put should reuse slot, got: %v", err)
	}
	// 1025th distinct entry MUST fail with ErrVaultCapacity.
	if _, err := v.Put("EMAIL", []byte("overflow@e.co")); !errors.Is(err, ErrVaultCapacity) {
		t.Fatalf("expected ErrVaultCapacity on 1025th entry, got: %v", err)
	}
}

func TestM1PerRequestVaultHardByteCap256KiB(t *testing.T) {
	// Even if caller requests > 256 KiB, per-request vault clamps hard cap to 256 KiB.
	v, err := NewPerRequestVault(context.Background(), config.FormatSectionSeq, 1024, 10<<20, 60*time.Second, nil)
	if err != nil {
		t.Fatalf("NewPerRequestVault: %v", err)
	}
	defer v.Close()

	// Insert 64 entries of 4 KiB = exact 256 KiB.
	for i := 0; i < 64; i++ {
		payload := bytes.Repeat([]byte{byte('a' + (i % 26))}, 4096)
		payload[0] = byte(i)
		if _, err := v.Put("EXACT_LITERAL", payload); err != nil {
			t.Fatalf("Put %d failed: %v", i, err)
		}
	}
	if v.TotalBytes() != config.MaxPerRequestVaultBytes {
		t.Fatalf("expected TotalBytes=%d, got %d", config.MaxPerRequestVaultBytes, v.TotalBytes())
	}
	// One more byte MUST fail with ErrVaultCapacity.
	if _, err := v.Put("EXACT_LITERAL", []byte("x")); !errors.Is(err, ErrVaultCapacity) {
		t.Fatalf("expected ErrVaultCapacity exceeding 256 KiB, got: %v", err)
	}
}

func TestM1GlobalInFlightVaultAndByteCaps(t *testing.T) {
	lim := NewInFlightLimiter(2, 100)

	v1, err := NewPerRequestVault(context.Background(), config.FormatSectionSeq, 100, 100, 60*time.Second, lim)
	if err != nil {
		t.Fatalf("v1: %v", err)
	}
	v2, err := NewPerRequestVault(context.Background(), config.FormatSectionSeq, 100, 100, 60*time.Second, lim)
	if err != nil {
		t.Fatalf("v2: %v", err)
	}
	// 3rd concurrent vault must fail closed with ErrInFlightVaultLimit.
	if _, err := NewPerRequestVault(context.Background(), config.FormatSectionSeq, 100, 100, 60*time.Second, lim); !errors.Is(err, ErrInFlightVaultLimit) {
		t.Fatalf("expected ErrInFlightVaultLimit, got: %v", err)
	}
	if lim.ActiveVaults() != 2 {
		t.Fatalf("expected 2 active vaults, got %d", lim.ActiveVaults())
	}

	// Reserve 60 bytes in v1 and 40 bytes in v2 -> exact 100 bytes global limit.
	if _, err := v1.Put("EXACT_LITERAL", bytes.Repeat([]byte("a"), 60)); err != nil {
		t.Fatalf("v1 Put: %v", err)
	}
	if _, err := v2.Put("EXACT_LITERAL", bytes.Repeat([]byte("b"), 40)); err != nil {
		t.Fatalf("v2 Put: %v", err)
	}
	if _, err := v2.Put("EXACT_LITERAL", []byte("z")); !errors.Is(err, ErrVaultCapacity) {
		t.Fatalf("expected ErrVaultCapacity on global byte cap, got: %v", err)
	}

	// Closing v1 releases slot and 60 bytes.
	v1.Close()
	if lim.ActiveVaults() != 1 || lim.ActiveBytes() != 40 {
		t.Fatalf("expected (1 vault, 40 bytes) after v1.Close(), got (%d, %d)", lim.ActiveVaults(), lim.ActiveBytes())
	}
	v2.Close()
	if lim.ActiveVaults() != 0 || lim.ActiveBytes() != 0 {
		t.Fatalf("expected (0 vaults, 0 bytes) after v2.Close(), got (%d, %d)", lim.ActiveVaults(), lim.ActiveBytes())
	}
}

func TestM1ContextCancellationZeroesVaultImmediately(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	lim := NewInFlightLimiter(4, 4096)

	v, err := NewPerRequestVault(ctx, config.FormatSectionSeq, 100, 1024, 60*time.Second, lim)
	if err != nil {
		t.Fatalf("NewPerRequestVault: %v", err)
	}
	tok, err := v.Put("EMAIL", []byte("disconnect@example.com"))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	v.mu.RLock()
	rawBuf := v.placeholderToPlain[tok]
	keyBuf := v.key
	v.mu.RUnlock()

	// Simulate client disconnect by canceling request context.
	cancel()

	// Lookup must immediately fail and bytes must be zeroed.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, ok := v.Lookup(tok); !ok && lim.ActiveVaults() == 0 && lim.ActiveBytes() == 0 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if _, ok := v.Lookup(tok); ok {
		t.Fatal("Lookup must fail after context cancellation")
	}
	if !bytes.Equal(rawBuf, make([]byte, len(rawBuf))) {
		t.Fatal("plaintext bytes were not zeroed on context cancellation")
	}
	if !bytes.Equal(keyBuf, make([]byte, len(keyBuf))) {
		t.Fatal("HMAC key bytes were not zeroed on context cancellation")
	}
	if lim.ActiveVaults() != 0 || lim.ActiveBytes() != 0 {
		t.Fatalf("limiter not released on context cancellation: vaults=%d bytes=%d", lim.ActiveVaults(), lim.ActiveBytes())
	}
}

func TestM1CrossRequestVaultIsolation(t *testing.T) {
	va, err := NewPerRequestVault(context.Background(), config.FormatSectionSeq, 100, 1024, 60*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer va.Close()
	vb, err := NewPerRequestVault(context.Background(), config.FormatSectionSeq, 100, 1024, 60*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer vb.Close()

	ta, _ := va.Put("EMAIL", []byte("alice@req-a.com"))
	tb, _ := vb.Put("EMAIL", []byte("bob@req-b.com"))
	if ta != "§P1" || tb != "§P1" {
		t.Fatalf("expected both per-request vaults to start at §P1, got %q and %q", ta, tb)
	}
	ga, _ := va.Lookup("§P1")
	gb, _ := vb.Lookup("§P1")
	if string(ga) != "alice@req-a.com" || string(gb) != "bob@req-b.com" {
		t.Fatalf("cross-request contamination: A=%q B=%q", string(ga), string(gb))
	}
}
