package vault

import (
	"context"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/config"
)

func TestSF4PutUnsupportedFormatReleasesLimiterBytes(t *testing.T) {
	lim := NewInFlightLimiter(4, 1<<20)
	v, err := NewPerRequestVault(context.Background(), config.PlaceholderFormat("bogus-format"), 16, 4096, time.Minute, lim)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	for i := 0; i < 5; i++ {
		if _, err := v.Put("EMAIL", []byte("someone@example.com")); err == nil {
			t.Fatal("expected unsupported format error")
		}
		if got := lim.ActiveBytes(); got != 0 {
			t.Fatalf("attempt %d: limiter active bytes = %d, want 0 (reservation leaked)", i, got)
		}
	}
	if got := lim.ActiveVaults(); got != 1 {
		t.Fatalf("active vaults = %d, want 1", got)
	}
}
