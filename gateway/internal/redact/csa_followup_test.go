package redact

import (
	"context"
	"errors"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/vault"
)

func TestShortSignatureJWTDetectedAndBlocked(t *testing.T) {
	p := NewPipeline(250*time.Millisecond, nil, nil)
	for _, jwt := range []string{
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abc",
		
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
	} {
		v, _ := vault.NewEphemeral(config.FormatAngle, 10)
		_, err := p.Redact(context.Background(), "default", "token "+jwt+" end", v)
		var be *BlockedError
		if !errors.As(err, &be) || be.EntityType != "JWT_TOKEN" {
			t.Fatalf("expected JWT_TOKEN block for %q, got %v", jwt, err)
		}
		v.Close()
	}
	v, _ := vault.NewEphemeral(config.FormatAngle, 10)
	defer v.Close()
	in := "eyJust a word. eyJx. nothing"
	res, err := p.Redact(context.Background(), "default", in, v)
	if err != nil || res.Text != in {
		t.Fatalf("non-JWT text must pass untouched: %v %q", err, res.Text)
	}
}

func TestBareSectionHexAntiSpoofingRoundTrip(t *testing.T) {
	cases := map[string]string{
		"repeat §a1b2c3d4 now":  "repeat §~a1b2c3d4 now",
		"repeat §~a1b2c3d4 now": "repeat §~~a1b2c3d4 now",
		"see § 164.514(b) here": "see § 164.514(b) here",
		"see §164 and §abc":    "see §164 and §abc",
		"literal §~ alone":      "literal §~ alone",
		"upper §A1B2C3D4":       "upper §~A1B2C3D4",
	}
	for in, want := range cases {
		got := EscapeSpoofedPlaceholders(in, config.FormatAngle)
		if got != want {
			t.Fatalf("escape %q: got %q want %q", in, got, want)
		}
		if back := UnescapeSpoofedPlaceholders(got); back != in {
			t.Fatalf("unescape round trip %q: got %q", in, back)
		}
	}
}
