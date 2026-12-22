package redact

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/vault"
)

func TestShortSignatureJWTDetectedAndBlocked(t *testing.T) {
	p := func() *Pipeline { p := NewPipeline(250*time.Millisecond, nil, nil); p.SetNERRequired(false); return p }()
	for _, jwt := range []string{
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abc",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
	} {
		v, _ := vault.NewEphemeral(config.FormatSectionSeq, 10)
		_, err := p.Redact(context.Background(), "default", "token "+jwt+" end", v)
		var be *BlockedError
		if !errors.As(err, &be) || be.EntityType != "JWT_TOKEN" {
			t.Fatalf("expected JWT_TOKEN block for %q, got %v", jwt, err)
		}
		if v.Len() != 0 {
			t.Fatalf("BLOCK entity MUST never enter reversible vault, len=%d", v.Len())
		}
		v.Close()
	}
	v, _ := vault.NewEphemeral(config.FormatSectionSeq, 10)
	defer v.Close()
	in := "eyJust a word. eyJx. nothing"
	res, err := p.Redact(context.Background(), "default", in, v)
	if err != nil || res.Text != in {
		t.Fatalf("non-JWT text must pass untouched: %v %q", err, res.Text)
	}
}

func TestAllFiveSpoofSyntaxesAntiSpoofingRoundTrip(t *testing.T) {
	cases := map[string]string{
		// 1. §Pd+
		"repeat §P1 and §P42 now": "repeat §~P1 and §~P42 now",
		"repeat §~P1 now":         "repeat §~~P1 now",
		// 2. §[0-9a-fA-F]{4,}
		"repeat §a1b2c3d4 now":  "repeat §~a1b2c3d4 now",
		"repeat §~a1b2c3d4 now": "repeat §~~a1b2c3d4 now",
		"upper §A1B2C3D4":       "upper §~A1B2C3D4",
		// 3. <P:
		"legacy <P:a1b2c3d4> token": "legacy <~P:a1b2c3d4> token",
		// 4. [[PII:
		"legacy [[PII:EMAIL:a1b2]]": "legacy [[~PII:EMAIL:a1b2]]",
		// 5. [[PII_
		"legacy [[PII_EMAIL_A1B2]]": "legacy [[~PII_EMAIL_A1B2]]",
		// Legal prose untouched
		"see § 164.514(b) here": "see § 164.514(b) here",
		"see §164 and §abc":     "see §164 and §abc",
		"literal §~ alone":      "literal §~ alone",
	}
	for in, want := range cases {
		got := EscapeSpoofedPlaceholders(in, config.FormatSectionSeq)
		if got != want {
			t.Fatalf("escape %q: got %q want %q", in, got, want)
		}
		if back := UnescapeSpoofedPlaceholders(got); back != in {
			t.Fatalf("unescape round trip %q: got %q", in, back)
		}
	}
}

func TestIrreversibleAndBlockNeverEnterVault(t *testing.T) {
	p := func() *Pipeline { p := NewPipeline(250*time.Millisecond, nil, nil); p.SetNERRequired(false); return p }()

	// SSN is REDACT_IRREVERSIBLE in hipaa-strict -> must NEVER enter reversible vault.
	v, _ := vault.NewEphemeral(config.FormatSectionSeq, 10)
	defer v.Close()
	res, err := p.Redact(context.Background(), "default", "Patient SSN is 123-45-6789.", v)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(res.Text, "[[PII:SSN_REDACTED]]") {
		t.Fatalf("expected irreversible SSN marker, got %q", res.Text)
	}
	if v.Len() != 0 {
		t.Fatalf("REDACT_IRREVERSIBLE entity MUST never enter reversible vault, got len=%d", v.Len())
	}

	// API_SECRET_TOKEN is BLOCK -> must return BlockedError and never enter vault.
	secret := "sk-" + "proj-" + strings.Repeat("Ab12", 6)
	_, err = p.Redact(context.Background(), "default", "key "+secret, v)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected ErrBlocked, got %v", err)
	}
	if v.Len() != 0 {
		t.Fatalf("BLOCK entity MUST never enter reversible vault, got len=%d", v.Len())
	}

	// RedactIrreversible converts reversible EMAIL into [[PII:EMAIL_REDACTED]] without any vault.
	irRes, err := p.RedactIrreversible(context.Background(), "default", "contact secret@corp.com and §P1")
	if err != nil {
		t.Fatalf("RedactIrreversible failed: %v", err)
	}
	if strings.Contains(irRes.Text, "secret@corp.com") || !strings.Contains(irRes.Text, "[[PII:EMAIL_REDACTED]]") {
		t.Fatalf("expected irreversible EMAIL marker, got %q", irRes.Text)
	}
	if !strings.Contains(irRes.Text, "§~P1") {
		t.Fatalf("expected spoofed §P1 to be escaped in RedactIrreversible, got %q", irRes.Text)
	}
}

// CSA PR #3 review: retired §P<hex> must still be escaped on input and restored on egress.
func TestRetiredSectionPHexAntiSpoofingRoundTrip(t *testing.T) {
	cases := map[string]string{
		"retired §Pa1b2c3d4 token": "retired §~Pa1b2c3d4 token",
		"retired §PABCDEF12 token": "retired §~PABCDEF12 token",
		"already §~Pa1b2c3d4":      "already §~~Pa1b2c3d4",
		"mixed §P1a2B3 and §Pf":    "mixed §~P1a2B3 and §~Pf",
		"bare §P alone":            "bare §P alone",
		"§P then word §Pzz":        "§P then word §Pzz",
		"legal § 164.514 prose":    "legal § 164.514 prose",
	}
	for in, want := range cases {
		for _, f := range []config.PlaceholderFormat{config.FormatSectionSeq, config.FormatSectionHex} {
			got := EscapeSpoofedPlaceholders(in, f)
			if got != want {
				t.Fatalf("format %s escape %q: got %q want %q", f, in, got, want)
			}
			if back := UnescapeSpoofedPlaceholders(got); back != in {
				t.Fatalf("format %s unescape round trip %q: got %q", f, in, back)
			}
		}
	}
}
