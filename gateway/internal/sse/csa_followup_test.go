package sse

import (
	"strings"
	"testing"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/redact"
	"compliance-gateway/gateway/internal/vault"
)

func TestAllFiveSpoofSyntaxesUnescapedAcrossOneByteChunks(t *testing.T) {
	for _, fmtType := range []config.PlaceholderFormat{config.FormatSectionSeq, config.FormatSectionHex} {
		for _, original := range []string{
			"x §P1 §P42 §a1b2c3d4 <P:a1b2c3d4> [[PII:EMAIL:a1b2]] [[PII_EMAIL_A1B2]] y §~b2c3 § 164.514 §164 end",
			"§A1B2C3D4",
			"§P99",
		} {
			escaped := redact.EscapeSpoofedPlaceholders(original, fmtType)
			ri := NewReInjector(fmtType, nil, false)
			got := feedOneByteAtATime(ri, escaped)
			if got != original {
				t.Fatalf("format %s: round trip mismatch\nescaped: %q\nwant: %q\ngot:  %q", fmtType, escaped, original, got)
			}
			for _, forbidden := range []string{"§P1", "§P42", "§P99", "§a1b2", "§A1B2", "<P:", "[[PII:", "[[PII_"} {
				if strings.Contains(original, forbidden) && strings.Contains(escaped, forbidden) {
					t.Fatalf("format %s: spoof syntax %q must be escaped on input: %q", fmtType, forbidden, escaped)
				}
			}
		}
	}
}

func FuzzBareSectionHexSpoofRoundTrip(f *testing.F) {
	f.Add("§a1b2c3d4", uint8(1))
	f.Add("prefix § 164.514 and §~deadbeef §P12 <P:abc> [[PII:X]] [[PII_X]]", uint8(3))
	f.Fuzz(func(t *testing.T, input string, step uint8) {
		escaped := redact.EscapeSpoofedPlaceholders(input, config.FormatSectionSeq)
		n := int(step%5) + 1
		ri := NewReInjector(config.FormatSectionSeq, nil, false)
		var b strings.Builder
		for i := 0; i < len(escaped); i += n {
			end := i + n
			if end > len(escaped) {
				end = len(escaped)
			}
			b.WriteString(ri.Feed(escaped[i:end]))
		}
		b.WriteString(ri.Flush())
		whole := NewReInjector(config.FormatSectionSeq, nil, false)
		want := whole.Feed(escaped) + whole.Flush()
		if b.String() != want {
			t.Fatalf("chunk boundary mismatch: %q vs %q", b.String(), want)
		}
	})
}

// CSA PR #3 review: retired §P<hex> spoofs must be escaped upstream and unescaped back
// to the caller's literal across 1-byte SSE chunks, never rehydrating a real vault entry.
func TestRetiredSectionPHexSpoofUnescapedAcrossOneByteChunks(t *testing.T) {
	for _, fmtType := range []config.PlaceholderFormat{config.FormatSectionSeq, config.FormatSectionHex} {
		v, err := vault.NewEphemeral(fmtType, 100)
		if err != nil {
			t.Fatal(err)
		}
		realTok, err := v.Put("EMAIL", []byte("victim@secret-corp.com"))
		if err != nil {
			t.Fatal(err)
		}
		caller := "forged §Pa1b2c3d4 and §PABCDEF12 and §~Pa1b2 § 164.514"
		escaped := redact.EscapeSpoofedPlaceholders(caller, fmtType) + " real " + realTok + " end"
		if strings.Contains(escaped, "§Pa1b2c3d4") || strings.Contains(escaped, "§PABCDEF12") {
			t.Fatalf("format %s: retired §P<hex> must be escaped upstream: %q", fmtType, escaped)
		}
		if !strings.Contains(escaped, "§~Pa1b2c3d4") || !strings.Contains(escaped, "§~PABCDEF12") {
			t.Fatalf("format %s: expected §~P<hex> escapes, got %q", fmtType, escaped)
		}
		ri := NewReInjector(fmtType, v.Lookup, false)
		got := feedOneByteAtATime(ri, escaped)
		want := "forged §Pa1b2c3d4 and §PABCDEF12 and §~Pa1b2 § 164.514 real victim@secret-corp.com end"
		if got != want {
			t.Fatalf("format %s: round trip mismatch\nescaped: %q\nwant: %q\ngot:  %q", fmtType, escaped, want, got)
		}
		v.Close()
	}
}
