package sse

import (
	"strings"
	"testing"

	"compliance-gateway/gateway/internal/config"
	"compliance-gateway/gateway/internal/redact"
)

func TestBareSectionHexSpoofUnescapedAcrossOneByteChunks(t *testing.T) {
	for _, fmtType := range []config.PlaceholderFormat{config.FormatAngle, config.FormatBracket, config.FormatSection} {
		for _, original := range []string{
			"x §a1b2c3d4 y §~b2c3 § 164.514 §164 end",
			"§A1B2C3D4",
		} {
			escaped := redact.EscapeSpoofedPlaceholders(original, fmtType)
			ri := NewReInjector(fmtType, nil, false)
			got := feedOneByteAtATime(ri, escaped)
			if got != original {
				t.Fatalf("format %s: round trip mismatch\nescaped: %q\nwant: %q\ngot:  %q", fmtType, escaped, original, got)
			}
			if strings.Contains(escaped, "§a1b2") || strings.Contains(escaped, "§A1B2") {
				t.Fatalf("bare section+hex must be escaped on input: %q", escaped)
			}
		}
	}
}

func FuzzBareSectionHexSpoofRoundTrip(f *testing.F) {
	f.Add("§a1b2c3d4", uint8(1))
	f.Add("prefix § 164.514 and §~deadbeef §Pf00", uint8(3))
	f.Fuzz(func(t *testing.T, input string, step uint8) {
		escaped := redact.EscapeSpoofedPlaceholders(input, config.FormatSection)
		n := int(step%5) + 1
		ri := NewReInjector(config.FormatSection, nil, false)
		var b strings.Builder
		for i := 0; i < len(escaped); i += n {
			end := i + n
			if end > len(escaped) {
				end = len(escaped)
			}
			b.WriteString(ri.Feed(escaped[i:end]))
		}
		b.WriteString(ri.Flush())
		whole := NewReInjector(config.FormatSection, nil, false)
		want := whole.Feed(escaped) + whole.Flush()
		if b.String() != want {
			t.Fatalf("chunk boundary mismatch: %q vs %q", b.String(), want)
		}
		// If input contained no genuine placeholders, unescaping must restore it exactly.
		if !strings.Contains(input, "§P") && want != input && redact.UnescapeSpoofedPlaceholders(escaped) != input {
			t.Fatalf("round trip failed: input %q escaped %q out %q", input, escaped, want)
		}
	})
}
