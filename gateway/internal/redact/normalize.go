package redact

import (
	"strings"

	"golang.org/x/text/unicode/norm"
)

// Normalize strips zero-width / invisible formatting characters and applies
// Unicode NFKC normalization before detection so obfuscated PII/secrets cannot evade extractors.
func Normalize(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isInvisible(r) {
			continue
		}
		b.WriteRune(r)
	}
	return norm.NFKC.String(b.String())
}

func isInvisible(r rune) bool {
	switch r {
	case '\u00AD', // Soft hyphen
		'\u034F',                                         // Combining grapheme joiner
		'\u180E',                                         // Mongolian vowel separator
		'\u200B',                                         // Zero-width space
		'\u200C',                                         // Zero-width non-joiner
		'\u200D',                                         // Zero-width joiner
		'\u200E',                                         // Left-to-right mark
		'\u200F',                                         // Right-to-left mark
		'\u202A', '\u202B', '\u202C', '\u202D', '\u202E', // Bidi formatting
		'\u2060',                               // Word joiner
		'\u2061', '\u2062', '\u2063', '\u2064', // Invisible math operators
		'\u2066', '\u2067', '\u2068', '\u2069', // Bidi isolates
		'\uFEFF': // BOM / Zero-width no-break space
		return true
	}
	return false
}
