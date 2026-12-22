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

// unescapeForDetection builds a shadow copy with JSON \uXXXX (including UTF-16 surrogate
// pairs) and URL %XX sequences decoded, alongside exact byte-offset maps (starts[i], ends[i])
// back to the source string s. If s contains neither '%' nor '\\', it returns changed=false
// with zero allocations.
func unescapeForDetection(s string) (decoded string, starts []int, ends []int, changed bool) {
	if !strings.ContainsAny(s, "%\\") {
		return s, nil, nil, false
	}

	var out strings.Builder
	out.Grow(len(s))
	starts = make([]int, 0, len(s))
	ends = make([]int, 0, len(s))

	emit := func(chunk string, origStart, origEnd int) {
		for k := 0; k < len(chunk); k++ {
			out.WriteByte(chunk[k])
			starts = append(starts, origStart)
			ends = append(ends, origEnd)
		}
	}

	hexVal := func(b byte) (byte, bool) {
		switch {
		case b >= '0' && b <= '9':
			return b - '0', true
		case b >= 'a' && b <= 'f':
			return b - 'a' + 10, true
		case b >= 'A' && b <= 'F':
			return b - 'A' + 10, true
		default:
			return 0, false
		}
	}

	parseHex4 := func(str string) (rune, bool) {
		if len(str) < 4 {
			return 0, false
		}
		var v rune
		for j := 0; j < 4; j++ {
			d, ok := hexVal(str[j])
			if !ok {
				return 0, false
			}
			v = (v << 4) | rune(d)
		}
		return v, true
	}

	i := 0
	n := len(s)
	for i < n {
		// JSON \uXXXX escape (and optional UTF-16 surrogate pair)
		if s[i] == '\\' && i+6 <= n && s[i+1] == 'u' {
			if r1, ok := parseHex4(s[i+2 : i+6]); ok {
				if r1 >= 0xD800 && r1 <= 0xDBFF && i+12 <= n && s[i+6] == '\\' && s[i+7] == 'u' {
					if r2, ok2 := parseHex4(s[i+8 : i+12]); ok2 && r2 >= 0xDC00 && r2 <= 0xDFFF {
						cp := 0x10000 + ((r1 - 0xD800) << 10) + (r2 - 0xDC00)
						emit(string(cp), i, i+12)
						i += 12
						changed = true
						continue
					}
				}
				emit(string(r1), i, i+6)
				i += 6
				changed = true
				continue
			}
		}

		// URL %XX percent-encoding (collect contiguous %XX bytes so UTF-8 sequences stay intact)
		if s[i] == '%' && i+3 <= n {
			_, ok1 := hexVal(s[i+1])
			_, ok2 := hexVal(s[i+2])
			if ok1 && ok2 {
				origStart := i
				var buf []byte
				for i+3 <= n && s[i] == '%' {
					h, o1 := hexVal(s[i+1])
					l, o2 := hexVal(s[i+2])
					if !o1 || !o2 {
						break
					}
					buf = append(buf, (h<<4)|l)
					i += 3
				}
				emit(string(buf), origStart, i)
				changed = true
				continue
			}
		}

		emit(s[i:i+1], i, i+1)
		i++
	}

	if !changed {
		return s, nil, nil, false
	}
	return out.String(), starts, ends, true
}
