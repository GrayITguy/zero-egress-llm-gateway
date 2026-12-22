package redact

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// homoglyphFold maps Cyrillic and Greek visual confusables to their ASCII equivalents.
var homoglyphFold = map[rune]rune{
	// Cyrillic uppercase
	'\u0410': 'A', '\u0412': 'B', '\u0421': 'C', '\u0415': 'E', '\u041d': 'H',
	'\u0406': 'I', '\u041a': 'K', '\u041c': 'M', '\u041e': 'O', '\u0420': 'P',
	'\u0422': 'T', '\u0425': 'X', '\u0423': 'Y',
	// Cyrillic lowercase
	'\u0430': 'a', '\u0435': 'e', '\u0456': 'i', '\u043e': 'o', '\u0440': 'p',
	'\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u043a': 'k', '\u043c': 'm',
	// Greek uppercase
	'\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0396': 'Z', '\u0397': 'H',
	'\u0399': 'I', '\u039a': 'K', '\u039c': 'M', '\u039d': 'N', '\u039f': 'O',
	'\u03a1': 'P', '\u03a4': 'T', '\u03a5': 'Y', '\u03a7': 'X',
	// Greek lowercase
	'\u03b1': 'a', '\u03bf': 'o', '\u03c1': 'p',
}

// Normalize applies pre-detection normalization:
// 1) Bidi RLO (U+202E ... U+202C / newline) un-reversal,
// 2) zero-width / invisible / bidi formatting removal,
// 3) Unicode NFKC normalization,
// 4) Cyrillic & Greek confusable homoglyph folding.
func Normalize(s string) string {
	if s == "" {
		return ""
	}
	if isPureASCII(s) {
		return s
	}
	out, _, _ := NormalizeWithMap(s)
	return out
}

func isPureASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// NormalizeWithMap performs the full v0.2 pre-detection normalization while returning
// exact byte-offset maps (starts[i], ends[i]) from each emitted byte in normalized back
// to the source byte range [starts[i], ends[i]) in s.
func NormalizeWithMap(s string) (normalized string, starts []int, ends []int) {
	if s == "" {
		return "", nil, nil
	}

	var b strings.Builder
	b.Grow(len(s))
	starts = make([]int, 0, len(s))
	ends = make([]int, 0, len(s))

	emit := func(chunk string, origStart, origEnd int) {
		for k := 0; k < len(chunk); k++ {
			b.WriteByte(chunk[k])
			starts = append(starts, origStart)
			ends = append(ends, origEnd)
		}
	}

	emitRune := func(r rune, origStart, origEnd int) {
		if isInvisible(r) {
			return
		}
		if r >= 0 && r < utf8.RuneSelf {
			b.WriteRune(r)
			starts = append(starts, origStart)
			ends = append(ends, origEnd)
			return
		}
		nfkc := norm.NFKC.String(string(r))
		for _, nr := range nfkc {
			if isInvisible(nr) {
				continue
			}
			if folded, ok := homoglyphFold[nr]; ok {
				nr = folded
			}
			emit(string(nr), origStart, origEnd)
		}
	}

	i := 0
	n := len(s)
	for i < n {
		r, size := utf8.DecodeRuneInString(s[i:])
		// Bidi RLO (U+202E) un-reversal: scan to matching PDF (U+202C) or newline '\n'.
		if r == '\u202E' {
			rloStart := i
			j := i + size
			var inner []rune
			pdfEnd := n
			for j < n {
				nr, nsz := utf8.DecodeRuneInString(s[j:])
				if nr == '\u202C' {
					pdfEnd = j + nsz
					j = pdfEnd
					break
				}
				if nr == '\n' {
					pdfEnd = j
					break
				}
				if !isInvisible(nr) {
					inner = append(inner, nr)
				}
				j += nsz
			}
			if j >= n {
				pdfEnd = n
			}
			for k := len(inner) - 1; k >= 0; k-- {
				emitRune(inner[k], rloStart, pdfEnd)
			}
			i = pdfEnd
			continue
		}
		emitRune(r, i, i+size)
		i += size
	}

	return b.String(), starts, ends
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

// composeOffsetMaps composes an outer offset map (pass2 -> pass1) with an inner
// offset map (pass1 -> orig), returning (pass2 -> orig).
func composeOffsetMaps(innerStarts, innerEnds, outerStarts, outerEnds []int) ([]int, []int) {
	n := len(outerStarts)
	starts := make([]int, n)
	ends := make([]int, n)
	for i := 0; i < n; i++ {
		os := outerStarts[i]
		oe := outerEnds[i] - 1
		if os < 0 {
			os = 0
		}
		if os >= len(innerStarts) {
			os = len(innerStarts) - 1
		}
		if oe < os {
			oe = os
		}
		if oe >= len(innerEnds) {
			oe = len(innerEnds) - 1
		}
		starts[i] = innerStarts[os]
		ends[i] = innerEnds[oe]
	}
	return starts, ends
}

// unescapeForDetection builds a shadow copy with up to 2 passes of URL %XX,
// HTML numeric/hex/named entities, and JSON \uXXXX (including UTF-16 surrogate
// pairs) decoded, followed by NormalizeWithMap if any non-ASCII runes appeared,
// alongside exact byte-offset maps (starts[i], ends[i]) back to s.
// If s contains none of '%', '\\', or '&', it returns changed=false with zero allocations.
func unescapeForDetection(s string) (decoded string, starts []int, ends []int, changed bool) {
	if !strings.ContainsAny(s, "%\\&") {
		return s, nil, nil, false
	}

	d1, s1, e1, c1 := unescapeOnce(s)
	if !c1 {
		return s, nil, nil, false
	}

	cur, curS, curE := d1, s1, e1

	// Pass 2 (max 2 passes per GO_PARSING_SPEC_V02.md Section 1.3): catches double-encoded
	// sequences such as %252D -> %2D -> '-' and &amp;#45; -> &#45; -> '-'.
	if strings.ContainsAny(cur, "%\\&") {
		if d2, s2, e2, c2 := unescapeOnce(cur); c2 {
			curS, curE = composeOffsetMaps(curS, curE, s2, e2)
			cur = d2
		}
	}

	// If unescaping introduced non-ASCII runes (e.g., %E2%80%AE or \u202e Bidi RLO,
	// or %D0%90 Cyrillic homoglyph), normalize and compose the offset map back to s.
	if !isPureASCII(cur) {
		normCur, ns, ne := NormalizeWithMap(cur)
		if len(normCur) > 0 && len(curS) > 0 {
			curS, curE = composeOffsetMaps(curS, curE, ns, ne)
			cur = normCur
		}
	}

	return cur, curS, curE, true
}

func unescapeOnce(s string) (decoded string, starts []int, ends []int, changed bool) {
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

		// HTML numeric/hex/named entities: &#45; &#x2D; &amp; &lt; &gt; &quot; &apos; &nbsp;
		if s[i] == '&' {
			if repl, consumed, ok := parseHTMLEntity(s[i:]); ok {
				emit(repl, i, i+consumed)
				i += consumed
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

func parseHTMLEntity(s string) (string, int, bool) {
	if len(s) < 4 || s[0] != '&' {
		return "", 0, false
	}
	limit := 12
	if len(s) < limit {
		limit = len(s)
	}
	semi := strings.IndexByte(s[:limit], ';')
	if semi < 2 {
		return "", 0, false
	}
	body := s[1:semi]
	if body[0] == '#' {
		if len(body) < 2 {
			return "", 0, false
		}
		var val uint64
		var err error
		if body[1] == 'x' || body[1] == 'X' {
			if len(body) < 3 || len(body) > 8 {
				return "", 0, false
			}
			val, err = strconv.ParseUint(body[2:], 16, 32)
		} else {
			if len(body) > 8 {
				return "", 0, false
			}
			val, err = strconv.ParseUint(body[1:], 10, 32)
		}
		if err != nil || val == 0 || val > utf8.MaxRune {
			return "", 0, false
		}
		r := rune(val)
		if !utf8.ValidRune(r) {
			return "", 0, false
		}
		return string(r), semi + 1, true
	}

	switch strings.ToLower(body) {
	case "amp":
		return "&", semi + 1, true
	case "lt":
		return "<", semi + 1, true
	case "gt":
		return ">", semi + 1, true
	case "quot":
		return "\"", semi + 1, true
	case "apos", "#39":
		return "'", semi + 1, true
	case "nbsp":
		return " ", semi + 1, true
	case "ndash", "mdash", "hyphen":
		return "-", semi + 1, true
	}
	return "", 0, false
}
