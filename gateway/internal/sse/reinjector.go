package sse

import (
	"bytes"

	"compliance-gateway/gateway/internal/config"
)

const maxHoldbackBytes = 64

// LookupFunc resolves a placeholder token to its vaulted plaintext bytes.
type LookupFunc func(placeholder string) ([]byte, bool)

// ReInjector is a streaming holdback state machine that restores reversible
// 8-hex (32-bit) placeholders and unescapes anti-spoofing markers across ALL
// placeholder syntaxes and arbitrary byte boundaries (including 1-byte chunks),
// with optional JSON string escaping for tool arguments.
type ReInjector struct {
	format          config.PlaceholderFormat
	lookup          LookupFunc
	jsonEscape      bool
	buf             []byte
	rehydratedCount int
}

// NewReInjector constructs a holdback re-injector for a single logical output stream/block.
func NewReInjector(format config.PlaceholderFormat, lookup LookupFunc, jsonEscape bool) *ReInjector {
	return &ReInjector{
		format:     format,
		lookup:     lookup,
		jsonEscape: jsonEscape,
	}
}

// RehydratedCount returns the number of placeholders restored by this re-injector.
func (r *ReInjector) RehydratedCount() int {
	return r.rehydratedCount
}

// Feed ingests the next delta chunk and returns all bytes safe to emit immediately.
// Zero bytes are held when no placeholder or spoof-escape opener prefix is present.
func (r *ReInjector) Feed(chunk string) string {
	if chunk == "" {
		return ""
	}
	r.buf = append(r.buf, chunk...)

	var out bytes.Buffer
	out.Grow(len(r.buf))

	for len(r.buf) > 0 {
		idx := indexNextOpener(r.buf)
		if idx == -1 {
			out.Write(r.buf)
			r.buf = r.buf[:0]
			break
		}
		if idx > 0 {
			out.Write(r.buf[:idx])
			r.buf = r.buf[idx:]
		}

		// Check all spoof escape syntaxes first.
		spStatus, spLen, spUnescaped := matchAnySpoof(r.buf)
		if spStatus == matchComplete {
			out.Write(spUnescaped)
			r.buf = r.buf[spLen:]
			continue
		}

		// Check active placeholder syntax.
		phStatus, phLen := r.matchPlaceholder(r.buf)
		if phStatus == matchComplete {
			tok := string(r.buf[:phLen])
			if r.lookup != nil {
				if plain, ok := r.lookup(tok); ok {
					r.rehydratedCount++
					if r.jsonEscape {
						out.WriteString(EscapeJSONStringContent(plain))
					} else {
						out.Write(plain)
					}
					clear(plain)
				} else {
					out.Write(r.buf[:phLen])
				}
			} else {
				out.Write(r.buf[:phLen])
			}
			r.buf = r.buf[phLen:]
			continue
		}

		if (spStatus == matchPrefix || phStatus == matchPrefix) && len(r.buf) < maxHoldbackBytes {
			break
		}

		out.WriteByte(r.buf[0])
		r.buf = r.buf[1:]
	}

	return out.String()
}

// Flush emits any remaining held bytes verbatim on stream EOF, block stop, or [DONE].
// Guarantees zero dropped characters.
func (r *ReInjector) Flush() string {
	if len(r.buf) == 0 {
		return ""
	}
	res := string(r.buf)
	r.buf = r.buf[:0]
	return res
}

type matchStatus int

const (
	matchNone matchStatus = iota
	matchPrefix
	matchComplete
)

func indexNextOpener(b []byte) int {
	for i, c := range b {
		if c == '<' || c == '[' || c == 0xC2 {
			return i
		}
	}
	return -1
}

type spoofSpec struct {
	lead    []byte
	tails   [][]byte
	hexTail bool // tail is a single ASCII hex digit (bare §<hex> anti-oracle form)
}

var allSpoofSpecs = []spoofSpec{
	{lead: []byte("<"), tails: [][]byte{[]byte("P:")}},
	{lead: []byte("[["), tails: [][]byte{[]byte("PII_"), []byte("PII:")}},
	{lead: []byte{0xC2, 0xA7}, tails: [][]byte{[]byte("P")}},
	{lead: []byte{0xC2, 0xA7}, hexTail: true}, // bare §~<hex> (compact §<8hex> form)
}

func matchAnySpoof(b []byte) (matchStatus, int, []byte) {
	anyPrefix := false
	for _, spec := range allSpoofSpecs {
		st, n, unesc := matchOneSpoof(b, spec.lead, spec.tails, spec.hexTail)
		if st == matchComplete {
			return matchComplete, n, unesc
		}
		if st == matchPrefix {
			anyPrefix = true
		}
	}
	if anyPrefix {
		return matchPrefix, 0, nil
	}
	return matchNone, 0, nil
}

func matchOneSpoof(b, lead []byte, tails [][]byte, hexTail bool) (matchStatus, int, []byte) {
	if len(b) < len(lead) {
		if bytes.HasPrefix(lead, b) {
			return matchPrefix, 0, nil
		}
		return matchNone, 0, nil
	}
	if !bytes.Equal(b[:len(lead)], lead) {
		return matchNone, 0, nil
	}

	i := len(lead)
	tildes := 0
	for i < len(b) && b[i] == '~' {
		tildes++
		i++
	}
	if i == len(b) {
		return matchPrefix, 0, nil
	}
	if tildes == 0 {
		return matchNone, 0, nil
	}

	rem := b[i:]
	if hexTail {
		if len(rem) < 4 {
			hexPrefix := true
			for _, c := range rem {
				if !isHexByte(c) {
					hexPrefix = false
				}
			}
			if hexPrefix {
				return matchPrefix, 0, nil
			}
			return matchNone, 0, nil
		}
		if isHexByte(rem[0]) && isHexByte(rem[1]) && isHexByte(rem[2]) && isHexByte(rem[3]) {
			unesc := make([]byte, 0, len(lead)+tildes)
			unesc = append(unesc, lead...)
			for k := 0; k < tildes-1; k++ {
				unesc = append(unesc, '~')
			}
			unesc = append(unesc, rem[0])
			return matchComplete, i + 1, unesc
		}
		return matchNone, 0, nil
	}
	anyPrefix := false
	for _, tail := range tails {
		if len(rem) < len(tail) {
			if bytes.HasPrefix(tail, rem) {
				anyPrefix = true
			}
			continue
		}
		if bytes.Equal(rem[:len(tail)], tail) {
			unesc := make([]byte, 0, len(lead)+tildes-1+len(tail))
			unesc = append(unesc, lead...)
			for k := 0; k < tildes-1; k++ {
				unesc = append(unesc, '~')
			}
			unesc = append(unesc, tail...)
			return matchComplete, i + len(tail), unesc
		}
	}
	if anyPrefix {
		return matchPrefix, 0, nil
	}
	return matchNone, 0, nil
}

func (r *ReInjector) matchPlaceholder(b []byte) (matchStatus, int) {
	switch r.format {
	case config.FormatBracket:
		return matchBracketPlaceholder(b)
	case config.FormatSection:
		return matchSectionPlaceholder(b)
	case config.FormatAngle:
		fallthrough
	default:
		return matchAnglePlaceholder(b)
	}
}

// <P:[0-9a-f]{8}> (12 bytes)
func matchAnglePlaceholder(b []byte) (matchStatus, int) {
	prefix := []byte("<P:")
	if len(b) < len(prefix) {
		if bytes.HasPrefix(prefix, b) {
			return matchPrefix, 0
		}
		return matchNone, 0
	}
	if !bytes.Equal(b[:len(prefix)], prefix) {
		return matchNone, 0
	}
	for i := 3; i < 11; i++ {
		if i >= len(b) {
			return matchPrefix, 0
		}
		if !isLowerHex(b[i]) {
			return matchNone, 0
		}
	}
	if len(b) < 12 {
		return matchPrefix, 0
	}
	if b[11] != '>' {
		return matchNone, 0
	}
	return matchComplete, 12
}

// §P[0-9a-f]{8} (11 bytes: 2 bytes for § + 1 byte for P + 8 hex bytes)
func matchSectionPlaceholder(b []byte) (matchStatus, int) {
	prefix := []byte{0xC2, 0xA7, 'P'}
	if len(b) < len(prefix) {
		if bytes.HasPrefix(prefix, b) {
			return matchPrefix, 0
		}
		return matchNone, 0
	}
	if !bytes.Equal(b[:len(prefix)], prefix) {
		return matchNone, 0
	}
	for i := 3; i < 11; i++ {
		if i >= len(b) {
			return matchPrefix, 0
		}
		if !isLowerHex(b[i]) {
			return matchNone, 0
		}
	}
	return matchComplete, 11
}

// [[PII_[A-Z0-9_]+_[0-9A-F]{8}]]
func matchBracketPlaceholder(b []byte) (matchStatus, int) {
	prefix := []byte("[[PII_")
	if len(b) < len(prefix) {
		if bytes.HasPrefix(prefix, b) {
			return matchPrefix, 0
		}
		return matchNone, 0
	}
	if !bytes.Equal(b[:len(prefix)], prefix) {
		return matchNone, 0
	}

	i := len(prefix)
	for i < len(b) {
		c := b[i]
		if c == ']' {
			if i+1 >= len(b) {
				return matchPrefix, 0
			}
			if b[i+1] != ']' {
				return matchNone, 0
			}
			body := b[len(prefix):i]
			if len(body) < 10 { // at least 1 char entity + '_' + 8 hex
				return matchNone, 0
			}
			sepIdx := len(body) - 9
			if body[sepIdx] != '_' {
				return matchNone, 0
			}
			for j := sepIdx + 1; j < len(body); j++ {
				if !isUpperHex(body[j]) {
					return matchNone, 0
				}
			}
			return matchComplete, i + 2
		}
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return matchNone, 0
		}
		i++
	}
	return matchPrefix, 0
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isLowerHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
}

func isUpperHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')
}

// StreamReInjector tracks independent holdback buffers per content block or tool-call index.
type StreamReInjector struct {
	format config.PlaceholderFormat
	lookup LookupFunc
	blocks map[string]*ReInjector
}

func NewStreamReInjector(format config.PlaceholderFormat, lookup LookupFunc) *StreamReInjector {
	return &StreamReInjector{
		format: format,
		lookup: lookup,
		blocks: make(map[string]*ReInjector),
	}
}

func (s *StreamReInjector) Feed(key string, jsonEscape bool, chunk string) string {
	ri, ok := s.blocks[key]
	if !ok {
		ri = NewReInjector(s.format, s.lookup, jsonEscape)
		s.blocks[key] = ri
	}
	return ri.Feed(chunk)
}

func (s *StreamReInjector) FlushKey(key string) string {
	ri, ok := s.blocks[key]
	if !ok {
		return ""
	}
	return ri.Flush()
}

func (s *StreamReInjector) FlushAll() map[string]string {
	out := make(map[string]string)
	for k, ri := range s.blocks {
		if rem := ri.Flush(); rem != "" {
			out[k] = rem
		}
	}
	return out
}

func (s *StreamReInjector) TotalRehydrated() int {
	total := 0
	for _, ri := range s.blocks {
		total += ri.RehydratedCount()
	}
	return total
}
