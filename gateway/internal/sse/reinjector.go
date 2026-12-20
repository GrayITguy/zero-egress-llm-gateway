package sse

import (
	"bytes"

	"compliance-gateway/gateway/internal/config"
)

const maxHoldbackBytes = 64

// LookupFunc resolves a placeholder token to its vaulted plaintext bytes.
type LookupFunc func(placeholder string) ([]byte, bool)

// ReInjector is a streaming holdback state machine that restores reversible
// placeholders and unescapes anti-spoofing markers across arbitrary byte boundaries
// (including 1-byte chunks), with optional JSON string escaping for tool arguments.
type ReInjector struct {
	format     config.PlaceholderFormat
	lookup     LookupFunc
	jsonEscape bool
	buf        []byte
}

// NewReInjector constructs a holdback re-injector for a single logical output stream/block.
func NewReInjector(format config.PlaceholderFormat, lookup LookupFunc, jsonEscape bool) *ReInjector {
	return &ReInjector{
		format:     format,
		lookup:     lookup,
		jsonEscape: jsonEscape,
	}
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

	firstByte := r.openerFirstByte()

	for len(r.buf) > 0 {
		idx := bytes.IndexByte(r.buf, firstByte)
		if idx == -1 {
			out.Write(r.buf)
			r.buf = r.buf[:0]
			break
		}
		if idx > 0 {
			out.Write(r.buf[:idx])
			r.buf = r.buf[idx:]
		}

		// r.buf[0] == firstByte. Check spoof escape first, then placeholder.
		spStatus, spLen, spUnescaped := r.matchSpoof(r.buf)
		if spStatus == matchComplete {
			out.Write(spUnescaped)
			r.buf = r.buf[spLen:]
			continue
		}

		phStatus, phLen := r.matchPlaceholder(r.buf)
		if phStatus == matchComplete {
			tok := string(r.buf[:phLen])
			if r.lookup != nil {
				if plain, ok := r.lookup(tok); ok {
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

		// If either could still complete with more bytes and we haven't exceeded max holdback, wait.
		if (spStatus == matchPrefix || phStatus == matchPrefix) && len(r.buf) < maxHoldbackBytes {
			break
		}

		// Neither matches nor can match: emit 1 byte and advance to prevent stalls or dropped bytes.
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

func (r *ReInjector) openerFirstByte() byte {
	switch r.format {
	case config.FormatBracket:
		return '['
	case config.FormatSection:
		return 0xC2 // First UTF-8 byte of '§' (U+00A7 = 0xC2 0xA7)
	case config.FormatAngle:
		fallthrough
	default:
		return '<'
	}
}

func (r *ReInjector) matchSpoof(b []byte) (matchStatus, int, []byte) {
	var lead, tail []byte
	switch r.format {
	case config.FormatBracket:
		lead = []byte("[[")
		tail = []byte("PII_")
	case config.FormatSection:
		lead = []byte{0xC2, 0xA7} // §
		tail = []byte("P")
	case config.FormatAngle:
		fallthrough
	default:
		lead = []byte("<")
		tail = []byte("P:")
	}

	if len(b) < len(lead) {
		if bytes.HasPrefix(lead, b) {
			return matchPrefix, 0, nil
		}
		return matchNone, 0, nil
	}
	if !bytes.Equal(b[:len(lead)], lead) {
		return matchNone, 0, nil
	}

	pos := len(lead)
	if pos >= len(b) {
		return matchPrefix, 0, nil
	}
	if b[pos] != '~' {
		return matchNone, 0, nil
	}
	tildeStart := pos
	for pos < len(b) && b[pos] == '~' {
		pos++
	}
	tildeCount := pos - tildeStart
	if pos >= len(b) {
		return matchPrefix, 0, nil
	}

	rem := b[pos:]
	if len(rem) < len(tail) {
		if bytes.HasPrefix(tail, rem) {
			return matchPrefix, 0, nil
		}
		return matchNone, 0, nil
	}
	if !bytes.Equal(rem[:len(tail)], tail) {
		return matchNone, 0, nil
	}

	totalLen := pos + len(tail)
	unescaped := make([]byte, 0, totalLen-1)
	unescaped = append(unescaped, lead...)
	for i := 0; i < tildeCount-1; i++ {
		unescaped = append(unescaped, '~')
	}
	unescaped = append(unescaped, tail...)
	return matchComplete, totalLen, unescaped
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

func matchAnglePlaceholder(b []byte) (matchStatus, int) {
	prefix := []byte("<P:")
	if len(b) < len(prefix) {
		if bytes.HasPrefix(prefix, b) {
			return matchPrefix, 0
		}
		return matchNone, 0
	}
	if !bytes.Equal(b[:3], prefix) {
		return matchNone, 0
	}
	for i := 3; i < 7; i++ {
		if i >= len(b) {
			return matchPrefix, 0
		}
		if !isLowerHex(b[i]) {
			return matchNone, 0
		}
	}
	if len(b) < 8 {
		return matchPrefix, 0
	}
	if b[7] != '>' {
		return matchNone, 0
	}
	return matchComplete, 8
}

func matchSectionPlaceholder(b []byte) (matchStatus, int) {
	prefix := []byte{0xC2, 0xA7, 'P'}
	if len(b) < len(prefix) {
		if bytes.HasPrefix(prefix, b) {
			return matchPrefix, 0
		}
		return matchNone, 0
	}
	if !bytes.Equal(b[:3], prefix) {
		return matchNone, 0
	}
	for i := 3; i < 7; i++ {
		if i >= len(b) {
			return matchPrefix, 0
		}
		if !isLowerHex(b[i]) {
			return matchNone, 0
		}
	}
	return matchComplete, 7
}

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
			if len(body) < 6 {
				return matchNone, 0
			}
			sepIdx := len(body) - 5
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
