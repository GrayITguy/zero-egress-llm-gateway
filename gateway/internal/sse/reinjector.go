package sse

import (
	"bytes"

	"compliance-gateway/gateway/internal/config"
)

const maxHoldbackBytes = 64

// LookupFunc resolves a placeholder token to its vaulted plaintext bytes.
type LookupFunc func(placeholder string) ([]byte, bool)

// ReInjector is a streaming holdback state machine that restores canonical reversible
// placeholders (§P<seq> for per_request, §<8hex> for session) and unescapes anti-spoofing
// markers across ALL 5 placeholder syntaxes and arbitrary byte boundaries (including 1-byte
// chunks), with optional JSON string escaping for tool arguments.
//
// Long runs of '~' after a spoof opener (<, [[, §) are counted statefully in O(1) memory
// (tildeLead + tildeCount) rather than buffered in buf, so synthetic inputs like
// "§" + 59*"~" + "0000" (or 10,000 tildes) never exceed maxHoldbackBytes and unescape
// identically across whole-string and 1-byte chunked feeds.
type ReInjector struct {
	format          config.PlaceholderFormat
	lookup          LookupFunc
	jsonEscape      bool
	buf             []byte
	tildeLead       []byte
	tildeCount      int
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

var (
	leadAngle   = []byte("<")
	leadBracket = []byte("[[")
	leadSection = []byte{0xC2, 0xA7}
)

func writeTildes(out *bytes.Buffer, n int) {
	for i := 0; i < n; i++ {
		out.WriteByte('~')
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

	for {
		// Active O(1)-memory tilde run state: consume any '~' bytes and resolve the tail.
		if r.tildeLead != nil {
			for len(r.buf) > 0 && r.buf[0] == '~' {
				r.tildeCount++
				r.buf = r.buf[1:]
			}
			if len(r.buf) == 0 {
				break
			}
			st, consume, emitTail := matchSpoofTail(r.tildeLead, r.buf)
			switch st {
			case matchPrefix:
				// Need at most 3 more bytes to decide the tail; wait for next chunk.
				return out.String()
			case matchComplete:
				out.Write(r.tildeLead)
				writeTildes(&out, r.tildeCount-1)
				out.Write(emitTail)
				r.buf = r.buf[consume:]
				r.tildeLead = nil
				r.tildeCount = 0
				continue
			default:
				// Not a spoof escape: emit opener + all tildes verbatim and re-process r.buf.
				out.Write(r.tildeLead)
				writeTildes(&out, r.tildeCount)
				r.tildeLead = nil
				r.tildeCount = 0
				continue
			}
		}

		if len(r.buf) == 0 {
			break
		}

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

		// Enter O(1) tilde-counting state as soon as we see "<~", "[[~", or "§~".
		if lead, prefixOnly := matchSpoofOpenerTilde(r.buf); lead != nil {
			r.tildeLead = lead
			r.tildeCount = 0
			r.buf = r.buf[len(lead):]
			continue
		} else if prefixOnly {
			// Partial opener ("<", "[", "[[", 0xC2, or "§") waiting for next byte.
			// Check whether it's also a complete placeholder (not possible for 1-2 byte prefixes).
			break
		}

		// Check active canonical placeholder syntax.
		phStatus, phLen := r.matchPlaceholder(r.buf)
		if phStatus == matchComplete {
			r.emitPlaceholder(&out, r.buf[:phLen])
			r.buf = r.buf[phLen:]
			continue
		}

		if phStatus == matchPrefix && len(r.buf) < maxHoldbackBytes {
			break
		}

		out.WriteByte(r.buf[0])
		r.buf = r.buf[1:]
	}

	return out.String()
}

// Flush emits any remaining held bytes on stream EOF, block stop, or [DONE].
// For variable-length §P<seq> placeholders held at EOF waiting for a non-digit terminator,
// Flush resolves the complete §P<digits> token before draining any remaining bytes.
// Guarantees zero dropped characters.
func (r *ReInjector) Flush() string {
	if r.tildeLead == nil && len(r.buf) == 0 {
		return ""
	}
	var out bytes.Buffer
	if r.tildeLead != nil {
		out.Write(r.tildeLead)
		writeTildes(&out, r.tildeCount)
		r.tildeLead = nil
		r.tildeCount = 0
	}
	if len(r.buf) > 0 {
		if r.format == config.FormatSectionSeq {
			if phLen := matchSectionSeqAtEOF(r.buf); phLen > 0 {
				r.emitPlaceholder(&out, r.buf[:phLen])
				if phLen < len(r.buf) {
					out.Write(r.buf[phLen:])
				}
				r.buf = r.buf[:0]
				return out.String()
			}
		}
		out.Write(r.buf)
		r.buf = r.buf[:0]
	}
	return out.String()
}

func (r *ReInjector) emitPlaceholder(out *bytes.Buffer, rawTok []byte) {
	if r.lookup != nil {
		if plain, ok := r.lookup(string(rawTok)); ok {
			r.rehydratedCount++
			if r.jsonEscape {
				out.WriteString(EscapeJSONStringContent(plain))
			} else {
				out.Write(plain)
			}
			clear(plain)
			return
		}
	}
	out.Write(rawTok)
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

// matchSpoofOpenerTilde checks whether b starts with "<~", "[[~", or "§~".
// If b is a strict prefix of one of those (e.g. "<", "[", "[[", 0xC2, "§"),
// it returns (nil, true) so Feed holds back until the next byte arrives.
func matchSpoofOpenerTilde(b []byte) (lead []byte, prefixOnly bool) {
	switch b[0] {
	case '<':
		if len(b) == 1 {
			return nil, true
		}
		if b[1] == '~' {
			return leadAngle, false
		}
		return nil, false

	case '[':
		if len(b) == 1 {
			return nil, true
		}
		if b[1] != '[' {
			return nil, false
		}
		if len(b) == 2 {
			return nil, true
		}
		if b[2] == '~' {
			return leadBracket, false
		}
		return nil, false

	case 0xC2:
		if len(b) == 1 {
			return nil, true
		}
		if b[1] != 0xA7 {
			return nil, false
		}
		if len(b) == 2 {
			return nil, true
		}
		if b[2] == '~' {
			return leadSection, false
		}
		return nil, false
	}
	return nil, false
}

// matchSpoofTail checks the bytes immediately following (tildeLead + '~'+).
// On matchComplete it returns the number of bytes to consume from rem and the slice to emit.
func matchSpoofTail(lead, rem []byte) (matchStatus, int, []byte) {
	switch lead[0] {
	case '<':
		tail := []byte("P:")
		if len(rem) < len(tail) {
			if bytes.HasPrefix(tail, rem) {
				return matchPrefix, 0, nil
			}
			return matchNone, 0, nil
		}
		if bytes.Equal(rem[:len(tail)], tail) {
			return matchComplete, len(tail), tail
		}
		return matchNone, 0, nil

	case '[':
		tails := [][]byte{[]byte("PII_"), []byte("PII:")}
		anyPrefix := false
		for _, tail := range tails {
			if len(rem) < len(tail) {
				if bytes.HasPrefix(tail, rem) {
					anyPrefix = true
				}
				continue
			}
			if bytes.Equal(rem[:len(tail)], tail) {
				return matchComplete, len(tail), tail
			}
		}
		if anyPrefix {
			return matchPrefix, 0, nil
		}
		return matchNone, 0, nil

	case 0xC2:
		// 1) §~P<hex> (covers canonical §P<seq> and retired §P<hex>)
		if rem[0] == 'P' {
			if len(rem) < 2 {
				return matchPrefix, 0, nil
			}
			if isHexByte(rem[1]) {
				return matchComplete, 2, rem[:2]
			}
			return matchNone, 0, nil
		}
		// 2) §~<4+hex>
		if len(rem) < 4 {
			for _, c := range rem {
				if !isHexByte(c) {
					return matchNone, 0, nil
				}
			}
			return matchPrefix, 0, nil
		}
		if isHexByte(rem[0]) && isHexByte(rem[1]) && isHexByte(rem[2]) && isHexByte(rem[3]) {
			return matchComplete, 1, rem[:1]
		}
		return matchNone, 0, nil
	}
	return matchNone, 0, nil
}

func (r *ReInjector) matchPlaceholder(b []byte) (matchStatus, int) {
	switch r.format {
	case config.FormatSectionHex:
		return matchSectionHexPlaceholder(b)
	case config.FormatSectionSeq:
		fallthrough
	default:
		return matchSectionSeqPlaceholder(b)
	}
}

// §P[0-9]+ (variable-length sequential placeholder for per_request mode).
// Waits for a non-digit terminator (or EOF via Flush) so §P12 split across
// 1-byte chunks never prematurely matches §P1.
func matchSectionSeqPlaceholder(b []byte) (matchStatus, int) {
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
	i := len(prefix)
	for i < len(b) && isDigit(b[i]) {
		i++
	}
	if i == len(b) {
		return matchPrefix, 0
	}
	if i == len(prefix) {
		// Saw '§P' followed by a non-digit (e.g. "§Px").
		return matchNone, 0
	}
	return matchComplete, i
}

// matchSectionSeqAtEOF matches a complete §P[0-9]+ sitting at the start of buf on Flush().
func matchSectionSeqAtEOF(b []byte) int {
	prefix := []byte{0xC2, 0xA7, 'P'}
	if len(b) <= len(prefix) || !bytes.Equal(b[:len(prefix)], prefix) {
		return 0
	}
	i := len(prefix)
	for i < len(b) && isDigit(b[i]) {
		i++
	}
	if i == len(prefix) {
		return 0
	}
	return i
}

// §[0-9a-f]{8} (10 bytes: 2 bytes for § + 8 lowercase hex bytes, for session mode).
func matchSectionHexPlaceholder(b []byte) (matchStatus, int) {
	prefix := []byte{0xC2, 0xA7}
	if len(b) < len(prefix) {
		if bytes.HasPrefix(prefix, b) {
			return matchPrefix, 0
		}
		return matchNone, 0
	}
	if !bytes.Equal(b[:len(prefix)], prefix) {
		return matchNone, 0
	}
	for i := 2; i < 10; i++ {
		if i >= len(b) {
			return matchPrefix, 0
		}
		if !isLowerHex(b[i]) {
			return matchNone, 0
		}
	}
	return matchComplete, 10
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isLowerHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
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
