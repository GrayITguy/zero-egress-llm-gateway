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

		// Check all 5 spoof escape syntaxes first so escaped caller text never hits the vault.
		spStatus, spLen, spUnescaped := matchAnySpoof(r.buf)
		if spStatus == matchComplete {
			out.Write(spUnescaped)
			r.buf = r.buf[spLen:]
			continue
		}

		// Check active canonical placeholder syntax.
		phStatus, phLen := r.matchPlaceholder(r.buf)
		if phStatus == matchComplete {
			r.emitPlaceholder(&out, r.buf[:phLen])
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

// Flush emits any remaining held bytes on stream EOF, block stop, or [DONE].
// For variable-length §P<seq> placeholders held at EOF waiting for a non-digit terminator,
// Flush resolves the complete §P<digits> token before draining any remaining bytes.
// Guarantees zero dropped characters.
func (r *ReInjector) Flush() string {
	if len(r.buf) == 0 {
		return ""
	}
	if r.format == config.FormatSectionSeq {
		if phLen := matchSectionSeqAtEOF(r.buf); phLen > 0 {
			var out bytes.Buffer
			r.emitPlaceholder(&out, r.buf[:phLen])
			if phLen < len(r.buf) {
				out.Write(r.buf[phLen:])
			}
			r.buf = r.buf[:0]
			return out.String()
		}
	}
	res := string(r.buf)
	r.buf = r.buf[:0]
	return res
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

type spoofKind int

const (
	spoofTails spoofKind = iota
	spoofSectionSeq
	spoofSectionHex
)

type spoofSpec struct {
	lead  []byte
	tails [][]byte
	kind  spoofKind
}

var allSpoofSpecs = []spoofSpec{
	{lead: []byte("<"), tails: [][]byte{[]byte("P:")}, kind: spoofTails},
	{lead: []byte("[["), tails: [][]byte{[]byte("PII_"), []byte("PII:")}, kind: spoofTails},
	{lead: []byte{0xC2, 0xA7}, kind: spoofSectionSeq}, // §~P<hex> (§P<seq> and retired §P<hex>)
	{lead: []byte{0xC2, 0xA7}, kind: spoofSectionHex}, // §~<4+hex>
}

func matchAnySpoof(b []byte) (matchStatus, int, []byte) {
	anyPrefix := false
	for _, spec := range allSpoofSpecs {
		st, n, unesc := matchOneSpoof(b, spec)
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

func matchOneSpoof(b []byte, spec spoofSpec) (matchStatus, int, []byte) {
	lead := spec.lead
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
	switch spec.kind {
	case spoofSectionSeq:
		// Escaped §~P followed by any hex char: covers canonical §P<seq> and retired §P<hex>.
		if rem[0] != 'P' {
			return matchNone, 0, nil
		}
		if len(rem) < 2 {
			return matchPrefix, 0, nil
		}
		if !isHexByte(rem[1]) {
			return matchNone, 0, nil
		}
		unesc := make([]byte, 0, len(lead)+tildes+1)
		unesc = append(unesc, lead...)
		for k := 0; k < tildes-1; k++ {
			unesc = append(unesc, '~')
		}
		unesc = append(unesc, 'P', rem[1])
		return matchComplete, i + 2, unesc

	case spoofSectionHex:
		if len(rem) < 4 {
			for _, c := range rem {
				if !isHexByte(c) {
					return matchNone, 0, nil
				}
			}
			return matchPrefix, 0, nil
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

	default:
		anyPrefix := false
		for _, tail := range spec.tails {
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
