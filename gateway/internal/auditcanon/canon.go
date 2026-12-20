package auditcanon

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

var (
	ErrInvalidJSON        = errors.New("invalid JSON")
	ErrDuplicateKey       = errors.New("duplicate object key")
	ErrCanonicalViolation = errors.New("canonicalization restriction violated")
	ErrNotObject          = errors.New("top-level JSON value must be an object")
)

// ParseStrict parses a single JSON object line enforcing:
// - valid UTF-8 and no unpaired UTF-16 surrogates (W2)
// - no duplicate object keys at any depth
// - no trailing data after the top-level object
// - plain decimal numbers without exponents (W1)
func ParseStrict(raw []byte) (map[string]any, error) {
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("%w: invalid UTF-8", ErrCanonicalViolation)
	}
	if err := checkUnpairedSurrogates(raw); err != nil {
		return nil, err
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	val, err := parseValue(dec)
	if err != nil {
		return nil, err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, ErrNotObject
	}

	// Ensure no trailing tokens.
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data", ErrInvalidJSON)
	}
	return obj, nil
}

func parseValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	return parseFromToken(dec, tok)
}

func parseFromToken(dec *json.Decoder, tok json.Token) (any, error) {
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := make(map[string]any)
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, fmt.Errorf("%w: expected string object key", ErrInvalidJSON)
				}
				if _, exists := obj[key]; exists {
					return nil, fmt.Errorf("%w: %q", ErrDuplicateKey, key)
				}
				val, err := parseValue(dec)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim('}') {
				return nil, fmt.Errorf("%w: expected '}'", ErrInvalidJSON)
			}
			return obj, nil
		case '[':
			arr := make([]any, 0)
			for dec.More() {
				val, err := parseValue(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim(']') {
				return nil, fmt.Errorf("%w: expected ']'", ErrInvalidJSON)
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("%w: unexpected delimiter %q", ErrInvalidJSON, t)
		}
	case json.Number:
		if _, err := normalizeDecimalNumber(string(t)); err != nil {
			return nil, err
		}
		return t, nil
	case string, bool, nil:
		return t, nil
	default:
		return nil, fmt.Errorf("%w: unexpected token type %T", ErrInvalidJSON, tok)
	}
}

// checkUnpairedSurrogates scans JSON string literals for unpaired \uD800-\uDFFF escapes (W2).
func checkUnpairedSurrogates(raw []byte) error {
	inStr := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inStr {
			if c == '"' {
				inStr = true
			}
			continue
		}
		if c == '"' {
			inStr = false
			continue
		}
		if c != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return fmt.Errorf("%w: truncated escape", ErrInvalidJSON)
		}
		if raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return fmt.Errorf("%w: truncated unicode escape", ErrInvalidJSON)
		}
		v, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if err != nil {
			return fmt.Errorf("%w: invalid unicode escape", ErrInvalidJSON)
		}
		i += 4
		if v >= 0xD800 && v <= 0xDBFF {
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return fmt.Errorf("%w: unpaired high surrogate", ErrCanonicalViolation)
			}
			v2, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if err != nil || v2 < 0xDC00 || v2 > 0xDFFF {
				return fmt.Errorf("%w: unpaired high surrogate", ErrCanonicalViolation)
			}
			i += 6
		} else if v >= 0xDC00 && v <= 0xDFFF {
			return fmt.Errorf("%w: unpaired low surrogate", ErrCanonicalViolation)
		}
	}
	return nil
}

// Canonicalize parses raw NDJSON line bytes, strips top-level entry_hash and hmac_sig,
// and emits RFC 8785 JCS canonical bytes along with the parsed full map (including entry_hash/hmac_sig).
func Canonicalize(raw []byte) ([]byte, map[string]any, error) {
	raw = bytes.TrimSuffix(raw, []byte("\r"))
	obj, err := ParseStrict(raw)
	if err != nil {
		return nil, nil, err
	}
	canon, err := CanonicalizeMap(obj)
	if err != nil {
		return nil, nil, err
	}
	return canon, obj, nil
}

// CanonicalizeMap produces RFC 8785 JCS canonical bytes for entry, excluding
// top-level entry_hash and hmac_sig (without mutating entry).
func CanonicalizeMap(entry map[string]any) ([]byte, error) {
	filtered := make(map[string]any, len(entry))
	for k, v := range entry {
		if k == "entry_hash" || k == "hmac_sig" {
			continue
		}
		filtered[k] = v
	}
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, filtered); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		if !utf8.ValidString(val) {
			return fmt.Errorf("%w: invalid UTF-8 string", ErrCanonicalViolation)
		}
		writeCanonicalString(buf, val)
	case json.Number:
		norm, err := normalizeDecimalNumber(string(val))
		if err != nil {
			return err
		}
		buf.WriteString(norm)
	case int:
		buf.WriteString(strconv.Itoa(val))
	case int64:
		buf.WriteString(strconv.FormatInt(val, 10))
	case uint64:
		buf.WriteString(strconv.FormatUint(val, 10))
	case float64:
		s := strconv.FormatFloat(val, 'f', -1, 64)
		norm, err := normalizeDecimalNumber(s)
		if err != nil {
			return err
		}
		buf.WriteString(norm)
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return compareUTF16(keys[i], keys[j]) < 0
		})
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if !utf8.ValidString(k) {
				return fmt.Errorf("%w: invalid UTF-8 key", ErrCanonicalViolation)
			}
			writeCanonicalString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return fmt.Errorf("%w: marshal %T: %v", ErrCanonicalViolation, val, err)
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		generic, err := parseValue(dec)
		if err != nil {
			return err
		}
		return writeCanonicalValue(buf, generic)
	}
	return nil
}

// compareUTF16 compares two strings as sequences of UTF-16 code units per RFC 8785 §3.2.3.
func compareUTF16(a, b string) int {
	if isASCII(a) && isASCII(b) {
		return strings.Compare(a, b)
	}
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] < ub[i] {
			return -1
		}
		if ua[i] > ub[i] {
			return 1
		}
	}
	if len(ua) < len(ub) {
		return -1
	}
	if len(ua) > len(ub) {
		return 1
	}
	return 0
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// writeCanonicalString writes a JCS-canonical JSON string without HTML escaping.
func writeCanonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString("\\\"")
		case '\\':
			buf.WriteString("\\\\")
		case '\b':
			buf.WriteString("\\b")
		case '\t':
			buf.WriteString("\\t")
		case '\n':
			buf.WriteString("\\n")
		case '\f':
			buf.WriteString("\\f")
		case '\r':
			buf.WriteString("\\r")
		default:
			if r >= 0 && r < 0x20 {
				fmt.Fprintf(buf, "\\u%04x", r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// normalizeDecimalNumber validates W1 (plain decimal integer or decimal fraction,
// no exponent, no leading '+', no leading zeros) and normalizes trailing zeros and -0.
func normalizeDecimalNumber(s string) (string, error) {
	if s == "" {
		return "", fmt.Errorf("%w: empty number", ErrCanonicalViolation)
	}
	if strings.ContainsAny(s, "eE") {
		return "", fmt.Errorf("%w: exponent notation not permitted in v0.1 (%s)", ErrCanonicalViolation, s)
	}
	if s[0] == '+' {
		return "", fmt.Errorf("%w: leading '+' not permitted (%s)", ErrCanonicalViolation, s)
	}
	neg := false
	body := s
	if body[0] == '-' {
		neg = true
		body = body[1:]
		if body == "" {
			return "", fmt.Errorf("%w: invalid number %s", ErrCanonicalViolation, s)
		}
	}
	intPart := body
	fracPart := ""
	if dot := strings.IndexByte(body, '.'); dot >= 0 {
		intPart = body[:dot]
		fracPart = body[dot+1:]
		if fracPart == "" || strings.IndexByte(fracPart, '.') >= 0 {
			return "", fmt.Errorf("%w: invalid decimal %s", ErrCanonicalViolation, s)
		}
	}
	if intPart == "" {
		return "", fmt.Errorf("%w: missing integer part %s", ErrCanonicalViolation, s)
	}
	if len(intPart) > 1 && intPart[0] == '0' {
		return "", fmt.Errorf("%w: leading zero not permitted (%s)", ErrCanonicalViolation, s)
	}
	for i := 0; i < len(intPart); i++ {
		if intPart[i] < '0' || intPart[i] > '9' {
			return "", fmt.Errorf("%w: invalid digit in %s", ErrCanonicalViolation, s)
		}
	}
	for i := 0; i < len(fracPart); i++ {
		if fracPart[i] < '0' || fracPart[i] > '9' {
			return "", fmt.Errorf("%w: invalid fraction digit in %s", ErrCanonicalViolation, s)
		}
	}

	fracPart = strings.TrimRight(fracPart, "0")
	if intPart == "0" && fracPart == "" {
		return "0", nil
	}
	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	b.WriteString(intPart)
	if fracPart != "" {
		b.WriteByte('.')
		b.WriteString(fracPart)
	}
	return b.String(), nil
}

// ComputeHash returns "sha256:" + lowercase hex SHA-256 of canonical bytes.
func ComputeHash(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ComputeHMAC returns "hmac-sha256:" + lowercase hex HMAC-SHA-256 of canonical bytes.
func ComputeHMAC(canonical, key []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(canonical)
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
}

// Seal fills prev_hash, computes entry_hash, and hmac_sig (when hmacKey != nil),
// returning the single-line UTF-8 NDJSON bytes (without trailing newline) and entry_hash.
func Seal(entry map[string]any, prevHash string, hmacKey []byte) ([]byte, string, error) {
	if prevHash == "" {
		prevHash = "GENESIS"
	}
	out := make(map[string]any, len(entry)+3)
	for k, v := range entry {
		if k == "entry_hash" || k == "hmac_sig" {
			continue
		}
		out[k] = v
	}
	out["prev_hash"] = prevHash

	canon, err := CanonicalizeMap(out)
	if err != nil {
		return nil, "", err
	}
	entryHash := ComputeHash(canon)
	out["entry_hash"] = entryHash
	if len(hmacKey) > 0 {
		out["hmac_sig"] = ComputeHMAC(canon, hmacKey)
	}

	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, out); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), entryHash, nil
}

var (
	uuidMu     sync.Mutex
	lastUUIDMs int64
	lastSeq    uint16
)

// NewUUIDv7 generates a monotonically increasing RFC 9562 UUIDv7 string.
func NewUUIDv7() string {
	uuidMu.Lock()
	ms := time.Now().UTC().UnixMilli()
	if ms < lastUUIDMs {
		ms = lastUUIDMs
	}
	if ms == lastUUIDMs {
		lastSeq++
		if lastSeq >= 0x0FFF {
			ms++
			lastSeq = 0
		}
	} else {
		lastSeq = 0
	}
	lastUUIDMs = ms
	seq := lastSeq
	uuidMu.Unlock()

	var b [16]byte
	_, _ = rand.Read(b[:])

	b[0] = byte(ms >> 40)
	b[1] = byte(ms >> 32)
	b[2] = byte(ms >> 24)
	b[3] = byte(ms >> 16)
	b[4] = byte(ms >> 8)
	b[5] = byte(ms)

	b[6] = 0x70 | byte((seq>>8)&0x0F)
	b[7] = byte(seq & 0xFF)
	b[8] = (b[8] & 0x3F) | 0x80

	var out [36]byte
	hex.Encode(out[0:8], b[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], b[10:16])
	return string(out[:])
}
