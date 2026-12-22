package auditverify

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"compliance-gateway/gateway/internal/audit"
	"compliance-gateway/gateway/internal/auditcanon"
)

const (
	ToolName    = "gateway-audit-verify"
	ToolVersion = "0.1"
)

const (
	ExitPass            = 0
	ExitTamperOrBreak   = 1
	ExitSchemaOrParse   = 2
	ExitCLIUsageOrIO    = 3
	DefaultMaxLineBytes = 1048576
	DefaultMaxSkewMs    = 5000
	MinHMACKeyBytes     = 32
)

type Options struct {
	Input         string
	HMACKeyEnv    string
	GenesisHash   string
	Format        string
	StrictSchema  bool
	MaxLineBytes  int
	ExpectTail    string
	ExpectCount   int64
	MaxSkewMillis int64
}

type Warning struct {
	Line    int64  `json:"line"`
	Code    string `json:"code"`
	EventID string `json:"event_id,omitempty"`
}

type Failure struct {
	Line     int64  `json:"line"`
	Code     string `json:"code"`
	EventID  string `json:"event_id,omitempty"`
	Field    string `json:"field,omitempty"`
	Expected string `json:"expected,omitempty"`
	Found    string `json:"found,omitempty"`
	ExitCode int    `json:"-"`
}

type Anchors struct {
	TailChecked  bool `json:"tail_checked"`
	CountChecked bool `json:"count_checked"`
}

type Report struct {
	Tool            string    `json:"tool"`
	Version         string    `json:"version"`
	Input           string    `json:"input"`
	Result          string    `json:"result"`
	ExitCode        int       `json:"exit_code"`
	EntriesVerified int64     `json:"entries_verified"`
	GenesisPrevHash string    `json:"genesis_prev_hash"`
	FirstEntryHash  string    `json:"first_entry_hash,omitempty"`
	LastEntryHash   string    `json:"last_entry_hash,omitempty"`
	HMACVerified    bool      `json:"hmac_verified"`
	HMACKeyEnv      string    `json:"-"`
	StrictSchema    bool      `json:"strict_schema"`
	Anchors         Anchors   `json:"anchors"`
	Warnings        []Warning `json:"warnings"`
	Failure         *Failure  `json:"failure"`
}

var (
	reSHA256    = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	reHMAC      = regexp.MustCompile("^hmac-sha256:[0-9a-f]{64}$")
	reUUIDv7    = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
	reTimestamp = regexp.MustCompile("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?Z$")
	reTenantID  = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
	reRequestID = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
	reModel     = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$")
	rePolicyID  = regexp.MustCompile("^[a-z0-9][a-z0-9._+-]{0,63}$")
)

var validProviders = map[string]bool{
	"openai": true, "anthropic": true, "google": true,
	"azure_openai": true, "aws_bedrock": true, "custom": true,
}

var validActions = map[string]bool{
	"ALLOWED": true, "REDACTED_AND_FORWARDED": true,
	"BLOCKED": true, "SHADOW_LOGGED": true, "FAILED_CLOSED": true,
}

// Verify streams NDJSON entries from r and verifies canonical hashes, hash chain,
// optional HMAC signatures, strict schema rules, and optional tail/count anchors.
func Verify(r io.Reader, opts Options, hmacKey []byte) Report {
	if opts.GenesisHash == "" {
		opts.GenesisHash = "GENESIS"
	}
	if opts.MaxLineBytes <= 0 {
		opts.MaxLineBytes = DefaultMaxLineBytes
	}
	if opts.MaxSkewMillis <= 0 {
		opts.MaxSkewMillis = DefaultMaxSkewMs
	}

	rep := Report{
		Tool:            ToolName,
		Version:         ToolVersion,
		Input:           opts.Input,
		Result:          "PASS",
		ExitCode:        ExitPass,
		GenesisPrevHash: opts.GenesisHash,
		HMACVerified:    len(hmacKey) > 0,
		HMACKeyEnv:      opts.HMACKeyEnv,
		StrictSchema:    opts.StrictSchema,
		Anchors: Anchors{
			TailChecked:  opts.ExpectTail != "",
			CountChecked: opts.ExpectCount >= 0,
		},
		Warnings: []Warning{},
	}

	fail := func(f Failure) Report {
		rep.Result = "FAIL"
		rep.ExitCode = f.ExitCode
		rep.Failure = &f
		return rep
	}

	br := bufio.NewReaderSize(r, 64*1024)
	var lineNum int64
	var prevEntryHash string
	var prevEventID string
	var prevTimestamp time.Time
	var hasPrevTS bool

	for {
		line, eof, tooLong, readErr := readBoundedLine(br, opts.MaxLineBytes)
		if readErr != nil {
			return fail(Failure{Line: lineNum + 1, Code: "IO_ERROR", ExitCode: ExitCLIUsageOrIO})
		}
		if tooLong {
			return fail(Failure{Line: lineNum + 1, Code: "LINE_TOO_LONG", ExitCode: ExitSchemaOrParse})
		}
		if eof && len(line) == 0 {
			break
		}
		lineNum++

		trimmed := bytes.TrimSuffix(line, []byte("\r"))
		if len(bytes.TrimSpace(trimmed)) == 0 {
			return fail(Failure{Line: lineNum, Code: "INVALID_JSON", ExitCode: ExitSchemaOrParse})
		}

		canon, obj, err := auditcanon.Canonicalize(trimmed)
		if err != nil {
			code := "INVALID_JSON"
			if errors.Is(err, auditcanon.ErrDuplicateKey) {
				code = "DUPLICATE_KEY"
			} else if errors.Is(err, auditcanon.ErrCanonicalViolation) {
				code = "CANONICAL_VIOLATION"
			}
			return fail(Failure{Line: lineNum, Code: code, ExitCode: ExitSchemaOrParse})
		}

		evID, _ := obj["event_id"].(string)

		prevHashVal, okPrev := obj["prev_hash"].(string)
		entryHashVal, okEntry := obj["entry_hash"].(string)
		if !okPrev || (prevHashVal != "GENESIS" && !reSHA256.MatchString(prevHashVal)) {
			return fail(Failure{Line: lineNum, Code: "CHAIN_FIELD_INVALID", EventID: evID, Field: "/prev_hash", ExitCode: ExitSchemaOrParse})
		}
		if !okEntry || !reSHA256.MatchString(entryHashVal) {
			return fail(Failure{Line: lineNum, Code: "CHAIN_FIELD_INVALID", EventID: evID, Field: "/entry_hash", ExitCode: ExitSchemaOrParse})
		}

		if opts.StrictSchema {
			if fieldPtr, ok := validateStrictSchema(obj); !ok {
				return fail(Failure{Line: lineNum, Code: "SCHEMA_VIOLATION", EventID: evID, Field: fieldPtr, ExitCode: ExitSchemaOrParse})
			}
		}

		expectedHash := auditcanon.ComputeHash(canon)
		if entryHashVal != expectedHash {
			return fail(Failure{
				Line:     lineNum,
				Code:     "ENTRY_HASH_MISMATCH",
				EventID:  evID,
				Field:    "entry_hash",
				Expected: expectedHash,
				Found:    entryHashVal,
				ExitCode: ExitTamperOrBreak,
			})
		}

		if lineNum == 1 {
			if prevHashVal != opts.GenesisHash {
				return fail(Failure{
					Line:     lineNum,
					Code:     "GENESIS_MISMATCH",
					EventID:  evID,
					Field:    "prev_hash",
					Expected: opts.GenesisHash,
					Found:    prevHashVal,
					ExitCode: ExitTamperOrBreak,
				})
			}
			rep.FirstEntryHash = entryHashVal
		} else {
			if prevHashVal != prevEntryHash {
				return fail(Failure{
					Line:     lineNum,
					Code:     "CHAIN_BREAK",
					EventID:  evID,
					Field:    "prev_hash",
					Expected: prevEntryHash,
					Found:    prevHashVal,
					ExitCode: ExitTamperOrBreak,
				})
			}
		}

		if len(hmacKey) > 0 {
			sigVal, okSig := obj["hmac_sig"].(string)
			if !okSig || sigVal == "" {
				return fail(Failure{
					Line:     lineNum,
					Code:     "HMAC_MISSING",
					EventID:  evID,
					Field:    "hmac_sig",
					ExitCode: ExitTamperOrBreak,
				})
			}
			expectedSig := auditcanon.ComputeHMAC(canon, hmacKey)
			if !equalHMACStrings(sigVal, expectedSig) {
				return fail(Failure{
					Line:     lineNum,
					Code:     "HMAC_MISMATCH",
					EventID:  evID,
					Field:    "hmac_sig",
					Expected: expectedSig,
					Found:    sigVal,
					ExitCode: ExitTamperOrBreak,
				})
			}
		}

		if evID != "" && prevEventID != "" && evID <= prevEventID {
			rep.Warnings = append(rep.Warnings, Warning{Line: lineNum, Code: "EVENT_ID_NOT_MONOTONIC", EventID: evID})
		}
		if evID != "" {
			prevEventID = evID
		}
		if tsStr, ok := obj["timestamp_utc"].(string); ok {
			if ts, err := time.Parse(time.RFC3339Nano, tsStr); err == nil {
				if hasPrevTS && prevTimestamp.Sub(ts) > time.Duration(opts.MaxSkewMillis)*time.Millisecond {
					rep.Warnings = append(rep.Warnings, Warning{Line: lineNum, Code: "TIMESTAMP_REGRESSION", EventID: evID})
				}
				prevTimestamp = ts
				hasPrevTS = true
			}
		}

		prevEntryHash = entryHashVal
		rep.LastEntryHash = entryHashVal
		rep.EntriesVerified = lineNum

		if eof {
			break
		}
	}

	if rep.EntriesVerified == 0 {
		return fail(Failure{Line: 0, Code: "EMPTY_INPUT", ExitCode: ExitSchemaOrParse})
	}
	if opts.ExpectTail != "" && rep.LastEntryHash != opts.ExpectTail {
		return fail(Failure{
			Line:     rep.EntriesVerified,
			Code:     "TAIL_MISMATCH",
			Field:    "entry_hash",
			Expected: opts.ExpectTail,
			Found:    rep.LastEntryHash,
			ExitCode: ExitTamperOrBreak,
		})
	}
	if opts.ExpectCount >= 0 && rep.EntriesVerified != opts.ExpectCount {
		return fail(Failure{
			Line:     rep.EntriesVerified,
			Code:     "COUNT_MISMATCH",
			Expected: strconv.FormatInt(opts.ExpectCount, 10),
			Found:    strconv.FormatInt(rep.EntriesVerified, 10),
			ExitCode: ExitTamperOrBreak,
		})
	}

	return rep
}

func equalHMACStrings(found, expected string) bool {
	if !reHMAC.MatchString(found) || !reHMAC.MatchString(expected) {
		return false
	}
	a, err1 := hex.DecodeString(strings.TrimPrefix(found, "hmac-sha256:"))
	b, err2 := hex.DecodeString(strings.TrimPrefix(expected, "hmac-sha256:"))
	if err1 != nil || err2 != nil {
		return false
	}
	return hmac.Equal(a, b)
}

func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, bool, bool, error) {
	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(frag) > 0 {
			if len(buf)+len(frag) > maxBytes+1 {
				return nil, false, true, nil
			}
			buf = append(buf, frag...)
		}
		if err == nil {
			if len(buf) > 0 && buf[len(buf)-1] == '\n' {
				buf = buf[:len(buf)-1]
			}
			if len(buf) > maxBytes {
				return nil, false, true, nil
			}
			return buf, false, false, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			if len(buf) > maxBytes {
				return nil, false, true, nil
			}
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(buf) > maxBytes {
				return nil, false, true, nil
			}
			return buf, true, false, nil
		}
		return nil, false, false, err
	}
}

var allowedTopKeys = map[string]bool{
	"schema_version": true, "event_id": true, "timestamp_utc": true,
	"tenant_id": true, "actor_id_hash": true, "request_id": true,
	"upstream_provider": true, "upstream_model": true, "policy_id": true,
	"policy_version_hash": true, "action_taken": true, "redaction_summary": true,
	"compression_summary": true, "payload_digests": true, "latency_ms": true,
	"http_status": true, "prev_hash": true, "entry_hash": true, "hmac_sig": true,
}

var requiredTopKeys = []string{
	"schema_version", "event_id", "timestamp_utc", "tenant_id", "actor_id_hash",
	"request_id", "upstream_provider", "upstream_model", "policy_id", "policy_version_hash",
	"action_taken", "redaction_summary", "compression_summary", "payload_digests",
	"latency_ms", "http_status", "prev_hash", "entry_hash",
}

func validateStrictSchema(obj map[string]any) (string, bool) {
	for k := range obj {
		if !allowedTopKeys[k] {
			return "/" + k, false
		}
	}
	for _, k := range requiredTopKeys {
		if _, ok := obj[k]; !ok {
			return "/" + k, false
		}
	}
	if v, ok := obj["schema_version"].(string); !ok || v != "0.1" {
		return "/schema_version", false
	}
	if v, ok := obj["event_id"].(string); !ok || !reUUIDv7.MatchString(v) {
		return "/event_id", false
	}
	if v, ok := obj["timestamp_utc"].(string); !ok || !reTimestamp.MatchString(v) {
		return "/timestamp_utc", false
	}
	if v, ok := obj["tenant_id"].(string); !ok || !reTenantID.MatchString(v) {
		return "/tenant_id", false
	}
	if v, ok := obj["actor_id_hash"].(string); !ok || !reSHA256.MatchString(v) {
		return "/actor_id_hash", false
	}
	if v, ok := obj["request_id"].(string); !ok || !reRequestID.MatchString(v) {
		return "/request_id", false
	}
	if v, ok := obj["upstream_provider"].(string); !ok || !validProviders[v] {
		return "/upstream_provider", false
	}
	if v, ok := obj["upstream_model"].(string); !ok || !reModel.MatchString(v) {
		return "/upstream_model", false
	}
	if v, ok := obj["policy_id"].(string); !ok || !rePolicyID.MatchString(v) {
		return "/policy_id", false
	}
	if v, ok := obj["policy_version_hash"].(string); !ok || !reSHA256.MatchString(v) {
		return "/policy_version_hash", false
	}
	action, ok := obj["action_taken"].(string)
	if !ok || !validActions[action] {
		return "/action_taken", false
	}
	status, ok := asInt(obj["http_status"])
	if !ok || status < 100 || status > 599 {
		return "/http_status", false
	}
	if action == "FAILED_CLOSED" && status != 503 {
		return "/http_status", false
	}
	if sigRaw, hasSig := obj["hmac_sig"]; hasSig {
		if sig, ok := sigRaw.(string); !ok || !reHMAC.MatchString(sig) {
			return "/hmac_sig", false
		}
	}

	rs, ok := obj["redaction_summary"].(map[string]any)
	if !ok {
		return "/redaction_summary", false
	}
	rsAllowed := map[string]bool{
		"total_entities_detected": true, "by_type": true, "by_tier": true,
		"irreversible_count": true, "reversible_count": true, "rehydrated_in_response_count": true,
	}
	for k := range rs {
		if !rsAllowed[k] {
			return "/redaction_summary/" + k, false
		}
	}
	for k := range rsAllowed {
		if _, exists := rs[k]; !exists {
			return "/redaction_summary/" + k, false
		}
	}
	for _, k := range []string{"total_entities_detected", "irreversible_count", "reversible_count", "rehydrated_in_response_count"} {
		if n, ok := asInt(rs[k]); !ok || n < 0 {
			return "/redaction_summary/" + k, false
		}
	}
	byType, ok := rs["by_type"].(map[string]any)
	if !ok {
		return "/redaction_summary/by_type", false
	}
	for k, v := range byType {
		if !audit.ValidEntityTypes[k] {
			return "/redaction_summary/by_type/" + k, false
		}
		if n, ok := asInt(v); !ok || n < 0 {
			return "/redaction_summary/by_type/" + k, false
		}
	}
	byTier, ok := rs["by_tier"].(map[string]any)
	if !ok {
		return "/redaction_summary/by_tier", false
	}
	btAllowed := map[string]bool{"deterministic": true, "ner": true, "exact_literal": true}
	for k := range byTier {
		if !btAllowed[k] {
			return "/redaction_summary/by_tier/" + k, false
		}
	}
	for k := range btAllowed {
		v, exists := byTier[k]
		if !exists {
			return "/redaction_summary/by_tier/" + k, false
		}
		if n, ok := asInt(v); !ok || n < 0 {
			return "/redaction_summary/by_tier/" + k, false
		}
	}

	cs, ok := obj["compression_summary"].(map[string]any)
	if !ok {
		return "/compression_summary", false
	}
	csAllowed := map[string]bool{"enabled": true, "tokens_in_raw": true, "tokens_in_compressed": true, "reduction_pct": true}
	for k := range cs {
		if !csAllowed[k] {
			return "/compression_summary/" + k, false
		}
	}
	for k := range csAllowed {
		if _, exists := cs[k]; !exists {
			return "/compression_summary/" + k, false
		}
	}
	if _, ok := cs["enabled"].(bool); !ok {
		return "/compression_summary/enabled", false
	}
	for _, k := range []string{"tokens_in_raw", "tokens_in_compressed"} {
		if n, ok := asInt(cs[k]); !ok || n < 0 {
			return "/compression_summary/" + k, false
		}
	}
	if pct, ok := asFloat(cs["reduction_pct"]); !ok || pct < 0 || pct > 100 {
		return "/compression_summary/reduction_pct", false
	}

	pd, ok := obj["payload_digests"].(map[string]any)
	if !ok {
		return "/payload_digests", false
	}
	for k := range pd {
		if k != "sanitized_prompt_sha256" && k != "raw_prompt_sha256" {
			return "/payload_digests/" + k, false
		}
	}
	if v, ok := pd["sanitized_prompt_sha256"].(string); !ok || !reSHA256.MatchString(v) {
		return "/payload_digests/sanitized_prompt_sha256", false
	}
	if rawD, hasRaw := pd["raw_prompt_sha256"]; hasRaw {
		if v, ok := rawD.(string); !ok || !reSHA256.MatchString(v) {
			return "/payload_digests/raw_prompt_sha256", false
		}
	}

	lm, ok := obj["latency_ms"].(map[string]any)
	if !ok {
		return "/latency_ms", false
	}
	lmAllowed := map[string]bool{"redact": true, "compress": true, "upstream": true, "rehydrate": true, "total": true}
	for k := range lm {
		if !lmAllowed[k] {
			return "/latency_ms/" + k, false
		}
	}
	for k := range lmAllowed {
		v, exists := lm[k]
		if !exists {
			return "/latency_ms/" + k, false
		}
		if f, ok := asFloat(v); !ok || f < 0 {
			return "/latency_ms/" + k, false
		}
	}

	return "", true
}

func asInt(v any) (int64, bool) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	s := string(num)
	if strings.ContainsAny(s, ".eE") {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func asFloat(v any) (float64, bool) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(string(num), 64)
	if err != nil {
		return 0, false
	}
	return f, true
}

// WriteReport renders rep as text or JSON to w.
func WriteReport(w io.Writer, rep Report, format string) error {
	if format == "json" {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	if rep.Result == "PASS" {
		hmacStr := "no"
		if rep.HMACVerified {
			hmacStr = fmt.Sprintf("yes (key env %s)", rep.HMACKeyEnv)
		}
		strictStr := "no"
		if rep.StrictSchema {
			strictStr = "yes"
		}
		_, err := fmt.Fprintf(w,
			"%s v%s\nInput:             %s\nEntries verified:  %d\nGenesis prev_hash: %s\nFirst entry_hash:  %s\nLast entry_hash:   %s\nHMAC verified:     %s\nStrict schema:     %s\nWarnings:          %d\nResult:            PASS (exit 0)\n",
			rep.Tool, rep.Version, rep.Input, rep.EntriesVerified,
			rep.GenesisPrevHash, rep.FirstEntryHash, rep.LastEntryHash,
			hmacStr, strictStr, len(rep.Warnings),
		)
		return err
	}

	exitLabel := "TAMPER_OR_CHAIN_BREAK"
	if rep.ExitCode == ExitSchemaOrParse {
		exitLabel = "SCHEMA_OR_PARSE_ERROR"
	} else if rep.ExitCode == ExitCLIUsageOrIO {
		exitLabel = "CLI_USAGE_OR_IO_ERROR"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s v%s\nInput:            %s\nEntries checked:  %d\n", rep.Tool, rep.Version, rep.Input, rep.EntriesVerified)
	if rep.Failure != nil {
		if rep.Failure.EventID != "" {
			fmt.Fprintf(&b, "Failure at line:  %d (event_id %s)\n", rep.Failure.Line, rep.Failure.EventID)
		} else {
			fmt.Fprintf(&b, "Failure at line:  %d\n", rep.Failure.Line)
		}
		fmt.Fprintf(&b, "Reason:           %s\n", rep.Failure.Code)
		if rep.Failure.Field != "" {
			fmt.Fprintf(&b, "Field:            %s\n", rep.Failure.Field)
		}
		if rep.Failure.Expected != "" {
			fmt.Fprintf(&b, "Expected:         %s\n", rep.Failure.Expected)
		}
		if rep.Failure.Found != "" {
			fmt.Fprintf(&b, "Found:            %s\n", rep.Failure.Found)
		}
	}
	fmt.Fprintf(&b, "Warnings:         %d\n", len(rep.Warnings))
	fmt.Fprintf(&b, "Result:           FAIL - %s (exit %d)\n", exitLabel, rep.ExitCode)
	_, err := io.WriteString(w, b.String())
	return err
}

// Run parses CLI flags, reads input, verifies the audit stream, and writes the report.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(ToolName, flag.ContinueOnError)
	fs.SetOutput(stderr)

	var opts Options
	var evidencePack string
	var keyFile string
	var showVersion bool
	var maxSkew time.Duration

	fs.StringVar(&opts.Input, "input", "", "NDJSON audit log segment to verify ('-' reads stdin)")
	fs.StringVar(&evidencePack, "evidence-pack", "", "signed Auditor Evidence Pack (.zip) to verify offline")
	fs.StringVar(&keyFile, "key-file", "", "optional file containing HMAC signing key (>=32 bytes) for --evidence-pack")
	fs.StringVar(&opts.HMACKeyEnv, "hmac-key-env", "", "env var name holding HMAC signing key (>=32 bytes)")
	fs.StringVar(&opts.GenesisHash, "genesis-hash", "GENESIS", "expected prev_hash of first line")
	fs.StringVar(&opts.Format, "format", "text", "report format: text|json")
	fs.BoolVar(&opts.StrictSchema, "strict-schema", false, "enforce audit-log-schema.json constraints")
	fs.IntVar(&opts.MaxLineBytes, "max-line-bytes", DefaultMaxLineBytes, "maximum bytes per NDJSON line")
	fs.StringVar(&opts.ExpectTail, "expect-tail-hash", "", "expected entry_hash of last line")
	fs.Int64Var(&opts.ExpectCount, "expect-count", -1, "expected number of entries")
	fs.DurationVar(&maxSkew, "max-skew", 5*time.Second, "allowed backward timestamp skew before warning")
	fs.BoolVar(&showVersion, "version", false, "print verifier version and exit 0")

	if err := fs.Parse(args); err != nil {
		return ExitCLIUsageOrIO
	}
	if showVersion {
		_, _ = fmt.Fprintf(stdout, "%s v%s\n", ToolName, ToolVersion)
		return ExitPass
	}
	if evidencePack != "" {
		if opts.Format != "text" && opts.Format != "json" {
			_, _ = fmt.Fprintf(stderr, "error: invalid --format %q (must be text or json)\n", opts.Format)
			return ExitCLIUsageOrIO
		}
		var hmacKey []byte
		if strings.TrimSpace(keyFile) != "" {
			k, err := loadKeyFromFile(keyFile)
			if err != nil {
				_, _ = fmt.Fprintf(stderr, "error: read --key-file %s: %v\n", keyFile, err)
				return ExitCLIUsageOrIO
			}
			hmacKey = k
		} else {
			envName := opts.HMACKeyEnv
			if envName == "" {
				envName = "AUDIT_SIGNING_KEY"
			}
			hmacKey = []byte(os.Getenv(envName))
		}
		if len(hmacKey) < MinHMACKeyBytes {
			_, _ = fmt.Fprintf(stderr, "error: HMAC signing key is unset or shorter than %d bytes\n", MinHMACKeyBytes)
			return ExitCLIUsageOrIO
		}
		evRep := VerifyEvidencePack(evidencePack, hmacKey)
		if err := WriteEvidenceReport(stdout, evRep, opts.Format); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: write report: %v\n", err)
			return ExitCLIUsageOrIO
		}
		return evRep.ExitCode
	}
	if opts.Input == "" {
		_, _ = fmt.Fprintln(stderr, "error: --input or --evidence-pack is required")
		return ExitCLIUsageOrIO
	}
	if opts.Format != "text" && opts.Format != "json" {
		_, _ = fmt.Fprintf(stderr, "error: invalid --format %q (must be text or json)\n", opts.Format)
		return ExitCLIUsageOrIO
	}
	if opts.MaxLineBytes <= 0 {
		_, _ = fmt.Fprintln(stderr, "error: --max-line-bytes must be positive")
		return ExitCLIUsageOrIO
	}
	opts.MaxSkewMillis = maxSkew.Milliseconds()

	var hmacKey []byte
	if opts.HMACKeyEnv != "" {
		rawKey := os.Getenv(opts.HMACKeyEnv)
		if len(rawKey) < MinHMACKeyBytes {
			_, _ = fmt.Fprintf(stderr, "error: env var %s is unset or shorter than %d bytes\n", opts.HMACKeyEnv, MinHMACKeyBytes)
			return ExitCLIUsageOrIO
		}
		hmacKey = []byte(rawKey)
	}

	var reader io.Reader
	if opts.Input == "-" {
		reader = stdin
	} else {
		f, err := os.Open(opts.Input)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: open %s: %v\n", opts.Input, err)
			return ExitCLIUsageOrIO
		}
		defer f.Close()
		reader = f
	}

	rep := Verify(reader, opts, hmacKey)
	if err := WriteReport(stdout, rep, opts.Format); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: write report: %v\n", err)
		return ExitCLIUsageOrIO
	}
	return rep.ExitCode
}
