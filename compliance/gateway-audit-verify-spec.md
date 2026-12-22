# `gateway-audit-verify` — CLI Specification (v0.1)

**Product:** zero-egress-llm-gateway · **Security reporting:** GitHub Security Advisories on this repository
**Companion schema:** `audit-log-schema.json` (JSON Schema Draft 2020-12, `schema_version: "0.1"`)
**Implementation constraint:** Go standard library only — `crypto/sha256`, `crypto/hmac`, `encoding/hex`, `encoding/json`, `bufio`, `bytes`, `flag`, `os`, `io`, `fmt`, `sort`, `strconv`, `strings`, `time`, `unicode/utf16`, `unicode/utf8`. No third-party modules.

The same canonicalization code MUST be shared by the gateway audit writer and the verifier (one internal package, e.g. `internal/auditcanon`), so both produce bit-for-bit identical digests.

---

## 1. Purpose and threat model

Each NDJSON line is one audit entry. `entry_hash` = SHA-256 of the entry's canonical form (which includes `prev_hash`), and `prev_hash` of line N equals `entry_hash` of line N-1. Any modification, deletion, insertion or reordering breaks the chain.

| Threat | Detected by chain alone? | Detected with HMAC? | Detected with external anchor? |
|---|---|---|---|
| Edit a field in an entry | Yes | Yes | Yes |
| Delete / reorder / insert lines in the middle | Yes | Yes | Yes |
| Truncate the tail of the log | **No** | **No** | Yes (`--expect-tail-hash`, `--expect-count`, or Object Lock inventory) |
| Delete whole leading segments | No | No | Yes (segment manifest / `--genesis-hash` records) |
| Attacker with write access recomputes the entire chain | **No** (chain is unkeyed) | Yes, if key is not accessible to the attacker | Yes, if anchor is stored elsewhere |

Honest statement for buyers: the hash chain is **tamper-evident**, not tamper-proof. Full strength requires HMAC with a key held outside the log writer's reach, and/or anchoring the tail hash in immutable storage (e.g. S3 Object Lock) on a schedule.

---

## 2. CLI usage

```
gateway-audit-verify --input <file|-> [options]

Options:
  --input <file|->         NDJSON audit log segment to verify. "-" reads stdin. (required)
  --hmac-key-env <NAME>    Name of the environment variable holding the HMAC key
                           (e.g. AUDIT_SIGNING_KEY). If set, every entry MUST carry a valid hmac_sig.
  --genesis-hash <hash>    Expected prev_hash of the first line. Default "GENESIS".
                           For a rotated segment, pass the last entry_hash of the previous segment.
  --format text|json       Report format. Default "text".
  --strict-schema          Enforce the full audit-log-schema.json constraints (types, patterns,
                           enums, required fields, additionalProperties=false, FAILED_CLOSED => 503).
                           Without it, only JSON syntax, duplicate keys, and chain fields are checked.
  --max-line-bytes <n>     Maximum bytes per NDJSON line. Default 1048576 (1 MiB).
  --expect-tail-hash <h>   Optional. Expected entry_hash of the last line (tail-truncation anchor).
  --expect-count <n>       Optional. Expected number of entries (tail-truncation anchor).
  --max-skew <dur>         Optional. Allowed backward timestamp movement before a warning. Default 5s.
  --version                Print verifier version and exit 0.
```

Examples:

```bash
gateway-audit-verify --input /var/log/brand-audit/audit.ndjson --strict-schema
gateway-audit-verify --input - --hmac-key-env AUDIT_SIGNING_KEY --format json < segment-0007.ndjson
gateway-audit-verify --input segment-0008.ndjson \
  --genesis-hash sha256:4b1c...e9 --expect-tail-hash sha256:90af...12 --expect-count 250000
```

HMAC key handling: read with `os.Getenv(name)`; the value is the raw key as UTF-8 bytes, minimum 32 bytes (reject shorter keys with exit 3). Never accept the key as a flag value (it would leak via process lists). Never print the key or any prefix of it.

---

## 3. Canonicalization (normative)

Profile: **RFC 8785 JSON Canonicalization Scheme (JCS)**, with two extra input restrictions (3.2) that make the stdlib implementation simple and unambiguous.

### 3.1 Algorithm

1. Read the line bytes (without the trailing `\n`; a trailing `\r` from CRLF is stripped before parsing and is not part of the hashed content).
2. Parse into a generic tree using `json.Decoder` with `UseNumber()`: objects → `map[string]any`, arrays → `[]any`, strings → `string`, numbers → `json.Number`, plus `bool` and `nil`. Reject trailing data after the top-level value. The top-level value MUST be an object.
3. During parsing, **reject duplicate object keys** at any depth (walk tokens with `Decoder.Token()`, or parse with a custom check). `encoding/json` silently keeps the last duplicate, which would let two different byte sequences hash identically.
4. Remove the top-level members `entry_hash` and `hmac_sig` (only at the top level). `prev_hash` **is** included.
5. Serialize the remaining tree per JCS:
   - **Objects:** members sorted by key, comparing keys as sequences of UTF-16 code units (for ASCII keys this equals byte order). Emit `{`, then `"key":value` pairs separated by `,`, then `}`. No whitespace.
   - **Arrays:** elements in original order, separated by `,`.
   - **Strings:** UTF-8 output. Escape `"` as `\"`, `\` as `\\`; U+0008 `\b`, U+0009 `\t`, U+000A `\n`, U+000C `\f`, U+000D `\r`; other U+0000–U+001F as `\u00xx` with lowercase hex. All other characters (including `/`, `<`, `>`, `&`, and non-ASCII) are emitted literally as UTF-8. **Important:** Go's `encoding/json` escapes `<`, `>`, `&`, U+2028 and U+2029 by default; the canonicalizer must NOT use `json.Marshal` for strings without undoing this, or must implement escaping itself.
   - **Numbers:** ECMAScript `Number::toString` form as required by JCS (e.g. `12.50` → `12.5`, `1e2` → `100`, `-0` → `0`).
   - Literals `true`, `false`, `null` as-is.
6. `entry_hash` = `"sha256:" + lowercase_hex(SHA-256(canonical_bytes))`.
7. `hmac_sig` = `"hmac-sha256:" + lowercase_hex(HMAC-SHA-256(key, canonical_bytes))` — computed over the **same** canonical bytes (not over `entry_hash`).

Comparisons of hashes are exact, case-sensitive string comparisons (lowercase hex only).

### 3.2 Writer restrictions (v0.1)

- **W1 — Numbers:** writers MUST emit every number as a plain decimal integer or decimal fraction with no exponent, no leading `+`, and no leading zeros (`0` allowed). Within this subset, canonical number form is: strip trailing zeros in the fractional part and a trailing `.`; normalize `-0` to `0`. The verifier MUST reject numbers using exponent notation (`e`/`E`) as a canonicalization error (exit 2) rather than guess. (No field in the v0.1 schema needs exponents; values are counts, milliseconds and percentages.)
- **W2 — Strings:** writers MUST emit valid UTF-8 and MUST NOT emit unpaired surrogate escapes (`\uD800`–`\uDFFF`). The verifier rejects invalid UTF-8 or unpaired surrogates (exit 2).
- Writers MUST write exactly one JSON object per line, UTF-8, `\n`-terminated, and MUST NOT pretty-print. Raw line formatting does not affect hashes (hashing is over the canonical form), but keeps logs diffable.

### 3.3 Worked example

Entry as written (line breaks added for readability only):

```json
{"hmac_sig":"hmac-sha256:<omitted>","entry_hash":"sha256:<omitted>","b":1,"a":{"z":[1,2.50],"y":"x<y"}}
```

Canonical bytes after removing `entry_hash` and `hmac_sig`:

```
{"a":{"y":"x<y","z":[1,2.5]},"b":1}
```

Test vectors: Engineering MUST add unit tests that (a) hash this vector, (b) confirm a Go-written entry verifies, and (c) confirm re-serializing with different key order or whitespace yields the same `entry_hash`. Generate expected digests from the reference implementation once, and cross-check them against an independent RFC 8785 implementation.

---

## 4. Verification rules (in order, per line)

Let `N` be the 1-based line number of non-empty lines. Blank lines (empty or whitespace-only) are a parse error (exit 2).

1. **Read:** line longer than `--max-line-bytes` → exit 2 (`LINE_TOO_LONG`). Use `bufio.Reader.ReadSlice`/`ReadBytes` with a manual length cap; do not use `bufio.Scanner` with its default 64 KiB token limit without raising it.
2. **Parse:** invalid JSON, non-object top level, trailing data, duplicate keys, W1/W2 violations → exit 2.
3. **Chain fields present:** `prev_hash`, `entry_hash` present and well-formed (`entry_hash` matches `^sha256:[0-9a-f]{64}$`; `prev_hash` is `GENESIS` or matches that pattern) → otherwise exit 2.
4. **Strict schema (if `--strict-schema`):** validate against `audit-log-schema.json` rules (implemented as explicit Go checks, since stdlib has no JSON Schema engine): required fields, `additionalProperties=false` at every object level, types, patterns, enums, ranges, `by_type` keys in the closed entity list, and `FAILED_CLOSED` ⇒ `http_status == 503`. Any unknown field (e.g. an accidental `prompt`, `completion`, `value`) → exit 2 `SCHEMA_VIOLATION` with the JSON pointer of the offending field. Never print the offending value.
5. **Entry hash:** recompute per §3; mismatch with stored `entry_hash` → exit 1 `ENTRY_HASH_MISMATCH` (content modified).
6. **Linkage:**
   - N == 1: `prev_hash` MUST equal `--genesis-hash` (default `GENESIS`). Mismatch → exit 1 `GENESIS_MISMATCH` (missing leading lines or wrong segment).
   - N > 1: `prev_hash` MUST equal the previous line's stored `entry_hash`. Mismatch → exit 1 `CHAIN_BREAK` (deletion, insertion, reordering, or modification).
7. **HMAC (if `--hmac-key-env`):** `hmac_sig` missing → exit 1 `HMAC_MISSING`; recomputed value differs (compare with `hmac.Equal` on decoded bytes) → exit 1 `HMAC_MISMATCH`. If `--hmac-key-env` is not given, `hmac_sig` is not verified and the report states `"hmac_verified": false`. If given but the env var is unset/empty/too short → exit 3.
8. **Ordering warnings (non-fatal):** `event_id` (UUIDv7) not strictly increasing versus previous line → warning `EVENT_ID_NOT_MONOTONIC`; `timestamp_utc` earlier than previous by more than `--max-skew` → warning `TIMESTAMP_REGRESSION`. Warnings do not change the exit code but appear in the report.
9. **End of input:** zero entries → exit 2 `EMPTY_INPUT`. If `--expect-tail-hash` given and last `entry_hash` differs → exit 1 `TAIL_MISMATCH` (possible truncation). If `--expect-count` given and count differs → exit 1 `COUNT_MISMATCH`.
10. Stop at the **first** fatal error and report its line; continue counting warnings only up to that point.

Exit-code precedence when multiple problems exist: 3 (usage/IO) > 2 (schema/parse) > 1 (tamper) > 0. In practice the first fatal error encountered determines the code.

---

## 5. Exit codes

| Code | Name | Meaning |
|---|---|---|
| 0 | `PASS` | All entries parsed, hashes recomputed, chain intact, HMAC valid (if requested), anchors matched. Warnings allowed. |
| 1 | `TAMPER_OR_CHAIN_BREAK` | Hash mismatch, chain break, genesis mismatch, HMAC missing/mismatch, tail/count anchor mismatch. |
| 2 | `SCHEMA_OR_PARSE_ERROR` | Invalid JSON, duplicate keys, line too long, empty input, canonicalization restriction violated, missing/malformed chain fields, strict-schema violation. |
| 3 | `CLI_USAGE_OR_IO_ERROR` | Bad flags, missing `--input`, file not found/unreadable, stdin error, HMAC env var name given but unset/empty/too short. |

---

## 6. Report formats

Reports contain only line numbers, event IDs, field names/JSON pointers, and hashes. They MUST NOT echo entry content beyond those fields.

### 6.1 Text — pass

```
zero-egress-llm-gateway gateway-audit-verify v0.1
Input:            /var/log/brand-audit/audit-2026-12-19.ndjson
Entries verified: 184203
Genesis prev_hash: GENESIS
First entry_hash: sha256:1f0e...9a
Last entry_hash:  sha256:7c2d...41   <-- record as anchor / next segment --genesis-hash
HMAC verified:    yes (key env AUDIT_SIGNING_KEY)
Strict schema:    yes
Warnings:         0
Result:           PASS (exit 0)
```

### 6.2 Text — fail

```
zero-egress-llm-gateway gateway-audit-verify v0.1
Input:            segment-0007.ndjson
Entries checked:  412
Failure at line:  413 (event_id 0193a7c2-5e41-7b0a-9d3e-2f6a8c1d4e77)
Reason:           ENTRY_HASH_MISMATCH
Expected:         sha256:90af...12
Found:            sha256:3b77...c0
Warnings:         1 (line 208 TIMESTAMP_REGRESSION)
Result:           FAIL - TAMPER_OR_CHAIN_BREAK (exit 1)
```

### 6.3 JSON (`--format json`) — pass

```json
{
  "tool": "gateway-audit-verify",
  "version": "0.1",
  "input": "segment-0007.ndjson",
  "result": "PASS",
  "exit_code": 0,
  "entries_verified": 250000,
  "genesis_prev_hash": "sha256:4b1c8e2d...e9",
  "first_entry_hash": "sha256:1f0e...9a",
  "last_entry_hash": "sha256:7c2d...41",
  "hmac_verified": true,
  "strict_schema": true,
  "anchors": { "tail_checked": true, "count_checked": true },
  "warnings": [],
  "failure": null
}
```

### 6.4 JSON — fail

```json
{
  "tool": "gateway-audit-verify",
  "version": "0.1",
  "input": "segment-0007.ndjson",
  "result": "FAIL",
  "exit_code": 1,
  "entries_verified": 412,
  "hmac_verified": true,
  "strict_schema": true,
  "warnings": [
    { "line": 208, "code": "TIMESTAMP_REGRESSION", "event_id": "0193a7c1-88d2-7f10-a4b2-6c9e0d1f2a33" }
  ],
  "failure": {
    "line": 413,
    "code": "CHAIN_BREAK",
    "event_id": "0193a7c2-5e41-7b0a-9d3e-2f6a8c1d4e77",
    "field": "prev_hash",
    "expected": "sha256:90af...12",
    "found": "sha256:3b77...c0"
  }
}
```

Failure `code` values: `ENTRY_HASH_MISMATCH`, `CHAIN_BREAK`, `GENESIS_MISMATCH`, `HMAC_MISSING`, `HMAC_MISMATCH`, `TAIL_MISMATCH`, `COUNT_MISMATCH` (exit 1); `INVALID_JSON`, `DUPLICATE_KEY`, `LINE_TOO_LONG`, `EMPTY_INPUT`, `CANONICAL_VIOLATION`, `CHAIN_FIELD_INVALID`, `SCHEMA_VIOLATION` (exit 2).

---

## 7. Log rotation and S3 Object Lock segments

- The gateway rotates by size/time into immutable segments, e.g. `audit-<segment_seq:06d>-<start_utc>.ndjson`. Rotation happens **between** entries under the writer's single-writer lock.
- **Chain continuity across segments:** the first line of segment K has `prev_hash` = `entry_hash` of the last line of segment K-1. Verify segment K with `--genesis-hash <last entry_hash of segment K-1>`. Segment 1 starts with `GENESIS`.
- **Segment manifest:** alongside segments the customer SHOULD keep `audit-manifest.ndjson`, one line per closed segment: `segment_seq`, `file_name`, `entry_count`, `first_prev_hash`, `last_entry_hash`, `closed_at_utc`, optionally its own hash chain and HMAC. v0.1 of the CLI verifies one segment per invocation; a wrapper loops over the manifest, passing each `first_prev_hash` as `--genesis-hash` and checking `last_entry_hash`/`entry_count` via `--expect-tail-hash`/`--expect-count`. (Manifest verification is a v0.2 candidate.)
- **S3 Object Lock:** write closed segments and manifest entries to a bucket with Object Lock in **Compliance** mode and a retention period matching the customer's policy. Object Lock prevents modification/deletion of stored objects but does not prove the chain was correct when written, so still run the verifier. To detect tail truncation of the active (not yet rotated) file, periodically write the current tail `entry_hash` and count as an anchor object to Object Lock storage.
- **Crash recovery:** on startup the writer reads the last complete line of the active segment to recover the chain head. A trailing partial line (crash mid-write) MUST be detected; the writer closes that segment, records it in the manifest, and starts a new segment chained from the last complete `entry_hash`. The verifier reports a partial/invalid last line as exit 2 and the operator consults the manifest.
- **Single writer:** exactly one writer process appends to a chain. Multiple replicas MUST each keep their own chain (separate files / key prefix per instance ID), never interleave into one file.

---

## 8. Go structures and function signatures (for Engineering)

```go
package auditverify

import (
	"bufio"
	"io"
)

type Options struct {
	Input         string // file path or "-"
	HMACKeyEnv    string // env var name; empty = do not verify HMAC
	GenesisHash   string // default "GENESIS"
	Format        string // "text" | "json"
	StrictSchema  bool
	MaxLineBytes  int    // default 1048576
	ExpectTail    string // optional
	ExpectCount   int64  // optional; <0 = unset
	MaxSkewMillis int64  // default 5000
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

type Report struct {
	Tool            string    `json:"tool"`
	Version         string    `json:"version"`
	Input           string    `json:"input"`
	Result          string    `json:"result"` // PASS | FAIL
	ExitCode        int       `json:"exit_code"`
	EntriesVerified int64     `json:"entries_verified"`
	GenesisPrevHash string    `json:"genesis_prev_hash"`
	FirstEntryHash  string    `json:"first_entry_hash,omitempty"`
	LastEntryHash   string    `json:"last_entry_hash,omitempty"`
	HMACVerified    bool      `json:"hmac_verified"`
	StrictSchema    bool      `json:"strict_schema"`
	Warnings        []Warning `json:"warnings"`
	Failure         *Failure  `json:"failure"`
}

// Exit codes.
const (
	ExitPass        = 0
	ExitTamper      = 1
	ExitSchemaParse = 2
	ExitUsageIO     = 3
)

// ParseOptions parses os.Args[1:] with flag.FlagSet using the long flag names in §2.
func ParseOptions(args []string) (Options, error)

// Canonicalize parses one NDJSON line, rejects duplicate keys and W1/W2 violations,
// removes top-level entry_hash and hmac_sig, and returns RFC 8785 canonical bytes.
func Canonicalize(line []byte) (canonical []byte, entry map[string]any, err error)

// EntryHash returns "sha256:" + hex(SHA-256(canonical)).
func EntryHash(canonical []byte) string

// HMACSig returns "hmac-sha256:" + hex(HMAC-SHA-256(key, canonical)).
func HMACSig(key, canonical []byte) string

// ValidateStrict enforces audit-log-schema.json constraints on a parsed entry.
// Returns a *Failure with Code "SCHEMA_VIOLATION" and the JSON pointer in Field.
func ValidateStrict(entry map[string]any, lineNo int64) *Failure

// Verify streams the input line by line and applies §4 rules.
func Verify(r io.Reader, opts Options, hmacKey []byte) Report

// WriteReport renders the report as text or JSON to w.
func WriteReport(w io.Writer, rep Report, format string) error

// Run wires flags, input, key lookup, verification and output; returns the process exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int

var _ = bufio.MaxScanTokenSize // reminder: enforce MaxLineBytes manually when reading lines
```

Writer side (gateway), for symmetry:

```go
// Seal fills prev_hash (chain head), computes entry_hash, and hmac_sig if key != nil,
// returning the NDJSON line (canonical bytes are used only for hashing; stored line
// may use any key order).
func Seal(entry map[string]any, prevHash string, hmacKey []byte) (line []byte, entryHash string, err error)
```

---

## 9. Acceptance tests (minimum)

1. Valid 3-line chain → exit 0; report `last_entry_hash` equals line 3 `entry_hash`.
2. Modify one count in line 2 → exit 1 `ENTRY_HASH_MISMATCH` at line 2.
3. Delete line 2 → exit 1 `CHAIN_BREAK` at the following line.
4. Swap lines 2 and 3 → exit 1.
5. Re-serialize line 2 with different key order/whitespace only → exit 0 (canonicalization is format-independent).
6. Add `"prompt": "..."` to an entry and recompute hashes → exit 0 without `--strict-schema`, exit 2 `SCHEMA_VIOLATION` with it.
7. Duplicate key in an entry → exit 2 `DUPLICATE_KEY`.
8. Signed chain verified with correct key → exit 0; wrong key → exit 1 `HMAC_MISMATCH`; `hmac_sig` stripped → exit 1 `HMAC_MISSING`; env var unset → exit 3.
9. Second segment verified with correct `--genesis-hash` → exit 0; with default `GENESIS` → exit 1 `GENESIS_MISMATCH`.
10. Remove last line, with `--expect-tail-hash` of the original tail → exit 1 `TAIL_MISMATCH`.
11. String containing `<` and non-ASCII characters → writer and verifier agree (catches Go HTML-escaping bug).
12. Empty file → exit 2; missing `--input` → exit 3.
