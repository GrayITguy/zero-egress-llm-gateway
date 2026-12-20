# Compliance-First AI Gateway (v0.1)

Self-hosted, zero-persistence, pure-Go (CGO_ENABLED=0) compliance proxy for OpenAI (/v1/chat/completions, /v1/responses) and Anthropic (/v1/messages).

## Core Properties
- Zero-CGO, minimal attack surface: pure Go stdlib net/http (http.ServeMux method+path routing), log/slog, regexp (RE2), crypto/hmac. Optional future ONNX NER is isolated behind //go:build onnx.
- Fail-closed by default: any redaction error, panic, or timeout (default 250ms) aborts immediately with HTTP 503 and zero upstream egress.
- Tier 1 deterministic extractors:
  - REDACT_IRREVERSIBLE (never vaulted): SSN (SSA-validated), PAN (Luhn-validated), API/PEM private keys.
  - REDACT_REVERSIBLE (RAM-vaulted): NPI (Luhn-80840), DEA (checksum), MBI, MRN, emails, phones, dates, currency amounts, per-tenant Aho-Corasick exact-literal dictionaries.
  - Allowed by default: ICD-10 and CPT codes pass through untouched.
- RAM-only vault with explicit byte-zeroing: per-request ephemeral RAM vault by default; opt-in short-TTL (15-60m) tenant-isolated session vault via X-Gateway-Session-Id + X-Gateway-Tenant-Id. Plaintext []byte slices and 256-bit HMAC keys are explicitly zeroed via clear() on eviction/close/shutdown.
- 1-byte-fuzz-tested SSE re-injector: per-block/tool-call holdback state machine with context-aware JSON escaping for tool_calls.function.arguments and Anthropic partial_json.

## Quick Commands
- make test
- make fuzz
- make cve-check
- make build


## Hardened Runtime & Audit Verification

Run with core dumps disabled so RAM vault bytes can never spill to disk:

```bash
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true --ulimit core=0 -p 8080:8080 compliance-gateway:v0.1-local
```

Verify tamper-evident NDJSON audit logs offline:

```bash
./bin/gateway-audit-verify --input /path/to/audit.ndjson --strict-schema --hmac-key-env AUDIT_SIGNING_KEY
```
