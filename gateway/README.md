# zero-egress-llm-gateway (v1.0.0) — Go Gateway Package

Package-level developer guide for the Go gateway, NER sidecar, and offline audit verifier. See [../README.md](../README.md) for full architecture, configuration, and deployment documentation.

## Implemented Capabilities
- Pure-Go (`CGO_ENABLED=0`) reverse proxy supporting **OpenAI**, **Anthropic**, and **Google Gemini** upstreams with strict host allowlisting.
- Tier 1 deterministic detectors (18 HIPAA Safe Harbor identifiers, PCI-DSS Luhn/BIN PANs, IBAN/ABA/SWIFT/CUSIP/ISIN, secrets) + schema-aware HL7v2 and FHIR R4 parsers.
- Code preservation for clinical codes (ICD-10, CPT, LOINC), legal citations, and financial tokens, plus pluggable YAML policy packs (`hipaa-phi`, `legal-nda`, `finserv-pci`).
- Optional Tier 2 INT8 ONNX NER sidecar (`cmd/ner-sidecar`, `-tags onnx` for CGO ONNX Runtime) reached over a Unix domain socket with `network_mode: none`.
- RAM-only ephemeral vault with explicit byte zeroing (`clear()`) and optional tenant-isolated session vault.
- 1-byte-fuzz-tested SSE streaming re-injector with context-aware JSON escaping for OpenAI `tool_calls.function.arguments` and Anthropic `partial_json`.
- Embedded Admin Console SPA (`//go:embed`, default `127.0.0.1:8081`) and tamper-evident HMAC-SHA256 hash-chained NDJSON audit logs.

## Quick Commands
- `make build` — builds `bin/gateway`, `bin/gateway-audit-verify`, and `bin/ner-sidecar`
- `make test` — runs `go test -race ./...`
- `make fuzz` — runs 10s SSE re-injector fuzz test
- `make cve-check` — runs `govulncheck`

## Hardened Runtime & Audit Verification

Run with core dumps disabled so RAM vault bytes can never spill to disk:

```bash
docker build -t zero-egress-llm-gateway:local .
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true --ulimit core=0 -p 8080:8080 zero-egress-llm-gateway:local
```

Verify tamper-evident NDJSON audit logs offline:

```bash
./bin/gateway-audit-verify --input /path/to/audit.ndjson --strict-schema --hmac-key-env AUDIT_SIGNING_KEY
```
