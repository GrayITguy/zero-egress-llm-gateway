# zero-egress-llm-gateway

A self-hosted, compliance-first AI reverse proxy written in pure Go (`CGO_ENABLED=0`). It sits between your applications and **OpenAI**, **Anthropic**, and **Google Gemini**, detects sensitive identifiers in prompts before they leave your environment, replaces reversible values with short placeholders held only in an in-memory vault, and restores those values in the streamed response. An optional, network-isolated INT8 ONNX NER sidecar adds model-based detection of names, organizations, and locations.

The gateway is designed to run inside your own VPC or data center. It sends no telemetry, writes no prompt content to disk, and fails closed (HTTP 503, zero upstream calls) when redaction cannot be completed safely.

## Architecture

```
                 +----------------------------- your environment -----------------------------+
  app  --HTTP--> |  gateway (:8080)                                                          |
                 |    1. anti-spoofing escape of placeholder-like syntax                     |
                 |    2. normalization (URL / JSON / Unicode escapes, base64 secrets)        |
                 |    3. Tier 1 deterministic detectors + schema-aware HL7v2 / FHIR parsers   |
                 |    4. Tier 2 NER  --UDS-->  ner-sidecar (network_mode: none, INT8 ONNX)    |
                 |    5. policy pack decision: allow / reversible / irreversible / block      |
                 |    6. ephemeral RAM vault  (tenant_id, request_id)  TTL <= 120 s           |
                 |                                   |                                        |
                 |    8. SSE / JSON re-hydration <---+                                        |
                 |    9. zeroize vault bytes                                                  |
                 |    audit: HMAC-SHA256 hash-chained NDJSON (metadata only)                  |
                 +-----------------------------------|----------------------------------------+
                                                     v
                                   api.openai.com / api.anthropic.com /
                                   generativelanguage.googleapis.com
```

- **Data plane:** `:8080` — `POST /v1/chat/completions`, `POST /v1/responses`, `POST /v1/messages`, `POST /v1beta/models/{model}:{generateContent|streamGenerateContent}`, `GET /healthz`.
- **Admin plane:** loopback-only `127.0.0.1:8081` by default, disabled unless `GATEWAY_ADMIN_TOKEN` (>= 32 bytes) is set. Serves the embedded Admin Console SPA and `/admin/api/v1/*`.
- **Dependencies:** two direct Go modules (`golang.org/x/text`, `gopkg.in/yaml.v3`); everything else is the Go standard library.

## Features

| Area | What is implemented |
|---|---|
| Providers | OpenAI Chat Completions and Responses, Anthropic Messages, Google Gemini `generateContent` / `streamGenerateContent`. Upstreams are restricted to an allowlist (`allowed_upstream_hosts`). |
| Ephemeral RAM vault | Per-request vault keyed by `(tenant_id, request_id)`, TTL <= 120 s, explicit byte zeroing on completion, error, timeout, disconnect, and panic. Optional tenant-isolated session vault (15–60 min absolute TTL). Canonical placeholders `§P1`, `§P2`, … (per request) or `§<8hex>` (session). |
| Streaming re-hydration | SSE re-injector that holds back partial placeholders across arbitrary chunk boundaries (fuzz-tested at 1-byte splits), with context-aware JSON escaping inside OpenAI tool-call arguments and Anthropic `partial_json`. Works for JSON and SSE responses. |
| Anti-spoofing | Caller-supplied text that imitates placeholder syntax is escaped before detection, so a prompt cannot trick the gateway into re-inserting another request's value. |
| Policy packs | Pluggable YAML packs: `hipaa-phi`, `legal-nda`, `finserv-pci`. Per-key modes: `redact`, `block`, `shadow-audit` (regulated packs cannot be downgraded to shadow mode at runtime). |
| PCI-DSS zero-vaulting | In `finserv-pci`, PAN (Luhn + BIN validated), CVV/CVC, and SSN are redacted irreversibly and never written to the vault. IBAN (mod-97), ABA routing, SWIFT/BIC, CUSIP, and ISIN use checksum validation. |
| Structured healthcare | Schema-aware HL7v2 segment/field and FHIR R4 JSON/XML parsers. Narrative-only NER routing applies only to complete, well-formed HL7v2 or FHIR R4 documents. |
| Code preservation | Clinical codes (ICD-10, CPT, LOINC), legal citations (`U.S.C.`, `CFR`, `§ 12`, …), and financial tokens (tickers, SEC form names, ratios, fiscal periods) are shielded from false-positive redaction. |
| Tier 2 NER sidecar | GLiNER Small v2.1 INT8 ONNX with pure-Go DeBERTa-v2 tokenization, reached over a Unix domain socket. Runs `network_mode: none`, verifies model SHA-256 at startup (and tokenizer SHA-256 in the `-tags onnx` CGO sidecar build), and is optional (`ner.required` controls fail-closed behavior). |
| Admin Console | Embedded, zero-CDN SPA (`//go:embed`) with session-cookie auth and CSRF guards featuring 4 tabs (Live Operations & ROI, Per-Key Policy Controls, 48h Shadow-Mode ROI, 1-Click Auditor Evidence Pack), plus authenticated JSON Admin API endpoints including `/admin/api/v1/audit` and `/admin/api/v1/dry-run`. |
| Audit | Metadata-only NDJSON audit log, HMAC-SHA256 hash-chained and signed. `gateway-audit-verify` verifies chains and evidence packs offline. |
| Spend caps | Optional per-key daily/monthly USD and token caps. |
| SIEM webhooks | Metadata-only alerts (generic JSON or Splunk HEC), HTTPS-only by default, redirects refused, TLS >= 1.2. |
| Hardening | Static `FROM scratch` gateway container image running as UID 65532, read-only root filesystem, core dumps disabled (`Dockerfile.ner-sidecar` uses glibc/CGO for ONNX Runtime). CI runs race tests, an SSE fuzzer, gosec, govulncheck, and image scanning. |

## Quickstart

Requirements: Go 1.27+ (see `gateway/go.mod`). Docker is optional.

```bash
git clone https://github.com/GrayITguy/zero-egress-llm-gateway.git
cd zero-egress-llm-gateway/gateway

# Build static binaries
make build            # -> bin/gateway, bin/gateway-audit-verify, bin/ner-sidecar

# Test
go test -race -count=1 ./...
make fuzz             # 10 s SSE re-injector fuzz run

# Run locally
cp config.example.yaml config.yaml   # review upstreams, policy profile, NER settings
GATEWAY_CONFIG_PATH=./config.yaml ./bin/gateway
```

Point an OpenAI-compatible client at the gateway instead of the provider:

```bash
curl http://127.0.0.1:8080/v1/chat/completions \
  -H "Authorization: Bearer $OPENAI_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Summarize: patient MRN 12345678, call 555-0100."}]}'
```

### Docker

```bash
cd gateway
docker build -t zero-egress-llm-gateway:local .
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --ulimit core=0 -p 8080:8080 zero-egress-llm-gateway:local

# With the isolated NER sidecar: place verified GLiNER ONNX weights under gateway/models/gliner_small-v2.1-onnx/
# (see eval/README.md for download steps and SHA-256 pins; mount read-only per docker-compose.ner.yml)
docker compose -f docker-compose.yml -f docker-compose.ner.yml up --build
```

### Admin Console

```bash
export GATEWAY_ADMIN_TOKEN="$(openssl rand -hex 32)"
GATEWAY_CONFIG_PATH=./config.yaml ./bin/gateway
# open http://127.0.0.1:8081/admin
```

### Audit verification

```bash
./bin/gateway-audit-verify --input /path/to/audit.ndjson --strict-schema --hmac-key-env AUDIT_SIGNING_KEY
```

### Configuration

Configuration is a YAML file (`GATEWAY_CONFIG_PATH`) with environment overrides. Common variables:

| Variable | Purpose |
|---|---|
| `GATEWAY_LISTEN_ADDR` | Data-plane listen address (default `:8080`) |
| `GATEWAY_ADMIN_LISTEN_ADDR` | Metrics and health listener (`/healthz`, `/metrics`; default `127.0.0.1:9090`) |
| `GATEWAY_ADMIN_CONSOLE_LISTEN_ADDR` | Admin Console listener (`/admin`, `/admin/api/*`; default `127.0.0.1:8081`) |
| `GATEWAY_ADMIN_TOKEN` | Enables the Admin Console; must be >= 32 bytes |
| `GATEWAY_POLICY_PROFILE` | `hipaa-strict` or `enterprise-general` |
| `GATEWAY_POLICY_PACKS` | Active policy packs, e.g. `hipaa-phi,legal-nda` |
| `GATEWAY_VAULT_LIFECYCLE` | `per_request` (default) or `session` |
| `GATEWAY_NER_ENABLED`, `GATEWAY_NER_REQUIRED`, `GATEWAY_NER_SOCKET_PATH` | Tier 2 NER sidecar |
| `GATEWAY_AUDIT_LOG_PATH`, `AUDIT_SIGNING_KEY` | Tamper-evident audit log |
| `OPENAI_UPSTREAM_URL`, `ANTHROPIC_UPSTREAM_URL`, `GATEWAY_GEMINI_UPSTREAM_URL` | Upstream overrides |

See `gateway/config.example.yaml` for the full set.

## Repository layout

| Path | Contents |
|---|---|
| `gateway/` | Go proxy, NER sidecar, audit verifier, Admin Console, Dockerfiles, compose files |
| `compliance/` | Policy defaults, policy packs, audit-log JSON schema, audit verifier spec, data-flow / egress boundary, SDLC security gates, SIG-Lite questionnaire |
| `eval/` | Optional offline Python evaluation harness and synthetic (non-real) corpora; requires local setup (see `eval/README.md`) |
| `.github/workflows/ci.yml` | CI: tests, fuzzing, SAST, static builds, vulnerability and secret scanning |

## Scope and limitations

- This is a self-hosted open-source gateway. Detection is best-effort: deterministic rules and NER reduce exposure of sensitive data but cannot guarantee that every identifier is found.
- The policy packs are **technical safeguards**. They are not legal advice, do not by themselves make a deployment HIPAA, PCI-DSS, or otherwise compliant, and this project is **not** SOC 2 certified.
- Review the configuration, test with your own data shapes, and keep provider-side agreements (such as BAAs) and organizational controls in place.

## Security

Please report suspected vulnerabilities privately through GitHub security advisories on this repository rather than in public issues.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 GrayITguy.

Third-party assets under `eval/models/` retain their upstream licenses; see [NOTICE](NOTICE) for full attributions (`gliner_small-v2.1` tokenizer is Apache-2.0 / MIT).
