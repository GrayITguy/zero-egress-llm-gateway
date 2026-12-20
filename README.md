# cag-core — Compliance-First AI Gateway

Private monorepo for the Compliance-First AI Gateway: a self-hosted, zero-persistence
proxy that redacts PHI/PII before requests reach LLM providers and restores reversible
placeholders in streamed responses.

> Stealth project. Keep this repository private. Do not add personal names, handles,
> employer, location, or an unchosen brand name to files or commit metadata.

## Layout

| Path | Contents |
|---|---|
| `gateway/` | Go v0.1 gateway: pure-Go stdlib `net/http` proxy, Tier 1 deterministic redaction, RAM-only vault, SSE re-injector, Dockerfile, CVE check script |
| `compliance/` | Trust Pack and SDLC compliance gates: redaction policy defaults, audit-log schema, audit verifier spec, data-flow/egress boundary, SIG-Lite questionnaire |
| `eval/` | ML evaluation harness: synthetic HIPAA corpus, placeholder and NER benchmarks, scoring |
| `gtm/` | Go-to-market launch kits (internal) |
| `STATUS.md` | Current project state by area |
| `.gitignore` | Excludes binaries, build artifacts, secrets, backups, caches, and model weights |

## Quick start

```bash
cd gateway
make test        # unit + race tests
make build       # static binary -> gateway/bin/gateway (git-ignored)
make cve-check   # govulncheck / CVE scan
```

The `eval/` harness runs offline from local files. Model weights, downloaded model
caches, the tiktoken cache, and the Python virtualenv are not stored in Git; re-create
them locally (`eval/.venv`) and download the GLiNER / tokenizer assets into `eval/models/`.

## Handling

- Never commit real credentials, API keys, customer data, or real PHI. Test fixtures and
  the eval corpus use synthetic data only.
