# [BRAND] Gateway: Architecture & Egress Boundary (v0.1)

**Audience:** customer security, privacy and compliance reviewers. **Contact:** security@[BRAND].com
**Deployment:** one Docker container, operated by the customer, inside the customer's own VPC / data center, inline between internal applications and customer-chosen LLM APIs.

## 1. Data flow

```
============================= CUSTOMER VPC / ACCOUNT BOUNDARY =============================

  +------------------+   (1) prompt (may contain PII/PHI)    +--------------------------------+
  | Internal app /   | -----------------------------------> | [BRAND] Gateway container        |
  | service          |                                      |  UID 65532, read-only rootfs     |
  |                  | <----------------------------------- |                                  |
  +------------------+   (6) response, values restored      |  +----------------------------+  |
                                                            |  | Redact (Tier 1 + Tier 2)   |  |
                                                            |  | Compress (post-redaction) |  |
                                                            |  +-------------+--------------+  |
                                                            |                | mapping         |
                                                            |                v                 |
                                                            |  +----------------------------+  |
                                                            |  | Ephemeral RAM Vault        |  |
                                                            |  | per (tenant, request)      |  |
                                                            |  | TTL <= 120 s, zeroized     |  |
                                                            |  +----------------------------+  |
                                                            +----+---------------------+------+
                                                                 |                     |
                              (2) sanitized prompt:              |                     | (5) hash-chained
                                  placeholders only,             |                     |     NDJSON audit
                                  compressed, over TLS 1.2+      |                     |     (counts + digests,
                                                                 v                     |      NO content)
                                                 +----------------------------+        v
                                                 | Customer-configured LLM    |  +------------------------+
                                                 | endpoints (OpenAI,         |  | Customer SIEM / log    |
                                                 | Anthropic, Google, Azure   |  | collector -> S3 Object |
                                                 | OpenAI, Bedrock, custom)   |  | Lock (customer-owned)  |
                                                 +-------------+--------------+  +------------------------+
                                                               |
                              (3) response containing          |
                                  placeholders ----------------+--> back to gateway (4) stream rehydrate

  [BRAND] infrastructure  <================  ZERO egress  ================>  (no telemetry, no license
                                                                              phone-home, no log upload)
=============================================================================================
```

```mermaid
flowchart LR
  subgraph VPC["Customer VPC boundary"]
    APP["Internal app"] -->|"(1) prompt"| GW["[BRAND] Gateway container"]
    GW <--> V[("Ephemeral RAM Vault<br/>per request, TTL <= 120s")]
    GW -.->|"(5) hash-chained NDJSON audit, no content"| SIEM["Customer SIEM / S3 Object Lock"]
    GW -->|"(6) restored response"| APP
  end
  GW -->|"(2) sanitized prompt, TLS"| LLM["Customer-configured LLM endpoints"]
  LLM -->|"(3) response with placeholders"| GW
  BRAND["[BRAND] infrastructure"]
  GW -.-x|"ZERO egress"| BRAND
```

Steps: (1) app sends prompt; (2) gateway escapes forged placeholder syntax in every inbound string field (all syntaxes: `§P<n>`, `§<hex>`, `<P:`, `[[PII:`, `[[PII_`), normalizes, detects Tier 1 deterministic and Tier 2 NER entities, replaces them with placeholders (default `per_request` mode: `§P<seq>`, e.g. `§P1`), compresses outside the cache-stable prefix, and forwards only the sanitized prompt; (3) provider responds with placeholders; (4) gateway restores reversible values, including placeholders split across stream chunks; (5) one audit entry is appended to the customer-held hash chain; (6) restored response returns to the app; the RAM vault is zeroized.

## 1a. Placeholder & vault guarantees (locked)

| Mode | Placeholder | Vault | Guarantees |
|---|---|---|---|
| **`per_request` (default)** | `§P<seq>` (e.g. `§P1`, `§P2`) | Ephemeral RAM, single request | Single-request lifecycle; zero disk/external persistence; byte-zeroed on close, panic, disconnect, error or timeout; hard TTL <= 120 s. |
| **`session` (opt-in multi-turn)** | `§<8hex>` (32-bit random HMAC-SHA256 tag, e.g. `§a7f3c910`) | Ephemeral RAM, per authenticated tenant + session | Sequential `§P<seq>` is rejected by config validation in session mode; tenant API key authentication is mandatory (no shared `default` tenant); absolute (non-sliding) TTL, 15-60 min max; byte-zeroized on eviction, expiry and shutdown. |

Both modes enforce: all-syntax inbound anti-spoofing before redaction (caller-injected `§P1` is forwarded upstream as `§~P1` and never rehydrated); irreversible (`REDACT_IRREVERSIBLE`) and `BLOCK` entities never enter the reversible vault (`[[PII:<ENTITY>_REDACTED]]` marker or request rejection); and cross-field blind-synthesis isolation, so entities from non-message fields (`metadata`, `user`, `id`, `tool_call_id`) can never be restored into model completion text. Retired reversible formats: `[[PII_TYPE_4HEX]]`, `[[PII:<ENTITY>_<HMAC8>]]`, `<P:8hex>`.

## 2. Network egress allowlist

| # | Destination | Direction | Protocol | Purpose | Required |
|---|---|---|---|---|---|
| 1 | Customer-configured LLM endpoints (e.g. api.openai.com, api.anthropic.com, Google Generative Language / Vertex AI endpoints, Azure OpenAI resource, AWS Bedrock regional endpoint, or customer custom endpoint) | Outbound | TCP 443, TLS 1.2+ | Forward sanitized (redacted + compressed) prompts only | Yes |
| 2 | Customer audit sink (SIEM collector, log shipper endpoint, or S3 / object-storage endpoint) | Outbound | TCP 443 / customer port | Hash-chained NDJSON audit entries (counts, IDs, digests; no content) | Only if network sink used (stdout/file needs none) |
| 3 | Customer internal container registry / mirror | Outbound (at deploy/pull time, by the orchestrator) | TCP 443 | Pull signed images | Optional |
| 4 | **[BRAND] infrastructure, licensing, telemetry, analytics, crash reporting** | **None** | **None** | **No connection is ever made** | **Never** |
| 5 | Inbound from internal apps | Inbound | Customer-chosen port (private network only) | Prompt requests | Yes |

Customers can enforce rows 1-3 with security groups, Kubernetes NetworkPolicies or an egress proxy, and confirm row 4 with VPC Flow Logs.

## 3. Container hardening profile

```bash
docker run -d --name brand-gateway \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --user 65532:65532 \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --security-opt seccomp=/etc/docker/seccomp-default.json \
  --memory=2g --cpus=2 --pids-limit=256 \
  -v /etc/brand/policy.yaml:/etc/brand/policy.yaml:ro \
  -v /etc/brand/license.lic:/etc/brand/license.lic:ro \
  -v /var/log/brand-audit:/var/log/brand-audit \
  --env-file /etc/brand/gateway.env \
  <customer-registry>/brand-gateway@sha256:<digest>
```

- Non-root **UID 65532**, **read-only** root filesystem, **--cap-drop=ALL**, **no-new-privileges**, Docker/containerd default **seccomp** profile (custom profile allowed if equivalent or stricter).
- Distroless/scratch base image; no shell or package manager needed at runtime. No privileged mode, host namespaces, host networking, or Docker socket.
- Pin by image **digest**, verify the Cosign signature before deployment. (`/etc/docker/seccomp-default.json` is a customer-exported copy of the runtime default; omitting the flag keeps the runtime default.)

## 4. Offline Ed25519 license verification (zero phone-home)

The license is a file containing customer ID, entitlements and expiry, signed with [BRAND]'s Ed25519 private key. The container verifies the signature locally with the Ed25519 public key embedded in the image (`crypto/ed25519`). No activation server, no periodic check, no usage reporting. An expired or invalid license never causes customer data to be sent anywhere; behavior on expiry is documented in the license terms and degrades to refusing new requests, never to bypassing redaction.

## 5. Fail-closed guarantee

If the detection engine errors, the NER model is unavailable, processing exceeds the engine timeout (default 2000 ms), the container hits a memory limit / OOM, the vault fails, the policy fails to load, placeholder integrity after compression fails, or a required audit write fails, the gateway returns **HTTP 503** to the caller and **forwards nothing upstream**. There is no configuration that forwards the original prompt on failure. Each such event is recorded as `action_taken: "FAILED_CLOSED"`, `http_status: 503`.

## 6. Residual risk (stated plainly)

No detector achieves perfect recall. The gateway reduces exposure to upstream providers; it does not by itself certify de-identification. Customers should validate recall on representative synthetic data, keep provider-side data-use settings under their own contracts, and treat the gateway as one control in their compliance program. [BRAND] does not currently hold a SOC 2 report.

---

Release readiness is governed by the stage-by-stage pass/fail gates in `sdlc-compliance-gates.md` (Design, Code & PR, Build & CI, Container & Runtime, Release & Pilot Sign-Off). The CI checklist below implements the Build & CI gate.

## Appendix: Private GitHub Actions CI Supply-Chain Gate Checklist

Target file: `.github/workflows/release-security.yml` (private repository; standard GitHub-hosted runners; all tools free/open source).

- [ ] **Workflow hygiene:** `permissions: contents: read` at top level; grant `id-token: write` + `packages: write` only to the signing job; triggers limited to tags `v*` and pull requests to `main`.
- [ ] **Pin actions by full commit SHA** (with version comment), not floating tags.
- [ ] **Build:** multi-stage build to distroless/scratch; image runs as UID 65532; build once, scan and sign the same digest.
- [ ] **Semgrep SAST:** `semgrep scan --config p/golang --config p/secrets --config p/owasp-top-ten --error` (Semgrep CE, no account needed). Fail on findings; secret findings always fail.
- [ ] **Go checks:** `go vet ./...`, `go test ./...`.
- [ ] **Zero Listed NIST NVD CVEs (hard gate):** every pinned Go toolchain version, every Go module (direct, indirect and test-only), and every container base image layer must have **zero** listed CVEs at any severity (CRITICAL, HIGH, MEDIUM, LOW; UNKNOWN counts as listed). Any listed CVE fails the build. No `.trivyignore`, VEX suppression or waiver.
- [ ] **govulncheck (Go toolchain + modules):** run module-level so unused vulnerable code still counts: `govulncheck -scan module ./...` (if the installed govulncheck rejects package patterns in module mode, scan each package directory or rely on the Trivy Go-module scan below), and on the built binary `govulncheck -mode=binary ./gateway` to check the embedded stdlib/toolchain version. Fail if any vulnerability is reported (any exit code other than 0 fails the job). Note: govulncheck uses the Go vulnerability database, which maps to CVE IDs; Trivy and NVD cross-check below.
- [ ] **Trivy image scan (all severities, NVD severity source):** `trivy image --scanners vuln --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL --ignore-unfixed=false --ignorefile /dev/null --vuln-severity-source nvd --exit-code 1 <image>@<digest>`. Fail on any listed CVE in OS layers, Go modules or the Go binary's stdlib.
- [ ] **Trivy source scan (Go modules):** `trivy fs --scanners vuln --pkg-types library --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL --ignore-unfixed=false --ignorefile /dev/null --vuln-severity-source nvd --exit-code 1 .`
- [ ] **Fresh DB + evidence:** refresh the Trivy DB on every run (do not reuse a cached DB older than 24 h); archive JSON reports with scanner version, DB timestamp, commit SHA, image digest and Go toolchain version.
- [ ] **Trivy config/secret scan:** `trivy config --exit-code 1 .` and `trivy fs --scanners secret --exit-code 1 .`
- [ ] **Syft SBOM:** `syft <image> -o cyclonedx-json=sbom.cdx.json`; fail if SBOM is empty; upload as workflow artifact and attach to release.
- [ ] **Trivy SBOM scan (cross-check, all severities):** `trivy sbom --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL --ignore-unfixed=false --ignorefile /dev/null --vuln-severity-source nvd --exit-code 1 sbom.cdx.json`.
- [ ] **Re-scan before signing and after release:** repeat the image scan on the release digest immediately before Cosign signing, and daily on shipped digests; a newly listed CVE triggers the patch procedure in `sdlc-compliance-gates.md` (5.7).
- [ ] **Cosign signing:** install Cosign; **keyed (recommended for a private repo):** private key + password stored as GitHub Actions secrets, `cosign sign --key env://COSIGN_KEY <image>@<digest>`. **Keyless alternative:** `cosign sign <image>@<digest>` with OIDC; note keyless signing publishes the signing identity to the public Rekor transparency log, so use keyed signing while stealth/private posture matters.
- [ ] **Cosign SBOM attestation:** `cosign attest --key env://COSIGN_KEY --type cyclonedx --predicate sbom.cdx.json <image>@<digest>`.
- [ ] **Verify in CI:** `cosign verify --key cosign.pub <image>@<digest>` and `cosign verify-attestation --key cosign.pub --type cyclonedx <image>@<digest>` must pass before publishing release notes.
- [ ] **Publish customer verification bundle:** `cosign.pub`, `sbom.cdx.json`, image digest, and verification commands.
- [ ] **Stealth check:** grep release artifacts, image labels, SBOM metadata and docs for personal names/handles before publishing.
