# [BRAND] Gateway: Stage-by-Stage Security & Compliance Gate Checklist (v0.1)

**Applies to:** every pilot build of the [BRAND] Compliance-First AI Gateway. **Owners:** Engineering (build) and QA/ML Eval (verify). **Security contact:** security@[BRAND].com
**Principle:** not holding a SOC 2 report yet does not relax any control. Every gate below is a hard pass/fail engineering requirement. A pilot build ships only if **all 5 stages PASS**. Any FAIL blocks the release; waivers require written approval recorded in the private repo with scope and expiry, and are never allowed for zero-plaintext, fail-closed, zero-egress, or stealth gates.

Each gate lists: ID, requirement, verification method, and the control(s) it supports.

Control references used:
- **HIPAA Security Rule, 45 CFR §164.312:** (a)(1) access control; (a)(2)(iv) encryption and decryption; (b) audit controls; (c)(1) integrity; (d) person or entity authentication; (e)(1) transmission security, (e)(2)(ii) encryption.
- **HIPAA Privacy Rule:** §164.502(b) minimum necessary; §164.514(b) de-identification (Safe Harbor identifiers).
- **SOC 2 TSC:** CC6.1 logical access; CC6.6 boundary protection; CC6.7 transmission/movement of information; CC7.1 vulnerability detection; CC7.2 monitoring for anomalies; CC7.3/CC7.4 incident evaluation and response; CC8.1 change management.


## Zero Listed NIST NVD CVE Gate (applies to Stages 2, 3, 4 and 5)

**Rule:** every pinned Go toolchain version, every Go module (direct and indirect, including test-only dependencies in `go.mod`/`go.sum`), and every container base image layer in a shipped build MUST have **zero listed CVEs** in the NIST National Vulnerability Database (NVD), at **any** severity: Critical, High, Medium or Low. A finding with no assigned severity (UNKNOWN) or a disputed/awaiting-analysis status also counts as listed. Any listed CVE is a **hard reject**. There is no severity threshold, no "not reachable" exemption, no "unfixed" exemption, and no waiver or `.trivyignore` exception for this gate. The fix is to move to a version with no listed CVEs (or remove the component), then re-scan.

**Scanners and scope:**
- `govulncheck` (Go vulnerability database, which maps to CVE IDs) for the Go toolchain/standard library and Go modules. Run at module level so findings count even if the vulnerable code is not called.
- Trivy using its vulnerability database (which aggregates NVD and vendor advisories) with `--vuln-severity-source nvd` for Go modules, the compiled binary's Go stdlib version, and container image layers.
- Cross-check: look up each component/version against NVD directly (NVD CVE API 2.0 `cpeName`/`keywordSearch`, or osv.dev mapped to CVE aliases) when scanner results disagree. Any source listing a CVE for the shipped version fails the gate.

**Pass evidence per build:** scanner name and version, vulnerability DB timestamp (DB must be refreshed at scan time, not cached from an earlier day), commit SHA, image digest, exact Go toolchain version, and the finding count (must be 0).

**Known limitation:** scanners only know published CVEs. A zero result is a point-in-time statement, so release candidates are re-scanned immediately before signing (Stage 5) and shipped digests are re-scanned on a schedule; a newly published CVE on a shipped version triggers the patch procedure in 5.7.

---

## Stage 1: Design & Architecture Gate

| ID | Requirement (PASS condition) | Verification | Controls |
|---|---|---|---|
| 1.1 | **Threat model (STRIDE)** documented for the gateway covering spoofing (tenant/API key), tampering (audit log, policy file, image), repudiation, information disclosure (logs, vault, egress, crash dumps), denial of service, elevation of privilege; plus LLM-specific threats: prompt injection, placeholder spoofing, streaming token splits, upstream response manipulation. Each threat has a mitigation and an owner. | Threat model doc reviewed by Security; every High threat maps to a test in Stages 2-4. | CC3.x, CC7.1 |
| 1.2 | **Zero-retention invariant:** no prompt, response, detected value, or placeholder mapping is written to disk, logs, metrics, traces, or crash dumps. RAM vault TTL <= 120 s. | Design review against data-flow diagram; grep design for any persistence path. | §164.312(b), §164.502(b) |
| 1.3 | **Zero-subprocessor / zero-egress-to-[BRAND] invariant:** no telemetry, license phone-home, update check, or crash upload to [BRAND] or any third party other than customer-configured endpoints. | Egress allowlist in `data-flow-egress-boundary.md` §2 reviewed and complete. | CC6.6, CC6.7 |
| 1.4 | **Data-flow boundary review:** diagram shows customer VPC boundary, internal app -> gateway -> RAM vault -> customer-configured LLM endpoints, audit sink to customer SIEM / S3 Object Lock, and explicit ZERO egress to [BRAND]. | Reviewer signs off on `data-flow-egress-boundary.md`. | CC6.6 |
| 1.5 | **Encryption design:** TLS 1.2+ to upstream providers and from clients (TLS 1.3 preferred); audit storage encryption is customer-controlled (KMS volumes/buckets); vault only in memory. | Design doc lists protocols, cipher policy, certificate validation. | §164.312(a)(2)(iv), §164.312(e)(1), CC6.1, CC6.7 |
| 1.6 | **Boundary protection design:** gateway listens only on private interfaces; admin/metrics endpoints not exposed publicly; upstream destinations restricted to configured allowlist (SSRF-safe). | Architecture review. | CC6.6 |
| 1.7 | **Fail-closed design:** every engine error, timeout, OOM, vault error, policy load error, placeholder integrity mismatch, and required audit-write failure returns HTTP 503 and forwards nothing. No bypass switch exists. | Design lists all failure paths and their outcome. | CC7.2, §164.312(c)(1) |
| 1.8 | **Redaction-before-compression invariant:** pipeline order is `pre_scan_escape -> normalize -> tier1_deterministic -> tier2_ner -> compress -> upstream -> stream_rehydrate -> zeroize`; compression never runs on unredacted text; placeholders are immutable to the compressor. | Compare design with `redaction-policy-defaults.yaml` `invariants.pipeline_order`. | §164.502(b) |
| 1.9 | **Placeholder & vault design (LOCKED):** default `per_request` mode uses `§P<seq>` (e.g. `§P1`); opt-in `session` mode uses `§<8hex>` (32-bit random HMAC-SHA256 tag, e.g. `§a7f3c910`). Retired as reversible defaults: `[[PII_TYPE_4HEX]]`, `[[PII:<ENTITY>_<HMAC8>]]`, `<P:8hex>`. `[[PII:<ENTITY>_REDACTED]]` remains the irreversible marker. The `per_request` default is allowed only with all 4 hard conditions: (1) strict single-request ephemeral RAM vault, zero disk/external persistence, byte-zeroed on close/panic/disconnect, hard TTL <= 120 s; (2) mandatory all-syntax inbound anti-spoofing in `spoof.go` escaping `§P\d+`, `§[0-9a-fA-F]{4,}`, `<P:`, `[[PII:` and `[[PII_` before redaction (injected `§P1` goes upstream as `§~P1` and is never rehydrated); (3) `REDACT_IRREVERSIBLE` and `BLOCK` entities never enter the reversible vault; (4) cross-field blind-synthesis isolation: entities from non-message fields (`metadata`, `user`, `id`, `tool_call_id`) are never rehydratable into completion text. `session` mode additionally requires: config validation rejects `§P<seq>` (`reject_sequential_in_session: true`); mandatory authenticated tenant API key binding, refusing startup or rejecting session mode if no tenant API keys are configured; absolute (non-sliding) TTL, 15-60 min max, with byte-zeroization on eviction/shutdown. | `placeholder_policy` in `redaction-policy-defaults.yaml` matches code defaults and docs; design review confirms all 4 conditions and session requirements. | CC6.1 |
| 1.10 | **Audit design:** hash-chained NDJSON per `audit-log-schema.json`, counts and digests only, optional HMAC, offline verifier per `gateway-audit-verify-spec.md`. | Schema review. | §164.312(b), §164.312(c)(1), CC7.2 |

**Stage 1 PASS:** all rows 1.1-1.10 PASS and signed off in the design review record.

---

## Stage 2: Code & PR Gate

| ID | Requirement (PASS condition) | Verification | Controls |
|---|---|---|---|
| 2.1 | **Zero plaintext PII/PHI in logs, metrics, traces, errors:** logs carry request IDs, counts, entity types, status codes only. Error bodies returned to callers are generic. | Unit tests feed known synthetic PHI and assert it never appears in captured logs/metrics/errors; code review of every logging call. | §164.312(b), CC7.2 |
| 2.2 | **Metrics labels** never contain values, tenant-supplied literals, or request content; entity_type labels restricted to the closed enum. | Test + review of `internal/metrics`. | CC7.2 |
| 2.3 | **RAM vault lifecycle:** default `per_request` mappings scoped to (tenant_id, request_id) with hard TTL <= 120 s; opt-in `session` vaults scoped to (authenticated tenant, session) with absolute TTL <= 60 min; buffers overwritten (zeroized) on completion/close, error, timeout, client disconnect and panic recovery (session: also eviction, expiry, shutdown); TTL enforced; no cross-tenant lookup; `REDACT_IRREVERSIBLE`/`BLOCK` values never stored; non-message-field entities never stored in the completion rehydration scope. Go caveat: the GC may copy memory, so zeroization is best-effort; document it and avoid string copies of secrets where feasible (use `[]byte`). | Vault unit tests incl. cross-tenant denial and zeroization after release; TTL expiry test. | §164.312(a)(1), CC6.1 |
| 2.4 | **Constant-time comparisons** for API keys, HMACs and license/signature checks (`hmac.Equal`, `subtle.ConstantTimeCompare`). | Code review + gosec. | CC6.1 |
| 2.5 | **SSRF defense:** upstream URL comes only from operator config, never from request input; redirects not followed to other hosts; resolved IPs checked against deny ranges (link-local 169.254.0.0/16 incl. cloud metadata, loopback unless explicitly allowed); custom upstreams require explicit allowlist entry. | Tests for metadata IP, redirect, and request-controlled URL attempts. | CC6.6 |
| 2.6 | **Prompt-injection / placeholder-spoofing defense:** `pre_scan_escape` (`spoof.go`) neutralizes caller text imitating ANY placeholder syntax (`§P\d+`, `§[0-9a-fA-F]{4,}`, `<P:`, `[[PII:`, `[[PII_`) in every inbound string field before redaction; blind-synthesis test: a prompt asking the model to emit `§`+`P`+`1` cannot recover a value taken from `metadata`, `user`, `id` or `tool_call_id`; rehydration only restores placeholders issued for the same (tenant, request); unknown or foreign placeholders in responses are left inert and counted. | Tests using corpus `PLACEHOLDER_SPOOF` cases. | CC6.1 |
| 2.7 | **Input normalization:** NFKC, zero-width/bidi stripping, full-width digit folding, separator de-obfuscation before detection; invalid UTF-8 rejected. | Obfuscation cases in eval corpus detected. | §164.514(b) support |
| 2.8 | **Streaming safety:** placeholders split across stream chunks are held back (bounded by `max_placeholder_bytes`) and never emitted partially. | Chunk-boundary fuzz test. | §164.502(b) |
| 2.9 | **Least-privilege IAM & secrets hygiene:** provider keys and audit HMAC key from env/mounted secrets only; never logged; no secrets in repo, image layers, or CI logs; CI uses least-privilege `GITHUB_TOKEN` permissions. | gitleaks (Stage 3) + review. | CC6.1 |
| 2.10 | **Static analysis:** `go vet ./...`, `gosec ./...` (zero High), Semgrep CE (`p/golang`, `p/secrets`, `p/owasp-top-ten`) zero blocking findings. | CI output attached to PR. | CC7.1 |
| 2.13 | **Zero Listed NIST NVD CVE (PR gate):** the PR's pinned Go toolchain version, all Go modules in `go.mod`/`go.sum`, and any base image referenced by the Dockerfile or its digest pin have zero listed NVD CVEs at any severity (Critical/High/Medium/Low/UNKNOWN). A PR that adds, upgrades or leaves in place a component with any listed CVE is rejected. | `govulncheck` (module-level) + `trivy fs --scanners vuln --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL --ignore-unfixed=false --ignorefile /dev/null --vuln-severity-source nvd --exit-code 1 .` + base image `trivy image` with the same flags; output attached to PR. | CC7.1, CC8.1 |
| 2.11 | **Mandatory security PR checklist** completed in every PR (template below). | PR template present and checked. | CC8.1 |
| 2.12 | **Change control:** all changes via PR to protected `main`; at least one reviewer other than the author; CI green required; no force-push to `main`; policy/schema changes flagged for Security review. | Branch protection settings screenshot/export in release evidence. | CC8.1 |

**Mandatory security PR checklist (paste into `.github/pull_request_template.md`):**

```markdown
- [ ] No prompt, response, detected value, or placeholder mapping is logged, metered, traced, or returned in errors
- [ ] Vault mappings zeroized on all exit paths (success, error, timeout, disconnect, panic)
- [ ] Fail-closed behavior preserved; no new bypass path
- [ ] Redaction still runs before compression; placeholders remain immutable to the compressor
- [ ] No new outbound destination; egress allowlist unchanged or reviewed
- [ ] No secrets, credentials, or personal identifiers added to code, tests, docs, or fixtures (synthetic data only)
- [ ] govulncheck, gosec, Semgrep, and unit tests pass
- [ ] Zero Listed NIST NVD CVE gate passes: pinned Go toolchain, all Go modules, and base image layers have no listed CVE of any severity
- [ ] Audit schema / policy changes reviewed by Security; schema_version bumped if format changed
- [ ] Placeholder format consistent with redaction-policy-defaults.yaml (`§P<seq>` per_request default, `§<8hex>` session mode, `[[PII:<ENTITY>_REDACTED]]` irreversible marker; no retired format reintroduced)
- [ ] Session mode rejects `§P<seq>`, requires tenant API keys, and uses an absolute TTL
- [ ] Non-message fields (`metadata`, `user`, `id`, `tool_call_id`) cannot be rehydrated into completion text
```

**Stage 2 PASS:** all rows 2.1-2.13 PASS for every PR merged into the pilot build.

---

## Stage 3: Build & CI Gate

| ID | Requirement (PASS condition) | Verification | Controls |
|---|---|---|---|
| 3.1 | **Reproducible build:** `CGO_ENABLED=0 go build -trimpath -ldflags="-buildid= -X ...version=<tag>"`; pinned Go toolchain version; fixed `SOURCE_DATE_EPOCH`. Rebuilding the same commit yields the same binary digest. | Two independent builds compared by SHA-256. | CC8.1 |
| 3.2 | **Pinned dependencies:** `go.mod`/`go.sum` committed; `go mod verify` passes; base images pinned by digest; GitHub Actions pinned by full commit SHA. | CI step fails on mismatch. | CC7.1, CC8.1 |
| 3.3 | **Secret scanning:** gitleaks scans full git history and working tree; zero findings. | `gitleaks detect --redact --exit-code 1` (and `gitleaks git` for history). | CC6.1 |
| 3.4 | **Zero Listed NIST NVD CVE gate (build):** zero listed CVEs of any severity (Critical, High, Medium, Low, UNKNOWN) across (a) the pinned Go toolchain/standard library, (b) all Go modules, direct and indirect, and (c) every container base image layer. No `.trivyignore`, VEX suppression or waiver. | `govulncheck` module-level scan of source, `govulncheck -mode=binary <built binary>` (reports the stdlib version linked in), `trivy image --scanners vuln --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL --ignore-unfixed=false --ignorefile /dev/null --vuln-severity-source nvd --exit-code 1 <image>@<digest>`, and `trivy sbom` with the same flags on the Syft SBOM. | CC7.1 |
| 3.5 | **SBOM:** Syft generates CycloneDX JSON SBOM for the exact image digest; non-empty. | `syft <image>@<digest> -o cyclonedx-json=sbom.cdx.json`. | CC7.1 |
| 3.6 | **Signing & attestation:** image signed with Cosign; SBOM attached as Cosign attestation; CI verifies both. Keyed signing preferred while the repo is private (keyless signing publishes identity to the public Rekor log). | `cosign verify` / `cosign verify-attestation`. | CC6.1, CC8.1 |
| 3.7 | **Redaction recall regression suite:** on the versioned synthetic corpus (`eval/corpus/dataset_v01.jsonl`), hipaa-strict recall **Tier 1 >= 99.5%** and **Tier 2 >= 97.0%**; placeholder-spoof escape rate 100%; corpus label aliases mapped per `eval_corpus_alignment` in the policy file. Results recorded, never estimated. | ML Eval report with corpus version, commit SHA, per-entity recall. | §164.514(b) support |
| 3.8 | **Compression safety:** placeholder multiset unchanged after compression on 100% of corpus; cache-stable prefix unchanged. | Eval assertion. | §164.502(b) |
| 3.9 | **Audit schema + hash-chain tests:** writer output validates against `audit-log-schema.json`; `gateway-audit-verify` acceptance tests 1-12 in `gateway-audit-verify-spec.md` §9 pass (tamper, deletion, reorder, duplicate key, HMAC, rotation, HTML-escape chars). | `go test ./...` output. | §164.312(b), §164.312(c)(1) |
| 3.10 | **Round-trip fidelity:** reversible entities restored exactly in responses, including streamed responses. | Eval assertion 100%. | — |

**Stage 3 PASS:** all rows 3.1-3.10 PASS in the release workflow.

---

## Stage 4: Container & Runtime Gate

| ID | Requirement (PASS condition) | Verification | Controls |
|---|---|---|---|
| 4.1 | **Minimal image:** distroless or scratch base; no shell, package manager, or debug tools in runtime image. | `docker inspect` / SBOM review. | CC6.6 |
| 4.2 | **Non-root UID 65532.** | `docker inspect -f '{{.Config.User}}'` = `65532:65532`; `id` inside is not possible without shell, so check `/proc/1/status` Uid via `docker exec` is not relied upon; use image config. | CC6.1 |
| 4.3 | **Read-only root filesystem** (`--read-only`), tmpfs for scratch only. | Attempted write to rootfs fails. | CC6.6 |
| 4.4 | **`--cap-drop=ALL`** and **`no-new-privileges:true`**; default or stricter seccomp. | `docker inspect` HostConfig. | CC6.6 |
| 4.5 | **TLS enforcement:** TLS 1.2 minimum, TLS 1.3 preferred; TLS 1.0/1.1 and invalid certificates rejected upstream and on client listener (if TLS terminated by gateway). | `openssl s_client` tests with TLS 1.1 and bad certs fail. | §164.312(e)(1), (e)(2)(ii), CC6.7 |
| 4.6 | **VPC egress allowlist verification:** with egress restricted to the documented allowlist, the gateway functions; any connection attempt outside it is denied and logged by the customer firewall. | Deploy in test VPC with restrictive security group + VPC Flow Logs review. | CC6.6 |
| 4.7 | **Air-gap / zero-telemetry verification:** run with all egress blocked except the (mocked) upstream; capture all DNS queries and connections for >= 1 hour including startup, license check, errors and shutdown; **zero** lookups or connections to [BRAND] or any non-allowlisted host. License verified offline with embedded Ed25519 public key. | Packet capture / Flow Logs / DNS logs attached as evidence. | CC6.6, CC6.7 |
| 4.8 | **Fail-closed chaos test:** inject redaction engine timeout, NER model unavailability, and memory pressure/OOM (low `--memory` limit); every case returns **HTTP 503**, mock upstream receives **zero** requests, and a `FAILED_CLOSED` audit entry with `http_status: 503` is written. | Chaos test script output + mock upstream request log (empty) + audit log verified by `gateway-audit-verify`. | CC7.2 |
| 4.9 | **No core dumps:** core dumps disabled (`--ulimit core=0`), so vault contents cannot land on disk. | Inspect ulimits. | §164.312(a)(2)(iv) |
| 4.10 | **Audit sink failure:** when audit is required and the sink is unwritable, requests fail closed. | Test with read-only audit volume. | §164.312(b) |
| 4.11 | **Zero Listed NIST NVD CVE (runtime candidate):** the exact release-candidate image digest pulled into the runtime test environment is re-scanned with a freshly downloaded vulnerability DB; zero listed CVEs of any severity in base layers, bundled Go modules and the Go stdlib version embedded in the binary. Any finding blocks runtime sign-off. | `trivy image --scanners vuln --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL --ignore-unfixed=false --ignorefile /dev/null --vuln-severity-source nvd --exit-code 1 <image>@<digest>`; extract binary and run `govulncheck -mode=binary`. Confirm scanned digest equals deployed digest. | CC7.1 |
| 4.12 | **Locked placeholder policy at runtime:** the release-candidate image, with default config, emits `§P<seq>` placeholders and uses a per-request RAM vault (TTL <= 120 s, zeroized). Enabling session mode with `§P<seq>` fails config validation; enabling session mode without tenant API keys refuses startup or rejects session requests; session TTL is absolute and capped at 60 min. Injected `§P1`, `§a7f3c910`, `<P:` and `[[PII` in user/RAG input arrive upstream escaped, and a blind-synthesis prompt cannot recover non-message-field values. | Runtime requests against the candidate image + mock upstream capture; config validation tests. | CC6.1 |

**Stage 4 PASS:** all rows 4.1-4.12 PASS on the release candidate image digest.

---

## Stage 5: Release & Pilot Sign-Off Gate

| ID | Requirement (PASS condition) | Verification | Controls |
|---|---|---|---|
| 5.1 | **Signed Trust Pack bundle** attached to the release tag: CycloneDX SBOM, Trivy and govulncheck reports showing zero listed NIST NVD CVEs (any severity) for the Go toolchain, Go modules and base image layers, Cosign verification instructions + public key, recall benchmark report, Stages 1-4 gate results. | Release asset list. | CC8.1, CC7.1 |
| 5.2 | **Audit verification on synthetic HIPAA run:** gateway processes the synthetic healthcare slice end-to-end; `gateway-audit-verify --strict-schema` returns **PASS (exit 0)**; every entry validates against `audit-log-schema.json`; no synthetic PHI string from the corpus appears in the audit log (grep check). | Verifier output + grep output. | §164.312(b), (c)(1) |
| 5.3 | **Trust pack documents current:** `sig-lite-40.csv`, `data-flow-egress-boundary.md`, policy defaults match the shipped behavior (e.g. placeholder format, fail-closed status codes). No claim of SOC 2 certification. | Doc review. | CC2.x |
| 5.4 | **Stealth check:** zero occurrences of personal founder names, handles, employer, or location in source, image labels, SBOM metadata, docs, release notes and commit metadata visible to pilots. Only `[BRAND]` and role-based contacts. | Case-insensitive grep across repo and release artifacts. | — |
| 5.5 | **Security contact verified:** `security@[BRAND].com` is live, monitored, and listed in docs and disclosure policy. | Test message received by the role mailbox. | CC7.3 |
| 5.6 | **Rollback procedure ready:** previous signed image digest identified; rollback steps documented and rehearsed once in staging. | Rehearsal record. | CC8.1 |
| 5.7 | **CVE patch procedure ready (zero listed CVEs maintained after release):** shipped digests are re-scanned daily against the refreshed vulnerability DB. On disclosure of **any** listed NVD CVE (Critical, High, Medium or Low) affecting the shipped Go toolchain, Go modules or base layers: triage within 4 h; patched, re-scanned (zero listed CVEs), signed build with updated SBOM within 48 h for Critical/High and within 7 days for Medium/Low; direct notification of pilot customers with upgrade guidance. | Written procedure + tabletop run; scheduled re-scan job output. | CC7.3, CC7.4, CC7.1 |
| 5.9 | **Zero Listed NIST NVD CVE (release sign-off):** immediately before signing, the release image digest, pinned Go toolchain and Go modules are re-scanned with a fresh DB and show zero listed CVEs of any severity. Scan reports (with DB timestamp) are attached to the release tag and referenced in the sign-off record. | Stage 3.4 commands re-run on the release digest; reports archived. | CC7.1, CC8.1 |
| 5.8 | **Pilot terms:** pilot uses synthetic or customer-approved data; shadow-onboarding profile not enabled on real PHI; customer controls egress and audit storage. | Pilot checklist. | §164.502(b) |

**Stage 5 PASS:** all rows 5.1-5.9 PASS; Engineering and Security sign-off recorded with image digest and commit SHA.

---

## Gate summary record (one per pilot build)

| Stage | Result (PASS/FAIL) | Evidence location | Reviewer role | Date |
|---|---|---|---|---|
| 1 Design & Architecture | | | Security | |
| 2 Code & PR | | | Engineering reviewer | |
| 3 Build & CI | | | CI / Engineering | |
| 4 Container & Runtime | | | QA | |
| 5 Release & Pilot Sign-Off | | | Engineering + Security | |

Related: `data-flow-egress-boundary.md` (architecture, egress allowlist, CI supply-chain checklist), `audit-log-schema.json`, `gateway-audit-verify-spec.md`, `redaction-policy-defaults.yaml`, `sig-lite-40.csv`.
