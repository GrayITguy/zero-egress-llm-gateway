# Week 1 GTM Launch Kit: RedactPHI by DefaultSecured (Compliance-First AI Gateway, "Redact + Compress")

**Niche (locked):** Healthcare AI dev shops and small healthtech teams (5–50 people, HIPAA-bound)
**Offer:** Founding Design Partner — **$2,000/mo** *(standard $4,500/mo after)*, with a **30-Day Founding Alpha** VPC evaluation included for **3 qualifying healthcare teams max** (no "free" language on public surfaces). Staging deploy within 7 days, direct engineering access, weekly 20-minute feedback call, anonymized case study upon hitting agreed bar, and a Day 31 choice to lock **$2,000/mo for 12 months** (up to 2 production services / 1 VPC deployment) or walk away. Full ladder in §4.
**Prepared:** Sat Dec 19, 2026, ~10:35 PM ET · **Revised:** Sat Dec 19, 2026, ~11:30 PM ET (CEO/CTO feedback: enterprise pricing re-anchor, objection battlecard, v0.1 engineering proof points, 1-on-1 stealth nuance) · **Brand-locked:** Sun Dec 20, 2026 (DefaultSecured umbrella · RedactPHI product · defaultcybersecured.com defensive · getredactphi.com / redactphihq.com outbound) · **Proof-points & Alpha lock:** Mon Dec 21, 2026 (PR #7 live Go + ONNX: 98.37% hybrid recall [100% Tier 1, 100% ICD-10/CPT], 37.8 ms p50 / 61.3 ms p95 healthcare prose, 0 CVEs / zero waivers; CEO-approved 30-Day Founding Alpha for 3 teams max + Phase 1 Hybrid hero + Turnstile form)
**Brand (locked):** **RedactPHI** (\`redactphi.com\`) by **DefaultSecured** (\`defaultsecured.com\`). See §1.
**Figures rule:** every performance and security figure in this kit is a verified, measured value from the production-merged build and is quoted exactly as measured. Values not yet measured (e.g., end-to-end gateway added latency, provider cache-hit rates before/after) carry no number at all; measure them per customer on synthetic PHI during the pilot instead of estimating.

**Engineering proof points (production-merged build, verified by the engineering team; earlier v0.1 figures superseded):**
- **Core gateway:** pure-Go static binary (\`CGO_ENABLED=0\`) in a \`FROM scratch\` image, **2 direct Go dependencies** (\`golang.org/x/text\`, \`gopkg.in/yaml.v3\`) → minimal attack surface, no Python/JS runtime to patch.
- **0 listed CVEs** across \`govulncheck\`, \`trivy fs/image/sbom\`, \`gosec\` and \`gitleaks\`; **CycloneDX SBOM**, **keyed Cosign digest verification**, **zero \`.trivyignore\` waivers**.
- **Tier 2 NER sidecar:** \`--network none\`, \`--read-only\`, \`FROM scratch\`; ONNX Runtime \`v1.32.0\` (\`gliner_small-v2.1\` INT8) + pure-Go DeBERTa-v2 SentencePiece tokenizer (100% bit-for-bit token parity). **37.8 ms p50 / 61.3 ms p95** on healthcare prose (live Go + ONNX build); **43.1 ms p50 / 63.5 ms p95** on fintech prose; **586 MB peak RSS**.
- **Sidecar supply chain:** explicitly audited Debian 12 native runtime libraries (\`libc6\`, \`libstdc++6\`, \`libgcc-s1\`) with **0 CVEs**; \`onnxruntime@1.32.0\` inventoried in the CycloneDX SBOM as \`pkg:generic\` with **0 listed NVD CVEs**.
- **Fail-closed \`hipaa-strict\`:** HTTP \`503\`, zero-PHI \`FAILED_CLOSED\` audit event, and ephemeral vault zeroized if the sidecar is unavailable, corrupt or weakened.
- **Reversible placeholders & savings:** canonical \`§P1\` ephemeral RAM-only placeholders; **+37.8% blended net token savings** (**+13.9%** healthcare prose, **+46.4%** agentic JSON); **100% KV-cache prefix stability**; **100% 1-byte SSE streaming round-trip** accuracy.
- **Detection recall (PR #7 live Go + ONNX, merged onto `main` with @CSA sign-off):** **98.37% live hybrid recall** (**100% Tier 1**, **100% ICD-10/CPT**) on our **275-prompt healthcare/fintech/agentic eval corpus**. Quote with measured scope and never claim 100% overall recall.

**Rules applied throughout:** no public repo link; the code stays private and is distributed through a private signed registry (public channels never invite a repo download); all *public* channels (website, company LinkedIn, Reddit, cold emails) use company voice only, with no founder name or employer; the single exception is private 1-on-1 trust-building with a qualified, engaged prospect (see §6.4). Performance claims use only the verified figures above, quoted exactly and with their measured scope (e.g., live Go + ONNX NER latency on healthcare prose, 98.37% live hybrid recall on the 275-prompt corpus); nothing is rounded up or extrapolated. Public copy never uses the word "free".

---

## 1. Brand Architecture & Domain Ownership (CEO-locked)

The brand is decided and the three primary domains are registered. Every section below is locked to this architecture.

| Role | Name | Domain | Status (live check Sun Dec 20, 2026, ~12:40 AM ET) | Use |
|---|---|---|---|---|
| **Company umbrella** | **DefaultSecured** | \`defaultsecured.com\` | Registered (RDAP 200, Namecheap), expires Dec 20, 2027 | Corporate site, company LinkedIn page, corporate/umbrella email, contracts and invoices |
| **Phase 1 Healthcare product & outbound brand** | **RedactPHI** by DefaultSecured | \`redactphi.com\` | Registered (RDAP 200, Namecheap), expires Dec 20, 2027 | Product landing page (§2), inbound \`security@redactphi.com\`, private registry \`registry.redactphi.com\`. **Never used for cold blasts.** |
| **Defensive / redirect** | — | \`defaultcybersecured.com\` | Registered (RDAP 200, Namecheap), expires Dec 20, 2027 | 301 permanent redirect to \`https://defaultsecured.com\`; anti-spoof DNS (\`v=spf1 -all\` + DMARC \`p=reject\`). Never sends or receives mail. |
| **Dedicated cold-outbound sending** | — | \`getredactphi.com\` | **Not purchased.** Unregistered (RDAP 404 + DNS NXDOMAIN) | Cold sequences only; web root 301 → \`https://redactphi.com\` |
| **Dedicated cold-outbound sending** | — | \`redactphihq.com\` | **Not purchased.** Unregistered (RDAP 404 + DNS NXDOMAIN) | Cold sequences only; web root 301 → \`https://redactphi.com\` |

**Naming convention everywhere:**
- Product mentions: **RedactPHI** (first mention in any asset: **RedactPHI by DefaultSecured**).
- Email sign-off: \`RedactPHI Engineering · DefaultSecured\`.
- Footer / legal line: \`© 2026 DefaultSecured. RedactPHI is a product of DefaultSecured.\`
- All public assets stay company-only: no founder name, photo, personal profile or employer.

**Reputation rule:** \`redactphi.com\` and \`defaultsecured.com\` carry the website, inbound mail and replies. All cold outbound goes out only from \`getredactphi.com\` and \`redactphihq.com\`, so a spam complaint or blocklist hit on a sending domain cannot hurt the primary product or corporate domains. Exact DNS records are in §3.4.

**Trademark note:** RedactPHI is descriptive, which is exactly why it passes the 2-second inbox test for healthcare buyers. The Sprint 3 pre-screen found no REDACTPHI USPTO filing; the root REDACT registration (99010674) covers social-media/data-broker post deletion, a different function. Plan to build distinctiveness through use, with **DefaultSecured** as the distinctive umbrella mark. This is a pre-screen, not legal clearance.

**Registrar note:** the three owned domains are at Namecheap on the registrar's default nameservers. Confirm WHOIS/domain privacy is on and the registrant record shows no personal name before any public mention (checklist in §3.4).

---

## 2. 1-Page Stealth Landing Page Copy (wireframe-ready)

> Hosted at **https://redactphi.com**. Drop into Cloudflare Pages. Company brand only (RedactPHI by DefaultSecured). No founder name, no personal links, no public repo.

### 2.0 Page meta
- **Title tag:** RedactPHI by DefaultSecured | Self-Hosted PHI Redaction Gateway for LLM Apps
- **Canonical URL:** https://redactphi.com
- **Meta description:** A Docker proxy that runs in your VPC, in front of OpenAI, Anthropic and Google. It replaces PHI with reversible placeholders, compresses context without breaking prompt caches, and restores exact values on the way back.
- **Contact:** security@redactphi.com

---

### 2.1 Hero
**Eyebrow:** RedactPHI by DefaultSecured

**Headline (Phase 1 Hybrid, CEO-locked):**
Keep the BAA. Still never send PHI.

**Subhead:**
RedactPHI is a self-hosted Docker proxy that sits between your application and OpenAI, Anthropic or Google. It swaps PHI and exact literals for reversible placeholders, compresses the remaining context in a way that keeps prompt-cache prefixes intact, and restores the exact original values in the response. Your data never touches our servers.

**Primary CTA:** [Apply for a 30-Day Founding Alpha] → #request-demo
**Secondary CTA:** [See the 15-minute Docker demo] → #how-it-works (or a booking link)

*Trust strip under CTAs:* RedactPHI by DefaultSecured · \`FROM scratch\` pure-Go core · 2 direct Go dependencies · 0 listed CVEs, zero \`.trivyignore\` waivers · CycloneDX SBOM + keyed Cosign digest verification · NER sidecar runs \`--network none\` · Fail-closed \`hipaa-strict\` · Runs in your VPC · Zero data retention by RedactPHI · Covers the 18 HIPAA Safe Harbor identifiers · OpenAI · Anthropic · Google

---

### 2.2 The Problem
**Heading:** Two things block healthcare LLM features. We handle both in one pass.

**Blocker 1: PHI can't leave your boundary without controls.**
Patient intake notes, chart summaries, prior-auth packets and claim narratives are full of names, MRNs, dates and member IDs. Sending them to a third-party model API raises questions about BAAs, vendor review and data residency. Small teams often stall for weeks while legal and security decide.

**Blocker 2: Naive redaction and compression break the things that make LLMs useful and cheap.**
- **Blurred or deleted values** remove the exact IDs, dates and dollar amounts the model needs to reason over. The answer comes back with "[DATE]" where a date of service should be.
- **Naive prompt compressors rewrite the start of the prompt.** Provider prompt caching depends on an identical prefix. If compression changes that prefix on every call, cache hits drop and the token bill can go *up*.
- **Regex-only scrubbers** miss names in free text and mangle structured fields, and they give you no audit trail to show a reviewer.

**RedactPHI's approach:** reversible placeholders for every sensitive literal, deterministic compression applied only after the cacheable prefix, and exact restoration on the way back.

---

### 2.3 How It Works
**Heading:** One gateway, one isolated NER sidecar. Three steps. Nothing leaves your VPC unredacted.

1. **Intercept.** Point your OpenAI, Anthropic or Google SDK \`base_url\` at the RedactPHI container in your VPC. No application rewrite is needed beyond the endpoint and a gateway key.

Pull the image from the private signed registry (credentials issued under NDA / eval license):
\`\`\`bash
docker pull registry.redactphi.com/redactphi:v0.1
docker run -d --name redactphi -p 8080:8080 \
  -e OPENAI_UPSTREAM=https://api.openai.com \
  -v redactphi-vault:/var/lib/redactphi \
  registry.redactphi.com/redactphi:v0.1
# then set your SDK base_url to http://redactphi:8080/v1
\`\`\`
*(Environment variable, volume and port names are illustrative; Engineering to confirm the exact flags before publishing. Placeholder mappings are held in an ephemeral RAM-only vault, so the volume line may not apply.)*
2. **Redact + compress.** In a single pass, RedactPHI detects PHI/PII and exact literals (IDs, dates, dollar amounts, and the 18 HIPAA Safe Harbor identifier types). It replaces each with a canonical, reversible \`§P1\`-style placeholder held only in an ephemeral RAM-only vault, and compresses the remaining context *after* the cache-stable prefix. Free-text identifiers are picked up by an isolated Tier 2 NER sidecar that runs with \`--network none\` and \`--read-only\`.
3. **Restore + log.** The provider's response comes back through the gateway. Placeholders are swapped back to the exact original values, and a tamper-evident audit record is written to storage you control.

**Architecture diagram (Mermaid):**

\`\`\`mermaid
flowchart LR
    subgraph VPC["Your VPC / cloud account"]
        APP["Your app<br/>(intake, chart summary,<br/>prior-auth, claims)"]
        GW["RedactPHI container<br/>1. Detect PHI + literals<br/>2. Reversible placeholders<br/>3. KV-cache-safe compression"]
        VAULT[("Ephemeral RAM-only placeholder vault<br/>(inside your VPC)")]
        LOG[("Tamper-evident audit log<br/>(customer-controlled)")]
        APP -- "prompt with PHI" --> GW
        GW <-- "mapping" --> VAULT
        GW -- "local inference only" --> NER["Tier 2 NER sidecar<br/>(--network none, --read-only)<br/>ONNX Runtime, gliner_small-v2.1 INT8"]
        GW -- "audit event" --> LOG
        GW -- "response with exact literals restored" --> APP
    end
    GW -- "redacted + compressed prompt<br/>(placeholders only)" --> LLM["OpenAI / Anthropic / Google APIs"]
    LLM -- "response with placeholders" --> GW
\`\`\`

**ASCII fallback:**
\`\`\`
 ┌──────────────────────── YOUR VPC ────────────────────────┐
 │                                                          │
 │  Your app ──prompt+PHI──▶ RedactPHI Docker proxy           │
 │     ▲                      │  • detect PHI + literals    │
 │     │                      │  • reversible §P1 placeholders ─┼─▶ RAM-only vault (in your VPC)
 │     │                      │  • cache-safe compression   │
 │     │                      │  • audit event ─────────────┼─▶ Tamper-evident log (yours)
 │     │                      ▼                             │
 └─────┼──────────────────────┼─────────────────────────────┘
       │                      │ redacted + compressed (placeholders only)
       │                      ▼
       │              OpenAI / Anthropic / Google
       │                      │
       │   response with      │ response with placeholders
       └── exact literals ◀───┘
           restored
\`\`\`

---

### 2.4 Security & Compliance Without the 9-Month Procurement Cycle
**Heading:** Built so your security review is short. Pure-Go \`FROM scratch\` core, 0 listed CVEs, CycloneDX SBOM.

| | What it means for your team |
|---|---|
| **Self-hosted in your VPC** | The gateway, its isolated NER sidecar, the ephemeral placeholder vault and the logs run in infrastructure you control. RedactPHI operates no data plane. |
| **Zero retention by RedactPHI** | No prompts, responses, mappings or telemetry containing customer data are sent to us. |
| **No vendor in the data path** | Because we never receive PHI, there is no new third party holding patient data to add to your vendor review. *(Your obligations to your model provider, including any BAA, still apply to whatever reaches it.)* |
| **18 HIPAA Safe Harbor identifiers** | Detection covers the identifier categories in 45 CFR §164.514(b)(2), plus custom patterns for your schema (MRN formats, payer IDs, internal case numbers). |
| **Exact restoration** | Placeholders are reversed on the response path, so downstream systems get the real IDs, dates and amounts. |
| **Tamper-evident audit logs** | Hash-chained event records of what was detected and replaced, written to storage you control, for your compliance reviewer. |
| **Pure-Go core on \`FROM scratch\`** | A single static Go binary (\`CGO_ENABLED=0\`) in a \`FROM scratch\` image, with only **2 direct Go dependencies** (\`golang.org/x/text\`, \`gopkg.in/yaml.v3\`) and no OS packages or language runtime to patch. Minimal attack surface for your scanner. |
| **0 listed CVEs, zero waivers** | **0 listed CVEs** across \`govulncheck\`, \`trivy fs/image/sbom\`, \`gosec\` and \`gitleaks\`, with **zero \`.trivyignore\` waivers**. We re-scan every release and share the results with design partners. |
| **CycloneDX SBOM + keyed Cosign digest verification** | Every image ships with a CycloneDX software bill of materials, and image digests are verified with keyed Cosign, so your security team can confirm exactly what is inside and that it hasn't changed in transit. |
| **Isolated Tier 2 NER sidecar** | The model-based detector runs as a separate \`FROM scratch\` sidecar with \`--network none\` and \`--read-only\`: ONNX Runtime \`v1.32.0\` (\`gliner_small-v2.1\` INT8) and a pure-Go DeBERTa-v2 SentencePiece tokenizer (100% bit-for-bit token parity). It has no network access of its own. |
| **Audited sidecar runtime** | The sidecar's Debian 12 native runtime libraries (\`libc6\`, \`libstdc++6\`, \`libgcc-s1\`) were explicitly audited with **0 CVEs**; \`onnxruntime@1.32.0\` is inventoried in the CycloneDX SBOM as \`pkg:generic\` with **0 listed NVD CVEs**. |
| **Fail-closed \`hipaa-strict\` mode** | If the NER sidecar is unavailable, corrupt or weakened, the gateway does not pass traffic through: it returns HTTP \`503\`, writes a zero-PHI \`FAILED_CLOSED\` audit event, and zeroizes the ephemeral vault. |
| **Streaming round-trip accuracy** | **100% 1-byte SSE streaming round-trip** accuracy: placeholders split across single-byte stream chunks are restored exactly. |
| **Private distribution** | Images are delivered from a private signed registry under an NDA/evaluation license. Nothing is public; enterprise and design-partner audits can inspect the source under NDA (see FAQ Q7). |

*Language note: say "RedactPHI is designed to support HIPAA compliance programs". Never say "HIPAA certified" or "HIPAA compliant" as a product claim. HHS does not certify products.*

---

### 2.5 Design Partner Offer (30-Day Founding Alpha — CEO-locked)
*Copy rule: never put the word "free" on the site. Keep the $2,000/mo anchor front and center.*

**Heading:** Founding Design Partner — $2,000/mo *(standard $4,500/mo after)*

**Sub-line:** 30-day VPC evaluation included for 3 qualifying healthcare teams — staging deploy within 7 days, direct engineering access, and a Day 31 choice to lock $2,000/mo for 12 months or walk away.

Included:
- **30-day self-hosted VPC evaluation** (up to **2 production services** in **1 VPC deployment**)
- Private signed Docker registry access under NDA / evaluation license, with CycloneDX SBOM and Cosign digest verification
- Custom PHI/PII rule tuning for your clinical schema
- Tamper-evident, zero-PHI NDJSON audit logs (latency and token-savings proof pulled directly from your logs — zero phone-home telemetry)
- Direct engineering support during the 30-day evaluation, plus a joint architecture and data-flow review under NDA

**What qualifying teams commit to:**
- **Staging deploy within 7 days** (`docker compose up` in your VPC, routing real staging or production traffic)
- One **20-minute weekly feedback call** during the 30-day evaluation
- Permission to publish an **anonymized case study** (latency, recall, and token-savings metrics from zero-PHI logs) once the gateway hits the agreed bar

**Day 31 fork:** Lock the **$2,000/mo founding rate for 12 months** (standard Growth pricing is $4,500/mo after the lock period), or walk away cleanly.

**Pricing after the program**
| Tier | Price | Includes |
|---|---|---|
| Growth / Production | $4,500/mo | Up to 5 services, HIPAA/PII packs, SIEM/S3 audit export, priority support |
| Enterprise / Regulated Scale | $6,500+/mo | Unlimited services, custom compliance policies, dedicated VPC support, source inspection under NDA |
| Agency / MSP Multi-Tenant | $3,500/mo base + $750 per client VPC | Built for healthcare AI dev shops deploying across client environments |

*Tone note: present pricing as infrastructure pricing. Don't discount in public copy or apologize for the price; ROI framing is in §5, objection #6.*

**ROI angle:** Compliance is the reason to buy. Token savings are the bonus. Measure your own before/after input tokens and cache-hit rate during the pilot.

**Benchmark / ROI proof (measured on our eval harness):**
| Metric | Measured result |
|---|---|
| Net token savings | **+37.8% blended** · **+13.9%** on healthcare prose · **+46.4%** on agentic JSON |
| KV-cache prefix stability | **100%** (the cacheable prompt prefix stays byte-identical) |
| Tier 2 NER sidecar latency | **37.8 ms p50 / 61.3 ms p95** on healthcare prose (live Go + ONNX build) · **43.1 ms p50 / 63.5 ms p95** on fintech prose |
| NER sidecar memory | **586 MB peak RSS** |
| SSE streaming round-trip | **100%** accuracy on 1-byte stream chunks |
| Detection recall | **98.37% live hybrid recall** (**100% Tier 1**, **100% ICD-10/CPT**) on our 275-prompt healthcare/fintech/agentic eval corpus (live Go + ONNX build) |

*Token savings vary by workload; results on your traffic may differ. End-to-end added latency is measured against your own workload on synthetic PHI during the pilot.*

**CTA:** [Apply for a 30-Day Founding Alpha]. Capped at 3 healthcare teams; we review applications within 2 business days.

---

### 2.6 Short Technical FAQ
**Q1. Do we have to change our application code?**
Usually only the SDK \`base_url\` (or equivalent endpoint setting) and the gateway credential. The gateway speaks the provider APIs' request and response formats for OpenAI, Anthropic and Google. [Confirm exact endpoint compatibility list with engineering before publishing.]

**Q2. Where are the placeholder mappings stored, and who can read them?**
In an ephemeral RAM-only vault inside your VPC. Mappings never leave your environment, and RedactPHI has no access to them. In \`hipaa-strict\` mode, the vault is zeroized if the NER sidecar is unavailable, corrupt or weakened.

**Q3. How does compression avoid breaking prompt caching?**
Provider prompt caches match on an identical prefix. RedactPHI leaves the stable prefix (system prompt, tool definitions, fixed instructions) untouched and compresses only the variable context after it, deterministically, so repeated prefixes stay byte-identical. On our eval harness, the cacheable prefix stayed byte-identical: **100% KV-cache prefix stability**.

**Q4. What happens if detection misses an identifier?**
No detector catches everything. RedactPHI combines pattern, dictionary and model-based detection, supports custom rules for your schema, and logs every detection decision so you can audit and tune. On our live Go + ONNX build, the hybrid detector reached **98.37% recall** (**100% Tier 1**, **100% ICD-10/CPT**) across a **275-prompt healthcare/fintech/agentic eval corpus**. Treat the gateway as one control in your compliance program, not a replacement for it.

**Q5. How much latency does the proxy add?**
The live Go + ONNX Tier 2 NER sidecar measured **37.8 ms p50 / 61.3 ms p95** on healthcare prose (**43.1 ms p50 / 63.5 ms p95** on fintech prose), with **586 MB peak RSS**. We benchmark end-to-end latency against your workload in staging during Week 1 of your 30-day VPC evaluation.

**Q6. Can our security team review it before production?**
Yes. Design partners get the deployment guide, architecture and data-flow documentation, the audit-log format, and a synthetic-PHI test harness to run inside their own environment. A security questionnaire pack is available on request. We provide the CycloneDX SBOM, keyed Cosign digest verification, the \`govulncheck\` / \`trivy\` / \`gosec\` / \`gitleaks\` scan results for the release (0 listed CVEs, zero \`.trivyignore\` waivers), and the \`FROM scratch\` image manifest.

**Q7. The code isn't public. How do we know what's in the image?**
The image is delivered from a private signed registry with a CycloneDX SBOM and keyed Cosign digest verification, so you can verify every component and scan it yourself. Design partners and enterprise customers can also do a guided architecture review and source inspection under NDA.

**Q8. We already have a BAA with Azure OpenAI or AWS Bedrock. Why add a gateway?**
A BAA is a legal agreement about how the cloud vendor handles data it receives. It doesn't stop PHI from being copied into prompts, application logs, third-party observability or eval tools, and it only covers that vendor's models. RedactPHI works at the prompt level, inside your VPC, in front of OpenAI, Anthropic and Google, and records each redaction decision in a tamper-evident log. It complements a BAA; it doesn't replace one.

**Q9. Will the proxy break streaming or tool calls?**
The streaming path restored placeholders with **100% accuracy on 1-byte SSE chunks**, so placeholders split across stream events come back exactly. We verify streaming and tool-call flows against your workload in staging during Week 1 of the 30-day VPC evaluation. Live NER sidecar latency: **37.8 ms p50 / 61.3 ms p95** on healthcare prose.

---

### 2.7 Request Demo / Design Partner Form
| Field | Type | Required |
|---|---|---|
| Work email | email | Yes |
| Name | text | Yes |
| Company | text | Yes |
| Role | select: CTO / VP Eng · Head of Engineering · Engineering Lead · Founder / Managing Partner (agency) · Security / Compliance · Other | Yes |
| Company type | select: Healthtech product team · Healthcare AI dev shop / agency · Other | Yes |
| Team size | select: 1–5 · 6–20 · 21–50 · 51–200 · 200+ | No |
| Which LLM workflows touch PHI today? | multi-select: Patient intake · Chart summarization · Prior authorization · Claims / billing · Patient support · Other | No |
| Model providers in use | multi-select: OpenAI · Anthropic · Google · Self-hosted · Other | No |
| Cloud / deployment | select: AWS · GCP · Azure · Other / on-prem | No |
| Can your team deploy to staging within 7 days? | select: Yes, ready this week · Yes, within 7 days · Evaluating for next month | Yes |
| What workflow would you deploy first? | textarea | No |
| Bot protection | Cloudflare Turnstile widget (invisible / managed challenge) | Yes |
| Consent line | "We'll only use this to reply about RedactPHI by DefaultSecured. Please do not include patient data or PHI in this form." | — |

**Submit button:** Apply for a 30-Day Founding Alpha
**Form backend:** Cloudflare Pages Function / Worker verifying the Turnstile token server-side and forwarding to `security@redactphi.com`. Pure static front end, zero third-party tracking pixels, zero PHI accepted on the marketing surface.
**Footer:** © 2026 DefaultSecured. RedactPHI is a product of DefaultSecured. · Privacy · Security overview · Company: https://defaultsecured.com · security@redactphi.com. No personal names.
**Product attribution line (above footer):** RedactPHI by DefaultSecured: self-hosted PHI redaction for LLM apps.

---

## 3. Week 1 Outbound Execution Plan & Assets

### 3.1 Exact ICP Search Filters

**Segment A: Small healthtech product teams**
- **Company headcount:** 5–50 (allow 2–4 for funded seed teams with an engineering lead)
- **Industry:** Hospital & Health Care · Health, Wellness & Fitness (filter by keywords) · Computer Software (keyword-filtered)
- **Company keywords (any):** "HIPAA", "EHR", "EMR", "FHIR", "patient intake", "prior authorization", "clinical documentation", "medical billing", "revenue cycle", "care coordination", "telehealth", "patient engagement", "ambient", "clinical AI"
- **Tech / AI signals (any):** job posts mentioning "LLM", "OpenAI", "Anthropic", "GPT", "RAG", "AI engineer"; website mentions of "AI-powered" + clinical workflow; recently launched AI feature
- **Titles (any):** CTO · Co-founder & CTO · VP Engineering · Head of Engineering · Director of Engineering · Founding Engineer · Head of AI / ML · Chief Architect
- **Geography:** United States first (HIPAA). Canada/UK later.

**Segment B: Healthcare AI dev shops / agencies**
- **Company headcount:** 5–50
- **Industry:** IT Services and IT Consulting · Software Development · Computer Software
- **Keywords (any):** "healthcare software development", "HIPAA compliant app development", "healthtech development", "EHR integration", "FHIR development", "digital health agency", "healthcare AI development"
- **Signals:** case studies mentioning AI/LLM in healthcare; Clutch/GoodFirms healthcare listings; "AI development services" page
- **Titles (any):** Managing Partner · Founder / Co-founder · CEO · Technical Director · CTO · VP Delivery · Head of Engineering

**Exclusion filters (Week 1)**
- Hospitals, health systems, hospital networks, academic medical centers, payers/insurers, and any company **>200 employees**
- Staffing firms, recruiters, marketing-only agencies
- Companies with no engineering presence (no technical titles found)
- Government agencies
- Existing customers or anyone who opted out

**Target volume for Week 1:** build a list of ~200 verified contacts (about 120 Segment A, 80 Segment B). Verify emails (bounce rate target <3%). Send to ~100–150 in Week 1 within the warmup caps in 3.4. Aim for 5–8 demo calls and 1–2 design partner applications.

---

### 3.2 Cold Email Sequence: Variant A (Small Healthtech CTO / Head of Engineering)
Plain text. No links in touch 1 except the signature domain if needed. No images, no tracking pixels. Sender: a company persona mailbox on a dedicated outbound domain, e.g. \`engineering@getredactphi.com\` or \`engineering@redactphihq.com\` (never \`redactphi.com\` or \`defaultsecured.com\`), signed "RedactPHI Engineering · DefaultSecured".

**Touch 1 (Day 1)**
Subject: PHI before it reaches the model API

Hi {{first_name}},

Quick question for {{company}}: when your LLM features (intake, chart summaries, prior auth) call OpenAI, Anthropic or Google, how are you keeping PHI out of those requests today?

We built RedactPHI (by DefaultSecured), a Docker proxy that runs inside your own VPC, in front of those APIs. In one pass it replaces PHI and exact literals (MRNs, dates, dollar amounts, the 18 HIPAA Safe Harbor identifier types) with reversible placeholders, compresses the remaining context without changing the cacheable prompt prefix, and restores the exact original values in the response. Nothing touches our servers. It ships as a pure-Go core on a FROM scratch image with a CycloneDX SBOM, keyed Cosign digest verification and 0 listed CVEs (zero .trivyignore waivers), so it tends to clear security review as infrastructure rather than another SaaS vendor.

We're opening our 30-Day Founding Alpha to 3 qualifying healthcare AI teams: a 30-day VPC evaluation included, staging deploy within 7 days, custom PHI rule tuning, and direct engineering support, with a Day 31 choice to lock our $2,000/mo founding rate for 12 months (standard $4,500/mo) or walk away.

Worth a 15-minute look? I can run it live in Docker against a synthetic patient record.

RedactPHI Engineering · DefaultSecured

**Touch 2 (Day 4)**
Subject: re: PHI before it reaches the model API

Hi {{first_name}},

One technical detail that usually matters to engineering leads: many prompt compressors rewrite the beginning of the prompt, and provider prompt caching only hits when that prefix is byte-identical. Compression can end up lowering cache hits and raising the bill.

RedactPHI leaves the stable prefix alone and compresses only the variable context after it (100% KV-cache prefix stability on our eval harness), for +37.8% blended net token savings (+46.4% on agentic JSON). It also keeps exact values like IDs and dates recoverable, so the model output comes back with the real values instead of blanks.

On the operational side, it is a FROM scratch pure-Go core plus an ONNX NER sidecar locked down with --network none; its live Go + ONNX NER pass measured 37.8 ms p50 / 61.3 ms p95 on healthcare prose (98.37% live hybrid recall, 100% Tier 1 and ICD-10/CPT). The sidecar is fail-closed: if it is unavailable, the gateway returns HTTP 503 rather than letting traffic through. I'll send the CycloneDX SBOM and scan results under NDA if your security team wants them.

If useful, I'll send a short write-up of how the placeholder vault and audit log work, or do the 15-minute Docker run on synthetic PHI.

RedactPHI Engineering · DefaultSecured

**Touch 3 (Day 9)**
Subject: closing the loop

Hi {{first_name}},

I'll stop here so I don't clutter your inbox. If sending PHI to LLM APIs is on {{company}}'s roadmap or security backlog this quarter, reply "demo" and I'll set up a 15-minute run in your environment or ours, on synthetic data only.

If someone else owns this, I'd appreciate a pointer.

RedactPHI Engineering · DefaultSecured

---

### 3.3 Cold Email Sequence: Variant B (Healthcare AI Dev Shop / Agency: Managing Partner or Technical Director)

**Touch 1 (Day 1)**
Subject: HIPAA review slowing client AI launches?

Hi {{first_name}},

When {{company}} builds LLM features for healthcare clients (intake, chart summarization, prior auth, billing), how often does the client's HIPAA/PHI review hold up launch?

RedactPHI, by DefaultSecured, is a self-hosted Docker proxy that sits in the client's VPC, in front of OpenAI, Anthropic and Google. It swaps PHI and exact literals for reversible placeholders, compresses context without breaking prompt-cache prefixes, and restores the exact values on the way back. Because it runs in the client's environment and no data reaches us, it gives your team a clear, reviewable answer to "where does the PHI go?"

We're opening our 30-Day Founding Alpha to 3 qualifying healthcare AI teams (30-day VPC evaluation included, Day 31 option to lock $2,000/mo for 12 months vs. $4,500/mo standard). One deployment pattern can be reused across client projects, and our Agency / MSP tier ($3,500/mo base + $750 per client VPC) is built for exactly that.

Open to a 15-minute Docker demo on a synthetic patient record?

RedactPHI Engineering · DefaultSecured

**Touch 2 (Day 4)**
Subject: re: HIPAA review slowing client AI launches?

Hi {{first_name}},

Following up with the agency angle. Teams that deliver healthcare AI often rebuild the same PHI-handling layer for each client: redaction, audit logging, and rules for each client's schema.

RedactPHI is meant to be that reusable layer. It ships as a FROM scratch pure-Go container with an isolated --network none NER sidecar (CycloneDX SBOM and keyed Cosign digest verification, which the client's security team can scan), supports custom redaction rules per client schema, and writes tamper-evident audit logs to storage the client controls. Your team delivers faster, and the client keeps the data.

We're also open to a referral or delivery partnership for agencies that want to offer it to clients. Happy to share how that could work.

RedactPHI Engineering · DefaultSecured

**Touch 3 (Day 9)**
Subject: last note on client PHI reviews

Hi {{first_name}},

Last note from me. If a current or upcoming healthcare client project is stuck on PHI-to-LLM questions, reply "demo" and I'll walk your technical lead through a 15-minute run on synthetic data.

If this sits with someone else at {{company}}, a pointer would help.

RedactPHI Engineering · DefaultSecured

**Reply handling:** reply within 1 business day from the same mailbox. Offer two demo slots. Use synthetic data only. Never ask prospects to send real PHI. Send the NDA and eval license before sharing registry access. Once a prospect has replied positively or booked a demo, follow the Sales & Demo Playbook (§6), including the pricing anchors in §4.3 and the battlecard in §5. If trust in the team behind the company comes up on a demo, the founder may share his personal LinkedIn privately 1-on-1 (see §6.4).

---

### 3.4 Stealth Email Infrastructure, DNS & Warmup Checklist

**Monthly line items (prices checked Dec 19, 2026 on vendor pricing pages unless noted)**
| Item | Vendor / plan | Monthly cost |
|---|---|---|
| Owned domains: \`defaultsecured.com\`, \`redactphi.com\`, \`defaultcybersecured.com\` | Already registered (Namecheap, through Dec 20, 2027); not a new monthly cost | $0 new |
| 2 outreach domains (not yet purchased): getredactphi.com + redactphihq.com | Porkbun (.com from $11.81/yr) | ~$2.00 |
| Mailboxes: 3 total (1 corporate inbox on defaultsecured.com, also receiving \`security@redactphi.com\` via alias/secondary domain + 1 sender on each outreach domain). Add a 4th later if needed. | Google Workspace Business Starter, $8.40/user flexible monthly | $25.20 |
| Sending + warmup platform | Instantly Outreach Growth, $47/mo (unlimited email accounts, unlimited warmup) | $47.00 |
| Lead data | Apollo Free ($0) for Week 1. Upgrade to Basic only if credits run out (Basic is $49/seat/mo billed annually; monthly billing costs more) | $0–$59 |
| Landing pages (defaultsecured.com + redactphi.com) + form + redirects | Cloudflare Pages / Cloudflare DNS + Redirect Rules (free) + booking link (free tier) | $0 |
| LinkedIn company page (DefaultSecured) | Free | $0 |
| Demo / benchmark API credits + private registry | Budget allowance | ~$20–$30 |
| **Total (Apollo Free)** | | **~$95–$105/mo** |
| **Total (if Apollo Basic is needed)** | | **~$145–$165/mo** |

Note: Instantly lists its lead database under a separate "Credits" plan. Apollo Free covers a ~200-contact Week 1 list, so start there. Nothing in this checklist has been purchased or configured yet.

**Domain roles (who sends what)**
| Domain | Role | Cold email? |
|---|---|---|
| \`defaultsecured.com\` | Corporate/umbrella site + corporate email (e.g. \`hello@\`, \`billing@\`) | **No** |
| \`redactphi.com\` | Product site + inbound \`security@redactphi.com\` + replies, demos, design-partner onboarding | **No. Do not burn the primary product domain on cold blasts.** |
| \`defaultcybersecured.com\` | Defensive: 301 redirect to \`https://defaultsecured.com\`; locked so nobody can spoof it | **No** (never sends or receives) |
| \`getredactphi.com\` | Dedicated cold-outbound sending domain #1; web root 301 → \`https://redactphi.com\` | **Yes** (Variant A/B sequences) |
| \`redactphihq.com\` | Dedicated cold-outbound sending domain #2; web root 301 → \`https://redactphi.com\` | **Yes** (Variant A/B sequences) |

**Stealth setup checklist**
- [ ] Confirm WHOIS/domain privacy **on** for \`defaultsecured.com\`, \`redactphi.com\` and \`defaultcybersecured.com\` (Namecheap) and register the 2 outreach domains with privacy on. No personal name in registrant data.
- [ ] Workspace account created with the DefaultSecured company identity. Recovery email and phone must not expose the founder publicly. Admin contact details stay private.
- [ ] Add \`redactphi.com\` as a secondary domain in the same Workspace so \`security@redactphi.com\` is received without a second paid seat.
- [ ] Sender display name on outreach mailboxes: "RedactPHI Engineering · DefaultSecured" (or a company role alias). Never a personal name.
- [ ] Landing pages, email signatures and LinkedIn: company only ("RedactPHI by DefaultSecured"). No personal profile links. (Exception: after a qualified prospect engages, the founder may share his personal LinkedIn privately 1-on-1 on a demo; never in public posts, cold emails or the website. See §6.4.)
- [ ] Separate browser profile for company accounts, so personal sessions don't cross over.
- [ ] Outreach domains **301-redirect** to \`https://redactphi.com\`, so anyone who checks the domain lands on the real product site.
- [ ] Physical mailing address in the email footer (CAN-SPAM), e.g. a virtual mailbox or registered-agent address, plus a working opt-out line: "Reply 'no' and I won't email again."
- [ ] Code stays in a private registry. Never link a public repo.

**DNS records by domain**

*1. \`defaultsecured.com\` (corporate/umbrella email + site)*
| Record | Host | Value |
|---|---|---|
| A / CNAME | @ / www | Corporate site on Cloudflare Pages (later); until then a simple "DefaultSecured · RedactPHI by DefaultSecured → redactphi.com" page |
| MX | @ | \`smtp.google.com\` (priority 1) |
| SPF | @ TXT | \`v=spf1 include:_spf.google.com -all\` |
| DKIM | \`google._domainkey\` TXT | Generated in Google Admin → Apps → Gmail → Authenticate email. 2048-bit key. Turn authentication **on** after publishing. |
| DMARC | \`_dmarc\` TXT | \`v=DMARC1; p=quarantine; rua=mailto:dmarc@defaultsecured.com; fo=1\`. Move to \`p=reject\` after 2–4 clean weeks of reports. |
| Tracking | — | None. Corporate domain never sends campaigns. |

*2. \`redactphi.com\` (product site + inbound \`security@redactphi.com\`; no cold sending)*
| Record | Host | Value |
|---|---|---|
| A / CNAME | @ / www | Product landing page (§2) on Cloudflare Pages |
| MX | @ | \`smtp.google.com\` (priority 1), so \`security@redactphi.com\` receives replies |
| SPF | @ TXT | \`v=spf1 include:_spf.google.com -all\` |
| DKIM | \`google._domainkey\` TXT | Generated in Google Admin for \`redactphi.com\`, 2048-bit, authentication on |
| DMARC | \`_dmarc\` TXT | \`v=DMARC1; p=quarantine; rua=mailto:dmarc@defaultsecured.com; fo=1\`. Move to \`p=reject\` once reports are clean. |
| Tracking | — | None |
| Registry (later) | \`registry\` | Private signed registry endpoint for \`docker pull registry.redactphi.com/redactphi:v0.1\` (Engineering to confirm host) |

*3. \`defaultcybersecured.com\` (defensive redirect + anti-spoof)*
| Record | Host | Value |
|---|---|---|
| Redirect | @ / www | **301 permanent** to \`https://defaultsecured.com\` (Cloudflare Redirect Rule / Bulk Redirect, or registrar URL forward with 301) |
| MX | @ | None. Do not add MX. Optionally publish a null MX \`0 .\` to signal it accepts no mail. |
| SPF | @ TXT | \`v=spf1 -all\` |
| DMARC | \`_dmarc\` TXT | \`v=DMARC1; p=reject; rua=mailto:dmarc@defaultsecured.com;\` |
| DKIM | \`*._domainkey\` TXT | \`v=DKIM1; p=\` (optional wildcard empty key = revoked; nobody can sign as this domain) |

*4. \`getredactphi.com\` and \`redactphihq.com\` (dedicated cold-outbound sending; not yet purchased)*
| Record | Host | Value |
|---|---|---|
| MX | @ | \`smtp.google.com\` (priority 1), so replies and opt-outs are received |
| SPF | @ TXT | \`v=spf1 include:_spf.google.com ~all\` |
| DKIM | \`google._domainkey\` TXT | Generated in Google Admin for each domain, 2048-bit, authentication on |
| DMARC | \`_dmarc\` TXT | Start: \`v=DMARC1; p=none; rua=mailto:dmarc@defaultsecured.com; fo=1\`. Move to \`p=quarantine\` after 2–4 clean weeks. |
| Custom tracking domain | optional | **Off** in Week 1 (plain text, no open/click tracking). If ever enabled, use a custom tracking subdomain on the same sending domain, never a shared tracker domain. |
| Redirect | @ / www | 301 to \`https://redactphi.com\` |

Also: add each sending domain (and the two primary domains) to Google Postmaster Tools (free) to watch spam rate and domain reputation. After publishing, check every domain with a DMARC/SPF lookup before warmup starts.

**14-day warmup schedule (per outreach mailbox on getredactphi.com / redactphihq.com, via Instantly warmup; keep warmup running after launch)**
| Day | Warmup emails/day | Cold emails/day |
|---|---|---|
| 1–3 | 5 → 10 | 0 |
| 4–7 | 10 → 20 | 0 |
| 8–10 | 20 → 30 | 0 |
| 11–14 | 30 → 40 | 0 |
| 15+ (launch) | keep 15–20/day | start 5/day per mailbox, +5 every 2–3 days |

The corporate/primary mailboxes (\`defaultsecured.com\`, \`security@redactphi.com\`) do not run cold warmup; send a few normal 1-to-1 emails from them so they build a clean history.

**Daily volume caps**
- Max **25–30 cold emails per mailbox per day**, including follow-ups. With 2 outreach mailboxes that is ~50–60/day.
- Never send cold email from \`redactphi.com\` or \`defaultsecured.com\`. Keep them for inbound, replies, demos and the website.
- Plain text only. No attachments, no link shorteners, at most 1 link (ideally none in touch 1). If a link is needed, use \`redactphi.com\` only in later touches or replies.
- Send Tue–Thu, 8–11 AM recipient local time. Space sends out randomly, with at least a few minutes between them.
- Pause a mailbox if bounce rate >3% or spam complaints appear. Remove hard bounces immediately.
- Verify every address before upload.

**Realistic timeline:** if the outreach domains and mailboxes are set up on Day 0, warmup runs ~14 days, so the first cold sends go out around early January 2027. During warmup, finish both landing pages, the list of ~200 contacts, the demo script and the DefaultSecured LinkedIn page.

---

### 3.5 Stealth Company LinkedIn Page Profile (DefaultSecured)
Ready to paste. Company page only: no founder name, photo, personal profile, employee tags or employer tie anywhere on the page or in its admins' public activity.

| Field | Value |
|---|---|
| **Page name** | DefaultSecured |
| **LinkedIn public URL** | linkedin.com/company/defaultsecured (claim the closest available variant if taken) |
| **Tagline** (≤120 chars) | Self-hosted privacy gateways for regulated AI. RedactPHI keeps PHI inside your VPC before prompts reach LLM APIs. |
| **Website** | https://defaultsecured.com |
| **Industry** | Computer and Network Security (alternative: Software Development) |
| **Company size** | 2–10 employees |
| **Type** | Privately held |
| **Location** | Leave blank, or list only a registered-agent / virtual-office city if one is chosen. Never a personal address. |
| **Logo / cover** | Company wordmark only. No faces, no personal photos. |

**Overview / About:**
> DefaultSecured builds self-hosted security infrastructure for teams that send sensitive data to large language models.
>
> Our first product, RedactPHI (https://redactphi.com), is a Docker proxy that runs inside your own VPC, in front of OpenAI, Anthropic and Google. It replaces PHI and exact literals (including the 18 HIPAA Safe Harbor identifier types) with reversible placeholders, compresses the remaining context without changing the cacheable prompt prefix, and restores the exact original values in the response. The placeholder mappings stay in an ephemeral RAM-only vault inside your VPC, the tamper-evident audit logs stay on storage you control, and no customer data reaches DefaultSecured.
>
> RedactPHI ships as a pure-Go core (\`CGO_ENABLED=0\`) in a \`FROM scratch\` image with only 2 direct Go dependencies, plus an isolated Tier 2 NER sidecar that runs with \`--network none\` and \`--read-only\`. It carries a CycloneDX SBOM, keyed Cosign digest verification, and 0 listed CVEs across \`govulncheck\`, \`trivy\`, \`gosec\` and \`gitleaks\`, with zero \`.trivyignore\` waivers. In \`hipaa-strict\` mode it fails closed (HTTP 503) if the sidecar is unavailable.
>
> RedactPHI is designed to support HIPAA compliance programs. It is one control in your program, not a replacement for it.
>
> We are onboarding a small group of founding design partners from healthcare AI teams and healthcare AI development shops. Contact: security@redactphi.com

**Featured / Products:**
- **Product name:** RedactPHI
- **Product category:** Data Security Software · API Management (closest available)
- **Product page link / website:** https://redactphi.com
- **Product description:** Self-hosted VPC proxy for PHI redaction and cache-safe prompt compression in front of OpenAI, Anthropic and Google APIs. By DefaultSecured.

**Specialties:** PHI redaction · PII redaction · LLM security · AI data privacy · Self-hosted AI gateway · VPC deployment · HIPAA Safe Harbor de-identification · Prompt compression · KV-cache-safe compression · Tamper-evident audit logs · SBOM · Software supply chain security

**Page rules:** post only as the page (never "as" an individual); do not invite personal connections to follow from the founder's account; do not list employees; reply to comments as "DefaultSecured".

---

### 3.6 First 3 Stealth Company LinkedIn Posts
Posted from the **DefaultSecured** company page (profile in §3.5), speaking about **RedactPHI by DefaultSecured**. No personal attribution, no employee tags, no founder resharing from a personal profile. Technical tone. Use only the verified, production-merged PR #7 figures, quoted exactly with measured scope.

**Post 1: Why naive prompt compression can raise your LLM bill**
> Prompt caching is one of the cheapest wins in production LLM apps. Providers reuse computation when the *prefix* of your prompt is byte-identical to a recent request.
>
> Now add a generic prompt compressor. Many compressors rewrite or reorder text across the whole prompt, including that stable prefix. The prefix changes on every call, cache hits fall, and you can pay more per request even though you sent fewer tokens.
>
> The pattern we use in RedactPHI by DefaultSecured:
> 1. Keep the stable prefix (system prompt, tool definitions, fixed instructions) untouched.
> 2. Compress only the variable context that comes after it.
> 3. Do it deterministically, so the same input always produces the same output.
>
> On our eval harness, RedactPHI kept the cacheable prefix byte-identical: 100% KV-cache prefix stability. It delivered +37.8% blended net token savings (+13.9% on healthcare prose, +46.4% on agentic JSON).
>
> If you're compressing prompts in production, check your cache-hit metrics before and after. The token count alone won't tell you.
>
> #LLMOps #PromptCaching #AIInfrastructure

**Post 2: Redacting PHI for LLMs without losing the values the model needs**
> Healthcare teams building LLM features hit the same wall: the chart note is full of PHI, and the model still needs the dates, IDs and amounts to reason correctly.
>
> Deleting or blurring those values protects privacy but breaks the task. "Follow up on [DATE] for $[AMOUNT]" is not something a billing workflow can act on.
>
> Reversible placeholders solve both sides:
> • Detect PHI and exact literals, including the 18 HIPAA Safe Harbor identifier types.
> • Replace each with a canonical, reversible §P1 placeholder.
> • Keep the mapping in an ephemeral RAM-only vault inside the customer's own VPC.
> • Send only placeholders to the model API.
> • Restore the exact original values in the response before it reaches the application.
>
> On our live Go + ONNX build, the hybrid detector reached 98.37% recall (100% Tier 1, 100% ICD-10/CPT) across a 275-prompt healthcare/fintech/agentic eval corpus. Streaming responses restored placeholders with 100% accuracy on 1-byte SSE chunks.
>
> RedactPHI by DefaultSecured runs in the customer's VPC as a FROM scratch pure-Go core with an isolated --network none NER sidecar, shipped with a CycloneDX SBOM and keyed Cosign digest verification.
>
> #HIPAA #HealthTech #AIPrivacy

**Post 3: What a security review of a self-hosted LLM privacy proxy should check**
> If your team is evaluating any proxy that sits between your app and an LLM API, these are the questions worth asking. They apply to us too.
>
> 1. Where does the data go? Does any prompt, response or mapping leave your environment for the vendor?
> 2. Where are the redaction mappings stored, and who holds the keys?
> 3. Is redaction reversible, and is restoration exact?
> 4. Does the proxy change prompt prefixes in a way that affects provider caching?
> 5. Is there an audit trail, and can it be tampered with without detection? (Hash-chained logs help here.)
> 6. Can you run it on synthetic data and measure latency and detection accuracy yourself before production?
> 7. What is the image's attack surface? Is it a minimal base image, and does it ship an SBOM you can verify and scan?
>
> RedactPHI by DefaultSecured is a Docker proxy that runs in your VPC. It is designed so the answer to #1 is "nowhere outside your environment."
>
> On #7, our v0.1 answers:
> • Pure-Go core (CGO_ENABLED=0) in a FROM scratch image, with only 2 direct Go dependencies
> • 0 listed CVEs across govulncheck, trivy fs/image/sbom, gosec and gitleaks, with zero .trivyignore waivers
> • CycloneDX SBOM with every image, plus keyed Cosign digest verification
> • Tier 2 NER sidecar runs with --network none and --read-only; its Debian 12 native runtime libraries were audited with 0 CVEs
> • Fail-closed hipaa-strict mode: HTTP 503, a zero-PHI FAILED_CLOSED audit event, and the ephemeral vault zeroized if the sidecar is unavailable, corrupt or weakened
>
> Live Go + ONNX NER sidecar latency: 37.8 ms p50 / 61.3 ms p95 on healthcare prose, at 586 MB peak RSS.
>
> We're opening our Founding Design Partner program to a small group of healthcare AI teams. Details on our site.
>
> #SecurityEngineering #HealthcareAI #LLMSecurity

**Suggested cadence:** 2 posts/week, starting once the company page is live. Post 1 in Week 1, Post 2 in Week 1 or 2, Post 3 in Week 2.

---

## 4. Pricing Ladder & Price-Testing Strategy

### 4.1 Pricing ladder (enterprise-anchored)
The earlier entry price was rejected as too cheap: security buyers read a very low monthly price on a security tool as a toy, and the product is worth thousands per month. The ladder below is the new anchor. Compliance is what gets budget approved; token savings and avoided engineering time are the ROI justification.

| Tier | Price | Scope & includes | Who it's for |
|---|---|---|---|
| **Founding Design Partner** (3 healthcare teams max) | **$2,000/mo** *(standard $4,500/mo after)* · **30-day VPC evaluation included**, Day 31 choice to lock **$2,000/mo for 12 months** or walk away | Up to 2 production services / 1 VPC deployment · staging deploy within 7 days · private Docker registry access under NDA/eval license + CycloneDX SBOM · custom PHI/PII rule tuning · zero-PHI NDJSON tamper-evident audit logs · direct engineering support | First 3 qualifying healthcare AI teams deploying in staging within 7 days for structured feedback + anonymized case study |
| **Growth / Production** | **$4,500/mo** | Up to 5 services · HIPAA/PII packs · SIEM/S3 audit export · priority support | Healthtech teams running several LLM features in production |
| **Enterprise / Regulated Scale** | **$6,500+/mo** | Unlimited services · custom compliance policies · dedicated VPC support · source inspection under NDA | Larger regulated teams, multi-VPC / multi-environment deployments |
| **Agency / MSP Multi-Tenant** | **$3,500/mo base + $750 per client VPC** | Reusable deployment pattern across client environments · per-client custom rules · audit logs in each client's storage | Healthcare AI dev shops and agencies deploying for several clients |

**Pricing presentation rules**
- Always quote the **standard price first** ($4,500/mo Growth), then present the founding rate ($2,000/mo, locked 12 months) as the design-partner exchange for feedback and a reference. The discount is earned, not a sign the product is cheap.
- Never discount below the tested founding rate to close a deal. If price is the blocker, trade scope (e.g., one service instead of two) or add value (extra rule tuning, a joint security review), rather than cutting price.
- Never use the word "free" on public surfaces. Frame the initial 30 days as a **30-day VPC evaluation included** inside the **$2,000/mo Founding Design Partner** program (capped at 3 teams), using the **7-day staging deploy requirement** to filter out tire-kickers.
- Annual prepay can be offered as a lever later (e.g., 12 months upfront at the locked founding rate), but only after the monthly price is validated.

### 4.2 What design partners trade for the founding rate
- Staging deploy within 7 days + weekly 20-minute feedback session during the 30-day evaluation
- Permission for a reference call or anonymized case study after the pilot (only if they're satisfied)
- Agreement to share before/after token and cache-hit metrics (no PHI) so we can publish real numbers

### 4.3 Price-testing strategy (first 10–15 qualified demo calls)
Goal: find the true ceiling, i.e., the highest founding and standard price where qualified buyers still move forward without heavy pushback.

**Setup**
- Qualify before quoting: confirms PHI-to-LLM pain, can run Docker in their cloud, has budget authority or direct access to it, timeline within the quarter.
- On every call, anchor on the **standard** price, then the founding price. Ask for a reaction before explaining.
- Record after each call: price quoted (standard + founding), reaction, outcome.

**Reaction scale (log one per call)**
| Code | Meaning |
|---|---|
| A: Accept | Agrees or asks about contract/procurement; no price pushback |
| F: Flinch | Visible pause, "that's more than I expected," asks for comparison, but keeps talking |
| P: Pushback | Says it's too expensive, asks for a discount, compares to cheap tools |
| N: No | Price ends the conversation, or budget clearly below the quote |

**Schedule**
| Calls | Anchor quoted | Decision rule after the block |
|---|---|---|
| 1–5 | Standard **$4,500/mo**, founding **$2,000/mo** (range up to $2,500/mo on calls where pain and budget are clearly high) | Count A reactions to the founding price. |
| 6–10 | If **>40%** of calls 1–5 accepted without flinching (i.e., 3+ of 5 rated A): test founding **$3,000/mo** and standard **$6,000/mo**. Otherwise keep $2,000 / $4,500 and test the pitch, not the price. | Compare acceptance and flinch rates to block 1. |
| 11–15 | Hold the higher price if it held acceptance; if acceptance collapsed, step back to the block-1 price and test $2,500/mo founding. For agencies, test the **$3,500 base + $750/client VPC** tier against a flat price. | Set the ladder for the next quarter. |

**Flinch-point log (one row per call)**
| Call # | Date | Segment (A/B) | Company size | Providers in use | BAA with Azure/Bedrock? | Standard quoted | Founding quoted | Reaction (A/F/P/N) | Main objection | Next step | Outcome |
|---|---|---|---|---|---|---|---|---|---|---|---|

**ROI framing to use whenever price comes up**
- **Vs. headcount:** one senior engineer maintaining an in-house redaction layer costs **$15k+/mo** fully loaded. $2,000–$4,500/mo is a fraction of that, with no maintenance burden on the team.
- **Vs. breach risk:** one HIPAA incident (investigation, notification, remediation, lost deals) dwarfs a year of license cost.
- **Vs. token spend:** on our eval harness, KV-cache-safe compression delivered **+37.8% blended net token savings** (**+13.9%** on healthcare prose, **+46.4%** on agentic JSON), with **100% KV-cache prefix stability**. Quote the figure with its workload (savings vary by traffic mix) and still offer to measure the customer's before/after during the pilot. Illustratively, +37.8% blended on ~$5k–$12k+/mo of model API spend could offset most of a $2,000–$4,500/mo license; validate against the customer's real bill.
- **Close line:** "Compliance is the reason to put this in. The token savings are what make it pay for itself."

---

## 5. Objection-by-Objection Sales Battlecard

Use on demo calls and in replies. Keep answers short, then ask a question back. Quote verified PR #7 figures exactly and with their measured scope (98.37% live hybrid recall, 100% Tier 1, 100% ICD-10/CPT on the 275-prompt corpus; 37.8 ms p50 / 61.3 ms p95 healthcare prose).

### #1 "We already have a BAA with Azure OpenAI / AWS Bedrock."
**Counter:**
- A BAA is a **legal contract** about how the cloud vendor handles data on its infrastructure. It does **not** stop accidental PHI leakage into prompts, application logs, third-party observability/eval tools, or abuse-monitoring pipelines.
- It does **not** give you multi-provider routing to Anthropic or OpenAI direct, or frontier models that aren't available on Azure/Bedrock. *(Confirm routing support with Engineering before claiming it; see §8.)*
- It gives you **zero** KV-cache-safe token compression (RedactPHI measured **+37.8% blended net token savings**: **+13.9%** on healthcare prose, **+46.4%** on agentic JSON) and **zero** tamper-evident, prompt-level redaction audit logs.
- RedactPHI works at the prompt level, inside your VPC, and complements the BAA rather than replacing it.
**Ask back:** "Do your app logs, eval runs or tracing tools ever capture the prompts you send to the model?"

### #2 "You don't have SOC 2 Type II yet."
**Counter:**
- RedactPHI is a **self-hosted pure-Go gateway in a \`FROM scratch\` image (2 direct Go dependencies) plus an isolated \`--network none\`, \`--read-only\` NER sidecar, all running inside *your* VPC**. Zero customer data touches our servers, and there is zero outbound telemetry. *(Confirm "zero outbound telemetry" with Engineering; see §8.)*
- Backed by a **CycloneDX SBOM**, **keyed Cosign digest verification**, and **0 listed CVEs** across `govulncheck`, `trivy fs/image/sbom`, `gosec` and `gitleaks`, with **zero `.trivyignore` waivers**. The sidecar's Debian 12 native runtime libraries were audited with 0 CVEs, and `onnxruntime@1.32.0` is inventoried in the SBOM as `pkg:generic` with 0 listed NVD CVEs.
- **Fail-closed `hipaa-strict` mode:** if the sidecar is unavailable, corrupt or weakened, the gateway returns HTTP `503`, writes a zero-PHI `FAILED_CLOSED` audit event, and zeroizes the ephemeral vault, so traffic is never silently passed unredacted.
- Because no data leaves your environment, it clears vendor security review as **self-hosted infrastructure**, not as a SaaS data processor.
**Ask back:** "Would it help if your security team scanned the image and reviewed the SBOM and architecture under NDA before the pilot?"

### #3 "We can just build a Presidio / regex wrapper in-house."
**Counter:**
- A regex or Presidio wrapper takes roughly **2–4 engineer-months** to harden for streaming SSE, reversible literal vaulting, and the edge cases across the 18 HIPAA Safe Harbor identifier types, and then it needs ongoing maintenance.
- Naive wrappers often mutate prompt prefixes, which breaks Anthropic/OpenAI KV-cache hits and can **raise** your API bill.
- RedactPHI measured **98.37% live hybrid recall** (**100% Tier 1**, **100% ICD-10/CPT**) on our **275-prompt healthcare/fintech/agentic eval corpus** (live Go + ONNX build), with NER sidecar latency of **37.8 ms p50 / 61.3 ms p95** on healthcare prose and **100% 1-byte SSE streaming round-trip** accuracy.
- If the model detector is unavailable, \`hipaa-strict\` mode fails closed (HTTP \`503\` + zero-PHI \`FAILED_CLOSED\` audit + vault zeroize) instead of passing traffic through.
**Ask back:** "Who would own and maintain that wrapper, and what else would they not be building?"

### #4 "Why is the repo private / not open source?"
**Counter:**
- RedactPHI is delivered as enterprise security software: a **private signed container registry**, a **full CycloneDX SBOM** with **keyed Cosign digest verification**, **0 listed CVEs** with **zero \`.trivyignore\` waivers**, and an **architecture review under NDA**.
- **Full source inspection is available under NDA** for enterprise and design-partner audits.
- Private distribution also means signed releases and a controlled supply chain, which security teams value.
**Ask back:** "Would a guided source review under NDA satisfy your team's review process?"

### #5 "Will a proxy add latency or break streaming / tool calls?"
**Counter:**
- **\`FROM scratch\` pure-Go core** (\`CGO_ENABLED=0\`, **2 direct Go dependencies**) plus an isolated **\`--network none\`** NER sidecar.
- Live Go + ONNX NER sidecar latency: **37.8 ms p50 / 61.3 ms p95** on healthcare prose (**43.1 ms p50 / 63.5 ms p95** fintech prose), **586 MB peak RSS**.
- **100% 1-byte SSE streaming round-trip** accuracy, and **100% KV-cache prefix stability**.
- Zero Python runtime overhead.
- Backed by a **30-day VPC evaluation** (staging deploy within 7 days) with a Day 31 fork to lock $2,000/mo or walk away.
- End-to-end added latency is benchmarked on the customer's own workload on synthetic PHI during the pilot.
**Ask back:** "Which of your flows stream or use tool calls? Let's include them in the synthetic benchmark."

### #6 "This is too expensive for a proxy."
**Counter:**
- Compare **$2,000–$4,500/mo** with **one senior engineer ($15k+/mo)** maintaining brittle redaction, plus the cost of **one HIPAA breach**.
- Add **+37.8% blended net token savings** (**+13.9%** on healthcare prose, **+46.4%** on agentic JSON), measured on our eval harness.
- You're buying a compliance control and an audit trail, not a utility proxy.
**Ask back:** "What would it cost your team to build, secure and maintain this internally over the next year?"

---

## 6. Sales & Demo Playbook

### 6.1 Demo flow (15–30 minutes, synthetic data only)
1. **Discovery (5 min):** Which LLM workflows touch PHI? Which providers? BAA with Azure/Bedrock? Where do prompts get logged? Who signs off on security?
2. **Live Docker run (10 min):** Start the \`FROM scratch\` pure-Go gateway and its \`--network none\` NER sidecar, send a synthetic patient record through it, show placeholders going out, exact values restored on the way back, and the hash-chained audit log entry.
3. **Security proof (5 min):** Show the CycloneDX SBOM, the keyed Cosign digest verification, the `govulncheck` / `trivy` / `gosec` / `gitleaks` scan results (0 listed CVEs, zero `.trivyignore` waivers), the `hipaa-strict` fail-closed behavior, and the data-flow diagram showing nothing leaves the VPC to DefaultSecured.
4. **Pricing (3 min):** Anchor on standard $4,500/mo, then present the Founding Design Partner rate ($2,000/mo, locked 12 months) in exchange for feedback and a reference. Log the reaction (§4.3).
5. **Next step:** NDA + eval license → private registry access → 7-day staging deploy (`docker compose up`) → 30-day VPC evaluation → Day 31 lock ($2,000/mo for 12 months) or walk away.

### 6.2 Security review pack (send under NDA)
- Deployment guide and architecture / data-flow documentation
- CycloneDX SBOM, keyed Cosign digest verification, and vulnerability scan results (\`govulncheck\`, \`trivy fs/image/sbom\`, \`gosec\`, \`gitleaks\`) for the shipped release, including the sidecar runtime audit
- Audit-log format and tamper-evidence explanation
- Synthetic-PHI test harness
- Offer of guided source inspection for enterprise and design-partner audits

### 6.3 Objection handling
Use §5. Log the main objection for every call in the flinch-point log.

### 6.4 Stealth rules, including the 1-on-1 exception
- **Public channels stay company-only.** The website, company LinkedIn page, Reddit/community replies and all cold emails use the DefaultSecured / RedactPHI company voice. Never broadcast the founder's personal name or employer, never link a personal profile, and never reshare company posts from a personal account.
- **Private 1-on-1 exception:** once a **real, qualified prospect is engaged** (they replied positively or booked a demo), the founder **may share his personal LinkedIn privately 1-on-1** (e.g., in the demo invite, a follow-up email, or on the call) to close the trust gap on demos. This is a private trust step with one prospect, not a public announcement.
- Keep the employer out of it even in 1-on-1 sharing unless the founder decides otherwise; the goal is to show the person and track record behind the company.
- The code stays private. Share registry access and source inspection only under NDA.

---

## 7. Community Channel Notes (Reddit and niche forums)
- Reply only from a company handle (e.g., u/RedactPHI or "RedactPHI team (DefaultSecured)"), never a personal account.
- Answer the technical question first (e.g., "how do I safely send PHI to Claude/OpenAI?" in r/HealthIT, r/LLMDevs, r/devops). Link the benchmark write-up only when it genuinely helps and the subreddit's self-promotion rules allow it.
- Safe proof points to cite publicly: \`FROM scratch\` pure-Go core with 2 direct Go dependencies, \`--network none\` NER sidecar, CycloneDX SBOM with keyed Cosign digest verification, 0 listed CVEs with zero \`.trivyignore\` waivers, and the verified figures quoted exactly (+37.8% blended net token savings, 37.8 ms p50 / 61.3 ms p95 live Go + ONNX NER latency on healthcare prose, 98.37% live hybrid recall [100% Tier 1, 100% ICD-10/CPT] on the 275-prompt eval corpus).

---

## 8. Open items before launch
1. ~~Pick the brand name.~~ **Done:** CEO registered \`defaultsecured.com\`, \`redactphi.com\` and \`defaultcybersecured.com\`; brand locked to **RedactPHI by DefaultSecured** (§1).
2. Approve purchase of the two dedicated outbound domains \`getredactphi.com\` and \`redactphihq.com\` (unregistered as of Sun Dec 20, 2026, ~12:40 AM ET), then apply the DNS records in §3.4.
3. Configure DNS for the three owned domains per §3.4, including the 301 redirect and anti-spoof records on \`defaultcybersecured.com\`, and confirm WHOIS privacy is on with no personal name in registrant data.
4. ~~ML Eval supplies benchmark numbers & Go Tier 1 parity.~~ **Resolved (PR #7 merged onto `main` with formal @CSA sign-off):** live Go + ONNX figures (**98.37% live hybrid recall** [100% Tier 1, 100% ICD-10/CPT], **37.8 ms p50 / 61.3 ms p95** healthcare prose, **0 CVEs / zero waivers**, **+37.8% blended net token savings**, **100% KV-cache prefix stability**, **100% 1-byte SSE round-trip**) are propagated throughout.
5. Engineering confirms the provider endpoint compatibility list (FAQ Q1) and the exact \`docker run\` CLI flags/ports shown in §2.3, including how the NER sidecar is started alongside the gateway.
6. Choose a CAN-SPAM mailing address that doesn't reveal the founder.
7. Optional: trademark counsel review of RedactPHI / DefaultSecured before filing (Sprint 3 pre-screen found no REDACTPHI USPTO filing).
8. ~~CVE / SBOM verification.~~ **Resolved for the production-merged build:** 0 listed CVEs across \`govulncheck\`, \`trivy fs/image/sbom\`, \`gosec\` and \`gitleaks\`, CycloneDX SBOM, keyed Cosign digest verification, zero \`.trivyignore\` waivers. **Ongoing hygiene:** re-run the same scans on the exact release image shipped to design partners and keep a dated record, so the "0 listed CVEs" claim stays true on launch day.
9. Decide the price quoted on the landing page: this revision publishes the $2,000/mo founding rate. If price discovery on early calls moves it (§4.3), update §2.5 and any email that quotes a price.
10. Confirm with Engineering that "zero outbound telemetry" and "multi-provider routing to Anthropic/OpenAI direct" are accurate for v0.1 before saying them on calls or publishing them.
