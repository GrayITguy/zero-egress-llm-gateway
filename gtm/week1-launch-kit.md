# Week 1 GTM Launch Kit: Compliance-First AI Gateway ("Redact + Compress")

**Niche (locked):** Healthcare AI dev shops and small healthtech teams (5–50 people, HIPAA-bound)
**Offer:** Founding Design Partner program (first 3–5 logos): 90-day pilot at **$2,000/mo**, founding rate locked for 12 months (standard $4,500/mo after), up to 2 production services / 1 VPC deployment, private Docker registry under NDA/eval license, custom PHI/PII rule tuning, tamper-evident audit logs, direct engineering support, 14-day synthetic-PHI benchmark guarantee. Full ladder in §4.
**Prepared:** Sat Dec 19, 2026, ~10:35 PM ET · **Revised:** Sat Dec 19, 2026, ~11:30 PM ET (CEO/CTO feedback: enterprise pricing re-anchor, objection battlecard, v0.1 engineering proof points, 1-on-1 stealth nuance)
**Placeholder key:** \`[BRAND]\` = chosen brand name · \`[brand]\` = lowercase domain form · \`[BENCHMARK_TBD]\` = ML Eval compression % or latency ms number not yet finalized; never publish a figure in its place until it is measured. Verified v0.1 engineering facts (binary size, CVE status, SBOM, race tests, SSE fuzz runs) are **not** placeholders and are stated as measured.

**Engineering proof points (PSE v0.1, verified by the engineering team):**
- **7.8 MB pure-Go static binary**, \`distroless\` image, zero third-party routers → minimal attack surface, no Python/JS runtime to patch.
- **ZERO listed NIST NVD CVEs** in the v0.1 build (\`govulncheck\` + NIST NVD API verified) + **signed CycloneDX SBOM**.
- **21/21 race tests passing** and **366k SSE fuzz runs** (streaming path).

**Rules applied throughout:** no public repo link; the code stays private and is distributed through a private signed registry (public channels never invite a repo download); all *public* channels (website, company LinkedIn, Reddit, cold emails) use company voice only, with no founder name or employer; the single exception is private 1-on-1 trust-building with a qualified, engaged prospect (see §6.4). ML Eval performance claims (compression %, latency, recall) stay placeholders until measured.

---

## 1. Stealth Brand Name Shortlist

### 1.1 How availability was checked
- Every candidate was checked live on **Sat Dec 19, 2026, 10:33–10:35 PM ET** against the **Verisign .com RDAP** endpoint (\`https://rdap.verisign.com/com/v1/domain/<name>.com\`), with **Google DNS (dns.google)** as a second check.
- Controls: \`google.com\` returned RDAP 200. \`zzqxvbnm4471.com\` returned RDAP 404 and DNS NXDOMAIN.
- **Available = RDAP 404 + DNS Status 3 (NXDOMAIN).** Every name listed below met both.
- Collision check: web searches on the exact name, quoted variants, and "<name> linkedin OR company OR github". This is a first-pass screen, **not a trademark clearance**. Before buying, run a free USPTO trademark search (tmsearch.uspto.gov) on the chosen name in classes 9 and 42.
- Availability is a snapshot. Someone else can register a name at any time, so register the pick and its sending domains the same day.

### 1.2 Candidate pool (~75 checked). Names dropped because the .com is registered
phiwire, redaktis, scrubgate, philane, redakto, proxyphi, nullphi, phiward, vaultline, cachesafe, redaxion, redactline, veilproxy, redactory, kelvra, phidock, cairnvault, phivault, redivault, obscura, vaultredact, tokenwarden, promptwarden, maskwell, nullvault, cipherward, veilward, promptveil, veilkit, trustveil, aegisline, phiguard, phisentry, promptshield, contextward, vaultrouter, privacyproxy, redactwell, veilphi, phiredact, redaktguard, velaphi, vaultward, redaxly, phimask, obscurallm.

### 1.3 Unregistered .com names rejected for collisions or weak fit
| Name | .com | Why rejected |
|---|---|---|
| PhiWarden | unregistered | Too close to **phiward** (PyPI/GitHub, AGPL): a gateway that keeps PHI out of what AI coding agents send to model providers. That is nearly our category. Also close to phpwarden. |
| PhiBastion | unregistered | Phonetically close to **PhishBastion**, an active phishing-protection security company. |
| RedaktPhi | unregistered | **Redakt** (redakt.io) and **Redakt Guard** (browser extension for AI tools) are direct-adjacent AI redaction products. |
| RedaktLine | unregistered | redactline.com is held by Redactline Dynamics LLC, a privacy-infrastructure company. |
| RedactVeil | unregistered | Existing GitHub project named RedactVeil. "Veil" is crowded in AI privacy (helloveil.com, getveil.tech). |
| RedactSpire | unregistered | Close to **RedactStripe** (redactstripe.ai), a sensitive-records redaction product. |
| EgressWard | unregistered | "Egress" is an established email-security brand (Egress, a KnowBe4 company). Also close to egressGuard, an egress proxy for AI agents. |
| CacheWard | unregistered | Close to the CacheWarden VS Code extension. The name also undersells the compliance angle. |
| Vantaphi | unregistered | Too close to **Vanta**, the compliance-automation company. |
| Redaxen | unregistered | Close to ReDaxin, a health/supplement brand. |
| Phiredactor | unregistered | Generic. "phi-redactor" already exists as a GitHub/PyPI package. |
| ObscuraPhi | unregistered | "Obscura" is used by several PII-redaction tools (e.g., Obscura local-first PII anonymization). |
| RedaxPhi | unregistered | Coined "redax" spelling is easy to misspell. Redax S.p.A. is a medtech company. |
| CloakPhi / Phicloak | unregistered | CloakPipe is an AI-agent policy product. PhyCloak is a USENIX research paper. |
| PhiHold | unregistered | Phihold is a registered Belgian company name. |
| LiteralVeil | unregistered | "Veil" crowding in AI privacy (see RedactVeil). |

### 1.4 Verified shortlist: 8 names with an unregistered .com and no obvious active company using the name
| Rank | Name | .com status (RDAP / DNS) | Collision check result | Notes |
|---|---|---|---|---|
| **1** | **VaultPhi** | 404 / NXDOMAIN | No company, product, or repo found. The only hits are "newly registered domains" lists from Feb 4–5, 2025, which suggests it was registered then and has since lapsed. It is unregistered now. | Short, easy to spell, reads as security infrastructure. "Vault" = reversible literal vault. Watch for the adjacent "Vaultin AI" (private AI for professional firms), a different name. |
| **2** | **LiteralVault** | 404 / NXDOMAIN | No exact match. Adjacent: Literal (literal.so, document management for advisors) and Literal Security (literalsec.com, AI code review). Neither is a PHI gateway. | Describes the core differentiator: exact literals vaulted and restored. Clear to engineers, but more descriptive and harder to own as a trademark. |
| **3** | **AegisPhi** | 404 / NXDOMAIN | Only a gaming username (TapTap, Destiny raid reports). No company found. | "Aegis" signals protection, and the name sounds enterprise. "Aegis" is common in security branding, so it is less distinctive. |
| 4 | LiteralGuard | 404 / NXDOMAIN | No exact match. Adjacent: Literal Security (AI code review). | Solid and descriptive. Similar trademark concern to LiteralVault. |
| 5 | WardPhi | 404 / NXDOMAIN | No company found; only personal names ("Ward Pieters" etc.). | Short and ownable. "Ward" is less obvious than "vault" or "aegis". |
| 6 | PhiObscura | 404 / NXDOMAIN | Only a personal bio-site handle ("Phil Obscura"). Adjacent "Obscura" PII tools exist. | Good meaning, but 4 syllables and people may spell it "PhiObscure". |
| 7 | LucentPhi | 404 / NXDOMAIN | No exact match. Several unrelated "Lucent" AI companies exist (e.g., Lucent AI risk management, acquired by osapiens; Lucent YC W26). | Pleasant sound, but weaker link to privacy or security. |
| 8 | InversaPhi | 404 / NXDOMAIN | No exact match. Unrelated "Inversa" consulting/invoice companies. | Hints at reversible placeholders, but the link is not obvious. |

### 1.5 Secondary cold-outreach sending domains (Top 3)
| Brand | get<name>.com | <name>hq.com | try<name>.com |
|---|---|---|---|
| VaultPhi | getvaultphi.com: unregistered | vaultphihq.com: unregistered | tryvaultphi.com: unregistered |
| LiteralVault | getliteralvault.com: unregistered | literalvaulthq.com: unregistered | tryliteralvault.com: unregistered |
| AegisPhi | getaegisphi.com: unregistered | aegisphihq.com: unregistered | tryaegisphi.com: unregistered |

(Checked the same way: RDAP 404 + DNS NXDOMAIN, Dec 19, 2026, ~10:35 PM ET. For reference, the get/hq/try variants of LiteralGuard, WardPhi, PhiObscura, LucentPhi, ObscuraPhi, Vantaphi and RedaxPhi were also unregistered.)

### 1.6 Top 3 recommendation
1. **VaultPhi (recommended):** Short, credible and easy to spell. It signals secure storage of sensitive data, which fits reversible PHI vaulting, and no active company uses it. The brand .com and all three sending variants are unregistered.
2. **LiteralVault:** Tells an engineer exactly what is different (exact IDs, dates and amounts are vaulted and restored, not blurred). It is more descriptive, so it is harder to trademark, and "Literal" is used by adjacent software.
3. **AegisPhi:** Sounds like enterprise security and is clean in search apart from a gaming handle. It is less distinctive because "Aegis" is widely used in security branding.

**Action once the brand is picked:** register \`<brand>.com\` + \`get<brand>.com\` + \`<brand>hq.com\` (~$11–12/yr each at Porkbun list price) with WHOIS privacy on. Do the USPTO screen first. Then replace \`[BRAND]\` everywhere below.

---

## 2. 1-Page Stealth Landing Page Copy (wireframe-ready)

> Drop into Cloudflare Pages. Company brand only. No founder name, no personal links, no public repo.

### 2.0 Page meta
- **Title tag:** [BRAND] | Self-Hosted PHI Redaction Gateway for LLM Apps
- **Meta description:** A Docker proxy that runs in your VPC, in front of OpenAI, Anthropic and Google. It replaces PHI with reversible placeholders, compresses context without breaking prompt caches, and restores exact values on the way back.
- **Contact:** engineering@[brand].com

---

### 2.1 Hero
**Headline:**
Send clinical context to LLMs. Keep the PHI in your VPC.

**Subhead:**
[BRAND] is a self-hosted Docker proxy that sits between your application and OpenAI, Anthropic or Google. It swaps PHI and exact literals for reversible placeholders, compresses the remaining context in a way that keeps prompt-cache prefixes intact, and restores the exact original values in the response. Your data never touches our servers.

**Primary CTA:** [Request a design partner slot] → #request-demo
**Secondary CTA:** [See the 15-minute Docker demo] → #how-it-works (or a booking link)

*Trust strip under CTAs:* 7.8 MB distroless Go binary · Zero listed NIST NVD CVEs (v0.1) · Signed CycloneDX SBOM · Runs in your VPC · Zero data retention by [BRAND] · Covers the 18 HIPAA Safe Harbor identifiers · OpenAI · Anthropic · Google

---

### 2.2 The Problem
**Heading:** Two things block healthcare LLM features. We handle both in one pass.

**Blocker 1: PHI can't leave your boundary without controls.**
Patient intake notes, chart summaries, prior-auth packets and claim narratives are full of names, MRNs, dates and member IDs. Sending them to a third-party model API raises questions about BAAs, vendor review and data residency. Small teams often stall for weeks while legal and security decide.

**Blocker 2: Naive redaction and compression break the things that make LLMs useful and cheap.**
- **Blurred or deleted values** remove the exact IDs, dates and dollar amounts the model needs to reason over. The answer comes back with "[DATE]" where a date of service should be.
- **Naive prompt compressors rewrite the start of the prompt.** Provider prompt caching depends on an identical prefix. If compression changes that prefix on every call, cache hits drop and the token bill can go *up*.
- **Regex-only scrubbers** miss names in free text and mangle structured fields, and they give you no audit trail to show a reviewer.

**[BRAND]'s approach:** reversible placeholders for every sensitive literal, deterministic compression applied only after the cacheable prefix, and exact restoration on the way back.

---

### 2.3 How It Works
**Heading:** One container. Three steps. Nothing leaves your VPC unredacted.

1. **Intercept.** Point your OpenAI, Anthropic or Google SDK \`base_url\` at the [BRAND] container in your VPC. No application rewrite is needed beyond the endpoint and a gateway key.
2. **Redact + compress.** In a single pass, [BRAND] detects PHI/PII and exact literals (IDs, dates, dollar amounts, and the 18 HIPAA Safe Harbor identifier types). It replaces each with a stable, reversible placeholder such as \`<PERSON_1>\` or \`<MRN_1>\`, stores the mapping in an encrypted local vault, and compresses the remaining context *after* the cache-stable prefix.
3. **Restore + log.** The provider's response comes back through the gateway. Placeholders are swapped back to the exact original values, and a tamper-evident audit record is written to storage you control.

**Architecture diagram (Mermaid):**

\`\`\`mermaid
flowchart LR
    subgraph VPC["Your VPC / cloud account"]
        APP["Your app<br/>(intake, chart summary,<br/>prior-auth, claims)"]
        GW["[BRAND] container<br/>1. Detect PHI + literals<br/>2. Reversible placeholders<br/>3. KV-cache-safe compression"]
        VAULT[("Encrypted placeholder vault<br/>(customer-controlled)")]
        LOG[("Tamper-evident audit log<br/>(customer-controlled)")]
        APP -- "prompt with PHI" --> GW
        GW <-- "mapping" --> VAULT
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
 │  Your app ──prompt+PHI──▶ [BRAND] Docker proxy           │
 │     ▲                      │  • detect PHI + literals    │
 │     │                      │  • reversible placeholders ─┼─▶ Encrypted vault (yours)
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
**Heading:** Built so your security review is short. Small binary, no listed CVEs, signed SBOM.

| | What it means for your team |
|---|---|
| **Self-hosted in your VPC** | The gateway, placeholder vault and logs run in infrastructure you control. [BRAND] operates no data plane. |
| **Zero retention by [BRAND]** | No prompts, responses, mappings or telemetry containing customer data are sent to us. |
| **No vendor in the data path** | Because we never receive PHI, there is no new third party holding patient data to add to your vendor review. *(Your obligations to your model provider, including any BAA, still apply to whatever reaches it.)* |
| **18 HIPAA Safe Harbor identifiers** | Detection covers the identifier categories in 45 CFR §164.514(b)(2), plus custom patterns for your schema (MRN formats, payer IDs, internal case numbers). |
| **Exact restoration** | Placeholders are reversed on the response path, so downstream systems get the real IDs, dates and amounts. |
| **Tamper-evident audit logs** | Hash-chained event records of what was detected and replaced, written to storage you control, for your compliance reviewer. |
| **7.8 MB pure-Go static binary** | A single static binary in a \`distroless\` image, with zero third-party routers and no language runtime to patch. Minimal attack surface for your scanner. |
| **Zero listed NIST NVD CVEs (v0.1)** | The v0.1 build was scanned with \`govulncheck\` and checked against the NIST NVD API; no listed CVEs. We re-scan every release and share the results with design partners. |
| **Signed CycloneDX SBOM** | Every image ships with a signed CycloneDX software bill of materials, so your security team can verify exactly what is inside. |
| **Concurrency and streaming tested** | 21/21 race tests passing and 366k SSE fuzz runs on the streaming path in v0.1. |
| **Private distribution** | Images are delivered from a private signed registry under an NDA/evaluation license. Nothing is public; enterprise and design-partner audits can inspect the source under NDA (see FAQ Q7). |

*Language note: say "[BRAND] is designed to support HIPAA compliance programs". Never say "HIPAA certified" or "HIPAA compliant" as a product claim. HHS does not certify products.*

---

### 2.5 Design Partner Offer
**Heading:** Founding Design Partner Program: first 3–5 healthcare AI teams

**90-day pilot at $2,000/month. Your founding rate is locked for 12 months** (standard Growth pricing is $4,500/month after the lock period).

Included:
- Up to **2 production services** in **1 VPC deployment**
- Private Docker registry access under NDA / evaluation license, with the signed CycloneDX SBOM
- Custom PHI/PII rule tuning for your schema
- Tamper-evident audit logging
- Direct engineering support during the pilot, plus a joint architecture and data-flow review under NDA

**What design partners give in return:** a weekly 30-minute feedback session during the pilot, and (if it works for you) a reference call or anonymized case study after it.

**14-day guarantee:** If the gateway misses the latency and detection-accuracy thresholds we agree in writing on a **synthetic PHI** test set, we refund the first month.

**Pricing after the program**
| Tier | Price | Includes |
|---|---|---|
| Growth / Production | $4,500/mo | Up to 5 services, HIPAA/PII packs, SIEM/S3 audit export, priority support |
| Enterprise / Regulated Scale | $6,500+/mo | Unlimited services, custom compliance policies, dedicated VPC support, source inspection under NDA |
| Agency / MSP Multi-Tenant | $3,500/mo base + $750 per client VPC | Built for healthcare AI dev shops deploying across client environments |

*Tone note: present pricing as infrastructure pricing. Don't discount in public copy or apologize for the price; ROI framing is in §5, objection #6.*

**ROI angle:** Compliance is the reason to buy. Token savings are the bonus. Measure your own before/after input tokens and cache-hit rate during the pilot. Target range from internal testing: [XX%] token reduction [BENCHMARK_TBD]. Added gateway latency: [X ms] p50 / [X ms] p95 [BENCHMARK_TBD].

**CTA:** [Apply for a design partner slot]. We review applications within 2 business days.

---

### 2.6 Short Technical FAQ
**Q1. Do we have to change our application code?**
Usually only the SDK \`base_url\` (or equivalent endpoint setting) and the gateway credential. The gateway speaks the provider APIs' request and response formats for OpenAI, Anthropic and Google. [Confirm exact endpoint compatibility list with engineering before publishing.]

**Q2. Where are the placeholder mappings stored, and who can read them?**
In an encrypted vault inside your VPC, on storage you control. Mappings never leave your environment, and [BRAND] has no access to them.

**Q3. How does compression avoid breaking prompt caching?**
Provider prompt caches match on an identical prefix. [BRAND] leaves the stable prefix (system prompt, tool definitions, fixed instructions) untouched and compresses only the variable context after it, deterministically, so repeated prefixes stay byte-identical. Measured cache-hit rate before/after: [XX%] [BENCHMARK_TBD].

**Q4. What happens if detection misses an identifier?**
No detector catches everything. [BRAND] combines pattern, dictionary and model-based detection, supports custom rules for your schema, and logs every detection decision so you can audit and tune. Recall on the 18 Safe Harbor identifier types, measured on synthetic PHI: [XX%] [BENCHMARK_TBD]. Treat the gateway as one control in your compliance program, not a replacement for it.

**Q5. How much latency does the proxy add?**
[X ms] p50 and [X ms] p95 on [workload description] [BENCHMARK_TBD]. We will benchmark against your workload on synthetic PHI during the pilot. The 14-day guarantee is tied to those agreed thresholds.

**Q6. Can our security team review it before production?**
Yes. Design partners get the deployment guide, architecture and data-flow documentation, the audit-log format, and a synthetic-PHI test harness to run inside their own environment. A security questionnaire pack is available on request. We provide the signed CycloneDX SBOM, the \`govulncheck\` / NIST NVD scan results for the release, and the distroless image manifest.

**Q7. The code isn't public. How do we know what's in the image?**
The image is delivered from a private signed registry with a signed CycloneDX SBOM, so you can verify every component and scan it yourself. Design partners and enterprise customers can also do a guided architecture review and source inspection under NDA.

**Q8. We already have a BAA with Azure OpenAI or AWS Bedrock. Why add a gateway?**
A BAA is a legal agreement about how the cloud vendor handles data it receives. It doesn't stop PHI from being copied into prompts, application logs, third-party observability or eval tools, and it only covers that vendor's models. [BRAND] works at the prompt level, inside your VPC, in front of OpenAI, Anthropic and Google, and records each redaction decision in a tamper-evident log. It complements a BAA; it doesn't replace one.

**Q9. Will the proxy break streaming or tool calls?**
The v0.1 streaming path passed 21/21 race tests and 366k SSE fuzz runs. We test streaming and tool-call flows against your workload on synthetic PHI during the pilot, and the 14-day guarantee covers agreed thresholds. Added latency: [X ms] p50 / [X ms] p95 [BENCHMARK_TBD].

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
| What would you test first? | textarea | No |
| Consent line | "We'll only use this to reply about [BRAND]. Please don't include patient data in this form." | — |

**Submit button:** Request a design partner slot
**Form backend:** a form service or Cloudflare Worker that emails engineering@[brand].com. Keep it simple, with no third-party tracking pixels in Week 1.
**Footer:** © 2026 [BRAND] · Privacy · Security overview · engineering@[brand].com. No personal names.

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
Plain text. No links in touch 1 except the signature domain if needed. No images, no tracking pixels. Sender: a company persona mailbox, e.g. \`engineering@get[brand].com\`, signed "[BRAND] Engineering".

**Touch 1 (Day 1)**
Subject: PHI before it reaches the model API

Hi {{first_name}},

Quick question for {{company}}: when your LLM features (intake, chart summaries, prior auth) call OpenAI, Anthropic or Google, how are you keeping PHI out of those requests today?

We built [BRAND], a Docker proxy that runs inside your own VPC, in front of those APIs. In one pass it replaces PHI and exact literals (MRNs, dates, dollar amounts, the 18 HIPAA Safe Harbor identifier types) with reversible placeholders, compresses the remaining context without changing the cacheable prompt prefix, and restores the exact original values in the response. Nothing touches our servers. It ships as a 7.8 MB distroless Go binary with a signed CycloneDX SBOM and zero listed NIST NVD CVEs in the v0.1 build, so it tends to clear security review as infrastructure rather than another SaaS vendor.

We're opening our Founding Design Partner program to the first 3–5 healthcare AI teams: a 90-day pilot with the founding rate locked for 12 months, custom PHI rule tuning, and direct engineering support, with a 14-day refund if it misses the latency and accuracy thresholds we agree on synthetic PHI.

Worth a 15-minute look? I can run it live in Docker against a synthetic patient record.

[BRAND] Engineering

**Touch 2 (Day 4)**
Subject: re: PHI before it reaches the model API

Hi {{first_name}},

One technical detail that usually matters to engineering leads: many prompt compressors rewrite the beginning of the prompt, and provider prompt caching only hits when that prefix is byte-identical. Compression can end up lowering cache hits and raising the bill.

[BRAND] leaves the stable prefix alone and compresses only the variable context after it. It also keeps exact values like IDs and dates recoverable, so the model output comes back with the real values instead of blanks.

On the operational side, v0.1 is a 7.8 MB pure-Go static binary with zero third-party routers, 21/21 race tests passing and 366k SSE fuzz runs on the streaming path. I'll send the signed SBOM and scan results under NDA if your security team wants them.

If useful, I'll send a short write-up of how the placeholder vault and audit log work, or do the 15-minute Docker run on synthetic PHI.

[BRAND] Engineering

**Touch 3 (Day 9)**
Subject: closing the loop

Hi {{first_name}},

I'll stop here so I don't clutter your inbox. If sending PHI to LLM APIs is on {{company}}'s roadmap or security backlog this quarter, reply "demo" and I'll set up a 15-minute run in your environment or ours, on synthetic data only.

If someone else owns this, I'd appreciate a pointer.

[BRAND] Engineering

---

### 3.3 Cold Email Sequence: Variant B (Healthcare AI Dev Shop / Agency: Managing Partner or Technical Director)

**Touch 1 (Day 1)**
Subject: HIPAA review slowing client AI launches?

Hi {{first_name}},

When {{company}} builds LLM features for healthcare clients (intake, chart summarization, prior auth, billing), how often does the client's HIPAA/PHI review hold up launch?

[BRAND] is a self-hosted Docker proxy that sits in the client's VPC, in front of OpenAI, Anthropic and Google. It swaps PHI and exact literals for reversible placeholders, compresses context without breaking prompt-cache prefixes, and restores the exact values on the way back. Because it runs in the client's environment and no data reaches us, it gives your team a clear, reviewable answer to "where does the PHI go?"

We're opening our Founding Design Partner program to the first 3–5 healthcare AI teams, with the founding rate locked for 12 months. One deployment pattern can be reused across client projects, and our Agency / MSP tier ($3,500/mo base + $750 per client VPC) is built for exactly that.

Open to a 15-minute Docker demo on a synthetic patient record?

[BRAND] Engineering

**Touch 2 (Day 4)**
Subject: re: HIPAA review slowing client AI launches?

Hi {{first_name}},

Following up with the agency angle. Teams that deliver healthcare AI often rebuild the same PHI-handling layer for each client: redaction, audit logging, and rules for each client's schema.

[BRAND] is meant to be that reusable layer. It ships as one container (a 7.8 MB distroless Go binary with a signed CycloneDX SBOM, which the client's security team can scan), supports custom redaction rules per client schema, and writes tamper-evident audit logs to storage the client controls. Your team delivers faster, and the client keeps the data.

We're also open to a referral or delivery partnership for agencies that want to offer it to clients. Happy to share how that could work.

[BRAND] Engineering

**Touch 3 (Day 9)**
Subject: last note on client PHI reviews

Hi {{first_name}},

Last note from me. If a current or upcoming healthcare client project is stuck on PHI-to-LLM questions, reply "demo" and I'll walk your technical lead through a 15-minute run on synthetic data.

If this sits with someone else at {{company}}, a pointer would help.

[BRAND] Engineering

**Reply handling:** reply within 1 business day from the same mailbox. Offer two demo slots. Use synthetic data only. Never ask prospects to send real PHI. Send the NDA and eval license before sharing registry access. Once a prospect has replied positively or booked a demo, follow the Sales & Demo Playbook (§6), including the pricing anchors in §4.3 and the battlecard in §5. If trust in the team behind the company comes up on a demo, the founder may share his personal LinkedIn privately 1-on-1 (see §6.4).

---

### 3.4 Stealth Cold-Email Infrastructure & Warmup Checklist (fits ~$135–$170/mo)

**Monthly line items (prices checked Dec 19, 2026 on vendor pricing pages unless noted)**
| Item | Vendor / plan | Monthly cost |
|---|---|---|
| Primary brand domain [brand].com | Porkbun (.com from $11.81/yr) | ~$1.00 |
| 2 outreach domains: get[brand].com + [brand]hq.com | Porkbun | ~$2.00 |
| Mailboxes: 3 total (1 brand inbox on [brand].com + 1 sender on each outreach domain). Add a 4th later if needed. | Google Workspace Business Starter, $8.40/user flexible monthly | $25.20 |
| Sending + warmup platform | Instantly Outreach Growth, $47/mo (unlimited email accounts, unlimited warmup) | $47.00 |
| Lead data | Apollo Free ($0) for Week 1. Upgrade to Basic only if credits run out (Basic is $49/seat/mo billed annually; monthly billing costs more) | $0–$59 |
| Landing page + form | Cloudflare Pages (free) + booking link (free tier) | $0 |
| LinkedIn company page | Free | $0 |
| Demo / benchmark API credits + private registry | Budget allowance | ~$20–$30 |
| **Total (Apollo Free)** | | **~$95–$105/mo** |
| **Total (if Apollo Basic is needed)** | | **~$145–$165/mo** |

Note: Instantly lists its lead database under a separate "Credits" plan. Apollo Free covers a ~200-contact Week 1 list, so start there.

**Stealth setup checklist**
- [ ] Register domains with WHOIS privacy **on**. No personal name in registrant data.
- [ ] Workspace account created with a company identity. Recovery email and phone must not expose the founder publicly. Admin contact details stay private.
- [ ] Sender display name: "[BRAND] Engineering" (or a company role alias). Never a personal name.
- [ ] Landing page, email signatures and LinkedIn: company only. No personal profile links. (Exception: after a qualified prospect engages, the founder may share his personal LinkedIn privately 1-on-1 on a demo; never in public posts, cold emails or the website. See §6.4.)
- [ ] Separate browser profile for company accounts, so personal sessions don't cross over.
- [ ] Outreach domains **301-redirect** to the main [brand].com, so anyone who checks the domain lands on the real site.
- [ ] Physical mailing address in the email footer (CAN-SPAM), e.g. a virtual mailbox or registered-agent address, plus a working opt-out line: "Reply 'no' and I won't email again."
- [ ] Code stays in a private registry. Never link a public repo.

**DNS records (per sending domain)**
| Record | Host | Value |
|---|---|---|
| MX | @ | Google Workspace MX (\`smtp.google.com\`, priority 1) |
| SPF | @ TXT | \`v=spf1 include:_spf.google.com ~all\` |
| DKIM | \`google._domainkey\` TXT | Generated in Google Admin → Apps → Gmail → Authenticate email. 2048-bit key. Turn authentication **on** after publishing. |
| DMARC | \`_dmarc\` TXT | Start: \`v=DMARC1; p=none; rua=mailto:dmarc@[brand].com; fo=1\`. Move to \`p=quarantine\` after 2–4 clean weeks. |
| Custom tracking domain | optional | **Off** in Week 1 (plain text, no tracking) |
| Redirect | @ / www | 301 to https://[brand].com |

Also: verify each domain in Google Postmaster Tools (free) to watch spam rate and domain reputation.

**14-day warmup schedule (per mailbox, via Instantly warmup; keep warmup running after launch)**
| Day | Warmup emails/day | Cold emails/day |
|---|---|---|
| 1–3 | 5 → 10 | 0 |
| 4–7 | 10 → 20 | 0 |
| 8–10 | 20 → 30 | 0 |
| 11–14 | 30 → 40 | 0 |
| 15+ (launch) | keep 15–20/day | start 5/day per mailbox, +5 every 2–3 days |

**Daily volume caps**
- Max **25–30 cold emails per mailbox per day**, including follow-ups. With 2 outreach mailboxes that is ~50–60/day.
- Never send cold email from the primary [brand].com. Keep it for replies, demos and the website.
- Plain text only. No attachments, no link shorteners, at most 1 link (ideally none in touch 1).
- Send Tue–Thu, 8–11 AM recipient local time. Space sends out randomly, with at least a few minutes between them.
- Pause a mailbox if bounce rate >3% or spam complaints appear. Remove hard bounces immediately.
- Verify every address before upload.

**Realistic timeline:** if domains and mailboxes are set up on Day 0, warmup runs ~14 days, so the first cold sends go out around early January 2027. During warmup, finish the landing page, the list of ~200 contacts, the demo script and the LinkedIn page.

---

### 3.5 First 3 Stealth Company LinkedIn Posts
Company page only. No personal attribution, no employee tags, no founder resharing from a personal profile. Technical tone. ML Eval metrics (compression %, latency, recall, cache-hit rates) stay placeholders until finalized; verified v0.1 engineering facts may be stated.

**Post 1: Why naive prompt compression can raise your LLM bill**
> Prompt caching is one of the cheapest wins in production LLM apps. Providers reuse computation when the *prefix* of your prompt is byte-identical to a recent request.
>
> Now add a generic prompt compressor. Many compressors rewrite or reorder text across the whole prompt, including that stable prefix. The prefix changes on every call, cache hits fall, and you can pay more per request even though you sent fewer tokens.
>
> The pattern we use in [BRAND]:
> 1. Keep the stable prefix (system prompt, tool definitions, fixed instructions) untouched.
> 2. Compress only the variable context that comes after it.
> 3. Do it deterministically, so the same input always produces the same output.
>
> Early measurement on our eval harness: cache-hit rate [XX%] without compression vs [XX%] with naive compression vs [XX%] with prefix-safe compression. [BENCHMARK_TBD]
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
> • Replace each with a stable placeholder like <PERSON_1>, <DATE_2> or <MRN_1>. The same value gets the same placeholder within a request, so relationships are preserved.
> • Keep the mapping in an encrypted vault inside the customer's own VPC.
> • Send only placeholders to the model API.
> • Restore the exact original values in the response before it reaches the application.
>
> Detection recall on synthetic PHI: [XX%] [BENCHMARK_TBD]. We'll publish the method alongside the numbers.
>
> The gateway runs in the customer's VPC as a 7.8 MB distroless Go binary, shipped with a signed CycloneDX SBOM.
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
> [BRAND] is a Docker proxy that runs in your VPC. It is designed so the answer to #1 is "nowhere outside your environment."
>
> On #7, our v0.1 answers:
> • 7.8 MB pure-Go static binary in a distroless image, with zero third-party routers
> • Zero listed NIST NVD CVEs, checked with govulncheck and the NIST NVD API
> • Signed CycloneDX SBOM with every image
> • 21/21 race tests passing and 366k SSE fuzz runs on the streaming path
>
> Added latency: [X ms] p95 [BENCHMARK_TBD].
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
| **Founding Design Partner** (first 3–5 logos) | **$2,000/mo**, 90-day pilot, founding rate **locked for 12 months** (standard $4,500/mo after) | Up to 2 production services / 1 VPC deployment · private Docker registry access under NDA/eval license + signed CycloneDX SBOM · custom PHI/PII rule tuning · tamper-evident audit logs · direct engineering support · 14-day synthetic-PHI benchmark guarantee | First healthcare AI teams willing to give structured feedback and a reference |
| **Growth / Production** | **$4,500/mo** | Up to 5 services · HIPAA/PII packs · SIEM/S3 audit export · priority support | Healthtech teams running several LLM features in production |
| **Enterprise / Regulated Scale** | **$6,500+/mo** | Unlimited services · custom compliance policies · dedicated VPC support · source inspection under NDA | Larger regulated teams, multi-VPC / multi-environment deployments |
| **Agency / MSP Multi-Tenant** | **$3,500/mo base + $750 per client VPC** | Reusable deployment pattern across client environments · per-client custom rules · audit logs in each client's storage | Healthcare AI dev shops and agencies deploying for several clients |

**Pricing presentation rules**
- Always quote the **standard price first** ($4,500/mo Growth), then present the founding rate ($2,000/mo, locked 12 months) as the design-partner exchange for feedback and a reference. The discount is earned, not a sign the product is cheap.
- Never discount below the tested founding rate to close a deal. If price is the blocker, trade scope (e.g., one service instead of two) or add value (extra rule tuning, a joint security review), rather than cutting price.
- No free pilots. A paid pilot filters for real budget and real pain.
- Annual prepay can be offered as a lever later (e.g., 12 months upfront at the locked founding rate), but only after the monthly price is validated.

### 4.2 What design partners trade for the founding rate
- Weekly 30-minute feedback session during the 90-day pilot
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
- **Vs. token spend:** KV-cache-safe compression targets 20–40% token savings on high-volume clinical and agent workloads. *(Internal hypothesis; quote a percentage externally only once ML Eval confirms it, otherwise say "we'll measure your before/after during the pilot.")* At $4,500/mo, a customer spending ~$11k–$22k+/mo on model APIs could see the license offset by savings alone.
- **Close line:** "Compliance is the reason to put this in. The token savings are what make it pay for itself."

---

## 5. Objection-by-Objection Sales Battlecard

Use on demo calls and in replies. Keep answers short, then ask a question back. Claims marked [BENCHMARK_TBD] must not be filled with a number until ML Eval measures it.

### #1 "We already have a BAA with Azure OpenAI / AWS Bedrock."
**Counter:**
- A BAA is a **legal contract** about how the cloud vendor handles data on its infrastructure. It does **not** stop accidental PHI leakage into prompts, application logs, third-party observability/eval tools, or abuse-monitoring pipelines.
- It does **not** give you multi-provider routing to Anthropic or OpenAI direct, or frontier models that aren't available on Azure/Bedrock. *(Confirm routing support with Engineering before claiming it; see §8.)*
- It gives you **zero** KV-cache-safe token compression and **zero** tamper-evident, prompt-level redaction audit logs.
- [BRAND] works at the prompt level, inside your VPC, and complements the BAA rather than replacing it.
**Ask back:** "Do your app logs, eval runs or tracing tools ever capture the prompts you send to the model?"

### #2 "You don't have SOC 2 Type II yet."
**Counter:**
- [BRAND] is a **self-hosted 7.8 MB distroless Docker binary that runs inside *your* VPC**. Zero customer data touches our servers, and there is zero outbound telemetry. *(Confirm "zero outbound telemetry" with Engineering; see §8.)*
- Backed by a **signed CycloneDX SBOM** and **ZERO listed NIST NVD CVEs** in v0.1 (`govulncheck` + NIST NVD API verified).
- Because no data leaves your environment, it clears vendor security review as **self-hosted infrastructure**, not as a SaaS data processor.
**Ask back:** "Would it help if your security team scanned the image and reviewed the SBOM and architecture under NDA before the pilot?"

### #3 "We can just build a Presidio / regex wrapper in-house."
**Counter:**
- A regex or Presidio wrapper takes roughly **2–4 engineer-months** to harden for streaming SSE, reversible literal vaulting, and the edge cases across the 18 HIPAA Safe Harbor identifier types, and then it needs ongoing maintenance.
- Naive wrappers often mutate prompt prefixes, which breaks Anthropic/OpenAI KV-cache hits and can **raise** your API bill.
- Measured detection recall and latency: [BENCHMARK_TBD].
**Ask back:** "Who would own and maintain that wrapper, and what else would they not be building?"

### #4 "Why is the repo private / not open source?"
**Counter:**
- [BRAND] is delivered as enterprise security software: a **private signed container registry**, a **full signed CycloneDX SBOM**, and an **architecture review under NDA**.
- **Full source inspection is available under NDA** for enterprise and design-partner audits.
- Private distribution also means signed releases and a controlled supply chain, which security teams value.
**Ask back:** "Would a guided source review under NDA satisfy your team's review process?"

### #5 "Will a proxy add latency or break streaming / tool calls?"
**Counter:**
- **7.8 MB pure-Go static binary** with **zero third-party routers**, **21/21 race tests passing**, and **366k SSE fuzz runs** on the streaming path.
- Zero Python runtime overhead.
- Backed by a **14-day synthetic PHI benchmark guarantee** against thresholds agreed in writing.
- Added latency: [X ms] p50 / [X ms] p95 [BENCHMARK_TBD].
**Ask back:** "Which of your flows stream or use tool calls? Let's include them in the synthetic benchmark."

### #6 "This is too expensive for a proxy."
**Counter:**
- Compare **$2,000–$4,500/mo** with **one senior engineer ($15k+/mo)** maintaining brittle redaction, plus the cost of **one HIPAA breach**.
- Add **20–40% token savings** on high-volume clinical/agent workloads *(internal hypothesis; use measured pilot numbers once available)*.
- You're buying a compliance control and an audit trail, not a utility proxy.
**Ask back:** "What would it cost your team to build, secure and maintain this internally over the next year?"

---

## 6. Sales & Demo Playbook

### 6.1 Demo flow (15–30 minutes, synthetic data only)
1. **Discovery (5 min):** Which LLM workflows touch PHI? Which providers? BAA with Azure/Bedrock? Where do prompts get logged? Who signs off on security?
2. **Live Docker run (10 min):** Start the 7.8 MB distroless container, send a synthetic patient record through it, show placeholders going out, exact values restored on the way back, and the hash-chained audit log entry.
3. **Security proof (5 min):** Show the signed CycloneDX SBOM, the `govulncheck` / NIST NVD scan result (zero listed CVEs in v0.1), and the data-flow diagram showing nothing leaves the VPC to [BRAND].
4. **Pricing (3 min):** Anchor on standard $4,500/mo, then present the Founding Design Partner rate ($2,000/mo, locked 12 months) in exchange for feedback and a reference. Log the reaction (§4.3).
5. **Next step:** NDA + eval license → private registry access → agree synthetic-PHI thresholds in writing → 14-day benchmark.

### 6.2 Security review pack (send under NDA)
- Deployment guide and architecture / data-flow documentation
- Signed CycloneDX SBOM and vulnerability scan results for the shipped release
- Audit-log format and tamper-evidence explanation
- Synthetic-PHI test harness
- Offer of guided source inspection for enterprise and design-partner audits

### 6.3 Objection handling
Use §5. Log the main objection for every call in the flinch-point log.

### 6.4 Stealth rules, including the 1-on-1 exception
- **Public channels stay company-only.** The website, company LinkedIn page, Reddit/community replies and all cold emails use the [BRAND] company voice. Never broadcast the founder's personal name or employer, never link a personal profile, and never reshare company posts from a personal account.
- **Private 1-on-1 exception:** once a **real, qualified prospect is engaged** (they replied positively or booked a demo), the founder **may share his personal LinkedIn privately 1-on-1** (e.g., in the demo invite, a follow-up email, or on the call) to close the trust gap on demos. This is a private trust step with one prospect, not a public announcement.
- Keep the employer out of it even in 1-on-1 sharing unless the founder decides otherwise; the goal is to show the person and track record behind the company.
- The code stays private. Share registry access and source inspection only under NDA.

---

## 7. Community Channel Notes (Reddit and niche forums)
- Reply only from a company handle (e.g., u/[brand] or "[BRAND] team"), never a personal account.
- Answer the technical question first (e.g., "how do I safely send PHI to Claude/OpenAI?" in r/HealthIT, r/LLMDevs, r/devops). Link the benchmark write-up only when it genuinely helps and the subreddit's self-promotion rules allow it.
- Safe proof points to cite publicly: 7.8 MB distroless Go binary, signed CycloneDX SBOM, zero listed NIST NVD CVEs in v0.1. Never quote compression or latency numbers until ML Eval finalizes them.

---

## 8. Open items before launch
1. Pick the brand name (recommended: **VaultPhi**). Then register the domains and replace \`[BRAND]\`.
2. ML Eval supplies real numbers for every \`[BENCHMARK_TBD]\`: token reduction %, p50/p95 added latency, detection recall, cache-hit comparison. Until then, keep the placeholders or remove the sentences.
3. Engineering confirms the provider endpoint compatibility list (FAQ Q1).
4. Choose a CAN-SPAM mailing address that doesn't reveal the founder.
5. Run the USPTO trademark screen on the chosen name.
6. Engineering re-runs \`govulncheck\` + NIST NVD scan on the exact release image shipped to design partners, and keeps a dated record, so the "zero listed CVEs" claim stays true on launch day.
7. Decide the price quoted on the landing page: this revision publishes the $2,000/mo founding rate. If price discovery on early calls moves it (§4.3), update §2.5 and any email that quotes a price.
8. Confirm with Engineering that "zero outbound telemetry" and "multi-provider routing to Anthropic/OpenAI direct" are accurate for v0.1 before saying them on calls or publishing them.
