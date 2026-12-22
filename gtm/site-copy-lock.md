# Locked Site Copy & Turnstile Form Spec — `redactphi.com` & `defaultsecured.com`
**Status:** CEO-approved (Mon Dec 21, 2026) · **Ready for static Cloudflare Pages build**
**Benchmarks source:** PR #7 merged onto `main` with formal @CSA sign-off (live Go + ONNX)
**Hard copy rules:**
- Never put the word **"free"** anywhere on the public site.
- Never claim 100% overall recall or "HIPAA certified / HIPAA compliant" as a product claim (say "designed to support HIPAA compliance programs").
- No founder name, personal links, public repo links, or third-party tracking pixels.
- Zero PHI accepted on any marketing surface.

---

## 1. `redactphi.com` — Phase 1 Hybrid Landing Page

### Page Meta
- **Title:** `RedactPHI by DefaultSecured | Self-Hosted PHI Redaction Gateway for LLM Apps`
- **Canonical:** `https://redactphi.com`
- **Description:** `Self-hosted Docker airlock in your VPC in front of OpenAI, Anthropic, and Google. Keep the BAA. Still never send PHI.`
- **Contact:** `security@redactphi.com`

### Top Telemetry Rail (Hero top bar)
- `FROM scratch · pure-Go core (2 deps)` · `NER sidecar: --network none` · `0 CVEs · 0 waivers` · `Fail-closed hipaa-strict`

### Section 1: Hero (Phase 1 Hybrid)
- **Eyebrow:** `RedactPHI by DefaultSecured`
- **Headline:** `Keep the BAA. Still never send PHI.`
- **Subhead:** `Self-hosted Docker proxy in your VPC in front of OpenAI, Anthropic, and Google. Swaps PHI for reversible RAM-only placeholders (§P1), compresses variable context without breaking prompt caches, and restores exact values in the stream.`
- **Primary CTA:** `Apply for a 30-Day Founding Alpha` → `#apply-alpha`
- **Secondary CTA:** `Inspect the Airlock Diff` → `#airlock-diff`
- **3-Stat Proof Strip:**
  1. **`98.37%`** — Live hybrid recall (`100%` Tier 1 · `100%` ICD-10/CPT on 275-prompt corpus)
  2. **`37.8 ms p50`** — Healthcare prose NER latency (`61.3 ms p95` · `586 MB` peak RSS)
  3. **`0 CVEs`** — Zero `.trivyignore` waivers · CycloneDX SBOM · keyed Cosign verification
- **Interactive Airlock Diff:** Side-by-side synthetic clinical note (never real PHI) showing inbound prompt → redacted outbound payload (`§P1` placeholders, intact system prefix) → restored streamed response (`100%` 1-byte SSE round-trip accuracy, `+37.8%` blended net token savings, `100%` KV-cache prefix stability).

### Section 2: Audit Receipts & Security Architecture
- **Heading:** `Built for security review, not a 9-month procurement stall.`
- **Cards / Proof Blocks:**
  - **Tamper-evident zero-PHI NDJSON audit logs:** Hash-chained record of every redaction decision written to your own storage. Latency and token-savings proof come straight from your logs — zero phone-home telemetry.
  - **`FROM scratch` pure-Go core:** Static binary (`CGO_ENABLED=0`), 2 direct Go dependencies (`golang.org/x/text`, `gopkg.in/yaml.v3`). No OS packages or Python/JS runtime.
  - **Isolated Tier 2 NER sidecar:** `--network none`, `--read-only`, `FROM scratch`; ONNX Runtime `v1.32.0` (`gliner_small-v2.1` INT8) + pure-Go DeBERTa-v2 SentencePiece tokenizer. Audited Debian 12 runtime libs (`libc6`, `libstdc++6`, `libgcc-s1`), 0 CVEs.
  - **Fail-closed `hipaa-strict`:** If the sidecar is unavailable, corrupt, or weakened, the gateway returns HTTP `503`, emits a zero-PHI `FAILED_CLOSED` audit event, and zeroizes the ephemeral RAM vault.
  - **Supply chain & private distribution:** Private signed Docker registry under NDA/evaluation license, CycloneDX SBOM, keyed Cosign digest verification, 0 listed CVEs across `govulncheck`, `trivy fs/image/sbom`, `gosec`, and `gitleaks`.

### Section 3: Founding Design Partner Program (30-Day Founding Alpha)
- **Heading:** `Founding Design Partner — $2,000/mo` *(standard $4,500/mo after)*
- **Sub-line:** `30-day VPC evaluation included for 3 qualifying healthcare teams — staging deploy within 7 days, direct engineering access, and a Day 31 choice to lock $2,000/mo for 12 months or walk away.`
- **What's Included:**
  - 30-day self-hosted VPC evaluation (up to 2 production services in 1 VPC deployment)
  - Private signed Docker registry access under NDA/eval license + CycloneDX SBOM + Cosign verification
  - Custom PHI/PII rule tuning for your clinical schema + direct engineering support
  - Tamper-evident zero-PHI NDJSON audit logs (zero phone-home telemetry)
- **Partner Commitments:**
  - Staging deploy within 7 days (`docker compose up` in your VPC on real staging or production traffic)
  - One 20-minute weekly feedback call during the 30-day evaluation
  - Permission to publish an anonymized case study once the gateway hits the agreed bar
- **Post-Alpha Production Tiers:**
  - **Growth / Production:** `$4,500/mo` (up to 5 services, HIPAA/PII packs, SIEM/S3 audit export, priority support)
  - **Enterprise / Regulated Scale:** `$6,500+/mo` (unlimited services, custom compliance policies, dedicated VPC support, source inspection under NDA)
  - **Agency / MSP Multi-Tenant:** `$3,500/mo base + $750/client VPC` (reusable deployment pattern across client VPCs)

### Section 4: Turnstile Founding Alpha Application Form (`#apply-alpha`)
- **Heading:** `Apply for a 30-Day Founding Alpha`
- **Subhead:** `Capped at 3 healthcare teams. We review applications within 2 business days.`
- **Fields:**
  1. `work_email` (email, required) — Work email
  2. `name` (text, required) — Name
  3. `company` (text, required) — Company
  4. `role` (select, required) — `CTO / VP Eng`, `Head of Engineering`, `Engineering Lead`, `Founder / Managing Partner (agency)`, `Security / Compliance`, `Other`
  5. `company_type` (select, required) — `Healthtech product team`, `Healthcare AI dev shop / agency`, `Other`
  6. `deploy_window` (select, required) — Label: *Can your team deploy to staging within 7 days?* Options: `Yes — ready this week`, `Yes — within 7 days`, `Evaluating for next month`
  7. `cloud_env` (select, optional) — `AWS`, `GCP`, `Azure`, `On-prem / Other`
  8. `providers` (checkbox multi-select, optional) — `OpenAI`, `Anthropic`, `Google`, `Self-hosted`, `Other`
  9. `first_workflow` (textarea, optional) — *Which workflow would you deploy first?*
  10. **Cloudflare Turnstile widget** (`cf-turnstile-response`, required, verified server-side in Cloudflare Pages Function / Worker before forwarding to `security@redactphi.com`)
- **Anti-PHI Notice (above submit):** `We only use this to reply about RedactPHI by DefaultSecured. Please do not enter patient data or PHI in this form.`
- **Submit Button:** `Apply for a 30-Day Founding Alpha`

### Footer (`redactphi.com`)
- `© 2026 DefaultSecured. RedactPHI is a product of DefaultSecured. · security@redactphi.com · defaultsecured.com`
- *Designed to support HIPAA compliance programs.*

---

## 2. `defaultsecured.com` — Parent Company Umbrella Page

### Page Meta
- **Title:** `DefaultSecured | Self-Hosted Compliance Infrastructure for AI`
- **Canonical:** `https://defaultsecured.com`
- **Description:** `DefaultSecured builds self-hosted, zero-egress security and compliance infrastructure for regulated AI teams.`

### Sections (minimal, credible corporate umbrella)
- **Hero:**
  - **Headline:** `DefaultSecured`
  - **Subhead:** `Self-hosted compliance infrastructure for regulated AI teams. Zero data retention, minimal attack surface, built for security review.`
- **Product Card:**
  - **Title:** `RedactPHI` — *Phase 1 Healthcare Product*
  - **Description:** `Self-hosted Docker airlock in your VPC that keeps PHI out of third-party LLM prompts while preserving prompt-cache prefixes and streaming accuracy. 98.37% live hybrid recall · 37.8 ms p50 · 0 CVEs.`
  - **Link:** `Explore RedactPHI →` (`https://redactphi.com`)
- **Contact & Security:** `security@defaultsecured.com` · `hello@defaultsecured.com`
- **Footer:** `© 2026 DefaultSecured. All rights reserved.`
- **Redirect note:** `defaultcybersecured.com` → 301 permanent redirect to `https://defaultsecured.com` (anti-spoof SPF `v=spf1 -all` + DMARC `p=reject`).
