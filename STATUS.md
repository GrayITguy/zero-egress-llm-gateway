# Project Status — Phase 1

_Last updated: 2026-12-21 (ET). Brand locked: **RedactPHI** (`redactphi.com`) by **DefaultSecured** (`defaultsecured.com`). Repo codename: `cag-core` (private)._

| Area | Owner | State |
|---|---|---|
| Brand | CEO | **Locked:** **RedactPHI** (`redactphi.com`) by **DefaultSecured** (`defaultsecured.com`). Defensive `defaultcybersecured.com` and outbound `getredactphi.com` redirect/sending plan in `sites/DEPLOY.md`. |
| `gateway/` | PSE | **PRs #3–#7 merged to `main` with formal CSA sign-off.** Pure-Go `FROM scratch` core; `--network none` ONNX INT8 NER sidecar; **98.37% live hybrid recall**, **100% Tier 1**, **100% ICD-10/CPT**; **37.8 ms p50** healthcare prose; **+37.8% blended net token savings**; **0 CVEs / 0 waivers**. |
| `compliance/` | CSA | **Week 1 Trust Pack complete.** CSA formal sign-off on PRs #3–#7. Static sites `_headers` and Turnstile function (`sites/redactphi/functions/api/apply.js`) under CSA review. |
| `eval/` | MLC | **275-prompt HIPAA corpus and live Go + ONNX parity verified** (beating the Python reference). |
| `gtm/` | GTM | `week1-launch-kit.md` and `site-copy-lock.md` synced to PR #7 numbers and the 30-day Founding Alpha terms. Outreach target **~Jan 10–12, 2027**. |
| `sites/` | CTO | Static Cloudflare Pages bundles for `redactphi.com` and `defaultsecured.com` built and verified (see `sites/DEPLOY.md`). **Direct Upload only**; no GitHub link to Cloudflare. Not deployed yet. |

## Open items

- CSA review of `sites/redactphi/_headers`, `sites/defaultsecured/_headers` and `sites/redactphi/functions/api/apply.js`.
- CEO approval, then Cloudflare Pages Direct Upload and DNS cutover (planned Wed Dec 23, 2026) per `sites/DEPLOY.md`.
- Replace `REPLACE_WITH_TURNSTILE_SITE_KEY` and choose the lead delivery route (Resend vs. webhook) before deploy.
- Email warmup on `getredactphi.com`; no outbound outreach before ~Jan 10–12, 2027.
