# Deploy checklist — redactphi.com & defaultsecured.com (Wed Dec 23, 2026)

Static Cloudflare Pages bundles, built from `/workspace/compliance-gateway-gtm/site-copy-lock.md` (CEO-approved Dec 21). Nothing has been deployed, no DNS has been changed, and no accounts or keys have been created. Every step below needs the CEO's go-ahead on the day.

## 0. Before deploy
- [ ] CSA formally reviews `redactphi/_headers`, `defaultsecured/_headers` and `redactphi/functions/api/apply.js`.
- [ ] Replace the Turnstile site key: in `redactphi/index.html`, change **both** occurrences of `REPLACE_WITH_TURNSTILE_SITE_KEY` (the `<meta name="turnstile-sitekey">` tag and the `data-sitekey` on `#turnstile-widget`). The meta tag is the one `app.js` reads.
- [ ] Local preview: `npx wrangler pages dev ./redactphi` (serves the static files plus `/api/apply`).

## 1. Cloudflare Pages projects (Direct Upload, no Git integration, so the private repo is never linked)
| Project | Upload folder | Custom domains |
|---|---|---|
| `redactphi` | `redactphi/` (includes `functions/api/apply.js`, which Pages picks up automatically) | `redactphi.com`, `www.redactphi.com` |
| `defaultsecured` | `defaultsecured/` | `defaultsecured.com`, `www.defaultsecured.com` |

```bash
npx wrangler pages deploy ./redactphi --project-name redactphi
npx wrangler pages deploy ./defaultsecured --project-name defaultsecured
```
Direct Upload keeps source control out of the Pages project. Do not connect GitHub.

## 2. Turnstile
- [ ] Create a Turnstile widget (Managed mode) for hostnames `redactphi.com` and `www.redactphi.com`.
- [ ] Put the **site key** into `index.html` (step 0). Store the **secret key** only as a Pages secret (below).

## 3. Pages environment variables / secrets (project `redactphi`, Production and Preview)
| Name | Required | Value / notes |
|---|---|---|
| `TURNSTILE_SECRET_KEY` | **Yes** (secret) | Turnstile widget secret. If it is missing, `/api/apply` returns 503 and accepts nothing. |
| `RESEND_API_KEY` | One of these two (secret) | Sends the lead email through Resend. Takes priority if both are set. The sending domain must be verified in Resend. |
| `LEAD_WEBHOOK_URL` | Alternative (secret) | HTTPS webhook that receives `{ source, lead, meta }` as JSON. Used only when `RESEND_API_KEY` is not set. |
| `LEAD_FROM_EMAIL` | Optional | Defaults to `alpha-form@redactphi.com`. Sent as `RedactPHI Alpha <…>`. |
| `LEAD_TO_EMAIL` | Optional | Defaults to `security@redactphi.com`. `Reply-To` is set to the applicant's work email. |

If neither delivery target is configured, the function returns 502 so the applicant sees an error instead of a lead being lost silently.

## 4. DNS / redirects (Cloudflare zone rules)
- [ ] `defaultcybersecured.com` (apex + `www`): **301** → `https://defaultsecured.com`. Add anti-spoof mail records: TXT `v=spf1 -all` and `_dmarc` `v=DMARC1; p=reject`. This domain never sends or receives mail.
- [ ] `getredactphi.com` (apex + `www`): **301** → `https://redactphi.com`. This is a cold-outbound sending domain, so its SPF/DKIM/DMARC follow the sending-domain plan, not the anti-spoof set.
- [ ] `www.redactphi.com` → `https://redactphi.com` and `www.defaultsecured.com` → `https://defaultsecured.com` (301).
- [ ] Enable "Always Use HTTPS" and HSTS in the zone. The `_headers` files already send HSTS with preload.

## 5. Post-deploy verification
```bash
curl -sI https://redactphi.com/ | grep -iE 'content-security|strict-transport|x-frame|referrer|permissions|cross-origin'
curl -sI https://defaultsecured.com/ | grep -iE 'content-security|strict-transport'
curl -s -o /dev/null -w '%{http_code}\n' https://redactphi.com/api/apply                       # expect 405
curl -s -X POST -H 'Content-Type: application/json' -d '{}' https://redactphi.com/api/apply    # expect 400
curl -sI https://defaultcybersecured.com/ | head -3                                            # expect 301 -> defaultsecured.com
curl -sI https://getredactphi.com/ | head -3                                                   # expect 301 -> redactphi.com
```
- [ ] Submit one real test application through the live form with a company mailbox. Confirm it arrives at `security@redactphi.com`, and that replying goes to the applicant.
- [ ] Check the browser console on both sites for CSP violations, and confirm the Turnstile widget renders.
- [ ] Run both sites through securityheaders.com or Mozilla Observatory and send the results to CSA.
