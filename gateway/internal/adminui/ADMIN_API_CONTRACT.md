# Zero-Egress LLM Gateway — Admin Console API Contract (`/admin/api/*`)

**Status:** Locked Milestone 1 Contract (Frontend <-> Systems Engineering <-> Compliance & Security)  
**Admin Console Listener:** Loopback-only (`GATEWAY_ADMIN_CONSOLE_LISTEN_ADDR`, default `127.0.0.1:8081`; metrics/health listener is `GATEWAY_ADMIN_LISTEN_ADDR`, default `127.0.0.1:9090`)  
**Mount Layout:**
- Static SPA: `/admin/*` served by `adminui.NewHandler()` (`//go:embed dist/*`)
- Auth & Session API: `/admin/api/login`, `/admin/api/logout`, `/admin/api/session`
- Admin v1 Data & Control API: `/admin/api/v1/*` (shares `Path=/admin` cookie scope)
- Existing health/metrics: `GET /healthz`, `GET /metrics`

---

## 1. Security, Session Auth & CSRF Gates

1. **Loopback-Only Bind:** Admin listener binds to `127.0.0.1:8081` by default; non-loopback binds fail closed unless explicitly configured and TLS-terminated.
2. **Cookie Session Auth (`Path=/admin`):**
   - `POST /admin/api/login` exchanges `GATEWAY_ADMIN_TOKEN` (verified via `subtle.ConstantTimeCompare`) for an opaque random session cookie:
     `Set-Cookie: gateway_admin_session=<opaque>; Path=/admin; HttpOnly; SameSite=Strict; Max-Age=3600` (plus `; Secure` under TLS).
   - Browser SPA sends `credentials: "same-origin"` on every `fetch` call, clears the password input immediately on submit, and **never** stores tokens in `localStorage`, `sessionStorage`, or JS globals.
   - `POST /admin/api/logout` revokes the session and clears the cookie (`204 No Content`).
   - `GET /admin/api/session` returns `200 {"authenticated":true,"expires_at":"RFC3339"}` or `401`.
3. **CSRF Defense on Mutating Calls (`POST`, `PUT`, `PATCH`, `DELETE`):**
   - Every mutating request MUST include `Content-Type: application/json` and `X-Gateway-Admin-CSRF: 1`.
   - Server verifies `Sec-Fetch-Site: same-origin` when present.
4. **Zero-Plaintext & Canonical Placeholder Invariants:**
   - Responses **never** include raw API keys, raw prompts/completions, raw PHI/PII values, or ephemeral RAM vault contents.
   - Canonical reversible placeholders: `§P1` (per-request) and `§a7f3c910` (session). Irreversible markers: `[[PII:<ENTITY>_REDACTED]]`.
5. **Exact Security Headers (enforced on SPA & API):**
   - `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'`
   - `X-Content-Type-Options: nosniff`
   - `X-Frame-Options: DENY`
   - `Referrer-Policy: no-referrer`
   - `Cache-Control: no-store`

---

## 2. Endpoints

### 2.1 Auth & Session
- `POST /admin/api/login` — Request: `{"token":"..."}` -> `200 {"authenticated":true,"expires_at":"RFC3339"}` or `401`.
- `POST /admin/api/logout` — Headers: `Content-Type: application/json`, `X-Gateway-Admin-CSRF: 1` -> `204 No Content`.
- `GET /admin/api/session` -> `200 {"authenticated":true,"expires_at":"RFC3339"}` or `401`.

### 2.2 `GET /admin/api/v1/summary?window=1h|24h|48h|7d`
```json
{
  "window": "24h",
  "total_requests": 42180,
  "redacted_requests": 14892,
  "blocked_requests": 37,
  "shadow_requests": 1240,
  "fail_closed_requests": 0,
  "rehydrated_tokens": 3842900,
  "latency_ms": { "p50": 4.2, "p95": 11.8, "exact": true },
  "active_sse_streams": 14,
  "active_sessions": 0,
  "entities_by_type": { "PERSON": 4310, "MRN": 3184, "DOB": 2405, "SSN": 1120 },
  "entities_by_tier": { "tier1": 8177, "tier2": 6715 },
  "health": {
    "uptime_seconds": 418920,
    "zero_egress_verified": true,
    "image_digest": "sha256:9d4f2b8a7c1e6f03d5a8b9c2e4f7a1b3c5d6e8f0a2b4c6d8e0f1a3b5c7d9e1f2",
    "cosign_verified": true,
    "audit_verify_status": "PASS",
    "audit_chain_head": "sha256:7f1a9c3e5b7d9f1a3c5e7b9d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f9a",
    "vault_mode": "ram-only"
  }
}
```
*Note:* `audit_verify_status` is `"PASS" | "FAIL" | "EMPTY"`. In unattested local dev runs, `image_digest` may be `""` and `cosign_verified` may be `false` (rendered as `Unverified / Local Dev`).

### 2.3 `GET /admin/api/v1/entities?window=24h|48h|7d`
```json
{
  "window": "24h",
  "total": 8614,
  "entities": [
    { "entity_type": "PERSON", "tier": "tier2", "action": "REDACT_REVERSIBLE", "count": 4310 },
    { "entity_type": "MRN", "tier": "tier1", "action": "REDACT_REVERSIBLE", "count": 3184 },
    { "entity_type": "SSN", "tier": "tier1", "action": "REDACT_IRREVERSIBLE", "count": 1120 }
  ]
}
```

### 2.4 `GET /admin/api/v1/usage?window=24h|48h|7d`
```json
{
  "window": "24h",
  "by_model": [
    {
      "provider": "openai",
      "model": "gpt-4o",
      "requests": 16890,
      "prompt_tokens": 9420000,
      "completion_tokens": 3180000,
      "tokens_saved": 1438900,
      "estimated_usd_saved": 1438.90
    }
  ],
  "by_key": [
    {
      "key_id": "k_8f3a1c",
      "label": "ehr-prod",
      "tenant_id": "t_clinic",
      "pack": "hipaa-phi",
      "mode": "redact",
      "requests": 18420,
      "redacted_entities": 6840,
      "tokens_saved": 1720400,
      "estimated_usd_saved": 1892.44
    }
  ]
}
```

### 2.5 `GET /admin/api/v1/keys` & `PUT /admin/api/v1/keys/{key_id}/mode`
- `GET /admin/api/v1/keys`:
```json
{
  "keys": [
    {
      "key_id": "k_8f3a1c",
      "label": "ehr-prod",
      "tenant_id": "t_clinic",
      "packs": ["hipaa-phi"],
      "regulated": true,
      "mode": "redact"
    }
  ]
}
```
- `PUT /admin/api/v1/keys/{key_id}/mode`:
  - Headers: `Content-Type: application/json`, `X-Gateway-Admin-CSRF: 1`
  - Body: `{"mode":"redact"|"block"|"shadow-audit"}`
  - Returns `200` updated key object, or `403`/`409` when attempting `shadow-audit` on a `regulated: true` pack without explicit non-regulated opt-in (`shadow_ack_active`).

### 2.6 `GET /admin/api/v1/policies` & `PUT /admin/api/v1/policies/active`
- `GET /admin/api/v1/policies`:
```json
{
  "active_packs": ["hipaa-phi"],
  "available_packs": [
    {
      "id": "hipaa-phi",
      "name": "HIPAA PHI",
      "description": "HIPAA Safe Harbor PHI protection pack",
      "regulated": true,
      "ner_required": true,
      "audit_required": true,
      "version_hash": "sha256:4a8c1e3b5d7f9a2c4e6b8d0f1a3c5e7b9d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c"
    }
  ],
  "precedence": "BLOCK > REDACT > SHADOW > ALLOW"
}
```
- `PUT /admin/api/v1/policies/active` (`{"pack":"hipaa-phi"}` or `{"packs":["hipaa-phi","finserv-pci"]}`): live pack switch enforcing the regulated non-downgrade lock (returns `403`/`409` if attempting to downgrade from a `regulated: true` pack set to a non-regulated pack set).

### 2.7 `GET /admin/api/v1/shadow-roi?window=48h`
```json
{
  "window": "48h",
  "shadow_requests": 84360,
  "would_have_redacted_total": 29784,
  "would_have_blocked_total": 74,
  "by_entity": { "PERSON": 8620, "MRN": 6368, "DOB": 4810, "SSN": 2240 },
  "projected_tokens_saved": 7685800,
  "projected_usd_saved": 8256.90
}
```

### 2.8 `POST /admin/api/v1/evidence-pack`
- Headers: `Content-Type: application/json`, `X-Gateway-Admin-CSRF: 1`
- Body (optional window): `{"from":"RFC3339","to":"RFC3339"}`
- Response (`200 OK`): `Content-Type: application/zip`, `Content-Disposition: attachment; filename="evidence-pack-<ts>.zip"`
- Deterministic `.zip` contents:
  1. `manifest.json`
  2. `audit-slice.ndjson`
  3. `verification-report.json` (offline `gateway-audit-verify` report)
  4. `policy-snapshot.yaml`
  5. `manifest.sig`
