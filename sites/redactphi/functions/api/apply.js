// Cloudflare Pages Function: POST /api/apply — Founding Alpha application intake.
// Flow: method/size/content-type checks -> origin check -> honeypot -> strict validation
//       -> server-side Turnstile verification -> forward to Resend or webhook.
// Privacy: never logs request bodies, field values, IPs, or tokens. Errors are generic.

const MAX_BODY_BYTES = 16 * 1024;
const TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const RESEND_URL = "https://api.resend.com/emails";
const UPSTREAM_TIMEOUT_MS = 8000;

const ALLOWED_HOSTS = new Set(["redactphi.com", "www.redactphi.com"]);

const ROLE = new Set([
  "CTO / VP Eng",
  "Head of Engineering",
  "Engineering Lead",
  "Founder / Managing Partner (agency)",
  "Security / Compliance",
  "Other",
]);
const COMPANY_TYPE = new Set([
  "Healthtech product team",
  "Healthcare AI dev shop / agency",
  "Other",
]);
const DEPLOY_WINDOW = new Set([
  "Yes — ready this week",
  "Yes — within 7 days",
  "Evaluating for next month",
]);
const CLOUD_ENV = new Set(["AWS", "GCP", "Azure", "On-prem / Other"]);
const PROVIDERS = new Set(["OpenAI", "Anthropic", "Google", "Self-hosted", "Other"]);
const KNOWN_FIELDS = new Set([
  "work_email", "name", "company", "role", "company_type", "deploy_window",
  "cloud_env", "providers", "first_workflow", "website_url", "cf-turnstile-response",
]);

const EMAIL_RE = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
const CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;
// Unicode line/paragraph separators and bidi override/isolate controls: reject (never stored or emailed).
const BIDI_SEP_RE = /[\u2028\u2029\u202A-\u202E\u2066-\u2069]/;

function json(status, body, extraHeaders) {
  return new Response(JSON.stringify(body), {
    status,
    headers: Object.assign(
      {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
      extraHeaders || {}
    ),
  });
}

const fail = (status, code) => json(status, { ok: false, error: code });
const accepted = () => json(200, { ok: true });

function cleanText(value, max, opts) {
  const multiline = !!(opts && opts.multiline);
  if (typeof value !== "string") return null;
  const v = value.normalize("NFC").trim();
  if (v.length === 0 || v.length > max) return null;
  if (CONTROL_RE.test(v)) return null;
  if (BIDI_SEP_RE.test(v)) return null;
  if (!multiline && /[\r\n]/.test(v)) return null;
  return v;
}

async function readBodyLimited(request) {
  const declared = request.headers.get("Content-Length");
  if (declared !== null && Number(declared) > MAX_BODY_BYTES) return { tooLarge: true };
  if (!request.body) return { text: "" };
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_BODY_BYTES) {
      try { await reader.cancel(); } catch (_) { /* ignore */ }
      return { tooLarge: true };
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) { buf.set(c, offset); offset += c.byteLength; }
  try {
    return { text: new TextDecoder("utf-8", { fatal: true }).decode(buf) };
  } catch (_) {
    return { badEncoding: true };
  }
}

function originAllowed(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return false; // browser-only endpoint: a missing Origin is rejected
  let u;
  try { u = new URL(origin); } catch (_) { return false; }
  if (ALLOWED_HOSTS.has(u.hostname) && u.protocol === "https:") return true;
  // Allow the Pages preview / local dev host serving this function.
  const self = new URL(request.url);
  return u.host === self.host && (self.hostname.endsWith(".pages.dev") || self.hostname === "localhost" || self.hostname === "127.0.0.1");
}

async function fetchWithTimeout(url, init) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), UPSTREAM_TIMEOUT_MS);
  try {
    return await fetch(url, Object.assign({}, init, { signal: ctrl.signal }));
  } finally {
    clearTimeout(t);
  }
}

function isPreviewHost(hostname) {
  return hostname.endsWith(".pages.dev") || hostname === "localhost" || hostname === "127.0.0.1";
}

// The Turnstile token must have been issued for the site it is submitted to.
function turnstileHostnameAllowed(hostname, request) {
  if (typeof hostname !== "string" || hostname === "") return false;
  const h = hostname.toLowerCase();
  const selfHost = new URL(request.url).hostname.toLowerCase();
  if (isPreviewHost(selfHost)) return h === selfHost; // preview / local dev: only its own hostname
  return ALLOWED_HOSTS.has(selfHost) && ALLOWED_HOSTS.has(h);
}

async function verifyTurnstile(secret, token, ip, request) {
  const form = new URLSearchParams();
  form.set("secret", secret);
  form.set("response", token);
  if (ip) form.set("remoteip", ip);
  const res = await fetchWithTimeout(TURNSTILE_VERIFY_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form.toString(),
  });
  if (res.status >= 500) return "unavailable"; // Turnstile outage: fail closed with 503
  if (!res.ok) return false;
  const data = await res.json();
  if (!data || data.success !== true) return false;
  if (!turnstileHostnameAllowed(data.hostname, request)) return false;
  return true;
}

function leadText(lead, meta) {
  return [
    "New 30-Day Founding Alpha application - redactphi.com",
    "",
    "Work email:    " + lead.work_email,
    "Name:          " + lead.name,
    "Company:       " + lead.company,
    "Role:          " + lead.role,
    "Company type:  " + lead.company_type,
    "Deploy window: " + lead.deploy_window,
    "Cloud env:     " + (lead.cloud_env || "(not provided)"),
    "Providers:     " + (lead.providers.length ? lead.providers.join(", ") : "(not provided)"),
    "",
    "Which workflow would you deploy first?",
    lead.first_workflow || "(not provided)",
    "",
    "Received (UTC): " + meta.received_utc,
    "Country:        " + (meta.country || "unknown"),
  ].join("\n");
}

async function forwardLead(env, lead, meta) {
  if (env.RESEND_API_KEY) {
    const to = env.LEAD_TO_EMAIL || "security@redactphi.com";
    const from = env.LEAD_FROM_EMAIL || "alpha-form@redactphi.com";
    const safeCompany = lead.company.replace(/[\r\n]/g, " ").slice(0, 80);
    const res = await fetchWithTimeout(RESEND_URL, {
      method: "POST",
      headers: {
        Authorization: "Bearer " + env.RESEND_API_KEY,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: "RedactPHI Alpha <" + from + ">",
        to: [to],
        reply_to: lead.work_email,
        subject: "Founding Alpha application - " + safeCompany,
        text: leadText(lead, meta),
      }),
    });
    return res.ok;
  }
  if (env.LEAD_WEBHOOK_URL) {
    let hook;
    try { hook = new URL(env.LEAD_WEBHOOK_URL); } catch (_) { return false; }
    if (hook.protocol !== "https:") return false;
    const res = await fetchWithTimeout(hook.toString(), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: "redactphi.com/apply-alpha", lead: lead, meta: meta }),
    });
    return res.ok;
  }
  return false; // no destination configured: fail closed rather than lose the lead silently
}

export async function onRequest(context) {
  const request = context.request;
  const env = context.env;

  if (request.method !== "POST") {
    return json(405, { ok: false, error: "method_not_allowed" }, { Allow: "POST" });
  }

  const ctype = (request.headers.get("Content-Type") || "").split(";")[0].trim().toLowerCase();
  if (ctype !== "application/json") return fail(415, "unsupported_media_type");

  if (!originAllowed(request)) return fail(403, "forbidden");

  const body = await readBodyLimited(request);
  if (body.tooLarge) return fail(413, "payload_too_large");
  if (body.badEncoding) return fail(400, "invalid_request");

  let data;
  try { data = JSON.parse(body.text); } catch (_) { return fail(400, "invalid_request"); }
  if (!data || typeof data !== "object" || Array.isArray(data)) return fail(400, "invalid_request");

  // Honeypot: silently drop bot submissions with a fake success.
  if (data.website_url !== undefined && data.website_url !== null && String(data.website_url).trim() !== "") {
    return accepted();
  }

  // Reject unexpected keys so arbitrary data cannot be smuggled into the lead email.
  for (const k of Object.keys(data)) {
    if (!KNOWN_FIELDS.has(k)) return fail(400, "invalid_request");
  }

  const lead = {
    work_email: cleanText(data.work_email, 254),
    name: cleanText(data.name, 120),
    company: cleanText(data.company, 160),
    role: typeof data.role === "string" ? data.role : null,
    company_type: typeof data.company_type === "string" ? data.company_type : null,
    deploy_window: typeof data.deploy_window === "string" ? data.deploy_window : null,
    cloud_env: "",
    providers: [],
    first_workflow: "",
  };

  if (!lead.work_email || !EMAIL_RE.test(lead.work_email)) return fail(400, "invalid_request");
  if (!lead.name || !lead.company) return fail(400, "invalid_request");
  if (!ROLE.has(lead.role) || !COMPANY_TYPE.has(lead.company_type) || !DEPLOY_WINDOW.has(lead.deploy_window)) {
    return fail(400, "invalid_request");
  }

  if (data.cloud_env !== undefined && data.cloud_env !== null && data.cloud_env !== "") {
    if (typeof data.cloud_env !== "string" || !CLOUD_ENV.has(data.cloud_env)) return fail(400, "invalid_request");
    lead.cloud_env = data.cloud_env;
  }

  if (data.providers !== undefined && data.providers !== null) {
    if (!Array.isArray(data.providers) || data.providers.length > PROVIDERS.size) return fail(400, "invalid_request");
    const seen = new Set();
    for (const p of data.providers) {
      if (typeof p !== "string" || !PROVIDERS.has(p) || seen.has(p)) return fail(400, "invalid_request");
      seen.add(p);
    }
    lead.providers = Array.from(seen);
  }

  if (data.first_workflow !== undefined && data.first_workflow !== null && data.first_workflow !== "") {
    const fw = cleanText(data.first_workflow, 2000, { multiline: true });
    if (fw === null) return fail(400, "invalid_request");
    lead.first_workflow = fw;
  }

  const token = data["cf-turnstile-response"];
  if (typeof token !== "string" || token.length === 0 || token.length > 2048) return fail(400, "verification_failed");

  if (!env.TURNSTILE_SECRET_KEY) {
    console.error("apply: turnstile secret not configured");
    return fail(503, "unavailable");
  }

  let verified = false;
  try {
    verified = await verifyTurnstile(env.TURNSTILE_SECRET_KEY, token, request.headers.get("CF-Connecting-IP"), request);
  } catch (_) {
    console.error("apply: turnstile verification error");
    return fail(503, "unavailable");
  }
  if (verified === "unavailable") {
    console.error("apply: turnstile verification unavailable");
    return fail(503, "unavailable");
  }
  if (!verified) return fail(403, "verification_failed");

  const meta = {
    received_utc: new Date().toISOString(),
    country: (request.cf && typeof request.cf.country === "string") ? request.cf.country : "",
  };

  let delivered = false;
  try {
    delivered = await forwardLead(env, lead, meta);
  } catch (_) {
    delivered = false;
  }
  if (!delivered) {
    console.error("apply: lead delivery failed");
    return fail(502, "delivery_failed");
  }

  return accepted();
}
