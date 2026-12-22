/* RedactPHI by DefaultSecured — Airlock Diff + Founding Alpha form.
   No inline handlers; all DOM writes use text nodes (no innerHTML). */
(function () {
  "use strict";

  /* ---------- Airlock Diff ---------- */
  var SAMPLES = [
    {
      inbound: [
        ["k", "system:"], ["t", " "], ["sys", "You are a clinical summarizer. Return a 3-line discharge summary and follow-up plan."], ["t", "\n"],
        ["k", "user:"], ["t", " Discharge summary for "], ["phi", "Margaret Ellison"], ["t", ", DOB "], ["phi", "03/14/1958"],
        ["t", ", MRN "], ["phi", "MRN-448201"], ["t", ". Seen "], ["phi", "11/02/2026"], ["t", " at "], ["phi", "Lakeside Regional"],
        ["t", ". Dx E11.9 type 2 diabetes, CPT 99214. Callback "], ["phi", "(404) 555-0142"], ["t", ". Follow-up in 2 weeks with endocrinology."]
      ],
      outbound: [
        ["k", "system:"], ["t", " "], ["sys", "You are a clinical summarizer. Return a 3-line discharge summary and follow-up plan."], ["t", " "], ["cache", "← cache-stable prefix, unchanged"], ["t", "\n"],
        ["k", "user:"], ["t", " D/C summ for "], ["ph", "§P1"], ["t", ", DOB "], ["ph", "§P2"], ["t", ", MRN "], ["ph", "§P3"],
        ["t", ". Seen "], ["ph", "§P4"], ["t", " at "], ["ph", "§P5"], ["t", ". Dx E11.9 T2DM, CPT 99214. Callback "], ["ph", "§P6"], ["t", ". F/U 2 wks w/ endo."]
      ],
      restored: [
        ["t", "1. "], ["ph", "§P1"], ["t", " (DOB "], ["ph", "§P2"], ["t", ") discharged "], ["ph", "§P4"], ["t", " from "], ["ph", "§P5"], ["t", "; T2DM stable.\n"],
        ["t", "2. Continue current regimen; endocrinology follow-up in 2 weeks.\n"],
        ["t", "3. Callback number on file: "], ["ph", "§P6"], ["t", ".\n"],
        ["arrow", "──────── restore in stream (1-byte SSE) ────────"], ["t", "\n"],
        ["t", "1. "], ["restored", "Margaret Ellison"], ["t", " (DOB "], ["restored", "03/14/1958"], ["t", ") discharged "], ["restored", "11/02/2026"], ["t", " from "], ["restored", "Lakeside Regional"], ["t", "; T2DM stable.\n"],
        ["t", "2. Continue current regimen; endocrinology follow-up in 2 weeks.\n"],
        ["t", "3. Callback number on file: "], ["restored", "(404) 555-0142"], ["t", "."]
      ]
    },
    {
      inbound: [
        ["k", "system:"], ["t", " "], ["sys", "You are a prior-authorization assistant. Draft a concise medical-necessity justification."], ["t", "\n"],
        ["k", "user:"], ["t", " Prior auth for "], ["phi", "Daniel Okafor"], ["t", ", DOB "], ["phi", "07/22/1971"], ["t", ", member ID "], ["phi", "MBR-7730152"],
        ["t", ". Ordered "], ["phi", "10/28/2026"], ["t", " by "], ["phi", "Dr. Priya Raman"], ["t", " (NPI "], ["phi", "1487203956"], ["t", "). Dx M54.5 low back pain; CPT 72148 MRI lumbar spine. Failed 6 weeks PT. Email "], ["phi", "d.okafor@example.com"], ["t", "."]
      ],
      outbound: [
        ["k", "system:"], ["t", " "], ["sys", "You are a prior-authorization assistant. Draft a concise medical-necessity justification."], ["t", " "], ["cache", "← cache-stable prefix, unchanged"], ["t", "\n"],
        ["k", "user:"], ["t", " Prior auth for "], ["ph", "§P1"], ["t", ", DOB "], ["ph", "§P2"], ["t", ", member ID "], ["ph", "§P3"],
        ["t", ". Ordered "], ["ph", "§P4"], ["t", " by "], ["ph", "§P5"], ["t", " (NPI "], ["ph", "§P6"], ["t", "). Dx M54.5 low back pain; CPT 72148 MRI lumbar spine. Failed 6 wks PT. Email "], ["ph", "§P7"], ["t", "."]
      ],
      restored: [
        ["t", "Medical necessity: "], ["ph", "§P1"], ["t", " (DOB "], ["ph", "§P2"], ["t", ") presents with persistent low back pain (M54.5) after 6 weeks of PT without improvement. MRI lumbar spine (CPT 72148) is requested by "], ["ph", "§P5"], ["t", ".\n"],
        ["arrow", "──────── restore in stream (1-byte SSE) ────────"], ["t", "\n"],
        ["t", "Medical necessity: "], ["restored", "Daniel Okafor"], ["t", " (DOB "], ["restored", "07/22/1971"], ["t", ") presents with persistent low back pain (M54.5) after 6 weeks of PT without improvement. MRI lumbar spine (CPT 72148) is requested by "], ["restored", "Dr. Priya Raman"], ["t", "."]
      ]
    },
    {
      inbound: [
        ["k", "system:"], ["t", " "], ["sys", "You are a claims triage agent. Classify denial risk and cite the reason."], ["t", "\n"],
        ["k", "user:"], ["t", " {\"claim_id\": \""], ["phi", "CLM-2026-118420"], ["t", "\", \"patient\": \""], ["phi", "Rosa Delgado"],
        ["t", "\", \"dob\": \""], ["phi", "1951-01-09"], ["t", "\", \"address\": \""], ["phi", "418 Peachtree Demo Ln, Atlanta, GA 30309"],
        ["t", "\", \"service_date\": \""], ["phi", "2026-10-15"], ["t", "\", \"icd10\": \"I50.9\", \"cpt\": \"93000\", \"charge_usd\": 412.00}"]
      ],
      outbound: [
        ["k", "system:"], ["t", " "], ["sys", "You are a claims triage agent. Classify denial risk and cite the reason."], ["t", " "], ["cache", "← cache-stable prefix, unchanged"], ["t", "\n"],
        ["k", "user:"], ["t", " {\"claim_id\": \""], ["ph", "§P1"], ["t", "\", \"patient\": \""], ["ph", "§P2"],
        ["t", "\", \"dob\": \""], ["ph", "§P3"], ["t", "\", \"address\": \""], ["ph", "§P4"],
        ["t", "\", \"service_date\": \""], ["ph", "§P5"], ["t", "\", \"icd10\": \"I50.9\", \"cpt\": \"93000\", \"charge_usd\": 412.00}"]
      ],
      restored: [
        ["t", "{\"claim_id\": \""], ["ph", "§P1"], ["t", "\", \"denial_risk\": \"low\", \"reason\": \"ICD-10 I50.9 supports CPT 93000; patient "], ["ph", "§P2"], ["t", " documented.\"}\n"],
        ["arrow", "──────── restore in stream (1-byte SSE) ────────"], ["t", "\n"],
        ["t", "{\"claim_id\": \""], ["restored", "CLM-2026-118420"], ["t", "\", \"denial_risk\": \"low\", \"reason\": \"ICD-10 I50.9 supports CPT 93000; patient "], ["restored", "Rosa Delgado"], ["t", " documented.\"}"]
      ]
    }
  ];

  var FAULT = {
    outbound: [
      ["fail", "HTTP/1.1 503 Service Unavailable"], ["t", "\n"],
      ["zero", "reason:"], ["t", " ner_sidecar_unavailable\n"],
      ["zero", "policy:"], ["t", " hipaa-strict (fail-closed)\n\n"],
      ["fail", "✗ Nothing forwarded upstream"], ["t", "\n"],
      ["t", "Upstream egress: "], ["fail", "0 bytes"], ["t", "\nProvider call: not attempted"]
    ],
    restored: [
      ["zero", "audit event:"], ["t", " "], ["fail", "FAILED_CLOSED"], ["t", " (zero-PHI)\n"],
      ["zero", "http_status:"], ["t", " 503\n"],
      ["zero", "ram_vault:"], ["t", " "], ["fail", "zeroized"], ["t", "\n"],
      ["zero", "upstream_egress:"], ["t", " none\n\n"],
      ["t", "Caller receives 503 and retries or alerts; the request is never passed through unredacted."]
    ]
  };

  function renderTokens(el, tokens) {
    while (el.firstChild) el.removeChild(el.firstChild);
    var code = document.createElement("code");
    tokens.forEach(function (tok) {
      var kind = tok[0], text = tok[1], node;
      if (kind === "t") {
        node = document.createTextNode(text);
      } else if (kind === "phi") {
        node = document.createElement("mark");
        node.className = "phi";
        node.textContent = text;
      } else {
        node = document.createElement("span");
        node.className = kind;
        node.textContent = text;
      }
      code.appendChild(node);
    });
    el.appendChild(code);
  }

  function initAirlock() {
    var root = document.getElementById("airlock-diff");
    if (!root) return;
    var inbound = document.getElementById("panel-inbound");
    var outbound = document.getElementById("panel-outbound");
    var restored = document.getElementById("panel-restored");
    var status = document.getElementById("airlock-status");
    var metrics = document.getElementById("airlock-metrics");
    var faultBtn = document.getElementById("fault-toggle");
    var chips = Array.prototype.slice.call(root.querySelectorAll(".chip[data-sample]"));
    var heads = root.querySelectorAll(".panel-head h3");
    var tags = root.querySelectorAll(".panel-head .panel-tag");
    var healthyTitles = [heads[0].textContent, heads[1].textContent, heads[2].textContent];
    var healthyTags = [tags[1].textContent, tags[2].textContent];
    var healthyMetrics = Array.prototype.map.call(metrics.children, function (li) { return li.cloneNode(true); });
    var current = 0;
    var fault = false;

    function setStatus(pillClass, pillText, detailTokens) {
      while (status.firstChild) status.removeChild(status.firstChild);
      var pill = document.createElement("span");
      pill.className = "status-pill " + pillClass;
      pill.textContent = pillText;
      status.appendChild(pill);
      status.appendChild(document.createTextNode(" "));
      var detail = document.createElement("span");
      detail.className = "status-text";
      detailTokens.forEach(function (t) {
        if (t[0] === "code") {
          var c = document.createElement("code");
          c.textContent = t[1];
          detail.appendChild(c);
        } else {
          detail.appendChild(document.createTextNode(t[1]));
        }
      });
      status.appendChild(detail);
    }

    function render() {
      var s = SAMPLES[current];
      renderTokens(inbound, s.inbound);
      chips.forEach(function (c) {
        c.setAttribute("aria-pressed", Number(c.getAttribute("data-sample")) === current ? "true" : "false");
        c.disabled = fault;
      });
      faultBtn.setAttribute("aria-pressed", fault ? "true" : "false");
      root.classList.toggle("is-fault", fault);
      metrics.classList.toggle("is-fault", fault);

      if (fault) {
        renderTokens(outbound, FAULT.outbound);
        renderTokens(restored, FAULT.restored);
        heads[1].textContent = "Upstream egress blocked";
        heads[2].textContent = "Fail-closed audit + vault state";
        tags[1].textContent = "zero egress";
        tags[2].textContent = "customer-owned log";
        setStatus("status-fail", root.getAttribute("data-fault"), [
          ["t", "NER sidecar offline · policy "], ["code", "hipaa-strict"],
          ["t", " · HTTP "], ["code", "503 Service Unavailable"],
          ["t", " · zero-PHI "], ["code", "FAILED_CLOSED"],
          ["t", " audit event · RAM vault zeroized · zero upstream egress"]
        ]);
        metrics.textContent = "";
        [["503", " returned to caller"], ["FAILED_CLOSED", " zero-PHI audit event"], ["0 bytes", " sent upstream"]].forEach(function (m) {
          var li = document.createElement("li");
          var c = document.createElement("code");
          c.textContent = m[0];
          li.appendChild(c);
          li.appendChild(document.createTextNode(m[1]));
          metrics.appendChild(li);
        });
      } else {
        renderTokens(outbound, s.outbound);
        renderTokens(restored, s.restored);
        heads[1].textContent = healthyTitles[1];
        heads[2].textContent = healthyTitles[2];
        tags[1].textContent = healthyTags[0];
        tags[2].textContent = healthyTags[1];
        setStatus("status-ok", root.getAttribute("data-healthy"), [
          ["t", "Sidecar online · policy "], ["code", "hipaa-strict"], ["t", " · request forwarded as redacted payload"]
        ]);
        metrics.textContent = "";
        healthyMetrics.forEach(function (li) { metrics.appendChild(li.cloneNode(true)); });
      }
    }

    chips.forEach(function (c) {
      c.addEventListener("click", function () {
        if (fault) return;
        var i = Number(c.getAttribute("data-sample"));
        if (i >= 0 && i < SAMPLES.length) { current = i; render(); }
      });
    });
    faultBtn.addEventListener("click", function () { fault = !fault; render(); });
    render();
  }

  /* ---------- Founding Alpha application form ---------- */
  var EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
  var PERSONAL_DOMAINS = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "icloud.com", "proton.me", "protonmail.com"];

  function initTurnstile() {
    var box = document.getElementById("turnstile-widget");
    if (!box) return;
    var meta = document.querySelector('meta[name="turnstile-sitekey"]');
    var sitekey = (meta && meta.getAttribute("content")) || box.getAttribute("data-sitekey");
    var tries = 0;
    (function attempt() {
      if (window.turnstile && typeof window.turnstile.render === "function") {
        if (!sitekey || sitekey === "REPLACE_WITH_TURNSTILE_SITE_KEY") {
          var note = document.createElement("p");
          note.className = "form-note";
          note.textContent = "Verification widget not configured yet.";
          box.appendChild(note);
          return;
        }
        window.turnstile.render(box, { sitekey: sitekey, theme: "dark" });
        return;
      }
      if (tries++ < 100) setTimeout(attempt, 100);
    })();
  }

  function setError(id, msg) {
    var el = document.getElementById("err-" + id);
    var input = document.getElementById(id);
    if (el) el.textContent = msg || "";
    if (input) {
      if (msg) input.setAttribute("aria-invalid", "true");
      else input.removeAttribute("aria-invalid");
    }
  }

  function initForm() {
    var form = document.getElementById("apply-form");
    if (!form) return;
    var statusEl = document.getElementById("form-status");
    var submitBtn = document.getElementById("apply-submit");

    function showStatus(kind, msg) {
      statusEl.className = "form-status" + (kind ? " is-" + kind : "");
      statusEl.textContent = msg;
    }

    function validate(data) {
      var ok = true, firstBad = null;
      function bad(id, msg) { setError(id, msg); ok = false; if (!firstBad) firstBad = document.getElementById(id); }
      ["work_email", "name", "company", "role", "company_type", "deploy_window"].forEach(function (k) { setError(k, ""); });
      setError("turnstile", "");

      var email = data.work_email.trim();
      if (!email) bad("work_email", "Work email is required.");
      else if (!EMAIL_RE.test(email) || email.length > 254) bad("work_email", "Enter a valid work email.");
      else if (PERSONAL_DOMAINS.indexOf(email.split("@")[1].toLowerCase()) !== -1) bad("work_email", "Please use your work email address.");
      if (!data.name.trim()) bad("name", "Name is required.");
      if (!data.company.trim()) bad("company", "Company is required.");
      if (!data.role) bad("role", "Select your role.");
      if (!data.company_type) bad("company_type", "Select your company type.");
      if (!data.deploy_window) bad("deploy_window", "Select a deploy window.");
      if (!data["cf-turnstile-response"]) { setError("turnstile", "Please complete the verification check."); ok = false; }
      if (firstBad) firstBad.focus();
      return ok;
    }

    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var fd = new FormData(form);
      var widget = document.getElementById("turnstile-widget");
      var tokenInput = form.querySelector('[name="cf-turnstile-response"]');
      var data = {
        work_email: String(fd.get("work_email") || ""),
        name: String(fd.get("name") || ""),
        company: String(fd.get("company") || ""),
        role: String(fd.get("role") || ""),
        company_type: String(fd.get("company_type") || ""),
        deploy_window: String(fd.get("deploy_window") || ""),
        cloud_env: String(fd.get("cloud_env") || ""),
        providers: fd.getAll("providers").map(String),
        first_workflow: String(fd.get("first_workflow") || ""),
        website_url: String(fd.get("website_url") || ""),
        "cf-turnstile-response": tokenInput ? String(tokenInput.value || "") : (widget ? String(widget.getAttribute("data-token") || "") : "")
      };

      showStatus("", "");
      if (!validate(data)) { showStatus("error", "Please fix the highlighted fields."); return; }

      submitBtn.disabled = true;
      showStatus("", "Submitting your application…");

      fetch("/api/apply", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        body: JSON.stringify(data),
        credentials: "same-origin"
      }).then(function (res) {
        return res.json().catch(function () { return {}; }).then(function (body) { return { res: res, body: body }; });
      }).then(function (r) {
        if (r.res.ok && r.body && r.body.ok) {
          form.reset();
          if (window.turnstile) { try { window.turnstile.reset(); } catch (e) { /* ignore */ } }
          showStatus("success", "Thank you. Your application was received. We review applications within 2 business days and will reply from security@redactphi.com.");
        } else if (r.res.status === 400 || r.res.status === 403) {
          if (window.turnstile) { try { window.turnstile.reset(); } catch (e) { /* ignore */ } }
          showStatus("error", "We couldn't verify your submission. Please complete the verification check again and retry.");
        } else if (r.res.status === 429) {
          showStatus("error", "Too many attempts. Please wait a minute and try again.");
        } else {
          showStatus("error", "Something went wrong on our side. Please try again, or email security@redactphi.com.");
        }
      }).catch(function () {
        showStatus("error", "Network error. Please check your connection and try again, or email security@redactphi.com.");
      }).then(function () {
        submitBtn.disabled = false;
      });
    });
  }

  function boot() {
    initAirlock();
    initForm();
    initTurnstile();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();
