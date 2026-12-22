"use strict";

// Zero-Egress LLM Gateway Self-Hosted Admin Console SPA
// Strict CSP compliant: zero inline scripts/styles, zero unsafe DOM sinks,
// zero browser web storage, cookie session auth + X-Gateway-Admin-CSRF on mutations.
(function initAdminConsole(root) {
  var state = {
    activeView: "dashboard",
    window: "24h",
    mode: "connecting", // "connecting" | "live" | "fixture" | "auth-required" | "forbidden"
    authenticated: false,
    sessionExpiresAt: null,
    keyFilter: "",
    summary: null,
    entities: null,
    usage: null,
    keys: [],
    policies: null,
    shadowRoi: null
  };

  function $(id) {
    return document.getElementById(id);
  }

  function clearNode(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function fmtNum(n) {
    return Number(n || 0).toLocaleString();
  }

  function fmtUsd(n) {
    return "$" + Number(n || 0).toLocaleString(undefined, {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2
    });
  }

  function fmtUptime(seconds) {
    var s = Math.max(0, Math.floor(Number(seconds || 0)));
    var d = Math.floor(s / 86400);
    var h = Math.floor((s % 86400) / 3600);
    var m = Math.floor((s % 3600) / 60);
    if (d > 0) return d + "d " + h + "h " + m + "m";
    if (h > 0) return h + "h " + m + "m";
    return m + "m " + (s % 60) + "s";
  }

  function shortHash(h) {
    if (!h) return "Unverified / Local Dev";
    if (h.length <= 24) return h;
    return h.slice(0, 18) + "…" + h.slice(-8);
  }

  function showToast(message, variant) {
    var container = $("toast-container");
    if (!container) return;
    var toast = el("div", "toast " + (variant ? "toast-" + variant : ""), message);
    container.appendChild(toast);
    setTimeout(function () {
      if (toast.parentNode) toast.parentNode.removeChild(toast);
    }, 5000);
  }

  function showGuardBanner(message) {
    var banner = $("guard-banner");
    var msg = $("guard-banner-msg");
    if (!banner || !msg) return;
    msg.textContent = message;
    banner.classList.remove("hidden");
  }

  function hideGuardBanner() {
    var banner = $("guard-banner");
    if (banner) banner.classList.add("hidden");
  }

  // Resilient API client: always sends credentials: "same-origin" and CSRF header on mutations.
  function apiRequest(path, options) {
    var opts = options || {};
    var method = (opts.method || "GET").toUpperCase();
    var headers = {};

    if (method === "POST" || method === "PUT" || method === "PATCH" || method === "DELETE") {
      headers["Content-Type"] = "application/json";
      headers["X-Gateway-Admin-CSRF"] = "1";
    }

    var fetchOpts = {
      method: method,
      credentials: "same-origin",
      headers: headers
    };
    if (opts.body !== undefined) {
      fetchOpts.body = JSON.stringify(opts.body);
    }

    return fetch(path, fetchOpts).then(function (res) {
      if (opts.expectBlob) {
        if (!res.ok) {
          return res.text().then(function (txt) {
            var err = new Error(txt || ("HTTP " + res.status));
            err.status = res.status;
            throw err;
          });
        }
        return res.blob().then(function (blob) {
          return { blob: blob, headers: res.headers, status: res.status };
        });
      }

      if (res.status === 204) {
        return { data: null, status: 204 };
      }

      return res.text().then(function (txt) {
        var parsed = null;
        try {
          parsed = txt ? JSON.parse(txt) : null;
        } catch (_e) {
          parsed = null;
        }
        if (!res.ok) {
          var msg = (parsed && parsed.error && parsed.error.message) ||
            (parsed && parsed.message) ||
            ("HTTP " + res.status);
          var err = new Error(msg);
          err.status = res.status;
          err.payload = parsed;
          throw err;
        }
        return { data: parsed, status: res.status };
      });
    });
  }

  function clearData() {
    state.summary = null;
    state.entities = null;
    state.usage = null;
    state.keys = [];
    state.policies = null;
    state.shadowRoi = null;
  }

  // Data may only be rendered from live authenticated responses or explicit fixture preview.
  function hasRenderableData() {
    return state.mode === "live" || state.mode === "fixture";
  }

  function blankLabel() {
    if (state.mode === "forbidden") return "Access denied — no data";
    if (state.mode === "auth-required") return "Sign in to view live data";
    return "Awaiting live data";
  }

  function emptyRow(tbody, cols) {
    if (!tbody) return;
    clearNode(tbody);
    var tr = document.createElement("tr");
    var td = el("td", "cell-sub", blankLabel());
    td.setAttribute("colspan", String(cols));
    tr.appendChild(td);
    tbody.appendChild(tr);
  }

  function setNeutralPill(id, text) {
    var node = $(id);
    if (!node) return;
    node.textContent = text;
    node.className = "pill pill-neutral";
  }

  // Reset every KPI, table, chart, and status badge to neutral/blank (non-live, no data).
  function blankViews() {
    ["kpi-phi-total", "kpi-usd-saved", "kpi-latency", "kpi-health-status",
     "shadow-requests", "shadow-would-redact", "shadow-would-block", "shadow-usd"].forEach(function (id) {
      var n = $(id);
      if (n) n.textContent = "—";
    });
    ["kpi-phi-meta", "kpi-tokens-meta", "kpi-latency-meta", "kpi-health-meta", "shadow-annual"].forEach(function (id) {
      var n = $(id);
      if (n) n.textContent = blankLabel();
    });
    $("shadow-headline").textContent = blankLabel();
    setNeutralPill("badge-egress", "Egress: Unknown");
    setNeutralPill("badge-pack", "Pack: —");
    setNeutralPill("health-audit-pill", "Audit: —");
    setNeutralPill("evidence-verify-badge", "gateway-audit-verify: —");
    setNeutralPill("entities-tier-pill", "Tier 1 / Tier 2");
    clearNode($("chart-phi-categories"));
    clearNode($("chart-shadow-entities"));
    clearNode($("health-spec-list"));
    clearNode($("policy-pack-grid"));
    clearNode($("shadow-findings-list"));
    clearNode($("evidence-checklist"));
    clearNode($("evidence-bundle-files"));
    emptyRow($("tbody-usage-models"), 5);
    emptyRow($("tbody-usage-keys"), 5);
    emptyRow($("tbody-policy-keys"), 5);
    $("evidence-manifest-preview").textContent = "";
    $("evidence-download-note").textContent = blankLabel();
  }

  function setModeUI(mode, detail) {
    state.mode = mode;
    var badge = $("badge-mode");
    var banner = $("fixture-banner");
    var bannerTitle = $("fixture-banner-title");
    var bannerMsg = $("fixture-banner-msg");

    banner.classList.remove("banner-danger");
    if (mode === "live") {
      badge.textContent = "Live Gateway API";
      badge.className = "pill pill-ok";
      banner.classList.add("hidden");
      return;
    }

    // Every non-live mode shows the FIXTURE / DEMO DATA banner.
    banner.classList.remove("hidden");
    if (mode === "auth-required") {
      badge.textContent = "Auth Required";
      badge.className = "pill pill-warn";
      bannerTitle.textContent = "FIXTURE / DEMO DATA — NOT LIVE:";
      bannerMsg.textContent = detail ||
        "Admin session required. Sign in to load live /admin/api/v1/* data. All KPIs, tables, and compliance badges are blank until live authenticated data loads.";
    } else if (mode === "forbidden") {
      banner.classList.add("banner-danger");
      badge.textContent = "Access Denied (403)";
      badge.className = "pill pill-danger";
      bannerTitle.textContent = "FIXTURE / DEMO DATA — NOT LIVE · ACCESS DENIED:";
      bannerMsg.textContent = detail ||
        "The gateway returned HTTP 403 Forbidden for /admin/api/v1/*. This is a real permission error, not a fixture preview.";
    } else if (mode === "connecting") {
      badge.textContent = "Connecting…";
      badge.className = "pill pill-neutral";
      bannerTitle.textContent = "FIXTURE / DEMO DATA — NOT LIVE:";
      bannerMsg.textContent = "Connecting to live /admin/api/v1/* …";
    } else {
      badge.textContent = "Fixture Preview";
      badge.className = "pill pill-warn";
      bannerTitle.textContent = "FIXTURE / DEMO DATA — NOT LIVE:";
      bannerMsg.textContent = detail ||
        "Live /admin/api/v1/* endpoints are not reachable yet. Displaying realistic healthcare fixtures with canonical placeholders (§P1 / §a7f3c910).";
    }
  }

  function loadFixtureData() {
    var F = root.AdminFixtures;
    state.summary = F.getSummary(state.window);
    state.entities = F.getEntities(state.window);
    state.usage = F.getUsage(state.window);
    if (!state.keys || state.keys.length === 0) {
      state.keys = F.getKeys().keys;
    }
    if (!state.policies) {
      state.policies = F.getPolicies();
    }
    state.shadowRoi = F.getShadowRoi();
    renderAll();
  }

  function checkSession() {
    return apiRequest("/admin/api/session").then(function (res) {
      state.authenticated = Boolean(res.data && res.data.authenticated);
      state.sessionExpiresAt = (res.data && res.data.expires_at) || null;
      updateAuthUI();
      return { reachable: true, authenticated: state.authenticated };
    }).catch(function (err) {
      if (err && err.status === 401) {
        state.authenticated = false;
        state.sessionExpiresAt = null;
        updateAuthUI();
        return { reachable: true, authenticated: false };
      }
      if (err && err.status === 403) {
        state.authenticated = false;
        state.sessionExpiresAt = null;
        updateAuthUI();
        return { reachable: true, authenticated: false, forbidden: true };
      }
      return { reachable: false, authenticated: false };
    });
  }

  function updateAuthUI() {
    var btn = $("btn-auth");
    var statusText = $("auth-status-text");
    if (state.authenticated) {
      btn.textContent = "Session Active";
      statusText.textContent = "Authenticated via HttpOnly cookie" +
        (state.sessionExpiresAt ? " (expires " + state.sessionExpiresAt + ")" : "") + ".";
    } else if (state.mode === "fixture") {
      btn.textContent = "Admin Session";
      statusText.textContent = "Backend /admin/api/session unavailable — running in Fixture Preview Mode.";
    } else {
      btn.textContent = "Sign In";
      statusText.textContent = "Not authenticated. Submit GATEWAY_ADMIN_TOKEN to establish an HttpOnly cookie session.";
    }
  }

  function refreshAll() {
    var w = encodeURIComponent(state.window);
    setModeUI("connecting");
    clearData();
    renderAll();

    return checkSession().then(function (sess) {
      if (sess.forbidden) {
        clearData();
        setModeUI("forbidden",
          "The gateway returned HTTP 403 Forbidden for /admin/api/session. Check admin session permissions. No data is shown.");
        renderAll();
        showToast("Access denied (HTTP 403) on /admin/api/session.", "danger");
        return;
      }
      if (sess.reachable && !sess.authenticated) {
        clearData();
        setModeUI("auth-required");
        renderAll();
        openAuthModal();
        return;
      }

      return Promise.all([
        apiRequest("/admin/api/v1/summary?window=" + w),
        apiRequest("/admin/api/v1/entities?window=" + w),
        apiRequest("/admin/api/v1/usage?window=" + w),
        apiRequest("/admin/api/v1/keys"),
        apiRequest("/admin/api/v1/policies"),
        apiRequest("/admin/api/v1/shadow-roi?window=48h")
      ]).then(function (results) {
        state.summary = results[0].data;
        state.entities = results[1].data;
        state.usage = results[2].data;
        state.keys = (results[3].data && results[3].data.keys) || [];
        state.policies = results[4].data;
        state.shadowRoi = results[5].data;
        setModeUI("live");
        renderAll();
      }).catch(function (err) {
        clearData();
        if (err && err.status === 401) {
          state.authenticated = false;
          updateAuthUI();
          setModeUI("auth-required");
          renderAll();
          openAuthModal();
          return;
        }
        if (err && err.status === 403) {
          // Real permission error: never silently fall back to fixtures.
          setModeUI("forbidden",
            "The gateway returned HTTP 403 Forbidden for /admin/api/v1/*" +
            (err.message ? " (" + err.message + ")" : "") +
            ". Check admin session permissions / CSRF configuration. No data is shown.");
          renderAll();
          showToast("Access denied (HTTP 403) on /admin/api/v1/*.", "danger");
          return;
        }
        setModeUI(
          "fixture",
          "Live /admin/api/v1/* endpoints returned " + ((err && err.status) || "unavailable") +
          ". Displaying realistic healthcare fixtures with canonical placeholders (§P1 / §a7f3c910)."
        );
        updateAuthUI();
        loadFixtureData();
      });
    });
  }

  function renderAll() {
    if (!hasRenderableData()) {
      blankViews();
      return;
    }
    renderHeaderBadges();
    renderDashboard();
    renderPolicies();
    renderShadowReport();
    renderEvidencePack();
  }

  function packIdOf(p) {
    if (typeof p === "string") return p;
    if (p && typeof p === "object" && p.id) return String(p.id);
    return "";
  }

  function keyPacksLabel(k) {
    if (!k) return "default";
    if (Array.isArray(k.packs) && k.packs.length > 0) return k.packs.join(", ");
    if (k.pack) return String(k.pack);
    return "default";
  }

  function resolveAvailablePackMap(pol) {
    var map = {};
    var avail = (pol && pol.available_packs) || [];
    avail.forEach(function (entry) {
      if (typeof entry === "string") {
        map[entry] = root.AdminFixtures.PACK_CATALOG[entry] || { id: entry, name: entry };
      } else if (entry && typeof entry === "object" && entry.id) {
        map[entry.id] = entry;
      }
    });
    return map;
  }

  function renderHeaderBadges() {
    var health = (state.summary && state.summary.health) || {};
    var egressBadge = $("badge-egress");
    if (health.zero_egress_verified !== true) {
      egressBadge.textContent = health.zero_egress_verified === false ? "Egress Check Pending" : "Egress: Unknown";
      egressBadge.className = health.zero_egress_verified === false ? "pill pill-warn" : "pill pill-neutral";
    } else {
      egressBadge.textContent = "Zero-Egress Verified";
      egressBadge.className = "pill pill-ok";
    }

    var packBadge = $("badge-pack");
    var activePacks = (state.policies && state.policies.active_packs) || [];
    if (activePacks.length > 0) {
      var names = activePacks.map(packIdOf).filter(Boolean).join(", ");
      packBadge.textContent = "Pack: " + names;
    } else {
      packBadge.textContent = "Pack: —";
      packBadge.className = "pill pill-neutral";
    }
  }

  function auditStatusPillClass(status) {
    if (status === "FAIL") return "pill pill-danger";
    if (status === "PASS") return "pill pill-ok";
    return "pill pill-neutral";
  }

  function renderDashboard() {
    var s = state.summary;
    if (!s) return;

    var tier1 = (s.entities_by_tier && s.entities_by_tier.tier1) || 0;
    var tier2 = (s.entities_by_tier && s.entities_by_tier.tier2) || 0;
    var totalEntities = tier1 + tier2;
    if (totalEntities === 0 && s.entities_by_type) {
      Object.keys(s.entities_by_type).forEach(function (k) {
        totalEntities += Number(s.entities_by_type[k] || 0);
      });
    }

    $("kpi-phi-total").textContent = fmtNum(totalEntities);
    $("kpi-phi-meta").textContent =
      "Tier 1: " + fmtNum(tier1) + " · Tier 2 NER: " + fmtNum(tier2) +
      " · Blocked: " + fmtNum(s.blocked_requests);

    var totalTokensSaved = 0;
    var totalUsdSaved = 0;
    if (state.usage && state.usage.by_model) {
      state.usage.by_model.forEach(function (m) {
        totalTokensSaved += Number(m.tokens_saved || 0);
        totalUsdSaved += Number(m.estimated_usd_saved || 0);
      });
    }
    $("kpi-usd-saved").textContent = fmtUsd(totalUsdSaved);
    $("kpi-tokens-meta").textContent =
      fmtNum(totalTokensSaved) + " tokens saved (§P1 / §a7f3c910)";

    var lat = s.latency_ms || { p50: 0, p95: 0, exact: true };
    $("kpi-latency").textContent = Number(lat.p50 || 0).toFixed(1) + " / " + Number(lat.p95 || 0).toFixed(1) + " ms";
    $("kpi-latency-meta").textContent =
      (lat.exact ? "Exact histogram" : "Estimated") +
      " · SSE streams: " + fmtNum(s.active_sse_streams) +
      " · Fail-closed: " + fmtNum(s.fail_closed_requests);

    var health = s.health || {};
    var auditStatus = health.audit_verify_status || "—";
    $("kpi-health-status").textContent = health.zero_egress_verified === true ? "HEALTHY" :
      (health.zero_egress_verified === false ? "DEGRADED" : "—");
    $("kpi-health-meta").textContent =
      "Vault: " + (health.vault_mode || "ram-only") +
      " · Uptime: " + fmtUptime(health.uptime_seconds || 0);

    var auditPill = $("health-audit-pill");
    auditPill.textContent = "Audit: " + auditStatus;
    auditPill.className = auditStatusPillClass(auditStatus);

    $("entities-tier-pill").textContent = "Tier 1: " + fmtNum(tier1) + " · Tier 2: " + fmtNum(tier2);

    // Chart: PHI entities by category
    var entityItems = (state.entities && (state.entities.entities || state.entities.items)) || [];
    root.AdminCharts.renderHorizontalBarChart($("chart-phi-categories"), entityItems, {
      ariaLabel: "PHI entities caught by category"
    });

    // Health spec list
    var specList = $("health-spec-list");
    clearNode(specList);
    var cosignText = health.cosign_verified
      ? "Verified (" + shortHash(health.image_digest) + ")"
      : "Unverified / Local Dev";
    var specs = [
      ["Zero-Egress Posture", health.zero_egress_verified === true ? "Verified (Loopback Admin + No External Calls)" :
        (health.zero_egress_verified === false ? "Unverified" : "Unknown")],
      ["Container Image Digest", health.image_digest ? shortHash(health.image_digest) : "Unverified / Local Dev"],
      ["Cosign Attestation", cosignText],
      ["Ephemeral Vault Mode", (health.vault_mode || "ram-only") + " · Active sessions: " + fmtNum(s.active_sessions)],
      ["Canonical Placeholders", "Per-request: §P1 · Session: §a7f3c910"],
      ["Offline Audit Verify", auditStatus],
      ["Audit Chain Head", shortHash(health.audit_chain_head || "")]
    ];
    specs.forEach(function (pair) {
      var row = el("div", "spec-row");
      row.appendChild(el("dt", "spec-key", pair[0]));
      row.appendChild(el("dd", "spec-val", pair[1]));
      specList.appendChild(row);
    });

    // Usage by model table
    var modelBody = $("tbody-usage-models");
    clearNode(modelBody);
    var models = (state.usage && state.usage.by_model) || [];
    models.forEach(function (m) {
      var tr = document.createElement("tr");
      var tdModel = document.createElement("td");
      tdModel.appendChild(el("div", "cell-primary", m.model));
      tdModel.appendChild(el("div", "cell-sub", m.provider));
      tr.appendChild(tdModel);
      tr.appendChild(el("td", "num", fmtNum(m.requests)));
      tr.appendChild(el("td", "num", fmtNum(m.prompt_tokens)));
      tr.appendChild(el("td", "num", fmtNum(m.tokens_saved)));
      tr.appendChild(el("td", "num text-ok", fmtUsd(m.estimated_usd_saved)));
      modelBody.appendChild(tr);
    });

    // Usage by key table
    var keyBody = $("tbody-usage-keys");
    clearNode(keyBody);
    var usageKeys = (state.usage && state.usage.by_key) || [];
    usageKeys.forEach(function (k) {
      var tr = document.createElement("tr");
      var tdKey = document.createElement("td");
      tdKey.appendChild(el("div", "cell-primary", k.label || k.key_id));
      tdKey.appendChild(el("div", "cell-sub", k.key_id + " · " + k.tenant_id));
      tr.appendChild(tdKey);

      var tdPack = document.createElement("td");
      tdPack.appendChild(el("span", "pill pill-neutral", keyPacksLabel(k) + " / " + (k.mode || "redact")));
      tr.appendChild(tdPack);

      tr.appendChild(el("td", "num", fmtNum(k.redacted_entities)));
      tr.appendChild(el("td", "num", fmtNum(k.tokens_saved)));
      tr.appendChild(el("td", "num text-ok", fmtUsd(k.estimated_usd_saved)));
      keyBody.appendChild(tr);
    });
  }

  function renderPolicies() {
    var pol = state.policies || (state.mode === "fixture" ? root.AdminFixtures.getPolicies() : { active_packs: [], available_packs: [] });
    $("policy-precedence").textContent = pol.precedence || "BLOCK > REDACT > SHADOW > ALLOW";

    var activeSet = {};
    (pol.active_packs || []).forEach(function (p) {
      var id = packIdOf(p);
      if (id) activeSet[id] = p;
    });

    var grid = $("policy-pack-grid");
    clearNode(grid);
    var available = (pol.available_packs && pol.available_packs.length > 0)
      ? pol.available_packs
      : Object.keys(root.AdminFixtures.PACK_CATALOG).map(function (k) { return root.AdminFixtures.PACK_CATALOG[k]; });
    available.forEach(function (entry) {
      var packId = packIdOf(entry);
      if (!packId) return;
      var serverInfo = (entry && typeof entry === "object") ? entry : null;
      var activeInfo = (activeSet[packId] && typeof activeSet[packId] === "object") ? activeSet[packId] : null;
      var fallback = root.AdminFixtures.PACK_CATALOG[packId] || {
        id: packId,
        name: packId,
        regulated: true,
        ner_required: true,
        version_hash: "config-managed"
      };
      var info = serverInfo || activeInfo || fallback;
      var isActive = Boolean(activeSet[packId]);
      var displayName = info.name || info.display_name || packId;
      var description = info.description || info.summary || "";
      var versionHash = info.version_hash || info.policy_version_hash || "";

      var card = el("div", "pack-card" + (isActive ? " active-pack" : ""));
      var top = el("div", "pack-top");
      top.appendChild(el("div", "pack-name", displayName));
      top.appendChild(el("span", isActive ? "pill pill-accent" : "pill pill-neutral", isActive ? "Active" : "Available"));
      card.appendChild(top);

      var meta = el("div", "pack-meta");
      meta.appendChild(el("div", "", info.rules_count ? ("Pack ID: " + packId + " · Rules: " + fmtNum(info.rules_count)) : ("Pack ID: " + packId)));
      meta.appendChild(el("div", "",
        (info.regulated ? "Regulated (Non-Downgrade Locked)" : "Non-Regulated") +
        " · " + (info.ner_required ? "Tier 2 NER Required" : "Tier 1 Only")
      ));
      if (description) {
        meta.appendChild(el("div", "", description));
      }
      meta.appendChild(el("div", "pack-hash", versionHash));
      card.appendChild(meta);

      var btn = el("button", isActive ? "btn btn-secondary btn-sm" : "btn btn-primary btn-sm", isActive ? "Active Pack" : "Activate Pack");
      btn.type = "button";
      btn.disabled = isActive;
      btn.addEventListener("click", function () {
        handleActivatePack(packId);
      });
      card.appendChild(btn);
      grid.appendChild(card);
    });

    // Per-key table
    var tbody = $("tbody-policy-keys");
    clearNode(tbody);
    var q = (state.keyFilter || "").trim().toLowerCase();
    var filtered = (state.keys || []).filter(function (k) {
      if (!q) return true;
      return (k.key_id || "").toLowerCase().indexOf(q) !== -1 ||
        (k.label || "").toLowerCase().indexOf(q) !== -1 ||
        (k.tenant_id || "").toLowerCase().indexOf(q) !== -1 ||
        keyPacksLabel(k).toLowerCase().indexOf(q) !== -1;
    });

    filtered.forEach(function (k) {
      var tr = document.createElement("tr");

      var tdKey = document.createElement("td");
      tdKey.appendChild(el("div", "cell-primary", k.label || k.key_id));
      tdKey.appendChild(el("div", "cell-sub", k.key_id));
      tr.appendChild(tdKey);

      tr.appendChild(el("td", "mono", k.tenant_id || "—"));
      tr.appendChild(el("td", "mono", keyPacksLabel(k)));

      var tdLock = document.createElement("td");
      if (k.regulated) {
        tdLock.appendChild(el("span", "pill pill-ok", k.shadow_ack_active ? "Regulated (Shadow Opt-In)" : "Regulated Locked"));
      } else {
        tdLock.appendChild(el("span", "pill pill-neutral", "Standard"));
      }
      tr.appendChild(tdLock);

      var tdMode = document.createElement("td");
      var group = el("div", "seg-group");
      group.setAttribute("role", "group");
      group.setAttribute("aria-label", "Mode for " + k.key_id);

      ["redact", "block", "shadow-audit"].forEach(function (m) {
        var b = el("button", "seg-btn", m);
        b.type = "button";
        if (k.mode === m) {
          b.classList.add(m === "redact" ? "active-redact" : (m === "block" ? "active-block" : "active-shadow"));
        }
        b.addEventListener("click", function () {
          if (k.mode !== m) {
            handleKeyModeChange(k, m);
          }
        });
        group.appendChild(b);
      });
      tdMode.appendChild(group);
      tr.appendChild(tdMode);
      tbody.appendChild(tr);
    });
  }

  function handleActivatePack(packId) {
    hideGuardBanner();
    if (state.mode === "fixture") {
      var availMap = resolveAvailablePackMap(state.policies);
      var currentRegulated = (state.policies.active_packs || []).some(function (p) {
        if (p && typeof p === "object" && typeof p.regulated === "boolean") return p.regulated;
        var id = packIdOf(p);
        var meta = availMap[id] || root.AdminFixtures.PACK_CATALOG[id];
        return Boolean(meta && meta.regulated);
      });
      var target = availMap[packId] || root.AdminFixtures.PACK_CATALOG[packId];
      if (currentRegulated && target && !target.regulated) {
        var msg = "Regulated non-downgrade lock (403): cannot downgrade active regulated pack to non-regulated pack '" + packId + "'.";
        showGuardBanner(msg);
        showToast(msg, "danger");
        return;
      }
      state.policies.active_packs = [packId];
      renderAll();
      showToast("Activated policy pack '" + packId + "' (Fixture Preview).", "ok");
      return;
    }

    apiRequest("/admin/api/v1/policies/active", {
      method: "PUT",
      body: { pack: packId }
    }).then(function () {
      showToast("Activated policy pack '" + packId + "'.", "ok");
      return refreshAll();
    }).catch(function (err) {
      if (err && (err.status === 403 || err.status === 409)) {
        var guardMsg = "Regulated non-downgrade lock (" + err.status + "): " + err.message;
        showGuardBanner(guardMsg);
        showToast(guardMsg, "danger");
        return;
      }
      if (err && (err.status === 404 || err.status === 405)) {
        showToast("Policy packs are config-managed (read-only) on this gateway instance.", "warn");
        return;
      }
      showToast("Failed to activate pack: " + (err ? err.message : "error"), "danger");
    });
  }

  function handleKeyModeChange(keyObj, newMode) {
    hideGuardBanner();
    if (state.mode === "fixture") {
      if (newMode === "shadow-audit" && keyObj.regulated && !keyObj.shadow_ack_active) {
        var guard = "Regulated shadow-audit guard (403): key '" + keyObj.key_id +
          "' is bound to regulated pack '" + keyPacksLabel(keyObj) + "' without explicit non-regulated opt-in.";
        showGuardBanner(guard);
        showToast(guard, "danger");
        return;
      }
      keyObj.mode = newMode;
      renderPolicies();
      showToast("Updated " + keyObj.key_id + " -> " + newMode + " (Fixture Preview).", "ok");
      return;
    }

    apiRequest("/admin/api/v1/keys/" + encodeURIComponent(keyObj.key_id) + "/mode", {
      method: "PUT",
      body: { mode: newMode }
    }).then(function (res) {
      if (res.data && res.data.mode) {
        keyObj.mode = res.data.mode;
      } else {
        keyObj.mode = newMode;
      }
      renderPolicies();
      showToast("Key " + keyObj.key_id + " switched to " + keyObj.mode + ".", "ok");
    }).catch(function (err) {
      if (err && (err.status === 403 || err.status === 409)) {
        var msg = "Regulated shadow-audit guard (" + err.status + "): " + err.message;
        showGuardBanner(msg);
        showToast(msg, "danger");
        return;
      }
      showToast("Failed to update key mode: " + (err ? err.message : "error"), "danger");
    });
  }

  function renderShadowReport() {
    var r = state.shadowRoi;
    if (!r) return;

    var annualUsd = Number(r.projected_usd_saved || 0) * 182.5;
    $("shadow-headline").textContent =
      fmtNum(r.would_have_redacted_total) + " PHI entities would have leaked across " +
      fmtNum(r.shadow_requests) + " requests; " +
      fmtUsd(r.projected_usd_saved) + " redundant token spend identified in 48 hours.";

    $("shadow-requests").textContent = fmtNum(r.shadow_requests);
    $("shadow-would-redact").textContent = fmtNum(r.would_have_redacted_total);
    $("shadow-would-block").textContent = fmtNum(r.would_have_blocked_total);
    $("shadow-usd").textContent = fmtUsd(r.projected_usd_saved);
    $("shadow-annual").textContent = "Projected annual: " + fmtUsd(annualUsd) + " · " + fmtNum(r.projected_tokens_saved) + " tokens/48h";

    var rows = Object.keys(r.by_entity || {}).map(function (k) {
      return { entity_type: k, count: r.by_entity[k] };
    });
    root.AdminCharts.renderHorizontalBarChart($("chart-shadow-entities"), rows, {
      barClass: "chart-bar-shadow",
      sublabel: "Unredacted in shadow",
      ariaLabel: "48-hour shadow PHI exposure by entity type"
    });

    var findings = $("shadow-findings-list");
    clearNode(findings);
    var bullets = [
      fmtNum(r.would_have_redacted_total) + " HIPAA Safe Harbor PHI spans would have egressed to upstream LLM providers during the 48-hour diagnostic window.",
      fmtNum(r.would_have_blocked_total) + " high-risk requests containing credential or hard-block material would have been rejected fail-closed (HTTP 422).",
      "Canonical reversible placeholders (§P1 per-request / §a7f3c910 session) recover " + fmtNum(r.projected_tokens_saved) + " redundant tokens per 48 hours (" + fmtUsd(annualUsd) + "/yr projected)."
    ];
    bullets.forEach(function (text) {
      findings.appendChild(el("li", "", text));
    });
  }

  function renderEvidencePack() {
    var preview = root.AdminFixtures.getEvidencePreview(state.summary, state.policies);
    var health = (state.summary && state.summary.health) || {};
    var auditStatus = health.audit_verify_status || "—";

    var verifyBadge = $("evidence-verify-badge");
    verifyBadge.textContent = "gateway-audit-verify: " + auditStatus;
    verifyBadge.className = auditStatusPillClass(auditStatus);

    var checklist = $("evidence-checklist");
    clearNode(checklist);
    var checks = [
      {
        title: "Active Policy Pack & SHA-256 Digest",
        detail: preview.manifest.active_policy_pack + " · " + shortHash(preview.manifest.policy_version_hash),
        status: "READY",
        cls: "pill pill-ok"
      },
      {
        title: "Container Image Digest & Cosign Attestation",
        detail: health.cosign_verified
          ? "Cosign verified · " + shortHash(health.image_digest)
          : "Unverified / Local Dev (no signed image digest attached)",
        status: health.cosign_verified ? "VERIFIED" : "LOCAL DEV",
        cls: health.cosign_verified ? "pill pill-ok" : "pill pill-warn"
      },
      {
        title: "Offline Tamper-Evident Audit Chain (gateway-audit-verify)",
        detail: "Status: " + auditStatus + " · Head: " + shortHash(health.audit_chain_head || ""),
        status: auditStatus,
        cls: auditStatusPillClass(auditStatus)
      },
      {
        title: "Zero-PHI-Retention & RAM-Only Vault Attestation",
        detail: "Vault mode: " + (health.vault_mode || "ram-only") + " · persist_to_disk=false · Placeholders: §P1 / §a7f3c910",
        status: "ATTESTED",
        cls: "pill pill-ok"
      }
    ];

    checks.forEach(function (c) {
      var item = el("div", "check-item");
      var left = document.createElement("div");
      left.appendChild(el("div", "check-title", c.title));
      left.appendChild(el("div", "check-detail", c.detail));
      item.appendChild(left);
      item.appendChild(el("span", c.cls, c.status));
      checklist.appendChild(item);
    });

    var fileList = $("evidence-bundle-files");
    clearNode(fileList);
    preview.files.forEach(function (f) {
      var li = el("li", "bundle-file-row");
      li.appendChild(el("code", "", f.name));
      li.appendChild(el("span", "cell-sub", f.role));
      fileList.appendChild(li);
    });

    var manifestObj = Object.assign({}, preview.manifest);
    if (state.mode === "fixture") {
      manifestObj.fixture_mode = true;
    }
    $("evidence-manifest-preview").textContent = JSON.stringify(manifestObj, null, 2);

    $("evidence-download-note").textContent = state.mode === "live"
      ? "Streams signed deterministic .zip from POST /admin/api/v1/evidence-pack."
      : "Fixture Preview Mode: downloads clearly-labeled fixture_mode JSON preview bundle.";
  }

  function triggerBlobDownload(blob, filename) {
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function handleDownloadEvidencePack() {
    var ts = new Date().toISOString().replace(/[:.]/g, "-");
    if (!hasRenderableData()) {
      showToast("Evidence pack download unavailable: " + blankLabel() + ".", "warn");
      return;
    }
    if (state.mode !== "live") {
      var preview = root.AdminFixtures.getEvidencePreview(state.summary, state.policies);
      var blob = new Blob([JSON.stringify(preview, null, 2)], { type: "application/json" });
      triggerBlobDownload(blob, "evidence-pack-fixture-" + ts + ".json");
      showToast("Downloaded Fixture Preview JSON bundle (fixture_mode: true).", "warn");
      return;
    }

    var now = new Date();
    var from = new Date(now.getTime() - 48 * 3600 * 1000);
    apiRequest("/admin/api/v1/evidence-pack", {
      method: "POST",
      body: { from: from.toISOString(), to: now.toISOString() },
      expectBlob: true
    }).then(function (res) {
      var cd = res.headers.get("Content-Disposition") || "";
      var match = /filename="?([^";]+)"?/i.exec(cd);
      var candidate = match ? match[1].trim() : "";
      var filename = /^[A-Za-z0-9._-]{1,128}\.zip$/.test(candidate) ? candidate : "evidence-pack.zip";
      triggerBlobDownload(res.blob, filename);
      showToast("Downloaded signed HIPAA Auditor Evidence Pack (" + filename + ").", "ok");
    }).catch(function (err) {
      showToast("Evidence pack export failed: " + (err ? err.message : "error"), "danger");
    });
  }

  function handleExportShadowJson() {
    var r = state.shadowRoi;
    if (!r) return;
    var payload = Object.assign({ exported_at: new Date().toISOString(), fixture_mode: state.mode !== "live" }, r);
    var blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    triggerBlobDownload(blob, "shadow-48h-roi.json");
    showToast("Exported 48-hour Shadow-Mode ROI JSON.", "ok");
  }

  function openAuthModal() {
    var modal = $("auth-modal");
    if (modal) modal.classList.remove("hidden");
    var input = $("admin-token-input");
    if (input) input.focus();
  }

  function closeAuthModal() {
    var modal = $("auth-modal");
    if (modal) modal.classList.add("hidden");
    var input = $("admin-token-input");
    if (input) input.value = "";
  }

  function handleLoginSubmit(ev) {
    ev.preventDefault();
    var input = $("admin-token-input");
    var tokenValue = input ? input.value.trim() : "";
    // Immediately wipe password input before network round-trip; never persist in JS state.
    if (input) input.value = "";
    if (!tokenValue) {
      showToast("Enter GATEWAY_ADMIN_TOKEN to sign in.", "warn");
      return;
    }

    apiRequest("/admin/api/login", {
      method: "POST",
      body: { token: tokenValue }
    }).then(function (res) {
      state.authenticated = Boolean(res.data && res.data.authenticated);
      state.sessionExpiresAt = (res.data && res.data.expires_at) || null;
      updateAuthUI();
      closeAuthModal();
      showToast("Admin cookie session established.", "ok");
      return refreshAll();
    }).catch(function (err) {
      showToast("Login failed: " + (err ? err.message : "unauthorized"), "danger");
    });
  }

  function handleLogout() {
    apiRequest("/admin/api/logout", {
      method: "POST",
      body: {}
    }).then(function () {
      state.authenticated = false;
      state.sessionExpiresAt = null;
      updateAuthUI();
      closeAuthModal();
      showToast("Admin session signed out.", "ok");
    }).catch(function (err) {
      showToast("Logout error: " + (err ? err.message : "unavailable"), "warn");
    }).then(function () {
      // After sign-out, blank all data and show the non-live banner; never fall back to fixtures.
      clearData();
      state.authenticated = false;
      setModeUI("auth-required");
      renderAll();
    });
  }

  function switchView(viewName) {
    state.activeView = viewName;
    var tabs = document.querySelectorAll(".tab");
    for (var i = 0; i < tabs.length; i++) {
      var isTarget = tabs[i].getAttribute("data-view") === viewName;
      tabs[i].classList.toggle("active", isTarget);
      tabs[i].setAttribute("aria-selected", isTarget ? "true" : "false");
    }
    var views = document.querySelectorAll(".view");
    for (var j = 0; j < views.length; j++) {
      views[j].classList.toggle("active", views[j].id === "view-" + viewName);
    }
    var winControls = $("window-controls");
    if (winControls) {
      winControls.classList.toggle("hidden", viewName !== "dashboard");
    }
  }

  function wireEvents() {
    var tabs = document.querySelectorAll(".tab");
    for (var i = 0; i < tabs.length; i++) {
      tabs[i].addEventListener("click", function (ev) {
        switchView(ev.currentTarget.getAttribute("data-view"));
      });
    }

    var winBtns = document.querySelectorAll("[data-window]");
    for (var j = 0; j < winBtns.length; j++) {
      winBtns[j].addEventListener("click", function (ev) {
        var nextWin = ev.currentTarget.getAttribute("data-window");
        state.window = nextWin;
        for (var k = 0; k < winBtns.length; k++) {
          winBtns[k].classList.toggle("active", winBtns[k].getAttribute("data-window") === nextWin);
        }
        if (state.mode === "live" || state.mode === "fixture") {
          refreshAll();
        }
      });
    }

    $("key-filter").addEventListener("input", function (ev) {
      state.keyFilter = ev.target.value || "";
      renderPolicies();
    });

    $("btn-retry-live").addEventListener("click", refreshAll);
    $("btn-banner-retry").addEventListener("click", refreshAll);
    $("btn-guard-dismiss").addEventListener("click", hideGuardBanner);
    $("btn-auth").addEventListener("click", openAuthModal);
    $("btn-auth-close").addEventListener("click", closeAuthModal);
    $("auth-form").addEventListener("submit", handleLoginSubmit);
    $("btn-auth-logout").addEventListener("click", handleLogout);
    $("btn-print-report").addEventListener("click", function () { root.print(); });
    $("btn-export-shadow-json").addEventListener("click", handleExportShadowJson);
    $("btn-download-evidence").addEventListener("click", handleDownloadEvidencePack);
  }

  document.addEventListener("DOMContentLoaded", function () {
    wireEvents();
    refreshAll();
  });
})(window);
