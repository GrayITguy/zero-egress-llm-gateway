"use strict";

// Realistic healthcare mock fixtures aligned 100% with the /admin/api/v1/* JSON contract.
// Zero raw PHI, zero raw API keys, canonical placeholders only (§P1 per-request, §a7f3c910 session).
(function initFixtures(root) {
  function scaleByWindow(baseVal, win) {
    var factor = { "1h": 0.05, "24h": 1, "48h": 2, "7d": 6.8 }[win] || 1;
    return Math.round(baseVal * factor);
  }

  function scaleUsd(baseVal, win) {
    var factor = { "1h": 0.05, "24h": 1, "48h": 2, "7d": 6.8 }[win] || 1;
    return Number((baseVal * factor).toFixed(2));
  }

  function getSummary(win) {
    var w = win || "24h";
    var entitiesByType = {
      PERSON: scaleByWindow(4310, w),
      MRN: scaleByWindow(3184, w),
      DOB: scaleByWindow(2405, w),
      ICD10_CODE: scaleByWindow(1640, w),
      PHONE: scaleByWindow(1290, w),
      SSN: scaleByWindow(1120, w),
      EMAIL: scaleByWindow(943, w),
      STREET_ADDRESS: scaleByWindow(612, w)
    };
    var tier1 = entitiesByType.MRN + entitiesByType.ICD10_CODE + entitiesByType.PHONE +
      entitiesByType.SSN + entitiesByType.EMAIL + entitiesByType.STREET_ADDRESS;
    var tier2 = entitiesByType.PERSON + entitiesByType.DOB;

    return {
      window: w,
      total_requests: scaleByWindow(42180, w),
      redacted_requests: scaleByWindow(14892, w),
      blocked_requests: scaleByWindow(37, w),
      shadow_requests: scaleByWindow(1240, w),
      fail_closed_requests: 0,
      rehydrated_tokens: scaleByWindow(3842900, w),
      latency_ms: {
        p50: 4.2,
        p95: 11.8,
        exact: true
      },
      active_sse_streams: 14,
      active_sessions: 3,
      entities_by_type: entitiesByType,
      entities_by_tier: {
        tier1: tier1,
        tier2: tier2
      },
      health: {
        uptime_seconds: 418920,
        zero_egress_verified: true,
        vault_mode: "ram-only",
        image_digest: "sha256:9d4f2b8a7c1e6f03d5a8b9c2e4f7a1b3c5d6e8f0a2b4c6d8e0f1a3b5c7d9e1f2",
        cosign_verified: true,
        audit_verify_status: "PASS",
        audit_chain_head: "sha256:7f1a9c3e5b7d9f1a3c5e7b9d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f9a"
      }
    };
  }

  function getEntities(win) {
    var w = win || "24h";
    var rows = [
      { entity_type: "PERSON", tier: "tier2", action: "REDACT_REVERSIBLE", count: scaleByWindow(4310, w) },
      { entity_type: "MRN", tier: "tier1", action: "REDACT_REVERSIBLE", count: scaleByWindow(3184, w) },
      { entity_type: "DOB", tier: "tier2", action: "REDACT_REVERSIBLE", count: scaleByWindow(2405, w) },
      { entity_type: "ICD10_CODE", tier: "tier1", action: "REDACT_REVERSIBLE", count: scaleByWindow(1640, w) },
      { entity_type: "PHONE", tier: "tier1", action: "REDACT_REVERSIBLE", count: scaleByWindow(1290, w) },
      { entity_type: "SSN", tier: "tier1", action: "REDACT_IRREVERSIBLE", count: scaleByWindow(1120, w) },
      { entity_type: "EMAIL", tier: "tier1", action: "REDACT_REVERSIBLE", count: scaleByWindow(943, w) },
      { entity_type: "STREET_ADDRESS", tier: "tier1", action: "REDACT_REVERSIBLE", count: scaleByWindow(612, w) }
    ];
    var total = rows.reduce(function (acc, r) { return acc + r.count; }, 0);
    return {
      window: w,
      total: total,
      entities: rows
    };
  }

  function getUsage(win) {
    var w = win || "24h";
    return {
      window: w,
      by_model: [
        {
          provider: "anthropic",
          model: "claude-3-7-sonnet",
          requests: scaleByWindow(19420, w),
          prompt_tokens: scaleByWindow(11840000, w),
          completion_tokens: scaleByWindow(4120000, w),
          tokens_saved: scaleByWindow(1924000, w),
          estimated_usd_saved: scaleUsd(2308.80, w)
        },
        {
          provider: "openai",
          model: "gpt-4o",
          requests: scaleByWindow(16890, w),
          prompt_tokens: scaleByWindow(9420000, w),
          completion_tokens: scaleByWindow(3180000, w),
          tokens_saved: scaleByWindow(1438900, w),
          estimated_usd_saved: scaleUsd(1438.90, w)
        },
        {
          provider: "google",
          model: "gemini-2.5-pro",
          requests: scaleByWindow(5870, w),
          prompt_tokens: scaleByWindow(3290000, w),
          completion_tokens: scaleByWindow(1140000, w),
          tokens_saved: scaleByWindow(480000, w),
          estimated_usd_saved: scaleUsd(380.75, w)
        }
      ],
      by_key: [
        {
          key_id: "k_8f3a1c",
          label: "ehr-clinical-triage",
          tenant_id: "t_clinic_east",
          pack: "hipaa-phi",
          mode: "redact",
          requests: scaleByWindow(18420, w),
          redacted_entities: scaleByWindow(6840, w),
          tokens_saved: scaleByWindow(1720400, w),
          estimated_usd_saved: scaleUsd(1892.44, w)
        },
        {
          key_id: "k_4b9e2d",
          label: "prior-auth-copilot",
          tenant_id: "t_revcycle",
          pack: "hipaa-phi",
          mode: "redact",
          requests: scaleByWindow(12910, w),
          redacted_entities: scaleByWindow(5120, w),
          tokens_saved: scaleByWindow(1248500, w),
          estimated_usd_saved: scaleUsd(1310.92, w)
        },
        {
          key_id: "k_7c1d8a",
          label: "billing-claims-ocr",
          tenant_id: "t_finops",
          pack: "finserv-pci",
          mode: "block",
          requests: scaleByWindow(6410, w),
          redacted_entities: scaleByWindow(2190, w),
          tokens_saved: scaleByWindow(562000, w),
          estimated_usd_saved: scaleUsd(618.20, w)
        },
        {
          key_id: "k_2e5f9b",
          label: "baa-contract-review",
          tenant_id: "t_legal_ops",
          pack: "legal-nda",
          mode: "shadow-audit",
          requests: scaleByWindow(4440, w),
          redacted_entities: scaleByWindow(1354, w),
          tokens_saved: scaleByWindow(312000, w),
          estimated_usd_saved: scaleUsd(306.89, w)
        }
      ]
    };
  }

  function getKeys() {
    return {
      keys: [
        {
          key_id: "k_8f3a1c",
          label: "ehr-clinical-triage",
          tenant_id: "t_clinic_east",
          packs: ["hipaa-phi"],
          regulated: true,
          mode: "redact"
        },
        {
          key_id: "k_4b9e2d",
          label: "prior-auth-copilot",
          tenant_id: "t_revcycle",
          packs: ["hipaa-phi"],
          regulated: true,
          mode: "redact"
        },
        {
          key_id: "k_7c1d8a",
          label: "billing-claims-ocr",
          tenant_id: "t_finops",
          packs: ["finserv-pci"],
          regulated: true,
          mode: "block"
        },
        {
          key_id: "k_2e5f9b",
          label: "baa-contract-review",
          tenant_id: "t_legal_ops",
          packs: ["legal-nda"],
          regulated: false,
          mode: "shadow-audit"
        }
      ]
    };
  }

  var PACK_CATALOG = {
    "hipaa-phi": {
      id: "hipaa-phi",
      name: "HIPAA PHI",
      regulated: true,
      ner_required: true,
      audit_required: true,
      version_hash: "sha256:4a8c1e3b5d7f9a2c4e6b8d0f1a3c5e7b9d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c",
      description: "18 HIPAA Safe Harbor identifiers + ICD-10/CPT + clinical credentials. Reversible §P1 / §a7f3c910 vault."
    },
    "legal-nda": {
      id: "legal-nda",
      name: "Legal & NDA",
      regulated: false,
      ner_required: true,
      audit_required: true,
      version_hash: "sha256:8e2f4a6c8e0b2d4f6a8c0e2b4d6f8a0c2e4b6d8f0a2c4e6b8d0f2a4c6e8b0d2f",
      description: "Counterparty entities, tax IDs, deal amounts, privilege markers, and bank routing."
    },
    "finserv-pci": {
      id: "finserv-pci",
      name: "FinServ PCI-DSS v4.0",
      regulated: true,
      ner_required: true,
      audit_required: true,
      version_hash: "sha256:1c3e5a7b9d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1a3c",
      description: "Luhn PANs, IBAN/ABA routing, SSN/ITIN irreversible redaction, hard block on credentials."
    }
  };

  function getPolicies() {
    return {
      active_packs: ["hipaa-phi"],
      available_packs: [
        PACK_CATALOG["hipaa-phi"],
        PACK_CATALOG["legal-nda"],
        PACK_CATALOG["finserv-pci"]
      ],
      precedence: "BLOCK > REDACT > SHADOW > ALLOW"
    };
  }

  function getShadowRoi() {
    return {
      window: "48h",
      shadow_requests: 84360,
      would_have_redacted_total: 29784,
      would_have_blocked_total: 74,
      by_entity: {
        PERSON: 8620,
        MRN: 6368,
        DOB: 4810,
        ICD10_CODE: 3280,
        PHONE: 2580,
        SSN: 2240,
        EMAIL: 1886
      },
      projected_tokens_saved: 7685800,
      projected_usd_saved: 8256.90
    };
  }

  function getEvidencePreview(summary, policies) {
    var firstActive = policies && policies.active_packs && policies.active_packs[0];
    var activePackId = typeof firstActive === "string" ? firstActive : (firstActive && firstActive.id) || "hipaa-phi";
    var activePack = (typeof firstActive === "object" && firstActive) || PACK_CATALOG[activePackId] || PACK_CATALOG["hipaa-phi"];
    if (policies && Array.isArray(policies.available_packs)) {
      policies.available_packs.forEach(function (p) {
        if (p && typeof p === "object" && p.id === activePackId) activePack = p;
      });
    }
    var health = (summary && summary.health) || {};
    var nowIso = new Date().toISOString();
    return {
      fixture_mode: true,
      bundle_format: "deterministic-zip-v1",
      generated_at: nowIso,
      files: [
        { name: "manifest.json", role: "Canonical bundle metadata, SHA-256 digests, zero-PHI-retention attestation" },
        { name: "audit-slice.ndjson", role: "Hash-chained redacted audit entries (zero raw prompts or vault values)" },
        { name: "verification-report.json", role: "Offline gateway-audit-verify report (PASS/FAIL/EMPTY + HMAC status)" },
        { name: "policy-snapshot.yaml", role: "Active policy YAML matching policy_version_hash" },
        { name: "manifest.sig", role: "Detached cryptographic signature over canonical manifest.json" }
      ],
      manifest: {
        schema_version: "1.0",
        generated_at: nowIso,
        active_policy_pack: activePack.id,
        policy_version_hash: activePack.version_hash || activePack.policy_version_hash || "",
        container_image_digest: health.image_digest || "unverified-local-dev",
        cosign_verified: Boolean(health.cosign_verified),
        vault_attestation: {
          mode: health.vault_mode || "ram-only",
          persist_to_disk: false,
          placeholder_per_request: "§P1",
          placeholder_session: "§a7f3c910",
          zero_phi_retention: true
        },
        verification_report: {
          tool: "gateway-audit-verify",
          result: health.audit_verify_status || "PASS",
          entries_verified: (summary && summary.total_requests) || 42180,
          hmac_verified: true,
          strict_schema: true,
          last_entry_hash: health.audit_chain_head || "sha256:7f1a9c3e5b7d9f1a3c5e7b9d1f3a5c7e9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f9a"
        }
      }
    };
  }

  root.AdminFixtures = {
    PACK_CATALOG: PACK_CATALOG,
    getSummary: getSummary,
    getEntities: getEntities,
    getUsage: getUsage,
    getKeys: getKeys,
    getPolicies: getPolicies,
    getShadowRoi: getShadowRoi,
    getEvidencePreview: getEvidencePreview
  };
})(window);
