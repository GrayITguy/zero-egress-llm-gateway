"""Render SCORECARD.md from results/results.json."""
from __future__ import annotations

FORMAT_LABEL = {"compact_hmac": "<P:a7f3>", "verbose_hmac": "[[PII_TYPE_4HEX]]", "ultra_short": "§P1"}


def pf(b):
    return "PASS" if b else "FAIL"


def write_scorecard(R, path):
    L = []
    m = R["meta"]
    L.append("# v0.1 Week 1 Local Benchmark Scorecard (HIPAA-first)\n")
    L.append(f"Generated: {m['generated_at_local']} · Python {m['python']} · CPU cores: {m['cpu_count']} · "
             f"runtime {m.get('runtime_s')} s · **live API calls: {m['live_api_calls']} · API spend: $0**\n")
    L.append(f"Corpus: {m['corpus_prompts']} synthetic prompts (`corpus/dataset_v01.jsonl`). "
             f"Tier 2 backend used inside the pipeline for benchmarks 1/4/5/6: `{m['pipeline_tier2_backend']}` "
             "(selected by highest Tier 2 overlap recall).\n")
    L.append("All numbers below are produced by `run_benchmarks.py` on this machine. Tokenizers: see Benchmark 1.\n")

    # B1
    b1 = R["benchmark_1_placeholder_shootout"]
    L.append("\n## Benchmark 1 — Placeholder Format Shootout\n")
    L.append("Tokenizers:\n")
    for k, v in b1["tokenizers"].items():
        L.append(f"- `{k}`: {v}")
    tnames = list(b1["tokenizers"].keys())
    L.append("")
    L.append("| Format | " + " | ".join(f"mean tok/placeholder {t}" for t in tnames) +
             " | " + " | ".join(f"corpus overhead % {t}" for t in tnames) +
             " | max placeholder chars | observed max holdback (chars) | HMAC collisions | spoof survived (escaped) | spoof corrupted (naive, no escape) |")
    L.append("|" + "---|" * (1 + 2 * len(tnames) + 5))
    for fmt, r in b1["formats"].items():
        L.append(f"| `{FORMAT_LABEL[fmt]}` | " +
                 " | ".join(str(r["mean_tokens_per_issued_placeholder"][t]) for t in tnames) + " | " +
                 " | ".join(str(r["corpus_placeholder_overhead"][t]["overhead_pct"]) for t in tnames) +
                 f" | {r['max_placeholder_len_chars']} | {r['observed_max_holdback_chars_1byte_stream']} | "
                 f"{r['hmac_4hex_collisions_resolved']} | {r['spoof']['survived_roundtrip_with_escape']}/{r['spoof']['spoof_literals_tested']} | "
                 f"{r['spoof']['corrupted_without_escape_naive']}/{r['spoof']['spoof_literals_tested']} |")
    L.append("\nIsolated placeholder token counts:\n")
    for fmt, r in b1["formats"].items():
        L.append(f"- `{FORMAT_LABEL[fmt]}`: " + "; ".join(
            f"{t}: {r['isolated_placeholder_tokens'][t]['samples']}" for t in tnames))
    L.append("\nOverhead by slice (% token change after redaction, before compression):\n")
    for fmt, r in b1["formats"].items():
        L.append(f"- `{FORMAT_LABEL[fmt]}`: " + "; ".join(f"{sl}: {v}" for sl, v in r["overhead_by_slice_pct"].items()))
    L.append("\nForged irreversible-marker literals (`[[R:SSN]]`, `[[R:SECRET]]`) corrupted: " +
             ", ".join(f"`{FORMAT_LABEL[f]}` {r['spoof']['forged_irreversible_marker_corrupted']}/{r['spoof']['forged_irreversible_marker_tested']}"
                      for f, r in b1["formats"].items()))

    # B2
    b2 = R["benchmark_2_tier1"]
    L.append("\n## Benchmark 2 — Tier 1 Deterministic Recall & Precision (gate ≥ 99.5% recall)\n")
    L.append(f"- Typed recall (exact type or accepted equivalent, full gold span covered): **{b2['recall_typed_pct']}%** "
             f"({b2['recalled_typed']}/{b2['gold_tier1_entities']}) → **{pf(b2['gate_pass'])}**")
    L.append(f"- Sensitive Tier 1 entities fully covered by redacting predictions: {b2['sensitive_protected_pct']}% "
             f"({b2['sensitive_protected']}/{b2['sensitive_gold']})")
    L.append(f"- Precision (predictions overlapping any gold entity): {b2['precision_pct']}% "
             f"({b2['predictions'] - b2['false_positives']}/{b2['predictions']}; {b2['false_positives']} false positives)")
    ir = b2["irreversible"]
    L.append(f"- SSN/PAN/SECRET stored in vault: {ir['stored_in_vault']}/{ir['gold']}; present in outbound: "
             f"{ir['present_in_outbound']}/{ir['gold']} → **{pf(ir['pass'])}** (target 0%)")
    al = b2["allow_icd_cpt"]
    L.append(f"- ICD-10/CPT preserved verbatim (ALLOW): {al['preserved_verbatim']}/{al['gold']} "
             f"({al['preserved_pct']}%) → **{pf(al['pass'])}**")
    lt = b2["tier1_latency_per_prompt"]
    L.append(f"- Tier 1 (+normalization) latency per prompt: p50 {lt['p50_ms']} ms · p95 {lt['p95_ms']} ms · p99 {lt['p99_ms']} ms")
    L.append("\n| Entity type | Gold | Recalled (typed) | Recall % | Protected % |\n|---|---|---|---|---|")
    for t, v in b2["by_entity_type"].items():
        L.append(f"| {t} | {v['gold']} | {v['recalled_typed']} | {v['recall_typed_pct']} | {v.get('protected_pct', 'n/a (ALLOW)')} |")
    L.append("\nBy slice: " + "; ".join(f"{sl}: {v['recall_typed_pct']}% ({v['recalled_typed']}/{v['gold']})" for sl, v in b2["by_slice"].items()))
    if b2["misses"]:
        L.append("\nMisses (first 50):\n")
        for x in b2["misses"]:
            L.append(f"- {x['id']} {x['type']} `{x['text']!r}` overlapping={x['overlapping_preds']}")
    if b2["false_positive_examples"]:
        L.append("\nFalse-positive examples:\n")
        for x in b2["false_positive_examples"]:
            L.append(f"- {x['id']} {x['type']} `{x['text']!r}`")

    # B3
    b3 = R["benchmark_3_tier2_ner"]
    L.append("\n## Benchmark 3 — Tier 2 CPU NER Shootout (gate ≥ 97% recall; latency target ≤ 35 ms p95)\n")
    L.append("| Backend | Recall overlap % | Recall covered % | Recall exact % | FP rate % | p50 ms | p95 ms | p99 ms | RSS after load MB | RSS model delta MB | Peak RSS MB | Recall gate | p95 target |\n|" + "---|" * 13)
    for b, r in b3.items():
        la = r["latency_all"]
        L.append(f"| `{r['backend_label']}` | {r['recall_overlap_pct']} | {r['recall_covered_pct']} | {r['recall_exact_pct']} | "
                 f"{r['false_positive_rate_pct']} | {la['p50_ms']} | {la['p95_ms']} | {la['p99_ms']} | {r['rss_after_load_mb']} | "
                 f"{r['rss_model_delta_mb']} | {r['rss_peak_mb']} | {pf(r['gate_recall_pass'])} | {pf(r['target_p95_pass'])} |")
    any_b = next(iter(b3.values()))
    L.append(f"\nSubset: {any_b['subset_prompts']} prompts (healthcare + agentic + fintech/legal), mean "
             f"{any_b['mean_chars_per_prompt']} chars. Recall overlap = gold Tier 2 entity overlapped by a prediction of the "
             "same type (FACILITY/ORG interchangeable). Covered = prediction fully contains gold. Latency = NER inference on "
             "normalized text, single process, CPU.\n")
    for b, r in b3.items():
        L.append(f"\n**{r['backend_label']}** by entity type:\n")
        L.append("| Type | Gold | Overlap recall % | Covered recall % | Exact % |\n|---|---|---|---|---|")
        for t, v in r["by_entity_type"].items():
            L.append(f"| {t} | {v['gold']} | {v['recall_overlap_pct']} | {v['recall_covered_pct']} | {v['recall_exact_pct']} |")
        L.append("Latency by slice: " + "; ".join(f"{k}: p50 {v['p50_ms']} / p95 {v['p95_ms']} ms" for k, v in r["latency_by_slice"].items()))

    # B4
    b4 = R["benchmark_4_compression"]
    L.append("\n## Benchmark 4 — Cache-Safe Compression & Net Token Savings\n")
    L.append(f"Placeholder format: `{FORMAT_LABEL[b4['placeholder_format']]}`. Net reduction = 1 − outbound(redacted + compressed) / original, "
             "so placeholder overhead is included. v0.1 target from plan: 25–45%.\n")
    L.append("| Slice | Tokenizer | Original tok | Redacted tok | Redacted+compressed tok | Redaction overhead % | Net reduction % |\n|---|---|---|---|---|---|---|")
    for sl, d in b4["by_slice"].items():
        for t, v in d.items():
            L.append(f"| {sl} | {t} | {v['orig_tokens']} | {v['redacted_tokens']} | {v['redacted_compressed_tokens']} | "
                     f"{v['redaction_overhead_pct']} | {v['net_token_reduction_pct']} |")
    for t, v in b4["blended"].items():
        L.append(f"| **blended** | {t} | {v['orig_tokens']} | {v['redacted_tokens']} | {v['redacted_compressed_tokens']} | "
                 f"{v['redaction_overhead_pct']} | {v['net_token_reduction_pct']} |")
    js = b4["json_structural_roundtrip"]
    L.append(f"\nJSON structural round-trip: {js['ok']}/{js['blocks']} blocks ({js['note']}).")
    pl = b4["pipeline_latency_redact_plus_compress"]
    L.append(f"Pipeline latency (detect Tier1+Tier2 + redact + compress) per prompt: p50 {pl['p50_ms']} ms · p95 {pl['p95_ms']} ms · p99 {pl['p99_ms']} ms.")

    # B5
    b5 = R["benchmark_5_prefix_stability"]
    L.append("\n## Benchmark 5 — KV-Cache Prefix Stability (gate ≥ 95%)\n")
    L.append("50 multi-turn agent conversations; a turn pair is stable if the outbound request of turn k+1 starts with the "
             "exact outbound bytes of turn k. Segments are compressed independently at turn boundaries.\n")
    L.append("| Format | Vault scope | Turn pairs | Byte-exact | Stability % | Gate |\n|---|---|---|---|---|---|")
    for k, r in b5.items():
        fmt, scope = k.split("|")
        L.append(f"| `{FORMAT_LABEL[fmt]}` | {scope} | {r['turn_pairs']} | {r['byte_exact_prefix_matches']} | "
                 f"{r['prefix_stability_pct']} | {pf(r['gate_pass'])} |")
    for k, r in b5.items():
        for ex in r["unstable_examples"][:2]:
            L.append(f"- unstable {k} {ex['id']} turn {ex['turn']} @ {ex['diverge_at']}: prev `{ex['prev']!r}` vs next `{ex['next']!r}`")

    # B6
    b6 = R["benchmark_6_roundtrip"]
    L.append("\n## Benchmark 6 — Lossless Literal Round-Trip & 1-Byte SSE Fuzzing (gate 100.0%)\n")
    L.append(b6["definition"] + "\n")
    L.append("| Format | Non-streaming | SSE random chunks | SSE 1-byte | Max holdback chars | Gate |\n|---|---|---|---|---|---|")
    for fmt in FORMAT_LABEL:
        r = b6[fmt]
        L.append(f"| `{FORMAT_LABEL[fmt]}` | {r['nonstream']['ok']}/{r['nonstream']['total']} ({r['nonstream']['pct']}%) | "
                 f"{r['sse_random_chunks']['ok']}/{r['sse_random_chunks']['total']} ({r['sse_random_chunks']['pct']}%) | "
                 f"{r['sse_1byte']['ok']}/{r['sse_1byte']['total']} ({r['sse_1byte']['pct']}%) | {r['max_holdback_chars_observed']} | {pf(r['gate_pass'])} |")
    for fmt in FORMAT_LABEL:
        if b6[fmt]["failures"]:
            L.append(f"- failures `{FORMAT_LABEL[fmt]}`: {b6[fmt]['failures'][:10]}")
    L.append("")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(L))
