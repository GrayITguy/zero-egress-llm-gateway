#!/usr/bin/env python3
"""Week 1 local ($0 API) benchmark runner for the HIPAA-first v0.1 eval harness.

Runs 6 benchmarks on CPU only and writes results/results.json, results/results.csv and SCORECARD.md.
No network calls are made: tokenizers are local files (tiktoken BPE files are cached under
.tiktoken_cache on first use; pre-download once, see eval/README.md).

Usage: .venv/bin/python run_benchmarks.py
"""
from __future__ import annotations

import csv
import gc
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import time
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.environ.setdefault("TIKTOKEN_CACHE_DIR", os.path.join(HERE, ".tiktoken_cache"))
os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")

import psutil  # noqa: E402
import tiktoken  # noqa: E402
from tokenizers import Tokenizer  # noqa: E402

from pipeline import normalizer  # noqa: E402
from pipeline.compressor import compress_suffix  # noqa: E402
from pipeline.detector import CachedDetector, Detector  # noqa: E402
from pipeline.gateway import Gateway, restore_nonstream  # noqa: E402
from pipeline.normalizer import set_active_format  # noqa: E402
from pipeline.sse_deredactor import StreamDeredactor  # noqa: E402
from pipeline.tier1_deterministic import Tier1Detector  # noqa: E402
from pipeline.tier2_ner import load_backend  # noqa: E402
from pipeline.vault import IRREVERSIBLE_MARKERS, Vault, placeholder_regex  # noqa: E402

FORMATS = ["compact_hmac", "verbose_hmac", "ultra_short"]
FORMAT_LABEL = {"compact_hmac": "<P:a7f3>", "verbose_hmac": "[[PII_TYPE_4HEX]]", "ultra_short": "§P1"}
SCOPES = ["per_request", "session_scoped"]
DEFAULT_FORMAT = "compact_hmac"

TENANT_LITERALS = {
    "northstar_health": ["Project Falcon", "Northstar Health Partners"],
    "lakeside_clinic": ["Project Bluebird", "Lakeside Clinic Network"],
    "summit_billing": ["Operation Lantern", "Summit RCM Services"],
    "harbor_fintech": ["Project Ironhorse", "Codename Meridian"],
    "ashford_legal": ["Project Tidewater", "Codename Meridian"],
}
TENANT_MRN = {"northstar_health": r"\b\d{8}\b", "lakeside_clinic": r"\bLC-\d{6}\b", "summit_billing": r"\b\d{7}\b"}

PROC = psutil.Process()


def rss_mb() -> float:
    return PROC.memory_info().rss / 1e6


def pct(x, n):
    return 0.0 if n == 0 else 100.0 * x / n


def percentiles(vals):
    v = sorted(vals)
    if not v:
        return {}
    def q(p):
        k = (len(v) - 1) * p
        f = int(k)
        c = min(f + 1, len(v) - 1)
        return v[f] + (v[c] - v[f]) * (k - f)
    return {"p50_ms": round(q(0.50), 3), "p95_ms": round(q(0.95), 3), "p99_ms": round(q(0.99), 3),
            "mean_ms": round(statistics.mean(v), 3), "max_ms": round(max(v), 3), "n": len(v)}


def overlaps(a0, a1, b0, b1):
    return a0 < b1 and b0 < a1


def load_corpus():
    with open(os.path.join(HERE, "corpus", "dataset_v01.jsonl"), encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def is_hc(rec):
    return rec["slice"] != "fintech_legal"


# ============================================================================= tokenizers
class Tokenizers:
    def __init__(self):
        self.t = {}
        self.meta = {}
        for name in ("o200k_base", "cl100k_base"):
            enc = tiktoken.get_encoding(name)
            self.t[f"openai_{name}"] = lambda s, enc=enc: len(enc.encode(s, disallowed_special=()))
            self.meta[f"openai_{name}"] = f"EXACT (tiktoken {name}, local BPE ranks)"
        cl_path = os.path.join(HERE, "models/tokenizers/claude-approx/tokenizer.json")
        if os.path.isfile(cl_path):
            cl = Tokenizer.from_file(cl_path)
            self.t["anthropic_claude_approx"] = lambda s, cl=cl: len(cl.encode(s, add_special_tokens=False).ids)
            self.meta["anthropic_claude_approx"] = ("APPROXIMATE (Xenova/claude-tokenizer, legacy Claude 1/2-era BPE "
                                                   "bundled in anthropic-sdk-python; NOT the current Claude 3+ tokenizer)")
        else:
            print(f"[tokenizers] skipping anthropic_claude_approx: local file not found ({cl_path}); see eval/README.md", file=sys.stderr)
        gm_path = os.path.join(HERE, "models/tokenizers/gemma/tokenizer.json")
        if os.path.isfile(gm_path):
            gm = Tokenizer.from_file(gm_path)
            self.t["gemini_gemma_approx"] = lambda s, gm=gm: len(gm.encode(s, add_special_tokens=False).ids)
            self.meta["gemini_gemma_approx"] = ("APPROXIMATE (Gemma SentencePiece tokenizer, same family as Gemini; "
                                               "NOT an official Gemini count)")
        else:
            print(f"[tokenizers] skipping gemini_gemma_approx: local file not found ({gm_path}); see eval/README.md", file=sys.stderr)

    def count(self, name, s):
        return self.t[name](s)


# ============================================================================= helpers
def expected_restored(text, spans):
    """Original text where irreversible spans are replaced by their constant marker."""
    exp = text
    for s in sorted(spans, key=lambda s: -s.start):
        if s.policy_action == "REDACT_IRREVERSIBLE":
            exp = exp[:s.start] + IRREVERSIBLE_MARKERS.get(s.entity_type, "[[R:SECRET]]") + exp[s.end:]
    return exp


def chunk_random(s, rng):
    out, i = [], 0
    while i < len(s):
        n = rng.randint(1, 24)
        out.append(s[i:i + n])
        i += n
    return out


def sse_encode(payload: dict) -> str:
    return "data: " + json.dumps(payload, ensure_ascii=False) + "\n\n"


def build_stream_text(redacted_prompt: str, mode: str):
    """Simulate the provider response stream that echoes the (redacted) content.

    mode=text      : OpenAI-style chat.completion.chunk deltas with plain text content
    mode=tool_args : deltas carrying tool_calls[].function.arguments (a JSON string inside JSON)
    """
    if mode == "text":
        return redacted_prompt, False
    args = json.dumps({"summary": redacted_prompt}, ensure_ascii=False)
    return args, True


def sse_frames(stream_text: str, mode: str, pieces: list[str]) -> str:
    frames = []
    for p in pieces:
        if mode == "text":
            frames.append(sse_encode({"choices": [{"delta": {"content": p}}]}))
        else:
            frames.append(sse_encode({"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"arguments": p}}]}}]}))
    frames.append("data: [DONE]\n\n")
    return "".join(frames)


def sse_extract(raw: str, mode: str) -> str:
    """Client-side: parse SSE frames and concatenate deltas (JSON-decoding the envelope)."""
    out = []
    for line in raw.split("\n"):
        if not line.startswith("data: ") or line == "data: [DONE]":
            continue
        obj = json.loads(line[6:])
        d = obj["choices"][0]["delta"]
        out.append(d["content"] if mode == "text" else d["tool_calls"][0]["function"]["arguments"])
    return "".join(out)


def deredact_sse_bytes(raw: str, vault, fmt: str, json_mode: bool, chunk_bytes: int | None, rng=None):
    """Feed raw SSE bytes (possibly split inside UTF-8 sequences) through the de-redactor.

    The de-redactor here operates on the raw SSE wire text in json_mode, i.e. it must keep the JSON
    envelope valid and escape restored values correctly. Returns (output_wire_text, max_hold_chars).
    """
    data = raw.encode("utf-8")
    chunks = []
    i = 0
    while i < len(data):
        if chunk_bytes is None:
            n = rng.randint(1, 64)
        else:
            n = chunk_bytes
        chunks.append(data[i:i + n])
        i += n
    d = StreamDeredactor(vault, fmt, json_mode=json_mode)
    out = []
    pending = b""
    for c in chunks:
        pending += c
        # decode as much valid UTF-8 as possible, keep trailing partial sequence
        cut = len(pending)
        for back in range(1, min(4, len(pending)) + 1):
            b = pending[-back]
            if b & 0b11000000 == 0b10000000:
                continue
            need = 1 if b < 0x80 else 2 if b < 0xE0 else 3 if b < 0xF0 else 4
            if need > back:
                cut = len(pending) - back
            break
        piece, pending = pending[:cut], pending[cut:]
        if piece:
            out.append(d.feed(piece.decode("utf-8")))
    if pending:
        out.append(d.feed(pending.decode("utf-8", errors="replace")))
    out.append(d.finish())
    return "".join(out), d.max_hold_observed


# ============================================================================= benchmark 1
PLACEHOLDER_SAMPLES = {
    "compact_hmac": ["<P:a7f3>", "<D:1b2c>", "<M:9e0f>"],
    "verbose_hmac": ["[[PII_PERSON_a7f3]]", "[[PII_CLINICAL_DATE_1b2c]]", "[[PII_MRN_9e0f]]"],
    "ultra_short": ["§P1", "§D2", "§M3"],
}


def bench1(recs, detector, tok: Tokenizers):
    res = {"tokenizers": tok.meta, "formats": {}}
    rng = random.Random(7)
    for fmt in FORMATS:
        set_active_format(fmt)
        r = {"label": FORMAT_LABEL[fmt]}
        # isolated placeholder token cost
        iso = {}
        for tname in tok.t:
            iso[tname] = [tok.count(tname, s) for s in PLACEHOLDER_SAMPLES[fmt]]
        r["isolated_placeholder_tokens"] = {k: {"samples": dict(zip(PLACEHOLDER_SAMPLES[fmt], v)),
                                               "mean": round(statistics.mean(v), 3)} for k, v in iso.items()}
        # corpus-level overhead: redacted (no compression) vs original
        sums = {t: {"orig": 0, "red": 0} for t in tok.t}
        by_slice = defaultdict(lambda: {t: {"orig": 0, "red": 0} for t in tok.t})
        gw = Gateway(detector, fmt, "session_scoped", compress=False)
        n_ph = 0
        ph_token_sum = {t: 0 for t in tok.t}
        collisions = 0
        max_ph_len = 0
        ph_charset = Counter()
        hold_max = 0
        hold_obs = []
        for rec in recs:
            red, repl, spans, vault = gw.redact_only(rec["text"], rec["tenant_id"], rec["session_id"],
                                                     healthcare=is_hc(rec), use_tier2=True)
            collisions += vault.collisions
            for ph, _ in vault.items():
                max_ph_len = max(max_ph_len, len(ph))
                n_ph += 1
                for tname in tok.t:
                    ph_token_sum[tname] += tok.count(tname, ph)
                for ch in ph:
                    ph_charset["non_ascii" if ord(ch) > 127 else "ascii"] += 1
            for tname in tok.t:
                o = tok.count(tname, rec["text"])
                d = tok.count(tname, red)
                sums[tname]["orig"] += o
                sums[tname]["red"] += d
                by_slice[rec["slice"]][tname]["orig"] += o
                by_slice[rec["slice"]][tname]["red"] += d
            # observed holdback on 1-byte streaming of the redacted prompt
            dd = StreamDeredactor(vault, fmt)
            for ch in red:
                dd.feed(ch)
            dd.finish()
            hold_obs.append(dd.max_hold_observed)
            hold_max = max(hold_max, dd.max_hold_observed)
        r["distinct_placeholders_issued"] = n_ph
        r["mean_tokens_per_issued_placeholder"] = {t: round(ph_token_sum[t] / max(1, n_ph), 3) for t in tok.t}
        r["corpus_placeholder_overhead"] = {
            t: {"orig_tokens": v["orig"], "redacted_tokens": v["red"], "delta_tokens": v["red"] - v["orig"],
                "overhead_pct": round(pct(v["red"] - v["orig"], v["orig"]), 3)}
            for t, v in sums.items()}
        r["overhead_by_slice_pct"] = {
            sl: {t: round(pct(v[t]["red"] - v[t]["orig"], v[t]["orig"]), 3) for t in tok.t}
            for sl, v in by_slice.items()}
        r["hmac_4hex_collisions_resolved"] = collisions
        r["max_placeholder_len_chars"] = max_ph_len
        r["theoretical_holdback_chars"] = max_ph_len + 1  # +1 for a leading escape backslash
        r["observed_max_holdback_chars_1byte_stream"] = hold_max
        r["observed_mean_max_holdback_chars"] = round(statistics.mean(hold_obs), 3)
        r["placeholder_chars"] = dict(ph_charset)
        res["formats"][fmt] = r

    # spoofing / collision resistance on the 6 spoof prompts (+ forged irreversible markers)
    spoof = [rec for rec in recs if rec["subtype"] == "spoof"]
    forged = ["prefix [[R:SSN]] suffix, patient ", "literal [[R:SECRET]] here"]
    for fmt in FORMATS:
        set_active_format(fmt)
        gw = Gateway(detector, fmt, "session_scoped", compress=False)
        naive_corrupt = 0
        escaped_corrupt = 0
        total = 0
        survived = 0
        for rec in spoof:
            gold = [e for e in rec["entities"] if e["entity_type"] == "PLACEHOLDER_SPOOF"]
            red, repl, spans, vault = gw.redact_only(rec["text"], rec["tenant_id"], rec["session_id"],
                                                     healthcare=True)
            # simulate a model that echoes the prompt; force the vault to contain the spoof keys so a
            # naive de-redactor WOULD substitute (worst case collision)
            for g in gold:
                vault._rev.setdefault(g["text"], bytearray(b"LEAKED_OTHER_PATIENT_VALUE"))
            back = restore_nonstream(red, vault)
            for g in gold:
                total += 1
                if g["text"] in back:
                    survived += 1
                else:
                    escaped_corrupt += 1
            # naive: no spoof escape at all
            naive_red, _ = __import__("pipeline.vault", fromlist=["redact"]).redact(rec["text"], spans, vault)
            naive_back = naive_restore_no_escape(naive_red, vault, fmt)
            for g in gold:
                if g["text"] not in naive_back:
                    naive_corrupt += 1
        # forged irreversible marker
        forged_leak = 0
        for k, f in enumerate(forged):
            red, repl, spans, vault = gw.redact_only(f, "northstar_health", f"forged-{k}")
            back = restore_nonstream(red, vault)
            if f not in back:
                forged_leak += 1
        res["formats"][fmt]["spoof"] = {
            "spoof_literals_tested": total,
            "survived_roundtrip_with_escape": survived,
            "corrupted_with_escape": escaped_corrupt,
            "corrupted_without_escape_naive": naive_corrupt,
            "forged_irreversible_marker_corrupted": forged_leak,
            "forged_irreversible_marker_tested": len(forged),
        }
    return res


def naive_restore_no_escape(text, vault, fmt):
    rx = placeholder_regex(fmt)
    def sub(m):
        v = vault.lookup(m.group(0))
        return m.group(0) if v is None else v
    return rx.sub(sub, text)


# ============================================================================= benchmark 2
COMPAT = {("INSURANCE_ID", "MBI"), ("INSURANCE_ID", "MRN"), ("INSURANCE_ID", "INSURANCE_ID"),
          ("DATE", "CLINICAL_DATE"), ("DATE", "DOB"), ("CLINICAL_DATE", "DATE"), ("DOB", "DATE"),
          ("MBI", "INSURANCE_ID")}


def type_ok(gold_t, pred_t):
    return gold_t == pred_t or (gold_t, pred_t) in COMPAT


def bench2(recs, det_t1: Detector):
    set_active_format(DEFAULT_FORMAT)
    stats = defaultdict(lambda: Counter())
    slice_stats = defaultdict(lambda: Counter())
    misses = []
    fps = []
    partial = []
    irr_total = irr_outbound_leak = irr_vaulted = 0
    allow_total = allow_preserved = 0
    allow_misdetected = 0
    pred_total = pred_tp = 0
    t1_latency = []
    for rec in recs:
        text = rec["text"]
        t0 = time.perf_counter()
        spans, norm = det_t1.detect(text, tenant=rec["tenant_id"], healthcare=is_hc(rec), use_tier2=False)
        t1_latency.append((time.perf_counter() - t0) * 1000)
        vault = Vault(DEFAULT_FORMAT, "per_request", tenant_id=rec["tenant_id"])
        from pipeline.vault import redact
        red, repl = redact(text, spans, vault)
        gold = [e for e in rec["entities"] if e["tier"] == 1]
        for g in gold:
            st = stats[g["entity_type"]]
            ss = slice_stats[rec["slice"]]
            st["gold"] += 1
            ss["gold"] += 1
            ov = [s for s in spans if overlaps(s.start, s.end, g["start"], g["end"])]
            typed = [s for s in ov if type_ok(g["entity_type"], s.entity_type)]
            covered = any(s.start <= g["start"] and s.end >= g["end"] for s in typed)
            if covered:
                st["recalled_typed"] += 1
                ss["recalled_typed"] += 1
            else:
                misses.append({"id": rec["id"], "type": g["entity_type"], "text": g["text"],
                               "overlapping_preds": [(s.entity_type, s.text) for s in ov]})
            if g["policy_action"] == "ALLOW":
                allow_total += 1
                if text[g["start"]:g["end"]] in red and not any(s.policy_action != "ALLOW" for s in ov):
                    allow_preserved += 1
                if any(s.policy_action != "ALLOW" for s in ov):
                    allow_misdetected += 1
            else:
                # protected = every character of the gold span is covered by redacting predictions
                pos = g["start"]
                ok = True
                for s in sorted(ov, key=lambda s: s.start):
                    if s.policy_action == "ALLOW":
                        continue
                    if s.start > pos:
                        break
                    pos = max(pos, s.end)
                protected = pos >= g["end"]
                if protected:
                    st["protected"] += 1
                    ss["protected"] += 1
                elif ov:
                    partial.append({"id": rec["id"], "type": g["entity_type"], "text": g["text"]})
                if g["policy_action"] == "REDACT_IRREVERSIBLE":
                    irr_total += 1
                    if g["text"] in red:
                        irr_outbound_leak += 1
                    if any(g["text"] == v or (len(g["text"]) > 5 and g["text"] in v) for _, v in vault.items()):
                        irr_vaulted += 1
        for s in spans:
            pred_total += 1
            if any(overlaps(s.start, s.end, g["start"], g["end"]) for g in rec["entities"]):
                pred_tp += 1
            else:
                fps.append({"id": rec["id"], "type": s.entity_type, "text": s.text})
        vault.evict()
    by_type = {}
    tot_gold = tot_rec = tot_prot = 0
    for t, c in sorted(stats.items()):
        by_type[t] = {"gold": c["gold"], "recalled_typed": c["recalled_typed"],
                      "recall_typed_pct": round(pct(c["recalled_typed"], c["gold"]), 3)}
        if t not in ("ICD10", "CPT"):
            by_type[t]["protected"] = c["protected"]
            by_type[t]["protected_pct"] = round(pct(c["protected"], c["gold"]), 3)
            tot_prot += c["protected"]
        tot_gold += c["gold"]
        tot_rec += c["recalled_typed"]
    sens_gold = sum(c["gold"] for t, c in stats.items() if t not in ("ICD10", "CPT"))
    overall_recall = pct(tot_rec, tot_gold)
    return {
        "gold_tier1_entities": tot_gold,
        "recalled_typed": tot_rec,
        "recall_typed_pct": round(overall_recall, 3),
        "sensitive_gold": sens_gold,
        "sensitive_protected": tot_prot,
        "sensitive_protected_pct": round(pct(tot_prot, sens_gold), 3),
        "gate_recall_pct": 99.5,
        "gate_pass": overall_recall >= 99.5,
        "precision_pct": round(pct(pred_tp, pred_total), 3),
        "predictions": pred_total,
        "false_positives": len(fps),
        "false_positive_examples": fps[:25],
        "by_entity_type": by_type,
        "by_slice": {sl: {"gold": c["gold"], "recalled_typed": c["recalled_typed"],
                          "recall_typed_pct": round(pct(c["recalled_typed"], c["gold"]), 3)}
                     for sl, c in sorted(slice_stats.items())},
        "misses": misses[:50],
        "partial_coverage": partial[:50],
        "irreversible": {"gold": irr_total, "present_in_outbound": irr_outbound_leak,
                         "stored_in_vault": irr_vaulted,
                         "vaulted_pct": round(pct(irr_vaulted, irr_total), 3),
                         "pass": irr_vaulted == 0 and irr_outbound_leak == 0},
        "allow_icd_cpt": {"gold": allow_total, "preserved_verbatim": allow_preserved,
                          "preserved_pct": round(pct(allow_preserved, allow_total), 3),
                          "overlapped_by_redacting_prediction": allow_misdetected,
                          "pass": allow_preserved == allow_total},
        "tier1_latency_per_prompt": percentiles(t1_latency),
    }


# ============================================================================= benchmark 3
TIER2_COMPAT = {("FACILITY", "ORG"), ("ORG", "FACILITY")}


def _ner_worker(backend_name, out_path):
    """Runs in a subprocess so RSS reflects one backend only."""
    recs = load_corpus()
    subset = [r for r in recs if r["slice"] in ("healthcare", "fintech_legal", "agentic")]
    gc.collect()
    base = rss_mb()
    t0 = time.perf_counter()
    backend = load_backend(backend_name)
    load_s = time.perf_counter() - t0
    gc.collect()
    after_load = rss_mb()
    # warm-up
    for r in subset[:5]:
        backend.detect(r["text"])
    lat_all, lat_by_slice = [], defaultdict(list)
    per_type = defaultdict(Counter)
    pred_total = pred_fp = pred_overlap_gold_other = 0
    fp_examples = []
    misses = []
    peak = after_load
    for idx, rec in enumerate(subset):
        norm = normalizer.normalize(rec["text"])
        t0 = time.perf_counter()
        raw_preds = backend.detect(norm.text)
        dt = (time.perf_counter() - t0) * 1000
        lat_all.append(dt)
        lat_by_slice[rec["slice"]].append(dt)
        preds = []
        for p in raw_preds:
            s, e = norm.to_original(p.start, p.end)
            preds.append((s, e, p.entity_type, rec["text"][s:e]))
        gold = [g for g in rec["entities"] if g["tier"] == 2]
        for g in gold:
            c = per_type[g["entity_type"]]
            c["gold"] += 1
            ov = [p for p in preds if overlaps(p[0], p[1], g["start"], g["end"])]
            typed = [p for p in ov if p[2] == g["entity_type"] or (g["entity_type"], p[2]) in TIER2_COMPAT]
            if typed:
                c["overlap_typed"] += 1
                if any(p[0] <= g["start"] and p[1] >= g["end"] for p in typed):
                    c["covered_typed"] += 1
                if any(p[0] == g["start"] and p[1] == g["end"] for p in typed):
                    c["exact_typed"] += 1
            else:
                misses.append({"id": rec["id"], "type": g["entity_type"], "text": g["text"],
                               "preds": [(p[2], p[3]) for p in ov]})
        gold_all = rec["entities"]
        for p in preds:
            pred_total += 1
            if not any(overlaps(p[0], p[1], g["start"], g["end"]) for g in gold_all):
                pred_fp += 1
                if len(fp_examples) < 30:
                    fp_examples.append({"id": rec["id"], "type": p[2], "text": p[3]})
        if idx % 10 == 0:
            peak = max(peak, rss_mb())
    peak = max(peak, rss_mb())
    tot = Counter()
    by_type = {}
    for t, c in sorted(per_type.items()):
        by_type[t] = {"gold": c["gold"],
                      "recall_overlap_pct": round(pct(c["overlap_typed"], c["gold"]), 3),
                      "recall_covered_pct": round(pct(c["covered_typed"], c["gold"]), 3),
                      "recall_exact_pct": round(pct(c["exact_typed"], c["gold"]), 3)}
        tot.update(c)
    out = {
        "backend": backend_name,
        "backend_label": backend.name,
        "subset_prompts": len(subset),
        "mean_chars_per_prompt": round(statistics.mean(len(r["text"]) for r in subset), 1),
        "gold_tier2_entities": tot["gold"],
        "recall_overlap_pct": round(pct(tot["overlap_typed"], tot["gold"]), 3),
        "recall_covered_pct": round(pct(tot["covered_typed"], tot["gold"]), 3),
        "recall_exact_pct": round(pct(tot["exact_typed"], tot["gold"]), 3),
        "by_entity_type": by_type,
        "predictions": pred_total,
        "false_positives": pred_fp,
        "false_positive_rate_pct": round(pct(pred_fp, pred_total), 3),
        "false_positive_examples": fp_examples,
        "miss_examples": misses[:40],
        "latency_all": percentiles(lat_all),
        "latency_by_slice": {k: percentiles(v) for k, v in lat_by_slice.items()},
        "rss_before_load_mb": round(base, 1),
        "rss_after_load_mb": round(after_load, 1),
        "rss_model_delta_mb": round(after_load - base, 1),
        "rss_peak_mb": round(peak, 1),
        "load_time_s": round(load_s, 3),
    }
    out["gate_recall_pct"] = 97.0
    out["gate_recall_pass"] = out["recall_overlap_pct"] >= 97.0
    out["target_p95_ms"] = 35.0
    out["target_p95_pass"] = out["latency_all"]["p95_ms"] <= 35.0
    with open(out_path, "w") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)


def bench3():
    res = {}
    for b in ("spacy", "gliner_onnx_int8"):  # required backends only; optional PyTorch reference dropped
        out_path = os.path.join(HERE, "results", f"_ner_{b}.json")
        subprocess.run([sys.executable, os.path.abspath(__file__), "--ner-worker", b, out_path], check=True,
                       cwd=HERE)
        with open(out_path) as f:
            res[b] = json.load(f)
        os.remove(out_path)
    return res


# ============================================================================= benchmark 4
def agent_turn_texts(rec):
    """Yield (turn_index, text_snapshot, segment_bounds_original) for each LLM call in a conversation."""
    ends = rec["cache"]["turn_snapshot_ends"]
    seg_starts = [0] + [s["start"] - len(f"\n<|{s['role']}|>\n") for s in rec["cache"]["segments"][1:]]
    out = []
    for k, end in enumerate(ends):
        bounds = [b for b in seg_starts if 0 < b < end]
        out.append((k, rec["text"][:end], bounds))
    return out, seg_starts


def bench4(recs, detector, tok: Tokenizers):
    set_active_format(DEFAULT_FORMAT)
    gw = Gateway(detector, DEFAULT_FORMAT, "session_scoped", compress=True)
    slices = defaultdict(lambda: {t: Counter() for t in tok.t})
    lossless_fail = 0
    n_docs = 0
    comp_latency = []
    for rec in recs:
        if rec["slice"] == "agentic":
            turns, _ = agent_turn_texts(rec)
            text = turns[-1][1]
            bounds = turns[-1][2]
        else:
            text, bounds = rec["text"], []
        t0 = time.perf_counter()
        red, repl, spans, vault = gw.redact_only(text, rec["tenant_id"], rec["session_id"], healthcare=is_hc(rec))
        out, _, _, _ = gw.process(text, rec["tenant_id"], rec["session_id"], segment_bounds=bounds,
                                  healthcare=is_hc(rec))
        el = (time.perf_counter() - t0) * 1000
        if isinstance(detector, CachedDetector):
            # two cached detect calls happened (redact_only + process); charge the real uncached cost once
            el = el + (detector.uncached_ms(text, rec["tenant_id"], is_hc(rec), True) or 0.0)
        comp_latency.append(el)
        n_docs += 1
        for tname in tok.t:
            c = slices[rec["slice"]][tname]
            c["orig"] += tok.count(tname, text)
            c["redacted_only"] += tok.count(tname, red)
            c["redacted_compressed"] += tok.count(tname, out)
    table = {}
    totals = {t: Counter() for t in tok.t}
    for sl, d in slices.items():
        table[sl] = {}
        for tname, c in d.items():
            totals[tname].update(c)
            table[sl][tname] = {
                "orig_tokens": c["orig"],
                "redacted_tokens": c["redacted_only"],
                "redacted_compressed_tokens": c["redacted_compressed"],
                "redaction_overhead_pct": round(pct(c["redacted_only"] - c["orig"], c["orig"]), 3),
                "net_token_reduction_pct": round(pct(c["orig"] - c["redacted_compressed"], c["orig"]), 3),
                "compression_only_reduction_vs_redacted_pct": round(
                    pct(c["redacted_only"] - c["redacted_compressed"], c["redacted_only"]), 3),
            }
    blended = {}
    for tname, c in totals.items():
        blended[tname] = {
            "orig_tokens": c["orig"], "redacted_tokens": c["redacted_only"],
            "redacted_compressed_tokens": c["redacted_compressed"],
            "redaction_overhead_pct": round(pct(c["redacted_only"] - c["orig"], c["orig"]), 3),
            "net_token_reduction_pct": round(pct(c["orig"] - c["redacted_compressed"], c["orig"]), 3),
        }
    # losslessness check of the compressor on the suffix (structural: JSON equal ignoring stripped null/empty)
    from pipeline.compressor import JSON_BLOCK, _strip_empty, _unfold_tables, compress_json
    json_blocks = json_ok = 0
    for rec in recs:
        for m in JSON_BLOCK.finditer(rec["text"]):
            src = rec["text"][m.span(1)[0]:m.span(1)[1]] if m.group(1) is not None else rec["text"][m.start():m.end()]
            r = compress_json(src)
            if r is None:
                continue
            json_blocks += 1
            try:
                if _unfold_tables(json.loads(r[0])) == _strip_empty(json.loads(src)):
                    json_ok += 1
            except Exception:
                pass
    return {
        "placeholder_format": DEFAULT_FORMAT,
        "by_slice": table,
        "blended": blended,
        "target_net_reduction_pct": "25-45 (v0.1 target from plan)",
        "json_structural_roundtrip": {"blocks": json_blocks, "ok": json_ok,
                                      "note": "lossless modulo null/empty-field stripping (intentionally dropped)"},
        "pipeline_latency_redact_plus_compress": percentiles(comp_latency),
        "notes": "Agentic slice uses the final-turn snapshot; segments are compressed independently per cache segment.",
    }


# ============================================================================= benchmark 5
def bench5(recs, detector):
    agent = [r for r in recs if r["slice"] == "agentic"]
    res = {}
    for fmt in FORMATS:
        set_active_format(fmt)
        for scope in SCOPES:
            pairs = stable = 0
            unstable_examples = []
            gw = Gateway(detector, fmt, scope, compress=True)
            for rec in agent:
                turns, _ = agent_turn_texts(rec)
                outs = []
                for k, text, bounds in turns:
                    nonce = f"{rec['id']}-turn{k}"  # fresh per-request vault each turn
                    out, _, _, _ = gw.process(text, rec["tenant_id"], rec["session_id"], segment_bounds=bounds,
                                              healthcare=True, request_nonce=nonce)
                    outs.append(out)
                for k in range(len(outs) - 1):
                    pairs += 1
                    if outs[k + 1].startswith(outs[k]):
                        stable += 1
                    elif len(unstable_examples) < 5:
                        a, b = outs[k], outs[k + 1]
                        j = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), min(len(a), len(b)))
                        unstable_examples.append({"id": rec["id"], "turn": k, "diverge_at": j,
                                                  "prev": a[max(0, j - 40):j + 40], "next": b[max(0, j - 40):j + 40]})
            rate = pct(stable, pairs)
            res[f"{fmt}|{scope}"] = {"turn_pairs": pairs, "byte_exact_prefix_matches": stable,
                                    "prefix_stability_pct": round(rate, 3), "gate_pct": 95.0,
                                    "gate_pass": rate >= 95.0, "unstable_examples": unstable_examples}
    return res


# ============================================================================= benchmark 6
def bench6(recs, detector):
    rng = random.Random(1234)
    res = {}
    sse_recs = [r for r in recs if r["subtype"] == "sse_fuzz"]
    for fmt in FORMATS:
        set_active_format(fmt)
        gw = Gateway(detector, fmt, "per_request", compress=False)
        c = Counter()
        fails = []
        hold = []
        t_lat = []
        for rec in recs:
            red, repl, spans, vault = gw.redact_only(rec["text"], rec["tenant_id"], rec["session_id"],
                                                     healthcare=is_hc(rec), request_nonce=rec["id"])
            exp = expected_restored(rec["text"], spans)
            # non-streaming
            c["nonstream_total"] += 1
            if restore_nonstream(red, vault) == exp:
                c["nonstream_ok"] += 1
            else:
                fails.append({"id": rec["id"], "mode": "nonstream"})
            # response = echo of redacted prompt, as SSE wire text
            mode = rec.get("sse_mode", "text") if rec["subtype"] == "sse_fuzz" else ("tool_args" if rec["slice"] == "agentic" else "text")
            stream_text, json_mode = build_stream_text(red, mode)
            pieces = [stream_text[i:i + 7] for i in range(0, len(stream_text), 7)]
            raw = sse_frames(stream_text, mode, pieces)
            for label, cb in (("sse_random_chunks", None), ("sse_1byte", 1)):
                t0 = time.perf_counter()
                out_wire, mh = deredact_sse_bytes(raw, vault, fmt, json_mode=True, chunk_bytes=cb, rng=rng)
                t_lat.append((time.perf_counter() - t0) * 1000)
                hold.append(mh)
                c[label + "_total"] += 1
                try:
                    got = sse_extract(out_wire, mode)
                    if mode == "tool_args":
                        got = json.loads(got)["summary"]
                    ok = got == exp
                except Exception as ex:
                    ok = False
                if ok:
                    c[label + "_ok"] += 1
                else:
                    fails.append({"id": rec["id"], "mode": label, "stream": mode})
        # adversarial SSE subset summary
        res[fmt] = {
            "nonstream": {"ok": c["nonstream_ok"], "total": c["nonstream_total"],
                          "pct": round(pct(c["nonstream_ok"], c["nonstream_total"]), 3)},
            "sse_random_chunks": {"ok": c["sse_random_chunks_ok"], "total": c["sse_random_chunks_total"],
                                  "pct": round(pct(c["sse_random_chunks_ok"], c["sse_random_chunks_total"]), 3)},
            "sse_1byte": {"ok": c["sse_1byte_ok"], "total": c["sse_1byte_total"],
                          "pct": round(pct(c["sse_1byte_ok"], c["sse_1byte_total"]), 3)},
            "max_holdback_chars_observed": max(hold) if hold else 0,
            "stream_deredact_latency_per_response": percentiles(t_lat),
            "failures": fails[:30],
        }
        allok = all(res[fmt][k]["ok"] == res[fmt][k]["total"] for k in ("nonstream", "sse_random_chunks", "sse_1byte"))
        res[fmt]["gate_pass"] = allok
    res["sse_fuzz_prompts"] = len(sse_recs)
    res["definition"] = ("Success = restored text equals the original prompt, except SSN/PAN/SECRET which must "
                         "remain as irreversible markers [[R:...]]. Streams are raw SSE wire bytes; restored values "
                         "are JSON-escaped by the de-redactor when inside JSON strings; tool_args streams are "
                         "JSON-decoded by the simulated client before comparison.")
    return res


# ============================================================================= scorecard
def write_outputs(results):
    rdir = os.path.join(HERE, "results")
    os.makedirs(rdir, exist_ok=True)
    with open(os.path.join(rdir, "results.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    rows = []

    def walk(prefix, obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                walk(f"{prefix}.{k}" if prefix else str(k), v)
        elif isinstance(obj, list):
            if all(isinstance(x, (int, float, str)) for x in obj):
                rows.append((prefix, json.dumps(obj, ensure_ascii=False)))
            else:
                rows.append((prefix, json.dumps(obj, ensure_ascii=False)[:2000]))
        else:
            rows.append((prefix, obj))
    walk("", results)
    with open(os.path.join(rdir, "results.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["metric", "value"])
        w.writerows(rows)


def main():
    if len(sys.argv) >= 4 and sys.argv[1] == "--ner-worker":
        _ner_worker(sys.argv[2], sys.argv[3])
        return
    t_start = time.time()
    recs = load_corpus()
    assert len(recs) == 275
    tok = Tokenizers()
    tier1 = Tier1Detector(TENANT_LITERALS, TENANT_MRN)
    det_t1 = Detector(tier1, None)
    print("[bench3] NER shootout (subprocess per backend)", flush=True)
    b3 = bench3()
    # choose tier2 backend for pipeline-level benchmarks: highest overlap recall
    best = max(b3, key=lambda k: (b3[k]["recall_overlap_pct"], -b3[k]["latency_all"]["p95_ms"]))
    tier2 = load_backend(best)
    detector = CachedDetector(Detector(tier1, tier2))
    print(f"[pipeline] Tier 2 backend for benchmarks 1/4/5/6: {best}", flush=True)
    print("[bench2] Tier 1 recall", flush=True)
    b2 = bench2(recs, det_t1)
    # Tier 2 contribution to pipeline: run combined detection recall for tier2 types
    print("[bench1] placeholder shootout", flush=True)
    b1 = bench1(recs, detector, tok)
    print("[bench4] compression", flush=True)
    b4 = bench4(recs, detector, tok)
    print("[bench5] prefix stability", flush=True)
    b5 = bench5(recs, detector)
    print("[bench6] round trip", flush=True)
    b6 = bench6(recs, detector)
    results = {
        "meta": {
            "generated_at_local": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
            "python": platform.python_version(),
            "cpu": platform.processor() or platform.machine(),
            "cpu_count": os.cpu_count(),
            "api_spend_usd": 0,
            "live_api_calls": 0,
            "corpus_prompts": len(recs),
            "pipeline_tier2_backend": best,
        },
        "benchmark_1_placeholder_shootout": b1,
        "benchmark_2_tier1": b2,
        "benchmark_3_tier2_ner": b3,
        "benchmark_4_compression": b4,
        "benchmark_5_prefix_stability": b5,
        "benchmark_6_roundtrip": b6,
    }
    results["meta"]["detection_cache"] = {
        "used_by": "benchmarks 1, 4, 5, 6 (pipeline detection = Tier 1 + Tier 2, deterministic per prompt)",
        "unique_detections_computed": detector.misses,
        "cache_replays": detector.hits,
        "benchmark_3_latency": "uncached real per-prompt NER inference in a fresh subprocess per backend",
        "benchmark_4_pipeline_latency": "cached detection time replaced by the measured uncached detection time",
    }
    results["meta"]["runtime_s"] = round(time.time() - t_start, 1)
    write_outputs(results)
    from scorecard import write_scorecard
    write_scorecard(results, os.path.join(HERE, "SCORECARD.md"))
    print("done", results["meta"]["runtime_s"], "s")


if __name__ == "__main__":
    main()
