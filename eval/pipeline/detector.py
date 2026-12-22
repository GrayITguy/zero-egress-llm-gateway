"""Combined detection: normalize -> Tier 1 (+ base64 secrets) -> Tier 2 NER -> merge -> original spans."""
from __future__ import annotations

from .normalizer import normalize
from .tier1_deterministic import PRIORITY, Span, Tier1Detector, resolve_overlaps


class Detector:
    def __init__(self, tier1: Tier1Detector, tier2=None):
        self.tier1 = tier1
        self.tier2 = tier2

    def detect(self, text: str, tenant: str | None = None, healthcare: bool = True, use_tier2: bool = True):
        norm = normalize(text)
        spans = self.tier1.detect(norm.text, tenant=tenant, healthcare=healthcare)
        out: list[Span] = []
        for sp in spans:
            s, e = norm.to_original(sp.start, sp.end)
            out.append(Span(s, e, sp.entity_type, text[s:e], source=sp.source, score=sp.score,
                            policy_action=sp.policy_action))
        for b in norm.b64_secrets:
            out.append(Span(b["start"], b["end"], "SECRET", text[b["start"]:b["end"]], source="base64_inspect",
                            meta={"kind": b["kind"]}))
        if use_tier2 and self.tier2 is not None:
            for sp in self.tier2.detect(norm.text):
                s, e = norm.to_original(sp.start, sp.end)
                if e <= s:
                    continue
                out.append(Span(s, e, sp.entity_type, text[s:e], source=sp.source, score=sp.score))
        # spoof literals are never entities
        out = [sp for sp in out if not any(sp.start < b and a < sp.end for a, b in norm.spoof_spans)]
        merged = resolve_overlaps_mixed(out)
        return merged, norm


def resolve_overlaps_mixed(spans: list[Span]) -> list[Span]:
    """Tier 1 / dictionary / checksum hits win over Tier 2 NER; otherwise priority then length."""
    def key(s: Span):
        tier2 = s.source.startswith("ner")
        return (1 if tier2 else 0, -PRIORITY.get(s.entity_type, 30 if tier2 else 10), -(s.end - s.start), s.start)
    order = sorted(spans, key=key)
    chosen: list[Span] = []
    for sp in order:
        if any(not (sp.end <= c.start or sp.start >= c.end) for c in chosen):
            continue
        chosen.append(sp)
    chosen.sort(key=lambda s: s.start)
    return chosen


class CachedDetector:
    """In-memory memoization of Detector.detect for benchmarks 1/4/5/6.

    Detection for a given (text, tenant, healthcare, use_tier2) is deterministic, so the spans are
    computed once (timed, uncached) and replayed afterwards. Benchmark 3 never uses this class:
    its NER latency is measured with real, uncached per-prompt inference.
    Returned span lists are shallow copies so callers cannot mutate cached state.
    """

    def __init__(self, inner: Detector):
        import copy
        self._copy = copy.copy
        self.inner = inner
        self.tier1 = inner.tier1
        self.tier2 = inner.tier2
        self._cache = {}
        self.detect_ms = {}  # key -> uncached detection wall time (ms)
        self.hits = 0
        self.misses = 0

    def detect(self, text, tenant=None, healthcare=True, use_tier2=True):
        import time
        key = (text, tenant, healthcare, use_tier2)
        if key not in self._cache:
            t0 = time.perf_counter()
            spans, norm = self.inner.detect(text, tenant=tenant, healthcare=healthcare, use_tier2=use_tier2)
            self.detect_ms[key] = (time.perf_counter() - t0) * 1000
            self._cache[key] = (spans, norm)
            self.misses += 1
        else:
            self.hits += 1
        spans, norm = self._cache[key]
        return [self._copy(s) for s in spans], norm

    def uncached_ms(self, text, tenant=None, healthcare=True, use_tier2=True):
        return self.detect_ms.get((text, tenant, healthcare, use_tier2))
