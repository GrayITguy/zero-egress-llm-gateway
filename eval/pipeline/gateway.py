"""End-to-end v0.1 gateway pipeline (offline reference implementation).

request text -> normalize + detect (Tier1 + optional Tier2) -> policy redaction into vault placeholders
-> spoof-escape -> cache-safe segment compression -> outbound text.
response stream -> de-redaction (placeholder restore + spoof unescape).
"""
from __future__ import annotations

from .compressor import compress_suffix
from .normalizer import escape_spoofs, unescape_spoofs
from . import normalizer
from .sse_deredactor import StreamDeredactor, deredact_stream
from .vault import VaultManager, redact


class Gateway:
    def __init__(self, detector, fmt="compact_hmac", scope="per_request", compress=True):
        self.detector = detector
        self.fmt = fmt
        self.scope = scope
        self.compress = compress
        self.vaults = VaultManager(fmt, scope)

    def redact_only(self, text, tenant, session, healthcare=True, use_tier2=True, request_nonce=None):
        spans, norm = self.detector.detect(text, tenant=tenant, healthcare=healthcare, use_tier2=use_tier2)
        vault = self.vaults.get(tenant, session, request_nonce)
        red, recs = redact(text, spans, vault)
        return red, recs, spans, vault

    def process(self, text, tenant, session, segment_bounds=None, healthcare=True, use_tier2=True,
                request_nonce=None, compress=None):
        """segment_bounds: original-text offsets that delimit cache segments (turn boundaries).

        Each segment is redacted and compressed independently, so a segment that was the uncached
        suffix on turn k is re-emitted byte-identically when it becomes part of the cached prefix on
        turn k+1 (provided detection and placeholder assignment are stable).
        """
        compress = self.compress if compress is None else compress
        red, recs, spans, vault = self.redact_only(text, tenant, session, healthcare, use_tier2, request_nonce)
        if not compress:
            return red, recs, spans, vault
        bounds = sorted(set([0] + [b for b in (segment_bounds or []) if 0 < b < len(text)] + [len(text)]))
        out = []
        for a, b in zip(bounds, bounds[1:]):
            seg_spans = [s for s in spans if a <= s.start and s.end <= b]
            # spans crossing a boundary: assign to the segment containing their start, extend segment
            seg_red, _ = redact(text[a:b], [_shift(s, a) for s in seg_spans], vault)
            comp, _ = compress_suffix(seg_red)
            out.append(comp)
        return "".join(out), recs, spans, vault


def _shift(s, a):
    import copy
    s2 = copy.copy(s)
    s2.start -= a
    s2.end -= a
    return s2


def restore_nonstream(redacted_response: str, vault) -> str:
    """Non-streaming restoration: replace placeholders, then invert spoof escaping."""
    from .vault import placeholder_regex
    rx = placeholder_regex(vault.fmt)
    # walk with escape awareness
    out = []
    i = 0
    t = redacted_response
    while i < len(t):
        if t[i] == "\\":
            if i + 1 < len(t) and t[i + 1] == "\\":
                out.append("\\")
                i += 2
                continue
            m = normalizer.ACTIVE_SPOOF_RE.match(t, i + 1) or rx.match(t, i + 1)
            if m:
                out.append(m.group(0))
                i = m.end()
                continue
            out.append(t[i])
            i += 1
            continue
        m = rx.match(t, i)
        if m:
            v = vault.lookup(m.group(0))
            out.append(m.group(0) if v is None else v)
            i = m.end()
            continue
        out.append(t[i])
        i += 1
    return "".join(out)
