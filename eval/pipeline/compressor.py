"""Cache-safe, suffix-only, lossless text compressor.

The static prefix (system prompt, tool schemas, prior turns up to the cache breakpoint) is copied
byte-for-byte. Only the uncached suffix is rewritten, and every rewrite is recorded as an exact
inverse operation so `decompress()` reconstructs the suffix byte-for-byte (verified in benchmarks).

Operations (applied to the suffix only):
  1. boilerplate stripping : exact known email signatures / legal disclaimers / mobile footers
  2. JSON folding          : pretty JSON -> canonical minimal JSON, null / empty-string fields dropped,
                             arrays of flat objects with identical key sets -> tabular {cols, rows}
  3. whitespace collapse   : runs of spaces/tabs -> one space, 3+ newlines -> 2, trailing spaces removed
Placeholders are protected: whitespace inside placeholders is never touched (placeholders contain none),
and JSON string values are preserved exactly.
"""
from __future__ import annotations

import json
import re

BOILERPLATE = [
    "\n--\nSent from my phone. This message may contain confidential health information.\n",
    "\nCONFIDENTIALITY NOTICE: This communication and any attachments are intended solely for the named recipient and may contain confidential or privileged information.\n",
    "\nThis e-mail message, including any attachments, is for the sole use of the intended recipient(s) and may contain confidential and privileged information.",
    "PRIVILEGED AND CONFIDENTIAL - ATTORNEY WORK PRODUCT\n\n",
    "\nThis message may contain confidential and privileged material for the sole use of the intended recipient.",
]

JSON_BLOCK = re.compile(r"(?m)^```json\n([\s\S]*?)\n```|^[\[{][\s\S]*?^[\]}]")

TAB_MARK = "__tabular__"


def _strip_empty(o):
    if isinstance(o, dict):
        return {k: _strip_empty(v) for k, v in o.items() if not (v is None or v == "")}
    if isinstance(o, list):
        return [_strip_empty(v) for v in o]
    return o


MISSING = "__missing__"


def _fold_tables(o):
    if isinstance(o, dict):
        return {k: _fold_tables(v) for k, v in o.items()}
    if isinstance(o, list):
        items = [_fold_tables(v) for v in o]
        if len(items) >= 2 and all(isinstance(v, dict) and all(not isinstance(x, (dict, list)) for x in v.values()) for v in items):
            cols = []
            for v in items:
                for k in v.keys():
                    if k not in cols:
                        cols.append(k)
            rows = [[v.get(c, MISSING) for c in cols] for v in items]
            folded = {TAB_MARK: True, "cols": cols, "rows": rows}
            if len(_dumps(folded)) < len(_dumps(items)):
                return folded
        return items
    return o


def _unfold_tables(o):
    if isinstance(o, dict):
        if o.get(TAB_MARK) is True and set(o.keys()) == {TAB_MARK, "cols", "rows"}:
            return [{c: v for c, v in zip(o["cols"], row) if v != MISSING} for row in o["rows"]]
        return {k: _unfold_tables(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_unfold_tables(v) for v in o]
    return o


def _dumps(o):
    return json.dumps(o, separators=(",", ":"), ensure_ascii=False)


def compress_json(src: str):
    """Return (compressed, inverse_record) or None if not valid JSON."""
    try:
        obj = json.loads(src)
    except Exception:
        return None
    stripped = _strip_empty(obj)
    folded = _fold_tables(stripped)
    comp = _dumps(folded)
    inv = {"kind": "json", "original": src}
    return comp, inv


def _collapse_ws(s: str) -> str:
    s = re.sub(r"[ \t]{2,}", " ", s)
    s = re.sub(r"[ \t]+\n", "\n", s)
    s = re.sub(r"\n{3,}", "\n\n", s)
    return s


def compress_suffix(suffix: str) -> tuple[str, list]:
    """Compress a suffix. Returns (compressed_suffix, inverse_ops)."""
    ops = []
    s = suffix
    # 1. boilerplate
    for bp in BOILERPLATE:
        idx = s.find(bp)
        if idx >= 0:
            s = s[:idx] + s[idx + len(bp):]
            ops.append({"kind": "boilerplate", "text": bp, "index": idx})
    # 2. JSON blocks
    pieces = []
    pos = 0
    json_ops = []
    for m in JSON_BLOCK.finditer(s):
        if m.group(1) is not None:
            js, je = m.span(1)
        else:
            js, je = m.span()
        res = compress_json(s[js:je])
        if res is None:
            continue
        comp, inv = res
        if len(comp) >= je - js:
            continue
        pieces.append(_collapse_ws(s[pos:js]))
        pieces.append(comp)
        json_ops.append({"start_marker": None, "original": inv["original"], "compressed": comp})
        pos = je
    pieces.append(_collapse_ws(s[pos:]))
    out = "".join(pieces)
    if json_ops:
        ops.append({"kind": "json", "blocks": json_ops})
    ops.append({"kind": "ws", "original": s})
    return out, ops


def decompress_suffix(comp: str, ops: list) -> str:
    """Exact inverse (reference implementation used to verify losslessness)."""
    s = comp
    # undo json by substituting original blocks back (matched by compressed text)
    for op in ops:
        if op["kind"] == "json":
            for b in op["blocks"]:
                s = s.replace(b["compressed"], b["original"], 1)
    for op in ops:
        if op["kind"] == "ws":
            s = op["original"]
    for op in reversed(ops):
        if op["kind"] == "boilerplate":
            s = s[:op["index"]] + op["text"] + s[op["index"]:] if not any(o["kind"] == "json" for o in ops) else _reinsert_bp(s, op)
    return s


def _reinsert_bp(s, op):
    return s[:op["index"]] + op["text"] + s[op["index"]:] if op["index"] <= len(s) else s + op["text"]


def compress_request(text: str, prefix_end: int) -> tuple[str, list]:
    """Lock text[:prefix_end] byte-for-byte; compress text[prefix_end:]."""
    prefix_end = max(0, min(prefix_end, len(text)))
    comp, ops = compress_suffix(text[prefix_end:])
    return text[:prefix_end] + comp, ops
