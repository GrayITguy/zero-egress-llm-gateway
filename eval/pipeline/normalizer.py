"""Pre-detection normalization with span mapping back to the ORIGINAL text.

Steps (in order):
  1. Pre-scan for placeholder-spoofing literals (<P:a7f3>, [[PII_PERSON_a7f3]], §P1 ...) and
     literal backslashes; escape them (prefix with backslash, double backslashes) so the
     de-redactor can never mistake user/RAG text for a vault placeholder. The escape is
     recorded as an edit so restoration can invert it exactly.
  2. Unicode NFKC normalization (fullwidth digits/letters -> ASCII), per character so the
     origin map stays exact.
  3. Zero-width character stripping (U+200B, U+200C, U+200D, U+2060, U+FEFF, U+00AD).
  4. URL-percent unescape (%40 -> @, including UTF-8 multi-byte sequences).
  5. JSON unescape (\\uXXXX, \\/, \\\\, \\", \\n ...).
  6. Base64 blob inspection: decode candidate blobs and flag those containing known secret
     patterns; detections are reported as spans in ORIGINAL coordinates.

Every character of the normalized text carries the [start, end) range of original text it
came from, so detector spans on normalized text map back to the original bytes exactly.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad"}

# Placeholder formats used by vault.py (kept in sync there)
SPOOF_RE = re.compile(
    r"<[A-Z]:[0-9a-f]{4,8}>"                      # compact_hmac  <P:a7f3>
    r"|\[\[PII_[A-Z0-9_]+_[0-9a-fA-F]{4,8}\]\]"      # verbose_hmac  [[PII_PERSON_a7f3]]
    r"|\[\[R:[A-Z0-9_]+:[0-9a-fA-F]{4,8}\]\]"        # irreversible marker
    r"|§[A-Z]\d+"                                  # ultra_short   §P1
)

SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("pem_private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
]

B64_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")


@dataclass
class Normalized:
    original: str
    text: str                      # normalized text (after spoof-escape + NFKC + stripping + unescaping)
    starts: list                   # starts[i] = original start offset for normalized char i
    ends: list                     # ends[i]   = original end offset for normalized char i
    spoof_spans: list = field(default_factory=list)   # (start, end) in ORIGINAL coords of spoof literals
    escape_edits: list = field(default_factory=list)  # original offsets where a backslash was inserted BEFORE
    b64_secrets: list = field(default_factory=list)   # dicts: start,end (original), kind
    notes: dict = field(default_factory=dict)

    def to_original(self, s: int, e: int) -> tuple[int, int]:
        """Map normalized span [s, e) to original span."""
        if s >= e:
            pos = self.starts[s] if s < len(self.starts) else len(self.original)
            return pos, pos
        return self.starts[s], self.ends[e - 1]


ACTIVE_SPOOF_RE = SPOOF_RE  # set per placeholder format by set_active_format()


def set_active_format(fmt: str) -> None:
    """Escape only literals that collide with the ACTIVE placeholder syntax (plus irreversible markers).

    compact_hmac and verbose_hmac are mutually unambiguous, but escaping every foreign syntax would
    penalise formats unevenly in the shootout, so each format escapes its own syntax + [[R:...]].
    """
    global ACTIVE_SPOOF_RE
    pats = {
        "compact_hmac": r"<[A-Z]:[0-9a-f]{4,8}>",
        "verbose_hmac": r"\[\[PII_[A-Z0-9_]+_[0-9a-fA-F]{4,8}\]\]",
        "ultra_short": r"§[A-Z]\d+",
    }
    ACTIVE_SPOOF_RE = re.compile(pats[fmt] + r"|\[\[R:[A-Z0-9_]+:[0-9a-fA-F]{0,8}\]\]|\[\[R:[A-Z0-9_]+\]\]")


def find_spoofs(text: str) -> list[tuple[int, int]]:
    return [(m.start(), m.end()) for m in ACTIVE_SPOOF_RE.finditer(text)]


def escape_spoofs(text: str) -> tuple[str, list[tuple[int, int]], list[int]]:
    """Backslash-escape spoof literals and existing backslashes.

    Returns (escaped_text, spoof spans in escaped coords, escaped-text offsets of inserted backslashes).
    Works on original coordinates for the returned spoof spans (caller maps if needed).
    """
    spoofs = find_spoofs(text)
    inserts = set()
    for s, e in spoofs:
        inserts.add(s)
    # escape only backslashes that would make unescaping ambiguous: a backslash that is
    # followed by another backslash or by a spoof literal (e.g. user text "\\<P:a7f3>").
    for i, ch in enumerate(text):
        if ch == "\\" and i + 1 < len(text) and (text[i + 1] == "\\" or ACTIVE_SPOOF_RE.match(text, i + 1)):
            inserts.add(i)
    if not inserts:
        return text, spoofs, []
    out = []
    inserted_positions = []
    shift = 0
    new_spoofs = []
    spoof_starts = {s: e for s, e in spoofs}
    for i, ch in enumerate(text):
        if i in inserts:
            inserted_positions.append(len(out))
            out.append("\\")
        if i in spoof_starts:
            new_spoofs.append((len(out), len(out) + spoof_starts[i] - i))
        out.append(ch)
    return "".join(out), new_spoofs, inserted_positions


def unescape_spoofs(text: str) -> str:
    """Inverse of escape_spoofs: remove the escaping backslashes."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "\\":
                out.append("\\")
                i += 2
                continue
            m = ACTIVE_SPOOF_RE.match(text, i + 1)
            if m:
                out.append(m.group(0))
                i = m.end()
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _b64_decode(blob: str) -> str | None:
    s = blob.rstrip("=")
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            pad = s + "=" * ((4 - len(s) % 4) % 4)
            raw = decoder(pad)
            return raw.decode("utf-8", errors="ignore")
        except (binascii.Error, ValueError):
            continue
    return None


def inspect_base64(original: str) -> list[dict]:
    found = []
    for m in B64_RE.finditer(original):
        blob = m.group(0)
        dec = _b64_decode(blob)
        if not dec:
            continue
        for kind, pat in SECRET_PATTERNS:
            if pat.search(dec):
                found.append({"start": m.start(), "end": m.end(), "kind": kind, "text": blob})
                break
    return found


def _json_unescape_char(text: str, i: int) -> tuple[str, int] | None:
    """If text[i] starts a JSON escape, return (decoded, consumed_len)."""
    if text[i] != "\\" or i + 1 >= len(text):
        return None
    c = text[i + 1]
    simple = {'"': '"', "\\": "\\", "/": "/", "n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f"}
    if c == "u" and i + 6 <= len(text):
        h = text[i + 2:i + 6]
        try:
            cp = int(h, 16)
        except ValueError:
            return None
        # surrogate pairs
        if 0xD800 <= cp <= 0xDBFF and text[i + 6:i + 8] == "\\u":
            try:
                lo = int(text[i + 8:i + 12], 16)
                if 0xDC00 <= lo <= 0xDFFF:
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
                    return chr(cp), 12
            except ValueError:
                pass
        return chr(cp), 6
    if c in simple and c != "\\":
        return simple[c], 2
    if c == "\\":
        return "\\", 2
    return None


def normalize(original: str, escape_placeholders: bool = True, do_unescape: bool = True) -> Normalized:
    # ---- step 1: spoof escape (operates on original) ----
    if escape_placeholders:
        stage, _, _ = escape_spoofs(original)
    else:
        stage = original
    spoof_orig = find_spoofs(original)
    # origin map for stage -> original
    st_starts, st_ends = [], []
    if stage is original or stage == original:
        st_starts = list(range(len(original)))
        st_ends = [i + 1 for i in range(len(original))]
        inserted_orig = []
    else:
        # rebuild mapping: inserted backslashes map to the original char they precede (zero-width edit)
        oi = 0
        inserted_orig = []
        j = 0
        # walk both strings
        k = 0
        while k < len(stage):
            if oi < len(original) and stage[k] == original[oi]:
                st_starts.append(oi)
                st_ends.append(oi + 1)
                oi += 1
                k += 1
            else:
                # inserted backslash
                inserted_orig.append(oi)
                st_starts.append(oi)
                st_ends.append(oi)  # zero-width origin: an inserted char
                k += 1

    chars: list[str] = []
    starts: list[int] = []
    ends: list[int] = []

    def emit(s: str, a: int, b: int):
        for ch in s:
            chars.append(ch)
            starts.append(a)
            ends.append(b)

    # ---- steps 2 & 3: NFKC + zero-width strip, per char ----
    tmp_chars, tmp_s, tmp_e = [], [], []
    for i, ch in enumerate(stage):
        if ch in ZERO_WIDTH:
            continue
        nk = unicodedata.normalize("NFKC", ch)
        for c2 in nk:
            if c2 in ZERO_WIDTH:
                continue
            tmp_chars.append(c2)
            tmp_s.append(st_starts[i])
            tmp_e.append(st_ends[i])
    stage2 = "".join(tmp_chars)

    # ---- steps 4 & 5: URL and JSON unescape ----
    i = 0
    n = len(stage2)
    while i < n:
        ch = stage2[i]
        if do_unescape and ch == "%" and i + 2 < n and re.match(r"[0-9A-Fa-f]{2}", stage2[i + 1:i + 3]):
            # gather consecutive %XX that form one UTF-8 sequence
            b = bytearray([int(stage2[i + 1:i + 3], 16)])
            j = i + 3
            need = 1
            if b[0] >= 0xF0:
                need = 4
            elif b[0] >= 0xE0:
                need = 3
            elif b[0] >= 0xC0:
                need = 2
            ok = True
            while len(b) < need:
                if j + 2 < n + 0 and stage2[j] == "%" and re.match(r"[0-9A-Fa-f]{2}", stage2[j + 1:j + 3]):
                    b.append(int(stage2[j + 1:j + 3], 16))
                    j += 3
                else:
                    ok = False
                    break
            if ok:
                try:
                    dec = b.decode("utf-8")
                    dec = unicodedata.normalize("NFKC", dec)
                    emit(dec, tmp_s[i], tmp_e[j - 1])
                    i = j
                    continue
                except UnicodeDecodeError:
                    pass
        if do_unescape and ch == "\\":
            r = _json_unescape_char(stage2, i)
            if r is not None:
                dec, ln = r
                # do not undo our spoof-escape backslashes: an inserted backslash has zero-width origin
                is_inserted = tmp_e[i] == tmp_s[i]
                if not is_inserted:
                    dec = unicodedata.normalize("NFKC", dec)
                    emit(dec, tmp_s[i], tmp_e[i + ln - 1])
                    i += ln
                    continue
        chars.append(ch)
        starts.append(tmp_s[i])
        ends.append(tmp_e[i])
        i += 1

    res = Normalized(original=original, text="".join(chars), starts=starts, ends=ends,
                     spoof_spans=spoof_orig, escape_edits=inserted_orig if escape_placeholders else [])
    res.b64_secrets = inspect_base64(original)
    return res


def apply_spoof_escape_to_original(original: str) -> str:
    """Return original text with spoof literals / backslashes escaped (used when emitting outbound text)."""
    return escape_spoofs(original)[0]
