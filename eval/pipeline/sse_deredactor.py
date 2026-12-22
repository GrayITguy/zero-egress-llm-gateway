"""Bounded sliding-window de-redactor for streamed responses (works on raw text, any chunking).

* Restores vault placeholders in plain-text deltas and in JSON-escaped deltas
  (e.g. `tool_calls[].function.arguments`), JSON-escaping restored values when they land inside a
  JSON string (quotes, backslashes, newlines, control chars).
* Holds back only a suffix that could still become a placeholder / escape sequence, bounded by
  `max_placeholder_len` (+1 for the escape backslash). Everything else is emitted immediately.
* Inverts the spoof-escape ("\\<P:a7f3>" -> "<P:a7f3>", "\\\\" -> "\\") so user/RAG literals that look
  like placeholders survive round-trip unchanged and are never substituted from the vault.
* Irreversible markers ([[R:SSN]] ...) are passed through unchanged (never restored).
* `finish()` flushes the holdback and clears internal buffers.
"""
from __future__ import annotations

import json

from . import normalizer
from .vault import FORMATS, placeholder_regex

ESCAPE_STARTERS = ("<", "[", "§", "\\")


def json_escape_inner(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)[1:-1]


class StreamDeredactor:
    def __init__(self, vault, fmt: str = "compact_hmac", json_mode: bool = False, max_placeholder_len: int | None = None):
        self.vault = vault
        self.fmt = fmt
        self.json_mode = json_mode
        self.rx = placeholder_regex(fmt)
        if max_placeholder_len is None:
            lens = [len(k) for k, _ in vault.items()] + [13]
            max_placeholder_len = max(max(lens), 12) + 8  # slack for collision-extended hex
        self.max_placeholder_len = max_placeholder_len
        self.buf = ""
        self.in_string = False
        self.max_hold_observed = 0
        self._pending_escape = False  # inside JSON string: last emitted char was a backslash starting an escape

    # ---------------------------------------------------------------- helpers
    def _lookup(self, tok: str):
        return self.vault.lookup(tok)

    def _process(self, final: bool) -> str:
        out = []
        buf = self.buf
        i = 0
        n = len(buf)
        while i < n:
            ch = buf[i]
            # JSON string state tracking on raw characters
            if ch == "\\":
                # could be spoof escape or JSON escape
                if i + 1 >= n:
                    if not final:
                        break  # hold the backslash
                    out.append(ch)
                    i += 1
                    continue
                nxt = buf[i + 1]
                if nxt == "\\":
                    # escaped literal backslash -> output one backslash (JSON mode: keep as JSON escape "\\\\")
                    out.append("\\\\" if self.json_mode else "\\")
                    i += 2
                    continue
                m = self._spoof_match(buf, i + 1)
                if m:
                    # escaped spoof literal: emit literally, never substitute
                    lit = m.group(0)
                    out.append(lit if not (self.json_mode and self.in_string) else json_escape_inner(lit))
                    i = m.end()
                    continue
                # not an escape we own; is it a prefix of one?
                if not final and self._could_be_escape_prefix(buf, i):
                    break
                out.append(ch)
                if self.json_mode and self.in_string:
                    # JSON escape: consume the escaped char as-is
                    out.append(nxt)
                    i += 2
                    continue
                i += 1
                continue
            if ch in ("<", "[", "§"):
                m = self.rx.match(buf, i)
                if m and self.fmt == "ultra_short" and m.end() == n and not final and m.group(0).startswith("§"):                        # §C1 may still grow into §C10: wait for the delimiter (bounded by max len)
                        if n - i <= self.max_placeholder_len:
                            break
                if m:
                    tok = m.group(0)
                    val = self._lookup(tok)
                    if val is None:
                        out.append(tok)  # unknown / irreversible marker: pass through
                    else:
                        out.append(json_escape_inner(val) if (self.json_mode and self.in_string) else val)
                    i = m.end()
                    continue
                if not final and self._could_be_placeholder_prefix(buf, i):
                    break
                out.append(ch)
                i += 1
                continue
            if self.json_mode and ch == '"':
                self.in_string = not self.in_string
            out.append(ch)
            i += 1
        self.buf = buf[i:]
        self.max_hold_observed = max(self.max_hold_observed, len(self.buf))
        return "".join(out)

    def _spoof_match(self, buf, pos):
        m = normalizer.ACTIVE_SPOOF_RE.match(buf, pos)
        if m:
            return m
        return self.rx.match(buf, pos)

    def _could_be_escape_prefix(self, buf: str, i: int) -> bool:
        rest = buf[i + 1:]
        if rest == "":
            return True
        if rest[0] == "\\":
            return True  # escaped backslash; need nothing more, but harmless to hold one char
        return self._is_spoof_prefix(rest) or self._is_placeholder_prefix(rest)

    def _could_be_placeholder_prefix(self, buf: str, i: int) -> bool:
        rest = buf[i:]
        if len(rest) > self.max_placeholder_len:
            return False
        return self._is_placeholder_prefix(rest)

    def _is_spoof_prefix(self, rest: str) -> bool:
        # loose check: could `rest` grow into a spoof literal of the active syntax?
        if normalizer.ACTIVE_SPOOF_RE.fullmatch(rest):
            return True
        starters = {"compact_hmac": "<", "verbose_hmac": "[", "ultra_short": "§"}[self.fmt]
        if rest[0] == "[" and "[[R:".startswith(rest[:4]):
            return len(rest) <= 16
        if rest[0] != starters:
            return False
        return len(rest) <= self.max_placeholder_len + 12 and not any(c in " \n" for c in rest)

    def _is_placeholder_prefix(self, rest: str) -> bool:
        """True if `rest` is a prefix of some syntactically valid placeholder in this format."""
        if self.rx.fullmatch(rest):
            return True
        # irreversible marker prefix
        irr = "[[R:"
        if irr.startswith(rest) or (rest.startswith(irr) and all(c.isalnum() or c in "_:" or c == "]" for c in rest[len(irr):])):
            if len(rest) <= 16:
                return True
        if self.fmt == "compact_hmac":
            # <X:hhhh>
            if not rest.startswith("<"):
                return False
            body = rest[1:]
            if body == "":
                return True
            if not body[0].isupper():
                return False
            if len(body) == 1:
                return True
            if body[1] != ":":
                return False
            hexpart = body[2:]
            if hexpart.endswith(">"):
                return False
            return all(c in "0123456789abcdef" for c in hexpart) and len(hexpart) <= 8
        if self.fmt == "verbose_hmac":
            pat = "[[PII_"
            if len(rest) <= len(pat):
                return pat.startswith(rest)
            if not rest.startswith(pat):
                return False
            body = rest[len(pat):]
            if body.endswith("]]"):
                return False
            return all(c.isalnum() or c == "_" or c == "]" for c in body) and len(body) <= 40
        if self.fmt == "ultra_short":
            if not rest.startswith("§"):
                return False
            body = rest[1:]
            if body == "":
                return True
            if not body[0].isupper():
                return False
            # digits may not have arrived yet ("§M" is a valid prefix of "§M1")
            return body[1:] == "" or body[1:].isdigit()
        return False

    # ---------------------------------------------------------------- API
    def feed(self, chunk: str) -> str:
        self.buf += chunk
        return self._process(final=False)

    def finish(self) -> str:
        out = self._process(final=True)
        self.buf = ""
        return out


def deredact_stream(chunks, vault, fmt="compact_hmac", json_mode=False) -> tuple[str, int]:
    d = StreamDeredactor(vault, fmt, json_mode)
    parts = [d.feed(c) for c in chunks]
    parts.append(d.finish())
    return "".join(parts), d.max_hold_observed
