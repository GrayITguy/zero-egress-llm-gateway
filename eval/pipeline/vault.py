"""Reversible placeholder vault with 3 placeholder formats and 2 scopes.

Formats
  compact_hmac : <P:a7f3>              type code + 4-hex HMAC (extended on collision)
  verbose_hmac : [[PII_PERSON_a7f3]]   [[PII_<TYPE>_4HEX]]
  ultra_short  : §P1                   type code + sequential counter

Scopes
  per_request    : default ephemeral in-RAM vault, fresh for every request, byte-zeroed on eviction
  session_scoped : opt-in vault keyed by (tenant_id, session_id); deterministic HMAC mapping so the
                   same value gets the same placeholder on every turn of the session.

Policy
  REDACT_IRREVERSIBLE (SSN / PAN / SECRET): replaced by a constant typed marker ([[R:SSN]] etc.),
      NEVER stored in the vault, never restorable.
  ALLOW (ICD-10 / CPT): left verbatim.
  PSEUDONYMIZE: replaced by a reversible placeholder.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass

TYPE_CODES = {
    "PERSON": "P", "DOB": "D", "CLINICAL_DATE": "D", "DATE": "D", "AGE_OVER_89": "G", "STREET_ADDRESS": "A",
    "ZIP_CODE": "Z", "FACILITY": "F", "ORG": "O", "MRN": "M", "NPI": "N", "DEA": "E", "MBI": "B",
    "INSURANCE_ID": "I", "EMAIL": "L", "PHONE": "T", "CURRENCY": "C", "ROUTING": "R", "ACCOUNT": "K",
    "EIN": "X", "IP_ADDRESS": "J", "TENANT_LITERAL": "Q",
}

# Irreversible markers are deliberately IDENTICAL for all three placeholder formats so the
# shootout isolates the reversible-placeholder syntax.
IRREVERSIBLE_MARKERS = {"SSN": "[[R:SSN]]", "PAN": "[[R:PAN]]", "SECRET": "[[R:SECRET]]"}

FORMATS = {
    "compact_hmac": {
        "re": re.compile(r"<[A-Z]:[0-9a-f]{4,8}>"),
        "openers": "<",
    },
    "verbose_hmac": {
        "re": re.compile(r"\[\[(?:PII_[A-Z0-9_]+|R:[A-Z0-9_]+):?[0-9a-fA-F]{0,8}\]\]"),
        "openers": "[",
    },
    "ultra_short": {
        "re": re.compile(r"§[A-Z]\d+"),
        "openers": "§",
    },
}
# irreversible markers are shared across formats and must also be recognised by the stream parser
IRREV_RE = re.compile(r"\[\[R:[A-Z0-9_]+\]\]")


def placeholder_regex(fmt: str) -> re.Pattern:
    return re.compile(FORMATS[fmt]["re"].pattern + r"|" + IRREV_RE.pattern)


def zeroize(buf) -> None:
    """Best-effort byte zeroing of a mutable buffer (bytearray)."""
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


class Vault:
    def __init__(self, fmt: str = "compact_hmac", scope: str = "per_request", secret_key: bytes = b"eval-local-key",
                 tenant_id: str | None = None, session_id: str | None = None):
        assert fmt in FORMATS, fmt
        assert scope in ("per_request", "session_scoped")
        self.fmt = fmt
        self.scope = scope
        self.secret_key = secret_key
        self.tenant_id = tenant_id
        self.session_id = session_id
        self._fwd: dict[tuple[str, str], str] = {}   # (type_code, canonical value) -> placeholder
        self._rev: dict[str, bytearray] = {}         # placeholder -> value bytes (mutable for zeroing)
        self._counters: dict[str, int] = {}
        self.collisions = 0
        self.irreversible_attempts = 0

    # ---- internals
    @staticmethod
    def _canon(value: str) -> str:
        return " ".join(value.split())

    def _hmac_hex(self, code: str, value: str, n: int) -> str:
        if self.scope == "session_scoped":
            msg = f"{self.tenant_id}|{self.session_id}|{code}|{value}"
        else:
            # per-request: deterministic function of (tenant, type, value) only; the mapping itself is
            # ephemeral RAM that is discarded (byte-zeroed) after the response is restored.
            msg = f"{self.tenant_id}|{code}|{value}"
        return hmac.new(self.secret_key, msg.encode(), hashlib.sha256).hexdigest()[:n]

    def _make(self, etype: str, value: str) -> str:
        code = TYPE_CODES.get(etype, "V")
        key = (code, self._canon(value))
        if key in self._fwd:
            return self._fwd[key]
        if self.fmt == "ultra_short":
            self._counters[code] = self._counters.get(code, 0) + 1
            ph = f"§{code}{self._counters[code]}"
        else:
            n = 4
            while True:
                h = self._hmac_hex(code, key[1], n)
                ph = f"<{code}:{h}>" if self.fmt == "compact_hmac" else f"[[PII_{etype}_{h}]]"
                owner = self._rev.get(ph)
                if owner is None or owner.decode() == value:
                    break
                self.collisions += 1
                n += 2
        self._fwd[key] = ph
        self._rev[ph] = bytearray(value.encode("utf-8"))
        return ph

    # ---- API
    def placeholder_for(self, etype: str, value: str, policy_action: str) -> str | None:
        if policy_action == "ALLOW":
            return None
        if policy_action == "REDACT_IRREVERSIBLE":
            return IRREVERSIBLE_MARKERS.get(etype, "[[R:SECRET]]")
        return self._make(etype, value)

    def lookup(self, ph: str) -> str | None:
        v = self._rev.get(ph)
        return None if v is None else v.decode("utf-8")

    def items(self):
        return [(k, v.decode()) for k, v in self._rev.items()]

    def __len__(self):
        return len(self._rev)

    def evict(self) -> None:
        """Byte-zero every stored value, then drop the maps."""
        for v in self._rev.values():
            zeroize(v)
        self._rev.clear()
        self._fwd.clear()
        self._counters.clear()


class VaultManager:
    """Hands out vaults per scope."""

    def __init__(self, fmt: str, scope: str, secret_key: bytes = b"eval-local-key"):
        self.fmt = fmt
        self.scope = scope
        self.secret_key = secret_key
        self._sessions: dict[tuple[str, str], Vault] = {}

    def get(self, tenant_id: str | None, session_id: str | None, request_nonce: str | None = None) -> Vault:
        if self.scope == "session_scoped":
            k = (tenant_id, session_id)
            if k not in self._sessions:
                self._sessions[k] = Vault(self.fmt, "session_scoped", self.secret_key, tenant_id, session_id)
            return self._sessions[k]
        return Vault(self.fmt, "per_request", self.secret_key, tenant_id, request_nonce or session_id)

    def evict_all(self):
        for v in self._sessions.values():
            v.evict()
        self._sessions.clear()


def redact(text: str, spans, vault: Vault) -> tuple[str, list[dict]]:
    """Replace detected spans according to policy. Returns (redacted_text, replacement records).

    `spans` must be sorted, non-overlapping, in ORIGINAL coordinates. Spans are replaced in the
    original text; spoof escaping is applied by the caller on the segments between spans.
    """
    from .normalizer import escape_spoofs
    out = []
    pos = 0
    recs = []
    for sp in spans:
        out.append(escape_spoofs(text[pos:sp.start])[0])
        rep = vault.placeholder_for(sp.entity_type, text[sp.start:sp.end], sp.policy_action)
        if rep is None:
            out.append(text[sp.start:sp.end])
        else:
            recs.append({"start": sp.start, "end": sp.end, "entity_type": sp.entity_type,
                         "policy_action": sp.policy_action, "replacement": rep})
            out.append(rep)
        pos = sp.end
    out.append(escape_spoofs(text[pos:])[0])
    return "".join(out), recs
