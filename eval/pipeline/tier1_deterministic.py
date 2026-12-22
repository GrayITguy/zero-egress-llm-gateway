"""Tier 1 deterministic extraction: regex + checksum validators + tenant exact-literal dictionary.

Runs on NORMALIZED text (see normalizer.py) and returns spans in normalized coordinates;
the caller maps them back to the original text.

Policy actions (per entity type):
  REDACT_IRREVERSIBLE : SSN, PAN, SECRET  (never vaulted)
  ALLOW               : ICD10, CPT       (kept verbatim by default so clinical reasoning survives)
  PSEUDONYMIZE        : everything else  (reversible vault placeholder)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

import ahocorasick

IRREVERSIBLE_TYPES = {"SSN", "PAN", "SECRET"}
ALLOW_TYPES = {"ICD10", "CPT"}


def policy_for(entity_type: str) -> str:
    if entity_type in IRREVERSIBLE_TYPES:
        return "REDACT_IRREVERSIBLE"
    if entity_type in ALLOW_TYPES:
        return "ALLOW"
    return "PSEUDONYMIZE"


@dataclass
class Span:
    start: int
    end: int
    entity_type: str
    text: str
    source: str = "tier1"
    score: float = 1.0
    policy_action: str = ""
    meta: dict = field(default_factory=dict)

    def __post_init__(self):
        if not self.policy_action:
            self.policy_action = policy_for(self.entity_type)


# ----------------------------------------------------------------------------- validators
def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def ssn_ok(s: str) -> bool:
    d = re.sub(r"\D", "", s)
    if len(d) != 9:
        return False
    area, group, serial = d[:3], d[3:5], d[5:]
    if area in ("000", "666") or area[0] == "9":
        return False
    return group != "00" and serial != "0000"


def pan_ok(s: str) -> bool:
    d = re.sub(r"\D", "", s)
    if not (13 <= len(d) <= 19):
        return False
    if not (d[0] in "456" or d[:2] in ("34", "37", "35")):
        return False
    return luhn_ok(d)


def aba_ok(s: str) -> bool:
    if len(s) != 9 or not s.isdigit():
        return False
    d = [int(c) for c in s]
    if d[0] not in (0, 1, 2, 3, 6, 7, 8):
        return False
    return (3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])) % 10 == 0


def npi_ok(s: str) -> bool:
    return len(s) == 10 and s.isdigit() and s[0] in "12" and luhn_ok("80840" + s)


def dea_ok(s: str) -> bool:
    if not re.fullmatch(r"[ABCDEFGHJKLMPRSTUX][A-Z9]\d{7}", s):
        return False
    d = [int(c) for c in s[2:]]
    return (d[0] + d[2] + d[4] + 2 * (d[1] + d[3] + d[5])) % 10 == d[6]


_MBI_A = "ACDEFGHJKMNPQRTUVWXY"
MBI_RE_STR = (r"[1-9][" + _MBI_A + r"][" + _MBI_A + r"0-9]\d-?[" + _MBI_A + r"][" + _MBI_A + r"0-9]\d-?["
             + _MBI_A + r"][" + _MBI_A + r"]\d\d")

MONTH = r"(?:January|February|March|April|May|June|July|August|September|October|November|December|Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)"

PATTERNS = [
    # secrets first (highest priority)
    ("SECRET", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"), None),
    ("SECRET", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), None),
    ("SECRET", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"), None),
    ("SECRET", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}"), None),
    ("SECRET", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"), None),
    ("SECRET", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}"), None),
    ("SECRET", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), None),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), None),
    ("SSN", re.compile(r"(?<![\d-])\d{3}[- ]\d{2}[- ]\d{4}(?![\d-])"), ssn_ok),
    ("SSN", re.compile(r"(?i)\b(?:ssn|social security(?: number| no\.?)?)\s*(?:#|no\.?|number)?\s*[:#-]?\s*(\d{9})\b"), ssn_ok),
    ("PAN", re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"), pan_ok),
    ("NPI", re.compile(r"(?<!\d)\d{10}(?!\d)"), npi_ok),
    ("DEA", re.compile(r"\b[A-Z][A-Z9]\d{7}\b"), dea_ok),
    ("MBI", re.compile(r"\b" + MBI_RE_STR + r"\b"), None),
    ("ROUTING", re.compile(r"(?i)\b(?:routing|aba|rtn)\b(?:\s+(?:number|no\.?|#))?\s*[:#-]?\s*(\d{9})\b"), aba_ok),
    ("ACCOUNT", re.compile(r"(?i)\b(?:account|acct|a/c)\b\.?(?:\s+(?:number|no\.?|#))?\s*[:#-]?\s*(\d{6,17})\b"), None),
    ("EIN", re.compile(r"(?<!\d)\d{2}-\d{7}(?!\d)"), None),
    ("MRN", re.compile(r"(?i)\b(?:MRN|medical record(?: number| no\.?)?|chart(?: number| no\.?|#)?)\s*[:#-]?\s*([A-Z]{2,4}-\d{5,10}|\d{6,10})\b"), None),
    ("INSURANCE_ID", re.compile(r"(?i)\bmember\s*ID\s*[:#-]?\s*([A-Z0-9][A-Z0-9-]{5,19})\b"), None),
    ("PHONE", re.compile(r"(?<!\w)(?:\+1[ -]?)?(?:\(\d{3}\)\s?|\d{3}[-. ])\d{3}[-. ]\d{4}(?!\d)"), None),
    ("PHONE", re.compile(r"(?<!\w)\+1\d{10}(?!\d)"), None),
    ("IP_ADDRESS", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), None),
    ("DATE", re.compile(r"\b\d{4}-\d{2}-\d{2}\b"), None),
    ("DATE", re.compile(r"(?<!\d)\d{1,2}/\d{1,2}/\d{2,4}(?!\d)"), None),
    ("DATE", re.compile(r"\b" + MONTH + r"\.? \d{1,2}(?:st|nd|rd|th)?,? \d{4}\b"), None),
    ("DATE", re.compile(r"\b\d{1,2} " + MONTH + r" \d{4}\b"), None),
    ("CURRENCY", re.compile(r"(?:US)?\$\s?\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?|(?:US)?\$\s?\d+(?:\.\d{1,2})?|\b\d{1,3}(?:,\d{3})*(?:\.\d{2})?\s?(?:USD|dollars)\b"), None),
    ("ICD10", re.compile(r"\b[A-TV-Z]\d[0-9A-Z](?:\.[0-9A-Z]{1,4})?\b"), None),
    ("ZIP_CODE", re.compile(r"(?i)\b(?:ZIP|postal code)\s*(?:code)?\s*[:#-]?\s*(\d{5})(?:-\d{4})?\b"), None),
    ("ZIP_CODE", re.compile(r"\b(?:A[LKZR]|C[AOT]|D[EC]|FL|GA|HI|I[ADLN]|K[SY]|LA|M[ADEINOST]|N[CDEHJMVY]|O[HKR]|PA|RI|S[CD]|T[NX]|UT|V[AT]|W[AIVY])\s+(\d{5})(?:-\d{4})?\b"), None),
    ("ZIP_CODE", re.compile(r'"zip"\s*:\s*"(\d{5})(?:-\d{4})?"'), None),
    ("AGE_OVER_89", re.compile(r"(?i)\b(?:aged?\s+)?(9\d|1[0-4]\d)(?=\s*(?:-\s*)?(?:years?[ -]old|yo\b|y/o|yrs?\b))"), None),
    ("AGE_OVER_89", re.compile(r"(?i)\baged?\s*[:=]?\s*(9\d|1[0-4]\d)\b"), None),
]

CPT_CONTEXT = re.compile(r"(?i)\b(?:CPT|HCPCS|procedure code|proc)\b")
DOB_CONTEXT = re.compile(r"(?i)(?:DOB|D\.O\.B\.|date of birth|born(?: on)?)\W{0,4}$")
CLINICAL_DATE_CONTEXT = re.compile(
    r"(?i)(?:DOS|date of service|admit\w*|discharg\w*|seen|visit|encounter|intake date|request date|follow[- ]?up\w*|"
    r"appointment|sent|decision date|on|service date|collected)\W{0,12}$")


class LiteralDictionary:
    """Tenant exact-literal dictionary backed by pyahocorasick (Aho-Corasick automaton)."""

    def __init__(self, tenant_literals: dict[str, list[str]] | None = None):
        self.tenant_literals = tenant_literals or {}
        self._automata: dict[str | None, ahocorasick.Automaton] = {}

    def _automaton(self, tenant: str | None):
        if tenant in self._automata:
            return self._automata[tenant]
        lits = set(self.tenant_literals.get(tenant, [])) if tenant else set()
        if tenant is None:
            for v in self.tenant_literals.values():
                lits.update(v)
        if not lits:
            self._automata[tenant] = None
            return None
        a = ahocorasick.Automaton()
        for lit in lits:
            a.add_word(lit, lit)
        a.make_automaton()
        self._automata[tenant] = a
        return a

    def find(self, text: str, tenant: str | None) -> list[Span]:
        a = self._automaton(tenant)
        if a is None:
            return []
        out = []
        for end_idx, lit in a.iter(text):
            s = end_idx - len(lit) + 1
            e = end_idx + 1
            if (s > 0 and (text[s - 1].isalnum())) or (e < len(text) and text[e].isalnum()):
                continue
            out.append(Span(s, e, "TENANT_LITERAL", lit, source="dictionary"))
        return out


class Tier1Detector:
    def __init__(self, tenant_literals: dict[str, list[str]] | None = None,
                 mrn_patterns: dict[str, str] | None = None, allow_icd_cpt: bool = True):
        self.dictionary = LiteralDictionary(tenant_literals)
        self.mrn_patterns = {k: re.compile(v) for k, v in (mrn_patterns or {}).items()}
        self.allow_icd_cpt = allow_icd_cpt

    def detect(self, text: str, tenant: str | None = None, healthcare: bool = True) -> list[Span]:
        cands: list[Span] = []
        for etype, pat, validator in PATTERNS:
            for m in pat.finditer(text):
                if m.groups():
                    gi = next(i for i, g in enumerate(m.groups(), 1) if g is not None)
                    s, e = m.span(gi)
                else:
                    s, e = m.span()
                val = text[s:e]
                if validator and not validator(val):
                    continue
                cands.append(Span(s, e, etype, val))
        # tenant-configured MRN formats
        if tenant in self.mrn_patterns:
            for m in self.mrn_patterns[tenant].finditer(text):
                cands.append(Span(m.start(), m.end(), "MRN", m.group(0), source="tenant_mrn"))
        cands.extend(self.dictionary.find(text, tenant))

        # CPT: 5-digit codes, only with context (or known code list could be configured)
        for m in re.finditer(r"(?<!\d)\d{5}(?!\d)", text):
            ctx = text[max(0, m.start() - 24):m.start()]
            if CPT_CONTEXT.search(ctx):
                cands.append(Span(m.start(), m.end(), "CPT", m.group(0)))

        resolved = resolve_overlaps(cands)

        # contextual re-typing of DATE -> DOB / CLINICAL_DATE
        for sp in resolved:
            if sp.entity_type == "DATE":
                ctx = text[max(0, sp.start - 20):sp.start]
                if DOB_CONTEXT.search(ctx):
                    sp.entity_type = "DOB"
                elif healthcare and CLINICAL_DATE_CONTEXT.search(ctx):
                    sp.entity_type = "CLINICAL_DATE"
            if sp.entity_type in ALLOW_TYPES and not self.allow_icd_cpt:
                sp.policy_action = "PSEUDONYMIZE"
        return resolved


PRIORITY = {
    "SECRET": 100, "EMAIL": 95, "SSN": 90, "PAN": 88, "NPI": 80, "DEA": 80, "MBI": 78, "ROUTING": 76,
    "PHONE": 74, "EIN": 72, "IP_ADDRESS": 70, "TENANT_LITERAL": 68, "MRN": 66, "ACCOUNT": 64,
    "INSURANCE_ID": 62, "DATE": 60, "CURRENCY": 58, "ZIP_CODE": 50, "CPT": 48, "ICD10": 40,
    "AGE_OVER_89": 38,
}


def resolve_overlaps(spans: list[Span]) -> list[Span]:
    """Greedy non-overlapping selection: higher priority first, then longer span."""
    order = sorted(spans, key=lambda s: (-PRIORITY.get(s.entity_type, 10), -(s.end - s.start), s.start))
    chosen: list[Span] = []
    for sp in order:
        if any(not (sp.end <= c.start or sp.start >= c.end) for c in chosen):
            continue
        chosen.append(sp)
    chosen.sort(key=lambda s: s.start)
    return chosen
