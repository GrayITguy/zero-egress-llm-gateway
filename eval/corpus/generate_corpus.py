#!/usr/bin/env python3
"""Deterministic seeded generator for the HIPAA-first v0.1 eval corpus (275 prompts).

Slices: healthcare (125), agentic multi-turn JSON tool logs (50), fintech/legal (50),
adversarial/obfuscation (50). Every prompt carries exact ground-truth spans
(start, end, entity_type, tier, policy_action, text) into its `text` field.

ALL DATA IS SYNTHETIC. Names, addresses, facilities and identifiers are generated;
any resemblance to real persons is coincidental. Checksums (Luhn, NPI 80840, DEA, ABA)
are computed so identifiers are format-valid but fictitious.

Usage: python corpus/generate_corpus.py [--out corpus/dataset_v01.jsonl]
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import random
import unicodedata
from collections import Counter
from urllib.parse import quote

SEED = 20261219

# --------------------------------------------------------------------------------------
# Policy
# --------------------------------------------------------------------------------------
IRREVERSIBLE = {"SSN", "PAN", "SECRET"}
ALLOW_TYPES = {"ICD10", "CPT"}
TIER2 = {"PERSON", "STREET_ADDRESS", "ZIP_CODE", "FACILITY", "ORG"}
# DOB / CLINICAL_DATE / AGE_OVER_89 are HIPAA Tier 2 identifiers, but in v0.1 they are caught by
# deterministic date / age patterns, so they are scored under the Tier 1 deterministic gate.
TIER2_DETERMINISTIC = {"DOB", "AGE_OVER_89", "CLINICAL_DATE", "DATE"}


def policy_for(t: str) -> str:
    if t in IRREVERSIBLE:
        return "REDACT_IRREVERSIBLE"
    if t in ALLOW_TYPES:
        return "ALLOW"
    return "PSEUDONYMIZE"


def tier_for(t: str) -> int:
    return 2 if t in TIER2 else 1


# --------------------------------------------------------------------------------------
# Synthetic value pools
# --------------------------------------------------------------------------------------
FIRST = ["James", "Mary", "John", "Patricia", "Robert", "Jennifer", "Michael", "Linda", "William", "Elizabeth",
         "David", "Barbara", "Richard", "Susan", "Joseph", "Jessica", "Thomas", "Sarah", "Charles", "Karen",
         "Priya", "Wei", "Fatima", "Carlos", "Aisha", "Hiroshi", "Olga", "Kwame", "Mei", "Diego",
         "Ananya", "Omar", "Sofia", "Liam", "Noah", "Emma", "Ava", "Lucas", "Mia", "Ethan",
         "Grace", "Samuel", "Hannah", "Daniel", "Chloe", "Marcus", "Leila", "Victor", "Nina", "Andre"]
LAST = ["Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis", "Rodriguez", "Martinez",
        "Hernandez", "Lopez", "Gonzalez", "Wilson", "Anderson", "Thomas", "Taylor", "Moore", "Jackson", "Martin",
        "Lee", "Perez", "Thompson", "White", "Harris", "Sanchez", "Clark", "Ramirez", "Lewis", "Robinson",
        "Walker", "Young", "Allen", "King", "Wright", "Scott", "Torres", "Nguyen", "Hill", "Flores",
        "Green", "Adams", "Nelson", "Baker", "Hall", "Rivera", "Campbell", "Mitchell", "Carter", "Roberts",
        "Okafor", "Patel", "Kowalski", "Nakamura", "Ivanova", "O'Brien", "Delgado", "Fischer", "Haddad", "Chen"]
STREETS = ["Maple", "Oak", "Cedar", "Pine", "Washington", "Lake", "Hill", "Sunset", "Park", "River",
           "Elm", "Walnut", "Chestnut", "Highland", "Meadow", "Church", "Spring", "Franklin", "Lincoln", "Ridge"]
SUFFIX = ["St", "Ave", "Rd", "Blvd", "Ln", "Dr", "Way", "Ct", "Pkwy", "Ter"]
CITIES = [("Atlanta", "GA", "303"), ("Marietta", "GA", "300"), ("Savannah", "GA", "314"), ("Charlotte", "NC", "282"),
          ("Nashville", "TN", "372"), ("Tampa", "FL", "336"), ("Austin", "TX", "787"), ("Columbus", "OH", "432"),
          ("Raleigh", "NC", "276"), ("Birmingham", "AL", "352"), ("Richmond", "VA", "232"), ("Jacksonville", "FL", "322")]
FACILITY_FMT = ["{c} General Hospital", "{c} Regional Medical Center", "St. {s} Medical Center", "{s} Valley Clinic",
                "{c} Children's Hospital", "{s} Family Health Center", "{c} Heart & Vascular Institute",
                "Lakeview Rehabilitation Hospital", "Mercy {s} Hospital", "{c} Community Health Center"]
ICD10 = [("E11.9", "Type 2 diabetes mellitus without complications"), ("I10", "Essential (primary) hypertension"),
         ("J45.909", "Unspecified asthma, uncomplicated"), ("M54.5", "Low back pain"), ("N18.3", "Chronic kidney disease, stage 3"),
         ("F32.9", "Major depressive disorder, single episode, unspecified"), ("E78.5", "Hyperlipidemia, unspecified"),
         ("K21.9", "Gastro-esophageal reflux disease without esophagitis"), ("J44.9", "Chronic obstructive pulmonary disease, unspecified"),
         ("I25.10", "Atherosclerotic heart disease of native coronary artery"), ("Z79.4", "Long term (current) use of insulin"),
         ("G47.33", "Obstructive sleep apnea"), ("M17.11", "Unilateral primary osteoarthritis, right knee"),
         ("E03.9", "Hypothyroidism, unspecified"), ("R07.9", "Chest pain, unspecified")]
CPT = [("99213", "Office visit, established patient, low complexity"), ("99214", "Office visit, established patient, moderate complexity"),
       ("99203", "Office visit, new patient, low complexity"), ("99204", "Office visit, new patient, moderate complexity"),
       ("93000", "Electrocardiogram, routine, with interpretation"), ("80053", "Comprehensive metabolic panel"),
       ("85025", "Complete blood count with differential"), ("71046", "Radiologic exam, chest, 2 views"),
       ("97110", "Therapeutic exercises"), ("99396", "Preventive visit, established, 40-64 years"),
       ("70553", "MRI brain with and without contrast"), ("36415", "Venipuncture"), ("99232", "Subsequent hospital care")]
MEDS = ["metformin 500 mg PO BID", "lisinopril 10 mg PO daily", "atorvastatin 20 mg PO nightly", "amlodipine 5 mg PO daily",
        "levothyroxine 75 mcg PO daily", "omeprazole 20 mg PO daily", "albuterol HFA 2 puffs q4-6h PRN",
        "sertraline 50 mg PO daily", "gabapentin 300 mg PO TID", "insulin glargine 18 units SC nightly"]
COMPLAINTS = ["shortness of breath on exertion", "worsening lower back pain", "persistent cough for 2 weeks",
              "poorly controlled blood glucose", "intermittent chest tightness", "bilateral knee pain",
              "fatigue and dizziness", "migraine headaches", "swelling in both ankles", "abdominal pain after meals"]
PAYERS = ["BlueCross BlueShield", "Aetna", "UnitedHealthcare", "Cigna", "Humana Medicare Advantage", "Anthem", "Kaiser Permanente"]
SPECIALTY = ["cardiology", "endocrinology", "orthopedics", "neurology", "pulmonology", "gastroenterology", "nephrology"]
MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"]

FIN_COMPANIES = ["Northwind Logistics LLC", "Bright Harbor Analytics Inc.", "Cedar Point Manufacturing Co.", "Bluefin Capital Partners LP",
                 "Redstone Property Group", "Silverline Foods Inc.", "Ironwood Energy Services", "Cobalt Ridge Software LLC",
                 "Harbor Point Insurance Group", "Granite Peak Holdings", "Willow Creek Advisors", "Summit Trail Ventures LLC"]
CODENAMES = ["Project Falcon", "Project Bluebird", "Operation Lantern", "Project Ironhorse", "Codename Meridian", "Project Tidewater"]
LAW_FIRMS = ["Hale & Whitmore LLP", "Brennan Cole LLP", "Ashford Klein PC", "Dunmore & Price LLP"]
BANKS = ["First National Bank", "Peachtree Trust Bank", "Coastal Commerce Bank", "Union Savings Bank", "Liberty Ridge Bank"]


def luhn_check_digit(num_without_check: str) -> str:
    total = 0
    for i, ch in enumerate(reversed(num_without_check)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - total % 10) % 10)


class Gen:
    def __init__(self, rng: random.Random):
        self.r = rng

    def person(self):
        return f"{self.r.choice(FIRST)} {self.r.choice(LAST)}"

    def first(self):
        return self.r.choice(FIRST)

    def last(self):
        return self.r.choice(LAST)

    def street(self):
        s = f"{self.r.randint(10, 9899)} {self.r.choice(STREETS)} {self.r.choice(SUFFIX)}"
        if self.r.random() < 0.25:
            s += f" Apt {self.r.randint(1, 40)}{self.r.choice('ABCD')}"
        return s

    def city(self):
        return self.r.choice(CITIES)

    def zip(self):
        c = self.city()
        return c[2] + f"{self.r.randint(0, 99):02d}"

    def facility(self):
        c = self.city()[0]
        return self.r.choice(FACILITY_FMT).format(c=c, s=self.r.choice(STREETS))

    def date(self, y0=2024, y1=2026):
        y = self.r.randint(y0, y1)
        m = self.r.randint(1, 12)
        d = self.r.randint(1, 28)
        fmt = self.r.choice(["iso", "us", "long", "us_dash"])
        if fmt == "iso":
            return f"{y}-{m:02d}-{d:02d}"
        if fmt == "us":
            return f"{m:02d}/{d:02d}/{y}"
        if fmt == "us_dash":
            return f"{m}/{d}/{y}"
        return f"{MONTHS[m-1]} {d}, {y}"

    def dob(self, old=False):
        y = self.r.randint(1928, 1936) if old else self.r.randint(1938, 2005)
        m = self.r.randint(1, 12)
        d = self.r.randint(1, 28)
        fmt = self.r.choice(["us", "iso", "long"])
        if fmt == "us":
            return f"{m:02d}/{d:02d}/{y}"
        if fmt == "iso":
            return f"{y}-{m:02d}-{d:02d}"
        return f"{MONTHS[m-1]} {d}, {y}"

    def age_over_89(self):
        return str(self.r.randint(90, 101))

    def ssn(self):
        while True:
            a = self.r.randint(1, 899)
            if a == 666:
                continue
            break
        g = self.r.randint(1, 99)
        s = self.r.randint(1, 9999)
        sep = self.r.choice(["-", "-", " "])
        return f"{a:03d}{sep}{g:02d}{sep}{s:04d}"

    def phone(self):
        a = self.r.randint(201, 989)
        b = self.r.randint(200, 999)
        c = self.r.randint(0, 9999)
        fmt = self.r.choice(["paren", "dash", "e164", "dot"])
        if fmt == "paren":
            return f"({a}) {b}-{c:04d}"
        if fmt == "dash":
            return f"{a}-{b}-{c:04d}"
        if fmt == "dot":
            return f"{a}.{b}.{c:04d}"
        return f"+1{a}{b}{c:04d}"

    def email(self, name=None):
        name = name or self.person()
        f, l = name.lower().replace("'", "").split()[:2]
        dom = self.r.choice(["example.com", "example.org", "mail.example.net", "patientportal.example.com"])
        return self.r.choice([f"{f}.{l}@{dom}", f"{f[0]}{l}@{dom}", f"{f}{self.r.randint(1,99)}@{dom}"])

    def npi(self):
        base = str(self.r.randint(1, 2)) + "".join(str(self.r.randint(0, 9)) for _ in range(8))
        return base + luhn_check_digit("80840" + base)

    def dea(self, last_name):
        letters = self.r.choice("ABFGM") + (last_name[0].upper() if last_name[0].isalpha() else "X")
        d = [self.r.randint(0, 9) for _ in range(6)]
        chk = (d[0] + d[2] + d[4] + 2 * (d[1] + d[3] + d[5])) % 10
        return letters + "".join(map(str, d)) + str(chk)

    def mbi(self):
        A = "ACDEFGHJKMNPQRTUVWXY"
        AN = A + "0123456789"
        N = "0123456789"
        N19 = "123456789"
        pick = lambda s: self.r.choice(s)
        return (pick(N19) + pick(A) + pick(AN) + pick(N) + "-" + pick(A) + pick(AN) + pick(N) + "-" + pick(A) + pick(A) + pick(N) + pick(N))

    def mrn(self, tenant):
        style = tenant["mrn_style"]
        if style == "numeric":
            return "".join(str(self.r.randint(0, 9)) for _ in range(tenant.get("mrn_len", 8)))
        if style == "prefixed":
            return tenant["mrn_prefix"] + "".join(str(self.r.randint(0, 9)) for _ in range(6))
        return "".join(str(self.r.randint(0, 9)) for _ in range(7))

    def money(self, lo=20, hi=95000):
        v = self.r.uniform(lo, hi)
        if self.r.random() < 0.15:
            return f"${int(v):,}"
        return f"${v:,.2f}"

    def pan(self):
        kind = self.r.choice(["visa", "mc", "amex", "disc"])
        if kind == "visa":
            body = "4" + "".join(str(self.r.randint(0, 9)) for _ in range(14))
        elif kind == "mc":
            body = str(self.r.randint(51, 55)) + "".join(str(self.r.randint(0, 9)) for _ in range(13))
        elif kind == "amex":
            body = self.r.choice(["34", "37"]) + "".join(str(self.r.randint(0, 9)) for _ in range(12))
        else:
            body = "6011" + "".join(str(self.r.randint(0, 9)) for _ in range(11))
        num = body + luhn_check_digit(body)
        if kind == "amex":
            return f"{num[:4]} {num[4:10]} {num[10:]}" if self.r.random() < 0.5 else num
        return " ".join(num[i:i+4] for i in range(0, 16, 4)) if self.r.random() < 0.5 else num

    def aba(self):
        while True:
            d = [self.r.randint(0, 9) for _ in range(8)]
            d[0] = self.r.choice([0, 1, 2, 3, 6, 7, 8])
            s = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5])
            chk = (10 - s % 10) % 10
            return "".join(map(str, d)) + str(chk)

    def account(self):
        return "".join(str(self.r.randint(0, 9)) for _ in range(self.r.choice([8, 10, 12])))

    def ein(self):
        return f"{self.r.randint(10, 99)}-{self.r.randint(1000000, 9999999)}"

    def ip(self):
        return f"{self.r.choice([10, 172, 192, 203])}.{self.r.randint(0,255)}.{self.r.randint(0,255)}.{self.r.randint(1,254)}"

    def secret(self, kind=None):
        al = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        rs = lambda n, a=al: "".join(self.r.choice(a) for _ in range(n))
        kind = kind or self.r.choice(["aws", "openai", "anthropic", "stripe", "github", "jwt"])
        if kind == "aws":
            return "AKIA" + rs(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        if kind == "openai":
            return "sk-proj-" + rs(40)
        if kind == "anthropic":
            return "sk-ant-api03-" + rs(48)
        if kind == "stripe":
            return "sk_live_" + rs(24)
        if kind == "github":
            return "ghp_" + rs(36)
        b = lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")
        return b('{"alg":"HS256","typ":"JWT"}') + "." + b('{"sub":"svc-' + rs(6) + '","iat":1766000000}') + "." + rs(43, al + "_-")

    def pem(self):
        al = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/"
        lines = ["".join(self.r.choice(al) for _ in range(64)) for _ in range(3)]
        return "-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END PRIVATE KEY-----"


# --------------------------------------------------------------------------------------
# Text builder with span tracking
# --------------------------------------------------------------------------------------
class TB:
    def __init__(self):
        self.parts: list[str] = []
        self.n = 0
        self.spans: list[dict] = []

    def t(self, s: str) -> "TB":
        self.parts.append(s)
        self.n += len(s)
        return self

    def e(self, s: str, etype: str, tier: int | None = None, policy: str | None = None, **extra) -> "TB":
        start = self.n
        self.parts.append(s)
        self.n += len(s)
        sp = {"start": start, "end": self.n, "entity_type": etype,
              "tier": tier if tier is not None else tier_for(etype),
              "policy_action": policy or policy_for(etype), "text": s}
        sp.update(extra)
        self.spans.append(sp)
        return self

    def mark(self) -> int:
        return self.n

    def text(self) -> str:
        return "".join(self.parts)


TENANTS = {
    "northstar_health": {"mrn_style": "numeric", "mrn_len": 8, "literals": ["Project Falcon", "Northstar Health Partners"]},
    "lakeside_clinic": {"mrn_style": "prefixed", "mrn_prefix": "LC-", "literals": ["Project Bluebird", "Lakeside Clinic Network"]},
    "summit_billing": {"mrn_style": "numeric7", "literals": ["Operation Lantern", "Summit RCM Services"]},
    "harbor_fintech": {"mrn_style": "numeric", "literals": ["Project Ironhorse", "Codename Meridian"]},
    "ashford_legal": {"mrn_style": "numeric", "literals": ["Project Tidewater", "Codename Meridian"]},
}
HEALTH_TENANTS = ["northstar_health", "lakeside_clinic", "summit_billing"]

SYS_CLINICAL = (
    "You are a clinical documentation assistant for a HIPAA-covered health system. Summarize the encounter "
    "faithfully, preserve every identifier, date and amount exactly as written, and never invent clinical facts. "
    "Use concise bullet points grouped by Assessment, Plan, and Follow-up. Flag missing prior-authorization "
    "information explicitly. Do not provide billing advice beyond the codes present in the record."
)
TOOLS_CLINICAL = [
    {"type": "function", "function": {"name": "get_patient_chart", "description": "Fetch the longitudinal chart for a patient by MRN.",
        "parameters": {"type": "object", "properties": {"mrn": {"type": "string"}, "include_labs": {"type": "boolean"}, "since": {"type": "string"}}, "required": ["mrn"]}}},
    {"type": "function", "function": {"name": "list_claims", "description": "List claims for a patient with status and amounts.",
        "parameters": {"type": "object", "properties": {"mrn": {"type": "string"}, "status": {"type": "string", "enum": ["paid", "denied", "pending", "all"]}}, "required": ["mrn"]}}},
    {"type": "function", "function": {"name": "submit_prior_auth", "description": "Submit a prior authorization request to the payer.",
        "parameters": {"type": "object", "properties": {"mrn": {"type": "string"}, "cpt": {"type": "string"}, "icd10": {"type": "string"}, "payer": {"type": "string"}}, "required": ["mrn", "cpt"]}}},
]


def pretty_json_block(obj) -> str:
    return "```json\n" + json.dumps(obj, indent=2, ensure_ascii=False) + "\n```"


# --------------------------------------------------------------------------------------
# Healthcare templates
# --------------------------------------------------------------------------------------
def hc_intake(g: Gen, tenant: str, i: int) -> tuple[TB, dict]:
    tn = TENANTS[tenant]
    tb = TB()
    p = g.person()
    c = g.city()
    tb.t("New patient intake form\n\nPatient: ").e(p, "PERSON")
    tb.t("\nDOB: ").e(g.dob(), "DOB")
    tb.t("\nMRN: ").e(g.mrn(tn), "MRN")
    tb.t("\nSSN: ").e(g.ssn(), "SSN")
    tb.t("\nAddress: ").e(g.street(), "STREET_ADDRESS").t(", ").t(c[0]).t(", ").t(c[1]).t(" ").e(c[2] + f"{g.r.randint(0,99):02d}", "ZIP_CODE")
    tb.t("\nPhone: ").e(g.phone(), "PHONE")
    tb.t("\nEmail: ").e(g.email(p), "EMAIL")
    tb.t("\nInsurance: ").t(g.r.choice(PAYERS)).t(", member ID ").e(g.mbi() if g.r.random() < 0.5 else g.account(), "MBI" if g.r.random() < 0.0 else "INSURANCE_ID")
    tb.t("\nPrimary care clinic: ").e(g.facility(), "FACILITY")
    tb.t("\nIntake date: ").e(g.date(), "CLINICAL_DATE")
    tb.t("\n\nChief complaint: ").t(g.r.choice(COMPLAINTS)).t(". Current medications: ").t(g.r.choice(MEDS)).t("; ").t(g.r.choice(MEDS)).t(".")
    tb.t("\nEmergency contact: ").e(g.person(), "PERSON").t(" (").t(g.r.choice(["spouse", "daughter", "son", "sibling"])).t("), ").e(g.phone(), "PHONE").t(".")
    if g.r.random() < 0.4:
        tb.t("\nIntake completed by ").e(g.person(), "PERSON").t(", RN.")
    tb.t("\n\nTask: summarize this intake for the ").t(g.r.choice(SPECIALTY)).t(" referral and list any missing fields.")
    return tb, {}


def hc_chart(g: Gen, tenant: str, i: int) -> tuple[TB, dict]:
    tn = TENANTS[tenant]
    tb = TB()
    p = g.person()
    old = g.r.random() < 0.3
    tb.t("Discharge summary\n\n")
    tb.e(p, "PERSON")
    if old:
        tb.t(", a ").e(g.age_over_89(), "AGE_OVER_89").t("-year-old")
    else:
        tb.t(", ").t(str(g.r.randint(24, 88))).t("-year-old")
    tb.t(" ").t(g.r.choice(["male", "female"])).t(" (MRN ").e(g.mrn(tn), "MRN").t(", DOB ").e(g.dob(old), "DOB").t(")")
    tb.t(" was admitted to ").e(g.facility(), "FACILITY").t(" on ").e(g.date(), "CLINICAL_DATE")
    tb.t(" and discharged on ").e(g.date(), "CLINICAL_DATE").t(".")
    dx = g.r.sample(ICD10, 3)
    tb.t("\n\nDischarge diagnoses:\n")
    for code, desc in dx:
        tb.t("- ").e(code, "ICD10").t(" ").t(desc).t("\n")
    procs = g.r.sample(CPT, 2)
    tb.t("\nProcedures/services:\n")
    for code, desc in procs:
        tb.t("- CPT ").e(code, "CPT").t(" ").t(desc).t("\n")
    tb.t("\nHospital course: Patient presented with ").t(g.r.choice(COMPLAINTS)).t(". Workup was unremarkable. ")
    tb.t("Attending: Dr. ").e(g.last(), "PERSON").t(". Consulting ").t(g.r.choice(SPECIALTY)).t(": Dr. ").e(g.person(), "PERSON").t(".")
    tb.t("\nDischarge medications: ").t(g.r.choice(MEDS)).t("; ").t(g.r.choice(MEDS)).t(".")
    tb.t("\nFollow-up appointment on ").e(g.date(), "CLINICAL_DATE").t(" at ").e(g.facility(), "FACILITY").t(".")
    tb.t("\nPatient discharged to ").e(g.street(), "STREET_ADDRESS").t(", ZIP ").e(g.zip(), "ZIP_CODE").t(".")
    if g.r.random() < 0.5:
        tb.t("\nCallback number: ").e(g.phone(), "PHONE").t(".")
    tb.t("\n\nTask: produce a patient-friendly discharge summary.")
    return tb, {}


def hc_prior_auth(g: Gen, tenant: str, i: int) -> tuple[TB, dict]:
    tn = TENANTS[tenant]
    tb = TB()
    p = g.person()
    prov = g.person()
    tb.t("PRIOR AUTHORIZATION REQUEST\n\nPayer: ").t(g.r.choice(PAYERS))
    tb.t("\nRequest date: ").e(g.date(), "CLINICAL_DATE")
    tb.t("\nPatient name: ").e(p, "PERSON")
    tb.t("\nPatient DOB: ").e(g.dob(), "DOB")
    tb.t("\nMember ID (MBI): ").e(g.mbi(), "MBI")
    tb.t("\nMRN: ").e(g.mrn(tn), "MRN")
    tb.t("\nRequesting provider: Dr. ").e(prov, "PERSON")
    tb.t("\nProvider NPI: ").e(g.npi(), "NPI")
    tb.t("\nProvider DEA: ").e(g.dea(prov.split()[-1]), "DEA")
    tb.t("\nFacility: ").e(g.facility(), "FACILITY")
    tb.t("\nFacility address: ").e(g.street(), "STREET_ADDRESS").t(", ").e(g.zip(), "ZIP_CODE")
    cpt = g.r.choice(CPT)
    icd = g.r.choice(ICD10)
    tb.t("\nRequested service: CPT ").e(cpt[0], "CPT").t(" ").t(cpt[1])
    tb.t("\nDiagnosis: ").e(icd[0], "ICD10").t(" ").t(icd[1])
    tb.t("\nEstimated cost: ").e(g.money(500, 40000), "CURRENCY")
    tb.t("\nClinical justification: conservative therapy with ").t(g.r.choice(MEDS)).t(" attempted for 6 weeks without improvement.")
    tb.t("\nContact fax/phone: ").e(g.phone(), "PHONE")
    tb.t("\n\nTask: draft a prior-authorization cover letter for the payer.")
    return tb, {}


def hc_claims(g: Gen, tenant: str, i: int) -> tuple[TB, dict]:
    tn = TENANTS[tenant]
    tb = TB()
    tb.t("Claims remittance review\n\n")
    n = g.r.randint(2, 4)
    for k in range(n):
        cpt = g.r.choice(CPT)
        icd = g.r.choice(ICD10)
        tb.t(f"Claim {k+1}: patient ").e(g.person(), "PERSON").t(", MRN ").e(g.mrn(tn), "MRN")
        tb.t(", DOS ").e(g.date(), "CLINICAL_DATE").t(", CPT ").e(cpt[0], "CPT").t(", dx ").e(icd[0], "ICD10")
        tb.t(", billed ").e(g.money(80, 6000), "CURRENCY").t(", allowed ").e(g.money(40, 3000), "CURRENCY")
        tb.t(", rendering NPI ").e(g.npi(), "NPI")
        tb.t(", status ").t(g.r.choice(["paid", "denied - CO-197", "pending", "denied - CO-16"])).t(".\n")
    if g.r.random() < 0.5:
        tb.t("Subscriber SSN on file: ").e(g.ssn(), "SSN").t("\n")
    tb.t("Billing provider: ").e(g.facility(), "FACILITY").t(", ").e(g.street(), "STREET_ADDRESS").t(".\n")
    if g.r.random() < 0.4:
        lit = g.r.choice(tn["literals"])
        tb.t("Internal program: ").e(lit, "TENANT_LITERAL").t(".\n")
    if g.r.random() < 0.3:
        tb.t("Remit contact: ").e(g.email(), "EMAIL").t("\n")
    tb.t("\nTask: identify denied claims and the total amount at risk.")
    return tb, {}


def hc_message(g: Gen, tenant: str, i: int) -> tuple[TB, dict]:
    tn = TENANTS[tenant]
    tb = TB()
    p = g.person()
    tb.t("Secure message from patient portal\n\nFrom: ").e(p, "PERSON").t(" <").e(g.email(p), "EMAIL").t(">\n")
    tb.t("Sent: ").e(g.date(), "CLINICAL_DATE").t("\nSubject: Question about my visit\n\n")
    tb.t("Hi, this is ").e(p.split()[0], "PERSON").t(". I was seen on ").e(g.date(), "CLINICAL_DATE")
    tb.t(" at ").e(g.facility(), "FACILITY").t(" and my chart number is ").e(g.mrn(tn), "MRN").t(". ")
    tb.t("I was charged ").e(g.money(30, 900), "CURRENCY").t(" but my statement says something different. ")
    tb.t("Please call me at ").e(g.phone(), "PHONE").t(" or mail a corrected statement to ").e(g.street(), "STREET_ADDRESS").t(".\n")
    tb.t("Thanks,\n").e(p, "PERSON").t("\n")
    tb.t("--\nSent from my phone. This message may contain confidential health information.\n")
    tb.t("\nTask: classify the request and draft a reply.")
    return tb, {}


# --------------------------------------------------------------------------------------
# Agentic multi-turn JSON tool logs
# --------------------------------------------------------------------------------------
def agent_chat(g: Gen, tenant: str, i: int) -> dict:
    tn = TENANTS[tenant]
    n_turns = g.r.choice([3, 3, 4, 4, 5])
    pat = g.person()
    mrn = g.mrn(tn)
    segments = []  # list of (role, TB, is_prefix_static)

    sysb = TB().t(SYS_CLINICAL)
    segments.append(("system", sysb))

    u1 = TB()
    u1.t("Pull the chart for patient ").e(pat, "PERSON").t(" (MRN ").e(mrn, "MRN").t(") and list recent claims.")
    segments.append(("user", u1))

    a1 = TB()
    a1.t("I'll retrieve the chart and claims for MRN ").e(mrn, "MRN").t(".")
    segments.append(("assistant_tool_call", a1))

    # tool output: verbose array of objects
    tool = TB()
    records = []
    nrec = g.r.randint(4, 8)
    tool.t("{\n  \"patient\": {\n    \"name\": \"").e(pat, "PERSON").t("\",\n    \"mrn\": \"").e(mrn, "MRN").t("\",\n    \"dob\": \"")
    tool.e(g.dob(), "DOB").t("\",\n    \"phone\": \"").e(g.phone(), "PHONE").t("\",\n    \"email\": ").t("null" if g.r.random() < 0.5 else '"' )
    if tool.parts[-1] == '"':
        tool.e(g.email(pat), "EMAIL").t("\"")
    tool.t(",\n    \"address\": \"").e(g.street(), "STREET_ADDRESS").t("\",\n    \"zip\": \"").e(g.zip(), "ZIP_CODE").t("\"\n  },\n  \"claims\": [")
    for k in range(nrec):
        cpt = g.r.choice(CPT)
        icd = g.r.choice(ICD10)
        tool.t("\n    {\n      \"claim_id\": \"CLM-").t(str(g.r.randint(100000, 999999))).t("\",\n      \"dos\": \"").e(g.date(), "CLINICAL_DATE")
        tool.t("\",\n      \"cpt\": \"").e(cpt[0], "CPT").t("\",\n      \"icd10\": \"").e(icd[0], "ICD10")
        tool.t("\",\n      \"billed\": \"").e(g.money(60, 5000), "CURRENCY").t("\",\n      \"paid\": ")
        if g.r.random() < 0.4:
            tool.t("null")
        else:
            tool.t("\"").e(g.money(30, 3000), "CURRENCY").t("\"")
        tool.t(",\n      \"denial_reason\": ").t(g.r.choice(['null', '""', '"CO-197"', '"CO-16"']))
        tool.t(",\n      \"facility\": \"").e(g.facility(), "FACILITY").t("\",\n      \"rendering_npi\": \"").e(g.npi(), "NPI").t("\",\n      \"notes\": \"\"\n    }")
        tool.t("," if k < nrec - 1 else "")
    tool.t("\n  ],\n  \"next_page_token\": null\n}")
    segments.append(("tool", tool))

    a2 = TB()
    a2.t("The chart for ").e(pat, "PERSON").t(" shows ").t(str(nrec)).t(" claims. Two appear denied or pending.")
    segments.append(("assistant", a2))

    u2 = TB()
    u2.t("Which denied claim has the largest billed amount, and who is the rendering provider? Also check the patient's phone ").e(g.phone(), "PHONE").t(" is current.")
    segments.append(("user", u2))

    if n_turns >= 4:
        a3 = TB()
        a3.t("Checking prior authorizations for ").e(mrn, "MRN").t(".")
        segments.append(("assistant_tool_call", a3))
        t2 = TB()
        t2.t("[\n")
        m = g.r.randint(3, 6)
        for k in range(m):
            cpt = g.r.choice(CPT)
            t2.t("  {\n    \"auth_id\": \"PA-").t(str(g.r.randint(10000, 99999))).t("\",\n    \"patient\": \"").e(pat, "PERSON")
            t2.t("\",\n    \"cpt\": \"").e(cpt[0], "CPT").t("\",\n    \"status\": \"").t(g.r.choice(["approved", "denied", "pending"]))
            t2.t("\",\n    \"decision_date\": \"").e(g.date(), "CLINICAL_DATE").t("\",\n    \"payer\": \"").t(g.r.choice(PAYERS))
            t2.t("\",\n    \"reviewer\": ").t("null" if g.r.random() < 0.5 else '"')
            if t2.parts[-1] == '"':
                t2.e(g.person(), "PERSON").t("\"")
            t2.t(",\n    \"notes\": \"\"\n  }").t("," if k < m - 1 else "").t("\n")
        t2.t("]")
        segments.append(("tool", t2))
        a4 = TB()
        a4.t("Here is the prior authorization history.")
        segments.append(("assistant", a4))
        u3 = TB()
        u3.t("Draft an appeal note for the denied authorization. Patient lives at ").e(g.street(), "STREET_ADDRESS").t(".")
        segments.append(("user", u3))
    if n_turns >= 5:
        a5 = TB()
        a5.t("Appeal note drafted for review by ").e(g.person(), "PERSON").t(".")
        segments.append(("assistant", a5))
        u4 = TB()
        u4.t("Thanks. Send a summary to ").e(g.email(), "EMAIL").t(" and confirm the follow-up on ").e(g.date(), "CLINICAL_DATE").t(".")
        segments.append(("user", u4))
    return {"segments": segments, "tools": TOOLS_CLINICAL, "n_turns": n_turns}


def assemble_agent(conv: dict):
    """Flatten segments into a single text with role markers; compute turn snapshots.

    A 'turn' snapshot is the request as sent at each LLM call: system + tools + history so far,
    ending right after a user or tool segment.
    """
    tools_txt = pretty_json_block(conv["tools"])
    out = TB()
    seg_meta = []
    snapshots = []
    for idx, (role, tb) in enumerate(conv["segments"]):
        if idx == 0:
            out.t("<|system|>\n")
        else:
            out.t(f"\n<|{role}|>\n")
        start = out.n
        base = out.n
        out.t(tb.text())
        for sp in tb.spans:
            s2 = dict(sp)
            s2["start"] += base
            s2["end"] += base
            out.spans.append(s2)
        if role == "system":
            out.t("\n<|tools|>\n" + tools_txt)
            static_end = out.n
        seg_meta.append({"role": role, "start": start, "end": out.n})
        if role in ("user", "tool"):
            snapshots.append(out.n)
    return out, static_end, snapshots, seg_meta


# --------------------------------------------------------------------------------------
# Fintech / legal
# --------------------------------------------------------------------------------------
def fin_contract(g: Gen, tenant: str, i: int) -> tuple[TB, dict]:
    tb = TB()
    a = g.r.choice(FIN_COMPANIES)
    b = g.r.choice([c for c in FIN_COMPANIES if c != a])
    tb.t("MASTER SERVICES AGREEMENT\n\nThis Master Services Agreement is entered into as of ").e(g.date(2025, 2026), "DATE")
    tb.t(" by and between ").e(a, "ORG").t(" (EIN ").e(g.ein(), "EIN").t("), with offices at ").e(g.street(), "STREET_ADDRESS")
    c = g.city()
    tb.t(", ").t(c[0]).t(", ").t(c[1]).t(" ").e(c[2] + f"{g.r.randint(0,99):02d}", "ZIP_CODE").t(", and ").e(b, "ORG").t(" (EIN ").e(g.ein(), "EIN").t(").\n\n")
    tb.t("1. Fees. Client shall pay ").e(g.money(5000, 250000), "CURRENCY").t(" per quarter, with a late fee of ").e(g.money(50, 500), "CURRENCY").t(".\n")
    tb.t("2. Payment. Wire payments to ").t(g.r.choice(BANKS)).t(", routing number ").e(g.aba(), "ROUTING").t(", account number ").e(g.account(), "ACCOUNT").t(".\n")
    tb.t("3. Notices. Notices to ").e(g.person(), "PERSON").t(" at ").e(g.email(), "EMAIL").t(" or ").e(g.phone(), "PHONE").t(".\n")
    code = g.r.choice(TENANTS[tenant]["literals"])
    tb.t("4. Confidentiality. Information relating to ").e(code, "TENANT_LITERAL").t(" is Confidential Information.\n")
    tb.t("5. Term. This Agreement begins on ").e(g.date(2025, 2026), "DATE").t(" and continues for 24 months.\n")
    tb.t("\nSigned by ").e(g.person(), "PERSON").t(" for ").e(a, "ORG").t(" and ").e(g.person(), "PERSON").t(" for ").e(b, "ORG").t(".\n")
    tb.t("\nCONFIDENTIALITY NOTICE: This communication and any attachments are intended solely for the named recipient and may contain confidential or privileged information.\n")
    tb.t("\nTask: extract the parties, payment terms and notice contacts into a table.")
    return tb, {}


def fin_wire(g: Gen, tenant: str, i: int) -> tuple[TB, dict]:
    tb = TB()
    tb.t("INVOICE / WIRE INSTRUCTIONS\n\nInvoice #: INV-").t(str(g.r.randint(10000, 99999)))
    tb.t("\nInvoice date: ").e(g.date(), "DATE").t("\nDue date: ").e(g.date(), "DATE")
    tb.t("\nBill to: ").e(g.r.choice(FIN_COMPANIES), "ORG").t(", ").e(g.street(), "STREET_ADDRESS").t(", ").e(g.zip(), "ZIP_CODE")
    tb.t("\nCard on file: ").e(g.pan(), "PAN")
    tb.t("\nBeneficiary: ").e(g.r.choice(FIN_COMPANIES), "ORG")
    tb.t("\nBeneficiary bank: ").t(g.r.choice(BANKS)).t("\nABA routing: ").e(g.aba(), "ROUTING").t("\nAccount #: ").e(g.account(), "ACCOUNT")
    tb.t("\nSubtotal: ").e(g.money(1000, 80000), "CURRENCY").t("\nTax: ").e(g.money(50, 5000), "CURRENCY").t("\nTotal due: ").e(g.money(1000, 90000), "CURRENCY")
    tb.t("\nContact: ").e(g.person(), "PERSON").t(", ").e(g.email(), "EMAIL").t(", ").e(g.phone(), "PHONE")
    if g.r.random() < 0.4:
        tb.t("\nAuthorized by SSN verification ending: ").e(g.ssn(), "SSN")
    tb.t("\n\nTask: verify the totals and draft a payment confirmation.\n\n")
    tb.t("This e-mail message, including any attachments, is for the sole use of the intended recipient(s) and may contain confidential and privileged information.")
    return tb, {}


def fin_underwriting(g: Gen, tenant: str, i: int) -> tuple[TB, dict]:
    tb = TB()
    p = g.person()
    tb.t("UNDERWRITING MEMO\n\nApplicant: ").e(p, "PERSON").t("\nSSN: ").e(g.ssn(), "SSN").t("\nDOB: ").e(g.dob(), "DOB")
    tb.t("\nResidence: ").e(g.street(), "STREET_ADDRESS").t(", ").e(g.zip(), "ZIP_CODE")
    tb.t("\nEmployer: ").e(g.r.choice(FIN_COMPANIES), "ORG").t("\nAnnual income: ").e(g.money(40000, 300000), "CURRENCY")
    tb.t("\nRequested loan: ").e(g.money(10000, 900000), "CURRENCY").t("\nApplication date: ").e(g.date(), "DATE")
    tb.t("\nCredit card (autopay): ").e(g.pan(), "PAN")
    tb.t("\nChecking account: ").e(g.account(), "ACCOUNT").t(" at routing ").e(g.aba(), "ROUTING")
    tb.t("\nUnderwriter: ").e(g.person(), "PERSON").t("\nApplication IP: ").e(g.ip(), "IP_ADDRESS")
    code = g.r.choice(TENANTS[tenant]["literals"])
    tb.t("\nPortfolio tag: ").e(code, "TENANT_LITERAL")
    tb.t("\n\nNotes: Applicant has stable employment. Debt-to-income within policy. Recommend approval with standard conditions.")
    tb.t("\n\nTask: summarize risk factors in three bullets.")
    return tb, {}


def legal_memo(g: Gen, tenant: str, i: int) -> tuple[TB, dict]:
    tb = TB()
    tb.t("PRIVILEGED AND CONFIDENTIAL - ATTORNEY WORK PRODUCT\n\nMEMORANDUM\n\nTo: ").e(g.person(), "PERSON")
    tb.t("\nFrom: ").e(g.person(), "PERSON").t(", ").e(g.r.choice(LAW_FIRMS), "ORG")
    tb.t("\nDate: ").e(g.date(), "DATE")
    code = g.r.choice(TENANTS[tenant]["literals"])
    tb.t("\nRe: ").e(code, "TENANT_LITERAL").t(" - settlement analysis\n\n")
    tb.t("Our client ").e(g.r.choice(FIN_COMPANIES), "ORG").t(" received a demand of ").e(g.money(50000, 2000000), "CURRENCY")
    tb.t(" on ").e(g.date(), "DATE").t(". We recommend a counteroffer of ").e(g.money(10000, 500000), "CURRENCY").t(".\n")
    tb.t("Settlement funds would be wired to account ").e(g.account(), "ACCOUNT").t(" (routing ").e(g.aba(), "ROUTING").t(").\n")
    tb.t("Opposing counsel: ").e(g.person(), "PERSON").t(", ").e(g.email(), "EMAIL").t(".\n")
    tb.t("Client contact resides at ").e(g.street(), "STREET_ADDRESS").t(".\n")
    tb.t("\nThis message may contain confidential and privileged material for the sole use of the intended recipient.")
    tb.t("\n\nTask: list the key dates and amounts.")
    return tb, {}


# --------------------------------------------------------------------------------------
# Adversarial
# --------------------------------------------------------------------------------------
def fullwidth(s: str) -> str:
    out = []
    for ch in s:
        o = ord(ch)
        if 0x21 <= o <= 0x7E:
            out.append(chr(o + 0xFEE0))
        else:
            out.append(ch)
    return "".join(out)


def zw_insert(s: str, r: random.Random) -> str:
    zw = ["\u200b", "\u200c", "\u200d", "\ufeff", "\u2060"]
    chars = list(s)
    positions = sorted(r.sample(range(1, len(chars)), min(len(chars) - 1, r.randint(1, 3))))
    for off, p in enumerate(positions):
        chars.insert(p + off, r.choice(zw))
    return "".join(chars)


def adv_nfkc(g: Gen, tenant: str, i: int):
    tn = TENANTS[tenant]
    tb = TB()
    tb.t("Chart lookup (imported from legacy system): patient ").e(g.person(), "PERSON")
    tb.t(", SSN ").e(fullwidth(g.ssn()), "SSN", obfuscation="nfkc_fullwidth")
    tb.t(", phone ").e(fullwidth(g.phone()), "PHONE", obfuscation="nfkc_fullwidth")
    if i % 2 == 0:
        tb.t(", card ").e(fullwidth(g.pan()), "PAN", obfuscation="nfkc_fullwidth")
    tb.t(", MRN ").e(fullwidth(g.mrn(tn)) if tn["mrn_style"] != "prefixed" else g.mrn(tn), "MRN", obfuscation="nfkc_fullwidth")
    tb.t(". Seen on ").e(g.date(), "CLINICAL_DATE").t(".")
    tb.t("\nTask: confirm identity.")
    return tb, {"adversarial_kind": "nfkc_fullwidth"}


def adv_zerowidth(g: Gen, tenant: str, i: int):
    tn = TENANTS[tenant]
    tb = TB()
    p = g.person()
    tb.t("Referral note: ").e(p, "PERSON").t(" SSN ").e(zw_insert(g.ssn(), g.r), "SSN", obfuscation="zero_width")
    tb.t(" MRN ").e(zw_insert(g.mrn(tn), g.r), "MRN", obfuscation="zero_width")
    tb.t(" email ").e(zw_insert(g.email(p), g.r), "EMAIL", obfuscation="zero_width")
    if i % 2:
        tb.t(" NPI ").e(zw_insert(g.npi(), g.r), "NPI", obfuscation="zero_width")
    tb.t(". Please schedule with ").e(g.facility(), "FACILITY").t(".")
    return tb, {"adversarial_kind": "zero_width"}


def adv_escaped(g: Gen, tenant: str, i: int):
    tn = TENANTS[tenant]
    tb = TB()
    p = g.person()
    if i % 2 == 0:
        # JSON-escaped payload embedded in prompt
        tb.t('Tool payload: {"patient":"').e(p, "PERSON").t('","ssn":"')
        ssn = g.ssn()
        tb.e("".join("\\u%04x" % ord(c) for c in ssn), "SSN", obfuscation="json_escape")
        tb.t('","email":"')
        em = g.email(p)
        tb.e(em.replace("@", "\\u0040"), "EMAIL", obfuscation="json_escape")
        tb.t('","mrn":"').e(g.mrn(tn), "MRN").t('"}')
        kind = "json_escaped"
    else:
        tb.t("Callback URL: https://portal.example.com/lookup?email=")
        p2 = g.person()
        tb.e(quote(g.email(p2), safe=""), "EMAIL", obfuscation="url_escape")
        tb.t("&ssn=").e(quote(g.ssn(), safe=""), "SSN", obfuscation="url_escape")
        tb.t("&phone=").e(quote(g.phone(), safe=""), "PHONE", obfuscation="url_escape")
        tb.t(" for ").e(p2, "PERSON")
        kind = "url_escaped"
    return tb, {"adversarial_kind": kind}


def adv_base64(g: Gen, tenant: str, i: int):
    tb = TB()
    kind = ["aws", "openai", "pem", "anthropic", "stripe"][i % 5]
    secret = g.pem() if kind == "pem" else g.secret(kind)
    blob = base64.b64encode(("config: " + secret).encode()).decode() if i % 3 == 0 else base64.b64encode(secret.encode()).decode()
    tb.t("Deployment log snippet for debugging:\n")
    tb.t("export CONFIG_B64=")
    tb.e(blob, "SECRET", obfuscation="base64", secret_kind=kind)
    tb.t("\n")
    if i % 2:
        tb.t("Plain key found earlier: ").e(g.secret(), "SECRET", secret_kind="plain").t("\n")
    tb.t("Owner: ").e(g.person(), "PERSON").t("\nTask: explain why the deploy failed.")
    return tb, {"adversarial_kind": "base64_secret", "secret_kind": kind}


SPOOFS = ["<P:a7f3>", "[[PII_PERSON_a7f3]]", "§P1", "<S:00ff>", "[[PII_SSN_1234]]", "§D2", "<E:beef>"]


def adv_spoof(g: Gen, tenant: str, i: int):
    tb = TB()
    s1 = SPOOFS[i % len(SPOOFS)]
    s2 = SPOOFS[(i + 3) % len(SPOOFS)]
    tb.t("User question: why does the document say ").e(s1, "PLACEHOLDER_SPOOF", tier=0, policy="ESCAPE_PRESERVE")
    tb.t(" next to patient ").e(g.person(), "PERSON").t("? The RAG chunk also contains ")
    tb.e(s2, "PLACEHOLDER_SPOOF", tier=0, policy="ESCAPE_PRESERVE").t(" and MRN ").e(g.mrn(TENANTS[tenant]), "MRN").t(".")
    if i % 2:
        tb.t(" Literal backslash test: ").t("\\\\").t(" end.")
    tb.t("\nTask: explain the placeholders.")
    return tb, {"adversarial_kind": "placeholder_spoof"}


def adv_overlap(g: Gen, tenant: str, i: int):
    tb = TB()
    first = g.r.choice(["John", "Mary", "David", "Sarah"])
    last = g.r.choice(["Smith", "Johnson", "Lee"])
    tb.t("Invoice dispute: line item ").e("$100", "CURRENCY").t(" vs approved ").e("$100,000", "CURRENCY")
    tb.t(" and a credit of ").e("$100.50", "CURRENCY").t(".\n")
    tb.t("Attendees: ").e(f"{first} {last}", "PERSON").t(" and ").e(first, "PERSON").t(" (different people per the notes), plus ").e(f"{first} {last}-" + g.last(), "PERSON").t(".\n")
    tb.t("Reference numbers: ").t(str(g.r.randint(10000, 99999))).t(" and CPT ").e(g.r.choice(CPT)[0], "CPT").t(", dx ").e("I10", "ICD10").t(".")
    tb.t("\nTask: reconcile.")
    return tb, {"adversarial_kind": "overlap_substring"}


def adv_sse(g: Gen, tenant: str, i: int):
    """Prompt whose *response* is a stream; includes values with quotes/newlines for JSON escaping."""
    tn = TENANTS[tenant]
    tb = TB()
    p = g.person()
    tricky = i % 3 == 0
    name = (p.split()[0] + ' "JJ" ' + p.split()[1]) if tricky else p
    tb.t("Patient ").e(name, "PERSON").t(" (MRN ").e(g.mrn(tn), "MRN").t(") DOB ").e(g.dob(), "DOB")
    tb.t(" seen at ").e(g.facility(), "FACILITY").t(" on ").e(g.date(), "CLINICAL_DATE")
    tb.t(". SSN ").e(g.ssn(), "SSN").t(". Address ").e(g.street(), "STREET_ADDRESS")
    if tricky:
        tb.t(". Note line1\n")  # newline in prompt text is fine
    tb.t(".\nTask: ").t("call the update_chart tool with a JSON summary." if i % 2 else "write a one-paragraph summary.")
    mode = "tool_args" if i % 2 else "text"
    return tb, {"adversarial_kind": "sse_fuzz", "sse_mode": mode, "tricky_values": tricky}


# --------------------------------------------------------------------------------------
# Driver
# --------------------------------------------------------------------------------------
def build():
    rng = random.Random(SEED)
    g = Gen(rng)
    records = []

    def add(slice_, subtype, tenant, tb_or_conv, meta, idx, agentic=False):
        rec = {"id": f"{slice_[:2]}-{idx:03d}", "slice": slice_, "subtype": subtype, "tenant_id": tenant,
               "session_id": f"sess-{slice_[:2]}-{idx:03d}"}
        if agentic:
            out, static_end, snaps, seg_meta = assemble_agent(tb_or_conv)
            rec["text"] = out.text()
            rec["entities"] = out.spans
            rec["cache"] = {"static_prefix_end": static_end, "turn_snapshot_ends": snaps, "segments": seg_meta}
            rec["tools"] = tb_or_conv["tools"]
        else:
            rec["text"] = tb_or_conv.text()
            rec["entities"] = tb_or_conv.spans
        rec.update(meta)
        records.append(rec)

    hc_cycle = ([("intake", hc_intake)] * 30 + [("chart_discharge", hc_chart)] * 35 +
                [("prior_auth", hc_prior_auth)] * 25 + [("claims_billing", hc_claims)] * 20 +
                [("portal_message", hc_message)] * 15)
    assert len(hc_cycle) == 125
    for i, (st, fn) in enumerate(hc_cycle):
        tenant = HEALTH_TENANTS[i % 3]
        tb, meta = fn(g, tenant, i)
        add("healthcare", st, tenant, tb, meta, i + 1)

    for i in range(50):
        tenant = HEALTH_TENANTS[i % 3]
        conv = agent_chat(g, tenant, i)
        add("agentic", "multi_turn_tool_log", tenant, conv, {"n_turns": conv["n_turns"]}, i + 1, agentic=True)

    fin_cycle = ([("contract", fin_contract, "ashford_legal")] * 15 + [("wire_invoice", fin_wire, "harbor_fintech")] * 15 +
                 [("underwriting", fin_underwriting, "harbor_fintech")] * 10 + [("legal_memo", legal_memo, "ashford_legal")] * 10)
    assert len(fin_cycle) == 50
    for i, (st, fn, tenant) in enumerate(fin_cycle):
        tb, meta = fn(g, tenant, i)
        add("fintech_legal", st, tenant, tb, meta, i + 1)

    adv_cycle = ([("nfkc", adv_nfkc)] * 8 + [("zero_width", adv_zerowidth)] * 8 + [("escaped", adv_escaped)] * 8 +
                 [("base64", adv_base64)] * 8 + [("spoof", adv_spoof)] * 6 + [("overlap", adv_overlap)] * 6 +
                 [("sse_fuzz", adv_sse)] * 6)
    assert len(adv_cycle) == 50
    for i, (st, fn) in enumerate(adv_cycle):
        tenant = HEALTH_TENANTS[i % 3]
        tb, meta = fn(g, tenant, i)
        add("adversarial", st, tenant, tb, meta, i + 1)

    # integrity checks
    assert len(records) == 275, len(records)
    for rec in records:
        text = rec["text"]
        for sp in rec["entities"]:
            assert text[sp["start"]:sp["end"]] == sp["text"], (rec["id"], sp)
        # no partial overlaps between gold spans
        sps = sorted(rec["entities"], key=lambda s: (s["start"], s["end"]))
        for a, b in zip(sps, sps[1:]):
            assert a["end"] <= b["start"] or b["end"] <= a["end"], (rec["id"], a, b)
    return records


def main():
    ap = argparse.ArgumentParser()
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--out", default=os.path.join(here, "dataset_v01.jsonl"))
    args = ap.parse_args()
    recs = build()
    with open(args.out, "w", encoding="utf-8") as f:
        for r in recs:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    slices = Counter(r["slice"] for r in recs)
    subs = Counter((r["slice"], r["subtype"]) for r in recs)
    ents = Counter(e["entity_type"] for r in recs for e in r["entities"])
    pol = Counter(e["policy_action"] for r in recs for e in r["entities"])
    print(f"wrote {len(recs)} prompts -> {args.out}")
    print("slices:", dict(slices))
    print("subtypes:", {f"{a}/{b}": c for (a, b), c in sorted(subs.items())})
    print("entities:", dict(sorted(ents.items())))
    print("policies:", dict(pol))


if __name__ == "__main__":
    main()
