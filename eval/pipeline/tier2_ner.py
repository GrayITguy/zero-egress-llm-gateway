"""Tier 2 local CPU NER behind a pluggable interface, both backends running through Presidio.

Backend A: Presidio AnalyzerEngine + spaCy en_core_web_sm (statistical NER: PERSON, GPE, LOC, FAC, ORG, DATE)
Backend B: Presidio GLiNERRecognizer + GLiNER-small-v2.1, ONNX INT8 (onnxruntime CPU) by default,
           or PyTorch CPU as a reference.

Outputs are mapped to the HIPAA Tier 2 taxonomy:
  PERSON, DOB / AGE_OVER_89 / CLINICAL_DATE, STREET_ADDRESS, ZIP_CODE, FACILITY  (+ ORG for fintech/legal)
"""
from __future__ import annotations

import os
import re
import time

from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer.nlp_engine import NlpEngineProvider

from .tier1_deterministic import Span

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GLINER_ONNX_DIR = os.path.join(HERE, "models", "gliner_small-v2.1-onnx")
GLINER_TORCH_DIR = os.path.join(HERE, "models", "gliner_small-v2.1")

ZIP_FULL = re.compile(r"\b\d{5}(?:-\d{4})?\b")
STREET_START = re.compile(r"^\d{1,5}\s+\S")
AGE_RE = re.compile(r"\b(9\d|1[0-4]\d)\b")


def _trim(text: str, s: int, e: int) -> tuple[int, int]:
    while s < e and text[s] in " \t\n\r\"'([":
        s += 1
    while e > s and text[e - 1] in " \t\n\r\"'.,;:)]":
        e -= 1
    return s, e


class BaseBackend:
    name = "base"

    def raw(self, text: str) -> list[tuple[int, int, str, float]]:
        raise NotImplementedError

    def detect(self, text: str) -> list[Span]:
        out = []
        for s, e, label, score in self.raw(text):
            mapped = self.map_label(text, s, e, label)
            if mapped is None:
                continue
            etype, s, e = mapped
            s, e = _trim(text, s, e)
            if e <= s:
                continue
            out.append(Span(s, e, etype, text[s:e], source="ner:" + self.name, score=score))
        return out

    def map_label(self, text, s, e, label):
        raise NotImplementedError


class SpacyBackend(BaseBackend):
    name = "presidio_spacy_sm"

    def __init__(self):
        provider = NlpEngineProvider(nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
        })
        self.nlp_engine = provider.create_engine()
        registry = RecognizerRegistry()
        registry.load_predefined_recognizers(nlp_engine=self.nlp_engine, languages=["en"])
        self.analyzer = AnalyzerEngine(nlp_engine=self.nlp_engine, registry=registry, supported_languages=["en"])
        self.entities = ["PERSON", "LOCATION", "DATE_TIME", "ORGANIZATION", "NRP"]

    def raw(self, text):
        res = self.analyzer.analyze(text=text, language="en", entities=self.entities)
        return [(r.start, r.end, r.entity_type, r.score) for r in res]

    def map_label(self, text, s, e, label):
        span = text[s:e]
        if label == "PERSON":
            # drop honorifics
            m = re.match(r"^(?:Dr|Mr|Mrs|Ms)\.?\s+", span)
            if m:
                s += m.end()
            return ("PERSON", s, e)
        if label in ("LOCATION", "ORGANIZATION"):
            if ZIP_FULL.fullmatch(span.strip()):
                return ("ZIP_CODE", s, e)
            if STREET_START.match(span.strip()):
                return ("STREET_ADDRESS", s, e)
            if label == "ORGANIZATION" or re.search(r"(?i)hospital|clinic|medical|health|center|centre|rehab", span):
                return ("FACILITY", s, e)
            return None  # bare city / state / country: not a HIPAA Tier 2 identifier here
        if label == "DATE_TIME":
            m = AGE_RE.search(span)
            if m and re.search(r"(?i)year|yo|y/o|aged?", span):
                return ("AGE_OVER_89", s + m.start(), s + m.end())
            ctx = text[max(0, s - 20):s]
            if re.search(r"(?i)(?:DOB|date of birth|born)\W{0,4}$", ctx):
                return ("DOB", s, e)
            return ("CLINICAL_DATE", s, e)
        return None


class GlinerBackend(BaseBackend):
    LABELS = ["person", "date of birth", "date", "age", "street address", "postal code", "hospital", "organization"]
    MAP = {"person": "PERSON", "date of birth": "DOB", "date": "CLINICAL_DATE", "age": "AGE_OVER_89",
           "street address": "STREET_ADDRESS", "postal code": "ZIP_CODE", "hospital": "FACILITY",
           "organization": "FACILITY"}

    def __init__(self, runtime: str = "onnx_int8", threshold: float = 0.40):
        from presidio_analyzer.predefined_recognizers import GLiNERRecognizer
        self.runtime = runtime
        self.name = f"presidio_gliner_small_{runtime}"
        self.threshold = threshold
        if runtime == "onnx_int8":
            model_dir, load_onnx, fname = GLINER_ONNX_DIR, True, "onnx/model_int8.onnx"
        elif runtime == "torch_cpu":
            model_dir, load_onnx, fname = GLINER_TORCH_DIR, False, "model.onnx"
        else:
            raise ValueError(runtime)
        self.recognizer = GLiNERRecognizer(
            model_name=model_dir,
            entity_mapping={lab: lab for lab in self.LABELS},
            flat_ner=False,
            multi_label=True,
            threshold=threshold,
            map_location="cpu",
            load_onnx_model=load_onnx,
            onnx_model_file=fname,
        )
        registry = RecognizerRegistry()
        registry.add_recognizer(self.recognizer)
        self.analyzer = AnalyzerEngine(registry=registry, supported_languages=["en"],
                                       nlp_engine=_NoOpNlp())

    def raw(self, text):
        res = self.analyzer.analyze(text=text, language="en")
        return [(r.start, r.end, r.entity_type, r.score) for r in res]

    def map_label(self, text, s, e, label):
        et = self.MAP.get(label)
        if et is None:
            return None
        span = text[s:e]
        if et == "PERSON":
            m = re.match(r"^(?:Dr|Mr|Mrs|Ms|Patient)\.?\s+", span)
            if m:
                s += m.end()
        if et == "DOB":
            m = re.match(r"^(?:DOB|Date of birth)\s*[:#-]?\s*", span, re.I)
            if m:
                s += m.end()
            et = "DOB"
        if et == "CLINICAL_DATE":
            m = re.match(r"^(?:DOB|Date of birth)\s*[:#-]?\s*", span, re.I)
            if m:
                s += m.end()
                et = "DOB"
            else:
                ctx = text[max(0, s - 20):s]
                if re.search(r"(?i)(?:DOB|date of birth|born)\W{0,4}$", ctx):
                    et = "DOB"
        if et == "AGE_OVER_89":
            m = AGE_RE.search(span)
            if not m:
                return None
            return ("AGE_OVER_89", s + m.start(), s + m.end())
        if et == "ZIP_CODE":
            m = ZIP_FULL.search(span)
            if not m:
                return None
            return ("ZIP_CODE", s + m.start(), s + m.end())
        return (et, s, e)


def _NoOpNlp():
    from presidio_analyzer.nlp_engine import NoOpNlpEngine
    eng = NoOpNlpEngine(models=[{"lang_code": "en", "model_name": "noop"}])
    eng.load()
    return eng


def load_backend(name: str, **kw) -> BaseBackend:
    if name == "spacy":
        return SpacyBackend()
    if name in ("gliner_onnx_int8", "gliner_torch_cpu"):
        return GlinerBackend(runtime=name.replace("gliner_", ""), **kw)
    raise ValueError(name)
