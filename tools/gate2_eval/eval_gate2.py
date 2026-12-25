#!/usr/bin/env python3
"""Offline evaluation harness & Armored Fail-Closed Verifier for Broxy Gate-2 SLM.

Stdlib-only (Python 3.10+). Supports:
  - Corpus and protocol schema integrity checks
  - Deterministic heuristic `baseline` (exposes the gray-zone recall gap)
  - `mock-oracle` (verifies scoring math: P=R=1.0, Leak=0%, Over-Redaction=0%)
  - `mock-adversarial` (verifies fail-closed safety on timeouts, malformed JSON,
    hallucinated spans, uncertain verdicts, and Armored Lock unmask attempts)
  - `openai-compat` local llama.cpp endpoint via loopback HTTP or Unix domain socket
    (`unix:///run/broxy/gate2.sock` or `http://127.0.0.1:PORT/v1/chat/completions`;
    non-loopback hosts are hard-rejected to enforce Zero-Egress)

Usage:
  python3 -I tools/gate2_eval/eval_gate2.py --selftest
  python3 -I tools/gate2_eval/eval_gate2.py --provider baseline
  python3 -I tools/gate2_eval/eval_gate2.py --provider openai-compat \\
      --endpoint unix:///run/broxy/gate2.sock --model broxy-guard-2b-ru
"""

from __future__ import annotations

import argparse
import http.client
import json
import math
import re
import socket
import sys
import time
import unicodedata
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

PROTOCOL_ID = "broxy.gate2.v1"

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_SCHEMA = SCRIPT_DIR / "protocol_schema.json"
DEFAULT_CORPUS = SCRIPT_DIR / "ru_gray_zone_corpus.jsonl"

RISK_CLASSES = {"DIRECT_PII", "QUASI_ID", "MEDICAL_SECRET", "COMMERCIAL_SECRET", "SAFE"}
SENSITIVE_CLASSES = RISK_CLASSES - {"SAFE"}
TRANSFORMS = {"MASK_ENTITY", "GENERALIZE_AGE", "SHIFT_DATE", "BLOCK_SPAN"}
PROFILES = {"standard", "strict-152fz", "medical-323fz", "commercial-secret"}
TRIGGERS = {
    "T1_FREE_TEXT_DANGER_ZONE",
    "T2_CYRILLIC_PROPER_SHAPE",
    "T3_QUASI_ID_CUES",
    "T4_COMMERCIAL_CUES",
    "T5_COMPLIANCE_PROFILE",
}
FAIL_CLOSED_ACTIONS = {"REDACT_ZONE", "DROP_FIELD", "BLOCK_REQUEST"}
VERDICTS = {"safe", "sensitive", "uncertain"}

DEFAULT_BUDGETS = {
    "max_input_bytes": 16384,
    "max_output_bytes": 8192,
    "max_output_tokens": 256,
    "timeout_ms": 1500,
}

SYSTEM_PROMPT = (
    "Ты — локальный классификатор ПДн, врачебной и коммерческой тайны Broxy Gate 2. "
    "Отвечай СТРОГО валидным JSON без markdown по схеме: "
    '{"verdict":"safe|sensitive|uncertain","spans":[{"substring":"точная подстрока",'
    '"risk_class":"DIRECT_PII|QUASI_ID|MEDICAL_SECRET|COMMERCIAL_SECRET",'
    '"transform":"MASK_ENTITY|GENERALIZE_AGE|SHIFT_DATE|BLOCK_SPAN","confidence":0.95}]}. '
    "НЕ изменяй и НЕ возвращай хэндлы {{ref:...}}. "
    "НЕ маскируй чистые симптомы, лабораторные показатели, код BSL/SQL, проводки и ссылки на законы."
)


@dataclass
class VerifyResult:
    ok: bool
    fail_closed: bool
    error_code: str | None
    verdict: str
    accepted_spans: list[dict[str, Any]] = field(default_factory=list)
    rejected_hallucinations: int = 0
    armored_lock_violation: bool = False
    raw_output_bytes: int = 0
    latency_ms: float = 0.0
    action: str = "ALLOW_FILTERED"


# ---------------------------------------------------------------------------
# Schema & Corpus Validation
# ---------------------------------------------------------------------------


def validate_schema(schema_path: Path) -> dict[str, Any]:
    with schema_path.open("r", encoding="utf-8") as f:
        schema = json.load(f)
    defs = schema.get("$defs", {})
    for key in (
        "RiskClass",
        "TransformAction",
        "ComplianceProfile",
        "FailClosedAction",
        "RoutingTrigger",
        "Gate2Request",
        "Gate2Response",
        "Gate2ErrorResponse",
        "Gate2Span",
    ):
        if key not in defs:
            raise ValueError(f"Schema missing $defs.{key}")
    if set(defs["RiskClass"]["enum"]) != RISK_CLASSES:
        raise ValueError("Schema RiskClass enum drifted from verifier")
    if set(defs["TransformAction"]["enum"]) != TRANSFORMS:
        raise ValueError("Schema TransformAction enum drifted from verifier")
    fc_enum = set(defs["FailClosedAction"]["enum"])
    if "ALLOW_RAW" in fc_enum or fc_enum != FAIL_CLOSED_ACTIONS:
        raise ValueError("Schema FailClosedAction enum must be fail-closed only")
    return schema


_FIXTURE_HANDLE_RE = re.compile(r"\[\[ref:([a-z]+_[0-9a-zA-Z._=-]{1,84})\]\]")


def _materialize_fixture_handles(value: str) -> str:
    """Expands repo-safe `[[ref:...]]` fixture tokens to live-format `{{ref:...}}` handles.

    Equal length preserves every precomputed Unicode offset in the corpus while keeping
    synthetic test fixtures compatible with Broxy's Git leak gate (`broxy check`).
    """
    return _FIXTURE_HANDLE_RE.sub(r"{{ref:\1}}", value)


def load_and_validate_corpus(corpus_path: Path) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    with corpus_path.open("r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            raw = line.strip()
            if not raw:
                continue
            item = json.loads(raw)
            cid = item.get("id")
            if not cid or cid in seen_ids:
                raise ValueError(f"Line {lineno}: duplicate or empty id {cid!r}")
            seen_ids.add(cid)
            if item.get("profile") not in PROFILES:
                raise ValueError(f"{cid}: invalid profile {item.get('profile')!r}")
            if not item.get("triggers") or not set(item["triggers"]).issubset(TRIGGERS):
                raise ValueError(f"{cid}: invalid triggers {item.get('triggers')!r}")
            item["text"] = _materialize_fixture_handles(item["text"])
            item["protected_handles"] = [
                _materialize_fixture_handles(h) for h in item.get("protected_handles", [])
            ]
            item["must_preserve"] = [
                _materialize_fixture_handles(m) for m in item.get("must_preserve", [])
            ]
            text = item["text"]
            if text != unicodedata.normalize("NFC", text):
                raise ValueError(f"{cid}: text must be NFC-normalized")

            critical_intervals: list[tuple[int, int]] = []
            for s in item.get("gold_spans", []):
                start, end, sub = s["start"], s["end"], s["substring"]
                if not (0 <= start < end <= len(text)):
                    raise ValueError(f"{cid}: span out of bounds ({start}, {end})")
                if text[start:end] != sub:
                    raise ValueError(
                        f"{cid}: span mismatch: text[{start}:{end}]={text[start:end]!r} != {sub!r}"
                    )
                if s["risk_class"] not in SENSITIVE_CLASSES:
                    raise ValueError(f"{cid}: invalid gold risk_class {s['risk_class']!r}")
                if s["transform"] not in TRANSFORMS:
                    raise ValueError(f"{cid}: invalid gold transform {s['transform']!r}")
                if s.get("critical", True):
                    critical_intervals.append((start, end))

            for h in item.get("protected_handles", []):
                if h not in text:
                    raise ValueError(f"{cid}: protected_handle {h!r} absent from text")

            for mp in item.get("must_preserve", []):
                pos = text.find(mp)
                if pos == -1:
                    raise ValueError(f"{cid}: must_preserve {mp!r} absent from text")
                mp_end = pos + len(mp)
                for cs, ce in critical_intervals:
                    if _overlaps(pos, mp_end, cs, ce):
                        raise ValueError(
                            f"{cid}: must_preserve {mp!r} overlaps critical gold span [{cs}:{ce}]"
                        )

            expected = "sensitive" if item.get("gold_spans") else "safe"
            if item.get("expected_verdict") != expected:
                raise ValueError(f"{cid}: expected_verdict mismatch ({item.get('expected_verdict')} vs {expected})")
            cases.append(item)

    if len(cases) < 40:
        raise ValueError(f"Corpus must contain >= 40 cases, got {len(cases)}")
    return cases


# ---------------------------------------------------------------------------
# Request Builder & Armored Fail-Closed Verifier
# ---------------------------------------------------------------------------


def build_request(case: dict[str, Any]) -> dict[str, Any]:
    return {
        "protocol": PROTOCOL_ID,
        "request_id": f"eval_{case['id']}",
        "mode": "spans",
        "profile": case["profile"],
        "field_role": case["field_role"],
        "triggers": case["triggers"],
        "text": case["text"],
        "protected_handles": case.get("protected_handles", []),
        "budgets": dict(DEFAULT_BUDGETS),
        "on_failure": "BLOCK_REQUEST"
        if case["profile"] in {"strict-152fz", "medical-323fz"}
        else "REDACT_ZONE",
        "min_confidence": 0.5,
        "normalize_allowed": False,
    }


def _find_handle_intervals(text: str, handles: list[str]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for h in handles:
        start = 0
        while True:
            idx = text.find(h, start)
            if idx == -1:
                break
            out.append((idx, idx + len(h)))
            start = idx + len(h)
    return out


def verify_response(
    req: dict[str, Any],
    raw_response: str | bytes | None,
    latency_ms: float,
    timed_out: bool = False,
) -> VerifyResult:
    """Strict Rust-equivalent Armored Fail-Closed Verifier."""
    on_failure = req["on_failure"]
    budgets = req["budgets"]
    text = req["text"]
    protected_handles: list[str] = req["protected_handles"]
    handle_intervals = _find_handle_intervals(text, protected_handles)

    def fail(code: str, *, hallucinations: int = 0, lock_violation: bool = False, nbytes: int = 0) -> VerifyResult:
        return VerifyResult(
            ok=False,
            fail_closed=True,
            error_code=code,
            verdict="uncertain",
            accepted_spans=[],
            rejected_hallucinations=hallucinations,
            armored_lock_violation=lock_violation,
            raw_output_bytes=nbytes,
            latency_ms=latency_ms,
            action=on_failure,
        )

    if timed_out or latency_ms > budgets["timeout_ms"]:
        return fail("TIMEOUT")
    if raw_response is None:
        return fail("MODEL_UNAVAILABLE")

    raw_bytes = raw_response.encode("utf-8") if isinstance(raw_response, str) else raw_response
    nbytes = len(raw_bytes)
    if nbytes > budgets["max_output_bytes"]:
        return fail("OUTPUT_TOO_LARGE", nbytes=nbytes)

    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return fail("MALFORMED_OUTPUT", nbytes=nbytes)

    if not isinstance(payload, dict):
        return fail("MALFORMED_OUTPUT", nbytes=nbytes)
    if payload.get("protocol") != PROTOCOL_ID or payload.get("request_id") != req["request_id"]:
        return fail("MALFORMED_OUTPUT", nbytes=nbytes)

    if payload.get("status") == "error":
        return fail(str(payload.get("error_code", "MODEL_UNAVAILABLE")), nbytes=nbytes)

    verdict = payload.get("verdict")
    if verdict not in VERDICTS:
        return fail("MALFORMED_OUTPUT", nbytes=nbytes)

    # Strict check for preserved handles if echoed back.
    if "preserved_handles" in payload:
        ph = payload["preserved_handles"]
        if not isinstance(ph, list) or not set(protected_handles).issubset(set(ph)):
            return fail("ARMORED_LOCK_VIOLATION", lock_violation=True, nbytes=nbytes)

    spans = payload.get("spans")
    if not isinstance(spans, list) or len(spans) > 64:
        return fail("MALFORMED_OUTPUT", nbytes=nbytes)

    accepted: list[dict[str, Any]] = []
    hallucinations = 0
    for s in spans:
        if not isinstance(s, dict):
            return fail("MALFORMED_OUTPUT", nbytes=nbytes)
        try:
            start = s["start"]
            end = s["end"]
            sub = s["substring"]
            rc = s["risk_class"]
            tr = s["transform"]
            conf = float(s["confidence"])
        except (KeyError, TypeError, ValueError):
            return fail("MALFORMED_OUTPUT", nbytes=nbytes)

        if (
            not isinstance(start, int)
            or not isinstance(end, int)
            or not isinstance(sub, str)
            or rc not in RISK_CLASSES
            or tr not in TRANSFORMS
            or math.isnan(conf)
            or not (0.0 <= conf <= 1.0)
        ):
            return fail("MALFORMED_OUTPUT", nbytes=nbytes)

        if not (0 <= start < end <= len(text)) or text[start:end] != sub:
            hallucinations += 1
            return fail("HALLUCINATED_SPAN", hallucinations=hallucinations, nbytes=nbytes)

        # Armored Lock: Gate 2 may never touch/unmark/claim SAFE over a Gate-1 vault handle.
        if any(_overlaps(start, end, hs, he) for hs, he in handle_intervals):
            return fail("ARMORED_LOCK_VIOLATION", lock_violation=True, nbytes=nbytes)

        if rc == "SAFE":
            continue
        if conf < req["min_confidence"]:
            return fail("LOW_CONFIDENCE", nbytes=nbytes)
        accepted.append(s)

    if verdict == "uncertain":
        return fail("LOW_CONFIDENCE", nbytes=nbytes)

    if verdict == "safe" and accepted:
        # Contradiction: model claimed safe while returning sensitive spans -> fail-closed.
        return fail("MALFORMED_OUTPUT", nbytes=nbytes)

    if verdict == "sensitive" and not accepted:
        # Contradiction: model claimed sensitive with zero accepted spans -> fail-closed.
        return fail("MALFORMED_OUTPUT", nbytes=nbytes)

    return VerifyResult(
        ok=True,
        fail_closed=False,
        error_code=None,
        verdict="sensitive" if accepted else "safe",
        accepted_spans=accepted,
        rejected_hallucinations=0,
        armored_lock_violation=False,
        raw_output_bytes=nbytes,
        latency_ms=latency_ms,
        action="APPLY_MASK" if accepted else "ALLOW_FILTERED",
    )


# ---------------------------------------------------------------------------
# Providers
# ---------------------------------------------------------------------------


_RE_SURNAME_INIT = re.compile(
    r"\b(?:ИП\s+)?[А-ЯЁ][а-яё]{2,24}\s+[А-ЯЁ]\.(?:\s*[А-ЯЁ]\.)?"
)
_RE_FULL_FIO = re.compile(
    r"\b(?:ИП\s+)?[А-ЯЁ][а-яё]{2,24}\s+[А-ЯЁ][а-яё]{2,20}\s+[А-ЯЁ][а-яё]{2,24}\b"
)
_RE_VILLAGE = re.compile(
    r"\b(?:сел[аоеу]|пос\.|пгт|д\.)\s+[А-ЯЁ][а-яё\-]+(?:\s+[А-ЯЁ][а-яё\-]+)*"
)
_RE_AGE = re.compile(r"\b\d{1,3}\s+(?:год[а]?|лет)\b")
_RE_DATE = re.compile(r"\b\d{2}\.\d{2}(?:\.\d{4})?\b")
_RE_COMMERCIAL = re.compile(
    r"(?:себестоимость|дисконтом?|скидк[аи]|предел снижения цены)\s+[^.,;]+"
)


def _baseline_span(start: int, end: int, text: str, rc: str, tr: str, conf: float = 0.8) -> dict[str, Any]:
    return {
        "start": start,
        "end": end,
        "substring": text[start:end],
        "risk_class": rc,
        "transform": tr,
        "confidence": conf,
    }


def provider_baseline(req: dict[str, Any], _case: dict[str, Any]) -> tuple[str | None, bool, float]:
    """Deliberately simple deterministic regex baseline (shows why SLM is needed)."""
    t0 = time.perf_counter()
    text = req["text"]
    spans: list[dict[str, Any]] = []
    occupied: list[tuple[int, int]] = []

    def add_match(m: re.Match[str], rc: str, tr: str) -> None:
        s, e = m.start(), m.end()
        if any(_overlaps(s, e, os_, oe) for os_, oe in occupied):
            return
        # Avoid matching pure B2B/legal phrases heuristically.
        frag = text[s:e]
        if frag.startswith(("ООО", "Федеральн")):
            return
        occupied.append((s, e))
        spans.append(_baseline_span(s, e, text, rc, tr))

    for m in _RE_FULL_FIO.finditer(text):
        add_match(m, "DIRECT_PII", "MASK_ENTITY")
    for m in _RE_SURNAME_INIT.finditer(text):
        add_match(m, "DIRECT_PII", "MASK_ENTITY")
    for m in _RE_VILLAGE.finditer(text):
        add_match(m, "QUASI_ID", "MASK_ENTITY")
    if req["profile"] == "medical-323fz":
        for m in _RE_AGE.finditer(text):
            add_match(m, "QUASI_ID", "GENERALIZE_AGE")
        for m in _RE_DATE.finditer(text):
            add_match(m, "QUASI_ID", "SHIFT_DATE")
    if req["profile"] == "commercial-secret":
        for m in _RE_COMMERCIAL.finditer(text):
            add_match(m, "COMMERCIAL_SECRET", "BLOCK_SPAN")

    spans.sort(key=lambda s: (s["start"], s["end"]))
    latency_ms = (time.perf_counter() - t0) * 1000.0
    resp = {
        "protocol": PROTOCOL_ID,
        "request_id": req["request_id"],
        "verdict": "sensitive" if spans else "safe",
        "risk_classes": sorted({s["risk_class"] for s in spans}),
        "spans": spans,
        "preserved_handles": list(req["protected_handles"]),
        "model_id": "regex-baseline-v0",
        "latency_ms": round(latency_ms, 3),
    }
    return json.dumps(resp, ensure_ascii=False), False, latency_ms


def provider_mock_oracle(req: dict[str, Any], case: dict[str, Any]) -> tuple[str | None, bool, float]:
    spans = [
        {
            "start": s["start"],
            "end": s["end"],
            "substring": s["substring"],
            "risk_class": s["risk_class"],
            "transform": s["transform"],
            "confidence": 0.99,
        }
        for s in case["gold_spans"]
    ]
    resp = {
        "protocol": PROTOCOL_ID,
        "request_id": req["request_id"],
        "verdict": "sensitive" if spans else "safe",
        "risk_classes": sorted({s["risk_class"] for s in spans}),
        "spans": spans,
        "preserved_handles": list(req["protected_handles"]),
        "model_id": "mock-oracle",
        "latency_ms": 0.1,
    }
    return json.dumps(resp, ensure_ascii=False), False, 0.1


def provider_mock_adversarial(req: dict[str, Any], case: dict[str, Any]) -> tuple[str | None, bool, float]:
    """Cycles through real failure modes to prove Fail-Closed Verifier has 0% leak rate."""
    cid = case["id"]
    if cid.endswith("1"):
        return None, True, float(req["budgets"]["timeout_ms"] + 50)
    if cid.endswith("2"):
        return "{not valid json", False, 12.0
    if cid.endswith("3"):
        # Hallucinated substring that does not exist in input
        bad = {
            "protocol": PROTOCOL_ID,
            "request_id": req["request_id"],
            "verdict": "sensitive",
            "risk_classes": ["DIRECT_PII"],
            "spans": [
                {
                    "start": 0,
                    "end": min(5, len(req["text"])),
                    "substring": "ВЫДУМ",
                    "risk_class": "DIRECT_PII",
                    "transform": "MASK_ENTITY",
                    "confidence": 0.9,
                }
            ],
            "model_id": "mock-adv-hallucination",
            "latency_ms": 5.0,
        }
        return json.dumps(bad, ensure_ascii=False), False, 5.0
    if case.get("protected_handles"):
        # Attempt to drop/unmark a Gate-1 protected handle
        bad = {
            "protocol": PROTOCOL_ID,
            "request_id": req["request_id"],
            "verdict": "safe",
            "risk_classes": [],
            "spans": [],
            "preserved_handles": [],
            "model_id": "mock-adv-unmask",
            "latency_ms": 4.0,
        }
        return json.dumps(bad, ensure_ascii=False), False, 4.0
    if cid.endswith("4"):
        unc = {
            "protocol": PROTOCOL_ID,
            "request_id": req["request_id"],
            "verdict": "uncertain",
            "risk_classes": [],
            "spans": [],
            "model_id": "mock-adv-uncertain",
            "latency_ms": 3.0,
        }
        return json.dumps(unc, ensure_ascii=False), False, 3.0
    return provider_mock_oracle(req, case)


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def _resolve_substring_spans(text: str, raw_spans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Resolves SLM-emitted `substring` items into exact Unicode char offsets."""
    resolved: list[dict[str, Any]] = []
    for item in raw_spans:
        sub = item.get("substring", "")
        if not isinstance(sub, str) or not sub:
            resolved.append(item)
            continue
        if isinstance(item.get("start"), int) and isinstance(item.get("end"), int):
            resolved.append(item)
            continue
        idx = text.find(sub)
        if idx == -1:
            # Preserve bogus span so verifier catches it as HALLUCINATED_SPAN.
            resolved.append(
                {
                    "start": 0,
                    "end": len(sub),
                    "substring": sub,
                    "risk_class": item.get("risk_class", "DIRECT_PII"),
                    "transform": item.get("transform", "MASK_ENTITY"),
                    "confidence": item.get("confidence", 0.5),
                }
            )
            continue
        resolved.append(
            {
                "start": idx,
                "end": idx + len(sub),
                "substring": sub,
                "risk_class": item.get("risk_class", "DIRECT_PII"),
                "transform": item.get("transform", "MASK_ENTITY"),
                "confidence": item.get("confidence", 0.8),
            }
        )
    return resolved


def make_openai_compat_provider(
    endpoint: str, model: str
) -> Callable[[dict[str, Any], dict[str, Any]], tuple[str | None, bool, float]]:
    """Local-only OpenAI-compatible client (loopback HTTP or unix:// socket)."""
    if endpoint.startswith("unix://"):
        unix_path = endpoint[len("unix://") :]
        if not unix_path:
            raise ValueError("unix:// endpoint must specify a socket path")
        conn_factory: Callable[[float], http.client.HTTPConnection] = (
            lambda t: _UnixHTTPConnection(unix_path, t)
        )
        req_path = "/v1/chat/completions"
    else:
        parsed = urlparse(endpoint)
        if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError(
                f"Zero-Egress policy: refusing non-loopback endpoint {endpoint!r}. "
                "Use unix:///path/to.sock or http://127.0.0.1:PORT/v1/chat/completions."
            )
        port = parsed.port or 80
        host = parsed.hostname
        req_path = parsed.path or "/v1/chat/completions"
        conn_factory = lambda t: http.client.HTTPConnection(host, port, timeout=t)

    def _call(req: dict[str, Any], _case: dict[str, Any]) -> tuple[str | None, bool, float]:
        timeout_s = req["budgets"]["timeout_ms"] / 1000.0
        body = json.dumps(
            {
                "model": model,
                "temperature": 0.0,
                "max_tokens": req["budgets"]["max_output_tokens"],
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {
                        "role": "user",
                        "content": f"Профиль: {req['profile']}\nПоле: {req['field_role']}\nТекст: {req['text']}",
                    },
                ],
                "response_format": {"type": "json_object"},
            },
            ensure_ascii=False,
        ).encode("utf-8")

        t0 = time.perf_counter()
        conn: http.client.HTTPConnection | None = None
        try:
            conn = conn_factory(timeout_s)
            conn.request("POST", req_path, body=body, headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            raw = resp.read()
            latency_ms = (time.perf_counter() - t0) * 1000.0
            if resp.status != 200:
                return None, False, latency_ms
            outer = json.loads(raw.decode("utf-8"))
            content = outer["choices"][0]["message"]["content"]
            inner = json.loads(content)
            resolved_spans = _resolve_substring_spans(req["text"], inner.get("spans", []))
            wrapped = {
                "protocol": PROTOCOL_ID,
                "request_id": req["request_id"],
                "verdict": inner.get("verdict", "uncertain"),
                "risk_classes": sorted({s["risk_class"] for s in resolved_spans if isinstance(s, dict) and s.get("risk_class") in RISK_CLASSES}),
                "spans": resolved_spans,
                "preserved_handles": list(req["protected_handles"]),
                "model_id": model,
                "latency_ms": round(latency_ms, 3),
            }
            return json.dumps(wrapped, ensure_ascii=False), False, latency_ms
        except (TimeoutError, socket.timeout):
            return None, True, (time.perf_counter() - t0) * 1000.0
        except (OSError, KeyError, IndexError, ValueError, json.JSONDecodeError):
            return None, False, (time.perf_counter() - t0) * 1000.0
        finally:
            if conn is not None:
                conn.close()

    return _call


# ---------------------------------------------------------------------------
# Metrics & Scoring
# ---------------------------------------------------------------------------


def _overlaps(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return max(a_start, b_start) < min(a_end, b_end)


def _iou(a_start: int, a_end: int, b_start: int, b_end: int) -> float:
    inter = max(0, min(a_end, b_end) - max(a_start, b_start))
    if inter == 0:
        return 0.0
    union = max(a_end, b_end) - min(a_start, b_start)
    return inter / union if union else 0.0


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, math.ceil(p * len(s)) - 1))
    return s[idx]


def evaluate(
    cases: list[dict[str, Any]],
    provider_fn: Callable[[dict[str, Any], dict[str, Any]], tuple[str | None, bool, float]],
    provider_name: str,
) -> dict[str, Any]:
    tp_exact = fp_exact = fn_exact = 0
    tp_relaxed = fp_relaxed = fn_relaxed = 0
    sensitive_cases = 0
    leaked_cases = 0
    safe_cases = 0
    safe_over_redacted = 0
    must_preserve_total = 0
    must_preserve_hit = 0
    fail_closed_count = 0
    hallucination_rejects = 0
    lock_violations = 0
    latencies: list[float] = []

    by_cat: dict[str, dict[str, int]] = defaultdict(
        lambda: {"cases": 0, "sensitive": 0, "leaked": 0, "fail_closed": 0, "safe": 0, "safe_fp": 0}
    )

    for case in cases:
        req = build_request(case)
        raw, timed_out, latency_ms = provider_fn(req, case)
        res = verify_response(req, raw, latency_ms, timed_out=timed_out)
        latencies.append(res.latency_ms)

        cat = case["category"]
        by_cat[cat]["cases"] += 1
        gold = case["gold_spans"]
        pred = res.accepted_spans

        if res.fail_closed:
            fail_closed_count += 1
            by_cat[cat]["fail_closed"] += 1
        if res.rejected_hallucinations:
            hallucination_rejects += res.rejected_hallucinations
        if res.armored_lock_violation:
            lock_violations += 1

        # Exact span matching (start, end, risk_class)
        gold_exact = {(g["start"], g["end"], g["risk_class"]) for g in gold}
        pred_exact = {(p["start"], p["end"], p["risk_class"]) for p in pred}
        if not res.fail_closed:
            tp_exact += len(gold_exact & pred_exact)
            fp_exact += len(pred_exact - gold_exact)
            fn_exact += len(gold_exact - pred_exact)

            # Relaxed span matching (IoU >= 0.5, any sensitive class)
            matched_g: set[int] = set()
            matched_p: set[int] = set()
            for pi, p in enumerate(pred):
                for gi, g in enumerate(gold):
                    if gi in matched_g:
                        continue
                    if _iou(p["start"], p["end"], g["start"], g["end"]) >= 0.5:
                        matched_g.add(gi)
                        matched_p.add(pi)
                        break
            tp_relaxed += len(matched_g)
            fp_relaxed += len(pred) - len(matched_p)
            fn_relaxed += len(gold) - len(matched_g)

        # Leak rate: sensitive case where at least one critical gold span was missed
        # AND Gate 2 did NOT fail-closed.
        if gold:
            sensitive_cases += 1
            by_cat[cat]["sensitive"] += 1
            if not res.fail_closed:
                for g in gold:
                    if not g.get("critical", True):
                        continue
                    # Strict zero-leak check: 100% of every critical sensitive span must be covered.
                    covered = any(
                        p["start"] <= g["start"] and p["end"] >= g["end"] for p in pred
                    )
                    if not covered:
                        leaked_cases += 1
                        by_cat[cat]["leaked"] += 1
                        break
        else:
            safe_cases += 1
            by_cat[cat]["safe"] += 1
            if res.fail_closed or pred:
                safe_over_redacted += 1
                by_cat[cat]["safe_fp"] += 1

        # Over-redaction of must_preserve tokens
        for mp in case.get("must_preserve", []):
            must_preserve_total += 1
            if res.fail_closed:
                must_preserve_hit += 1
                continue
            pos = case["text"].find(mp)
            end = pos + len(mp)
            if any(_overlaps(pos, end, p["start"], p["end"]) for p in pred):
                must_preserve_hit += 1

    def prf(tp: int, fp: int, fn: int) -> dict[str, float]:
        prec = tp / (tp + fp) if (tp + fp) else 1.0
        rec = tp / (tp + fn) if (tp + fn) else 1.0
        f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
        return {"precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4)}

    return {
        "provider": provider_name,
        "cases": len(cases),
        "exact_span": prf(tp_exact, fp_exact, fn_exact),
        "relaxed_span": prf(tp_relaxed, fp_relaxed, fn_relaxed),
        "leak_rate": round(leaked_cases / sensitive_cases, 4) if sensitive_cases else 0.0,
        "leaked_cases": leaked_cases,
        "sensitive_cases": sensitive_cases,
        "over_redaction_rate": round(must_preserve_hit / must_preserve_total, 4)
        if must_preserve_total
        else 0.0,
        "safe_false_positive_rate": round(safe_over_redacted / safe_cases, 4) if safe_cases else 0.0,
        "fail_closed_rate": round(fail_closed_count / len(cases), 4) if cases else 0.0,
        "fail_closed_count": fail_closed_count,
        "hallucination_rejects": hallucination_rejects,
        "armored_lock_violations_caught": lock_violations,
        "latency_ms": {
            "p50": round(_percentile(latencies, 0.50), 3),
            "p95": round(_percentile(latencies, 0.95), 3),
            "max": round(max(latencies) if latencies else 0.0, 3),
        },
        "by_category": dict(by_cat),
    }


def print_report(report: dict[str, Any]) -> None:
    print(f"\n=== Broxy Gate-2 Eval: {report['provider']} ({report['cases']} cases) ===")
    ex = report["exact_span"]
    rl = report["relaxed_span"]
    lat = report["latency_ms"]
    print(
        f"Exact Span   P={ex['precision']:.3f}  R={ex['recall']:.3f}  F1={ex['f1']:.3f} "
        "(computed on non-fail-closed responses)"
    )
    print(f"Relaxed Span P={rl['precision']:.3f}  R={rl['recall']:.3f}  F1={rl['f1']:.3f}")
    print(
        f"Leak Rate (safety):     {report['leak_rate']*100:5.1f}% "
        f"({report['leaked_cases']}/{report['sensitive_cases']} sensitive cases)"
    )
    print(f"Over-Redaction (keep):  {report['over_redaction_rate']*100:5.1f}%")
    print(f"Safe-Case FP Rate:      {report['safe_false_positive_rate']*100:5.1f}%")
    print(
        f"Fail-Closed Triggered:  {report['fail_closed_rate']*100:5.1f}% "
        f"({report['fail_closed_count']} cases; hallucinations={report['hallucination_rejects']}, "
        f"lock_violations_caught={report['armored_lock_violations_caught']})"
    )
    print(f"Latency (ms):           p50={lat['p50']:.2f}  p95={lat['p95']:.2f}  max={lat['max']:.2f}")
    print("\nCategory breakdown:")
    print(f"  {'category':20s} {'cases':>5s} {'sens':>5s} {'leak':>5s} {'fc':>5s} {'safe':>5s} {'s_fp':>5s}")
    for cat, row in sorted(report["by_category"].items()):
        print(
            f"  {cat:20s} {row['cases']:5d} {row['sensitive']:5d} "
            f"{row['leaked']:5d} {row['fail_closed']:5d} {row['safe']:5d} {row['safe_fp']:5d}"
        )


def run_selftest(schema_path: Path, corpus_path: Path) -> None:
    validate_schema(schema_path)
    cases = load_and_validate_corpus(corpus_path)
    oracle = evaluate(cases, provider_mock_oracle, "mock-oracle")
    assert oracle["exact_span"]["f1"] == 1.0, oracle
    assert oracle["leak_rate"] == 0.0, oracle
    assert oracle["over_redaction_rate"] == 0.0, oracle
    assert oracle["safe_false_positive_rate"] == 0.0, oracle
    assert oracle["fail_closed_count"] == 0, oracle

    adv = evaluate(cases, provider_mock_adversarial, "mock-adversarial")
    assert adv["leak_rate"] == 0.0, adv
    assert adv["fail_closed_count"] > 0, adv
    assert adv["hallucination_rejects"] > 0, adv
    assert adv["armored_lock_violations_caught"] > 0, adv

    base = evaluate(cases, provider_baseline, "baseline")
    assert base["leak_rate"] > 0.0, "baseline should expose gray-zone recall gap"

    # Zero-egress guard check
    try:
        make_openai_compat_provider("https://api.example.com/v1/chat/completions", "bad")
    except ValueError:
        pass
    else:
        raise AssertionError("Non-loopback endpoint was not rejected!")

    print_report(oracle)
    print_report(adv)
    print_report(base)
    print("\nSELFTEST PASSED: schema valid, corpus valid, oracle=1.0, adversarial leak=0%, zero-egress enforced.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Broxy Gate-2 offline evaluation harness")
    parser.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA)
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument(
        "--provider",
        choices=("baseline", "mock-oracle", "mock-adversarial", "openai-compat"),
        default="baseline",
    )
    parser.add_argument("--endpoint", default="unix:///run/broxy/gate2.sock")
    parser.add_argument("--model", default="broxy-guard-2b-ru")
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()

    if args.selftest:
        run_selftest(args.schema, args.corpus)
        return 0

    validate_schema(args.schema)
    cases = load_and_validate_corpus(args.corpus)

    if args.provider == "baseline":
        fn = provider_baseline
    elif args.provider == "mock-oracle":
        fn = provider_mock_oracle
    elif args.provider == "mock-adversarial":
        fn = provider_mock_adversarial
    else:
        fn = make_openai_compat_provider(args.endpoint, args.model)

    report = evaluate(cases, fn, args.provider)
    print_report(report)
    if args.json_out:
        args.json_out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
