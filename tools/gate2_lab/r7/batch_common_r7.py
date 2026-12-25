"""Hardened durable one-shot DeepSeek submission, allowlisted outbound framing & response sanitization for Round 7.

Upgrades `tools/gate2_lab/r6/batch_common.py` per Astra 6.3 XHigh P0/P1 audit:
- Explicit APPROVED ABSTRACT PROMPT-FRAME ALLOWLIST: every outbound job MUST reference a registered
  `frame_id` whose exact abstract `user_template`, `stratum`, and allowed `reasoning_effort` match
  the allowlist (plus optional exact `approved_system_sha256` pinning). Arbitrary or interpolated
  prompts and raw source-corpus excerpts are REJECTED BEFORE any network call!
- Local-only synthetic value substitution (`substitute_local_slot`): concrete synthetic entities are
  substituted ONLY locally after API response validation & sanitization.
- Response sanitizer BEFORE persistence: strips raw `reasoning_content` in memory AND rejects
  copied source text (exact or normalized 5-gram overlap), real-looking unapproved identifiers
  (phones, emails, SNILS, passports, birth certs, INN/OGRN/cards, Cyrillic FIO triples, concrete
  street+house addresses, raw ICD-10 codes, API keys), and meta-instructions BEFORE writing `<id>.json`!
- Durable `.sent` markers (`O_CREAT|O_EXCL` via `open("xb")` + `fsync` + dir `fsync`) + exact
  SHA-256 request digest binding + atomic `publish()` via `os.replace`.
- Hard `max_calls` cap (`<= 20` for discovery pilot).

Zero `assert` statements (safe under `python3 -O`).
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import subprocess
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Mapping

ALLOWED_EFFORTS = frozenset({"low", "high"})

APPROVED_STRATA = frozenset({
    "icd10_and_short_patient",
    "short_and_procurement_commercial",
    "informal_and_regional_address",
    "addr_city_fullspan",
    "unparenthesized_employee_quasi",
    "typo_and_split_doc_ids",
    "regional_and_prose_person",
    "bsl_1c_and_public_law_boundary",
    "bsl_1c_query_clean_vs_pii",
})

# Strict PII / secret / real-looking identifier patterns (rejected BOTH outbound AND in raw LLM responses
# before local synthetic substitution & BEFORE disk persistence!).
PHONE_RE = re.compile(
    r"(?:\+7\s*\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}"
    r"|\b[78][\s\-]?\(?9\d{2}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}\b"
    r"|\b[78][\s\-]?\(\d{3}\)[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}\b"
    r"|\b[78]9\d{9}\b)"
)
SNILS_RE = re.compile(r"\b\d{3}-\d{3}-\d{3}[\s\-]\d{2}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
PASSPORT_RE = re.compile(r"\b\d{2}\s?\d{2}\s*(?:№\s*)?\d{6}\b")
BIRTH_CERT_RE = re.compile(r"\b[IVXLCDM]{1,4}\s*-\s*[А-ЯЁ]{2}\s+\d{6}\b")
LONG_ID_RE = re.compile(r"(?:\b\d{10,20}\b|\b\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4}\b)")
SECRET_KEY_RE = re.compile(
    r"(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|DEEPSEEK_API_KEY|reasoning_content)"
)
CYRILLIC_FIO_RE = re.compile(
    r"\b[А-ЯЁ][а-яё]{2,25}\s+[А-ЯЁ][а-яё]{2,20}\s+[А-ЯЁ][а-яё]{2,24}(?:ович|евич|ич|овна|евна|ична)\b"
)
CONCRETE_STREET_ADDR_RE = re.compile(
    r"(?i)(?:\bул\.|\bулица|\bпр-т|\bпроспект|\bпер\.|\bпереулок|\bбул\.|\bбульвар)"
    r"\s+[А-ЯЁа-яё0-9\-]{3,32},?\s*(?:д\.|дом)\s*\d+"
)
CONCRETE_ICD10_RE = re.compile(r"\b[A-TV-Z]\d{2}\.\d\b")
URL_OR_PATH_RE = re.compile(r"(?:https?://\S+|(?:/srv/|/home/|/content/|/etc/|/tmp/)\S+)")

# Meta-instructions / prompt echoes forbidden in persisted model responses
RESPONSE_META_RE = re.compile(
    r"(?i)(?:"
    r"reasoning_content"
    r"|</?think>"
    r"|Обязательные\s+правила"
    r"|Категория\s*:"
    r"|Верни\s+JSON"
    r"|\{\{PAIR_COUNT_PHRASE\}\}"
    r"|Zero-PII"
    r"|Страта\s+\d+"
    r"|Создай\s+ровно\s+\d+"
    r"|НЕ\s+используй\s+слов"
    r"|в\s+середине\s+(?:записи|занятия|абзаца|строки|текста)"
    r"|в\s+начале\s+строки"
    r")"
)

# DeepSeek official pricing (USD per 1M tokens) as of 2026:
# cache_hit=$0.028/1M, cache_miss=$0.28/1M, completion=$0.42/1M
PRICE_HIT_PER_M = 0.028
PRICE_MISS_PER_M = 0.28
PRICE_COMPLETION_PER_M = 0.42

MAX_SYSTEM_PROMPT_CHARS = 6500
MAX_USER_FRAME_CHARS = 2400


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def _normalize_words(text: str) -> list[str]:
    low = text.lower().replace("ё", "е")
    return [w for w in re.split(r"[^a-zа-я0-9]+", low) if w]


def build_source_ngrams(texts: Iterable[str]) -> set[str]:
    """Build normalized 5-gram + full-row + short-seed index for copied-source-text rejection."""
    grams: set[str] = set()
    for text in texts:
        words = _normalize_words(text)
        if not words:
            continue
        for i in range(max(0, len(words) - 4)):
            grams.add(" ".join(words[i : i + 5]))
        if len(words) >= 3:
            grams.add("row/" + " ".join(words))
            if len(words) < 5:
                grams.add(f"sub{len(words)}/" + " ".join(words))
    return grams


def _has_source_copy(text: str, forbidden_source_grams: set[str]) -> bool:
    if not forbidden_source_grams:
        return False
    words = _normalize_words(text)
    if not words:
        return False
    if len(words) >= 3 and ("row/" + " ".join(words)) in forbidden_source_grams:
        return True
    for n in (3, 4):
        for i in range(max(0, len(words) - n + 1)):
            if f"sub{n}/" + " ".join(words[i : i + n]) in forbidden_source_grams:
                return True
    for i in range(max(0, len(words) - 4)):
        if " ".join(words[i : i + 5]) in forbidden_source_grams:
            return True
    return False


def _detect_unapproved_identifier(text: str) -> str | None:
    for label, rx in (
        ("secret_or_reasoning", SECRET_KEY_RE),
        ("phone", PHONE_RE),
        ("snils", SNILS_RE),
        ("email", EMAIL_RE),
        ("passport", PASSPORT_RE),
        ("birth_cert", BIRTH_CERT_RE),
        ("long_numeric_id", LONG_ID_RE),
        ("cyrillic_fio", CYRILLIC_FIO_RE),
        ("concrete_street_addr", CONCRETE_STREET_ADDR_RE),
        ("concrete_icd10", CONCRETE_ICD10_RE),
    ):
        if rx.search(text):
            return label
    return None


@dataclass(frozen=True)
class ApprovedPromptFrame:
    """Immutable allowlisted abstract prompt frame verified safe to send outbound."""
    frame_id: str
    stratum: str
    allowed_efforts: frozenset[str]
    user_template: str
    user_sha256: str


def validate_abstract_frame_text(
    text: str,
    *,
    label: str,
    max_chars: int,
    require_slot: bool,
    forbidden_source_grams: set[str] | None = None,
) -> None:
    """Fail-closed abstractness & Zero-PII check for allowlisted outbound frames."""
    require(isinstance(text, str) and bool(text.strip()), f"{label}: empty prompt text")
    require(len(text) <= max_chars, f"{label}: length {len(text)} exceeds max {max_chars}")
    if require_slot:
        require("[X]" in text, f"{label}: abstract frame must reference [X] slot")
    if URL_OR_PATH_RE.search(text):
        raise ValueError(f"{label}: outbound URL or filesystem path forbidden")
    ident = _detect_unapproved_identifier(text)
    if ident is not None:
        raise ValueError(f"{label}: outbound Zero-PII allowlist violation ({ident})")
    if forbidden_source_grams and _has_source_copy(text, forbidden_source_grams):
        raise ValueError(f"{label}: outbound prompt overlaps forbidden source corpus text")


def build_frame_allowlist(
    specs: Iterable[dict],
    *,
    forbidden_source_grams: set[str] | None = None,
) -> dict[str, ApprovedPromptFrame]:
    """Validate and freeze an explicit approved abstract prompt-frame allowlist."""
    allowlist: dict[str, ApprovedPromptFrame] = {}
    for spec in specs:
        frame_id = spec.get("frame_id")
        stratum = spec.get("stratum")
        user_tpl = spec.get("user")
        efforts_raw = spec.get("allowed_efforts")
        if efforts_raw is None:
            efforts_raw = [spec.get("reasoning_effort")]
        efforts = frozenset(efforts_raw)
        require(isinstance(frame_id, str) and bool(frame_id.strip()), "invalid frame_id")
        require(frame_id not in allowlist, f"duplicate frame_id in allowlist: {frame_id}")
        require(stratum in APPROVED_STRATA, f"unapproved stratum in frame {frame_id}: {stratum!r}")
        require(bool(efforts) and efforts.issubset(ALLOWED_EFFORTS), f"bad allowed_efforts in {frame_id}: {efforts}")
        validate_abstract_frame_text(
            user_tpl,
            label=f"frame:{frame_id}",
            max_chars=MAX_USER_FRAME_CHARS,
            require_slot=True,
            forbidden_source_grams=forbidden_source_grams,
        )
        digest = hashlib.sha256(user_tpl.encode("utf-8")).hexdigest()
        allowlist[frame_id] = ApprovedPromptFrame(
            frame_id=frame_id,
            stratum=stratum,
            allowed_efforts=efforts,
            user_template=user_tpl,
            user_sha256=digest,
        )
    require(bool(allowlist), "approved_frames allowlist must not be empty")
    return allowlist


def verify_outbound_zero_pii(
    payload_bytes: bytes,
    *,
    forbidden_source_grams: set[str] | None = None,
    forbidden_local_values: Iterable[str] | None = None,
) -> None:
    """Enforce outbound Zero-PII, no-source-copy & no-local-value-leak boundary."""
    text = payload_bytes.decode("utf-8")
    if URL_OR_PATH_RE.search(text):
        raise ValueError("outbound Zero-PII violation: url_or_path")
    ident = _detect_unapproved_identifier(text)
    if ident is not None:
        raise ValueError(f"outbound Zero-PII violation: {ident}")
    if forbidden_source_grams and _has_source_copy(text, forbidden_source_grams):
        raise ValueError("outbound Zero-PII violation: copied_source_text")
    if forbidden_local_values:
        for val in forbidden_local_values:
            if val and len(val) >= 4 and val in text:
                raise ValueError("outbound Zero-PII violation: local_synthetic_value_leaked")


def verify_approved_outbound_frame(
    job: dict,
    system_prompt: str,
    approved_frames: Mapping[str, ApprovedPromptFrame],
    *,
    approved_system_sha256: str | None = None,
    forbidden_source_grams: set[str] | None = None,
    forbidden_local_values: Iterable[str] | None = None,
) -> ApprovedPromptFrame:
    """Fail-closed allowlist gate: only registered abstract prompt frames may cross outbound."""
    require(bool(approved_frames), "approved_frames allowlist is required")
    frame_id = job.get("frame_id")
    require(
        isinstance(frame_id, str) and frame_id in approved_frames,
        f"unapproved outbound prompt frame_id={frame_id!r}",
    )
    frame = approved_frames[frame_id]
    require(job.get("stratum") == frame.stratum, f"frame stratum mismatch for {frame_id}")
    effort = job.get("reasoning_effort")
    require(effort in frame.allowed_efforts, f"effort {effort!r} not allowlisted for frame {frame_id}")
    user_text = job.get("user")
    require(
        isinstance(user_text, str)
        and user_text == frame.user_template
        and hashlib.sha256(user_text.encode("utf-8")).hexdigest() == frame.user_sha256,
        f"outbound user text does not exactly match allowlisted frame {frame_id}",
    )
    if approved_system_sha256 is not None:
        sys_sha = hashlib.sha256(system_prompt.encode("utf-8")).hexdigest()
        require(sys_sha == approved_system_sha256, f"unapproved system prompt sha256={sys_sha}")
    validate_abstract_frame_text(
        system_prompt,
        label="system_prompt",
        max_chars=MAX_SYSTEM_PROMPT_CHARS,
        require_slot=True,
        forbidden_source_grams=forbidden_source_grams,
    )
    validate_abstract_frame_text(
        user_text,
        label=f"user:{frame_id}",
        max_chars=MAX_USER_FRAME_CHARS,
        require_slot=True,
        forbidden_source_grams=forbidden_source_grams,
    )
    if forbidden_local_values:
        for val in forbidden_local_values:
            if val and len(val) >= 4 and (val in user_text or val in system_prompt):
                raise ValueError("outbound frame contains local-only synthetic value")
    return frame


def substitute_local_slot(
    template: str,
    slot_value: str,
    *,
    expect_slot: bool = True,
    slot_token: str = "[X]",
) -> str:
    """Strictly local-only synthetic value substitution (NEVER invoked before outbound submission)."""
    require(isinstance(template, str) and bool(template.strip()), "empty template")
    require(isinstance(slot_value, str) and bool(slot_value.strip()), "empty local slot value")
    require(slot_token not in slot_value, "local slot value must not contain slot token")
    expected_count = 1 if expect_slot else 0
    actual_count = template.count(slot_token)
    require(actual_count == expected_count, f"slot_count_{actual_count}_expected_{expected_count}")
    if not expect_slot:
        return template
    esc = re.escape(slot_token)
    if re.search(rf"[А-ЯЁа-яёA-Za-z0-9]{esc}|{esc}[А-ЯЁа-яёA-Za-z0-9]", template):
        raise ValueError("glued_slot")
    rendered = template.replace(slot_token, slot_value, 1)
    require(slot_token not in rendered, "unreplaced_slot")
    return rendered


def estimate_cost_usd(usage: dict[str, int]) -> float:
    hit = int(usage.get("prompt_cache_hit_tokens", 0))
    miss = int(usage.get("prompt_cache_miss_tokens", 0))
    comp = int(usage.get("completion_tokens", 0))
    return (
        (hit / 1_000_000.0) * PRICE_HIT_PER_M
        + (miss / 1_000_000.0) * PRICE_MISS_PER_M
        + (comp / 1_000_000.0) * PRICE_COMPLETION_PER_M
    )


def make_payload(
    job: dict,
    system_prompt: str,
    count: int,
    effort: str,
    *,
    approved_frames: Mapping[str, ApprovedPromptFrame],
    approved_system_sha256: str | None = None,
    forbidden_source_grams: set[str] | None = None,
    forbidden_local_values: Iterable[str] | None = None,
) -> bytes:
    require(effort in ALLOWED_EFFORTS, f"unsupported reasoning_effort={effort!r}; use 'low' or 'high'")
    require(count in (1, 2, 3), f"unsupported pairs_per_job={count}")
    verify_approved_outbound_frame(
        job,
        system_prompt,
        approved_frames,
        approved_system_sha256=approved_system_sha256,
        forbidden_source_grams=forbidden_source_grams,
        forbidden_local_values=forbidden_local_values,
    )
    count_word = {1: "ОДНОГО объекта", 2: "ДВУХ объектов", 3: "ТРЁХ объектов"}[count]
    prompt = system_prompt.replace("{{PAIR_COUNT_PHRASE}}", count_word).strip()
    body = {
        "model": "deepseek-flash",
        "messages": [
            {"role": "system", "content": prompt},
            {"role": "user", "content": job["user"]},
        ],
        "response_format": {"type": "json_object"},
        "max_tokens": 8192,
        "thinking": {"type": "enabled"},
        "reasoning_effort": effort,
        "stream": False,
    }
    payload = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    verify_outbound_zero_pii(
        payload,
        forbidden_source_grams=forbidden_source_grams,
        forbidden_local_values=forbidden_local_values,
    )
    return payload


def publish(directory: Path, files: dict[str, bytes]) -> None:
    """Write every file cleanly with `xb` + `fsync` before atomically replacing targets."""
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        for name, data in files.items():
            with (Path(tmp) / name).open("xb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        for name in files:
            os.replace(Path(tmp) / name, directory / name)


def _strict_json_object_pairs(pairs: list[tuple[str, object]]) -> dict:
    """Strict JSON object hook rejecting duplicate JSON object keys fail-closed."""
    obj: dict = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"response_sanitizer_rejected:duplicate_json_key ({k})")
        obj[k] = v
    return obj


def _sanitize_response_text(
    text: str,
    *,
    path: str,
    forbidden_source_grams: set[str] | None = None,
) -> None:
    if RESPONSE_META_RE.search(text):
        raise ValueError(f"response_sanitizer_rejected:meta_instruction ({path})")
    if URL_OR_PATH_RE.search(text):
        raise ValueError(f"response_sanitizer_rejected:url_or_path ({path})")
    ident = _detect_unapproved_identifier(text)
    if ident is not None:
        raise ValueError(f"response_sanitizer_rejected:unapproved_identifier_{ident} ({path})")
    if forbidden_source_grams and _has_source_copy(text, forbidden_source_grams):
        raise ValueError(f"response_sanitizer_rejected:copied_source_text ({path})")


def _sanitize_json_tree(
    obj: object,
    *,
    path: str = "$",
    forbidden_source_grams: set[str] | None = None,
    check_numeric_ids: bool = True,
    skip_dict_keys: frozenset[str] = frozenset(),
) -> None:
    """Recursively sanitize ALL string values, dict keys, lists, nested dicts, and numeric IDs."""
    if isinstance(obj, str):
        _sanitize_response_text(obj, path=path, forbidden_source_grams=forbidden_source_grams)
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                if k in skip_dict_keys:
                    continue
                _sanitize_response_text(k, path=f"{path}.<key:{k}>", forbidden_source_grams=forbidden_source_grams)
            _sanitize_json_tree(
                v,
                path=f"{path}.{k}",
                forbidden_source_grams=forbidden_source_grams,
                check_numeric_ids=check_numeric_ids,
                skip_dict_keys=skip_dict_keys,
            )
        return
    if isinstance(obj, list):
        for i, item in enumerate(obj):
            _sanitize_json_tree(
                item,
                path=f"{path}[{i}]",
                forbidden_source_grams=forbidden_source_grams,
                check_numeric_ids=check_numeric_ids,
                skip_dict_keys=skip_dict_keys,
            )
        return
    if check_numeric_ids and isinstance(obj, (int, float)) and not isinstance(obj, bool):
        candidates = [str(obj)]
        if isinstance(obj, float) and math.isfinite(obj) and abs(obj) >= 1e9 and obj.is_integer():
            candidates.append(f"{obj:.0f}")
        for num_s in candidates:
            ident = _detect_unapproved_identifier(num_s)
            if ident is not None:
                raise ValueError(f"response_sanitizer_rejected:unapproved_identifier_{ident} ({path})")


def sanitize_response_content(
    content: str,
    *,
    forbidden_source_grams: set[str] | None = None,
    expected_pairs: int | None = None,
) -> dict:
    """Validate model JSON content BEFORE persistence:

    Rejects duplicate JSON object keys via strict `object_pairs_hook` AND recursively walks ALL
    string values, keys, lists, nested dicts, and numeric IDs across the ENTIRE decoded JSON
    response object (including arbitrary extra/unexpected fields!), rejecting copied source text
    (exact or 5-gram/short-seed overlap), synthetic/real-looking unapproved identifiers (phones,
    emails, SNILS, passports, birth certs, INN/OGRN/cards, FIO triples, concrete street addresses,
    raw ICD-10 codes, API keys), URLs/paths, raw reasoning, and prompt/meta-instructions BEFORE
    writing `<id>.json`!
    """
    require(isinstance(content, str) and bool(content.strip()), "response_sanitizer_rejected:empty_content")
    if RESPONSE_META_RE.search(content):
        raise ValueError("response_sanitizer_rejected:meta_instruction")
    try:
        parsed = json.loads(content, object_pairs_hook=_strict_json_object_pairs)
    except json.JSONDecodeError as exc:
        raise ValueError("response_sanitizer_rejected:invalid_json") from exc
    if not isinstance(parsed, dict) or not isinstance(parsed.get("pairs"), list):
        raise ValueError("response_sanitizer_rejected:missing_pairs_list")
    pairs = parsed["pairs"]
    if expected_pairs is not None and len(pairs) != expected_pairs:
        raise ValueError(f"response_sanitizer_rejected:bad_pair_count_{len(pairs)}")

    for idx, pair in enumerate(pairs):
        if not isinstance(pair, dict) or not all(isinstance(pair.get(k), str) for k in ("private", "public")):
            raise ValueError(f"response_sanitizer_rejected:invalid_pair_schema_{idx}")

    # Recursively sanitize EVERY key, string value, nested dict, list item & numeric ID in the decoded JSON!
    _sanitize_json_tree(
        parsed,
        path="$",
        forbidden_source_grams=forbidden_source_grams,
        check_numeric_ids=True,
    )
    return parsed


def sanitize_and_parse_response(
    data: bytes,
    digest: str,
    effort: str,
    elapsed_secs: float | None = None,
    *,
    forbidden_source_grams: set[str] | None = None,
    expected_pairs: int | None = None,
) -> dict:
    """Validate API JSON (strict no-duplicate-keys), strip `reasoning_content`, and sanitize all fields BEFORE disk persistence."""
    raw = json.loads(data, object_pairs_hook=_strict_json_object_pairs)
    choices = raw.get("choices") if isinstance(raw, dict) else None
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise ValueError("empty or invalid choices")
    if raw.get("_request_sha256", digest) != digest:
        raise ValueError("response digest mismatch")
    ch0 = choices[0]
    if not isinstance(ch0.get("finish_reason"), str):
        raise ValueError("missing finish_reason")
    msg = ch0.get("message")
    if not isinstance(msg, dict):
        raise ValueError("missing message object")

    # Extract integer reasoning length only, then PERMANENTLY strip raw `reasoning_content`!
    rc = msg.pop("reasoning_content", None)
    rc_chars = len(rc) if isinstance(rc, str) else int(raw.get("_reasoning_chars", 0))
    for extra_ch in choices[1:]:
        if isinstance(extra_ch, dict) and isinstance(extra_ch.get("message"), dict):
            extra_ch["message"].pop("reasoning_content", None)

    content = msg.get("content", "")
    # Enforce response sanitizer across the ENTIRE decoded JSON response BEFORE persisting to disk!
    if ch0["finish_reason"] == "stop":
        sanitize_response_content(
            content,
            forbidden_source_grams=forbidden_source_grams,
            expected_pairs=expected_pairs,
        )
    elif isinstance(content, str) and content:
        # Even on truncated/non-stop responses, never persist leaked secrets, identifiers, URLs, or copied text!
        _sanitize_response_text(content, path="$.choices[0].message.content", forbidden_source_grams=forbidden_source_grams)
        try:
            partial_parsed = json.loads(content, object_pairs_hook=_strict_json_object_pairs)
        except json.JSONDecodeError:
            partial_parsed = None
        if partial_parsed is not None:
            _sanitize_json_tree(
                partial_parsed,
                path="$.choices[0].message.content_json",
                forbidden_source_grams=forbidden_source_grams,
                check_numeric_ids=True,
            )
    elif content is not None and content != "":
        _sanitize_json_tree(
            content,
            path="$.choices[0].message.content",
            forbidden_source_grams=forbidden_source_grams,
            check_numeric_ids=True,
        )

    # Recursively walk ALL string values, keys, AND numeric IDs across outer API response fields
    # (excluding the verified `_request_sha256` hex digest, already-sanitized `choices[0].message.content`,
    # and a discarded integer `created` Unix timestamp which is never persisted).
    raw_envelope_check = {
        k: v for k, v in raw.items()
        if k not in ("_request_sha256", "choices")
        and not (k == "created" and isinstance(v, int) and not isinstance(v, bool))
    }
    _sanitize_json_tree(
        raw_envelope_check,
        path="$raw",
        forbidden_source_grams=forbidden_source_grams,
        check_numeric_ids=True,
    )
    for ci, ch in enumerate(choices):
        if isinstance(ch, dict):
            ch_check = dict(ch)
            if ci == 0 and isinstance(ch.get("message"), dict):
                ch_check["message"] = {mk: mv for mk, mv in ch["message"].items() if mk != "content"}
            _sanitize_json_tree(
                ch_check,
                path=f"$raw.choices[{ci}]",
                forbidden_source_grams=forbidden_source_grams,
                check_numeric_ids=True,
            )

    sanitized = {
        "id": raw.get("id", ""),
        "model": raw.get("model", ""),
        "usage": raw.get("usage", {}),
        "choices": [
            {
                "index": 0,
                "finish_reason": ch0["finish_reason"],
                "message": {
                    "role": msg.get("role", "assistant"),
                    "content": content,
                },
            }
        ],
        "_request_sha256": digest,
        "_reasoning_effort": raw.get("_reasoning_effort", effort),
        "_reasoning_chars": rc_chars,
        "_reasoning_stripped": True,
        "_response_sanitized": True,
    }
    if elapsed_secs is not None:
        sanitized["_elapsed_secs"] = round(elapsed_secs, 3)
    elif "_elapsed_secs" in raw:
        sanitized["_elapsed_secs"] = raw["_elapsed_secs"]

    # Final fail-closed sweep over EVERY persisted envelope field (incl. `usage`, `id`, `model`,
    # `_reasoning_*`, `_elapsed_secs`, and `choices[0]` metadata) with numeric ID checks enabled!
    persisted_envelope_check = {
        k: v for k, v in sanitized.items()
        if k not in ("_request_sha256", "choices")
    }
    _sanitize_json_tree(
        persisted_envelope_check,
        path="$persisted",
        forbidden_source_grams=forbidden_source_grams,
        check_numeric_ids=True,
    )
    return sanitized


@dataclass(frozen=True)
class BatchR7:
    directory: Path
    prompt: str
    id_key: str
    prefix: str
    render: Callable
    approved_frames: Mapping[str, ApprovedPromptFrame]
    approved_system_sha256: str | None = None
    forbidden_source_grams: set[str] | None = None
    forbidden_local_values: tuple[str, ...] = ()
    max_calls: int = 20
    max_spend_usd: float | None = None

    def task(self, job: dict):
        stem = self.directory / f"{job[self.id_key]:04d}"
        count = int(job["pairs_per_job"])
        effort = str(job["reasoning_effort"])
        payload = make_payload(
            job,
            self.prompt,
            count,
            effort,
            approved_frames=self.approved_frames,
            approved_system_sha256=self.approved_system_sha256,
            forbidden_source_grams=self.forbidden_source_grams,
            forbidden_local_values=self.forbidden_local_values,
        )
        return stem.with_suffix(".sent"), stem.with_suffix(".json"), payload, hashlib.sha256(payload).hexdigest()

    def submit_one(
        self,
        job: dict,
        transport: Path,
        *,
        spend_state: dict | None = None,
        spend_lock: threading.Lock | None = None,
    ) -> str:
        sent, out, payload, digest = self.task(job)
        effort = str(job["reasoning_effort"])
        count = int(job["pairs_per_job"])
        if out.exists():
            if sent.is_file() and sent.read_bytes().strip() == digest.encode("ascii"):
                return "cached"
            return "unmatched_response"
        if self.max_spend_usd is not None and spend_state is not None and spend_lock is not None:
            with spend_lock:
                if spend_state["usd"] >= self.max_spend_usd:
                    return "spend_cap_reached"
        try:
            with sent.open("xb") as f:
                f.write(digest.encode("ascii"))
                f.flush()
                os.fsync(f.fileno())
        except FileExistsError:
            return "already_marked"
        # Persist directory entry before crossing external boundary.
        fd = os.open(self.directory, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

        env = dict(os.environ)
        env.pop("BASH_ENV", None)
        t0 = time.monotonic()
        proc = subprocess.run(
            ["bash", "--noprofile", "--norc", "-c", transport.read_text(encoding="utf-8")],
            input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, check=False,
        )
        elapsed = time.monotonic() - t0
        if proc.returncode:
            return f"http_err_{proc.returncode}"
        try:
            sanitized = sanitize_and_parse_response(
                proc.stdout,
                digest,
                effort,
                elapsed_secs=elapsed,
                forbidden_source_grams=self.forbidden_source_grams,
                expected_pairs=count,
            )
        except ValueError as exc:
            msg = str(exc)
            if msg.startswith("response_sanitizer_rejected:"):
                return msg.split()[0]
            return "bad_response"
        if spend_state is not None and spend_lock is not None:
            j_cost = estimate_cost_usd(sanitized.get("usage", {}))
            with spend_lock:
                spend_state["usd"] += j_cost
        publish(self.directory, {out.name: json.dumps(sanitized, ensure_ascii=False).encode("utf-8")})
        return "ok"

    def submit(self, jobs: list[dict], transport: Path, workers: int = 6) -> Counter:
        require(len(jobs) <= self.max_calls, f"job count {len(jobs)} exceeds hard cap max_calls={self.max_calls}")
        self.directory.mkdir(parents=True, exist_ok=True)
        # Seed spend tracker with any already-persisted responses in this directory so restarts respect max_spend_usd!
        prior_usd = 0.0
        for p in self.directory.glob("[0-9]*.json"):
            try:
                obj = json.loads(p.read_text(encoding="utf-8"))
                prior_usd += estimate_cost_usd(obj.get("usage", {}))
            except (ValueError, OSError):
                pass
        spend_state = {"usd": prior_usd}
        spend_lock = threading.Lock()
        # Write request digest catalog (no secrets, no PII!)
        cat_lines = []
        for job in jobs:
            _, _, _, digest = self.task(job)
            cat_lines.append(
                f"{job[self.id_key]:04d} {digest} {job['stratum']} frame={job['frame_id']} "
                f"effort={job['reasoning_effort']} pairs={job['pairs_per_job']}"
            )
        publish(self.directory, {"catalog.txt": ("\n".join(cat_lines) + "\n").encode("utf-8")})
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return Counter(
                pool.map(
                    lambda job: self.submit_one(job, transport, spend_state=spend_state, spend_lock=spend_lock),
                    jobs,
                )
            )

    def decode(self, jobs: list[dict], counts: dict | None = None, summarize: Callable | None = None) -> dict:
        ids = {f"{job[self.id_key]:04d}" for job in jobs}
        require(bool(ids) and len(ids) == len(jobs), "empty or duplicate task IDs")
        for path in self.directory.glob("[0-9]*.json"):
            if path.stem not in ids:
                raise ValueError(f"unexpected response {path.name}")

        stats: dict = {
            "jobs": len(jobs),
            "target_pairs": sum(int(j["pairs_per_job"]) for j in jobs),
            "stop": 0,
            "accepted_pairs": 0,
            "reject_reasons": Counter(),
        }
        if counts is not None:
            stats["submit_counts"] = dict(counts)
        accepted = []
        usage = Counter()
        per_effort: dict[str, dict] = {}
        per_stratum: dict[str, dict] = {}
        job_records = []

        for job in jobs:
            sent, path, _, digest = self.task(job)
            require(sent.is_file() and sent.read_bytes().strip() == digest.encode("ascii"), f"catalog mismatch at {sent.name}")
            count = int(job["pairs_per_job"])
            effort = str(job["reasoning_effort"])
            stratum = str(job["stratum"])
            is_hard = bool(job.get("is_hard", False))
            ef_stat = per_effort.setdefault(effort, {
                "jobs": 0, "stop": 0, "target_pairs": 0, "accepted_pairs": 0,
                "reasoning_tokens": 0, "completion_tokens": 0, "prompt_tokens": 0,
                "elapsed_secs": 0.0, "cost_usd": 0.0,
            })
            st_stat = per_stratum.setdefault(stratum, {
                "is_hard": is_hard, "jobs": 0, "stop": 0, "target_pairs": 0, "accepted_pairs": 0,
                "reject_reasons": Counter(), "cost_usd": 0.0, "by_effort": {},
            })
            st_ef = st_stat["by_effort"].setdefault(effort, {"jobs": 0, "target": 0, "accepted": 0, "reasoning_tokens": 0})
            ef_stat["jobs"] += 1
            ef_stat["target_pairs"] += count
            st_stat["jobs"] += 1
            st_stat["target_pairs"] += count
            st_ef["jobs"] += 1
            st_ef["target"] += count

            if not path.is_file():
                stats["reject_reasons"]["missing_json"] += count
                st_stat["reject_reasons"]["missing_json"] += count
                continue

            raw = sanitize_and_parse_response(
                path.read_bytes(),
                digest,
                effort,
                forbidden_source_grams=self.forbidden_source_grams,
                expected_pairs=count,
            )
            # Double-check zero raw reasoning_content on disk!
            raw_text = path.read_text(encoding="utf-8")
            require('"reasoning_content"' not in raw_text, f"raw reasoning_content leaked into {path.name}!")

            tokens = raw.get("usage", {})
            job_usage = {
                "prompt_cache_hit_tokens": int(tokens.get("prompt_cache_hit_tokens", 0)),
                "prompt_cache_miss_tokens": int(tokens.get("prompt_cache_miss_tokens", 0)),
                "completion_tokens": int(tokens.get("completion_tokens", 0)),
            }
            for k, v in job_usage.items():
                usage[k] += v
            rtok = int(tokens.get("completion_tokens_details", {}).get("reasoning_tokens", 0))
            ptok = int(tokens.get("prompt_tokens", job_usage["prompt_cache_hit_tokens"] + job_usage["prompt_cache_miss_tokens"]))
            jcost = estimate_cost_usd(job_usage)
            elapsed = float(raw.get("_elapsed_secs", 0.0))

            ef_stat["reasoning_tokens"] += rtok
            ef_stat["completion_tokens"] += job_usage["completion_tokens"]
            ef_stat["prompt_tokens"] += ptok
            ef_stat["elapsed_secs"] += elapsed
            ef_stat["cost_usd"] += jcost
            st_stat["cost_usd"] += jcost
            st_ef["reasoning_tokens"] += rtok

            choice = raw["choices"][0]
            fr = choice["finish_reason"]
            job_acc = 0
            job_rej: list[str] = []
            if fr != "stop":
                code = f"finish_{fr}"
                stats["reject_reasons"][code] += count
                st_stat["reject_reasons"][code] += count
                job_rej.append(code)
            else:
                stats["stop"] += 1
                ef_stat["stop"] += 1
                st_stat["stop"] += 1
                try:
                    parsed = json.loads(choice["message"]["content"], object_pairs_hook=_strict_json_object_pairs)
                    pairs = parsed.get("pairs")
                    if not isinstance(pairs, list) or len(pairs) != count:
                        raise ValueError(f"bad_pair_count_{len(pairs) if isinstance(pairs, list) else 'none'}")
                except (ValueError, TypeError, json.JSONDecodeError) as exc:
                    code = f"json_error:{str(exc).split()[0]}"
                    stats["reject_reasons"][code] += count
                    st_stat["reject_reasons"][code] += count
                    job_rej.append(code)
                    pairs = []

                for idx, pair in enumerate(pairs):
                    if not isinstance(pair, dict) or not all(isinstance(pair.get(k), str) for k in ("private", "public")):
                        code = "invalid_pair_schema"
                        stats["reject_reasons"][code] += 1
                        st_stat["reject_reasons"][code] += 1
                        job_rej.append(code)
                        continue
                    priv, pub, reason = self.render(job, idx, pair["private"], pair["public"])
                    if reason != "ok" or priv is None or pub is None:
                        code = reason.split("(")[0]
                        stats["reject_reasons"][code] += 1
                        st_stat["reject_reasons"][code] += 1
                        job_rej.append(code)
                        continue
                    base = f"pair-r7-{self.prefix}{path.stem}-{idx}"
                    priv["id"], pub["id"] = base + "-private", base + "-public"
                    priv["stratum"], pub["stratum"] = stratum, stratum
                    priv["reasoning_effort"], pub["reasoning_effort"] = effort, effort
                    accepted.append((job, priv, pub))
                    job_acc += 1

            ef_stat["accepted_pairs"] += job_acc
            st_stat["accepted_pairs"] += job_acc
            st_ef["accepted"] += job_acc
            job_records.append({
                "job_id": job[self.id_key], "frame_id": job["frame_id"],
                "stratum": stratum, "is_hard": is_hard,
                "effort": effort, "finish_reason": fr, "target": count,
                "accepted": job_acc, "reject_codes": job_rej,
                "reasoning_tokens": rtok, "completion_tokens": job_usage["completion_tokens"],
                "elapsed_secs": round(elapsed, 2), "cost_usd": round(jcost, 6),
            })

        total_cost = estimate_cost_usd(dict(usage))
        acc_count = len(accepted)
        target_pairs = stats["target_pairs"]
        for ef_stat in per_effort.values():
            ef_stat["survival_rate"] = round(ef_stat["accepted_pairs"] / max(1, ef_stat["target_pairs"]), 4)
            ef_stat["avg_reasoning_tokens"] = round(ef_stat["reasoning_tokens"] / max(1, ef_stat["jobs"]), 1)
            ef_stat["avg_elapsed_secs"] = round(ef_stat["elapsed_secs"] / max(1, ef_stat["jobs"]), 2)
            ef_stat["cost_usd"] = round(ef_stat["cost_usd"], 6)
        for st_stat in per_stratum.values():
            st_stat["survival_rate"] = round(st_stat["accepted_pairs"] / max(1, st_stat["target_pairs"]), 4)
            st_stat["cost_usd"] = round(st_stat["cost_usd"], 6)
            st_stat["reject_reasons"] = dict(st_stat["reject_reasons"])

        stats["accepted_pairs"] = acc_count
        stats["overall_survival_rate"] = round(acc_count / max(1, target_pairs), 4)
        stats["reject_reasons"] = dict(stats["reject_reasons"])
        stats["usage"] = dict(usage)
        stats["total_cost_usd"] = round(total_cost, 6)
        stats["cost_per_accepted_pair_usd"] = round(total_cost / max(1, acc_count), 6)
        stats["by_effort"] = per_effort
        stats["by_stratum"] = per_stratum
        stats["job_records"] = job_records
        if summarize:
            stats.update(summarize(accepted, usage))

        rows = "".join(json.dumps(row, ensure_ascii=False) + "\n" for _, a, b in accepted for row in (a, b))
        report = json.dumps(stats, indent=2, ensure_ascii=False) + "\n"
        publish(self.directory, {"pairs.jsonl": rows.encode("utf-8"), "decode.json": report.encode("utf-8")})
        return stats
