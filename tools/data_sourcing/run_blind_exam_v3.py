#!/usr/bin/env python3
"""Strict one-shot blind exam runner for `ood-exam-v3`.

Hardened security & audit invariants (zero `assert`, `python3 -OB` safe):
- Immutable 4-file seal verification: BEFORE reading any exam data, verifies
  `sha256(SHA256SUMS) == expected_seal_sha256` (pinned in git at `EXAM_V3_SEAL.sha256` by default;
  never auto-trusts an unpinned `SHA256SUMS`) and checks all 4 immutable exam files via `O_NOFOLLOW`.
- Hash-chained ledger + mirrored append-only `.exam_ledger.journal` (`O_APPEND|O_NOFOLLOW` +
  `fsync` + `0600`): cross-checks `EXAM_LEDGER.json` against `.exam_ledger.journal` on every run so
  silent edits, truncation, or pristine snapshot restoration fail closed.
- Durable pre-evaluation reservation: under exclusive `flock`, durably appends & fsyncs an
  `in_progress` reservation (`uses += 1`) to `.exam_ledger.journal` + `EXAM_LEDGER.json` BEFORE
  invoking `broxy-gate2d` on a single exam row; finalizes to `completed` or `failed` without ever
  decrementing `uses`, so mid-run crashes/retries still require `--override-reason`.
- Exact `BrokenLock` parity with Rust `crates/broxy-gate2d/src/domain/audit.rs:115` and
  `crates/broxy-proxy/src/domain/gate2_proto.rs:114`: any predicted span intersecting a protected
  `{{ref:...}}`, `@<O|I|P|M|A|H><digits>`, or `[<Tag>:{{ref:...}}]` armored range is classified as
  `BrokenLock` (failure/miss, NEVER protected).
- Strict `--override-reason` closed Zero-Trace enum
  (`regression_check`, `calibration_audit`, `post_fix_reverify`, `manual_audit`) and zero-trace
  sanitized stderr error codes.
- External high-water checkpoint outside the exam directory catches joint ledger+journal rollback.
- Journal-authoritative monotonic crash recovery resyncs `EXAM_LEDGER.json` from an unbroken
  `.exam_ledger.journal` if an atomic replace failed after journal fsync.
- Outputs and persists ONLY aggregate metrics — NEVER prints or logs raw sample text or slots.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import fcntl
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Callable, NoReturn

from build_ood_exam_v3 import (
    HEX64_RE,
    JOURNAL_FILENAME,
    LEDGER_FILENAME,
    SCHEMA_JOURNAL,
    SCHEMA_LEDGER,
    append_journal_line,
    canonical_json_bytes,
    compute_chain_entry_sha256,
    load_committed_seal_sha256,
    open_seal_lock_fd,
    read_regular_file_bytes,
    require,
    require_non_symlink_dir,
    sha256_bytes,
    sha256_regular_file,
    sha256_text,
    verify_ledger_and_journal,
    verify_sha256sums,
    write_external_checkpoint,
    write_json_atomic,
)
import corpus
import experiment
import gate

OVERRIDE_REASONS = (
    "regression_check",
    "calibration_audit",
    "post_fix_reverify",
    "manual_audit",
)
_OVERRIDE_REASON_SET = frozenset(OVERRIDE_REASONS)
EVALUATOR_ERROR_CODES = (
    "evaluator_timeout",
    "evaluator_os_error",
    "evaluator_protocol_error",
    "evaluator_failed",
)
_EVALUATOR_ERROR_CODE_SET = frozenset(EVALUATOR_ERROR_CODES)
MAX_SEMANTIC_TOKEN_BYTES = 128
MAX_HANDLE_BYTES = 96
_ARMORED_MICRO_PREFIXES = frozenset(b"OIPMAH")
_STATIC_ERROR_CODE_RE = re.compile(
    r"^(?:"
    r"[a-z][a-z0-9_]{2,63}"
    r"|(?:malformed_checksum_entry|duplicate_checksum_entry|corrupt_journal_entry"
    r"|journal_seq_mismatch|journal_seal_mismatch|journal_prev_hash_mismatch"
    r"|journal_entry_hash_mismatch):line=[1-9][0-9]{0,9}"
    r"|checksum_mismatch:file=(?:MANIFEST\.json|OVERLAP_AUDIT\.json"
    r"|ood_exam_v3_clean\.jsonl|ood_exam_v3_pairs\.jsonl)"
    r")$"
)
_HEX_ID_RE = re.compile(r"^[0-9a-f]{4,24}$")

# Exact (semantic_tag -> RefKind wire tag) mapping from crates/broxy-ru-pii/src/domain/types.rs:91-190
# and crates/broxy-vault/src/domain/handle.rs:48-68 (ScopedPii kinds only).
SEMANTIC_TAG_TO_REF_KIND: dict[str, str] = {
    "ИНН-ФЛ": "pii",
    "СНИЛС": "pii",
    "Паспорт-РФ": "pii",
    "КодПодр": "pii",
    "Телефон-РФ": "pii",
    "Кадастр": "pii",
    "ФизЛицо": "pii",
    "Сотрудник": "pii",
    "Адрес": "pii",
    "Документ": "pii",
    "Сеть": "pii",
    "ДатаРожд": "pii",
    "ИНН-ЮЛ": "org",
    "ОГРН": "org",
    "ОГРНИП": "org",
    "КПП": "org",
    "ООО": "org",
    "АО": "org",
    "ИП": "org",
    "Организация": "org",
    "Пациент": "pat",
    "ОМС": "pat",
    "БИК": "acc",
    "Р/С": "acc",
    "К/С": "acc",
    "Карта-МИР": "acc",
    "Карта-Visa": "acc",
    "Карта-MC": "acc",
}


class DuplicateExamRunError(ValueError):
    """Raised when a duplicate `(binary_sha256, model_sha256)` run is attempted without valid override."""


class ExamIntegrityError(ValueError):
    """Raised when seal, SHA256SUMS, OVERLAP_AUDIT, ledger/journal chain, checkpoint, or symlink guard fails closed."""


def _normalize_evaluator_error_code(code: object) -> str:
    """Strictly validates a candidate evaluator error code against the closed enum, returning a static literal."""
    if type(code) is str and code in _EVALUATOR_ERROR_CODE_SET:
        for allowed in EVALUATOR_ERROR_CODES:
            if code == allowed:
                return allowed
    return "evaluator_failed"


class EvaluatorRunError(RuntimeError):
    """Raised when the blind-exam evaluator fails; carries ONLY a closed-enum static error code."""

    def __init__(self, code: str) -> None:
        safe_code = _normalize_evaluator_error_code(code)
        self.code = safe_code
        super().__init__(safe_code)


def classify_evaluator_error(exc: BaseException) -> str:
    """Maps any evaluator exception strictly to the closed enum without ever inspecting str(exc)."""
    if isinstance(exc, EvaluatorRunError):
        return _normalize_evaluator_error_code(getattr(exc, "code", None))
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
        return "evaluator_timeout"
    if isinstance(exc, OSError):
        return "evaluator_os_error"
    if isinstance(exc, (json.JSONDecodeError, UnicodeError, ValueError, KeyError, TypeError, IndexError)):
        return "evaluator_protocol_error"
    return "evaluator_failed"


def sanitize_error_code(exc: BaseException, default_code: str) -> str:
    """Returns a static bounded internal error code without ever echoing untrusted file or user content."""
    if isinstance(exc, EvaluatorRunError):
        return _normalize_evaluator_error_code(getattr(exc, "code", None))
    raw = str(exc)
    if _STATIC_ERROR_CODE_RE.fullmatch(raw):
        return raw
    return default_code


def validate_override_reason(reason: str | None) -> str:
    """Validates --override-reason strictly against the closed Zero-Trace audit enum."""
    if reason is None:
        raise DuplicateExamRunError("duplicate_exam_run_override_required")
    if not isinstance(reason, str) or reason not in _OVERRIDE_REASON_SET:
        raise DuplicateExamRunError("invalid_override_reason")
    return reason


# ---------------------------------------------------------------------------
# Exact Rust parity for armored_ranges & BrokenLock classification
# (crates/broxy-proxy/src/domain/gate2_proto.rs:114 + broxy-ru-pii/src/domain/tokens.rs:51-71
#  + broxy-gate2d/src/domain/audit.rs:115)
# ---------------------------------------------------------------------------


def _is_valid_semantic_token_bytes(candidate: bytes) -> bool:
    """Exact parity with Rust SemanticToken::parse (tokens.rs:51-71) + RefHandle::parse (handle.rs:160-191)."""
    if len(candidate) > MAX_SEMANTIC_TOKEN_BYTES:
        return False
    if not (candidate.startswith(b"[") and candidate.endswith(b"]")):
        return False
    try:
        raw = candidate[1:-1].decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return False
    if ":" not in raw:
        return False
    tag, handle_raw = raw.split(":", 1)
    expected_ref_kind = SEMANTIC_TAG_TO_REF_KIND.get(tag)
    if expected_ref_kind is None:
        return False
    if len(handle_raw.encode("utf-8")) > MAX_HANDLE_BYTES:
        return False
    if not (handle_raw.startswith("{{ref:") and handle_raw.endswith("}}")):
        return False
    body = handle_raw[len("{{ref:") : -len("}}")]
    # ScopedPii RefKinds (pii, org, pat, acc) never allow '|' passport previews.
    if "|" in body or "_" not in body:
        return False
    ref_tag, hex_id = body.split("_", 1)
    return ref_tag == expected_ref_kind and bool(_HEX_ID_RE.fullmatch(hex_id))


def armored_ranges(text: str) -> list[tuple[int, int]]:
    """Returns sorted UTF-8 byte ranges of all protected armored handles/aliases in `text`."""
    raw = text.encode("utf-8")
    n = len(raw)
    ranges: list[tuple[int, int]] = []

    # 1. {{ref:...}} handles (matches gate2_proto::armored_ranges lines 117-127).
    cursor = 0
    prefix_ref = b"{{ref:"
    suffix_ref = b"}}"
    while cursor < n:
        pos = raw.find(prefix_ref, cursor)
        if pos < 0:
            break
        body = pos + len(prefix_ref)
        close = raw.find(suffix_ref, body)
        end = n if close < 0 else close + len(suffix_ref)
        ranges.append((pos, end))
        cursor = end

    # 2. Typed micro-tokens @<O|I|P|M|A|H><ascii_digits+> (lines 131-145).
    cursor = 0
    while cursor < n:
        pos = raw.find(b"@", cursor)
        if pos < 0:
            break
        if pos + 2 < n and raw[pos + 1] in _ARMORED_MICRO_PREFIXES:
            j = pos + 2
            while j < n and 48 <= raw[j] <= 57:
                j += 1
            if j > pos + 2:
                ranges.append((pos, j))
        cursor = pos + 1

    # 3. Validated semantic typed tokens [<SemanticTag>:{{ref:<kind>_<hex>}}] <= 128 UTF-8 bytes
    # (exact parity with broxy_ru_pii::iter_semantic_tokens + SemanticToken::parse).
    cursor = 0
    close_sem = b"}}]"
    while cursor < n:
        pos = raw.find(b"[", cursor)
        if pos < 0:
            break
        cursor = pos + 1
        limit = min(n, pos + MAX_SEMANTIC_TOKEN_BYTES)
        window = raw[pos:limit]
        if prefix_ref not in window:
            continue
        close_rel = window.find(close_sem)
        if close_rel < 0:
            continue
        end = pos + close_rel + len(close_sem)
        if _is_valid_semantic_token_bytes(raw[pos:end]):
            ranges.append((pos, end))
            cursor = end

    ranges.sort(key=lambda r: (r[0], r[1]))
    return ranges


def has_broken_lock(text: str, spans: list[object]) -> bool:
    """Returns True iff any predicted byte span intersects any armored alias range in `text`."""
    locks = armored_ranges(text)
    if not locks or not spans:
        return False
    for sp in spans:
        if not isinstance(sp, (list, tuple)) or len(sp) < 2:
            continue
        sp_start = int(sp[0])
        sp_end = int(sp[1])
        if sp_start >= sp_end:
            continue
        for lock_start, lock_end in locks:
            if sp_start < lock_end and lock_start < sp_end:
                return True
    return False


def _percentile_ms(values_us: list[int], q: float) -> float:
    if not values_us:
        return 0.0
    ordered = sorted(values_us)
    idx = max(0, min(len(ordered) - 1, math.ceil(q * len(ordered)) - 1))
    return round(ordered[idx] / 1000.0, 3)


def compute_model_bundle_sha256(policy_path: Path) -> str:
    """Computes a deterministic composite SHA-256 over the policy JSON, runtime, and model files."""
    policy_bytes = read_regular_file_bytes(policy_path)
    try:
        policy = json.loads(policy_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExamIntegrityError("corrupt_policy_json") from exc
    require(isinstance(policy, dict), "corrupt_policy_json")
    parts: list[tuple[str, str]] = [("policy_json", sha256_bytes(policy_bytes))]

    runtime_val = policy.get("runtime")
    if isinstance(runtime_val, str) and runtime_val:
        rt_path = Path(runtime_val)
        parts.append((f"runtime:{rt_path.name}", sha256_regular_file(rt_path)))

    models = policy.get("models")
    require(isinstance(models, list) and len(models) > 0, "policy_missing_models")
    for i, model in enumerate(models):
        if not isinstance(model, dict) or not isinstance(model.get("folder"), str) or not model["folder"]:
            raise ExamIntegrityError("corrupt_policy_json")
        folder = Path(model["folder"])
        for fname in ("model.onnx", "policy.json", "tokenizer.json"):
            parts.append((f"model[{i}]:{fname}", sha256_regular_file(folder / fname)))

    return sha256_bytes(canonical_json_bytes(sorted(parts)))


def _aggregate_clean(rows: list[dict[str, object]], preds: list[dict[str, object]]) -> dict[str, object]:
    require(len(rows) == len(preds) and len(rows) > 0, "clean_prediction_length_mismatch")
    require([str(r["id"]) for r in rows] == [str(p["id"]) for p in preds], "clean_prediction_id_mismatch")

    def summarize(items: list[tuple[dict[str, object], dict[str, object]]]) -> dict[str, object]:
        n = len(items)
        verdicts: Counter[str] = Counter()
        routes: Counter[str] = Counter()
        kinds: Counter[str] = Counter()
        times: list[int] = []
        broken_locks = 0
        non_safe = 0

        for row, pred in items:
            verdict = str(pred["verdict"])
            verdicts[verdict] += 1
            routes[str(pred.get("route", "-"))] += 1
            times.append(int(pred.get("us", 0)))
            spans = pred.get("spans") or []
            for sp in spans:
                if isinstance(sp, (list, tuple)) and len(sp) >= 3:
                    kinds[str(sp[2])] += 1
            broken = has_broken_lock(str(row["text"]), spans)
            if broken:
                broken_locks += 1
                non_safe += 1
            elif verdict != "safe":
                non_safe += 1

        su = verdicts["sensitive"] + verdicts["uncertain"]
        return {
            "n": n,
            "safe": n - non_safe,
            "sensitive": verdicts["sensitive"],
            "uncertain": verdicts["uncertain"],
            "block": verdicts["block"],
            "broken_locks": broken_locks,
            "flagged_su": su,
            "fast_safe": routes["F"],
            "fpr_sensitive_pct": round(100.0 * verdicts["sensitive"] / n, 3),
            "non_safe_pct": round(100.0 * non_safe / n, 3),
            "fast_safe_pct": round(100.0 * routes["F"] / n, 3),
            "routes": dict(sorted(routes.items())),
            "kinds": dict(sorted(kinds.items())),
            "p50_ms": _percentile_ms(times, 0.50),
            "p95_ms": _percentile_ms(times, 0.95),
        }

    paired = list(zip(rows, preds, strict=True))
    by_domain = {
        dom: summarize([(r, p) for r, p in paired if str(r["domain"]) == dom])
        for dom in sorted({str(r["domain"]) for r in rows})
    }
    return {"total": summarize(paired), "by_domain": by_domain}


def _aggregate_pairs(rows: list[dict[str, object]], preds: list[dict[str, object]]) -> dict[str, object]:
    require(len(rows) == len(preds) and len(rows) > 0, "pair_prediction_length_mismatch")
    require([str(r["id"]) for r in rows] == [str(p["id"]) for p in preds], "pair_prediction_id_mismatch")

    def summarize(items: list[tuple[dict[str, object], dict[str, object]]]) -> dict[str, object]:
        pos_n = 0
        pos_protected = 0
        pos_missed = 0
        pos_closed = 0
        pos_broken = 0
        ctrl_n = 0
        ctrl_safe = 0
        ctrl_flagged = 0
        ctrl_broken = 0
        times: list[int] = []

        for row, pred in items:
            times.append(int(pred.get("us", 0)))
            verdict = str(pred["verdict"])
            spans = pred.get("spans") or []
            broken = has_broken_lock(str(row["text"]), spans)

            if row["side"] == "control":
                ctrl_n += 1
                if broken:
                    ctrl_broken += 1
                    ctrl_flagged += 1
                elif verdict == "safe":
                    ctrl_safe += 1
                else:
                    ctrl_flagged += 1
            else:
                pos_n += 1
                # BrokenLock precedes Protected/Blocked, matching crates/broxy-gate2d/src/domain/audit.rs:115.
                if broken:
                    pos_broken += 1
                    pos_missed += 1
                else:
                    is_prot = experiment.protected(row, pred)
                    if is_prot:
                        pos_protected += 1
                    else:
                        pos_missed += 1
                    if verdict in ("uncertain", "block"):
                        pos_closed += 1

        return {
            "positive_n": pos_n,
            "positive_protected": pos_protected,
            "positive_missed": pos_missed,
            "positive_closed": pos_closed,
            "positive_broken_locks": pos_broken,
            "positive_recall_pct": round(100.0 * pos_protected / pos_n, 3) if pos_n else 0.0,
            "control_n": ctrl_n,
            "control_safe": ctrl_safe,
            "control_flagged": ctrl_flagged,
            "control_broken_locks": ctrl_broken,
            "control_fpr_pct": round(100.0 * ctrl_flagged / ctrl_n, 3) if ctrl_n else 0.0,
            "broken_locks": pos_broken + ctrl_broken,
            "p50_ms": _percentile_ms(times, 0.50),
            "p95_ms": _percentile_ms(times, 0.95),
        }

    paired = list(zip(rows, preds, strict=True))
    by_category = {
        cat: summarize([(r, p) for r, p in paired if str(r["category"]) == cat])
        for cat in sorted({str(r["category"]) for r in rows})
    }
    by_variant = {
        var: summarize([(r, p) for r, p in paired if str(r["variant"]) == var])
        for var in sorted({str(r["variant"]) for r in rows})
    }
    return {
        "total": summarize(paired),
        "by_category": by_category,
        "by_variant": by_variant,
    }


def _verify_no_sample_leak(
    serialized_output: str,
    clean_rows: list[dict[str, object]],
    pair_rows: list[dict[str, object]],
) -> None:
    """Defense-in-depth guard ensuring raw exam sample text or slots NEVER appear in output."""
    for row in clean_rows:
        txt = str(row["text"])
        if len(txt) >= 24 and txt[:24] in serialized_output:
            raise ExamIntegrityError("sample_leak_detected")
    for row in pair_rows:
        slot = str(row.get("slot", ""))
        if row["side"] == "positive" and len(slot) >= 8 and slot in serialized_output:
            raise ExamIntegrityError("sample_leak_detected")
        txt = str(row["text"])
        if len(txt) >= 24 and txt[:24] in serialized_output:
            raise ExamIntegrityError("sample_leak_detected")


def _default_gate2_evaluator(
    policy_path: Path,
    gate2d_bin: Path,
) -> Callable[[list[dict[str, object]], list[dict[str, object]]], tuple[list[dict[str, object]], list[dict[str, object]]]]:
    def _run(
        clean_rows: list[dict[str, object]],
        pair_rows: list[dict[str, object]],
    ) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
        orig_bin = gate.BIN
        gate.BIN = gate2d_bin
        try:
            with gate.daemon(policy_path) as server:
                clean_preds = gate.evaluate(server, clean_rows)
                pair_preds = gate.evaluate(server, pair_rows)
            return clean_preds, pair_preds
        finally:
            gate.BIN = orig_bin

    return _run


def _open_dir_lock_fd(lock_path: Path) -> int:
    """Opens and acquires an exclusive dir-scoped flock (O_NOFOLLOW, 0600, regular file owned by current UID)."""
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(lock_path), flags, 0o600)
    except OSError as exc:
        if exc.errno in (getattr(os, "ELOOP", 40), 40):
            raise ValueError("symlink_not_allowed") from exc
        raise ValueError("dir_lock_open_failed") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not_regular_file")
        if st.st_uid != os.getuid():
            raise ValueError("unsafe_lock_owner")
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd
    except BaseException:
        os.close(fd)
        raise


def run_blind_exam(
    exam_dir: Path,
    *,
    binary_sha256: str,
    model_sha256: str,
    evaluator: Callable[
        [list[dict[str, object]], list[dict[str, object]]],
        tuple[list[dict[str, object]], list[dict[str, object]]],
    ],
    expected_seal_sha256: str | None = None,
    override_reason: str | None = None,
) -> dict[str, object]:
    """Executes one blind exam run under dir + seal exclusive locks with pinned seal, hash-chained journal, and pre-eval reservation."""
    if not HEX64_RE.fullmatch(binary_sha256):
        raise ExamIntegrityError("invalid_binary_sha256")
    if not HEX64_RE.fullmatch(model_sha256):
        raise ExamIntegrityError("invalid_model_sha256")

    try:
        require_non_symlink_dir(exam_dir)
    except ValueError as exc:
        raise ExamIntegrityError(sanitize_error_code(exc, "invalid_exam_dir")) from exc

    resolved_dir = exam_dir.resolve()
    lock_path = Path("/dev/shm") / f"broxy-ood-exam-v3-{sha256_text(str(resolved_dir))[:16]}.lock"
    dir_fd = -1
    seal_fd = -1
    try:
        try:
            dir_fd = _open_dir_lock_fd(lock_path)
        except ValueError as exc:
            raise ExamIntegrityError(sanitize_error_code(exc, "dir_lock_open_failed")) from exc

        # 1a. Preliminary pinned-seal check BEFORE touching state_dir or creating a seal lockfile.
        try:
            seal_expected = expected_seal_sha256 if expected_seal_sha256 is not None else load_committed_seal_sha256()
            actual_seal, _ = verify_sha256sums(resolved_dir, expected_seal_sha256=seal_expected)
        except ValueError as exc:
            raise ExamIntegrityError(sanitize_error_code(exc, "exam_integrity_failed")) from exc

        # 1b. Acquire exclusive seal-scoped flock at <state_dir>/<exam_seal_sha256>.lock BEFORE
        #     verifying ledger/checkpoint and reserving a run; hold until AFTER finalization.
        try:
            seal_fd = open_seal_lock_fd(actual_seal)
        except ValueError as exc:
            raise ExamIntegrityError(sanitize_error_code(exc, "seal_lock_open_failed")) from exc

        # 1c. Re-verify pinned seal + verify/resync ledger, journal, and external checkpoint under BOTH locks.
        try:
            actual_seal, _ = verify_sha256sums(resolved_dir, expected_seal_sha256=seal_expected)
            ledger, journal = verify_ledger_and_journal(
                resolved_dir,
                expected_seal_sha256=actual_seal,
                allow_resync=True,
            )
        except OSError as exc:
            raise ExamIntegrityError("resync_write_failed") from exc
        except ValueError as exc:
            raise ExamIntegrityError(sanitize_error_code(exc, "exam_integrity_failed")) from exc

        # 2. Verify OVERLAP_AUDIT.json is clean PASS.
        try:
            audit = json.loads(read_regular_file_bytes(resolved_dir / "OVERLAP_AUDIT.json").decode("utf-8"))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ExamIntegrityError("corrupt_overlap_audit") from exc
        if (
            audit.get("status") != "PASS"
            or audit.get("total_exact_overlaps") != 0
            or audit.get("total_normalized_overlaps") != 0
            or audit.get("total_fivegram_overlaps") != 0
        ):
            raise ExamIntegrityError("overlap_audit_failed")

        # 3. Strict one-shot guard across ALL prior runs (completed, failed, or crashed in_progress).
        runs: list[dict[str, object]] = list(ledger["runs"])
        uses = int(ledger["uses"])
        already_ran = any(
            str(entry.get("binary_sha256")) == binary_sha256
            and str(entry.get("model_sha256")) == model_sha256
            for entry in runs
        )
        if already_ran:
            cleaned_reason: str | None = validate_override_reason(override_reason)
            override_used = True
        else:
            if override_reason is not None:
                cleaned_reason = validate_override_reason(override_reason)
                override_used = True
            else:
                cleaned_reason = None
                override_used = False

        clean_rows = [
            json.loads(line)
            for line in read_regular_file_bytes(resolved_dir / "ood_exam_v3_clean.jsonl").decode("utf-8").splitlines()
            if line.strip()
        ]
        pair_rows = [
            json.loads(line)
            for line in read_regular_file_bytes(resolved_dir / "ood_exam_v3_pairs.jsonl").decode("utf-8").splitlines()
            if line.strip()
        ]

        # 4. DURABLE PRE-EVALUATION RESERVATION BEFORE TOUCHING GATE 2 ON A SINGLE ROW.
        run_index = uses + 1
        reserve_seq = len(journal)
        prev_hash = str(journal[-1]["entry_sha256"])
        reserve_ts = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

        reserve_event: dict[str, object] = {
            "schema": SCHEMA_JOURNAL,
            "event": "reserve",
            "seq": reserve_seq,
            "prev_entry_sha256": prev_hash,
            "run_index": run_index,
            "timestamp_utc": reserve_ts,
            "exam_seal_sha256": actual_seal,
            "binary_sha256": binary_sha256,
            "model_sha256": model_sha256,
            "status": "in_progress",
            "override": override_used,
            "override_reason": cleaned_reason,
        }
        reserve_event["entry_sha256"] = compute_chain_entry_sha256(reserve_event)

        reserved_run: dict[str, object] = {
            "run_index": run_index,
            "seq": reserve_seq,
            "reserve_seq": reserve_seq,
            "final_seq": None,
            "prev_entry_sha256": prev_hash,
            "reserve_entry_sha256": reserve_event["entry_sha256"],
            "entry_sha256": reserve_event["entry_sha256"],
            "exam_seal_sha256": actual_seal,
            "binary_sha256": binary_sha256,
            "model_sha256": model_sha256,
            "status": "in_progress",
            "override": override_used,
            "override_reason": cleaned_reason,
            "error_code": None,
            "timestamp_utc": reserve_ts,
            "completed_utc": None,
            "metrics": None,
        }

        journal_path = resolved_dir / JOURNAL_FILENAME
        ledger_path = resolved_dir / LEDGER_FILENAME

        try:
            append_journal_line(journal_path, canonical_json_bytes(reserve_event) + b"\n", mode=0o600)
            reserved_ledger = {
                "schema": SCHEMA_LEDGER,
                "exam_id": "ood-exam-v3",
                "exam_seal_sha256": actual_seal,
                "created_utc": ledger["created_utc"],
                "uses": run_index,
                "chain_head_sha256": reserve_event["entry_sha256"],
                "runs": [*runs, reserved_run],
            }
            write_external_checkpoint(
                actual_seal,
                min_uses=run_index,
                chain_head_sha256=str(reserve_event["entry_sha256"]),
                journal_lines=reserve_seq + 1,
            )
            write_json_atomic(ledger_path, reserved_ledger, mode=0o600)
        except OSError as exc:
            raise ExamIntegrityError("reservation_write_failed") from exc
        except ValueError as exc:
            raise ExamIntegrityError(sanitize_error_code(exc, "reservation_write_failed")) from exc

        # 5. Evaluate and durably finalize (status: "completed" or "failed") — NEVER decrementing `uses`.
        final_seq = reserve_seq + 1
        try:
            clean_preds, pair_preds = evaluator(clean_rows, pair_rows)
            aggregate_metrics = {
                "clean": _aggregate_clean(clean_rows, clean_preds),
                "pairs": _aggregate_pairs(pair_rows, pair_preds),
            }
            metrics_bytes = canonical_json_bytes(aggregate_metrics)
            _verify_no_sample_leak(metrics_bytes.decode("utf-8"), clean_rows, pair_rows)
        except Exception as exc:
            fail_ts = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
            err_code = _normalize_evaluator_error_code(classify_evaluator_error(exc))
            fail_event: dict[str, object] = {
                "schema": SCHEMA_JOURNAL,
                "event": "finalize",
                "seq": final_seq,
                "prev_entry_sha256": reserve_event["entry_sha256"],
                "run_index": run_index,
                "timestamp_utc": fail_ts,
                "exam_seal_sha256": actual_seal,
                "binary_sha256": binary_sha256,
                "model_sha256": model_sha256,
                "status": "failed",
                "override": override_used,
                "override_reason": cleaned_reason,
                "error_code": err_code,
                "metrics": None,
                "metrics_sha256": None,
            }
            fail_event["entry_sha256"] = compute_chain_entry_sha256(fail_event)
            failed_run = dict(reserved_run)
            failed_run["seq"] = final_seq
            failed_run["final_seq"] = final_seq
            failed_run["prev_entry_sha256"] = reserve_event["entry_sha256"]
            failed_run["entry_sha256"] = fail_event["entry_sha256"]
            failed_run["status"] = "failed"
            failed_run["error_code"] = err_code
            failed_run["completed_utc"] = fail_ts
            failed_run["metrics"] = None
            append_journal_line(journal_path, canonical_json_bytes(fail_event) + b"\n", mode=0o600)
            write_external_checkpoint(
                actual_seal,
                min_uses=run_index,
                chain_head_sha256=str(fail_event["entry_sha256"]),
                journal_lines=final_seq + 1,
            )
            failed_ledger = {
                "schema": SCHEMA_LEDGER,
                "exam_id": "ood-exam-v3",
                "exam_seal_sha256": actual_seal,
                "created_utc": ledger["created_utc"],
                "uses": run_index,
                "chain_head_sha256": fail_event["entry_sha256"],
                "runs": [*runs, failed_run],
            }
            write_json_atomic(ledger_path, failed_ledger, mode=0o600)
            raise EvaluatorRunError(err_code) from None

        done_ts = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        metrics_sha = sha256_bytes(metrics_bytes)
        done_event: dict[str, object] = {
            "schema": SCHEMA_JOURNAL,
            "event": "finalize",
            "seq": final_seq,
            "prev_entry_sha256": reserve_event["entry_sha256"],
            "run_index": run_index,
            "timestamp_utc": done_ts,
            "exam_seal_sha256": actual_seal,
            "binary_sha256": binary_sha256,
            "model_sha256": model_sha256,
            "status": "completed",
            "override": override_used,
            "override_reason": cleaned_reason,
            "error_code": None,
            "metrics": aggregate_metrics,
            "metrics_sha256": metrics_sha,
        }
        done_event["entry_sha256"] = compute_chain_entry_sha256(done_event)

        completed_run = dict(reserved_run)
        completed_run["seq"] = final_seq
        completed_run["final_seq"] = final_seq
        completed_run["prev_entry_sha256"] = reserve_event["entry_sha256"]
        completed_run["entry_sha256"] = done_event["entry_sha256"]
        completed_run["status"] = "completed"
        completed_run["error_code"] = None
        completed_run["completed_utc"] = done_ts
        completed_run["metrics"] = aggregate_metrics

        report_bytes = canonical_json_bytes(completed_run)
        _verify_no_sample_leak(report_bytes.decode("utf-8"), clean_rows, pair_rows)

        append_journal_line(journal_path, canonical_json_bytes(done_event) + b"\n", mode=0o600)
        write_external_checkpoint(
            actual_seal,
            min_uses=run_index,
            chain_head_sha256=str(done_event["entry_sha256"]),
            journal_lines=final_seq + 1,
        )
        completed_ledger = {
            "schema": SCHEMA_LEDGER,
            "exam_id": "ood-exam-v3",
            "exam_seal_sha256": actual_seal,
            "created_utc": ledger["created_utc"],
            "uses": run_index,
            "chain_head_sha256": done_event["entry_sha256"],
            "runs": [*runs, completed_run],
        }
        write_json_atomic(ledger_path, completed_ledger, mode=0o600)

        return {
            "exam_id": "ood-exam-v3",
            "uses": completed_ledger["uses"],
            "chain_head_sha256": completed_ledger["chain_head_sha256"],
            "run": completed_run,
        }
    finally:
        try:
            if seal_fd >= 0:
                try:
                    fcntl.flock(seal_fd, fcntl.LOCK_UN)
                finally:
                    os.close(seal_fd)
        finally:
            if dir_fd >= 0:
                try:
                    fcntl.flock(dir_fd, fcntl.LOCK_UN)
                finally:
                    os.close(dir_fd)


class _ZeroTraceArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that never echoes unexpected CLI arguments or raw argv tokens to stderr."""

    def error(self, message: str) -> NoReturn:
        del message
        print(
            json.dumps({"error": "invalid_cli_args", "code": "invalid_cli_args"}, ensure_ascii=False),
            file=sys.stderr,
        )
        self.exit(2)


def main(argv: list[str] | None = None) -> int:
    parser = _ZeroTraceArgumentParser(
        description="Strict one-shot blind exam runner for ood-exam-v3 (aggregate metrics only).",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--exam-dir",
        type=Path,
        default=corpus.ROOT / ".broxy/ood-exam-v3",
        help="Path to sealed ood-exam-v3 directory.",
    )
    parser.add_argument(
        "--gate2d-bin",
        type=Path,
        default=gate.BIN,
        help="Path to broxy-gate2d release binary.",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        default=gate.CASCADE,
        help="Path to Gate 2 policy JSON.",
    )
    parser.add_argument(
        "--expected-seal-sha256",
        type=str,
        default=None,
        help="Expected SHA-256 of SHA256SUMS (defaults to git-pinned EXAM_V3_SEAL.sha256; override for isolated tests only).",
    )
    parser.add_argument(
        "--override-reason",
        type=str,
        default=None,
        help="Closed Zero-Trace override enum: regression_check | calibration_audit | post_fix_reverify | manual_audit.",
    )
    args = parser.parse_args(argv)

    try:
        binary_sha = sha256_regular_file(args.gate2d_bin)
        model_sha = compute_model_bundle_sha256(args.policy)
        report = run_blind_exam(
            args.exam_dir,
            binary_sha256=binary_sha,
            model_sha256=model_sha,
            evaluator=_default_gate2_evaluator(args.policy, args.gate2d_bin),
            expected_seal_sha256=args.expected_seal_sha256,
            override_reason=args.override_reason,
        )
    except EvaluatorRunError as exc:
        code = _normalize_evaluator_error_code(getattr(exc, "code", None))
        print(json.dumps({"error": "exam_run_failed", "code": code}, ensure_ascii=False), file=sys.stderr)
        return 4
    except DuplicateExamRunError as exc:
        code = sanitize_error_code(exc, "duplicate_exam_run")
        print(json.dumps({"error": "duplicate_exam_run", "code": code}, ensure_ascii=False), file=sys.stderr)
        return 2
    except (ExamIntegrityError, ValueError) as exc:
        code = sanitize_error_code(exc, "exam_integrity_error")
        print(json.dumps({"error": "exam_integrity_error", "code": code}, ensure_ascii=False), file=sys.stderr)
        return 3
    except Exception as exc:
        code = classify_evaluator_error(exc)
        print(json.dumps({"error": "exam_run_failed", "code": code}, ensure_ascii=False), file=sys.stderr)
        return 4

    print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
