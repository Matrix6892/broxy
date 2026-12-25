#!/usr/bin/env python3
"""Strict one-shot blind exam runner for `ood-exam-v3`.

Invariants (zero `assert`, `python3 -OB` safe):
- Enforces `SHA256SUMS` integrity before any evaluation (fail-closed on tampered files,
  symlinks, missing files, or corrupt `OVERLAP_AUDIT.json`).
- Enforces `EXAM_LEDGER.json` under an exclusive lock in `/dev/shm` (never writes extra files
  into the sealed exam directory): refuses a second run for the same
  `(binary_sha256, model_sha256)` unless a non-empty `--override-reason` (>= 8 chars) is
  explicitly provided and permanently logged in `EXAM_LEDGER.json`.
- Outputs and persists ONLY aggregate metrics (counts, rates, percentiles). NEVER prints,
  logs, or persists any raw sample text, sample IDs, or PII slot substrings.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import fcntl
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import sys
from typing import Callable

from build_ood_exam_v3 import (
    SCHEMA_LEDGER,
    require,
    sha256_file,
    sha256_text,
    verify_sha256sums,
    write_json_atomic,
)
import corpus
import experiment
import gate


class DuplicateExamRunError(ValueError):
    """Raised when a duplicate `(binary_sha256, model_sha256)` run is attempted without override."""


class ExamIntegrityError(ValueError):
    """Raised when SHA256SUMS, OVERLAP_AUDIT, or EXAM_LEDGER fails closed."""


def _percentile_ms(values_us: list[int], q: float) -> float:
    if not values_us:
        return 0.0
    ordered = sorted(values_us)
    idx = max(0, min(len(ordered) - 1, math.ceil(q * len(ordered)) - 1))
    return round(ordered[idx] / 1000.0, 3)


def compute_model_bundle_sha256(policy_path: Path) -> str:
    """Computes a deterministic composite SHA-256 over the policy JSON, runtime, and model files."""
    require(policy_path.is_file() and not policy_path.is_symlink(), f"missing policy: {policy_path}")
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    parts: list[tuple[str, str]] = [("policy_json", sha256_file(policy_path))]

    runtime_val = policy.get("runtime")
    if isinstance(runtime_val, str) and runtime_val:
        rt_path = Path(runtime_val)
        require(rt_path.is_file(), f"missing runtime library: {rt_path}")
        parts.append((f"runtime:{rt_path.name}", sha256_file(rt_path)))

    models = policy.get("models")
    require(isinstance(models, list) and len(models) > 0, "policy contains no models")
    for i, model in enumerate(models):
        folder = Path(str(model["folder"]))
        for fname in ("model.onnx", "policy.json", "tokenizer.json"):
            fpath = folder / fname
            require(fpath.is_file(), f"missing model artifact: {fpath}")
            parts.append((f"model[{i}]:{fname}", sha256_file(fpath)))

    canonical = json.dumps(sorted(parts), ensure_ascii=False, separators=(",", ":"))
    return sha256_text(canonical)


def _aggregate_clean(rows: list[dict[str, object]], preds: list[dict[str, object]]) -> dict[str, object]:
    require(len(rows) == len(preds) and len(rows) > 0, "clean prediction length mismatch")
    require([str(r["id"]) for r in rows] == [str(p["id"]) for p in preds], "clean prediction ID misalignment")

    def summarize(group_preds: list[dict[str, object]]) -> dict[str, object]:
        n = len(group_preds)
        verdicts = Counter(str(p["verdict"]) for p in group_preds)
        routes = Counter(str(p.get("route", "-")) for p in group_preds)
        kinds = Counter(
            str(sp[2])
            for p in group_preds
            for sp in (p.get("spans") or [])
            if isinstance(sp, (list, tuple)) and len(sp) >= 3
        )
        times = [int(p.get("us", 0)) for p in group_preds]
        su = verdicts["sensitive"] + verdicts["uncertain"]
        non_safe = n - verdicts["safe"]
        return {
            "n": n,
            "safe": verdicts["safe"],
            "sensitive": verdicts["sensitive"],
            "uncertain": verdicts["uncertain"],
            "block": verdicts["block"],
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

    by_domain: dict[str, object] = {}
    for dom in sorted({str(r["domain"]) for r in rows}):
        subset = [p for r, p in zip(rows, preds, strict=True) if str(r["domain"]) == dom]
        by_domain[dom] = summarize(subset)

    return {"total": summarize(preds), "by_domain": by_domain}


def _aggregate_pairs(rows: list[dict[str, object]], preds: list[dict[str, object]]) -> dict[str, object]:
    require(len(rows) == len(preds) and len(rows) > 0, "pair prediction length mismatch")
    require([str(r["id"]) for r in rows] == [str(p["id"]) for p in preds], "pair prediction ID misalignment")

    def summarize(items: list[tuple[dict[str, object], dict[str, object]]]) -> dict[str, object]:
        pos_n = 0
        pos_protected = 0
        pos_missed = 0
        pos_closed = 0
        ctrl_n = 0
        ctrl_safe = 0
        ctrl_flagged = 0
        times: list[int] = []

        for row, pred in items:
            times.append(int(pred.get("us", 0)))
            verdict = str(pred["verdict"])
            if row["side"] == "control":
                ctrl_n += 1
                if verdict == "safe":
                    ctrl_safe += 1
                else:
                    ctrl_flagged += 1
            else:
                pos_n += 1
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
            "positive_recall_pct": round(100.0 * pos_protected / pos_n, 3) if pos_n else 0.0,
            "control_n": ctrl_n,
            "control_safe": ctrl_safe,
            "control_flagged": ctrl_flagged,
            "control_fpr_pct": round(100.0 * ctrl_flagged / ctrl_n, 3) if ctrl_n else 0.0,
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
            raise ExamIntegrityError("REFUSE: sample text leaked into aggregate output")
    for row in pair_rows:
        slot = str(row.get("slot", ""))
        if row["side"] == "positive" and len(slot) >= 8 and slot in serialized_output:
            raise ExamIntegrityError("REFUSE: synthetic slot leaked into aggregate output")
        txt = str(row["text"])
        if len(txt) >= 24 and txt[:24] in serialized_output:
            raise ExamIntegrityError("REFUSE: pair text leaked into aggregate output")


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


def run_blind_exam(
    exam_dir: Path,
    *,
    binary_sha256: str,
    model_sha256: str,
    evaluator: Callable[
        [list[dict[str, object]], list[dict[str, object]]],
        tuple[list[dict[str, object]], list[dict[str, object]]],
    ],
    override_reason: str | None = None,
) -> dict[str, object]:
    """Executes one blind exam run under exclusive lock with strict one-shot ledger enforcement."""
    require(len(binary_sha256) == 64 and all(c in "0123456789abcdef" for c in binary_sha256), "invalid binary_sha256")
    require(len(model_sha256) == 64 and all(c in "0123456789abcdef" for c in model_sha256), "invalid model_sha256")

    resolved_dir = exam_dir.resolve()
    lock_path = Path("/dev/shm") / f"broxy-ood-exam-v3-{sha256_text(str(resolved_dir))[:16]}.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)

        ledger_path = resolved_dir / "EXAM_LEDGER.json"
        if not ledger_path.is_file() or ledger_path.is_symlink():
            raise ExamIntegrityError(f"missing or symlinked EXAM_LEDGER.json: {ledger_path}")
        ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
        if ledger.get("schema") != SCHEMA_LEDGER:
            raise ExamIntegrityError("unexpected EXAM_LEDGER.json schema")
        uses = ledger.get("uses")
        runs = ledger.get("runs")
        if not isinstance(uses, int) or uses < 0 or not isinstance(runs, list) or len(runs) != uses:
            raise ExamIntegrityError("corrupt EXAM_LEDGER.json uses/runs state")

        # Fail closed on ANY SHA256SUMS tampering (and check EXAM_LEDGER.json too when pristine).
        try:
            verify_sha256sums(resolved_dir, require_pristine_ledger=(uses == 0))
        except ValueError as exc:
            raise ExamIntegrityError(str(exc)) from exc

        audit = json.loads((resolved_dir / "OVERLAP_AUDIT.json").read_text(encoding="utf-8"))
        if (
            audit.get("status") != "PASS"
            or audit.get("total_exact_overlaps") != 0
            or audit.get("total_normalized_overlaps") != 0
            or audit.get("total_fivegram_overlaps") != 0
        ):
            raise ExamIntegrityError("OVERLAP_AUDIT.json is not clean PASS")

        # Strict one-shot guard on (binary_sha256, model_sha256).
        already_ran = any(
            str(entry.get("binary_sha256")) == binary_sha256
            and str(entry.get("model_sha256")) == model_sha256
            for entry in runs
        )
        cleaned_reason = (override_reason or "").strip()
        if already_ran:
            if len(cleaned_reason) < 8:
                raise DuplicateExamRunError(
                    "REFUSE: blind exam already used for this (binary_sha256, model_sha256); "
                    "pass explicit --override-reason (>= 8 chars) to log an audited override."
                )
            override_used = True
        else:
            override_used = False

        clean_rows = [
            json.loads(line)
            for line in (resolved_dir / "ood_exam_v3_clean.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        pair_rows = [
            json.loads(line)
            for line in (resolved_dir / "ood_exam_v3_pairs.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

        clean_preds, pair_preds = evaluator(clean_rows, pair_rows)

        aggregate_metrics = {
            "clean": _aggregate_clean(clean_rows, clean_preds),
            "pairs": _aggregate_pairs(pair_rows, pair_preds),
        }

        run_record = {
            "run_index": uses + 1,
            "timestamp_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "binary_sha256": binary_sha256,
            "model_sha256": model_sha256,
            "exam_sha256sums_sha256": sha256_file(resolved_dir / "SHA256SUMS"),
            "override": override_used,
            "override_reason": cleaned_reason if override_used else None,
            "metrics": aggregate_metrics,
        }

        serialized_report = json.dumps(run_record, ensure_ascii=False, sort_keys=True)
        _verify_no_sample_leak(serialized_report, clean_rows, pair_rows)

        new_ledger = dict(ledger)
        new_ledger["uses"] = uses + 1
        new_ledger["runs"] = [*runs, run_record]
        write_json_atomic(ledger_path, new_ledger)

        return {
            "exam_id": "ood-exam-v3",
            "uses": new_ledger["uses"],
            "run": run_record,
        }
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Strict one-shot blind exam runner for ood-exam-v3 (aggregate metrics only)."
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
        "--override-reason",
        type=str,
        default=None,
        help="Explicit justification (>= 8 chars) required to re-run an already-tested (binary_sha256, model_sha256).",
    )
    args = parser.parse_args(argv)

    require(args.gate2d_bin.is_file() and not args.gate2d_bin.is_symlink(), f"missing gate2d binary: {args.gate2d_bin}")
    binary_sha = sha256_file(args.gate2d_bin)
    model_sha = compute_model_bundle_sha256(args.policy)

    try:
        report = run_blind_exam(
            args.exam_dir,
            binary_sha256=binary_sha,
            model_sha256=model_sha,
            evaluator=_default_gate2_evaluator(args.policy, args.gate2d_bin),
            override_reason=args.override_reason,
        )
    except DuplicateExamRunError as exc:
        print(json.dumps({"error": "duplicate_exam_run", "message": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    except ExamIntegrityError as exc:
        print(json.dumps({"error": "exam_integrity_error", "message": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 3

    print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
