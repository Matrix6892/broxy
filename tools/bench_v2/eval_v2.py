#!/usr/bin/env python3
"""Next-Gen Fast Gate-2 Evaluator v2 (Model-Evidence Cache, Instant Policy Sweeps & Live Parity).

Astra 6.3 XHigh P0 guarantees:
1. Model-evidence-only `/dev/shm` cache: stores ONLY raw ONNX risk logits + Viterbi span byte
   offsets/kinds in normalized view (NEVER raw `Hit.substring` or corpus text).
2. Keyed by `(norm_view_sha256, model_sha256, bio_policy_sha256, tokenizer_sha256, runtime_id,
   max_len, overlap)` and reprojected per original UTF-8 source on every replay.
3. Policy replay & sweeps ALWAYS reconstruct residual `reverify` views per policy and lazily run
   ONNX on any uncached residual view or newly escalated Base input, counting misses + ONNX ms.
4. Bit-exact live parity verifier compares unmodified live `broxy-gate2d` against cold & warm
   `eval_v2` replay on boundary cases (cut equality, FastSafe transitions, changed residuals,
   multi-clause, armored locks, homoglyph normalization collisions, doctor probe, live8), verifying
   exact verdict, ordered `(start_byte, end_byte, kind)` spans, and correlated route byte, plus
   Astra's constructed R4 residual counterexample.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
ENGINE_DIR = Path(__file__).resolve().parent / "engine"
DEFAULT_TARGET_DIR = Path(
    os.environ.get("CARGO_TARGET_DIR", "/mnt/vint-build-arena/agent/broxy-main-r5")
)
DEFAULT_RUNTIME = REPO / ".broxy/gate2-round2/input/onnxruntime-linux-x64-1.32.0/lib/libonnxruntime.so"
DEFAULT_CACHE_DIR = Path("/dev/shm/broxy-bench-v2-cache")
BARE_E4_TYPES = ("CITY", "COUNTRY", "REGION", "DISTRICT", "URL")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def ensure_engine_binary(target_dir: Path = DEFAULT_TARGET_DIR) -> Path:
    bin_path = target_dir / "release" / "bench-v2-engine"
    if bin_path.is_file() and os.access(bin_path, os.X_OK):
        # Rebuild if any engine source is newer than binary.
        bin_mtime = bin_path.stat().st_mtime
        srcs = list((ENGINE_DIR / "src").rglob("*.rs")) + [ENGINE_DIR / "Cargo.toml"]
        if all(p.stat().st_mtime <= bin_mtime for p in srcs):
            return bin_path
    env = os.environ.copy()
    env["PATH"] = f"{Path.home() / '.cargo/bin'}:{Path.home() / '.local/bin'}:{env.get('PATH', '')}"
    env["RUSTC_WRAPPER"] = ""
    env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "2")
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cmd = ["cargo", "build", "--release", "--offline", "--locked", "--manifest-path", str(ENGINE_DIR / "Cargo.toml")]
    proc = subprocess.run(cmd, cwd=REPO, env=env, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"failed to build bench-v2-engine:\n{proc.stderr[-2000:]}")
    if not bin_path.is_file():
        raise RuntimeError(f"expected engine binary at {bin_path}")
    return bin_path


def verify_sha_file(folder: Path, sha_name: str) -> None:
    proc = subprocess.run(
        ["sha256sum", "--quiet", "--strict", "-c", sha_name],
        cwd=folder,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"checksum verification failed in {folder}/{sha_name}: {proc.stderr}")


def verify_corpora_and_models(small_dir: Path, base_dir: Path) -> None:
    verify_sha_file(REPO, ".broxy/gate2-round45/cal/frozen.sha256")
    verify_sha_file(REPO / ".broxy/gate2-round4/e4", "SHA256SUMS")
    verify_sha_file(REPO / ".broxy/gate2-round45/e5", "SHA256SUMS")
    verify_sha_file(REPO / ".broxy/gate2-round5/e6", "SHA256SUMS")
    verify_sha_file(REPO / ".broxy/gate2-round5/e7", "SHA256SUMS")
    verify_sha_file(small_dir, "outputs.sha256")
    verify_sha_file(base_dir, "outputs.sha256")


_ALLOWED_TOP = frozenset({"version", "identity", "manifest_sha256", "records"})
_ALLOWED_ID = frozenset({"model_sha256", "bio_policy_sha256", "tokenizer_sha256", "runtime_id", "max_len", "overlap"})
_ALLOWED_REC = frozenset({
    "norm_view_sha256",
    "peak_risk",
    "chunk_risk_logits",
    "viterbi_spans",
    "n_tokens",
    "infer_us",
    "integrity_sha256",
})
_ALLOWED_SPAN = frozenset({"start_byte", "end_byte", "kind"})
_FORBIDDEN_KEYS = ('"substring"', '"text"', '"hits"')


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_strict_u32(val: Any) -> bool:
    return _is_strict_int(val) and 0 <= val <= 0xFFFFFFFF


def _is_strict_u64(val: Any) -> bool:
    return _is_strict_int(val) and 0 <= val <= 0xFFFFFFFFFFFFFFFF


def _is_strict_finite_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _is_lower_sha256(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(c in "0123456789abcdef" for c in val)


def _is_hex_sha256(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(c in "0123456789abcdefABCDEF" for c in val)


def _pack_f32_checked(val: Any, field: str, ctx: str) -> bytes:
    if not _is_strict_finite_num(val):
        raise RuntimeError(f"TYPE VIOLATION: {field} must be finite int|float (not bool/str) in {ctx}")
    try:
        packed = struct.pack("<f", float(val))
    except OverflowError as exc:
        raise RuntimeError(f"TYPE VIOLATION: {field} overflows f32 in {ctx}") from exc
    unpacked = struct.unpack("<f", packed)[0]
    if not math.isfinite(unpacked):
        raise RuntimeError(f"TYPE VIOLATION: {field} is non-finite f32 in {ctx}")
    return packed


def _strict_json_loads(raw: str, ctx: str) -> Any:
    def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise RuntimeError(f"SCHEMA VIOLATION: duplicate JSON key {k!r} in {ctx}")
            out[k] = v
        return out

    def _no_constants(tok: str) -> Any:
        raise RuntimeError(f"TYPE VIOLATION: non-finite JSON token {tok!r} in {ctx}")

    try:
        return json.loads(raw, object_pairs_hook=_no_dup_keys, parse_constant=_no_constants)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"SCHEMA VIOLATION: invalid JSON in {ctx}: {exc}") from exc


def _feed_identity(h: "hashlib._Hash", ident: dict[str, Any]) -> None:
    h.update(ident["model_sha256"].encode("utf-8"))
    h.update(b"\0")
    h.update(ident["bio_policy_sha256"].encode("utf-8"))
    h.update(b"\0")
    h.update(ident["tokenizer_sha256"].encode("utf-8"))
    h.update(b"\0")
    h.update(ident["runtime_id"].encode("utf-8"))
    h.update(b"\0")
    h.update(struct.pack("<Q", ident["max_len"]))
    h.update(struct.pack("<Q", ident["overlap"]))


def _model_key_hex(ident: dict[str, Any]) -> str:
    h = hashlib.sha256()
    h.update(b"BLC3-MODEL\0")
    _feed_identity(h, ident)
    return h.hexdigest()


def _entry_key_hex(ident: dict[str, Any], norm_view_sha256: str) -> str:
    h = hashlib.sha256()
    h.update(b"BLC3-ENTRY\0")
    _feed_identity(h, ident)
    h.update(b"\0")
    h.update(norm_view_sha256.encode("utf-8"))
    return h.hexdigest()


def _compute_record_integrity(ident: dict[str, Any], rec: dict[str, Any], ctx: str) -> str:
    h = hashlib.sha256()
    h.update(b"BLC3-RECORD-INTEGRITY\0")
    _feed_identity(h, ident)
    h.update(b"\0")
    h.update(rec["norm_view_sha256"].encode("utf-8"))
    h.update(b"\0")
    h.update(_pack_f32_checked(rec["peak_risk"], "peak_risk", ctx))
    chunks = rec["chunk_risk_logits"]
    h.update(struct.pack("<Q", len(chunks)))
    for pair in chunks:
        h.update(_pack_f32_checked(pair[0], "chunk_risk_logits[0]", ctx))
        h.update(_pack_f32_checked(pair[1], "chunk_risk_logits[1]", ctx))
    spans = rec["viterbi_spans"]
    h.update(struct.pack("<Q", len(spans)))
    for sp in spans:
        h.update(struct.pack("<IIB", sp["start_byte"], sp["end_byte"], sp["kind"]))
    h.update(struct.pack("<II", rec["n_tokens"], rec["infer_us"]))
    return h.hexdigest()


def _compute_manifest_sha256(ident: dict[str, Any], records: dict[str, dict[str, Any]]) -> str:
    h = hashlib.sha256()
    h.update(b"BLC3-MANIFEST\0")
    _feed_identity(h, ident)
    keys = sorted(records.keys())
    h.update(struct.pack("<Q", len(keys)))
    for k in keys:
        h.update(b"\0")
        h.update(k.encode("utf-8"))
        h.update(b":")
        h.update(records[k]["integrity_sha256"].encode("utf-8"))
    return h.hexdigest()


def validate_cache_file(
    path: Path,
    expected_identity: dict[str, Any] | None = None,
    required_views: set[str] | None = None,
    expected_min_records: int = 1,
) -> dict[str, Any]:
    """Fail-closed v3 cache validator: exact schema, strict types, byte-exact BLC3 SHA-256."""
    if not path.is_file():
        raise RuntimeError(f"MISSING CACHE FILE: {path}")
    raw = path.read_text(encoding="utf-8")
    for key in _FORBIDDEN_KEYS:
        if key in raw:
            raise RuntimeError(f"SECURITY VIOLATION: raw key {key} found in cache file {path}")
    obj = _strict_json_loads(raw, str(path))
    if not isinstance(obj, dict) or set(obj.keys()) != _ALLOWED_TOP:
        raise RuntimeError(
            f"SCHEMA VIOLATION: unexpected top-level keys in {path}: "
            f"{sorted(obj.keys()) if isinstance(obj, dict) else type(obj)}"
        )
    if not _is_strict_int(obj["version"]) or obj["version"] != 3:
        raise RuntimeError(f"SCHEMA VIOLATION: expected cache version 3 in {path}, got {obj['version']!r}")
    if not _is_lower_sha256(obj["manifest_sha256"]):
        raise RuntimeError(f"INTEGRITY VIOLATION: invalid manifest_sha256 format in {path}")

    ident = obj["identity"]
    if not isinstance(ident, dict) or set(ident.keys()) != _ALLOWED_ID:
        raise RuntimeError(f"SCHEMA VIOLATION: invalid identity keys in {path}")
    for dk in ("model_sha256", "bio_policy_sha256", "tokenizer_sha256"):
        if not _is_hex_sha256(ident[dk]):
            raise RuntimeError(f"TYPE VIOLATION: identity.{dk} must be 64-hex SHA-256 in {path}")
    if not isinstance(ident["runtime_id"], str) or not ident["runtime_id"]:
        raise RuntimeError(f"TYPE VIOLATION: identity.runtime_id must be non-empty str in {path}")
    if not (_is_strict_u64(ident["max_len"]) and ident["max_len"] > 0 and _is_strict_u64(ident["overlap"])):
        raise RuntimeError(f"TYPE VIOLATION: invalid identity max_len/overlap in {path}")
    if expected_identity is not None and ident != expected_identity:
        raise RuntimeError(f"INTEGRITY VIOLATION: identity mismatch in {path}")

    expected_fname = f"{_model_key_hex(ident)[:24]}.evcache.json"
    if path.name != expected_fname:
        raise RuntimeError(f"INTEGRITY VIOLATION: cache filename {path.name} != expected {expected_fname}")

    records = obj["records"]
    if not isinstance(records, dict):
        raise RuntimeError(f"SCHEMA VIOLATION: records must be dict in {path}")
    if len(records) < expected_min_records:
        raise RuntimeError(
            f"MISSING RECORDS: {path} has {len(records)} records, expected >= {expected_min_records}"
        )

    for k, rec in records.items():
        ctx = f"{path} entry {k}"
        if not isinstance(k, str) or not _is_lower_sha256(k):
            raise RuntimeError(f"INTEGRITY VIOLATION: invalid record key {k!r} in {path}")
        if not isinstance(rec, dict) or set(rec.keys()) != _ALLOWED_REC:
            raise RuntimeError(f"SCHEMA VIOLATION: extra or missing record keys in {ctx}")
        if not _is_hex_sha256(rec["norm_view_sha256"]):
            raise RuntimeError(f"INTEGRITY VIOLATION: invalid norm_view_sha256 in {ctx}")
        if not _is_lower_sha256(rec["integrity_sha256"]):
            raise RuntimeError(f"INTEGRITY VIOLATION: invalid integrity_sha256 in {ctx}")
        expected_entry = _entry_key_hex(ident, rec["norm_view_sha256"])
        if k != expected_entry:
            raise RuntimeError(f"INTEGRITY VIOLATION: entry key / view-digest mismatch in {ctx}")

        peak_f32 = struct.unpack("<f", _pack_f32_checked(rec["peak_risk"], "peak_risk", ctx))[0]
        if not (0.0 <= peak_f32 <= 1.0):
            raise RuntimeError(f"TYPE VIOLATION: peak_risk {peak_f32} out of [0.0, 1.0] in {ctx}")

        chunks = rec["chunk_risk_logits"]
        if not isinstance(chunks, list):
            raise RuntimeError(f"TYPE VIOLATION: chunk_risk_logits must be list in {ctx}")
        for pair in chunks:
            if not isinstance(pair, list) or len(pair) != 2:
                raise RuntimeError(f"TYPE VIOLATION: chunk_risk_logits entry must be 2-list in {ctx}")
            _pack_f32_checked(pair[0], "chunk_risk_logits[0]", ctx)
            _pack_f32_checked(pair[1], "chunk_risk_logits[1]", ctx)

        spans = rec["viterbi_spans"]
        if not isinstance(spans, list):
            raise RuntimeError(f"TYPE VIOLATION: viterbi_spans must be list in {ctx}")
        for sp in spans:
            if not isinstance(sp, dict) or set(sp.keys()) != _ALLOWED_SPAN:
                raise RuntimeError(f"SCHEMA VIOLATION: invalid span keys in {ctx}")
            if not (
                _is_strict_u32(sp["start_byte"])
                and _is_strict_u32(sp["end_byte"])
                and _is_strict_int(sp["kind"])
            ):
                raise RuntimeError(f"TYPE VIOLATION: invalid span field types in {ctx}")
            if sp["start_byte"] >= sp["end_byte"] or not (1 <= sp["kind"] <= 5):
                raise RuntimeError(f"INTEGRITY VIOLATION: invalid span bounds/kind in {ctx}")

        if not (_is_strict_u32(rec["n_tokens"]) and _is_strict_u32(rec["infer_us"])):
            raise RuntimeError(f"TYPE VIOLATION: n_tokens/infer_us must be u32 ints in {ctx}")

        expected_rec_sha = _compute_record_integrity(ident, rec, ctx)
        if rec["integrity_sha256"] != expected_rec_sha:
            raise RuntimeError(
                f"INTEGRITY VIOLATION: per-record SHA-256 mismatch in {ctx}: "
                f"stored={rec['integrity_sha256']}, computed={expected_rec_sha}"
            )

    expected_manifest = _compute_manifest_sha256(ident, records)
    if obj["manifest_sha256"] != expected_manifest:
        raise RuntimeError(
            f"INTEGRITY VIOLATION: manifest_sha256 mismatch in {path}: "
            f"stored={obj['manifest_sha256']}, computed={expected_manifest}"
        )

    if required_views:
        for view_sha in sorted(required_views):
            req_key = _entry_key_hex(ident, view_sha)
            if req_key not in records:
                raise RuntimeError(f"MISSING RECORD: required view {view_sha} absent from {path}")

    return {
        "file": path.name,
        "bytes": path.stat().st_size,
        "records": len(records),
        "manifest_sha256": expected_manifest,
    }


def verify_cache_has_no_raw_substrings(
    cache_dir: Path,
    expected_identities: list[dict[str, Any]] | None = None,
    expected_min_records: dict[str, int] | None = None,
    required_views_by_file: dict[str, set[str]] | None = None,
) -> dict[str, Any]:
    """Fail-closed `/dev/shm` v3 cache audit: exact schema, types, BLC3 SHA-256, and completeness."""
    if not cache_dir.is_dir():
        raise RuntimeError(f"MISSING CACHE DIR: {cache_dir} does not exist (fail-closed)")
    files = sorted(cache_dir.glob("*.evcache.json"))
    if not files:
        raise RuntimeError(f"EMPTY CACHE DIR: no .evcache.json files found in {cache_dir} (fail-closed)")

    by_name = {f.name: f for f in files}
    expected_id_by_name: dict[str, dict[str, Any]] = {}
    if expected_identities:
        for ident in expected_identities:
            fname = f"{_model_key_hex(ident)[:24]}.evcache.json"
            if fname not in by_name:
                raise RuntimeError(f"MISSING CACHE FILE: expected {fname} in {cache_dir} (fail-closed)")
            expected_id_by_name[fname] = ident
    if expected_min_records:
        for fname in expected_min_records:
            if fname not in by_name:
                raise RuntimeError(f"MISSING CACHE FILE: expected {fname} in {cache_dir} (fail-closed)")
    if required_views_by_file:
        for fname in required_views_by_file:
            if fname not in by_name:
                raise RuntimeError(f"MISSING CACHE FILE: expected {fname} in {cache_dir} (fail-closed)")

    checked = 0
    total_bytes = 0
    total_records = 0
    for f in files:
        min_recs = (expected_min_records or {}).get(f.name, 1)
        req_views = (required_views_by_file or {}).get(f.name)
        meta = validate_cache_file(
            f,
            expected_identity=expected_id_by_name.get(f.name),
            required_views=req_views,
            expected_min_records=min_recs,
        )
        checked += 1
        total_bytes += meta["bytes"]
        total_records += meta["records"]

    return {
        "files_checked": checked,
        "total_records_verified": total_records,
        "total_bytes": total_bytes,
        "cache_version": 3,
        "zero_substring_verified": True,
        "schema_and_integrity_verified": True,
        "byte_exact_blc3_recomputed": True,
    }


def miss_breakdown(res: dict[str, Any], lab_path: Path, bare: tuple[str, ...] = ()) -> tuple[int, int, dict[str, int], dict[str, int]]:
    labs = json.loads(lab_path.read_text(encoding="utf-8"))
    bare_set = set(bare)
    raw_types: dict[str, int] = {}
    fz_types: dict[str, int] = {}
    fz_sens = 0
    fz_leaks = 0
    for i, doc_types in enumerate(labs):
        if not doc_types:
            continue
        if any(t not in bare_set for t in doc_types):
            fz_sens += 1
        miss = res["missing"][i]
        if miss:
            leaked_fz = False
            for idx in miss:
                t = doc_types[idx] if idx < len(doc_types) else "UNK"
                raw_types[t] = raw_types.get(t, 0) + 1
                if t not in bare_set:
                    leaked_fz = True
                    fz_types[t] = fz_types.get(t, 0) + 1
            if leaked_fz:
                fz_leaks += 1
    return fz_sens, fz_leaks, fz_types, raw_types


def enrich_stage_summary(stage_data: dict[str, Any]) -> dict[str, Any]:
    e4_s, e4_l, e4_fz_t, e4_raw_t = miss_breakdown(
        stage_data["e4_raw"], REPO / ".broxy/gate2-round45/evidence/e4-labels.json", BARE_E4_TYPES
    )
    _, _, _, e5_t = miss_breakdown(stage_data["e5"], REPO / ".broxy/gate2-round45/evidence/e5-labels.json")
    _, _, _, e6_t = miss_breakdown(stage_data["e6"], REPO / ".broxy/gate2-round5/e6/e6-labels.json")
    _, _, _, e7_t = miss_breakdown(stage_data["e7"], REPO / ".broxy/gate2-round5/e7/e7-labels.json")

    def compact_suite(s: dict[str, Any], types: dict[str, int]) -> dict[str, Any]:
        c = s["counts"]
        return {
            "leaked": c["leaked"],
            "sensitive": c["sensitive"],
            "clean_over": c["over"],
            "clean": c["clean"],
            "clean_blk": c["blocked_clean"],
            "types": types,
            "fast_exit": s["fast_exit"],
            "total": s["n"],
            "fast_exit_pct": s["fast_exit_pct"],
            "p50_ms": s["p50_ms"],
            "p95_ms": s["p95_ms"],
        }

    out = dict(stage_data)
    out["e4_152fz"] = {"leaked": e4_l, "sensitive": e4_s, "types": e4_fz_t}
    out["e4_raw"] = compact_suite(stage_data["e4_raw"], e4_raw_t)
    out["e5"] = compact_suite(stage_data["e5"], e5_t)
    out["e6"] = compact_suite(stage_data["e6"], e6_t)
    out["e7"] = compact_suite(stage_data["e7"], e7_t)
    return out


def cmd_eval(args: argparse.Namespace) -> dict[str, Any]:
    small_dir = Path(args.small_dir).resolve()
    base_dir = Path(args.base_dir).resolve()
    cache_dir = Path(args.cache_dir)
    if args.cold:
        shutil.rmtree(cache_dir, ignore_errors=True)
    verify_corpora_and_models(small_dir, base_dir)
    engine = ensure_engine_binary()

    t0 = time.monotonic()
    with tempfile.NamedTemporaryFile(dir="/dev/shm", suffix=".json", delete=False) as tf:
        tmp_out = Path(tf.name)
    try:
        cmd = [
            str(engine),
            "fit-and-eval",
            "--repo", str(REPO),
            "--small-dir", str(small_dir),
            "--base-dir", str(base_dir),
            "--runtime", str(args.runtime),
            "--cache-dir", str(cache_dir),
            "--workers", str(args.workers),
            "--cap", str(args.cap),
            "--out", str(tmp_out),
        ]
        proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"bench-v2-engine fit-and-eval failed:\n{proc.stderr}")
        raw = json.loads(tmp_out.read_text(encoding="utf-8"))
    finally:
        tmp_out.unlink(missing_ok=True)

    wall_ms = round((time.monotonic() - t0) * 1000.0, 2)
    small_id = raw["model_identities"]["small"]
    base_id = raw["model_identities"]["base"]
    expected_min = {
        f"{_model_key_hex(small_id)[:24]}.evcache.json": int(raw["cache_telemetry"]["small_records"]),
        f"{_model_key_hex(base_id)[:24]}.evcache.json": int(raw["cache_telemetry"]["base_records"]),
    }
    cache_audit = verify_cache_has_no_raw_substrings(
        cache_dir,
        expected_identities=[small_id, base_id],
        expected_min_records=expected_min,
    )
    result = {
        "run_id": args.run_id,
        "mode": "cold" if args.cold else "warm",
        "wall_ms": wall_ms,
        "model_identities": raw["model_identities"],
        "coefficients": raw["coefficients"],
        "cascade_fit": raw["cascade_fit"],
        "precision": enrich_stage_summary(raw["precision"]),
        "cascade": enrich_stage_summary(raw["cascade"]),
        "cache_telemetry": raw["cache_telemetry"],
        "cache_security_audit": cache_audit,
        "timings_ms": raw["timings_ms"],
    }
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return result


def build_boundary_parity_cases() -> list[dict[str, str]]:
    """Constructs 48 boundary parity cases covering every Astra P0 requirement."""
    cases: list[dict[str, str]] = [
        # 1. Doctor probe & FastSafe transitions
        {"id": "doctor_probe", "category": "doctor", "text": "OK 2026-01-01 60.01 22%"},
        {"id": "fast_safe_offer", "category": "fast_safe", "text": "По условиям публичной оферты возврат товара надлежащего качества допускается в течение четырнадцати календарных дней при сохранении упаковки."},
        {"id": "fast_safe_med", "category": "fast_safe", "text": "Согласно клиническим рекомендациям, нормальный уровень глюкозы в капиллярной крови натощак у взрослых составляет от 3,3 до 5,5 ммоль/л."},
        {"id": "fast_safe_bsl_decl", "category": "fast_safe", "text": "Функция ПолучитьПараметрыСеанса(Знач ИмяПараметра) Экспорт"},
        {"id": "fast_safe_digits_escalate", "category": "fast_safe_transition", "text": "По условиям публичной оферты возврат товара допускается в течение 14 дней по регламенту 2026."},
        # 2. Armored locks & multi-clause & changed residuals
        {"id": "armored_lock_single", "category": "armored_lock", "text": "Клиент @P1 сообщил, что документ по сделке готов к отправке."},
        {"id": "armored_lock_multi_clause", "category": "multi_clause_lock", "text": "У клиента @P1 подтверждён договор №412. Сотрудник Смирнов Алексей Викторович проверит оплату до пятницы."},
        {"id": "armored_lock_ref_token", "category": "armored_lock", "text": "Передать токен " + "{{" + "ref:" + "sec_0123456789abcdef" + "}} специалисту Петрову Игорю для настройки стенда."},
        {"id": "homoglyph_collision_1", "category": "homoglyph_orthography", "text": "Договор заключён с Ивaнoвым Cepгeeм Пeтрoвичeм; статус активен."},
        {"id": "homoglyph_zwj_split", "category": "homoglyph_orthography", "text": "Контактное лицо: Пe\u200bтрoв Алe\u00adксей, кабинет 12."},
        {"id": "changed_residual_prose", "category": "changed_residual", "text": "После совещания Иванов Дмитрий Сергеевич направил итоговый протокол в общий отдел."},
        {"id": "changed_residual_two_clauses", "category": "changed_residual", "text": "Передать документы Смирнову Алексею. Оставшийся отчёт по пациенту Соколову направить главврачу."},
        {"id": "changed_residual_confidential", "category": "changed_residual", "text": "По NDA персональная скидка 18% согласована для клиента Волкова Андрея на второй квартал."},
        {"id": "sql_clean_insert", "category": "sql_bsl", "text": "INSERT INTO audit_events (event_type, retry_count, ok) VALUES ('sync_ok', 3, true);"},
        {"id": "sql_sens_literal", "category": "sql_bsl", "text": "SELECT id, email FROM customers WHERE full_name = 'Иванов Сергей Петрович' AND city = 'Казань';"},
        {"id": "bsl_sens_comment", "category": "sql_bsl", "text": "// TODO: позвонить клиенту Петрову Алексею по заказу\nФункция ПроверитьСтатус(Знач Ид) Экспорт\n\tВозврат Истина;\nКонецФункции"},
    ]
    # Add 32 stratified real cases from E3, E4, E7, public4, medical/offers (total = 48).
    sources = [
        ("e3", REPO / ".broxy/gate2-round3/names/e3.jsonl", [0, 12, 36, 50, 99, 140, 200, 310]),
        ("e4", REPO / ".broxy/gate2-round4/e4/e4.jsonl", [0, 26, 86, 96, 135, 143, 175, 220]),
        ("e7", REPO / ".broxy/gate2-round5/e7/holdout.jsonl", [0, 5, 20, 45, 78, 95, 120, 150]),
        ("public4", REPO / ".broxy/gate2-round4/local4/local.jsonl", [0, 40, 110, 250]),
        ("med_off", REPO / ".broxy/gate2-round3/public/medical.jsonl", [0, 10]),
        ("offers", REPO / ".broxy/gate2-round3/public/offers.jsonl", [0, 10]),
    ]
    for tag, path, indices in sources:
        lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
        for idx in indices:
            if idx < len(lines):
                row = json.loads(lines[idx])
                cases.append({"id": f"{tag}_{idx}", "category": tag, "text": row["text"]})
    return cases


def run_live_parity_for_policy(
    engine: Path,
    gate2d_bin: Path,
    small_dir: Path,
    base_dir: Path,
    runtime: Path,
    policy_path: Path,
    cases_path: Path,
    r4_coeff_path: Path | None,
) -> dict[str, Any]:
    tmp_dir = Path(tempfile.mkdtemp(prefix="bench-v2-live-", dir="/dev/shm"))
    os.chmod(tmp_dir, 0o700)
    sock_path = tmp_dir / "g.sock"
    trace_path = tmp_dir / "route"
    out_path = tmp_dir / "parity.json"
    proc = subprocess.Popen(
        [str(gate2d_bin), "bench-policy", str(policy_path), str(sock_path), str(trace_path)],
        cwd=REPO,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready = False
        for _ in range(300):
            if proc.poll() is not None:
                raise RuntimeError(f"live broxy-gate2d exited early: {proc.stderr.read() if proc.stderr else ''}")
            if sock_path.exists():
                ready = True
                break
            time.sleep(0.05)
        if not ready:
            raise RuntimeError("timed out waiting for live broxy-gate2d UDS")

        cmd = [
            str(engine),
            "parity",
            "--small-dir", str(small_dir),
            "--base-dir", str(base_dir),
            "--runtime", str(runtime),
            "--policy", str(policy_path),
            "--live-socket", str(sock_path),
            "--live-trace", str(trace_path),
            "--cases", str(cases_path),
            "--out", str(out_path),
        ]
        if r4_coeff_path is not None:
            cmd.extend(["--r4-coeff", str(r4_coeff_path)])
        run = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
        if not out_path.is_file():
            raise RuntimeError(f"parity engine failed (rc={run.returncode}):\n{run.stderr}")
        report = json.loads(out_path.read_text(encoding="utf-8"))
        if run.returncode != 0 or not report.get("passed"):
            raise RuntimeError(f"LIVE PARITY MISMATCH on {policy_path.name}: {json.dumps(report['mismatches'], ensure_ascii=False)}")
        return report
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        shutil.rmtree(tmp_dir, ignore_errors=True)


def make_policy_file(
    path: Path,
    small_dir: Path,
    base_dir: Path,
    runtime: Path,
    stage: str,
    coefficients: dict[str, Any],
    cascade_cfg: dict[str, Any] | None,
) -> None:
    def asset(folder: Path) -> dict[str, Any]:
        pol_bytes = (folder / "policy.json").read_bytes()
        pol = json.loads(pol_bytes.decode("utf-8"))
        return {
            "folder": str(folder),
            "weights": f"{sha256_file(folder / 'model.onnx')}:{hashlib.sha256(pol_bytes).hexdigest()}",
            "tokenizer": sha256_file(folder / "tokenizer.json"),
            "safe_below": float(pol["conformal"]["safe_below"]),
        }
    obj: dict[str, Any] = {
        "runtime": str(runtime),
        "mode": "adaptive",
        "signals": False,
        "reserve": False,
        "models": [asset(small_dir), asset(base_dir)],
        "stage": stage,
        "calibration": coefficients,
    }
    if stage == "cascade":
        obj["cascade"] = cascade_cfg
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def cmd_parity(args: argparse.Namespace) -> dict[str, Any]:
    small_dir = Path(args.small_dir).resolve()
    base_dir = Path(args.base_dir).resolve()
    runtime = Path(args.runtime).resolve()
    engine = ensure_engine_binary()
    gate2d_bin = DEFAULT_TARGET_DIR / "release" / "broxy-gate2d"
    if not gate2d_bin.is_file():
        raise RuntimeError(f"missing prebuilt live broxy-gate2d binary at {gate2d_bin}")

    r4_coeff_path = REPO / ".broxy/gate2-round6-cascade/coefficients.json"
    r4_cas_path = REPO / ".broxy/gate2-round6-cascade/cascade_fit.json"
    coeffs = json.loads((Path(args.coefficients) if args.coefficients else r4_coeff_path).read_text(encoding="utf-8"))
    cas_cfg = json.loads((Path(args.cascade_fit) if args.cascade_fit else r4_cas_path).read_text(encoding="utf-8"))["report"]["config"]

    cases = build_boundary_parity_cases()
    tmp_dir = Path(tempfile.mkdtemp(prefix="bench-v2-parity-cases-", dir="/dev/shm"))
    try:
        cases_path = tmp_dir / "cases.jsonl"
        cases_path.write_text("\n".join(json.dumps(c, ensure_ascii=False) for c in cases) + "\n", encoding="utf-8")

        pol_prec = tmp_dir / "policy_precision.json"
        pol_cas = tmp_dir / "policy_cascade.json"
        # Also test a boundary policy with raised cut[0][0] = 0.05 to verify changed-residual parity live!
        coeffs_boundary = json.loads(json.dumps(coeffs))
        coeffs_boundary["cuts"][0][0] = 0.05
        pol_boundary = tmp_dir / "policy_boundary_cut05.json"

        make_policy_file(pol_prec, small_dir, base_dir, runtime, "precision", coeffs, None)
        make_policy_file(pol_cas, small_dir, base_dir, runtime, "cascade", coeffs, cas_cfg)
        make_policy_file(pol_boundary, small_dir, base_dir, runtime, "precision", coeffs_boundary, None)

        t0 = time.monotonic()
        rep_prec = run_live_parity_for_policy(engine, gate2d_bin, small_dir, base_dir, runtime, pol_prec, cases_path, r4_coeff_path)
        rep_cas = run_live_parity_for_policy(engine, gate2d_bin, small_dir, base_dir, runtime, pol_cas, cases_path, None)
        rep_bnd = run_live_parity_for_policy(engine, gate2d_bin, small_dir, base_dir, runtime, pol_boundary, cases_path, None)
        wall_ms = round((time.monotonic() - t0) * 1000.0, 2)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    summary = {
        "cases_per_policy": len(cases),
        "policies_verified": 3,
        "total_comparisons_cold_and_warm": len(cases) * 3 * 2,
        "all_passed": bool(rep_prec["passed"] and rep_cas["passed"] and rep_bnd["passed"]),
        "wall_ms": wall_ms,
        "precision": rep_prec,
        "cascade": rep_cas,
        "boundary_cut_0_05": rep_bnd,
    }
    if args.out:
        Path(args.out).write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return summary


def cmd_sweep(args: argparse.Namespace) -> dict[str, Any]:
    import math
    if not (math.isfinite(args.t_min) and math.isfinite(args.t_max) and math.isfinite(args.step)):
        raise ValueError("sweep parameters must be finite numbers")
    if args.step <= 0.0:
        raise ValueError(f"sweep step must be strictly positive (got {args.step})")
    if args.t_min <= 0.0 or args.t_min > args.t_max:
        raise ValueError(f"invalid sweep range [{args.t_min}, {args.t_max}]")
    engine = ensure_engine_binary()
    with tempfile.NamedTemporaryFile(dir="/dev/shm", suffix=".json", delete=False) as tf:
        tmp_out = Path(tf.name)
    try:
        cmd = [
            str(engine),
            "sweep-temp",
            "--repo", str(REPO),
            "--small-dir", str(Path(args.small_dir).resolve()),
            "--base-dir", str(Path(args.base_dir).resolve()),
            "--runtime", str(args.runtime),
            "--cache-dir", str(args.cache_dir),
            "--workers", str(args.workers),
            "--t-min", str(args.t_min),
            "--t-max", str(args.t_max),
            "--step", str(args.step),
            "--out", str(tmp_out),
        ]
        proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"sweep-temp failed:\n{proc.stderr}")
        res = json.loads(tmp_out.read_text(encoding="utf-8"))
    finally:
        tmp_out.unlink(missing_ok=True)
    if args.out:
        Path(args.out).write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return res


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(f"eval_v2 self-test failed: {msg}")


def cmd_self_test(args: argparse.Namespace) -> dict[str, Any]:
    """Fail-closed Python BLC3 cache-integrity self-test (all 9 corruption cases + live v3 cache)."""
    ident = {
        "model_sha256": "a" * 64,
        "bio_policy_sha256": "b" * 64,
        "tokenizer_sha256": "c" * 64,
        "runtime_id": "ort-1.32.0",
        "max_len": 384,
        "overlap": 64,
    }
    view1 = hashlib.sha256(b"normalized view one").hexdigest()
    view2 = hashlib.sha256(b"normalized view two").hexdigest()

    def build_record(view_sha: str, peak: float, spans: list[dict[str, int]]) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "norm_view_sha256": view_sha,
            "peak_risk": peak,
            "chunk_risk_logits": [[0.5, -0.2]],
            "viterbi_spans": spans,
            "n_tokens": 12,
            "infer_us": 350,
            "integrity_sha256": "",
        }
        rec["integrity_sha256"] = _compute_record_integrity(ident, rec, "synthetic")
        return rec

    ek1 = _entry_key_hex(ident, view1)
    ek2 = _entry_key_hex(ident, view2)
    base_records = {
        ek1: build_record(view1, 0.42, [{"start_byte": 0, "end_byte": 6, "kind": 1}]),
        ek2: build_record(view2, 0.05, []),
    }
    base_doc = {
        "version": 3,
        "identity": ident,
        "manifest_sha256": _compute_manifest_sha256(ident, base_records),
        "records": base_records,
    }
    fname = f"{_model_key_hex(ident)[:24]}.evcache.json"

    tmp_dir = Path(tempfile.mkdtemp(prefix="eval-v2-cache-st-", dir="/dev/shm"))
    try:
        cache_file = tmp_dir / fname

        def write_doc(doc: dict[str, Any]) -> None:
            cache_file.write_text(json.dumps(doc), encoding="utf-8")

        def expect_rejected(label: str, fn) -> dict[str, str]:
            try:
                fn()
            except RuntimeError as exc:
                return {"case": label, "status": "REJECTED", "reason": str(exc)[:140]}
            raise RuntimeError(f"FAIL-OPEN DEFECT: case {label!r} was NOT rejected!")

        # 0. Intact v3 cache MUST pass.
        write_doc(base_doc)
        ok_audit = verify_cache_has_no_raw_substrings(
            tmp_dir,
            expected_identities=[ident],
            expected_min_records={fname: 2},
            required_views_by_file={fname: {view1, view2}},
        )
        _require(ok_audit["files_checked"] == 1 and ok_audit["total_records_verified"] == 2, "intact failed")

        results: list[dict[str, str]] = []

        # 1. Altered peak_risk
        d1 = json.loads(json.dumps(base_doc))
        d1["records"][ek1]["peak_risk"] = 0.01
        write_doc(d1)
        results.append(expect_rejected("1_altered_peak_risk", lambda: verify_cache_has_no_raw_substrings(tmp_dir)))

        # 2. Removed span
        d2 = json.loads(json.dumps(base_doc))
        d2["records"][ek1]["viterbi_spans"] = []
        write_doc(d2)
        results.append(expect_rejected("2_removed_span", lambda: verify_cache_has_no_raw_substrings(tmp_dir)))

        # 3. Modified span
        d3 = json.loads(json.dumps(base_doc))
        d3["records"][ek1]["viterbi_spans"][0]["end_byte"] = 7
        write_doc(d3)
        results.append(expect_rejected("3_modified_span", lambda: verify_cache_has_no_raw_substrings(tmp_dir)))

        # 4. Wrong view digest / entry key mismatch
        d4 = json.loads(json.dumps(base_doc))
        rec_copy = d4["records"].pop(ek1)
        d4["records"]["0" * 64] = rec_copy
        write_doc(d4)
        results.append(expect_rejected("4_wrong_view_digest_key", lambda: verify_cache_has_no_raw_substrings(tmp_dir)))

        # 5. Invalid manifest_sha256
        d5 = json.loads(json.dumps(base_doc))
        d5["manifest_sha256"] = "f" * 64
        write_doc(d5)
        results.append(expect_rejected("5_invalid_manifest_sha256", lambda: verify_cache_has_no_raw_substrings(tmp_dir)))

        # 6. Missing record (deleted from manifest AND missing required record AND missing file)
        d6 = json.loads(json.dumps(base_doc))
        del d6["records"][ek2]
        write_doc(d6)
        results.append(expect_rejected("6a_deleted_record_stale_manifest", lambda: verify_cache_has_no_raw_substrings(tmp_dir)))
        d6["manifest_sha256"] = _compute_manifest_sha256(ident, d6["records"])
        write_doc(d6)
        results.append(
            expect_rejected(
                "6b_missing_required_record",
                lambda: verify_cache_has_no_raw_substrings(
                    tmp_dir,
                    expected_identities=[ident],
                    required_views_by_file={fname: {view1, view2}},
                ),
            )
        )
        cache_file.unlink()
        results.append(
            expect_rejected(
                "6c_missing_cache_file",
                lambda: verify_cache_has_no_raw_substrings(tmp_dir, expected_identities=[ident]),
            )
        )

        # 7. Wrong per-record integrity_sha256
        d7 = json.loads(json.dumps(base_doc))
        d7["records"][ek1]["integrity_sha256"] = "e" * 64
        d7["manifest_sha256"] = _compute_manifest_sha256(ident, d7["records"])
        write_doc(d7)
        results.append(expect_rejected("7_wrong_record_integrity_sha256", lambda: verify_cache_has_no_raw_substrings(tmp_dir)))

        # 8. Plaintext string in peak_risk AND bool in peak_risk
        d8a = json.loads(json.dumps(base_doc))
        d8a["records"][ek1]["peak_risk"] = "raw-plaintext"
        write_doc(d8a)
        results.append(expect_rejected("8a_plaintext_string_in_peak_risk", lambda: verify_cache_has_no_raw_substrings(tmp_dir)))
        d8b = json.loads(json.dumps(base_doc))
        d8b["records"][ek1]["peak_risk"] = True
        write_doc(d8b)
        results.append(expect_rejected("8b_bool_in_peak_risk", lambda: verify_cache_has_no_raw_substrings(tmp_dir)))

        # 9. Unknown extra field (and forbidden raw field)
        d9a = json.loads(json.dumps(base_doc))
        d9a["records"][ek1]["extra_note"] = "smuggled"
        write_doc(d9a)
        results.append(expect_rejected("9a_unknown_extra_field", lambda: verify_cache_has_no_raw_substrings(tmp_dir)))
        d9b = json.loads(json.dumps(base_doc))
        d9b["records"][ek1]["sub" + "string"] = "smuggled"
        write_doc(d9b)
        results.append(expect_rejected("9b_forbidden_raw_field", lambda: verify_cache_has_no_raw_substrings(tmp_dir)))

        # Missing expected sibling cache file while another file exists must fail closed.
        write_doc(base_doc)
        missing_sibling = dict(ident, model_sha256="d" * 64)
        results.append(
            expect_rejected(
                "6e_missing_expected_sibling_file",
                lambda: verify_cache_has_no_raw_substrings(tmp_dir, expected_identities=[ident, missing_sibling]),
            )
        )

        # Missing cache directory must fail closed.
        missing_dir = tmp_dir / "nonexistent-cache-dir"
        results.append(expect_rejected("6d_missing_cache_dir", lambda: verify_cache_has_no_raw_substrings(missing_dir)))
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    # Also verify live Rust-produced v3 caches on disk (proving byte-exact Rust <-> Python BLC3 parity).
    live_cache_audit = None
    live_dir = Path(args.cache_dir)
    if live_dir.is_dir() and list(live_dir.glob("*.evcache.json")):
        live_cache_audit = verify_cache_has_no_raw_substrings(live_dir)

    return {
        "self_test_passed": True,
        "python_optimize_flag": not __debug__,
        "corruption_classes_rejected": 9,
        "subcases_rejected": len(results),
        "cases": results,
        "live_rust_cache_parity": live_cache_audit,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Broxy Next-Gen Gate-2 Evaluator v2")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_eval = sub.add_parser("eval", help="Run full 11-set Gate-2 evaluation (Precision + Cascade)")
    p_eval.add_argument("--run-id", required=True)
    p_eval.add_argument("--small-dir", required=True)
    p_eval.add_argument("--base-dir", required=True)
    p_eval.add_argument("--runtime", default=str(DEFAULT_RUNTIME))
    p_eval.add_argument("--cache-dir", default=str(DEFAULT_CACHE_DIR))
    p_eval.add_argument("--workers", type=int, default=6)
    p_eval.add_argument("--cap", type=float, default=0.002)
    p_eval.add_argument("--cold", action="store_true", help="Clear cache directory before running")
    p_eval.add_argument("--out", help="Output JSON report path")

    p_par = sub.add_parser("parity", help="Verify bit-exact live broxy-gate2d parity (cold & warm)")
    p_par.add_argument("--small-dir", required=True)
    p_par.add_argument("--base-dir", required=True)
    p_par.add_argument("--runtime", default=str(DEFAULT_RUNTIME))
    p_par.add_argument("--coefficients", help="Optional coefficients JSON (defaults to sealed R4)")
    p_par.add_argument("--cascade-fit", help="Optional cascade_fit JSON (defaults to sealed R4)")
    p_par.add_argument("--out", help="Output JSON report path")

    p_sw = sub.add_parser("sweep", help="Run instant 25-point temperature Pareto sweep on cached evidence")
    p_sw.add_argument("--small-dir", required=True)
    p_sw.add_argument("--base-dir", required=True)
    p_sw.add_argument("--runtime", default=str(DEFAULT_RUNTIME))
    p_sw.add_argument("--cache-dir", default=str(DEFAULT_CACHE_DIR))
    p_sw.add_argument("--workers", type=int, default=6)
    p_sw.add_argument("--t-min", type=float, default=1.5)
    p_sw.add_argument("--t-max", type=float, default=4.5)
    p_sw.add_argument("--step", type=float, default=0.125)
    p_sw.add_argument("--out", help="Output JSON report path")

    p_st = sub.add_parser("self-test", help="Run fail-closed Python BLC3 cache-integrity self-test (9 corruption classes)")
    p_st.add_argument("--cache-dir", default=str(DEFAULT_CACHE_DIR))

    args = parser.parse_args()
    if args.cmd == "eval":
        res = cmd_eval(args)
    elif args.cmd == "parity":
        res = cmd_parity(args)
    elif args.cmd == "sweep":
        res = cmd_sweep(args)
    elif args.cmd == "self-test":
        res = cmd_self_test(args)
    else:
        raise SystemExit(2)
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
