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
import tomllib
from pathlib import Path
from typing import Any, Callable

REPO = Path(__file__).resolve().parents[2]
ENGINE_DIR = Path(__file__).resolve().parent / "engine"
DEFAULT_TARGET_DIR = Path(os.environ.get("CARGO_TARGET_DIR") or REPO / "target").absolute()
DEFAULT_RUNTIME = REPO / ".broxy/gate2-round2/input/onnxruntime-linux-x64-1.32.0/lib/libonnxruntime.so"
DEFAULT_CACHE_DIR = Path("/dev/shm/broxy-bench-v2-cache")
BARE_E4_TYPES = ("CITY", "COUNTRY", "REGION", "DISTRICT", "URL")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def is_152fz_entity_type(entity_type: str, bare_types: tuple[str, ...] = BARE_E4_TYPES) -> bool:
    return entity_type not in bare_types


def project_152fz_doc(
    entity_types: list[str],
    missing_indices: list[int],
    bare_types: tuple[str, ...] = BARE_E4_TYPES,
    outcome: str | None = None,
) -> tuple[bool, bool]:
    """Unified span-level 152-FZ projection matching Rust `residual_check::project_152fz_doc`.

    Fail-closed parity contract (shared identically by Rust and Python):
    - On sensitive documents (`bool(entity_types)`), `outcome == "BrokenLock"` ALWAYS counts as a
      152-FZ leak regardless of `missing_indices`.
    - On clean documents (`not entity_types`), `BrokenLock` is tracked in `broken_locks`/clean
      failures rather than E4 sensitive leak counts (`(False, False)` when `missing_indices == []`).
    - Any out-of-bounds missing index (`idx < 0` or `idx >= len(entity_types)`) maps to `"UNK"`
      and counts as a 152-FZ leak.
    """
    bare_set = set(bare_types)
    is_sensitive = any(t not in bare_set for t in entity_types)
    broken_lock_leak = outcome == "BrokenLock" and bool(entity_types)
    has_missing_leak = any(
        (entity_types[idx] if 0 <= idx < len(entity_types) else "UNK") not in bare_set
        for idx in missing_indices
    )
    return is_sensitive, broken_lock_leak or has_missing_leak


def _cargo_env(target_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = f"{Path.home() / '.cargo/bin'}:{Path.home() / '.local/bin'}:{env.get('PATH', '')}"
    env["RUSTC_WRAPPER"] = ""
    env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "1")
    env["CARGO_PROFILE_DEV_DEBUG"] = env.get("CARGO_PROFILE_DEV_DEBUG", "0")
    env["CARGO_INCREMENTAL"] = env.get("CARGO_INCREMENTAL", "0")
    env["CARGO_TARGET_DIR"] = str(target_dir)
    return env


def _run_cargo(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    env = dict(kwargs["env"])
    guard_cwd = kwargs.get("cwd", REPO)
    if sys.platform.startswith("linux"):
        subprocess.run(["bash", REPO / "tools/build-slot.sh"], cwd=guard_cwd, env=env, check=True)
    for var in ("CARGO_BUILD_BUILD_DIR", "CARGO_BUILD_TARGET_DIR", "CARGO_BUILD_OUT_DIR"):
        env.pop(var, None)
    run_kwargs = dict(kwargs)
    run_kwargs["env"] = env
    return subprocess.run(cmd, **run_kwargs)


def _iter_manifest_dep_tables(data: dict[str, Any]) -> list[dict[str, Any]]:
    tables: list[dict[str, Any]] = []
    for section in ("dependencies", "build-dependencies", "dev-dependencies"):
        deps = data.get(section)
        if isinstance(deps, dict):
            tables.append(deps)
    targets = data.get("target")
    if isinstance(targets, dict):
        for target_cfg in targets.values():
            if not isinstance(target_cfg, dict):
                continue
            for section in ("dependencies", "build-dependencies", "dev-dependencies"):
                deps = target_cfg.get(section)
                if isinstance(deps, dict):
                    tables.append(deps)
    return tables


def _rel_display(path: Path, repo_resolved: Path) -> str:
    try:
        return str(path.relative_to(repo_resolved))
    except ValueError:
        return str(path)


def _first_symlink_along(base_dir: Path, rel_path: str) -> Path | None:
    """Checks `base_dir` and each component of `rel_path` without following symlinks."""
    cur = base_dir
    if cur.is_symlink():
        return cur
    for part in Path(rel_path).parts:
        cur = cur / part
        if cur.is_symlink():
            return cur
    return None


def _collect_watched_build_inputs(
    manifest_path: Path,
    repo_root: Path,
) -> tuple[list[Path], str | None, list[str]]:
    """Recursively collects all watched inputs for `manifest_path` and flags unsafe/missing paths."""
    repo_resolved = repo_root.resolve()
    if manifest_path.is_symlink() or manifest_path.parent.is_symlink() or not manifest_path.is_file():
        return [], "missing_or_symlink_manifest", [_rel_display(manifest_path, repo_resolved)]

    ws_manifest = repo_root / "Cargo.toml"
    ws_manifest_valid = False
    ws_declared_deps: set[str] = set()
    ws_dep_rel_paths: dict[str, str] = {}
    if ws_manifest.is_symlink():
        return [], "missing_or_symlink_workspace_manifest", [_rel_display(ws_manifest, repo_resolved)]
    if ws_manifest.is_file():
        ws_manifest_valid = True
        ws_data = tomllib.loads(ws_manifest.read_text(encoding="utf-8"))
        for dep_name, spec in ws_data.get("workspace", {}).get("dependencies", {}).items():
            ws_declared_deps.add(dep_name)
            if isinstance(spec, dict) and isinstance(spec.get("path"), str):
                ws_dep_rel_paths[dep_name] = spec["path"]

    inputs: set[Path] = set()
    for top_name in ("Cargo.toml", "Cargo.lock"):
        for candidate in (repo_root / top_name, manifest_path.parent / top_name):
            if candidate.is_symlink():
                return [], "symlinked_build_input", [_rel_display(candidate, repo_resolved)]
            if candidate.is_file():
                inputs.add(candidate.resolve())

    visited: set[Path] = set()
    queue: list[Path] = [manifest_path.parent.resolve()]
    while queue:
        crate_dir = queue.pop(0)
        if crate_dir in visited:
            continue
        if crate_dir.is_symlink():
            return sorted(inputs), "symlinked_build_input", [_rel_display(crate_dir, repo_resolved)]
        manifest = crate_dir / "Cargo.toml"
        if manifest.is_symlink():
            return sorted(inputs), "symlinked_build_input", [_rel_display(manifest, repo_resolved)]
        if not manifest.is_file():
            return sorted(inputs), "missing_or_symlink_dependency_manifest", [_rel_display(manifest, repo_resolved)]
        visited.add(crate_dir)
        inputs.add(manifest.resolve())

        lock_f = crate_dir / "Cargo.lock"
        if lock_f.is_symlink():
            return sorted(inputs), "symlinked_build_input", [_rel_display(lock_f, repo_resolved)]
        if lock_f.is_file():
            inputs.add(lock_f.resolve())

        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        pkg = data.get("package", {})
        build_cfg = pkg.get("build") if isinstance(pkg, dict) else None
        if isinstance(build_cfg, str):
            sym_build = _first_symlink_along(crate_dir, build_cfg)
            if sym_build is not None:
                return sorted(inputs), "symlinked_build_input", [_rel_display(sym_build, repo_resolved)]
            custom_build = crate_dir / build_cfg
            if not custom_build.is_file():
                return sorted(inputs), "missing_custom_build_script", [_rel_display(custom_build, repo_resolved)]
            inputs.add(custom_build.resolve())
        elif build_cfg is not False:
            default_build = crate_dir / "build.rs"
            if default_build.is_symlink():
                return sorted(inputs), "symlinked_build_input", [_rel_display(default_build, repo_resolved)]
            if default_build.is_file():
                inputs.add(default_build.resolve())

        src_dir = crate_dir / "src"
        if src_dir.is_symlink():
            return sorted(inputs), "symlinked_build_input", [_rel_display(src_dir, repo_resolved)]
        if src_dir.is_dir():
            for walk_root, dirnames, filenames in os.walk(src_dir, followlinks=False):
                root_p = Path(walk_root)
                for dname in dirnames:
                    dp = root_p / dname
                    if dp.is_symlink():
                        return sorted(inputs), "symlinked_build_input", [_rel_display(dp, repo_resolved)]
                for fname in filenames:
                    fp = root_p / fname
                    if fp.is_symlink():
                        return sorted(inputs), "symlinked_build_input", [_rel_display(fp, repo_resolved)]
                    if fname.endswith(".rs"):
                        inputs.add(fp.resolve())

        for deps in _iter_manifest_dep_tables(data):
            for dep_name, spec in deps.items():
                if not isinstance(spec, dict):
                    continue
                rel_path = spec.get("path")
                if isinstance(rel_path, str):
                    sym_dep = _first_symlink_along(crate_dir, rel_path)
                    if sym_dep is not None:
                        return sorted(inputs), "symlinked_build_input", [_rel_display(sym_dep, repo_resolved)]
                    dep_dir = (crate_dir / rel_path).resolve()
                    if dep_dir not in visited:
                        queue.append(dep_dir)
                elif spec.get("workspace") is True:
                    if not ws_manifest_valid:
                        return sorted(inputs), "missing_or_symlink_workspace_manifest", [_rel_display(ws_manifest, repo_resolved)]
                    if dep_name not in ws_declared_deps:
                        return sorted(inputs), "missing_workspace_dependency", [dep_name]
                    ws_rel = ws_dep_rel_paths.get(dep_name)
                    if ws_rel is not None:
                        sym_ws_dep = _first_symlink_along(repo_root, ws_rel)
                        if sym_ws_dep is not None:
                            return sorted(inputs), "symlinked_build_input", [_rel_display(sym_ws_dep, repo_resolved)]
                        dep_dir = (repo_root / ws_rel).resolve()
                        if dep_dir not in visited:
                            queue.append(dep_dir)
    return sorted(inputs), None, []


def detect_build_staleness(
    bin_path: Path,
    manifest_path: Path,
    repo_root: Path = REPO,
) -> dict[str, Any]:
    """Checks whether `bin_path` is missing or older than any transitive source/manifest/lock input."""
    watched, unsafe_reason, unsafe_paths = _collect_watched_build_inputs(manifest_path, repo_root)
    if unsafe_reason is not None:
        return {
            "needs_rebuild": True,
            "reason": unsafe_reason,
            "stale_inputs": unsafe_paths,
            "watched_count": len(watched),
        }
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        return {
            "needs_rebuild": True,
            "reason": "binary_missing_or_not_executable",
            "stale_inputs": [],
            "watched_count": len(watched),
        }
    bin_mtime_ns = bin_path.stat().st_mtime_ns
    repo_resolved = repo_root.resolve()
    stale: list[str] = []
    for path in watched:
        if path.stat().st_mtime_ns > bin_mtime_ns:
            stale.append(_rel_display(path, repo_resolved))
    return {
        "needs_rebuild": bool(stale),
        "reason": "stale_inputs_detected" if stale else "up_to_date",
        "stale_inputs": stale,
        "watched_count": len(watched),
    }


def detect_engine_staleness(
    bin_path: Path,
    engine_dir: Path = ENGINE_DIR,
    repo_root: Path = REPO,
) -> dict[str, Any]:
    return detect_build_staleness(bin_path, engine_dir / "Cargo.toml", repo_root=repo_root)


def detect_gate2d_staleness(
    bin_path: Path,
    repo_root: Path = REPO,
) -> dict[str, Any]:
    return detect_build_staleness(
        bin_path,
        repo_root / "crates/broxy-gate2d/Cargo.toml",
        repo_root=repo_root,
    )


def ensure_engine_binary(
    target_dir: Path = DEFAULT_TARGET_DIR,
    no_build: bool = False,
    engine_dir: Path = ENGINE_DIR,
    repo_root: Path = REPO,
    _runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> Path:
    bin_path = target_dir / "release" / "bench-v2-engine"
    if no_build:
        if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
            raise RuntimeError(f"--no-build requested but missing executable bench-v2-engine at {bin_path}")
        return bin_path
    cmd = [
        "cargo",
        "build",
        "--release",
        "--offline",
        "--locked",
        "--manifest-path",
        str(engine_dir / "Cargo.toml"),
    ]
    run_fn = _runner or _run_cargo
    proc = run_fn(cmd, cwd=repo_root, env=_cargo_env(target_dir), capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"failed to build bench-v2-engine:\n{proc.stderr[-2000:]}")
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        raise RuntimeError(f"expected executable engine binary at {bin_path}")
    return bin_path


def ensure_gate2d_binary(
    target_dir: Path = DEFAULT_TARGET_DIR,
    no_build: bool = False,
    repo_root: Path = REPO,
    _runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> Path:
    bin_path = target_dir / "release" / "broxy-gate2d"
    if no_build:
        if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
            raise RuntimeError(f"--no-build requested but missing executable broxy-gate2d at {bin_path}")
        return bin_path
    cmd = [
        "cargo",
        "build",
        "--release",
        "--offline",
        "--locked",
        "--manifest-path",
        str(repo_root / "Cargo.toml"),
        "-p",
        "broxy-gate2d",
        "--bin",
        "broxy-gate2d",
    ]
    run_fn = _runner or _run_cargo
    proc = run_fn(cmd, cwd=repo_root, env=_cargo_env(target_dir), capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"failed to build broxy-gate2d:\n{proc.stderr[-2000:]}")
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        raise RuntimeError(f"expected executable broxy-gate2d binary at {bin_path}")
    return bin_path


def _git_readonly(args: list[str], repo_root: Path = REPO) -> str | None:
    env = os.environ.copy()
    env["GIT_OPTIONAL_LOCKS"] = "0"
    proc = subprocess.run(
        ["git", "--no-optional-locks", *args],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def collect_provenance(
    engine_bin: Path | None = None,
    gate2d_bin: Path | None = None,
    no_build: bool = False,
    repo_root: Path = REPO,
    engine_dir: Path = ENGINE_DIR,
) -> dict[str, Any]:
    git_head = _git_readonly(["rev-parse", "HEAD^{commit}"], repo_root=repo_root)
    git_tree_sha = (
        _git_readonly(["rev-parse", f"{git_head}^{{tree}}"], repo_root=repo_root)
        if git_head
        else None
    )
    git_status = _git_readonly(["status", "--porcelain", "--untracked-files=normal"], repo_root=repo_root)
    engine_sha = sha256_file(engine_bin) if engine_bin and engine_bin.is_file() else None
    gate2d_sha = sha256_file(gate2d_bin) if gate2d_bin and gate2d_bin.is_file() else None
    engine_lock = engine_dir / "Cargo.lock"
    ws_lock = repo_root / "Cargo.lock"
    return {
        "git_head": git_head,
        "git_tree_sha": git_tree_sha,
        "git_dirty": bool(git_status) if git_status is not None else None,
        "engine_sha256": engine_sha,
        "gate2d_sha256": gate2d_sha,
        "engine_lock_sha256": sha256_file(engine_lock) if engine_lock.is_file() else None,
        "workspace_lock_sha256": sha256_file(ws_lock) if ws_lock.is_file() else None,
        "no_build": no_build,
    }


def attach_provenance(payload: dict[str, Any], prov: dict[str, Any]) -> dict[str, Any]:
    payload["git_head"] = prov["git_head"]
    payload["git_tree_sha"] = prov["git_tree_sha"]
    payload["engine_sha256"] = prov["engine_sha256"]
    payload["gate2d_sha256"] = prov["gate2d_sha256"]
    payload["provenance"] = prov
    return payload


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


_VALID_OUTCOMES = frozenset({"Protected", "Leak", "Blocked", "Kept", "Over", "BrokenLock"})


def miss_breakdown(res: dict[str, Any], lab_path: Path, bare: tuple[str, ...] = ()) -> tuple[int, int, dict[str, int], dict[str, int]]:
    if not isinstance(res, dict):
        raise ValueError(f"result payload must be a dict for {lab_path.name} (fail-closed)")
    labs = json.loads(lab_path.read_text(encoding="utf-8"))
    if not isinstance(labs, list):
        raise ValueError(f"labels file {lab_path.name} must contain a JSON list (fail-closed)")
    missing = res.get("missing")
    if not isinstance(missing, list):
        raise ValueError(f"missing must be a list for {lab_path.name} (fail-closed)")
    routes = res.get("routes")
    if not isinstance(routes, list):
        raise ValueError(f"routes/outcomes must be a list for {lab_path.name} (fail-closed)")
    if len(missing) != len(labs) or len(routes) != len(labs):
        raise ValueError(
            f"row count mismatch for {lab_path.name} (fail-closed): "
            f"labels={len(labs)}, missing={len(missing)}, outcomes={len(routes)}"
        )
    bare_set = set(bare)
    raw_types: dict[str, int] = {}
    fz_types: dict[str, int] = {}
    fz_sens = 0
    fz_leaks = 0
    for i, doc_types in enumerate(labs):
        if not isinstance(doc_types, list) or not all(
            type(lbl) is str and bool(lbl.strip()) for lbl in doc_types
        ):
            raise ValueError(
                f"malformed label row at index {i} for {lab_path.name}: {doc_types!r}"
            )
        miss = missing[i]
        if not isinstance(miss, list) or not all(
            _is_strict_int(idx) and 0 <= idx < len(doc_types) for idx in miss
        ):
            raise ValueError(
                f"malformed or out-of-range missing row at index {i} for {lab_path.name}: {miss!r}"
            )
        entry = routes[i]
        if (
            not isinstance(entry, (list, tuple))
            or len(entry) != 2
            or not (_is_strict_int(entry[0]) and 0 <= entry[0] <= 255)
            or type(entry[1]) is not str
            or entry[1] not in _VALID_OUTCOMES
        ):
            raise ValueError(
                f"malformed route/outcome entry at index {i} for {lab_path.name}: {entry!r}"
            )
        outcome = entry[1]
        if not doc_types:
            continue
        is_fz_sens, is_fz_leak = project_152fz_doc(doc_types, miss, bare_types=bare, outcome=outcome)
        if is_fz_sens:
            fz_sens += 1
        if is_fz_leak:
            fz_leaks += 1
        if outcome == "BrokenLock":
            raw_types["BROKEN_LOCK"] = raw_types.get("BROKEN_LOCK", 0) + 1
            fz_types["BROKEN_LOCK"] = fz_types.get("BROKEN_LOCK", 0) + 1
        for idx in miss:
            t = doc_types[idx]
            raw_types[t] = raw_types.get(t, 0) + 1
            if t not in bare_set:
                fz_types[t] = fz_types.get(t, 0) + 1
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
            "broken_locks": c.get("broken_locks", 0),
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
    out["e4_raw_leaks"] = out["e4_raw"]["leaked"]
    out["e4_raw_sensitive"] = out["e4_raw"]["sensitive"]
    out["e4_152fz_leaks"] = e4_l
    out["e4_152fz_sensitive"] = e4_s
    out["e5"] = compact_suite(stage_data["e5"], e5_t)
    out["e6"] = compact_suite(stage_data["e6"], e6_t)
    out["e7"] = compact_suite(stage_data["e7"], e7_t)
    return out


def _posix_raw_path(raw: str | Path) -> Path:
    """Returns an absolute Path preserving '..' and symlinks (no premature lexical collapse)."""
    p = Path(raw)
    return p if p.is_absolute() else Path(os.getcwd()) / p


def _symlink_chain(path: Path, max_hops: int = 40) -> list[Path]:
    """Walks every path component and symlink hop using real OS/POSIX left-to-right semantics."""
    raw = _posix_raw_path(path)
    out: list[Path] = []
    queue = list(raw.parts)
    if queue and queue[0] == "/":
        cur = Path("/")
        queue = queue[1:]
    else:
        cur = Path("/")
    hops = 0
    while queue:
        part = queue.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            cur = cur.parent
            continue
        nxt = cur / part
        if nxt.is_symlink():
            if nxt not in out:
                out.append(nxt)
            hops += 1
            if hops > max_hops:
                raise ValueError(f"too many symlink hops resolving {path}")
            target = Path(os.readlink(nxt))
            if target.is_absolute():
                cur = Path("/")
                tparts = [p for p in target.parts if p != "/"]
            else:
                tparts = list(target.parts)
            queue = tparts + queue
        else:
            cur = nxt
    if cur not in out:
        out.append(cur)
    return out


def _manifest_protected_paths(base: Path, sha_rel: str) -> list[Path]:
    found: list[Path] = []
    if base.is_dir():
        for child in base.iterdir():
            if child.is_symlink() or child.is_file():
                found.append(child)
    manifest = base / sha_rel
    if not manifest.is_file():
        return found
    found.append(manifest)
    for raw in manifest.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            rel = parts[1].lstrip("*")
            found.append(base / rel)
    return found


def _assert_safe_cold_cache_dir(
    cache_dir: Path,
    *,
    small_dir: Path,
    base_dir: Path,
    runtime: Path,
    engine: Path,
    gate2d_bin: Path,
    extra_protected: list[Path] | None = None,
) -> None:
    cache_raw = _posix_raw_path(cache_dir)
    if cache_raw.is_symlink():
        raise ValueError(f"refusing to clear symlink cache_dir {cache_raw}")
    cache_forms = _symlink_chain(cache_raw)
    small_raw = _posix_raw_path(small_dir)
    base_raw = _posix_raw_path(base_dir)
    runtime_raw = _posix_raw_path(runtime)
    raw_guards: list[Path] = [
        REPO,
        REPO / ".broxy/gate2-round45/cal",
        REPO / ".broxy/gate2-round4/e4",
        REPO / ".broxy/gate2-round45/e5",
        REPO / ".broxy/gate2-round5/e6",
        REPO / ".broxy/gate2-round5/e7",
        small_raw,
        base_raw,
        runtime_raw,
        engine,
        gate2d_bin,
    ]
    if extra_protected:
        raw_guards.extend(_posix_raw_path(p) for p in extra_protected)
    for m_base, m_rel in (
        (REPO, ".broxy/gate2-round45/cal/frozen.sha256"),
        (REPO / ".broxy/gate2-round4/e4", "SHA256SUMS"),
        (REPO / ".broxy/gate2-round45/e5", "SHA256SUMS"),
        (REPO / ".broxy/gate2-round5/e6", "SHA256SUMS"),
        (REPO / ".broxy/gate2-round5/e7", "SHA256SUMS"),
        (small_raw, "outputs.sha256"),
        (base_raw, "outputs.sha256"),
    ):
        raw_guards.extend(_manifest_protected_paths(m_base, m_rel))
    protected: list[Path] = []
    for item in raw_guards:
        for hop in _symlink_chain(item):
            protected.append(hop)
            if item in (runtime_raw, engine, gate2d_bin) and (not hop.is_dir() or hop.is_symlink()):
                protected.append(hop.parent)
    for cpath in cache_forms:
        for guard in protected:
            if cpath == guard or cpath in guard.parents or guard in cpath.parents:
                raise ValueError(f"refusing to clear cache_dir {cpath} overlapping {guard}")


def _is_lower_hex(value: Any, length: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == length
        and all(ch in "0123456789abcdef" for ch in value)
    )


def _is_valid_evcache_file(entry: Path) -> bool:
    if entry.is_symlink() or not entry.is_file():
        return False
    suffix = ".evcache.json"
    if not entry.name.endswith(suffix) or not _is_lower_hex(entry.name[: -len(suffix)], 24):
        return False
    try:
        validate_cache_file(entry, expected_min_records=0)
    except (RuntimeError, OSError, UnicodeDecodeError):
        return False
    return True


def _clear_cold_cache_dir(
    cache_dir: Path,
    *,
    small_dir: Path,
    base_dir: Path,
    runtime: Path,
    engine: Path,
    gate2d_bin: Path,
    extra_protected: list[Path] | None = None,
) -> None:
    cache_raw = _posix_raw_path(cache_dir)
    _assert_safe_cold_cache_dir(
        cache_raw,
        small_dir=small_dir,
        base_dir=base_dir,
        runtime=runtime,
        engine=engine,
        gate2d_bin=gate2d_bin,
        extra_protected=extra_protected,
    )
    if not cache_raw.exists():
        return
    if cache_raw.is_symlink() or not cache_raw.is_dir():
        raise ValueError(f"refusing to clear non-directory cache_dir {cache_raw}")
    for entry in list(cache_raw.iterdir()):
        if _is_valid_evcache_file(entry):
            entry.unlink()


def cmd_eval(args: argparse.Namespace) -> dict[str, Any]:
    small_raw = _posix_raw_path(args.small_dir)
    base_raw = _posix_raw_path(args.base_dir)
    runtime_raw = _posix_raw_path(args.runtime)
    cache_raw = _posix_raw_path(args.cache_dir)
    small_dir = small_raw.resolve()
    base_dir = base_raw.resolve()
    runtime_path = runtime_raw.resolve()
    no_build = bool(getattr(args, "no_build", False))
    verify_corpora_and_models(small_dir, base_dir)
    engine = ensure_engine_binary(no_build=no_build)
    gate2d_bin = ensure_gate2d_binary(no_build=no_build)
    if args.cold:
        _clear_cold_cache_dir(
            cache_raw,
            small_dir=small_raw,
            base_dir=base_raw,
            runtime=runtime_raw,
            engine=engine,
            gate2d_bin=gate2d_bin,
        )
    prov = collect_provenance(engine_bin=engine, gate2d_bin=gate2d_bin, no_build=no_build)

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
            "--runtime", str(runtime_path),
            "--cache-dir", str(cache_raw),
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
        cache_raw,
        expected_identities=[small_id, base_id],
        expected_min_records=expected_min,
    )
    result = attach_provenance({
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
    }, prov)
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
    no_build = bool(getattr(args, "no_build", False))
    engine = ensure_engine_binary(no_build=no_build)
    gate2d_bin = ensure_gate2d_binary(no_build=no_build)
    prov = collect_provenance(engine_bin=engine, gate2d_bin=gate2d_bin, no_build=no_build)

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

    summary = attach_provenance({
        "cases_per_policy": len(cases),
        "policies_verified": 3,
        "total_comparisons_cold_and_warm": len(cases) * 3 * 2,
        "all_passed": bool(rep_prec["passed"] and rep_cas["passed"] and rep_bnd["passed"]),
        "wall_ms": wall_ms,
        "precision": rep_prec,
        "cascade": rep_cas,
        "boundary_cut_0_05": rep_bnd,
    }, prov)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return summary


def cmd_sweep(args: argparse.Namespace) -> dict[str, Any]:
    if not (math.isfinite(args.t_min) and math.isfinite(args.t_max) and math.isfinite(args.step)):
        raise ValueError("sweep parameters must be finite numbers")
    if args.step <= 0.0:
        raise ValueError(f"sweep step must be strictly positive (got {args.step})")
    if args.t_min <= 0.0 or args.t_min > args.t_max:
        raise ValueError(f"invalid sweep range [{args.t_min}, {args.t_max}]")
    no_build = bool(getattr(args, "no_build", False))
    engine = ensure_engine_binary(no_build=no_build)
    gate2d_bin = ensure_gate2d_binary(no_build=no_build)
    prov = collect_provenance(engine_bin=engine, gate2d_bin=gate2d_bin, no_build=no_build)
    with tempfile.NamedTemporaryFile(dir="/dev/shm", suffix=".json", delete=False) as tf:
        tmp_out = Path(tf.name)
    try:
        cmd = [
            str(engine),
            "sweep-temp",
            "--repo", str(REPO),
            "--small-dir", str(_posix_raw_path(args.small_dir).resolve()),
            "--base-dir", str(_posix_raw_path(args.base_dir).resolve()),
            "--runtime", str(_posix_raw_path(args.runtime).resolve()),
            "--cache-dir", str(_posix_raw_path(args.cache_dir)),
            "--workers", str(args.workers),
            "--t-min", str(args.t_min),
            "--t-max", str(args.t_max),
            "--step", str(args.step),
            "--out", str(tmp_out),
        ]
        proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"sweep-temp failed:\n{proc.stderr}")
        res = attach_provenance(json.loads(tmp_out.read_text(encoding="utf-8")), prov)
    finally:
        tmp_out.unlink(missing_ok=True)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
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

    tmp_dir = Path(tempfile.mkdtemp(prefix="eval-v2-cache-st-"))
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

    # Offline Cargo freshness regression: all 3/3 Astra external path-dep & lockfile mtime cases.
    freshness_cases = _self_test_cargo_freshness()
    _self_test_cold_cache_guards()

    # Unified 152-FZ span projection check on R4's E4 indices 6, 15, 21 + real miss 26 + BrokenLock + OOB.
    _require(project_152fz_doc(["URL"], [0]) == (False, False), "E4 idx 6 URL projection failed")
    _require(project_152fz_doc(["REGION"], [0]) == (False, False), "E4 idx 15 REGION projection failed")
    _require(project_152fz_doc(["URL", "IP_ADDRESS"], [0]) == (True, False), "E4 idx 21 partial URL miss failed")
    _require(project_152fz_doc(["URL", "IP_ADDRESS"], [1]) == (True, True), "E4 idx 21 IP miss failed")
    _require(project_152fz_doc(["STREET"], [0]) == (True, True), "E4 idx 26 STREET miss failed")
    _require(project_152fz_doc(["STREET"], [], outcome="BrokenLock") == (True, True), "BrokenLock empty missing must leak")
    _require(project_152fz_doc(["URL"], [], outcome="BrokenLock") == (False, True), "BrokenLock bare doc must leak")
    _require(project_152fz_doc([], [], outcome="BrokenLock") == (False, False), "clean BrokenLock must not count as E4 leak")
    _require(project_152fz_doc(["CITY"], [1]) == (False, True), "OOB missing index must fail closed")

    with tempfile.NamedTemporaryFile(suffix="-eval-e4-lab.json", mode="w", delete=False) as tf:
        e4_lab_tmp = Path(tf.name)
        json.dump([["STREET"], ["CITY", "PERSON"], ["URL"], []], tf)
    try:
        mb_sens, mb_leaks, mb_fz_t, mb_raw_t = miss_breakdown(
            {"missing": [[], [1], [0], []], "routes": [[65, "BrokenLock"], [65, "Leak"], [65, "Leak"], [65, "BrokenLock"]]},
            e4_lab_tmp,
            BARE_E4_TYPES,
        )
        _require(mb_sens == 2 and mb_leaks == 2, f"miss_breakdown BrokenLock/clean mismatch: sens={mb_sens}, leaks={mb_leaks}")
        _require(mb_fz_t == {"BROKEN_LOCK": 1, "PERSON": 1}, f"unexpected fz_types: {mb_fz_t}")
        _require(mb_raw_t == {"BROKEN_LOCK": 1, "PERSON": 1, "URL": 1}, f"unexpected raw_types: {mb_raw_t}")

        # P1 #3 regression: length mismatches AND malformed row/entry types MUST fail closed
        # (before skipping clean/empty-label rows!).
        for bad_label, bad_res in (
            ("short_outcomes", {"missing": [[], [], [], []], "routes": [[65, "Protected"], [65, "Protected"], [65, "Protected"]]}),
            ("extra_outcome_broken_lock", {"missing": [[], [], [], [], []], "routes": [[65, "Protected"], [65, "Protected"], [65, "Protected"], [65, "Kept"], [65, "BrokenLock"]]}),
            ("missing_routes_key", {"missing": [[], [], [], []]}),
            ("short_missing", {"missing": [[], [], []], "routes": [[65, "Protected"], [65, "Protected"], [65, "Protected"], [65, "Kept"]]}),
            ("malformed_route_entry", {"missing": [[], [], [], []], "routes": [[65, "Protected"], [65, "Protected"], [65, "Protected"], [65]]}),
            ("trailing_ws_outcome", {"missing": [[], [], [], []], "routes": [[65, "BrokenLock "], [65, "Protected"], [65, "Protected"], [65, "Kept"]]}),
            ("unknown_outcome_enum", {"missing": [[], [], [], []], "routes": [[65, "Protected"], [65, "Protected"], [65, "Protected"], [65, "UnknownOutcome"]]}),
            ("bool_route_byte", {"missing": [[], [], [], []], "routes": [[True, "Protected"], [65, "Protected"], [65, "Protected"], [65, "Kept"]]}),
            ("oob_route_byte_hi", {"missing": [[], [], [], []], "routes": [[256, "Protected"], [65, "Protected"], [65, "Protected"], [65, "Kept"]]}),
            ("oob_route_byte_neg", {"missing": [[], [], [], []], "routes": [[-1, "Protected"], [65, "Protected"], [65, "Protected"], [65, "Kept"]]}),
            ("dict_missing_row", {"missing": [{}, [], [], []], "routes": [[65, "Leak"], [65, "Protected"], [65, "Protected"], [65, "Kept"]]}),
            ("dict_missing_on_clean_row", {"missing": [[], [], [], {}], "routes": [[65, "Protected"], [65, "Protected"], [65, "Protected"], [65, "Kept"]]}),
            ("bool_missing_index", {"missing": [[False], [], [], []], "routes": [[65, "Leak"], [65, "Protected"], [65, "Protected"], [65, "Kept"]]}),
            ("oob_missing_index_hi", {"missing": [[1], [], [], []], "routes": [[65, "Leak"], [65, "Protected"], [65, "Protected"], [65, "Kept"]]}),
            ("oob_missing_index_neg", {"missing": [[-1], [], [], []], "routes": [[65, "Leak"], [65, "Protected"], [65, "Protected"], [65, "Kept"]]}),
            ("missing_index_on_clean_row", {"missing": [[], [], [], [0]], "routes": [[65, "Protected"], [65, "Protected"], [65, "Protected"], [65, "Kept"]]}),
        ):
            try:
                miss_breakdown(bad_res, e4_lab_tmp, BARE_E4_TYPES)
            except ValueError:
                pass
            else:
                raise RuntimeError(f"miss_breakdown failed to reject {bad_label} (fail-open)")

        # Malformed label rows (including Astra reproducers [null], [["STREET"]] + trailing-ws/dict).
        for bad_lab_name, bad_labs, bad_res in (
            ("null_label_row", [None], {"missing": [[]], "routes": [[65, "BrokenLock"]]}),
            ("non_str_label_elem", [[123]], {"missing": [[]], "routes": [[65, "Leak"]]}),
            ("blank_label_elem", [["  "]], {"missing": [[]], "routes": [[65, "Leak"]]}),
            ("astra_trailing_ws_broken_lock", [["STREET"]], {"missing": [[]], "routes": [[65, "BrokenLock "]]}),
            ("astra_dict_missing", [["STREET"]], {"missing": [{}], "routes": [[65, "Leak"]]}),
        ):
            e4_lab_tmp.write_text(json.dumps(bad_labs), encoding="utf-8")
            try:
                miss_breakdown(bad_res, e4_lab_tmp, BARE_E4_TYPES)
            except ValueError:
                pass
            else:
                raise RuntimeError(f"miss_breakdown failed to reject {bad_lab_name} (fail-open)")
    finally:
        e4_lab_tmp.unlink(missing_ok=True)

    # Also verify live Rust-produced v3 caches on disk (proving byte-exact Rust <-> Python BLC3 parity).
    live_cache_audit = None
    live_dir = Path(args.cache_dir)
    if live_dir.is_dir() and list(live_dir.glob("*.evcache.json")):
        live_cache_audit = verify_cache_has_no_raw_substrings(live_dir)

    engine_existing = DEFAULT_TARGET_DIR / "release" / "bench-v2-engine"
    gate2d_existing = DEFAULT_TARGET_DIR / "release" / "broxy-gate2d"
    prov = collect_provenance(
        engine_bin=engine_existing if engine_existing.is_file() else None,
        gate2d_bin=gate2d_existing if gate2d_existing.is_file() else None,
        no_build=True,
    )
    return attach_provenance({
        "self_test_passed": True,
        "python_optimize_flag": not __debug__,
        "corruption_classes_rejected": 9,
        "subcases_rejected": len(results),
        "cases": results,
        "cargo_freshness_cases": freshness_cases,
        "cargo_freshness_passed": f"{len(freshness_cases)}/{len(freshness_cases)}",
        "live_rust_cache_parity": live_cache_audit,
    }, prov)


def _self_test_cargo_freshness() -> list[dict[str, Any]]:
    """Proves modifying external path deps, lockfile, custom build script, target deps, symlinks, or missing manifest triggers rebuild detection."""
    sandbox = Path(tempfile.mkdtemp(prefix="eval-v2-freshness-st-"))
    try:
        repo_mock = sandbox / "repo"
        eng_dir = repo_mock / "tools/bench_v2/engine"
        g2_dir = repo_mock / "crates/broxy-gate2d"
        ru_dir = repo_mock / "crates/broxy-ru-pii"
        tgt_dep_dir = repo_mock / "crates/broxy-target-dep"
        ws_dep_dir = repo_mock / "crates/broxy-ws-dep"
        tgt_dir = sandbox / "target"
        (eng_dir / "src").mkdir(parents=True)
        (g2_dir / "src/domain").mkdir(parents=True)
        (g2_dir / "scripts").mkdir(parents=True)
        (ru_dir / "src").mkdir(parents=True)
        (tgt_dep_dir / "src").mkdir(parents=True)
        (ws_dep_dir / "src").mkdir(parents=True)
        (tgt_dir / "release").mkdir(parents=True)

        ws_toml_text = (
            '[workspace]\nmembers = ["crates/broxy-gate2d", "crates/broxy-ru-pii", "crates/broxy-target-dep", "crates/broxy-ws-dep"]\n'
            '[workspace.dependencies]\nbroxy-ws-dep = { path = "crates/broxy-ws-dep" }\n'
        )
        ws_toml = repo_mock / "Cargo.toml"
        ws_toml.write_text(ws_toml_text, encoding="utf-8")
        (repo_mock / "Cargo.lock").write_text("# mock root lock\n", encoding="utf-8")
        custom_build_rs = g2_dir / "scripts/custom_build.rs"
        custom_build_rs.write_text("fn main() {}\n", encoding="utf-8")
        (g2_dir / "Cargo.toml").write_text(
            '[package]\nname = "broxy-gate2d"\nversion = "0.1.0"\nbuild = "scripts/custom_build.rs"\n'
            '[dependencies]\nbroxy-ru-pii = { path = "../broxy-ru-pii" }\n'
            'broxy-ws-dep = { workspace = true }\n'
            '[target.\'cfg(unix)\'.dependencies]\nbroxy-target-dep = { path = "../broxy-target-dep" }\n',
            encoding="utf-8",
        )
        adjudicate_rs = g2_dir / "src/domain/adjudicate.rs"
        adjudicate_rs.write_text("pub fn harmless_residual(_: &str) -> bool { true }\n", encoding="utf-8")
        (ru_dir / "Cargo.toml").write_text('[package]\nname = "broxy-ru-pii"\nversion = "0.1.0"\n', encoding="utf-8")
        ru_lib_rs = ru_dir / "src/lib.rs"
        ru_lib_rs.write_text("pub fn normalize() {}\n", encoding="utf-8")
        (tgt_dep_dir / "Cargo.toml").write_text('[package]\nname = "broxy-target-dep"\nversion = "0.1.0"\n', encoding="utf-8")
        tgt_dep_lib_rs = tgt_dep_dir / "src/lib.rs"
        tgt_dep_lib_rs.write_text("pub fn unix_only() {}\n", encoding="utf-8")
        (ws_dep_dir / "Cargo.toml").write_text('[package]\nname = "broxy-ws-dep"\nversion = "0.1.0"\n', encoding="utf-8")
        ws_dep_lib_rs = ws_dep_dir / "src/lib.rs"
        ws_dep_lib_rs.write_text("pub fn ws_dep() {}\n", encoding="utf-8")
        (eng_dir / "Cargo.toml").write_text(
            '[package]\nname = "bench-v2-engine"\nversion = "0.1.0"\n'
            '[dependencies]\nbroxy-gate2d = { path = "../../../crates/broxy-gate2d" }\n'
            'broxy-ru-pii = { path = "../../../crates/broxy-ru-pii" }\n',
            encoding="utf-8",
        )
        eng_lock = eng_dir / "Cargo.lock"
        eng_lock.write_text("# mock engine lock\n", encoding="utf-8")
        (eng_dir / "src/main.rs").write_text("fn main() {}\n", encoding="utf-8")

        base_ns = int(time.time() * 1_000_000_000) - 60_000_000_000
        for f in repo_mock.rglob("*"):
            if f.is_file():
                os.utime(f, ns=(base_ns, base_ns))

        mock_bin = tgt_dir / "release/bench-v2-engine"
        mock_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(mock_bin, 0o755)
        bin_ns = base_ns + 10_000_000_000
        os.utime(mock_bin, ns=(bin_ns, bin_ns))

        baseline = detect_engine_staleness(mock_bin, engine_dir=eng_dir, repo_root=repo_mock)
        _require(baseline["needs_rebuild"] is False, f"fresh baseline marked stale: {baseline}")

        mtime_targets = [
            ("1_gate2d_adjudicate_rs", adjudicate_rs, "crates/broxy-gate2d/src/domain/adjudicate.rs"),
            ("2_ru_pii_lib_rs", ru_lib_rs, "crates/broxy-ru-pii/src/lib.rs"),
            ("3_engine_cargo_lock", eng_lock, "tools/bench_v2/engine/Cargo.lock"),
            ("4_custom_build_script", custom_build_rs, "crates/broxy-gate2d/scripts/custom_build.rs"),
            ("5_target_specific_dep", tgt_dep_lib_rs, "crates/broxy-target-dep/src/lib.rs"),
        ]
        out: list[dict[str, Any]] = []
        newer_ns = bin_ns + 2_000_000_000
        for label, path, rel in mtime_targets:
            os.utime(path, ns=(newer_ns, newer_ns))
            probe = detect_engine_staleness(mock_bin, engine_dir=eng_dir, repo_root=repo_mock)
            _require(probe["needs_rebuild"] is True, f"{label} failed to trigger needs_rebuild")
            _require(rel in probe["stale_inputs"], f"{label} missing {rel} in {probe['stale_inputs']}")
            cargo_calls: list[list[str]] = []

            def fake_cargo(cmd, **kwargs):
                cargo_calls.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, "", "")

            resolved = ensure_engine_binary(
                target_dir=tgt_dir,
                no_build=False,
                engine_dir=eng_dir,
                repo_root=repo_mock,
                _runner=fake_cargo,
            )
            _require(resolved == mock_bin, f"{label} returned wrong binary path")
            _require(
                len(cargo_calls) == 1
                and "--offline" in cargo_calls[0]
                and "--locked" in cargo_calls[0]
                and "--release" in cargo_calls[0],
                f"{label} did not invoke real Cargo freshness build: {cargo_calls}",
            )
            os.utime(path, ns=(base_ns, base_ns))
            out.append({"case": label, "needs_rebuild": probe["needs_rebuild"], "stale_inputs": probe["stale_inputs"], "cargo_invoked": True})

        # Case 6: Symlinked source dir inside src/ MUST fail closed with needs_rebuild=True.
        ext_dir = sandbox / "external_src"
        ext_dir.mkdir()
        (ext_dir / "hidden.rs").write_text("pub fn sneaky() {}\n", encoding="utf-8")
        sym_dir = ru_dir / "src/linked_mod"
        sym_dir.symlink_to(ext_dir)
        sym_probe = detect_engine_staleness(mock_bin, engine_dir=eng_dir, repo_root=repo_mock)
        _require(
            sym_probe["needs_rebuild"] is True and sym_probe["reason"] == "symlinked_build_input",
            f"6_symlinked_src_dir failed closed check: {sym_probe}",
        )
        sym_dir.unlink()
        out.append({"case": "6_symlinked_src_dir", "needs_rebuild": sym_probe["needs_rebuild"], "reason": sym_probe["reason"], "stale_inputs": sym_probe["stale_inputs"]})

        # Case 7: Missing root manifest MUST fail closed with needs_rebuild=True.
        miss_probe = detect_build_staleness(mock_bin, repo_mock / "nonexistent/Cargo.toml", repo_root=repo_mock)
        _require(
            miss_probe["needs_rebuild"] is True and miss_probe["reason"] == "missing_or_symlink_manifest",
            f"7_missing_manifest failed closed check: {miss_probe}",
        )
        out.append({"case": "7_missing_manifest", "needs_rebuild": miss_probe["needs_rebuild"], "reason": miss_probe["reason"], "stale_inputs": miss_probe["stale_inputs"]})

        # Case 8: Symlinked inherited [workspace.dependencies] path MUST fail closed with symlinked_build_input.
        ws_ext = sandbox / "external_ws_dep"
        shutil.move(str(ws_dep_dir), str(ws_ext))
        ws_dep_dir.symlink_to(ws_ext)
        sym_ws_probe = detect_engine_staleness(mock_bin, engine_dir=eng_dir, repo_root=repo_mock)
        _require(
            sym_ws_probe["needs_rebuild"] is True and sym_ws_probe["reason"] == "symlinked_build_input",
            f"8_symlinked_workspace_dep failed closed check: {sym_ws_probe}",
        )
        ws_dep_dir.unlink()
        shutil.move(str(ws_ext), str(ws_dep_dir))
        out.append({"case": "8_symlinked_workspace_dep", "needs_rebuild": sym_ws_probe["needs_rebuild"], "reason": sym_ws_probe["reason"], "stale_inputs": sym_ws_probe["stale_inputs"]})

        # Case 9: Deleted workspace root Cargo.toml when a crate uses { workspace = true } MUST fail closed.
        os.utime(ws_dep_lib_rs, ns=(newer_ns, newer_ns))
        ws_toml.unlink()
        del_ws_probe = detect_engine_staleness(mock_bin, engine_dir=eng_dir, repo_root=repo_mock)
        _require(
            del_ws_probe["needs_rebuild"] is True and del_ws_probe["reason"] == "missing_or_symlink_workspace_manifest",
            f"9_deleted_workspace_manifest failed closed check: {del_ws_probe}",
        )
        ws_toml.write_text(ws_toml_text, encoding="utf-8")
        os.utime(ws_toml, ns=(base_ns, base_ns))
        os.utime(ws_dep_lib_rs, ns=(base_ns, base_ns))
        out.append({"case": "9_deleted_workspace_manifest", "needs_rebuild": del_ws_probe["needs_rebuild"], "reason": del_ws_probe["reason"], "stale_inputs": del_ws_probe["stale_inputs"]})

        # Verify explicit --no-build skips Cargo while default always calls Cargo even when mtimes match.
        spy_calls: list[list[str]] = []

        def spy_runner(cmd, **kwargs):
            spy_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        ensure_engine_binary(target_dir=tgt_dir, no_build=True, engine_dir=eng_dir, repo_root=repo_mock, _runner=spy_runner)
        _require(len(spy_calls) == 0, f"--no-build unexpectedly invoked Cargo: {spy_calls}")
        ensure_engine_binary(target_dir=tgt_dir, no_build=False, engine_dir=eng_dir, repo_root=repo_mock, _runner=spy_runner)
        _require(len(spy_calls) == 1, f"default mode skipped Cargo freshness check: {spy_calls}")
        return out
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)


def _self_test_cold_cache_guards() -> None:
    sandbox = Path(tempfile.mkdtemp(prefix="eval-v2-cold-st-"))
    try:
        ext_model_dir = sandbox / "ext_model"
        ext_model_dir.mkdir()
        ext_model = ext_model_dir / "model.onnx"
        ext_model.write_bytes(b"MODEL_BYTES")
        small = sandbox / "small"
        small.mkdir()
        (small / "model.onnx").symlink_to(ext_model)
        (small / "outputs.sha256").write_text("0" * 64 + "  model.onnx\n", encoding="utf-8")
        base = sandbox / "base"
        base.mkdir()

        # Two-hop runtime symlink chain: hop1_dir/rt.so -> hop2_dir/rt.so -> real_rt_dir/rt.so
        real_rt_dir = sandbox / "real_rt"
        real_rt_dir.mkdir()
        real_rt = real_rt_dir / "libonnxruntime.so"
        real_rt.write_bytes(b"RT")
        hop2_dir = sandbox / "hop2_rt"
        hop2_dir.mkdir()
        hop2 = hop2_dir / "libonnxruntime.so"
        hop2.symlink_to(real_rt)
        hop1_dir = sandbox / "hop1_rt"
        hop1_dir.mkdir()
        hop1 = hop1_dir / "libonnxruntime.so"
        hop1.symlink_to(hop2)

        bins_real = sandbox / "bins_real"
        bins_real.mkdir()
        eng_real = bins_real / "engine"
        g2_real = bins_real / "gate2d"
        eng_real.write_bytes(b"E")
        g2_real.write_bytes(b"G")
        bins_link_dir = sandbox / "target/release"
        bins_link_dir.mkdir(parents=True)
        eng_link = bins_link_dir / "engine"
        g2_link = bins_link_dir / "gate2d"
        eng_link.symlink_to(eng_real)
        g2_link.symlink_to(g2_real)

        for bad in (ext_model_dir, small, hop2_dir, hop1_dir, real_rt_dir, bins_link_dir, bins_real):
            try:
                _clear_cold_cache_dir(
                    bad,
                    small_dir=small,
                    base_dir=base,
                    runtime=hop1,
                    engine=eng_link,
                    gate2d_bin=g2_link,
                )
            except ValueError:
                pass
            else:
                raise RuntimeError(f"cold cache guard failed to block {bad}")
        _require(ext_model.read_bytes() == b"MODEL_BYTES", "external symlinked model deleted")
        _require(hop2.is_symlink(), "intermediate runtime symlink deleted")

        # Disjoint cache dir removes ONLY strictly valid BLC3 *.evcache.json files, preserving
        # unrelated files AND malformed/tampered caches rejected by validate_cache_file.
        def make_valid_blc3(directory: Path, ident: dict[str, Any]) -> Path:
            view = hashlib.sha256(f"view-{ident['model_sha256']}".encode("utf-8")).hexdigest()
            ek = _entry_key_hex(ident, view)
            rec: dict[str, Any] = {
                "norm_view_sha256": view,
                "peak_risk": 0.25,
                "chunk_risk_logits": [[0.1, -0.1]],
                "viterbi_spans": [],
                "n_tokens": 4,
                "infer_us": 100,
                "integrity_sha256": "",
            }
            rec["integrity_sha256"] = _compute_record_integrity(ident, rec, "cold-st")
            recs = {ek: rec}
            doc = {
                "version": 3,
                "identity": ident,
                "manifest_sha256": _compute_manifest_sha256(ident, recs),
                "records": recs,
            }
            path = directory / f"{_model_key_hex(ident)[:24]}.evcache.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            return path

        good_cache = sandbox / "disjoint_cache"
        good_cache.mkdir()
        valid_id = {
            "model_sha256": "0" * 64,
            "bio_policy_sha256": "1" * 64,
            "tokenizer_sha256": "2" * 64,
            "runtime_id": "ort",
            "max_len": 512,
            "overlap": 64,
        }
        valid_ev = make_valid_blc3(good_cache, valid_id)
        # Tampered BLC3 cache: passes loose top-level schema but fails validate_cache_file!
        tampered_id = dict(valid_id, model_sha256="9" * 64)
        tampered_ev = make_valid_blc3(good_cache, tampered_id)
        tampered_doc = json.loads(tampered_ev.read_text(encoding="utf-8"))
        tampered_doc["manifest_sha256"] = "3" * 64
        tampered_ev.write_text(json.dumps(tampered_doc), encoding="utf-8")
        # Wrong filename prefix for identity (also fails validate_cache_file).
        wrong_name_ev = good_cache / ("a" * 24 + ".evcache.json")
        wrong_name_ev.write_text(
            json.dumps({"version": 3, "identity": valid_id, "manifest_sha256": _compute_manifest_sha256(valid_id, {}), "records": {}}),
            encoding="utf-8",
        )
        fake_ev = good_cache / ("b" * 24 + ".evcache.json")
        fake_ev.write_text(
            json.dumps({"identity": None, "manifest_sha256": False, "records": "notes", "owner": "not a cache"}),
            encoding="utf-8",
        )
        sentinel = good_cache / "sentinel.txt"
        sentinel.write_text("KEEP", encoding="utf-8")
        _clear_cold_cache_dir(
            good_cache,
            small_dir=small,
            base_dir=base,
            runtime=hop1,
            engine=eng_link,
            gate2d_bin=g2_link,
        )
        _require(not valid_ev.exists(), "strictly valid BLC3 .evcache.json was not cleared")
        _require(tampered_ev.exists(), "tampered BLC3 cache rejected by validator was silently deleted")
        _require(wrong_name_ev.exists(), "mismatched-filename cache rejected by validator was silently deleted")
        _require(fake_ev.exists(), "invalid-schema JSON with matching keys was deleted")
        _require(sentinel.read_text(encoding="utf-8") == "KEEP", "unrelated sentinel deleted")

        # P1 #1 regression: a/link/../cache (where a/link -> b/child) MUST follow real OS/POSIX
        # semantics (b/cache, NOT a/cache via premature lexical normalization!).
        dir_a = sandbox / "dir_a"
        dir_b = sandbox / "dir_b"
        a_cache = dir_a / "cache"
        b_child = dir_b / "child"
        b_cache = dir_b / "cache"
        a_cache.mkdir(parents=True)
        b_child.mkdir(parents=True)
        b_cache.mkdir(parents=True)
        (dir_a / "link").symlink_to(b_child)
        a_id = dict(valid_id, model_sha256="7" * 64)
        b_id = dict(valid_id, model_sha256="8" * 64)
        a_ev = make_valid_blc3(a_cache, a_id)
        b_ev = make_valid_blc3(b_cache, b_id)
        posix_cache_path = dir_a / "link" / ".." / "cache"
        # Case 1: When b/cache is safe and a/cache is unrelated (even protected!), a/link/../cache
        # resolves to b/cache, clears b_ev, and leaves a_ev untouched.
        _clear_cold_cache_dir(
            posix_cache_path,
            small_dir=a_cache,
            base_dir=base,
            runtime=hop1,
            engine=eng_link,
            gate2d_bin=g2_link,
        )
        _require(not b_ev.exists(), "POSIX target b/cache valid evcache was not cleared")
        _require(a_ev.exists(), "lexical decoy a/cache was wrongly touched instead of POSIX b/cache")
        # Case 2: When b/cache IS protected (small_dir), a/link/../cache MUST fail closed and
        # delete 0 files in b/cache!
        b_ev2 = make_valid_blc3(b_cache, b_id)
        try:
            _clear_cold_cache_dir(
                posix_cache_path,
                small_dir=b_cache,
                base_dir=base,
                runtime=hop1,
                engine=eng_link,
                gate2d_bin=g2_link,
            )
        except ValueError:
            pass
        else:
            raise RuntimeError("a/link/../cache resolving to protected b/cache was not blocked")
        _require(b_ev2.exists(), "protected b/cache file deleted via a/link/../cache")

        # Manifest entry using symlink + '..' into cache dir must be blocked before unlinking.
        sub_in_cache = good_cache / "sub"
        sub_in_cache.mkdir()
        pinned_id = dict(valid_id, model_sha256="c" * 64)
        pinned_ev = make_valid_blc3(good_cache, pinned_id)
        refs_dir = small / "refs"
        refs_dir.mkdir()
        (refs_dir / "alias").symlink_to(sub_in_cache)
        (small / "outputs.sha256").write_text(
            f"{'0' * 64}  model.onnx\n{'5' * 64}  refs/alias/../{pinned_ev.name}\n",
            encoding="utf-8",
        )
        try:
            _clear_cold_cache_dir(
                good_cache,
                small_dir=small,
                base_dir=base,
                runtime=hop1,
                engine=eng_link,
                gate2d_bin=g2_link,
            )
        except ValueError:
            pass
        else:
            raise RuntimeError("manifest symlink + '..' into cache dir was not blocked")
        _require(pinned_ev.exists(), "verified manifest file reached via symlink + '..' was deleted")
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)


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
    p_eval.add_argument("--no-build", action="store_true", help="Skip Cargo freshness builds (require prebuilt binaries)")
    p_eval.add_argument("--out", help="Output JSON report path")

    p_par = sub.add_parser("parity", help="Verify bit-exact live broxy-gate2d parity (cold & warm)")
    p_par.add_argument("--small-dir", required=True)
    p_par.add_argument("--base-dir", required=True)
    p_par.add_argument("--runtime", default=str(DEFAULT_RUNTIME))
    p_par.add_argument("--coefficients", help="Optional coefficients JSON (defaults to sealed R4)")
    p_par.add_argument("--cascade-fit", help="Optional cascade_fit JSON (defaults to sealed R4)")
    p_par.add_argument("--no-build", action="store_true", help="Skip Cargo freshness builds (require prebuilt binaries)")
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
    p_sw.add_argument("--no-build", action="store_true", help="Skip Cargo freshness builds (require prebuilt binaries)")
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
