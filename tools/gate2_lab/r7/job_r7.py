"""Round 7 Colab notebook cell (DO NOT LAUNCH WITHOUT CROSS-FAMILY APPROVAL!).

Reassembles chunked FP32 R4 dual3 master weights (`init_{teacher,student}.safetensors`),
verifies exact SHA-256 against `init_weights.sha256`, enforces a HARD-SEALED cumulative
40-min (`MAX_WALL_BUDGET_S = 2400s`) wall-clock budget across BOTH `teacher` and `student`
with process-group-isolated `Popen(..., start_new_session=True)` + `wait(timeout=rem)` +
`SIGTERM -> 5s grace -> SIGKILL` on expiry, preserves verified teacher artifacts into
`outputs.txt` + `partial_status.json` if student fails or times out, and exits non-zero on
any partial/failed run.

Zero `assert` statements (safe under `python3 -O`).
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable, Mapping

MAX_WALL_BUDGET_S = 2400.0
DEFAULT_TERM_GRACE_S = 5.0
CHUNK_BYTES = 4194304
MAX_FAILED_JSON_BYTES = 262144
MAX_LOG_TAIL_BYTES = 131072
MIN_FALLBACK_REMAINING_S = 120.0
EXIT_STUDENT_ONLY_R4_FALLBACK = 10


def parse_wall_budget(env: Mapping[str, str] | None = None) -> float:
    """Parse and hard-seal `FT7_WALL_BUDGET_SECS`: fails closed if <= 0, non-finite, or > 2400s."""
    src = os.environ if env is None else env
    raw = src.get("FT7_WALL_BUDGET_SECS", str(int(MAX_WALL_BUDGET_S)))
    try:
        val = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid FT7_WALL_BUDGET_SECS={raw!r}") from exc
    if not math.isfinite(val) or not (0.0 < val <= MAX_WALL_BUDGET_S):
        raise ValueError(
            f"FT7_WALL_BUDGET_SECS={val} violates hard-sealed budget bounds (0, {MAX_WALL_BUDGET_S}]"
        )
    return val


def _pgid_alive(pgid: int) -> bool:
    """Return True if any process in process group `pgid` still exists (`killpg(pgid, 0)`)."""
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _terminate_process_group(proc: subprocess.Popen, grace_secs: float = DEFAULT_TERM_GRACE_S) -> None:
    """Send SIGTERM to isolated child PGID, poll until the ENTIRE PGID reaches ESRCH up to
    `grace_secs` (never returning early just because the session leader exited!), then escalate
    to SIGKILL on the entire PGID and wait until ESRCH."""
    pgid = proc.pid
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass

    grace_deadline = time.monotonic() + max(0.05, float(grace_secs))
    while True:
        if proc.poll() is None:
            rem = max(0.01, min(0.05, grace_deadline - time.monotonic()))
            try:
                proc.wait(timeout=rem)
            except subprocess.TimeoutExpired:
                pass
        if proc.poll() is not None and not _pgid_alive(pgid):
            return
        if time.monotonic() >= grace_deadline:
            break
        if proc.poll() is not None:
            time.sleep(0.05)

    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass

    kill_deadline = time.monotonic() + 5.0
    while True:
        if proc.poll() is None:
            try:
                proc.wait(timeout=0.05)
            except subprocess.TimeoutExpired:
                pass
        if proc.poll() is not None and not _pgid_alive(pgid):
            return
        if time.monotonic() >= kill_deadline:
            return
        if proc.poll() is not None:
            time.sleep(0.05)


def _write_chunked_outputs(root: Path, work_dir: Path, files: tuple[str, ...]) -> list[dict]:
    """Chunk-write verified artifacts (4 MiB) and atomically publish `outputs.txt`."""
    entries: list[dict] = []
    partial = root / "outputs.partial"
    with partial.open("w", encoding="utf-8") as out:
        for name in files:
            src_path = work_dir / name
            digest = hashlib.sha256()
            size = index = 0
            with src_path.open("rb") as stream:
                while block := stream.read(CHUNK_BYTES):
                    digest.update(block)
                    size += len(block)
                    (root / f"{name}.{index}").write_bytes(block)
                    index += 1
            hex_dig = digest.hexdigest()
            print(name, size, hex_dig, file=out)
            entries.append({"name": name, "size": size, "sha256": hex_dig, "chunks": index})
    os.replace(partial, root / "outputs.txt")
    return entries


def _write_atomic_bytes(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".partial")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _write_atomic_json(path: Path, payload: dict) -> None:
    _write_atomic_bytes(path, (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))


def _read_utf8_tail_bytes(path: Path, max_bytes: int = MAX_LOG_TAIL_BYTES) -> bytes:
    """Read at most the last `max_bytes` bytes of `path` on a valid UTF-8 codepoint boundary."""
    size = path.stat().st_size
    if size <= 0:
        return b""
    with path.open("rb") as f:
        if size > max_bytes:
            f.seek(size - max_bytes)
            data = f.read(max_bytes)
            # Drop up to 3 leading UTF-8 continuation bytes (10xxxxxx) after a mid-char seek.
            i = 0
            limit = min(len(data), 4)
            while i < limit and (data[i] & 0xC0) == 0x80:
                i += 1
            data = data[i:]
        else:
            data = f.read()
    try:
        data.decode("utf-8")
        return data
    except UnicodeDecodeError:
        safe = data.decode("utf-8", errors="replace").encode("utf-8")
        if len(safe) > max_bytes:
            safe = safe[-max_bytes:]
            i = 0
            limit = min(len(safe), 4)
            while i < limit and (safe[i] & 0xC0) == 0x80:
                i += 1
            safe = safe[i:]
            safe = safe.decode("utf-8", errors="ignore").encode("utf-8")
        return safe


def _malformed_failed_json_envelope(role: str, raw_bytes: bytes, total_size: int, max_bytes: int) -> bytes:
    """Wrap unparseable/truncated `{role}.failed.json` into a strictly valid bounded diagnostic JSON envelope."""
    preview_chars = max(256, min(4096, (max_bytes - 512) // 8))
    raw_preview = raw_bytes[: preview_chars * 4].decode("utf-8", errors="replace")[:preview_chars]
    envelope = {
        "role": role,
        "status": "malformed_failed_json",
        "selection_status": "malformed_failed_json",
        "raw_bytes": int(total_size),
        "raw_preview": raw_preview,
    }
    return (json.dumps(envelope, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")[:max_bytes]


def _read_bounded_failed_json(path: Path, role: str, max_bytes: int = MAX_FAILED_JSON_BYTES) -> bytes:
    """Validate `{role}.failed.json` via `json.loads()` on ALL sizes (both `<= max_bytes` and `> max_bytes`).

    - Valid JSON object `<= max_bytes`: returned verbatim.
    - Valid JSON object `> max_bytes`: compacted/trimmed into valid bounded JSON `<= max_bytes`.
    - Malformed or truncated JSON of ANY size: wrapped in a valid bounded diagnostic JSON envelope.
    """
    size = path.stat().st_size
    if size <= 0:
        return b""
    if size <= max_bytes:
        raw_bytes = path.read_bytes()
        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return _malformed_failed_json_envelope(role, raw_bytes, size, max_bytes)
        if not isinstance(parsed, dict):
            return _malformed_failed_json_envelope(role, raw_bytes, size, max_bytes)
        return raw_bytes

    head_bytes = path.read_bytes()[: max_bytes * 4]
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return _malformed_failed_json_envelope(role, head_bytes, size, max_bytes)
    if not isinstance(obj, dict):
        return _malformed_failed_json_envelope(role, head_bytes, size, max_bytes)

    compact_obj = dict(obj)
    compact_obj["truncated"] = True
    compact_obj["original_bytes"] = size
    compact = (json.dumps(compact_obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    if len(compact) <= max_bytes:
        return compact
    trace = compact_obj.get("trace")
    if isinstance(trace, list):
        trimmed = dict(compact_obj)
        trimmed["trace"] = [
            {
                "half_epoch": e.get("half_epoch"),
                "step": e.get("step"),
                "feasible": e.get("feasible"),
                "expired": e.get("expired"),
                "collapsed": e.get("collapsed"),
                "reject_reasons": e.get("reject_reasons"),
            }
            if isinstance(e, dict)
            else e
            for e in trace[-24:]
        ]
        compact = (json.dumps(trimmed, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        if len(compact) <= max_bytes:
            return compact
    return _malformed_failed_json_envelope(role, head_bytes, size, max_bytes)


def _empty_role_diagnostics() -> dict:
    return {
        "failed_json_present": False,
        "failed_json_sha256": None,
        "log_present": False,
        "log_bytes": 0,
        "log_sha256": None,
    }


def _sha256_file_stream(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while block := f.read(CHUNK_BYTES):
            h.update(block)
    return h.hexdigest()


def _verify_r4_fallback_teacher(wdir: Path) -> tuple[bool, str | None]:
    """Verify sealed FP32 `init_teacher.safetensors` is present AND strictly matches `init_weights.sha256`.

    Fails closed if `init_weights.sha256` is missing, symlinked, empty, or does not match!
    """
    init_t = wdir / "init_teacher.safetensors"
    if not (init_t.is_file() and not init_t.is_symlink() and init_t.stat().st_size > 0):
        return False, None
    manifest = wdir / "init_weights.sha256"
    if not (manifest.is_file() and not manifest.is_symlink() and manifest.stat().st_size > 0):
        return False, None
    actual_sha = _sha256_file_stream(init_t)
    expected_sha = None
    for line in manifest.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == "init_teacher.safetensors":
            expected_sha = parts[0]
            break
    if expected_sha is None or actual_sha != expected_sha:
        return False, None
    return True, actual_sha


def _preserve_role_diagnostics(root: Path, wdir: Path, role: str) -> dict:
    """Atomically preserve `{role}.failed.json` (<= 256 KiB) and `{role}.log` tail (<= 128 KiB,
    UTF-8 safe) into `root` and return exact presence/size/SHA-256 metadata for `partial_status.json`."""
    diag = _empty_role_diagnostics()

    failed_src = wdir / f"{role}.failed.json"
    if failed_src.is_file() and not failed_src.is_symlink() and failed_src.stat().st_size > 0:
        failed_bytes = _read_bounded_failed_json(failed_src, role, MAX_FAILED_JSON_BYTES)
        if failed_bytes:
            _write_atomic_bytes(root / f"{role}.failed.json", failed_bytes)
            diag["failed_json_present"] = True
            diag["failed_json_sha256"] = hashlib.sha256(failed_bytes).hexdigest()

    log_src = wdir / f"{role}.log"
    if log_src.is_file() and not log_src.is_symlink() and log_src.stat().st_size > 0:
        tail_bytes = _read_utf8_tail_bytes(log_src, MAX_LOG_TAIL_BYTES)
        if tail_bytes:
            _write_atomic_bytes(root / f"{role}.log", tail_bytes)
            diag["log_present"] = True
            diag["log_bytes"] = len(tail_bytes)
            diag["log_sha256"] = hashlib.sha256(tail_bytes).hexdigest()

    return diag


def _normalize_exit_code(raw_rc: int) -> tuple[int, int | None]:
    """Normalize Python subprocess return codes into standard POSIX exit codes `0..255`.

    - Negative signal codes (`rc < 0`, e.g. `SIGKILL == -9`) map to `(128 + abs(rc), abs(rc))`
      (clamped at 255 if `abs(rc) > 127`), e.g. `-9 -> (137, 9)`.
    - Standard exit codes `0..255` pass through unchanged as `(rc, None)`.
    - Out-of-range positive codes `> 255` fold to `((rc & 0xFF) or 1, None)` so non-zero
      failures never wrap to 0.
    """
    rc = int(raw_rc)
    if rc < 0:
        sig_num = abs(rc)
        norm = 128 + sig_num if sig_num <= 127 else 255
        return norm, sig_num
    if rc > 255:
        return (rc & 0xFF) or 1, None
    return rc, None


def run_roles(
    cmd_prefix: list[str],
    *,
    ablation: str,
    canary_file: str,
    wall_budget: float,
    root: Path,
    work_dir: Path | None = None,
    clock: Callable[[], float] = time.monotonic,
    spawn_role: Callable[[str, list[str], float], tuple[int, bool]] | None = None,
    term_grace_secs: float = DEFAULT_TERM_GRACE_S,
) -> dict:
    """Run `teacher` then `student` under one hard-sealed cumulative wall-clock deadline.

    - Rejects any `wall_budget > MAX_WALL_BUDGET_S` (2400s) fail-closed before launching any role.
    - Passes remaining wall budget as BOTH `--deadline-monotonic` AND hard subprocess `timeout=rem`.
    - Kills timed-out child process groups with `SIGTERM -> grace -> SIGKILL`.
    - Preserves completed verified teacher artifacts + writes `partial_status.json` on student
      timeout/failure, and returns a non-zero `exit_code` whenever either role fails/times out.
    """
    if not math.isfinite(wall_budget) or not (0.0 < wall_budget <= MAX_WALL_BUDGET_S):
        raise ValueError(
            f"wall_budget={wall_budget} violates hard-sealed bounds (0, {MAX_WALL_BUDGET_S}]"
        )
    wdir = Path(".") if work_dir is None else Path(work_dir)
    start_ts = float(clock())
    deadline_monotonic = start_ts + wall_budget

    def default_spawn(role: str, cmd: list[str], timeout_s: float) -> tuple[int, bool]:
        log_path = wdir / f"{role}.log"
        child_env = dict(os.environ)
        child_env["PYTHONUNBUFFERED"] = "1"
        with log_path.open("w", encoding="utf-8", buffering=1) as log_f:
            proc = subprocess.Popen(
                cmd,
                start_new_session=True,
                cwd=str(wdir),
                env=child_env,
                stdout=log_f,
                stderr=subprocess.STDOUT,
            )
            try:
                rc = proc.wait(timeout=timeout_s)
                return int(rc), False
            except subprocess.TimeoutExpired:
                _terminate_process_group(proc, grace_secs=term_grace_secs)
                return 124, True

    runner = default_spawn if spawn_role is None else spawn_role

    completed_files: tuple[str, ...] = ()
    roles_info: dict[str, dict] = {}
    diagnostics_info: dict[str, dict] = {
        "teacher": _empty_role_diagnostics(),
        "student": _empty_role_diagnostics(),
    }
    teacher_ok = False
    student_ok = False
    teacher_source = "none"
    r4_fallback_teacher_sha: str | None = None
    budget_exhausted = False
    failing_rc = 0
    failing_signal: int | None = None

    try:
        for role in ("teacher", "student"):
            rem = deadline_monotonic - float(clock())
            if rem <= 0.0:
                budget_exhausted = True
                failing_rc = 124
                empty_diag = _empty_role_diagnostics()
                diagnostics_info[role] = empty_diag
                roles_info[role] = {
                    "launched": False,
                    "ok": False,
                    "returncode": 124,
                    "timed_out": True,
                    "skipped_budget_exhausted": True,
                    "remaining_before_s": round(rem, 3),
                    **empty_diag,
                }
                break

            role_cmd = list(cmd_prefix) + [
                "--fit7", role, f"--{ablation}",
                "--init-weights", f"init_{role}.safetensors",
                "--canary", canary_file,
                "--wall-budget-secs", f"{wall_budget:.6f}",
                "--deadline-monotonic", f"{deadline_monotonic:.6f}",
            ]
            if role == "student" and teacher_source == "r4_fallback":
                role_cmd += ["--r4-teacher-fallback", "init_teacher.safetensors"]
            t_role0 = float(clock())
            raw_rc, timed_out = runner(role, role_cmd, rem)
            t_role_elapsed = float(clock()) - t_role0
            norm_rc, sig_num = _normalize_exit_code(raw_rc)
            if timed_out:
                norm_rc = 124

            role_diag = _preserve_role_diagnostics(root, wdir, role)
            diagnostics_info[role] = role_diag

            w_path = wdir / f"{role}.safetensors"
            m_path = wdir / f"{role}.json"
            if role == "student" and teacher_source == "r4_fallback":
                m_meta_path = wdir / "student.meta.json"
                if (
                    m_path.is_file() and not m_path.is_symlink() and m_path.stat().st_size > 0
                    and not (m_meta_path.is_file() and not m_meta_path.is_symlink() and m_meta_path.stat().st_size > 0)
                ):
                    _write_atomic_bytes(m_meta_path, m_path.read_bytes())
                artifacts_present = (
                    w_path.is_file() and w_path.stat().st_size > 0
                    and m_meta_path.is_file() and m_meta_path.stat().st_size > 0
                )
            else:
                artifacts_present = (
                    w_path.is_file() and w_path.stat().st_size > 0
                    and m_path.is_file() and m_path.stat().st_size > 0
                )
            role_ok = (raw_rc == 0) and (norm_rc == 0) and (not timed_out) and artifacts_present
            if timed_out:
                budget_exhausted = True

            role_entry = {
                "launched": True,
                "ok": role_ok,
                "returncode": norm_rc,
                "timed_out": bool(timed_out),
                "artifacts_present": artifacts_present,
                "remaining_before_s": round(rem, 3),
                "elapsed_s": round(t_role_elapsed, 3),
                **role_diag,
            }
            if sig_num is not None:
                role_entry["signal"] = sig_num
            roles_info[role] = role_entry

            if role_ok:
                if role == "teacher":
                    teacher_ok = True
                    teacher_source = "trained"
                    completed_files += ("teacher.safetensors", "teacher.json")
                else:
                    student_ok = True
                    if teacher_source == "r4_fallback":
                        completed_files += ("student.safetensors", "student.meta.json")
                    else:
                        completed_files += ("student.safetensors", "student.json")
            else:
                failing_rc = 124 if timed_out else (norm_rc if norm_rc != 0 else 1)
                failing_signal = None if timed_out else sig_num
                if role == "teacher" and not timed_out:
                    rem_after_teacher = deadline_monotonic - float(clock())
                    if rem_after_teacher > MIN_FALLBACK_REMAINING_S:
                        fb_ok, fb_sha = _verify_r4_fallback_teacher(wdir)
                        if fb_ok:
                            teacher_source = "r4_fallback"
                            r4_fallback_teacher_sha = fb_sha
                            continue
                break
    finally:
        stage_file = wdir / "stage.txt"
        if stage_file.is_file():
            (root / "phase.txt").write_bytes(stage_file.read_bytes())

    artifact_entries = _write_chunked_outputs(root, wdir, completed_files) if completed_files else []
    if not completed_files:
        # Still write an empty outputs.txt atomically so caller sees deterministic status
        (root / "outputs.partial").write_text("", encoding="utf-8")
        os.replace(root / "outputs.partial", root / "outputs.txt")

    total_elapsed = float(clock()) - start_ts
    if teacher_ok and student_ok:
        exit_code = 0
        top_signal = None
    elif (not teacher_ok) and student_ok and teacher_source == "r4_fallback":
        exit_code = EXIT_STUDENT_ONLY_R4_FALLBACK
        top_signal = None
    elif budget_exhausted:
        exit_code = 124
        top_signal = None
    else:
        exit_code = failing_rc or 1
        top_signal = failing_signal
    status = {
        "teacher_ok": teacher_ok,
        "student_ok": student_ok,
        "teacher_source": teacher_source,
        "r4_fallback_teacher_sha256": r4_fallback_teacher_sha,
        "budget_exhausted": budget_exhausted,
        "elapsed_s": round(total_elapsed, 3),
        "wall_budget_s": wall_budget,
        "max_wall_budget_s": MAX_WALL_BUDGET_S,
        "exit_code": exit_code,
        "artifacts_written": list(completed_files),
        "artifact_entries": artifact_entries,
        "roles": roles_info,
        "diagnostics": diagnostics_info,
    }
    if top_signal is not None:
        status["signal"] = top_signal
    _write_atomic_json(root / "partial_status.json", status)
    return status


def main() -> None:
    wall_budget = parse_wall_budget()
    ablation = os.environ.get("FT7_ABLATION", "recall-anchor")

    root = next(p for p in (Path("/content"), Path("/")) if (p / "gate2.tar.gz").is_file())
    subprocess.run(["tar", "-xzf", str(root / "gate2.tar.gz")], check=True)
    subprocess.run(["sha256sum", "-c", "inputs.sha256"], check=True)

    # Reassemble chunked FP32 R4 dual3 master weights and verify exact SHA-256!
    init_manifest = Path("init_weights.sha256").read_text(encoding="utf-8").splitlines()
    for line in init_manifest:
        if not line.strip():
            continue
        expected_sha, name = line.split()
        h = hashlib.sha256()
        idx = 0
        with Path(name).open("wb") as out_f:
            while (chunk := root / f"{name}.{idx}").is_file():
                data = chunk.read_bytes()
                out_f.write(data)
                h.update(data)
                chunk.unlink()
                idx += 1
        if idx == 0 or h.hexdigest() != expected_sha:
            raise ValueError(f"FP32 init weight reassembly hash mismatch for {name}")

    url = "https://github.com/astral-sh/uv/releases/download/0.13.17/uv-x86_64-unknown-linux-gnu.tar.gz"
    subprocess.run(["curl", "-fsSL", "--retry", "2", url, "-o", "uv.tgz"], check=True)
    if hashlib.sha256(Path("uv.tgz").read_bytes()).hexdigest() != Path("uv.sha256").read_text().strip():
        raise ValueError("uv hash mismatch")
    subprocess.run(["tar", "-xzf", "uv.tgz"], check=True)
    uv = "./uv-x86_64-unknown-linux-gnu/uv"
    subprocess.run([uv, "sync", "--locked", "--python", "3.12"], check=True)

    canary_file = "canary_dev_r7_v2.jsonl" if Path("canary_dev_r7_v2.jsonl").is_file() else "canary_dev_v2.jsonl"
    cmd_prefix = [uv, "run", "--locked", "--python", "3.12", "python", "-O", "train_r7.py"]
    status = run_roles(
        cmd_prefix,
        ablation=ablation,
        canary_file=canary_file,
        wall_budget=wall_budget,
        root=root,
        work_dir=Path("."),
    )
    sys.exit(int(status["exit_code"]))


if __name__ == "__main__":
    main()
