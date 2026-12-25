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


def _write_atomic_json(path: Path, payload: dict) -> None:
    tmp = path.with_name(path.name + ".partial")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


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
        proc = subprocess.Popen(cmd, start_new_session=True, cwd=str(wdir))
        try:
            rc = proc.wait(timeout=timeout_s)
            return int(rc), False
        except subprocess.TimeoutExpired:
            _terminate_process_group(proc, grace_secs=term_grace_secs)
            return 124, True

    runner = default_spawn if spawn_role is None else spawn_role

    completed_files: tuple[str, ...] = ()
    roles_info: dict[str, dict] = {}
    teacher_ok = False
    student_ok = False
    budget_exhausted = False
    failing_rc = 0

    try:
        for role in ("teacher", "student"):
            rem = deadline_monotonic - float(clock())
            if rem <= 0.0:
                budget_exhausted = True
                failing_rc = 124
                roles_info[role] = {
                    "launched": False,
                    "ok": False,
                    "returncode": 124,
                    "timed_out": True,
                    "skipped_budget_exhausted": True,
                    "remaining_before_s": round(rem, 3),
                }
                break

            role_cmd = list(cmd_prefix) + [
                "--fit7", role, f"--{ablation}",
                "--init-weights", f"init_{role}.safetensors",
                "--canary", canary_file,
                "--wall-budget-secs", f"{wall_budget:.6f}",
                "--deadline-monotonic", f"{deadline_monotonic:.6f}",
            ]
            t_role0 = float(clock())
            rc, timed_out = runner(role, role_cmd, rem)
            t_role_elapsed = float(clock()) - t_role0

            w_path = wdir / f"{role}.safetensors"
            m_path = wdir / f"{role}.json"
            artifacts_present = (
                w_path.is_file() and w_path.stat().st_size > 0
                and m_path.is_file() and m_path.stat().st_size > 0
            )
            role_ok = (rc == 0) and (not timed_out) and artifacts_present
            if timed_out:
                budget_exhausted = True

            roles_info[role] = {
                "launched": True,
                "ok": role_ok,
                "returncode": int(rc),
                "timed_out": bool(timed_out),
                "artifacts_present": artifacts_present,
                "remaining_before_s": round(rem, 3),
                "elapsed_s": round(t_role_elapsed, 3),
            }

            if role_ok:
                completed_files += (f"{role}.safetensors", f"{role}.json")
                if role == "teacher":
                    teacher_ok = True
                else:
                    student_ok = True
            else:
                failing_rc = 124 if timed_out else (int(rc) if int(rc) != 0 else 1)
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
    exit_code = 0 if (teacher_ok and student_ok) else (124 if budget_exhausted else (failing_rc or 1))
    status = {
        "teacher_ok": teacher_ok,
        "student_ok": student_ok,
        "budget_exhausted": budget_exhausted,
        "elapsed_s": round(total_elapsed, 3),
        "wall_budget_s": wall_budget,
        "max_wall_budget_s": MAX_WALL_BUDGET_S,
        "exit_code": exit_code,
        "artifacts_written": list(completed_files),
        "artifact_entries": artifact_entries,
        "roles": roles_info,
    }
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
