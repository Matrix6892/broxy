"""Round 7 Colab notebook cell (DO NOT LAUNCH WITHOUT CROSS-FAMILY APPROVAL!).

Reassembles chunked FP32 R4 dual3 master weights (`init_{teacher,student}.safetensors`),
verifies exact SHA-256 against `init_weights.sha256`, runs `train_r7.py` under `python -O`
with ONE shared cumulative 40-min (`2400s`) wall-clock deadline across BOTH `teacher`
and `student` plus independent `canary_dev_v2.jsonl`, and writes 4MB-chunked outputs
with SHA-256 manifest.
"""
from pathlib import Path
import hashlib
import os
import subprocess
import time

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

ablation = os.environ.get("FT7_ABLATION", "recall-anchor")
wall_budget = float(os.environ.get("FT7_WALL_BUDGET_SECS", "2400"))
if not (wall_budget > 0.0):
    raise ValueError(f"FT7_WALL_BUDGET_SECS must be > 0, got {wall_budget}")
start_ts = time.monotonic()
deadline_monotonic = start_ts + wall_budget

cmd = [uv, "run", "--locked", "--python", "3.12", "python", "-O", "train_r7.py"]
files = ()
try:
    for role in ("teacher", "student"):
        remaining = deadline_monotonic - time.monotonic()
        if remaining <= 0.0:
            if not files:
                raise RuntimeError("cumulative wall-clock deadline exhausted before teacher started")
            break
        run = subprocess.run(cmd + [
            "--fit7", role, f"--{ablation}",
            "--init-weights", f"init_{role}.safetensors",
            "--canary", "canary_dev_v2.jsonl",
            "--wall-budget-secs", f"{wall_budget:.6f}",
            "--deadline-monotonic", f"{deadline_monotonic:.6f}",
        ])
        if run.returncode:
            if not files:
                run.check_returncode()
            break
        files += (role + ".safetensors", role + ".json")
finally:
    if Path("stage.txt").is_file():
        (root / "phase.txt").write_bytes(Path("stage.txt").read_bytes())

with (root / "outputs.partial").open("x") as out:
    for name in files:
        digest = hashlib.sha256()
        size = index = 0
        with Path(name).open("rb") as stream:
            while block := stream.read(4194304):
                digest.update(block)
                size += len(block)
                (root / f"{name}.{index}").write_bytes(block)
                index += 1
        print(name, size, digest.hexdigest(), file=out)
(root / "outputs.partial").rename(root / "outputs.txt")
