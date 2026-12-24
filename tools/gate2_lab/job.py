"""Minimal Colab notebook cell. All training and export run under locked uv."""
from pathlib import Path
import hashlib
import subprocess

root = next(p for p in (Path("/content"), Path("/")) if (p / "gate2.tar.gz").is_file())
subprocess.run(["tar", "-xzf", str(root / "gate2.tar.gz")], check=True)
subprocess.run(["sha256sum", "-c", "inputs.sha256"], check=True)
url = "https://github.com/astral-sh/uv/releases/download/0.13.17/uv-x86_64-unknown-linux-gnu.tar.gz"
subprocess.run(["curl", "-fsSL", "--retry", "2", url, "-o", "uv.tgz"], check=True)
if not hashlib.sha256(Path("uv.tgz").read_bytes()).hexdigest() == Path("uv.sha256").read_text().strip():
    raise ValueError("uv hash mismatch")
subprocess.run(["tar", "-xzf", "uv.tgz"], check=True)
uv = "./uv-x86_64-unknown-linux-gnu/uv"
subprocess.run([uv, "sync", "--locked", "--python", "3.12"], check=True)
dual = Path("train4.py").is_file()
cmd = [uv, "run", "--locked", "--python", "3.12", "train.py"]
files = ()
try:
    if dual:
        for role in ("teacher", "student"):
            run = subprocess.run(cmd + ["--fit4", role])
            if run.returncode:
                if not files:
                    run.check_returncode()
                break
            files += (role + ".safetensors", role + ".json")
    else:
        run = subprocess.run(cmd)
        files = ("model.onnx", "tokenizer.json", "policy.json")
finally:
    if Path("stage.txt").is_file():
        (root / "phase.txt").write_bytes(Path("stage.txt").read_bytes())
if not dual and run.returncode:
    if not Path("stage.txt").read_text().startswith(("export", "parity", "quantize", "calibrate")):
        run.check_returncode()
    files = ("epoch.safetensors", "epoch.json")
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
