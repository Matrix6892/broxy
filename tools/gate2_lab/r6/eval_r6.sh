#!/usr/bin/env bash
# Apples-to-apples Round 6 evaluator (Stage::Precision + Stage::Cascade) using prebuilt binaries only (NO cargo build!).
# Fits stacker strictly on .broxy/gate2-round45/cal/rows.tsv and Cascade CRC strictly on R3 val.jsonl + calibration-clean-r4.tsv.
# Publishes completed runs under .broxy/gate2-round6/evidence/<run_id>.
set -euo pipefail
umask 077

run_id=${1:?run id (e.g. ft6-dual-dynamic or ft6-cross-dynamic)}
student_dir=${2:?student exported model dir}
teacher_dir=${3:?teacher exported model dir}
profile=${4:-release}
[[ $run_id =~ ^[a-z0-9_-]+$ && ($profile == release || $profile == debug) ]]

export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
export OMP_NUM_THREADS=4
# This evaluator only reads prebuilt executables.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
source "$(dirname "$0")/../lib_eval.sh"
verify_corpora
(cd "$student_dir" && sha256sum --quiet --strict -c outputs.sha256)
(cd "$teacher_dir" && sha256sum --quiet --strict -c outputs.sha256)
begin_evidence ".broxy/gate2-round6/evidence/$run_id"
select_binaries "$CARGO_TARGET_DIR/$profile/examples/fit_cascade"

# 1. Assemble context.json from verified exported Dynamic INT8 model directories
python3 - "$student_dir" "$teacher_dir" "$out/context.json" <<'PY'
import hashlib, json, sys
from pathlib import Path

def digest(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            sha.update(chunk)
    return sha.hexdigest()

def entry(folder: str) -> dict:
    d = Path(folder)
    onnx_sha = digest(d / "model.onnx")
    pol_sha = digest(d / "policy.json")
    tok_sha = digest(d / "tokenizer.json")
    pol = json.loads((d / "policy.json").read_text(encoding="utf-8"))
    safe_below = float(pol["conformal"]["safe_below"])
    return {
        "folder": folder,
        "weights": f"{onnx_sha}:{pol_sha}",
        "tokenizer": tok_sha,
        "safe_below": safe_below,
    }

ctx = {
    "runtime": ".broxy/gate2-round2/input/onnxruntime-linux-x64-1.32.0/lib/libonnxruntime.so",
    "mode": "adaptive",
    "signals": False,
    "reserve": False,
    "models": [entry(sys.argv[1]), entry(sys.argv[2])],
    "stage": "context",
}
Path(sys.argv[3]).write_text(json.dumps(ctx, indent=2) + "\n", encoding="utf-8")
PY

evaluate_r6
