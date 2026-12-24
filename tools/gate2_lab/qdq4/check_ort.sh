#!/usr/bin/env bash
# Verification after run.sh. Keep its original report and source hashes unchanged.
set -euo pipefail
umask 077
lab=$(realpath tools/gate2_lab)
out=$(realpath .broxy/gate2-round4/qdq4)
exec 9<"$out"
flock -n 9
[[ ! -e $out/ort-check.json && $(stat -f -c %T "${TMPDIR:?}") == tmpfs ]]
grep -q '/vintbuild.slice/' /proc/self/cgroup
(cd "$out"; sha256sum --strict --quiet -c SHA256SUMS)
(cd "$lab"; sha256sum --strict --quiet -c "$out/code.sha256")
(cd "$out/input"; sha256sum --strict --quiet -c SHA256SUMS)
ram=$(mktemp -d "$TMPDIR/qdq4.XXXXXXXX")
trap 'rm -rf -- "$ram"' EXIT
export TMPDIR="$ram" XDG_CACHE_HOME="$ram/xdg" UV_CACHE_DIR="$ram/uv" UV_PROJECT_ENVIRONMENT="$ram/venv"
export UV_PYTHON_DOWNLOADS=never UV_CONCURRENT_DOWNLOADS=2 UV_CONCURRENT_INSTALLS=2 UV_LINK_MODE=hardlink
export HF_HOME="$ram/hf" HF_HUB_OFFLINE=1 HF_HUB_DISABLE_TELEMETRY=1 TORCH_HOME="$ram/torch"
export CUDA_VISIBLE_DEVICES="" TOKENIZERS_PARALLELISM=false OMP_NUM_THREADS=3 OPENBLAS_NUM_THREADS=1
export MKL_NUM_THREADS=3 RAYON_NUM_THREADS=2 NUMEXPR_NUM_THREADS=1 MALLOC_ARENA_MAX=2
export PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1
cp "$lab"/qdq4/*.py "$lab"/cpu_export/{uv.lock,pyproject.toml} "$lab/round3.toml" "$ram/"
(cd "$lab"; sha256sum qdq4/check_ort.{sh,py}) > "$ram/ort-code.sha256"
cd "$ram"
uv=$HOME/.local/bin/uv
"$uv" sync --locked --python 3.12 --quiet
stage() { "$uv" run --locked --offline --python 3.12 python -B "$@"; }
stage export.py "$out/input" round3.toml
for part in float infer-float static; do stage probe.py "$part"; done
stage check_ort.py "$out/report.json"
(cd "$lab"; sha256sum --strict --quiet -c "$ram/ort-code.sha256")
cp ort-check.json ort-code.sha256 "$out/"
(cd "$out"; sha256sum ort-check.json ort-code.sha256 > ort-check.sha256; sha256sum -c ort-check.sha256)
cat ort-check.json
