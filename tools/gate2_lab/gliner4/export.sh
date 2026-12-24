#!/usr/bin/env bash
# Run from the repository root inside an admitted, CPU-limited Vint arena.
set -euo pipefail
umask 077
root=.broxy/gate2-round4/gliner4
lab=tools/gate2_lab/gliner4
exec 9<"$root"
flock -n 9
[[ $(findmnt -n -o FSTYPE --target "${TMPDIR:?arena required}") == tmpfs ]]
[[ ! -e $root/output && ! -e $root/pending ]]
(cd "$root/input" && sha256sum -c SHA256SUMS)
dir=$(mktemp -d "$TMPDIR/gliner4.XXXXXXXX")
export UV_PROJECT_ENVIRONMENT="$dir/venv" UV_CACHE_DIR="$dir/cache"
export UV_CONCURRENT_DOWNLOADS=3 UV_NO_BUILD=1 UV_CONCURRENT_INSTALLS=2
export HF_HOME="$dir/hf" HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 HF_HUB_DISABLE_TELEMETRY=1
export XDG_CACHE_HOME="$dir/xdg" TORCH_HOME="$dir/torch" TOKENIZERS_PARALLELISM=false
export OMP_NUM_THREADS=4 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=4 RAYON_NUM_THREADS=1
uv sync --locked --project "$lab" --python 3.12 --quiet
uv run --locked --project "$lab" --python 3.12 python -I -u "$lab/export.py" "$dir/output"
bash "$lab/install.sh" "$dir/output"
