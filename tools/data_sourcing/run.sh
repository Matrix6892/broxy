#!/usr/bin/env bash
# Run from this checkout. All scratch space, proxy state and sockets are short-lived.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
exec 9<../../.broxy/public-ru-ood-v2
flock -n 9
exec "$HOME/.local/bin/vint-ramshift" --reserve-bytes 67108864 -- bash -ec '
set -eu
umask 077
[[ $(df --output=avail -B1 /dev/shm | tail -1) -gt 1073741824 ]]
work=$(mktemp -d /dev/shm/ru-ood.XXXXXXXX)
trap '\''rm -rf -- "$work"'\'' EXIT
export UV_PROJECT_ENVIRONMENT="$work/env" UV_CACHE_DIR="$work/uv" TMPDIR="$work"
export PYTHONPYCACHEPREFIX="$work/pyc" UV_PYTHON_DOWNLOADS=never UV_NO_PROGRESS=1
export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 RAYON_NUM_THREADS=1
uv sync --locked --quiet
uv run --locked python3 "$@"
' run "$@"
