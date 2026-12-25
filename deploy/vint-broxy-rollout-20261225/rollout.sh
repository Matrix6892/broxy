#!/usr/bin/env bash
set -euo pipefail
umask 077
kit=$(cd -- "$(dirname -- "$0")" && pwd -P)
: "${HOME:?}" "${XDG_RUNTIME_DIR:?}"
# Stable across release switches and atomic replacements. No lock file to create.
exec 9<"$HOME"
flock --nonblock 9 || { echo 'rollout locked' >&2; exit 75; }
(cd "$kit" && sha256sum --strict --quiet -c SHA256SUMS)
uv run --offline --no-project --no-cache --no-python-downloads python3 -IBu "$kit/rollout.py" "$@"
