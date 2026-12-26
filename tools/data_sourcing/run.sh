#!/usr/bin/env bash
# Run from this checkout or a git worktree. Scratch space and venv live in /dev/shm;
# wheel cache persists in UV_CACHE_DIR (default ~/.cache/uv) so runs work 100% offline.
set -euo pipefail
umask 077
cd "$(dirname "$0")"

if [[ -n "${BROXY_STATE_ROOT:-}" ]]; then
    state_root="$BROXY_STATE_ROOT"
elif [[ -d ../../.broxy ]]; then
    state_root="$(cd ../.. && pwd)"
else
    common_git="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)"
    if [[ -n "$common_git" && -d "$(dirname "$common_git")/.broxy" ]]; then
        state_root="$(dirname "$common_git")"
    else
        state_root="$(cd ../.. && pwd)"
    fi
fi

lock_dir="$state_root/.broxy/public-ru-ood-v2"
if [[ ! -d "$lock_dir" ]]; then
    lock_dir="$state_root/.broxy"
fi
exec 9<"$lock_dir"
flock -n 9

export BROXY_STATE_ROOT="$state_root"
export UV_CACHE_DIR="${UV_CACHE_DIR:-$HOME/.cache/uv}"
export UV_LINK_MODE="${UV_LINK_MODE:-copy}"
case "${UV_OFFLINE:-1}" in
    1|[Tt][Rr][Uu][Ee]|[Yy][Ee][Ss])
        export UV_OFFLINE="1"
        ;;
    0|[Ff][Aa][Ll][Ss][Ee]|[Nn][Oo])
        export UV_OFFLINE="0"
        ;;
    *)
        printf '%s\n' "invalid_uv_offline_value" >&2
        exit 2
        ;;
esac

exec "$HOME/.local/bin/vint-ramshift" --quick --reserve-bytes 67108864 -- bash -ec '
set -eu
umask 077
[[ $(df --output=avail -B1 /dev/shm | tail -1) -gt 1073741824 ]]
work=$(mktemp -d /dev/shm/ru-ood.XXXXXXXX)
trap '\''rm -rf -- "$work"'\'' EXIT
export UV_PROJECT_ENVIRONMENT="$work/env" TMPDIR="$work"
export PYTHONPYCACHEPREFIX="$work/pyc" UV_PYTHON_DOWNLOADS=never UV_NO_PROGRESS=1
export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 RAYON_NUM_THREADS=1
case "${UV_OFFLINE:-1}" in
    1|[Tt][Rr][Uu][Ee]|[Yy][Ee][Ss]) export UV_OFFLINE="1" ;;
    0|[Ff][Aa][Ll][Ss][Ee]|[Nn][Oo]) export UV_OFFLINE="0" ;;
    *)
        printf "%s\n" "invalid_uv_offline_value" >&2
        exit 2
        ;;
esac
if [[ "$UV_OFFLINE" == "1" ]]; then
    if ! uv sync --frozen --offline --quiet 2>/dev/null; then
        if [[ -d "$HOME/.cache/uv" && "${UV_CACHE_DIR:-}" != "$HOME/.cache/uv" ]]; then
            export UV_CACHE_DIR="$HOME/.cache/uv"
        fi
        uv sync --frozen --offline --quiet
    fi
    uv run --frozen --offline python3 "$@"
else
    uv sync --frozen --quiet
    uv run --frozen python3 "$@"
fi
' run "$@"
