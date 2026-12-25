# Source before a Cargo build, from the workspace root. Python callers run it with bash.
broxy_build_slot() {
    if [[ -e /mnt/vint-build-arena || -f ${HOME:-}/.local/bin/vint-ramshift ||
          -v VINT_ARENA_SHIM_ACTIVE || -v VINT_RAMSHIFT_ACTIVE ]]; then
        local slot=${TMPDIR:-}
        slot=${slot%/tmp}
        if [[ ${VINT_ARENA_SHIM_ACTIVE:-} != 1 || $slot != /mnt/vint-build-arena/* ||
              ${TMPDIR:-} != "$slot/tmp" || ${CARGO_TARGET_DIR:-} != "$slot/cargo" ||
              ! -d $slot/tmp || ! -d $slot/cargo || ! -f $slot/.pool-origin ||
              ! -f $slot/.active.lock || $(realpath -e -- "$slot/tmp") != "$slot/tmp" ||
              $(realpath -e -- "$slot/cargo") != "$slot/cargo" ]]; then
            echo 'run from the project root with ~/.local/bin/vint-ramshift --pool 2 -- <command>' >&2
            return 1
        fi
    fi
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
    export TMPDIR="${TMPDIR:-/tmp}"
}
broxy_build_slot
