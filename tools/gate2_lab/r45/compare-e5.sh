#!/usr/bin/env bash
# Post-training counterfactual. Evaluate frozen pre-training weights on E5 once.
set -euo pipefail
umask 077
d=.broxy/gate2-round45
e=$d/evidence
for path in "${TMPDIR:?}" "${CARGO_TARGET_DIR:?}";do [[ $(stat -f -c %T "$path") == tmpfs ]];done
prefix=${1:?fresh output prefix}
[[ $prefix =~ ^[a-z][a-z0-9_-]+$ ]]
exec 6<"$0"
flock -n 6
sha256sum --quiet --strict -c "$d/phase1.sha256" "$e/seal.sha256" .broxy/gate2-round2/evidence/runtime.sha256
(cd "$d/e5";sha256sum --strict --quiet -c SHA256SUMS)
cargo build --offline --locked -q -p broxy-gate2d --bin broxy-gate2d --example r3
cargo build --offline --locked -q -p broxy-cli --bins
bin=$CARGO_TARGET_DIR/debug
for profile in safety-dual3-dynamic safety-r3fixed;do (
    (cd "$e/$profile";sha256sum --quiet --strict -c measures.sha256)
    out=$e/$prefix-$profile
    mkdir "$out"
    work=$(mktemp -d "$TMPDIR/control.XXXXXXXX")
    socket=$work/g.sock
    cp "$e/$profile/policy.json" "$out/policy.json"
    "$bin/broxy-gate2d" bench-policy "$out/policy.json" "$socket" "$work/trace" &
    pid=$!
    cleanup() {
        kill -TERM "$pid" 2>/dev/null || true
        wait "$pid" || true
        rm -rf -- "$work"
    }
    trap cleanup EXIT
    trap 'exit 130' INT TERM HUP
    for ((i=0;i<600;i++));do
        if [[ -S $socket ]];then break;fi
        kill -0 "$pid"
        sleep 0.1
    done
    [[ $(stat -c %a "$socket") == 600 ]]
    printf 'profile="strict"\n[proxy]\nupstream="http://127.0.0.1:8000"\n[compliance.ru_152fz]\nenabled=true\ngate2_socket="%s"\n' "$socket" >"$work/broxy.toml"
    BROXY_SESSION_MODE=manual XDG_CONFIG_HOME=$work "$bin/broxy" doctor --config "$work/broxy.toml" |
        grep -F 'Gate 2 local verifier: READY (broxy.gate2.v1 verified on ' |sed -E 's/ on .*/)/' > "$out/doctor.txt"
    "$bin/examples/r3" "$socket" "$work/trace" "$d/e5/holdout.jsonl" > "$work/result"
    jq -ec 'select(.counts.sensitive==60 and .counts.clean==59 and .n==119)|.counts' "$work/result"
    mv "$work/result" "$out/e5.json"
    (cd "$out";sha256sum *.json *.txt > measures.sha256)
);done
