#!/usr/bin/env bash
# Only public GETs. No login, local samples, tokens or configuration in requests.
set -euo pipefail
umask 077
lab=$PWD/tools/gate2_lab/e4
pins=$lab/pins.json
mode=${1:?all|train}
if [[ $mode == train ]]; then
    root=${2:?private RAM input directory}
    [[ $(stat -f -c %T "$root") == tmpfs && -O $root && ! -L $root ]]
elif [[ $mode == all ]]; then
    dir=.broxy/gate2-round4/e4
    [[ ! -L $dir && ! -L $dir/inputs && ! -e $dir/SHA256SUMS ]]
    mkdir -p "$dir"
    exec 6<"$dir"
    flock -n 6
    root=$dir/inputs
    mkdir -p "$root"
else
    exit 2
fi
cd "$root"
get() {
    local out=$1 url=$2
    shift 2
    [[ ! -L $out ]]
    if [[ ! -e $out ]]; then
        curl -q -fsSL --proto '=https' --retry 2 --max-time 60 --max-filesize 13000000 \
            --remove-on-error "$@" -o "$out" "$url"
    fi
}
for id in hivetrace/pii-bench redmadrobot-rnd/pii_benchmark redmadrobot-rnd/pii_train; do
    name=${id#*/}
    if [[ $mode == train && $name != pii_train ]]; then continue; fi
    rev=$(jq -er --arg id "$id" '.[]|select(.id==$id and .restricted==false)|.sha' "$pins")
    [[ $rev =~ ^[0-9a-f]{40}$ ]]
    base="https://huggingface.co/datasets/$id/resolve/$rev"
    if [[ $mode == train ]]; then
        get train.csv "$base/train.csv"
        grep -E '  train\.csv$' "$lab/downloads.sha256" | sha256sum --strict --quiet -c -
        exit
    fi
    get "$name.md" "$base/README.md"
    case $name in
        pii_train) continue ;;  # Mixed training text is fetched only in the RAM job.
        pii_benchmark) get test.csv "$base/test.csv" ;;
        pii-bench)
            for split in domain entity; do
                file="$split-00000-of-00001.parquet"
                get "$file" "$base/data/$file"
                max=900
                if [[ $split == entity ]]; then max=910; fi
                for ((i=0; i<max; i+=100)); do
                    page="$split-$i.json"
                    if [[ -f $page ]]; then continue; fi
                    url="https://datasets-server.huggingface.co/rows?dataset=hivetrace%2Fpii-bench&config=default&split=$split&offset=$i&length=100"
                    header=$(get "$page" "$url" -D - | tr -d '\r' | grep -i '^x-revision:')
                    [[ ${header#* } == "$rev" ]]
                done
            done ;;
    esac
done
get Apache-2.0.txt https://www.apache.org/licenses/LICENSE-2.0.txt
get MIT.txt https://raw.githubusercontent.com/spdx/license-list-data/main/text/MIT.txt
grep -vE '  train\.csv$' "$lab/downloads.sha256" | sha256sum --quiet --strict -c -
