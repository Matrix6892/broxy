#!/usr/bin/env bash
# Called only inside run.sh's admitted RAM job.
set -euo pipefail
umask 077
export LC_ALL=C VINT_ARENA_SHIM_ACTIVE=1
lab=tools/gate2_lab
base=.broxy/gate2-round4
r3=.broxy/gate2-round3
r2=.broxy/gate2-round2
dest=$base/e4
mode=${1:?probe|freeze|verify}
[[ $(stat -f -c %T "${TMPDIR:?}") == tmpfs && $(stat -f -c %T "${CARGO_TARGET_DIR:?}") == tmpfs ]]
if [[ $mode == freeze ]]; then
    [[ ! -e $dest/e4.jsonl && ! -e $dest/SHA256SUMS && ! -L $dest/e4.jsonl ]]
elif [[ $mode == verify ]]; then
    (cd "$dest"; sha256sum --strict --quiet -c SHA256SUMS)
    sha256sum --strict --quiet -c "$dest/comparisons.sha256" "$dest/code.sha256"
elif [[ $mode != probe ]]; then
    exit 2
fi
work=$(mktemp -d "$TMPDIR/e4.XXXXXXXX")
trap 'rm -r -- "$work"' EXIT
mkdir "$work"/{inputs,nerel,out}
cp "$dest"/inputs/* "$work/inputs/"
spec=$PWD/$lab/e4
if [[ ! -e $work/inputs/train.csv ]]; then
    bash "$spec/fetch.sh" train "$work/inputs"
fi
(cd "$work/inputs"; sha256sum --strict --quiet -c "$spec/downloads.sha256")
sha256sum --quiet --strict -c "$r3/data1/split.sha256" "$base/cal4/calibration.sha256"
(cd "$r3/names"; sha256sum --strict --quiet -c SHA256SUMS)
(cd "$r3/public"; sha256sum --strict --quiet -c SHA256SUMS)
(cd "$r2/exclusions"; sha256sum --strict --quiet -c checked.sha256)
(cd "$r2/sealed"; sha256sum --strict --quiet -c "$spec/../controls.sha256")
cp "$r2/sealed/nerel.tgz" "$work/nerel/"
rev=$(<"$lab/nerel.rev")
[[ $rev =~ ^[a-f0-9]{40}$ ]]
(
    cd "$work/nerel"
    sha256sum --strict --quiet -c "$spec/../nerel.sha256"
    tar -xzf nerel.tgz --no-same-owner --no-same-permissions --strip-components=2 \
        --wildcards "NEREL-$rev/NEREL-v1.1/"{dev,test,train}"/*.txt" 2> "$work/tar.log" || {
        echo 'NEREL extraction failed' >&2
        exit 1
    }
)
refs=(
    "$r3"/data1/{train,val,holdout}.jsonl "$r3"/names/{e3,local,synthetic}.jsonl
    "$r3"/public/{medical,offers}.jsonl "$r3/calibration.tsv" "$base/cal4/rows.tsv"
    "$base"/{calibration,cal2,cal3}/rows.tsv
    "$r2"/exclusions/{train,val}.jsonl "$r2"/data1/{train,val,holdout}.jsonl
    "$r2"/input/{ru_gray_zone_corpus,challenge}.jsonl "$r2"/sealed/{strings.os,select.sql}
    .broxy/gate2-fbe4178/data1/{train,holdout}.jsonl
    "$lab"/{challenge.jsonl,long-r2.ru,calibration-clean-r4.tsv,quality4/fixture.jsonl}
    "$lab"/{train,astra,neon,mined,pairs-r2,pairs-r3,prose-r2,holdout,val}.txt
    "$lab"/flash4/{pilot,final,compact}.txt
    tools/gate2_eval/ru_gray_zone_corpus.jsonl tools/exp_gate_pareto/fixtures/dirty_gray_zone_100.jsonl
)
sha256sum "${refs[@]}" "$r2/sealed/nerel.tgz" "$lab"/{attack.toml,nerel.rev,nerel.sha256,controls.sha256} > "$work/out/comparisons.sha256"
sha256sum "$lab"/e4/{*.sh,README.md,downloads.sha256,pins.json} "$lab/names-r3.sh" \
    crates/broxy-gate2d/examples/{e4.rs,e4/*.rs,r3.rs,r3_names.rs} \
    crates/broxy-gate2d/src/domain/{audit,corpus,stress,wire}.rs > "$work/out/code.sha256"
cargo build -q --locked --offline -p broxy-gate2d --example e4
"$CARGO_TARGET_DIR/debug/examples/e4" "$work/inputs" "$work/nerel" "$work/out" "${refs[@]}"
bash "$lab/names-r3.sh" check "$work/out/e4.jsonl" > "$work/out/nerel.txt"
grep -Fx 'input=1 rows=248 overlaps=0' "$work/out/nerel.txt"
sha256sum --quiet --strict -c "$work/out/comparisons.sha256" "$work/out/code.sha256"
case $mode in
    probe) jq '{source_rows,invalid,too_short,labels,positive,negative,spans,final_overlaps}' "$work/out/summary.json" ;;
    verify)
        for name in e4.jsonl summary.json comparisons.sha256 code.sha256 nerel.txt; do
            cmp "$work/out/$name" "$dest/$name"
        done
        echo 'E4 replay matches all rows, counts and exclusion digests'
        ;;
    freeze)
        for name in summary.json comparisons.sha256 code.sha256 nerel.txt e4.jsonl .ready; do
            [[ ! -e $dest/$name && ! -L $dest/$name ]]
        done
        cp "$work/out"/{summary.json,comparisons.sha256,code.sha256,nerel.txt} "$dest/"
        { git rev-parse HEAD; rustc --version; cargo --version; date -u +%FT%TZ; } > "$dest/version.txt"
        cp "$spec"/{pins.json,downloads.sha256,README.md} "$dest/"
        cp "$work/out/e4.jsonl" "$dest/.ready"
        cmp "$work/out/e4.jsonl" "$dest/.ready"
        (
            cd "$dest"
            sha256sum summary.json comparisons.sha256 code.sha256 version.txt nerel.txt pins.json downloads.sha256 README.md \
                inputs/*.md inputs/*.json inputs/*.parquet inputs/*.txt inputs/test.csv > SHA256SUMS
            sha256sum .ready | sed 's/  \.ready$/  e4.jsonl/' >> SHA256SUMS
            mv -T .ready e4.jsonl
            sha256sum --strict --quiet -c SHA256SUMS
        )
        ;;
esac
