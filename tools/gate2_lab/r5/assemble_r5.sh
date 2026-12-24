#!/usr/bin/env bash
# Assemble Round 5 balanced dataset strictly on R4 data1 (21,960 rows) + new 1:1 contrastive pairs.
set -euo pipefail
umask 077
lab=tools/gate2_lab
d=.broxy/gate2-round5
r45=.broxy/gate2-round45
b=.broxy/gate2-round4
prev=.broxy/gate2-round3
old=.broxy/gate2-round2
label=${1:?new data label}
[[ $label =~ ^[a-z][a-z0-9_-]+$ && ! -e $d/$label ]]
dest=$d/$label

export RUSTC_WRAPPER= CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/mnt/vint-build-arena/agent/broxy-r5-work-y4Bu8n/cargo}"
export TMPDIR="${TMPDIR:-/dev/shm}"

cfg=$lab/r5/experiment.toml
scratch=$(mktemp -d "$TMPDIR/r5asm.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
ready=$scratch/ready
mkdir -p "$ready"
bin=$CARGO_TARGET_DIR/debug

sha256sum --strict --quiet -c "$b/data1/data.sha256" "$r45/cal/frozen.sha256"
(cd "$d/e6"; sha256sum --strict --quiet -c SHA256SUMS)
(cd "$r45/e5"; sha256sum --strict --quiet -c SHA256SUMS)
(cd "$b/e4"; sha256sum --strict --quiet -c SHA256SUMS)
(cd "$old/models"; sha256sum --strict --quiet -c checked.sha256)

cargo build -q --offline --locked -p broxy-gate2d --example quality4 --example r4_data --example e5 --bin broxy-gate2d

# 1. Run quality4 (MinHash + protocol validation) + Cleanlab on combined Flash R5 candidates
cat "$d/flash/pairs.jsonl" "$d/flash_topup/pairs.jsonl" "$d/flash_comm/pairs.jsonl" "$d/flash/clean.jsonl" > "$ready/candidates.jsonl"
"$bin/examples/quality4" "$ready/candidates.jsonl" "$ready/cleaned"
q=$ready/cleaned

export UV_CACHE_DIR=$scratch/uv UV_PROJECT_ENVIRONMENT=$scratch/venv UV_PYTHON_DOWNLOADS=never
export UV_CONCURRENT_DOWNLOADS=2 OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 NUMEXPR_NUM_THREADS=1 PYTHONNOUSERSITE=1
uv sync -q --locked --project "$lab/quality4"
uv run --locked --project "$lab/quality4" python "$lab/train4.py" --quality "$q" | tee "$ready/confidence.json"

# 2. Pair-atomic quarantine: if either side of r5pair-J-I is dropped by MinHash or flagged by Cleanlab, drop BOTH sides
python3 - "$q/accepted.jsonl" "$q/predictions.jsonl" "$q/report.json" "$ready/consensus.jsonl" <<'PY'
import json, sys
from pathlib import Path

acc = [json.loads(l) for l in Path(sys.argv[1]).read_text().splitlines()]
preds = [json.loads(l) for l in Path(sys.argv[2]).read_text().splitlines()]
rep = json.loads(Path(sys.argv[3]).read_text())
susp_ids = {preds[i]["id"] for i in rep["suspicious_indices"]}

def pair_stem(cid: str):
    if cid.startswith("r5pair-"):
        return cid.rsplit("-", 1)[0]
    return None

bad_stems = {pair_stem(cid) for cid in susp_ids if pair_stem(cid)}
by_stem = {}
clean_rows = []
for r in acc:
    cid = r["id"]
    if cid in susp_ids:
        continue
    st = pair_stem(cid)
    if st is not None:
        if st in bad_stems:
            continue
        by_stem.setdefault(st, {})[cid.rsplit("-", 1)[1]] = r
    else:
        clean_rows.append(r)

kept_pairs = 0
with Path(sys.argv[4]).open("w", encoding="utf-8") as f:
    for st in sorted(by_stem):
        pair = by_stem[st]
        if "private" in pair and "public" in pair:
            f.write(json.dumps(pair["private"], ensure_ascii=False) + "\n")
            f.write(json.dumps(pair["public"], ensure_ascii=False) + "\n")
            kept_pairs += 1
    for r in clean_rows:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")
print(json.dumps({"consensus_pairs": kept_pairs, "consensus_clean": len(clean_rows), "quarantined_stems": len(bad_stems)}))
PY

# 3. 5-gram exclusion via e5 against NEREL (all 3 splits) + Hive + Redmadrobot + ALL frozen corpora + E5 + E6
mkdir -p "$scratch"/{inputs,nerel}
cp "$b"/e4/inputs/* "$scratch/inputs/"
if [[ ! -e $scratch/inputs/train.csv ]]; then
    bash "$lab/e4/fetch.sh" train "$scratch/inputs"
fi
(cd "$scratch/inputs"; sha256sum --quiet --strict -c "$PWD/$lab/e4/downloads.sha256" 2>/dev/null || sha256sum --quiet --strict -c "$(realpath "$OLDPWD/$lab/e4/downloads.sha256")")
rev=$(cat "$lab/nerel.rev")
tar -xzf "$old/sealed/nerel.tgz" --no-same-owner --no-same-permissions --strip-components=2 -C "$scratch/nerel" \
    --wildcards "NEREL-$rev/NEREL-v1.1/"{dev,test,train}"/*.txt"

mapfile -t refs < <(cut -c67- "$b/e4/comparisons.sha256" | grep -E '\.(jsonl|tsv|txt|ru|os|sql)$')
refs+=("$b/data1"/{train,new,consensus}.jsonl "$r45/cal/rows.tsv" "$b/e4/e4.jsonl" "$b/public4/controls.jsonl" "$lab/r45/clean.txt" "$r45/e5/holdout.jsonl" "$d/e6/holdout.jsonl")

# Split into privates and publics+clean so contrastive twins do not self-collide in e5
# (every row still checked for 0 5-gram overlaps against ALL external/protected corpora & peers).
python3 - "$ready/consensus.jsonl" "$scratch/in_priv.jsonl" "$scratch/in_pub.jsonl" <<'PY'
import json, sys
from pathlib import Path
rows = [json.loads(l) for l in Path(sys.argv[1]).read_text().splitlines()]
privs = [r for r in rows if r["gold_spans"]]
pubs = [r for r in rows if not r["gold_spans"]]
sent_clean = {"id": "__sentinel_clean__", "text": "Краткая служебная заглушка для раздельной проверки списков без совпадений.", "gold_spans": [], "must_preserve": []}
sent_priv = {"id": "__sentinel_priv__", "text": "Служебная метка Заглушка Тестовая для раздельной проверки списков.", "gold_spans": [{"kind": "person", "substring": "Заглушка Тестовая"}], "must_preserve": []}
Path(sys.argv[2]).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in privs + [sent_clean]))
Path(sys.argv[3]).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in pubs + [sent_priv]))
PY

"$bin/examples/e5" "$scratch/in_priv.jsonl" "$scratch/kept_priv.jsonl" "$scratch/nerel" "${refs[@]}" > "$ready/disjoint_priv.json"
"$bin/examples/e5" "$scratch/in_pub.jsonl" "$scratch/kept_pub.jsonl" "$scratch/nerel" "${refs[@]}" > "$ready/disjoint_pub.json"
jq -c 'del(.shared_before,.reference_counts)' "$ready/disjoint_priv.json" "$ready/disjoint_pub.json"
jq -e '.remaining_overlaps==0' "$ready/disjoint_priv.json" >/dev/null
jq -e '.remaining_overlaps==0' "$ready/disjoint_pub.json" >/dev/null
jq -c 'select(.id != "__sentinel_clean__" and .id != "__sentinel_priv__")' "$scratch/kept_priv.jsonl" "$scratch/kept_pub.jsonl" > "$scratch/e5_kept.jsonl"

# 4. Pair-atomic split after e5 overlap filter, and append new pairs to R4 data1's PAIRED tail!
python3 - "$scratch/e5_kept.jsonl" "$b/data1/train.jsonl" "$b/data1/assembly.json" \
    "$ready/new_pairs.jsonl" "$ready/new_clean.jsonl" "$scratch/draft.jsonl" "$scratch/start.txt" <<'PY'
import json, sys
from pathlib import Path

kept = [json.loads(l) for l in Path(sys.argv[1]).read_text().splitlines()]
r4_rows = [json.loads(l) for l in Path(sys.argv[2]).read_text().splitlines()]
r4_asm = json.loads(Path(sys.argv[3]).read_text())
base_pf = int(r4_asm["paired_from"])

by_stem = {}
new_clean = []
for r in kept:
    cid = r["id"]
    if cid.startswith("r5pair-"):
        st, side = cid.rsplit("-", 1)
        by_stem.setdefault(st, {})[side] = r
    else:
        new_clean.append(r)

new_pairs = []
for st in sorted(by_stem):
    p = by_stem[st]
    if "private" in p and "public" in p:
        new_pairs.append(p["private"])
        new_pairs.append(p["public"])

# Cap new_clean singletons so overall SAFE stays safely centered around ~51%
max_clean = min(len(new_clean), 140)
new_clean = new_clean[:max_clean]

Path(sys.argv[4]).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in new_pairs))
Path(sys.argv[5]).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in new_clean))

r4_singles = r4_rows[:base_pf]
r4_pairs = r4_rows[base_pf:]
new_pf = len(r4_singles) + len(new_clean)
Path(sys.argv[7]).write_text(str(new_pf))

with Path(sys.argv[6]).open("w", encoding="utf-8") as f:
    for r in r4_singles + new_clean + r4_pairs + new_pairs:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")

print(json.dumps({"r4_singles": len(r4_singles), "new_clean": len(new_clean),
                  "r4_pairs": len(r4_pairs)//2, "new_pairs": len(new_pairs)//2, "new_pf": new_pf}))
PY

: > "$scratch/exclude.txt"
jq -Rc '{text:split("\t")[1]}' "$r45/cal/rows.tsv" > "$scratch/cal.jsonl"
protected=(
    "$d/e6/holdout.jsonl"
    "$r45/e5/holdout.jsonl"
    "$lab/attack.toml"
    "$b/e4/e4.jsonl"
    "$b/public4/controls.jsonl"
    "$prev/names/e3.jsonl"
    "$prev/public"/{medical,offers}.jsonl
    "$prev/data1"/{val,holdout}.jsonl
    "$old/input"/{ru_gray_zone_corpus,challenge}.jsonl
    "$old/data1/holdout.jsonl"
)

"$bin/examples/r4_data" finish "$scratch" "$scratch/cal.jsonl" "${protected[@]}" | tee "$ready/assembly.json"
mv "$scratch/train.jsonl" "$ready/"
cp "$prev/data1"/{val,holdout}.jsonl "$ready/"
start=$(jq -er .paired_from "$ready/assembly.json")
sed "s/^paired_from = .*/paired_from = $start/" "$cfg" > "$ready/assembled.toml"

# 5. Tokenizer preflight + NEREL check + hard R5 balance/overlap invariants
tok=$old/models/RuModernBERT-base/tokenizer.json
cmp "$tok" "$old/models/RuModernBERT-small/tokenizer.json"
"$bin/broxy-gate2d" preflight "$tok" "$ready/train.jsonl" 2048
"$bin/broxy-gate2d" preflight "$tok" "$ready/val.jsonl" 512
bash "$lab/names-r3.sh" check "$ready/train.jsonl" "$ready/val.jsonl" | tee "$ready/nerel.txt"

python3 "$lab/r5/check_invariants.py" "$ready" "$r45/cal/rows.tsv" "${protected[@]}"

mkdir -p "$dest"
cp -r "$ready/." "$dest/"
sha256sum "$cfg" "$lab/quality4/uv.lock" "$lab/train4.py" "$lab/r5/check_invariants.py" "$tok" \
    "$b/data1/train.jsonl" "$d/flash/decode.json" "$d/flash_topup/decode.json" "$d/flash_comm/decode.json" "$dest"/*.{json,jsonl,txt,toml} "$dest/cleaned/"* > "$dest/data.sha256"
sha256sum "${protected[@]}" "$r45/cal/rows.tsv" "$dest/data.sha256" > "$dest/split.sha256"
sha256sum --strict --quiet -c "$dest/split.sha256" "$dest/data.sha256"
wc -l "$dest"/*.jsonl
