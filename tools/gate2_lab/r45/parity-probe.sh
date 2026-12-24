#!/usr/bin/env bash
# Replay the ft1 CPU smoke experiment inside the Vint RAM arena only.
set -euo pipefail
umask 077
lab=tools/gate2_lab
d=.broxy/gate2-round45
e=${1:?fresh output directory}
[[ $(stat -f -c %T "${TMPDIR:?}") == tmpfs ]]
mkdir "$e"
work=$(mktemp -d "$TMPDIR/round45-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export AB_ROOT=$work
cat > "$work/measure" <<'PY'
# Temporary CPU diagnostic using identical inputs and model tensors.
del session
for level in ["ORT_ENABLE_ALL","ORT_ENABLE_BASIC","ORT_DISABLE_ALL"]:
    opts=ort.SessionOptions()
    opts.intra_op_num_threads=2
    opts.inter_op_num_threads=1
    opts.graph_optimization_level=getattr(ort.GraphOptimizationLevel,level)
    probe_session=ort.InferenceSession("float.onnx",sess_options=opts,providers=["CPUExecutionProvider"])
    for seq in edges[-2:]:
        inp=torch.tensor([seq])
        outputs=probe_session.run(None,{"ids":inp.numpy()})
        for threads in [1,3]:
            torch.set_num_threads(threads)
            with torch.no_grad():
                ref=net(inp)
            err=[float(np.abs(a-b.numpy()).max()) for a,b in zip(outputs,ref,strict=True)]
            diff=[int((a.argmax(-1)!=b.numpy().argmax(-1)).sum()) for a,b in zip(outputs,ref,strict=True)]
            print(json.dumps([level,len(seq),threads,err,diff]),flush=True)
    del probe_session
raise SystemExit(0)
PY
sed -e '/^cp .*export.py.*\.$/a sed -i '\''/^stress_delta = 0\\.$/r '\''"$AB_ROOT/measure" train.py' \
    -e '/^        run_training train.py --resume-export/a\        cat stats | grep -F '\''["ORT_'\'' > "$AB_ROOT/$role.jsonl"' \
    -e '/^        mv \(model.onnx\|policy.json\)/d' \
    -e '/^# Do not keep/,$d' "$lab/r45/export.sh" > "$work/run.sh"
grep -F AB_ROOT "$work/run.sh"
bash "$work/run.sh" "$d/ft1" smoke
for role in teacher student;do [[ $(wc -l < "$work/$role.jsonl") == 12 ]];cp "$work/$role.jsonl" "$e/parity-$role.jsonl";jq -c 'select(.[1]==512)' "$e/parity-$role.jsonl";done
