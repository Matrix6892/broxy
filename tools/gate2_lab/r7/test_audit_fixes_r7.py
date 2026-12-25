#!/usr/bin/env python3
"""Comprehensive offline unit tests closing ALL Astra 6.3 XHigh P0 & P1 findings for Round 7 (`ft7`).

Safe under `python3 -O` (ZERO `assert` statements — all checks use explicit `require()`).
ZERO Google Colab calls, ZERO DeepSeek API calls (100% deterministic offline verification).

Covers:
1. [P0] Shared cumulative 2,400 s (`deadline_monotonic`) across teacher + student (`job_r7.py`,
   `train_r7.py`, `canary_cb_r7.py`), expired checkpoint NEVER selected, AND simulated decoder
   `ValueError` increments `decoder_errors` and disqualifies the checkpoint (`decoder_errors == 0`).
2. [P0] Session prefix reconciliation across `colab_r7.sh:65`, `r6/lease.py:29`, and `r7/lease.py:29`;
   `promote_r7.sh:46` staging list contains `lease.py` and `init_weights.sha256` (plus full dry-run
   in `/tmp`!); `validate_meta_r7.py:152` rejects canary digest mismatch, parity role mismatch,
   checkpoint digest mismatch, decoder_errors > 0, and selected-teacher SHA-256 mismatch on disk!
3. [P1] `train_r7.py:229` maps `stratum` -> `bucket` on real `.broxy/gate2-round7/pilot35/pairs.jsonl`
   giving ALL 5 hard strata positives `3.5x` weight (`2.5x` on routine positives, `1.0x` on clean);
   `--warm-start-only` disables BOTH `1.35x B-*` boost AND revised contrastive loss.
4. [P0+P1] `batch_common_r7.py:56` explicit approved abstract prompt-frame allowlist + local-only
   synthetic substitution + response sanitizer rejecting copied source text, real-looking unapproved
   identifiers, and meta-instructions BEFORE persistence; `check_invariants_r7.py:481` punctuation
   (`digits`, `//`, parens, colons, quotes) & slot-position balance gates, Phase 2B `train_seeds.jsonl`
   immutable provenance binding, and full external holdout corpora (NEREL/Hive/Redmadrobot);
   Prompt v2 templates (`high` effort on ICD-10 & typo-doc, `low` on 5 routine strata, neutral digits,
   balanced `//`, diversified medical openings, explicit phone coverage, varied employee positions,
   and post-substitution Russian grammatical agreement validation!).
"""
from __future__ import annotations

import hashlib
import io
import json
import math
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import uuid
from pathlib import Path
from unittest import mock

import torch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import batch_common_r7 as bc  # noqa: E402
import canary_cb_r7 as cb  # noqa: E402
import check_invariants_r7 as inv  # noqa: E402
import pilot35_r7 as p35  # noqa: E402
import train_r7 as tr  # noqa: E402
import validate_meta_r7 as vm  # noqa: E402
import viterbi_r7 as vit  # noqa: E402

BROXY_ROOT = Path("/srv/agents/agent-home/.t3-vint/projects/broxy")
R7_DIR = Path(__file__).resolve().parent
R6_DIR = R7_DIR.parent / "r6"
OUT_ROOT = BROXY_ROOT / ".broxy/gate2-round7"
TRAIN_SEEDS = BROXY_ROOT / ".broxy/public-ru-ood-v2/train_seeds.jsonl"


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def _expect_value_error(fn, substr: str, label: str) -> None:
    try:
        fn()
    except ValueError as exc:
        if substr and substr not in str(exc):
            raise ValueError(f"{label}: expected {substr!r} in ValueError, got {str(exc)!r}") from exc
        return
    raise ValueError(f"{label}: expected ValueError({substr!r}) but call succeeded!")


# ---------------------------------------------------------------------------
# 1. Cumulative 2400s deadline & explicit decoder ValueError rejection
# ---------------------------------------------------------------------------
def test_1_deadline_and_decoder_errors() -> dict:
    # 1a. Verify job_r7.py computes ONE shared deadline_monotonic = start_ts + wall_budget
    # and passes --deadline-monotonic to BOTH teacher and student!
    job_src = (R7_DIR / "job_r7.py").read_text(encoding="utf-8")
    require("deadline_monotonic = start_ts + wall_budget" in job_src, "job_r7.py missing shared deadline_monotonic")
    require('"--deadline-monotonic"' in job_src, "job_r7.py missing --deadline-monotonic CLI arg")
    require("rem = deadline_monotonic - float(clock())" in job_src, "job_r7.py missing pre-role remaining check")
    require("MAX_WALL_BUDGET_S = 2400.0" in job_src, "job_r7.py missing hard-sealed MAX_WALL_BUDGET_S")

    # 1b. Verify train_r7.parse_args accepts --deadline-monotonic
    parsed = tr.parse_args(["--fit7", "student", "--deadline-monotonic", "12345.5", "--wall-budget-secs", "2400"])
    require(parsed.deadline_monotonic == 12345.5 and parsed.wall_budget_secs == 2400.0, "parse_args deadline mismatch")

    # 1c. Shared deadline across simulated teacher + student selectors
    shared_deadline = time.monotonic() + 2400.0
    sel_t = cb.CanarySelector("teacher", cb.default_rules("teacher"), wall_budget_secs=2400.0, deadline_monotonic=shared_deadline)
    sel_s = cb.CanarySelector("student", cb.default_rules("student"), wall_budget_secs=2400.0, deadline_monotonic=shared_deadline)
    require(sel_t.deadline_monotonic == sel_s.deadline_monotonic == shared_deadline, "shared deadline mismatch")
    require(not sel_t.budget_exhausted() and not sel_s.budget_exhausted(), "future deadline should not be exhausted")

    # 1d. Expired deadline MUST NEVER select even a 100%-feasible checkpoint!
    expired_deadline = time.monotonic() - 0.5
    sel_exp = cb.CanarySelector("teacher", cb.default_rules("teacher"), wall_budget_secs=2400.0, deadline_monotonic=expired_deadline)
    require(sel_exp.budget_exhausted(), "past deadline must be exhausted")
    perfect_metrics = {
        "decoder_errors": 0, "recall_leaks": 0, "fullspan_misses": 0, "cascade_leaks": 0,
        "clean_fp": 0, "clean_fast_exit_rate": 0.98, "fragmentation_rate": 0.0,
        "T_star": 3.0, "pos_p05": 0.95,
    }
    should_save, should_abort = sel_exp.record(1, 100, perfect_metrics, 0.99)
    require(not should_save and should_abort, "expired checkpoint MUST return should_save=False, should_abort=True")
    require(sel_exp.best_half_epoch is None and sel_exp.best_metrics is None, "expired checkpoint mutated best state")
    require(sel_exp.trace[-1]["expired"] is True and sel_exp.trace[-1]["feasible"] is False, "expired trace flags wrong")
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        _expect_value_error(lambda: sel_exp.finalize_or_fail(Path(td)), "no feasible checkpoint", "expired finalize")

    # 1e. Simulate ValueError inside vit.decode_structured_document during evaluate_canary()!
    class DummyNet(torch.nn.Module):
        def __init__(self):
            super().__init__()
            self.lin = torch.nn.Linear(2, 2)

        def forward(self, ids, mask=None):
            return torch.zeros((1, ids.shape[1], 11)), torch.zeros((1, 2))

    net = DummyNet()
    net.train()
    canary_rows = [
        {"id": "c-pos-1", "text": "Иванов Иван Иванович", "gold_spans": [{"kind": "person", "substring": "Иванов Иван Иванович"}], "stratum": "typo_doc_id", "expect_full_span": True, "cascade_probe": True},
        {"id": "c-clean-1", "text": "Обычная чистая строка", "gold_spans": [], "stratum": "clean_general"},
    ]
    call_idx = {"n": 0}

    def fake_decode(text, tokenizer, forward_fn, capacity=512, overlap=96):
        call_idx["n"] += 1
        if call_idx["n"] == 1:
            raise ValueError("armored lock violation in gate2 span")
        return [], 0.0005

    with mock.patch.object(vit, "decode_structured_document", side_effect=fake_decode):
        metrics = cb.evaluate_canary(net, None, canary_rows, "cpu", torch.float32, use_autocast=False)

    require(net.training, "evaluate_canary must restore net.train() even after ValueError")
    require(metrics["decoder_errors"] == 1, f"expected decoder_errors=1, got {metrics['decoder_errors']}")
    require(metrics["recall_leaks"] == 1 and metrics["fullspan_misses"] == 1 and metrics["cascade_leaks"] == 1,
            f"decoder error on positive must count as miss/leak, got {metrics}")
    require(len(metrics["decoder_error_samples"]) == 1 and "armored lock" in metrics["decoder_error_samples"][0]["error"],
            "missing decoder_error_samples entry")

    # Now verify CanarySelector DISQUALIFIES this checkpoint even under permissive smoke rules!
    for role in ("teacher", "student"):
        for smoke_mode in (False, True):
            sel_v = cb.CanarySelector(role, cb.default_rules(role, smoke=smoke_mode), wall_budget_secs=2400.0)
            ok_feas, reasons = sel_v.is_feasible(metrics)
            require(not ok_feas and any("decoder_errors=1>0" in r for r in reasons),
                    f"{role}(smoke={smoke_mode}) failed to reject decoder_errors=1: {reasons}")
            sv, _ = sel_v.record(1, 10, metrics, 0.99)
            require(not sv and sel_v.best_half_epoch is None, "checkpoint with decoder_errors=1 was selected!")
            with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
                _expect_value_error(lambda: sel_v.finalize_or_fail(Path(td)), "no feasible checkpoint", f"{role} finalize")

    return {
        "shared_deadline_wired": True,
        "expired_feasible_rejected": True,
        "simulated_value_error_decoder_errors": metrics["decoder_errors"],
        "decoder_error_disqualifies_checkpoint": True,
    }


# ---------------------------------------------------------------------------
# 2. colab_r7.sh / lease.py reconciliation, promote_r7.sh staging & dry-run, validate_meta_r7.py
# ---------------------------------------------------------------------------
def test_2_colab_promote_and_validate_meta() -> dict:
    # 2a. Verify session prefix compatibility across colab_r7.sh:65, r6/lease.py:29, r7/lease.py:29
    colab_txt = (R7_DIR / "colab_r7.sh").read_text(encoding="utf-8")
    r6_lease_txt = (R6_DIR / "lease.py").read_text(encoding="utf-8")
    r7_lease_txt = (R7_DIR / "lease.py").read_text(encoding="utf-8")
    require('session="broxy-$(tr -d \'\\n-\' < session.id)"' in colab_txt, "colab_r7.sh session prefix mismatch")
    require('session="broxy-r7-' not in colab_txt, "stale broxy-r7- prefix remains in colab_r7.sh")
    require('name = "broxy-" + job.hex' in r6_lease_txt, "r6/lease.py prefix mismatch")
    require('name = "broxy-" + job.hex' in r7_lease_txt, "r7/lease.py prefix mismatch")

    sample_uuid = str(uuid.uuid4())
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        sid = Path(td) / "session.id"
        sid.write_text(sample_uuid + "\n", encoding="utf-8")
        bash_session = subprocess.check_output(
            ["bash", "-c", f'session="broxy-$(tr -d \'\\n-\' < {sid})"; printf %s "$session"'],
            text=True,
        )
        py_session = "broxy-" + uuid.UUID(sid.read_text().strip()).hex
        require(bash_session == py_session, f"session mismatch: bash={bash_session} vs py={py_session}")

    # 2b. Verify promote_r7.sh includes lease.py & init_weights.sha256 in staging list
    prom_txt = (R7_DIR / "promote_r7.sh").read_text(encoding="utf-8")
    require("lease.py" in prom_txt and "init_weights.sha256" in prom_txt, "promote_r7.sh missing lease.py or init_weights.sha256")

    # 2c. validate_meta_r7.py mismatch rejection tests (canary digest, parity role, selected-teacher SHA-256, decoder_errors)
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        d = Path(td)
        canary_file = d / "canary_dev_v2.jsonl"
        canary_file.write_text('{"id":"c0","text":"ok","gold_spans":[]}\n', encoding="utf-8")
        canary_sha = vm.sha256_file(canary_file)

        t_w = d / "teacher.safetensors"
        t_w.write_bytes(b"teacher-fp32-bytes-v1")
        t_sha = vm.sha256_file(t_w)

        s_w = d / "student.safetensors"
        s_w.write_bytes(b"student-fp32-bytes-v1")
        s_sha = vm.sha256_file(s_w)

        rev_t = "8aee6f818db9070b635a549580dc64dcfa03e39a"
        rev_s = "cdfe49388e1f5261c69e4b1c8c41fa9e60b9ebef"

        def mk_meta(role: str, ckpt_sha: str, sel_t_sha: str | None, sel_t_he: int | None):
            return {
                "role": role,
                "name": "deepvk/RuModernBERT-base" if role == "teacher" else "deepvk/RuModernBERT-small",
                "selection_status": "selected",
                "selected_half_epoch": 2,
                "ablation_mode": "recall-anchor",
                "steps": 100,
                "updates": 100,
                "peak_bytes": 1024,
                "last_loss": 0.25,
                "max_init_weight_delta": 0.0,
                "init_dtypes": ["torch.float32"],
                "init_weights_sha256": "a" * 64,
                "canary_dev_v2_sha256": canary_sha,
                "checkpoint_sha256": ckpt_sha,
                "selected_teacher_sha256": sel_t_sha,
                "selected_teacher_half_epoch": sel_t_he,
                "canary_selected": {"decoder_errors": 0, "recall_leaks": 0},
            }

        def mk_policy(role: str, rev: str, sel_t_sha: str | None):
            return {
                "model": "deepvk/RuModernBERT-base" if role == "teacher" else "deepvk/RuModernBERT-small",
                "revision": rev,
                "quantizer": "dynamic",
                "quantized": True,
                "exported_on_cpu": True,
                "format": "bio-v2",
                "max_len": 512,
                "validation": 128,
                "examples": 22000,
                "pairs": 5000,
                "windows": 22500,
                "steps": 100,
                "selected_half_epoch": 2,
                "ablation_mode": "recall-anchor",
                "max_init_weight_delta": 0.0,
                "canary_dev_v2_sha256": canary_sha,
                "selected_teacher_sha256": sel_t_sha,
                "peak_bytes": 1024,
                "last_loss": 0.25,
                "max_float_delta": 1e-5,
                "repeated_bos_delta": 1e-5,
                "val_token_acc_float": 0.98,
                "threshold": 0.5,
                "margin": 0.04,
                "conformal": {"alpha": 0.2, "groups": 16, "safe_below": 0.05},
            }

        def mk_parity(role: str):
            return {
                "role": role,
                "mode": "export",
                "sequences": 128,
                "tokens": 1000,
                "reduce_range": True,
                "parity_gate_passed": True,
                "parity_gate_failures": [],
                "dynamic": {
                    "risk_changes": 0,
                    "token_changes": 10,
                    "token_change_rate": 0.01,
                    "token_rmse": 0.3,
                    "risk_rmse": 0.5,
                },
            }

        t_meta = d / "teacher.json"
        s_meta = d / "student.json"
        t_pol = d / "t_policy.json"
        s_pol = d / "s_policy.json"
        t_par = d / "t_parity.json"
        s_par = d / "s_parity.json"

        t_meta.write_text(json.dumps(mk_meta("teacher", t_sha, None, None)), encoding="utf-8")
        s_meta.write_text(json.dumps(mk_meta("student", s_sha, t_sha, 2)), encoding="utf-8")
        t_pol.write_text(json.dumps(mk_policy("teacher", rev_t, None)), encoding="utf-8")
        s_pol.write_text(json.dumps(mk_policy("student", rev_s, t_sha)), encoding="utf-8")
        t_par.write_text(json.dumps(mk_parity("teacher")), encoding="utf-8")
        s_par.write_text(json.dumps(mk_parity("student")), encoding="utf-8")

        # Valid baseline MUST pass for BOTH teacher and student!
        vm.check_promote(t_meta, t_pol, t_par, "teacher", "deepvk/RuModernBERT-base", rev_t, 3)
        vm.check_promote(s_meta, s_pol, s_par, "student", "deepvk/RuModernBERT-small", rev_s, 3)

        # Mismatch 1: Swapped parity role (teacher parity4.json given to student!) -> REJECT!
        _expect_value_error(
            lambda: vm.check_promote(s_meta, s_pol, t_par, "student", "deepvk/RuModernBERT-small", rev_s, 3),
            "parity role mismatch",
            "parity role mismatch",
        )

        # Mismatch 2: Tampered canary_dev_v2.jsonl on disk -> REJECT!
        bad_canary = d / "bad_canary.jsonl"
        bad_canary.write_text('{"id":"c999","text":"tampered","gold_spans":[]}\n', encoding="utf-8")
        _expect_value_error(
            lambda: vm.check_promote(t_meta, t_pol, t_par, "teacher", "deepvk/RuModernBERT-base", rev_t, 3, canary_path=bad_canary),
            "canary_dev_v2_sha256 mismatch",
            "canary digest mismatch",
        )

        # Mismatch 3: Student selected_teacher_sha256 does NOT match teacher.safetensors on disk -> REJECT!
        bad_tw = d / "other_teacher.safetensors"
        bad_tw.write_bytes(b"different-teacher-weights")
        _expect_value_error(
            lambda: vm.check_promote(s_meta, s_pol, s_par, "student", "deepvk/RuModernBERT-small", rev_s, 3, teacher_weights_path=bad_tw),
            "mismatch vs teacher.safetensors",
            "selected teacher sha256 mismatch",
        )

        # Mismatch 4: Student claims wrong selected_teacher_sha256 in student.json -> REJECT!
        s_meta_bad = d / "student_bad_link.json"
        bad_sm = mk_meta("student", s_sha, "f" * 64, 2)
        s_meta_bad.write_text(json.dumps(bad_sm), encoding="utf-8")
        _expect_value_error(
            lambda: vm.check_promote(s_meta_bad, s_pol, s_par, "student", "deepvk/RuModernBERT-small", rev_s, 3),
            "student selected_teacher_sha256 mismatch",
            "student meta bad teacher sha256",
        )

        # Mismatch 5: decoder_errors > 0 in canary_selected -> REJECT!
        t_meta_dec = d / "teacher_dec_err.json"
        bad_tm = mk_meta("teacher", t_sha, None, None)
        bad_tm["canary_selected"]["decoder_errors"] = 1
        t_meta_dec.write_text(json.dumps(bad_tm), encoding="utf-8")
        _expect_value_error(
            lambda: vm.check_promote(t_meta_dec, t_pol, t_par, "teacher", "deepvk/RuModernBERT-base", rev_t, 3),
            "decoder_errors=1",
            "decoder_errors in validate_meta",
        )

    # 2d. Full promote_r7.sh dry-run in /tmp verifying ALL staged files (incl. lease.py & init_weights.sha256)
    # pass sha256sum -c inputs.sha256 review.sha256 export.sha256 checkpoint.sha256 + validate_meta_r7.py promote + verify!
    with tempfile.TemporaryDirectory(prefix="r7_promote_dryrun_", dir="/tmp") as td:
        sb = Path(td)
        (sb / "tools/gate2_lab/r7").mkdir(parents=True)
        for fn in ("promote_r7.sh", "validate_meta_r7.py", "colab_r7.sh", "lease.py", "job_r7.py",
                   "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py"):
            shutil.copy2(R7_DIR / fn, sb / "tools/gate2_lab/r7" / fn)

        # Create a mock export_r7.sh inside the /tmp sandbox that strictly verifies staged manifests
        # (proving lease.py & init_weights.sha256 are staged!) and writes valid exported artifacts!
        rev_t = "8aee6f818db9070b635a549580dc64dcfa03e39a"
        rev_s = "cdfe49388e1f5261c69e4b1c8c41fa9e60b9ebef"
        mock_export = sb / "tools/gate2_lab/r7/export_r7.sh"
        mock_export.write_text(
            f"""#!/usr/bin/env bash
set -euo pipefail
stage=$1
mode=$2
[[ $mode == export ]]
(
    cd "$stage"
    sha256sum --strict --quiet -c review.sha256 inputs.sha256 export.sha256
    grep -Fxq confirmed released
    sha256sum --strict --quiet -c checkpoint.sha256
)
python3 -O - "$stage" <<'PY'
import hashlib, json, sys
from pathlib import Path
stage = Path(sys.argv[1])
csha = hashlib.sha256((stage / "canary_dev_v2.jsonl").read_bytes()).hexdigest()
tsha = hashlib.sha256((stage / "teacher.safetensors").read_bytes()).hexdigest()
for role, src, rev, sel_t in (
    ("teacher", "deepvk/RuModernBERT-base", "{rev_t}", None),
    ("student", "deepvk/RuModernBERT-small", "{rev_s}", tsha),
):
    out = stage / role
    out.mkdir()
    (out / "model.onnx").write_bytes(f"mock-onnx-{{role}}".encode())
    (out / "tokenizer.json").write_text('{{"version":"1.0"}}', encoding="utf-8")
    pol = {{
        "model": src, "revision": rev, "quantizer": "dynamic", "quantized": True,
        "exported_on_cpu": True, "format": "bio-v2", "max_len": 512, "validation": 128,
        "examples": 22000, "pairs": 5000, "windows": 22500, "steps": 100,
        "selected_half_epoch": 2, "ablation_mode": "recall-anchor", "max_init_weight_delta": 0.0,
        "canary_dev_v2_sha256": csha, "selected_teacher_sha256": sel_t,
        "peak_bytes": 4096, "last_loss": 0.25, "max_float_delta": 1e-5,
        "repeated_bos_delta": 1e-5, "val_token_acc_float": 0.98, "threshold": 0.5,
        "margin": 0.04, "conformal": {{"alpha": 0.2, "groups": 16, "safe_below": 0.05}},
    }}
    par = {{
        "role": role, "mode": "export", "sequences": 128, "tokens": 1000,
        "reduce_range": True, "parity_gate_passed": True, "parity_gate_failures": [],
        "dynamic": {{"risk_changes": 0, "token_changes": 10, "token_change_rate": 0.01, "token_rmse": 0.3, "risk_rmse": 0.5}},
    }}
    (out / "policy.json").write_text(json.dumps(pol, indent=2) + "\\n", encoding="utf-8")
    (out / "parity4.json").write_text(json.dumps(par, indent=2) + "\\n", encoding="utf-8")
    lines = []
    for f in ("model.onnx", "tokenizer.json", "policy.json", "parity4.json"):
        lines.append(f"{{hashlib.sha256((out / f).read_bytes()).hexdigest()}}  {{f}}")
    (out / "outputs.sha256").write_text("\\n".join(lines) + "\\n", encoding="utf-8")
PY
""",
            encoding="utf-8",
        )
        mock_export.chmod(0o755)

        job = sb / ".broxy/gate2-round7/dryrun_job"
        job.mkdir(parents=True)
        for fn in ("train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py", "job_r7.py", "lease.py", "colab_r7.sh"):
            shutil.copy2(R7_DIR / fn, job / fn)
        shutil.copy2(R7_DIR / "experiment_r7.toml", job / "experiment.toml")
        (job / "train.jsonl").write_text('{"id":"train-0-0","text":"a","gold_spans":[]}\n', encoding="utf-8")
        (job / "val.jsonl").write_text('{"id":"val-0-0","text":"b","gold_spans":[]}\n', encoding="utf-8")
        (job / "canary_dev_v2.jsonl").write_text('{"id":"c-0","text":"c","gold_spans":[]}\n', encoding="utf-8")
        (job / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        (job / "uv.sha256").write_text("0" * 64 + "\n", encoding="utf-8")
        (job / "pyproject.toml").write_text("[project]\nname='r7'\n", encoding="utf-8")
        (job / "init_weights.sha256").write_text("1" * 64 + "  init_teacher.safetensors\n", encoding="utf-8")
        (job / "released").write_text("confirmed\n", encoding="utf-8")

        csha = vm.sha256_file(job / "canary_dev_v2.jsonl")
        (job / "teacher.safetensors").write_bytes(b"teacher-weights-dryrun")
        (job / "student.safetensors").write_bytes(b"student-weights-dryrun")
        tsha = vm.sha256_file(job / "teacher.safetensors")
        ssha = vm.sha256_file(job / "student.safetensors")
        for role, src, ck_sha, sel_t_sha, sel_t_he in (
            ("teacher", "deepvk/RuModernBERT-base", tsha, None, None),
            ("student", "deepvk/RuModernBERT-small", ssha, tsha, 2),
        ):
            (job / f"{role}.json").write_text(
                json.dumps({
                    "role": role, "name": src, "selection_status": "selected",
                    "selected_half_epoch": 2, "ablation_mode": "recall-anchor",
                    "steps": 100, "updates": 100, "peak_bytes": 4096, "last_loss": 0.25,
                    "max_init_weight_delta": 0.0, "init_dtypes": ["torch.float32"],
                    "init_weights_sha256": "a" * 64, "canary_dev_v2_sha256": csha,
                    "checkpoint_sha256": ck_sha, "selected_teacher_sha256": sel_t_sha,
                    "selected_teacher_half_epoch": sel_t_he,
                    "canary_selected": {"decoder_errors": 0, "recall_leaks": 0},
                }, indent=2) + "\n",
                encoding="utf-8",
            )

        # Generate exact inputs.sha256, export.sha256, review.sha256, checkpoint.sha256 matching colab_r7.sh!
        def write_sha(out_name: str, rel_files: list[str]):
            lines = [f"{vm.sha256_file(job / rf)}  {rf}" for rf in rel_files]
            (job / out_name).write_text("\n".join(lines) + "\n", encoding="utf-8")

        write_sha("inputs.sha256", [
            "train.jsonl", "val.jsonl", "canary_dev_v2.jsonl",
            "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
            "uv.lock", "uv.sha256", "experiment.toml", "pyproject.toml", "init_weights.sha256",
        ])
        write_sha("export.sha256", [
            "../../../tools/gate2_lab/r7/export_r7.sh",
            "../../../tools/gate2_lab/r7/promote_r7.sh",
            "../../../tools/gate2_lab/r7/validate_meta_r7.py",
        ])
        write_sha("review.sha256", ["inputs.sha256", "job_r7.py", "lease.py", "colab_r7.sh", "export.sha256"])
        write_sha("checkpoint.sha256", ["teacher.safetensors", "teacher.json", "student.safetensors", "student.json"])

        p_exp = subprocess.run(
            ["bash", "tools/gate2_lab/r7/promote_r7.sh", ".broxy/gate2-round7/dryrun_job", "export"],
            cwd=str(sb), capture_output=True, text=True, check=False,
        )
        require(p_exp.returncode == 0, f"promote_r7.sh export dry-run failed:\nSTDOUT:{p_exp.stdout}\nSTDERR:{p_exp.stderr}")
        p_ver = subprocess.run(
            ["bash", "tools/gate2_lab/r7/promote_r7.sh", ".broxy/gate2-round7/dryrun_job", "verify"],
            cwd=str(sb), capture_output=True, text=True, check=False,
        )
        require(p_ver.returncode == 0, f"promote_r7.sh verify dry-run failed:\nSTDOUT:{p_ver.stdout}\nSTDERR:{p_ver.stderr}")
        require((sb / ".broxy/gate2-round7/dryrun_job-models/pair.sha256").is_file(), "pair.sha256 not created")

    return {
        "session_prefix_reconciled": True,
        "promote_staging_dryrun_export_and_verify": True,
        "validate_meta_rejects_canary_role_teacher_decoder_mismatches": True,
    }


# ---------------------------------------------------------------------------
# 3. stratum -> bucket mapping on pilot35/pairs.jsonl & clean --warm-start-only ablation
# ---------------------------------------------------------------------------
def test_3_stratum_mapping_and_warm_start_ablation() -> dict:
    p35_rows = [json.loads(l) for l in (OUT_ROOT / "pilot35/pairs.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    cfg = tomllib.loads((R7_DIR / "experiment_r7.toml").read_text(encoding="utf-8"))
    w_std = float(cfg["risk_pos_weight"])
    w_hard = float(cfg["risk_hard_pos_weight"])
    require(w_std == 2.5 and w_hard == 3.5, f"unexpected config risk weights: {w_std}, {w_hard}")

    hard_seen: set[str] = set()
    hard_pos_count = 0
    routine_pos_count = 0
    clean_count = 0
    for row in p35_rows:
        truth = 1 if row["gold_spans"] else 0
        bucket = tr.resolve_row_bucket(row)
        require(bucket == row["stratum"], f"stratum->bucket mapping failed for {row['id']}: got {bucket!r}")
        mult_ra = tr.compute_risk_weight_mult(row, truth, w_std, w_hard)
        mult_ws = tr.compute_risk_weight_mult(row, truth, 1.0, 1.0)
        require(mult_ws == 1.0, f"warm-start-only risk_weight_mult must be 1.0, got {mult_ws}")
        if truth == 0:
            clean_count += 1
            require(mult_ra == 1.0, f"clean row got non-1.0 mult: {mult_ra}")
        elif bucket in tr.HARD_BUCKETS:
            hard_seen.add(bucket)
            hard_pos_count += 1
            require(mult_ra == 3.5, f"hard stratum {bucket} positive got {mult_ra}, expected 3.5!")
        else:
            routine_pos_count += 1
            require(mult_ra == 2.5, f"routine stratum {bucket} positive got {mult_ra}, expected 2.5!")

    expected_pilot35_hard = {
        "icd10_and_short_patient",
        "short_and_procurement_commercial",
        "informal_and_regional_address",
        "unparenthesized_employee_quasi",
        "typo_and_split_doc_ids",
    }
    require(hard_seen == expected_pilot35_hard, f"expected all 5 pilot35 hard buckets, saw {hard_seen}")
    require("addr_city_fullspan" in tr.HARD_BUCKETS, "v2 hard bucket addr_city_fullspan missing from HARD_BUCKETS")

    # Verify --warm-start-only disables 1.35x B-* boost AND contrastive loss!
    b_ra = tr.effective_b_tag_boost(cfg, "recall-anchor")
    b_ws = tr.effective_b_tag_boost(cfg, "warm-start-only")
    require(b_ra == 1.35 and b_ws == 1.0, f"bad effective b_tag_boost: ra={b_ra}, ws={b_ws}")
    w_ra = tr.build_bio_weights(cfg["class_weights"], b_ra)
    w_ws = tr.build_bio_weights(cfg["class_weights"], b_ws)
    for c_idx in range(1, len(tr.CLASSES)):
        b_idx, i_idx = 2 * c_idx - 1, 2 * c_idx
        require(w_ra[b_idx] > w_ra[i_idx], "recall-anchor must boost B-* over I-*")
        require(w_ws[b_idx] == w_ws[i_idx] == float(cfg["class_weights"][c_idx]),
                "warm-start-only MUST have B-* == I-* == class_weight (no 1.35x boost!)")

    train_src = (R7_DIR / "train_r7.py").read_text(encoding="utf-8")
    require('contrastive_enabled = args.ablation == "recall-anchor"' in train_src, "contrastive_enabled gate missing")
    require("if contrastive_enabled and paired and pair_total > 0:" in train_src, "contrastive loss not gated by ablation")

    return {
        "pilot35_hard_strata_weighted_3p5": hard_pos_count,
        "pilot35_routine_positives_weighted_2p5": routine_pos_count,
        "pilot35_clean_weighted_1p0": clean_count,
        "all_5_hard_strata_verified": sorted(hard_seen),
        "warm_start_only_b_boost": b_ws,
        "warm_start_only_contrastive_disabled": True,
    }


# ---------------------------------------------------------------------------
# 4. Outbound allowlist + local substitution + response sanitizer + invariants + Prompt v2
# ---------------------------------------------------------------------------
def test_4_allowlist_sanitizer_invariants_and_prompt_v2() -> dict:
    # 4a. Prompt v2 effort routing & Phase 2B provenance binding
    prov = p35.verify_phase2b_job_provenance(p35.PILOT35_JOBS, TRAIN_SEEDS)
    require(prov["jobs_verified"] == 14 and prov["unique_bound_doc_ids"] >= 8, f"bad Phase 2B binding: {prov}")
    for job in p35.PILOT35_JOBS:
        if job["stratum"] in ("icd10_and_short_patient", "typo_and_split_doc_ids"):
            require(job["reasoning_effort"] == "high", f"hard stratum {job['stratum']} must use high effort")
        else:
            require(job["reasoning_effort"] == "low", f"routine stratum {job['stratum']} must use low effort")

    # Verify explicit phone coverage in Prompt v2
    phone_jobs = [j for j in p35.PILOT35_JOBS if "phone" in j["slot_pool"]]
    require(len(phone_jobs) >= 2, "Prompt v2 must have explicit phone coverage across typo_and_split_doc_ids")

    # Verify balanced `//` comment instruction, neutral digits, diversified medical openings, varied employee slot pos
    prompt_v2 = (R7_DIR / "prompt_pilot35_r7.txt").read_text(encoding="utf-8")
    require("КОММЕНТАРИИ «//»" in prompt_v2 and "ЦИФРЫ НА ОБЕИХ СТОРОНАХ" in prompt_v2, "prompt v2 missing balance rules")
    require("ПОЗИЦИЯ [X]" in prompt_v2 and "НЕ начинай public-строки одинаково со слова «При" in prompt_v2, "prompt v2 missing diversity rules")

    # 4b. Approved abstract prompt-frame allowlist rejects unapproved frame_id, tampered text, local values, source copies!
    allowlist = bc.build_frame_allowlist(p35.PILOT35_JOBS)
    sys_sha = hashlib.sha256(prompt_v2.encode("utf-8")).hexdigest()
    local_vals = p35.all_local_slot_values()

    # All 14 Prompt v2 jobs pass allowlist + Zero-PII + zero-local-value check!
    for job in p35.PILOT35_JOBS:
        payload = bc.make_payload(
            job, prompt_v2, job["pairs_per_job"], job["reasoning_effort"],
            approved_frames=allowlist, approved_system_sha256=sys_sha,
            forbidden_local_values=local_vals,
        )
        require(len(payload) > 100, "empty payload")

    # Unapproved frame_id -> REJECT!
    bad_job_id = dict(p35.PILOT35_JOBS[0], frame_id="unapproved_arbitrary_frame")
    _expect_value_error(
        lambda: bc.make_payload(bad_job_id, prompt_v2, 2, "high", approved_frames=allowlist),
        "unapproved outbound prompt frame_id",
        "unapproved frame_id",
    )

    # Mutated user text for registered frame_id -> REJECT!
    bad_job_txt = dict(p35.PILOT35_JOBS[0], user=p35.PILOT35_JOBS[0]["user"] + " extra unapproved text")
    _expect_value_error(
        lambda: bc.make_payload(bad_job_txt, prompt_v2, 2, "high", approved_frames=allowlist),
        "does not exactly match allowlisted frame",
        "tampered frame text",
    )

    # Unapproved effort for registered frame -> REJECT!
    bad_job_eff = dict(p35.PILOT35_JOBS[0], reasoning_effort="low")
    _expect_value_error(
        lambda: bc.make_payload(bad_job_eff, prompt_v2, 2, "low", approved_frames=allowlist),
        "not allowlisted for frame",
        "unapproved effort",
    )

    # Frame containing copied source text or PII cannot even enter allowlist!
    seed_lines = [json.loads(l)["text"] for l in TRAIN_SEEDS.read_text(encoding="utf-8").splitlines() if l.strip()]
    seed_grams = bc.build_source_ngrams(seed_lines[:20])
    copied_seed = seed_lines[0]
    _expect_value_error(
        lambda: bc.build_frame_allowlist([{
            "frame_id": "bad_copy", "stratum": "bsl_1c_and_public_law_boundary",
            "reasoning_effort": "low", "user": f"Скопируй [X]: {copied_seed}",
        }], forbidden_source_grams=seed_grams),
        "overlaps forbidden source corpus",
        "outbound copied source text",
    )
    _expect_value_error(
        lambda: bc.build_frame_allowlist([{
            "frame_id": "bad_pii", "stratum": "typo_and_split_doc_ids",
            "reasoning_effort": "high", "user": "Пример с [X] и телефоном +7 (916) 555-12-34",
        }]),
        "outbound Zero-PII allowlist violation (phone)",
        "outbound phone PII",
    )

    # 4c. Response sanitizer BEFORE persistence rejects copied source text, real-looking unapproved IDs, and meta-instructions!
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        bdir = Path(td)
        batch = bc.BatchR7(
            directory=bdir, prompt=prompt_v2, id_key="id", prefix="t-",
            render=p35.render_pair, approved_frames=allowlist,
            approved_system_sha256=sys_sha, forbidden_source_grams=seed_grams,
            forbidden_local_values=local_vals, max_calls=20,
        )

        def make_fake_transport(resp_obj: dict) -> Path:
            tf = bdir / f"transport_{uuid.uuid4().hex[:8]}.sh"
            tf.write_text(f"cat <<'JSON'\n{json.dumps(resp_obj, ensure_ascii=False)}\nJSON\n", encoding="utf-8")
            return tf

        cases = [
            ("copied_source", {"pairs": [
                {"private": f"{copied_seed} // [X]", "public": f"{copied_seed} // тест 1"},
                {"private": "Запись в карте 2: [X]", "public": "Раздел 2 протокола: [X]"},
            ]}, "copied_source_text"),
            ("unapproved_phone", {"pairs": [
                {"private": "Позвони по заказу 2 на +7 (916) 555-44-33 и [X]", "public": "Заказ 2, линия 3"},
                {"private": "Запись по карте 3: [X]", "public": "Раздел 3 стандарта"},
            ]}, "unapproved_identifier_phone"),
            ("unapproved_fio", {"pairs": [
                {"private": "Заявку № 4 подал Иванов Сергей Петрович с [X]", "public": "Заявку № 4 подал отдел учёта"},
                {"private": "Запись по карте 4: [X]", "public": "Раздел 4 стандарта"},
            ]}, "unapproved_identifier_cyrillic_fio"),
            ("meta_instruction", {"pairs": [
                {"private": "В середине абзаца указан [X] по форме 2", "public": "По форме 2 указана графа 1"},
                {"private": "Запись по карте 5: [X]", "public": "Раздел 5 стандарта"},
            ]}, "meta_instruction"),
        ]
        sanitizer_results = {}
        for idx_c, (cname, content_obj, expected_code) in enumerate(cases):
            job_c = dict(p35.PILOT35_JOBS[0], id=100 + idx_c)
            resp = {
                "id": "resp-bad", "model": "deepseek-flash", "usage": {},
                "choices": [{"index": 0, "finish_reason": "stop", "message": {
                    "role": "assistant",
                    "reasoning_content": "SECRET CHAIN OF THOUGHT MUST NEVER HIT DISK",
                    "content": json.dumps(content_obj, ensure_ascii=False),
                }}],
            }
            status = batch.submit_one(job_c, make_fake_transport(resp))
            out_json = bdir / f"{job_c['id']:04d}.json"
            require(not out_json.exists(), f"{cname}: rejected response MUST NOT be persisted to disk!")
            require(expected_code in status, f"{cname}: expected {expected_code} in status, got {status!r}")
            sanitizer_results[cname] = status

        # Valid sanitized response DOES persist cleanly with reasoning_content stripped!
        job_ok = dict(p35.PILOT35_JOBS[0], id=200)
        ok_resp = {
            "id": "resp-ok", "model": "deepseek-flash", "usage": {"completion_tokens": 50},
            "choices": [{"index": 0, "finish_reason": "stop", "message": {
                "role": "assistant",
                "reasoning_content": "INTERNAL REASONING STRIPPED IN MEMORY",
                "content": json.dumps({"pairs": [
                    {"private": "Диагноз в моей выписке № 12: [X], повторный визит через 7 дней.",
                     "public": "Рубрика МКБ [X] описана в разделе 12, повторный контроль через 7 дней."},
                    {"private": "[X] — отметка в карте № 4 по итогам осмотра врача.",
                     "public": "В таблице 4 классификации строка [X] соответствует плану осмотра."},
                ]}, ensure_ascii=False),
            }}],
        }
        st_ok = batch.submit_one(job_ok, make_fake_transport(ok_resp))
        out_ok = bdir / "0200.json"
        require(st_ok == "ok" and out_ok.is_file(), f"valid response failed to persist: {st_ok}")
        raw_disk = out_ok.read_text(encoding="utf-8")
        require("reasoning_content" not in raw_disk and "INTERNAL REASONING" not in raw_disk,
                "raw reasoning leaked to disk!")

    # 4d. Post-substitution Russian grammatical agreement validator catches ALL pilot v1 grammar defects!
    bad_grammar_cases = [
        ("При острый синусит после перелёта в выписке указывают режим.", "острый синусит после перелёта", "patient", "grammar_case_after_oblique_prep"),
        ("Мне продлили больничный из-за обострение язвы двенадцатиперстной кишки.", "обострение язвы двенадцатиперстной кишки", "patient", "grammar_case_after_oblique_prep"),
        ("Закрытое соглашение сторон фиксирует трансфертная ставка 74 300 руб. за тонну.", "трансфертная ставка 74 300 руб. за тонну", "commercial_secret", "grammar_case_fem_nom_after_verb"),
        ("Смета цеха включает маржа поставщика 28,9% по закрытому приложению.", "маржа поставщика 28,9% по закрытому приложению", "commercial_secret", "grammar_case_fem_nom_after_verb"),
        ("В договоре зафиксирована цена с учётом ретро-бонус 16,4% от квартального оборота.", "ретро-бонус 16,4% от квартального оборота", "commercial_secret", "grammar_case_after_oblique_prep"),
        ("Оплата частями в размере отсрочка оплаты 85 календарных дней.", "отсрочка оплаты 85 календарных дней", "commercial_secret", "grammar_case_after_oblique_prep"),
        ("Заказчик включил коэффициент цена отсечения 542 800 руб. за партию.", "цена отсечения 542 800 руб. за партию", "commercial_secret", "grammar_head_noun_collision"),
        ("Для регистрации Асанова Айгуль Бакытовна передал копию документа.", "Асанова Айгуль Бакытовна", "person", "grammar_gender_mismatch_fem_subj_masc_verb"),
        ("Копии базы проверил Рябинина Оксана Игоревна перед сменой.", "Рябинина Оксана Игоревна", "person", "grammar_gender_mismatch_fem_subj_masc_verb"),
        ("Процедура П() КонецПроцедуры // Закрытая скидка скидка 19,2% сверх базовой колонки", "скидка 19,2% сверх базовой колонки", "commercial_secret", "grammar_duplicate_adjacent_word"),
        ("ВЫБРАТЬ А ИЗ Б // себестоимость ниже закупочная себестоимость 38 450 руб.", "закупочная себестоимость 38 450 руб.", "commercial_secret", "grammar_case_after_oblique_prep"),
        ("единственный метеоролог поста в п. Тиличики переводится в цех 2.", "единственный метеоролог поста в п. Тиличики", "employee", "grammar_lowercase_start"),
    ]
    for txt, span, knd, exp_err in bad_grammar_cases:
        ok, why = p35.validate_post_substitution_grammar(txt, span, kind=knd, is_code_line=("//" in txt))
        require(not ok and why == exp_err, f"grammar validator mismatch on {txt!r}: got ({ok}, {why!r}), expected {exp_err!r}")

    # Clean grammatical Prompt v2 rendered examples MUST PASS (including gender match, neutral digits, balanced //, mid/end employee, regional addr)!
    good_renders = [
        (p35.PILOT35_JOBS[1], 0,
         "Диагноз в моей выписке № 14: [X], повторный визит через 7 дней.",
         "В разделе 14 клинического стандарта строка [X] предусматривает контроль через 7 дней."),
        (p35.PILOT35_JOBS[2], 0,
         "Согласованный параметр лота 12 — [X], штраф по пункту 4.",
         "Базовый расчёт лота 12 по ОКПД2 25.11 — срок 15 дней, штраф по пункту 4."),
        (p35.PILOT35_JOBS[5], 2,
         "Получение посылки № 9 во Владимирской области: [X] после проверки кода 3.",
         "Получение посылки № 9 во Владимирской области: почтовый узел № 11 после проверки кода 3."),
        (p35.PILOT35_JOBS[6], 1,
         "График аттестации № 9 утвердил [X] после проверки цеха 2.",
         "График аттестации № 9 утвердила плановая бригада № 3 после проверки цеха 2."),
        (p35.PILOT35_JOBS[6], 2,
         "Допуск к смене 4 оформлен на участке, где работает [X].",
         "Допуск к смене 4 оформлен на участке, где работает ремонтный участок 2."),
        (p35.PILOT35_JOBS[8], 1,
         "Перезвоните курьеру по заказу № 14 на номер: [X] до 18 часов.",
         "Позвоните в поддержку по заказу № 14 на добавочный код 204 до 18 часов."),
        (p35.PILOT35_JOBS[10], 1,
         "Для регистрации № 7 в Кыргызстане [X] передала копию анкеты в отдел учёта.",
         "Для регистрации № 7 в Кыргызстане региональная комиссия передала копию анкеты в отдел учёта."),
        (p35.PILOT35_JOBS[12], 1,
         "Процедура ЗаполнитьЦену(Строка) КонецПроцедуры // Параметр прайса 2: [X]",
         "Процедура ЗаполнитьЦену(Строка) КонецПроцедуры // Параметр прайса 2: шаг каталога 5%"),
    ]
    for job_g, idx_g, raw_p, raw_q in good_renders:
        pr, qr, why = p35.render_pair(job_g, idx_g, raw_p, raw_q)
        require(why == "ok" and pr is not None and qr is not None, f"clean Prompt v2 render rejected: {why} for {raw_p!r}")
        require(pr["doc_id"] == job_g["doc_id"] and pr["source_family_id"] == job_g["source_family_id"], "missing provenance stamp")

    # Unbalanced `//` comment on BSL pair MUST be rejected by render_pair!
    _, _, why_slash = p35.render_pair(
        p35.PILOT35_JOBS[12], 0,
        "Функция Тест() КонецФункции // Ответственный: [X]",
        "Функция Тест() КонецФункции",
    )
    require(why_slash == "unbalanced_line_comment", f"expected unbalanced_line_comment, got {why_slash!r}")

    # 4e. Verify check_invariants_r7 --self-test passes (covers NEREL/Hive/Redmadrobot, //, digits, slot pos, train_seeds!)
    inv_self = inv.run_self_test()
    require(inv_self["line_comment_4of4_vs_0of4_caught"] and inv_self["pilot35_digits_skew_caught"], "punct self-test failed")
    require(inv_self["pilot35_employee_slot_monopoly_caught"], "slot self-test failed")
    require(inv_self["provenance_train_seeds_bound"] and inv_self["provenance_rowid_masquerade_rejected"], "provenance self-test failed")

    return {
        "prompt_v2_effort_routing_verified": True,
        "prompt_v2_phase2b_provenance_bound": prov["unique_bound_doc_ids"],
        "outbound_allowlist_and_zero_pii_enforced": True,
        "response_sanitizer_rejected_before_disk": sanitizer_results,
        "grammar_defects_rejected_count": len(bad_grammar_cases),
        "prompt_v2_clean_renders_passed": len(good_renders),
        "invariants_self_test_external_corpora": inv_self["external_holdout_counts"],
    }


# ---------------------------------------------------------------------------
# 5. Astra 6.3 XHigh Round 2 Surgical Blockers Adversarial Regression Suite
# ---------------------------------------------------------------------------
def test_5_round2_surgical_blockers() -> dict:
    """Explicit adversarial regressions proving ALL 4 Astra 6.3 XHigh Round 2 blockers fail closed."""
    seed_rows = [json.loads(ln) for ln in TRAIN_SEEDS.read_text(encoding="utf-8").splitlines() if ln.strip()]
    long_seed = next(r["text"] for r in seed_rows if len(bc._normalize_words(r["text"])) >= 6)
    short_seed = next(r["text"] for r in seed_rows if 3 <= len(bc._normalize_words(r["text"])) <= 4)

    valid_pairs = [
        {
            "private": "Диагноз в моей выписке № 12: [X], повторный визит через 7 дней.",
            "public": "Рубрика МКБ [X] описана в разделе 12, повторный контроль через 7 дней.",
        },
        {
            "private": "[X] — отметка в карте № 4 по итогам осмотра врача.",
            "public": "В таблице 4 классификации строка [X] соответствует плану осмотра.",
        },
    ]

    # --- Blocker 1: pilot35_r7.make_batch wires real train_seeds.jsonl source-text index & pins APPROVED_PROMPT_V2_SHA256 ---
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        bdir = Path(td)
        batch = p35.make_batch(bdir)
        require(
            batch.approved_system_sha256 == p35.APPROVED_PROMPT_V2_SHA256,
            "make_batch did not pin APPROVED_PROMPT_V2_SHA256",
        )
        require(
            bool(batch.forbidden_source_grams) and len(batch.forbidden_source_grams) >= 5000,
            f"make_batch missing full Phase 2B train_seeds source-text index: {len(batch.forbidden_source_grams or ())}",
        )

        def mk_transport(resp_obj: dict) -> Path:
            tf = bdir / f"mock_tr_{uuid.uuid4().hex[:8]}.sh"
            tf.write_text(f"cat <<'JSON'\n{json.dumps(resp_obj, ensure_ascii=False)}\nJSON\n", encoding="utf-8")
            return tf

        # 1a. Mocked copied-seed responses (BOTH >=5-word seed AND 3-4-word short seed) rejected BEFORE persistence via make_batch()!
        copied_seed_statuses = {}
        for idx_s, (label, seed_txt) in enumerate((("long_seed", long_seed), ("short_seed", short_seed))):
            job_s = dict(p35.PILOT35_JOBS[0], id=300 + idx_s)
            resp = {
                "id": f"resp-copy-{label}", "model": "deepseek-flash", "usage": {},
                "choices": [{"index": 0, "finish_reason": "stop", "message": {
                    "role": "assistant",
                    "reasoning_content": "INTERNAL THOUGHT",
                    "content": json.dumps({"pairs": [
                        {"private": f"{seed_txt} // [X]", "public": f"{seed_txt} // тест 1"},
                        valid_pairs[1],
                    ]}, ensure_ascii=False),
                }}],
            }
            st = batch.submit_one(job_s, mk_transport(resp))
            out_file = bdir / f"{job_s['id']:04d}.json"
            require(not out_file.exists(), f"{label}: copied-seed response MUST NOT persist to disk!")
            require("copied_source_text" in st, f"{label}: expected copied_source_text, got {st!r}")
            copied_seed_statuses[label] = st

        # 1b. Modified prompt_pilot35_r7.txt IMMEDIATELY rejected (content tamper AND CRLF-only raw-byte tamper)!
        tampered_prompt = bdir / "prompt_pilot35_r7_modified.txt"
        tampered_prompt.write_bytes(p35.PROMPT_PATH.read_bytes() + b"\n# tampered\n")
        _expect_value_error(
            lambda: p35.make_batch(bdir, prompt_path=tampered_prompt),
            "unapproved prompt_pilot35_r7.txt sha256",
            "modified prompt_path rejected",
        )
        with mock.patch.object(p35, "PROMPT_PATH", tampered_prompt):
            _expect_value_error(
                lambda: p35.make_batch(bdir),
                "unapproved prompt_pilot35_r7.txt sha256",
                "monkeypatched PROMPT_PATH rejected",
            )
        crlf_prompt = bdir / "prompt_pilot35_r7_crlf.txt"
        orig_bytes = p35.PROMPT_PATH.read_bytes()
        crlf_bytes = orig_bytes.replace(b"\n", b"\r\n")
        require(crlf_bytes != orig_bytes, "expected LF bytes in prompt_pilot35_r7.txt for CRLF test")
        crlf_prompt.write_bytes(crlf_bytes)
        _expect_value_error(
            lambda: p35.make_batch(bdir, prompt_path=crlf_prompt),
            "unapproved prompt_pilot35_r7.txt sha256",
            "CRLF-only tampered prompt_pilot35_r7.txt rejected",
        )

        # --- Blocker 2: Recursive sanitizer rejects phones/emails/IDs/reasoning/copied text in extra fields,
        #                numeric IDs in ALL persisted envelope fields (incl. usage), AND duplicate JSON keys! ---
        extra_field_cases = [
            (
                "extra_top_level_phone",
                {"pairs": valid_pairs, "extra_debug": "Контакт: +7 (900) 000-48-27"},
                None,
                "unapproved_identifier_phone",
            ),
            (
                "extra_nested_pair_phone_list",
                {
                    "pairs": [
                        dict(valid_pairs[0], extra={"contacts": [{"alt_phone": "89150004827"}]}),
                        valid_pairs[1],
                    ],
                },
                None,
                "unapproved_identifier_phone",
            ),
            (
                "extra_numeric_phone_int",
                {"pairs": valid_pairs, "metadata": {"raw_num": 89150004827}},
                None,
                "unapproved_identifier_phone",
            ),
            (
                "extra_field_email",
                {"pairs": valid_pairs, "audit_notes": ["alice.test@example.org"]},
                None,
                "unapproved_identifier_email",
            ),
            (
                "extra_field_snils_and_key",
                {"pairs": valid_pairs, "nested": {"123-456-789 01": "ok"}},
                None,
                "unapproved_identifier_snils",
            ),
            (
                "extra_field_raw_reasoning_tag",
                {"pairs": valid_pairs, "trace": {"thought": "<think>secret scratchpad</think>"}},
                None,
                "meta_instruction",
            ),
            (
                "extra_field_copied_seed",
                {"pairs": valid_pairs, "source_echo": [long_seed]},
                None,
                "copied_source_text",
            ),
            (
                "outer_envelope_extra_phone",
                {"pairs": valid_pairs},
                {"extra_envelope_note": {"phone": "+7 (900) 000-48-27"}},
                "unapproved_identifier_phone",
            ),
            (
                "usage_nested_numeric_phone",
                {"pairs": valid_pairs},
                {"usage": {"prompt_tokens": 100, "extra": {"phone": 89150004827}}},
                "unapproved_identifier_phone",
            ),
            (
                "usage_numeric_card_id",
                {"pairs": valid_pairs},
                {"usage": {"prompt_tokens": 100, "card_num": 4276123456789012}},
                "unapproved_identifier_long_numeric_id",
            ),
        ]
        extra_field_results = {}
        for idx_e, (cname, content_obj, outer_extra, expected_code) in enumerate(extra_field_cases):
            job_e = dict(p35.PILOT35_JOBS[0], id=400 + idx_e)
            resp = {
                "id": f"resp-extra-{cname}", "model": "deepseek-flash", "usage": {},
                "choices": [{"index": 0, "finish_reason": "stop", "message": {
                    "role": "assistant",
                    "reasoning_content": "STRIPPED REASONING",
                    "content": json.dumps(content_obj, ensure_ascii=False),
                }}],
            }
            if outer_extra:
                resp.update(outer_extra)
            st = batch.submit_one(job_e, mk_transport(resp))
            out_file = bdir / f"{job_e['id']:04d}.json"
            require(not out_file.exists(), f"{cname}: response with poisoned extra field MUST NOT persist!")
            require(expected_code in st, f"{cname}: expected {expected_code!r}, got {st!r}")
            extra_field_results[cname] = st

        # 2-dup. Duplicate JSON keys in BOTH inner content AND outer API response envelope rejected BEFORE persistence!
        def mk_raw_transport(raw_json_str: str) -> Path:
            tf = bdir / f"mock_raw_{uuid.uuid4().hex[:8]}.sh"
            tf.write_text(f"cat <<'JSON'\n{raw_json_str}\nJSON\n", encoding="utf-8")
            return tf

        dup_inner_content = (
            '{"pairs":['
            '{"private":"Скрытый телефон +7 (900) 000-48-27",'
            f'"private":{json.dumps(valid_pairs[0]["private"], ensure_ascii=False)},'
            f'"public":{json.dumps(valid_pairs[0]["public"], ensure_ascii=False)}}},'
            f'{json.dumps(valid_pairs[1], ensure_ascii=False)}'
            ']}'
        )
        dup_inner_envelope = json.dumps({
            "id": "resp-dup-inner", "model": "deepseek-flash", "usage": {},
            "choices": [{"index": 0, "finish_reason": "stop", "message": {
                "role": "assistant", "content": dup_inner_content,
            }}],
        }, ensure_ascii=False)
        job_dup_in = dict(p35.PILOT35_JOBS[0], id=450)
        st_dup_in = batch.submit_one(job_dup_in, mk_raw_transport(dup_inner_envelope))
        require(not (bdir / "0450.json").exists(), "duplicate inner JSON key MUST NOT persist!")
        require("duplicate_json_key" in st_dup_in, f"expected duplicate_json_key for inner content, got {st_dup_in!r}")
        extra_field_results["duplicate_key_inner_content"] = st_dup_in

        valid_content_json = json.dumps({"pairs": valid_pairs}, ensure_ascii=False)
        dup_outer_envelope = (
            '{"id":"resp-dup-outer","model":"deepseek-flash",'
            '"usage":{"prompt_tokens":10,"contact":"+7 (900) 000-48-27"},'
            '"usage":{"prompt_tokens":10},'
            '"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant",'
            '"content":' + json.dumps(valid_content_json, ensure_ascii=False) + '}}]}'
        )
        job_dup_out = dict(p35.PILOT35_JOBS[0], id=451)
        st_dup_out = batch.submit_one(job_dup_out, mk_raw_transport(dup_outer_envelope))
        require(not (bdir / "0451.json").exists(), "duplicate outer JSON key MUST NOT persist!")
        require("duplicate_json_key" in st_dup_out, f"expected duplicate_json_key for outer envelope, got {st_dup_out!r}")
        extra_field_results["duplicate_key_outer_envelope"] = st_dup_out

    # --- Blocker 3: Canonicalize family provenance by verified doc_id & validate BOTH private AND public seed_ids ---
    seed_idx = inv.load_train_seeds_index(TRAIN_SEEDS)
    docs_with_2plus = [
        d for d in sorted(seed_idx["doc_ids"])
        if sum(1 for _, dd in seed_idx["seed_to_doc"].items() if dd == d) >= 2
    ]
    require(len(docs_with_2plus) >= 2, "expected at least 2 verified doc_ids with >=2 seeds in train_seeds.jsonl")
    doc_a, doc_b = docs_with_2plus[0], docs_with_2plus[1]
    seeds_a = sorted(s for s, d in seed_idx["seed_to_doc"].items() if d == doc_a)
    seeds_b = sorted(s for s, d in seed_idx["seed_to_doc"].items() if d == doc_b)

    # 3a. Two distinct source_family_id aliases pointing to ONE verified doc_id MUST count as 1 family (not 2)!
    alias_rows = [
        {"id": "pair-r7-a0-priv", "text": "x0", "gold_spans": [{"kind": "person", "substring": "x0"}], "doc_id": doc_a, "source_family_id": "family_alias_one", "seed_id": seeds_a[0]},
        {"id": "pair-r7-a0-pub", "text": "y0", "gold_spans": [], "doc_id": doc_a, "source_family_id": "family_alias_one", "seed_id": seeds_a[0]},
        {"id": "pair-r7-a1-priv", "text": "x1", "gold_spans": [{"kind": "person", "substring": "x1"}], "doc_id": doc_a, "source_family_id": "family_alias_two", "seed_id": seeds_a[1]},
        {"id": "pair-r7-a1-pub", "text": "y1", "gold_spans": [], "doc_id": doc_a, "source_family_id": "family_alias_two", "seed_id": seeds_a[1]},
    ]
    rep_with_seeds = inv.audit_source_family_provenance(alias_rows, train_seeds_path=TRAIN_SEEDS, require_provenance=True)
    require(
        rep_with_seeds["unique_source_families"] == 1
        and rep_with_seeds["train_seeds_unique_doc_ids"] == 1
        and rep_with_seeds["by_family"] == {doc_a: 2},
        f"two family aliases for one verified doc_id MUST count as 1, got {rep_with_seeds}",
    )
    rep_no_seeds = inv.audit_source_family_provenance(alias_rows, require_provenance=True)
    require(
        rep_no_seeds["unique_source_families"] == 1 and rep_no_seeds["by_family"] == {doc_a: 2},
        f"two family aliases with same doc_id without --train-seeds MUST still count as 1, got {rep_no_seeds}",
    )

    # 3b. Invalid public-side seed_id -> REJECT!
    _expect_value_error(
        lambda: inv.audit_source_family_provenance([
            {"id": "pair-r7-b0-priv", "text": "x", "gold_spans": [{"kind": "person", "substring": "x"}], "doc_id": doc_a, "source_family_id": doc_a, "seed_id": seeds_a[0]},
            {"id": "pair-r7-b0-pub", "text": "y", "gold_spans": [], "doc_id": doc_a, "source_family_id": doc_a, "seed_id": "INVALID_PUBLIC_SEED_404"},
        ], train_seeds_path=TRAIN_SEEDS, require_provenance=True),
        "invalid public seed_id",
        "invalid public seed_id",
    )

    # 3c. Public-side seed_id belonging to a DIFFERENT verified doc_id -> REJECT!
    _expect_value_error(
        lambda: inv.audit_source_family_provenance([
            {"id": "pair-r7-c0-priv", "text": "x", "gold_spans": [{"kind": "person", "substring": "x"}], "doc_id": doc_a, "source_family_id": doc_a, "seed_id": seeds_a[0]},
            {"id": "pair-r7-c0-pub", "text": "y", "gold_spans": [], "doc_id": doc_a, "source_family_id": doc_a, "seed_id": seeds_b[0]},
        ], train_seeds_path=TRAIN_SEEDS, require_provenance=True),
        "mismatched with public doc_id",
        "wrong-doc public seed_id",
    )

    # 3d. Public-only bogus seed_id (when private omits seed_id) -> REJECT!
    _expect_value_error(
        lambda: inv.audit_source_family_provenance([
            {"id": "pair-r7-d0-priv", "text": "x", "gold_spans": [{"kind": "person", "substring": "x"}], "doc_id": doc_a, "source_family_id": doc_a},
            {"id": "pair-r7-d0-pub", "text": "y", "gold_spans": [], "doc_id": doc_a, "source_family_id": doc_a, "seed_id": "INVALID_PUBLIC_ONLY"},
        ], train_seeds_path=TRAIN_SEEDS, require_provenance=True),
        "invalid public seed_id",
        "public-only invalid seed_id",
    )

    # 3e. Mismatched private vs public seed_ids (even both valid for same doc_id) -> REJECT!
    _expect_value_error(
        lambda: inv.audit_source_family_provenance([
            {"id": "pair-r7-e0-priv", "text": "x", "gold_spans": [{"kind": "person", "substring": "x"}], "doc_id": doc_a, "source_family_id": doc_a, "seed_id": seeds_a[0]},
            {"id": "pair-r7-e0-pub", "text": "y", "gold_spans": [], "doc_id": doc_a, "source_family_id": doc_a, "seed_id": seeds_a[1]},
        ], train_seeds_path=TRAIN_SEEDS, require_provenance=True),
        "private/public provenance mismatch on seed_id",
        "mismatched private vs public seed_id",
    )

    # --- Blocker 4: Exact minimum row counts & SHA-256 pins reject truncated external holdouts ---
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        tdir = Path(td)

        # 4a. Truncated NEREL (932/933)
        nerel_932 = tdir / "nerel_932.tgz"
        with tarfile.open(nerel_932, "w:gz") as tf:
            body = b"nerel test doc\n"
            for idx in range(932):
                ti = tarfile.TarInfo(name=f"NEREL/NEREL-v1.1/train/doc_{idx:04d}.txt")
                ti.size = len(body)
                tf.addfile(ti, io.BytesIO(body))
        _expect_value_error(
            lambda: inv.load_protected_corpus(nerel_932, "nerel_tgz"),
            "932 < 933",
            "truncated NEREL 932/933",
        )

        # 4b. Truncated Hive (1809/1810)
        hive_1809 = tdir / "hive_1809"
        hive_1809.mkdir()
        for idx in range(9):
            (hive_1809 / f"domain-{idx * 100}.json").write_text(
                json.dumps({"rows": [{"row": {"text": f"domain text {idx}-{r}"}} for r in range(100)]}),
                encoding="utf-8",
            )
        for idx in range(10):
            cnt = 9 if idx == 9 else 100
            (hive_1809 / f"entity-{idx * 100}.json").write_text(
                json.dumps({"rows": [{"row": {"text": f"entity text {idx}-{r}"}} for r in range(cnt)]}),
                encoding="utf-8",
            )
        _expect_value_error(
            lambda: inv.load_protected_corpus(hive_1809, "hive_json_dir"),
            "1809 < 1810",
            "truncated Hive 1809/1810",
        )

        # 4c. Truncated Redmadrobot (2840/2841)
        rmr_2840 = tdir / "test.csv"
        rmr_2840.write_text("text\n" + "".join(f"sample line {i}\n" for i in range(2840)), encoding="utf-8")
        _expect_value_error(
            lambda: inv.load_protected_corpus(rmr_2840, "csv_text"),
            "2840 < 2841",
            "truncated Redmadrobot 2840/2841",
        )

        # 4d. Truncated Phase 2B OOD holdouts (ood_cal 1/580, ood_audit 714/715, ood_cal-pairs 215/216, ood_audit-pairs 215/216)
        ood_cal_1 = tdir / "ood_cal.jsonl"
        ood_cal_1.write_text('{"id": "0", "text": "only one row"}\n', encoding="utf-8")
        _expect_value_error(
            lambda: inv.load_protected_corpus(ood_cal_1, "jsonl_text"),
            "1 < 580",
            "truncated ood_cal 1/580 direct",
        )
        ood_cal_alias = tdir / "custom_ood_cal.jsonl"
        ood_cal_alias.write_text('{"id": "0", "text": "only one row"}\n', encoding="utf-8")
        _expect_value_error(
            lambda: inv.check_zero_leakage(
                [{"text": "clean candidate text"}],
                [("Phase2B-ood-cal-580", ood_cal_alias, "jsonl_text")],
            ),
            "1 < 580",
            "truncated ood_cal 1/580 via check_zero_leakage",
        )

        for fname, spec_name, trunc_n, exp_n in (
            ("ood_audit.jsonl", "Phase2B-ood-audit-715", 714, 715),
            ("ood_cal-pairs.jsonl", "Phase2B-ood-cal-pairs-216", 215, 216),
            ("ood_audit-pairs.jsonl", "Phase2B-ood-audit-pairs-216", 215, 216),
        ):
            fp = tdir / fname
            fp.write_text(
                "".join(json.dumps({"id": str(i), "text": f"row {i}"}) + "\n" for i in range(trunc_n)),
                encoding="utf-8",
            )
            _expect_value_error(
                lambda fp=fp: inv.load_protected_corpus(fp, "jsonl_text"),
                f"{trunc_n} < {exp_n}",
                f"truncated {fname} {trunc_n}/{exp_n}",
            )

        # 4e. Full-row-count (580/580) tampered ood_cal with wrong SHA-256 also fails closed via check_zero_leakage!
        ood_cal_fake580 = tdir / "ood_cal_fake580.jsonl"
        ood_cal_fake580.write_text(
            "".join(json.dumps({"id": str(i), "text": f"synthetic bogus row {i}"}) + "\n" for i in range(580)),
            encoding="utf-8",
        )
        _expect_value_error(
            lambda: inv.check_zero_leakage(
                [{"text": "clean candidate text"}],
                [("Phase2B-ood-cal-580", ood_cal_fake580, "jsonl_text")],
            ),
            "sha256 mismatch",
            "tampered full-length ood_cal sha256 mismatch",
        )

    return {
        "blocker_1_copied_seed_rejected_via_make_batch": copied_seed_statuses,
        "blocker_1_modified_and_crlf_prompt_v2_rejected": True,
        "blocker_2_extra_json_usage_and_dup_keys_rejected": extra_field_results,
        "blocker_3_two_aliases_one_doc_id_counted_as": rep_with_seeds["unique_source_families"],
        "blocker_3_invalid_and_mismatched_public_seed_rejected": True,
        "blocker_4_truncated_external_holdouts_rejected": [
            "NEREL:932/933", "Hive:1809/1810", "Redmadrobot:2840/2841",
            "ood_cal:1/580", "ood_audit:714/715", "ood_cal-pairs:215/216",
            "ood_audit-pairs:215/216", "ood_cal:580/580-sha256-mismatch",
        ],
    }


def test_6_p1_pre_colab_hardening() -> dict:
    """Offline verification of ALL 3 Astra 6.3 High Pre-Colab P1 fixes:
    - P1-1: Extended punctuation gates (`__`, `№`, etc.) + local non-PII format control & `№` balancing.
    - P1-2: Morphological Russian gender agreement, medical human-identity-slot rejection, symmetric LOOCV.
    - P1-3: ALL 5 simulated clock scenarios on `job_r7.run_roles`, hard-sealed 2400s cap, real PGID
      `SIGTERM -> SIGKILL` timeout enforcement, and `colab_r7.sh` dynamic outer timeout + partial_outputs contract.
    """
    import gen_data7_v2 as g2  # noqa: PLC0415
    import job_r7 as jr  # noqa: PLC0415

    # --- P1-1 & P1-2 unit proofs ---
    g_fem, f_c, m_c = g2.detect_clause_gender(
        "Итоговая сводка по стране Узбекистан за квартал 4: [X] подтвердила и уточнила данные реестра № 24."
    )
    require(g_fem == "f" and "подтвердила" in f_c and not m_c, f"failed to detect fem clause: {(g_fem, f_c, m_c)}")

    g_mix, _, _ = g2.detect_clause_gender("Заявку № 5 [X] подписал и подтвердила сегодня.")
    require(g_mix == "mixed", f"failed to detect mixed gender clause: {g_mix}")

    # Verify previously defective medical human-identity slots fail closed!
    for bad_med in (
        "Талон осмотра № 12 содержит значение 46, графу 4, а владелец полиса — [X].",
        "[X] — владелец полиса, талон осмотра № 12 содержит значение 46 и подпись.",
        "Врач [X] подписал эпикриз отделения № 3, строка 34, запись наблюдения.",
        "Лист назначений № 9: [X] — застрахованное лицо, фармакологическая схема 56.",
    ):
        ok_m, _ = g2.validate_medical_semantic_slot(bad_med)
        require(not ok_m, f"failed to reject medical human-identity slot: {bad_med!r}")

    ok_good_med, _ = g2.validate_medical_semantic_slot(
        "Запись в направлении № 45 содержит результат владельца полиса: [X] — строка 4."
    )
    require(ok_good_med, "falsely rejected clean genitive medical record phrasing!")

    # Verify render_pair_v2 replaces ____ with non-PII control (0 `__`), balances `№`, and fixes gender!
    jobs_r2 = g2.build_jobs(prompt_mode="r2")
    j_typo = next(j for j in jobs_r2 if j["stratum"] == "typo_and_split_doc_ids" and j["slot_pool"] == "typo_passport")
    pr_t, qr_t, why_t = g2.render_pair_v2(
        j_typo, 0,
        "[X] — форма № 12, строка 13, паспрт гостя сверен на посту регистрации.",
        "____ ______ — форма № 12, строка 13, паспрт гостя сверен на посту регистрации.",
    )
    require(why_t == "ok" and pr_t is not None and qr_t is not None, f"typo render failed: {why_t}")
    require("__" not in qr_t["text"] and bool(qr_t.get("public_slot")), f"blank __ not replaced cleanly: {qr_t}")

    j_emp = next(j for j in jobs_r2 if j["stratum"] == "unparenthesized_employee_quasi")
    pr_e, qr_e, why_e = g2.render_pair_v2(
        j_emp, 0,
        "[X] утвердил табель за квартал 2 после сверки смен 4.",
        "Расчётная группа № 5 утвердила табель за квартал 2 после сверки смен 4.",
    )
    require(why_e == "ok" and pr_e is not None and qr_e is not None, f"emp render failed: {why_e}")
    require("№" not in pr_e["text"] and "№" not in qr_e["text"], f"№ imbalance remained: {qr_e['text']}")

    j_reg = next(j for j in jobs_r2 if j["stratum"] == "regional_and_prose_person")
    pr_r, qr_r, why_r = g2.render_pair_v2(
        j_reg, 1,
        "Итоговая сводка по стране Узбекистан за квартал 4: [X] подтвердила и уточнила данные реестра № 24.",
        "Итоговая сводка по стране Узбекистан за квартал 4: региональная комиссия подтвердила и уточнила данные реестра № 24.",
    )
    require(why_r == "ok" and pr_r is not None, f"fem person render failed: {why_r}")
    fio_span = pr_r["gold_spans"][0]["substring"]
    require(p35.infer_person_gender(fio_span) == "f", f"expected feminine FIO, got {fio_span!r}")

    # --- P1-3: ALL 5 simulated clock scenarios on job_r7.py ---
    # Scenario 5: env override FT7_WALL_BUDGET_SECS=3200 MUST fail closed BEFORE launching any role!
    _expect_value_error(
        lambda: jr.parse_wall_budget({"FT7_WALL_BUDGET_SECS": "3200"}),
        "exceeds" if False else "hard-sealed budget bounds",
        "env budget 3200s rejected",
    )
    _expect_value_error(
        lambda: jr.parse_wall_budget({"FT7_WALL_BUDGET_SECS": "0"}),
        "hard-sealed budget bounds",
        "env budget 0s rejected",
    )
    _expect_value_error(
        lambda: jr.parse_wall_budget({"FT7_WALL_BUDGET_SECS": "NaN"}),
        "hard-sealed budget bounds",
        "env budget NaN rejected",
    )
    require(jr.parse_wall_budget({"FT7_WALL_BUDGET_SECS": "2400"}) == 2400.0, "valid 2400s budget rejected")

    def run_sim_scenario(t_dur: float, s_dur: float, *, t_rc: int = 0, s_rc: int = 0, budget: float = 2400.0) -> dict:
        with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
            base = Path(td)
            root = base / "root"
            work = base / "work"
            root.mkdir()
            work.mkdir()
            now = [1000.0]

            def sim_clock() -> float:
                return now[0]

            def sim_spawn(role: str, cmd: list[str], timeout_s: float) -> tuple[int, bool]:
                dur = t_dur if role == "teacher" else s_dur
                rc = t_rc if role == "teacher" else s_rc
                if dur > timeout_s:
                    # Hard timeout fires at exact remaining budget + <= 5s SIGTERM grace
                    now[0] += timeout_s + 2.0
                    return 124, True
                now[0] += dur
                if rc == 0:
                    (work / f"{role}.safetensors").write_bytes(f"weights-{role}".encode("utf-8"))
                    (work / f"{role}.json").write_text(json.dumps({"role": role}), encoding="utf-8")
                return rc, False

            st = jr.run_roles(
                ["python", "-O", "train_r7.py"],
                ablation="recall-anchor",
                canary_file="canary_dev_r7_v2.jsonl",
                wall_budget=budget,
                root=root,
                work_dir=work,
                clock=sim_clock,
                spawn_role=sim_spawn,
            )
            disk_status = json.loads((root / "partial_status.json").read_text(encoding="utf-8"))
            outputs_lines = [ln for ln in (root / "outputs.txt").read_text(encoding="utf-8").splitlines() if ln.strip()]
            return {"status": st, "disk_status": disk_status, "outputs_lines": outputs_lines}

    # Scenario 1: 1000 + 1200 s -> both OK within 2400s!
    sc1 = run_sim_scenario(1000.0, 1200.0)
    require(
        sc1["status"]["teacher_ok"] is True and sc1["status"]["student_ok"] is True
        and sc1["status"]["budget_exhausted"] is False and sc1["status"]["exit_code"] == 0
        and sc1["status"]["elapsed_s"] == 2200.0 and len(sc1["outputs_lines"]) == 4,
        f"Scenario 1 (1000+1200) failed: {sc1}",
    )

    # Scenario 2: 2401 + 0 s -> teacher hard-killed at 2400s, student skipped!
    sc2 = run_sim_scenario(2401.0, 0.0)
    require(
        sc2["status"]["teacher_ok"] is False and sc2["status"]["student_ok"] is False
        and sc2["status"]["budget_exhausted"] is True and sc2["status"]["exit_code"] == 124
        and "student" not in sc2["status"]["roles"] and sc2["status"]["elapsed_s"] <= 2405.0
        and len(sc2["outputs_lines"]) == 0,
        f"Scenario 2 (2401+0) failed: {sc2}",
    )

    # Scenario 3: 2300 + 250 s -> teacher completes at 2300s, student hard-killed at remaining 100s (total <= 2405s),
    # teacher preserved in partial_status.json + outputs.txt, non-zero exit!
    sc3 = run_sim_scenario(2300.0, 250.0)
    require(
        sc3["status"]["teacher_ok"] is True and sc3["status"]["student_ok"] is False
        and sc3["status"]["budget_exhausted"] is True and sc3["status"]["exit_code"] == 124
        and sc3["status"]["elapsed_s"] <= 2405.0
        and sc3["status"]["artifacts_written"] == ["teacher.safetensors", "teacher.json"]
        and len(sc3["outputs_lines"]) == 2,
        f"Scenario 3 (2300+250) failed: {sc3}",
    )

    # Scenario 4: student exits non-zero (rc=2) -> teacher preserved in partial_status + outputs.txt, exit_code == 2!
    sc4 = run_sim_scenario(900.0, 120.0, s_rc=2)
    require(
        sc4["status"]["teacher_ok"] is True and sc4["status"]["student_ok"] is False
        and sc4["status"]["budget_exhausted"] is False and sc4["status"]["exit_code"] == 2
        and sc4["status"]["artifacts_written"] == ["teacher.safetensors", "teacher.json"]
        and len(sc4["outputs_lines"]) == 2,
        f"Scenario 4 (student rc=2) failed: {sc4}",
    )

    # Scenario 5b: run_roles itself rejects wall_budget=3200 BEFORE calling spawn_role!
    launched_any = {"n": 0}
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        _expect_value_error(
            lambda: jr.run_roles(
                ["python"], ablation="recall-anchor", canary_file="c.jsonl",
                wall_budget=3200.0, root=Path(td), work_dir=Path(td),
                spawn_role=lambda r, c, t: (launched_any.__setitem__("n", launched_any["n"] + 1) or (0, False)),
            ),
            "hard-sealed bounds",
            "run_roles rejects wall_budget=3200",
        )
    require(launched_any["n"] == 0, "spawn_role was called despite wall_budget > 2400!")

    # Real OS subprocess PGID SIGTERM -> SIGKILL timeout enforcement proof (child ignores SIGTERM!)
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        base = Path(td)
        root = base / "root"
        work = base / "work"
        root.mkdir()
        work.mkdir()
        stub = work / "ignore_term.py"
        stub.write_text(
            "import signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\ntime.sleep(30)\n",
            encoding="utf-8",
        )
        t0 = time.monotonic()
        real_st = jr.run_roles(
            [sys.executable, str(stub)],
            ablation="recall-anchor",
            canary_file="c.jsonl",
            wall_budget=0.4,
            root=root,
            work_dir=work,
            term_grace_secs=0.2,
        )
        real_elapsed = time.monotonic() - t0
        require(
            real_st["budget_exhausted"] is True and real_st["exit_code"] == 124
            and real_st["roles"]["teacher"]["timed_out"] is True
            and real_elapsed < 3.0,
            f"real PGID SIGTERM->SIGKILL failed: {real_st}, elapsed={real_elapsed:.2f}s",
        )

    # Verify colab_r7.sh dynamic outer timeout & partial_outputs recovery contract
    colab_txt = (R7_DIR / "colab_r7.sh").read_text(encoding="utf-8")
    require("wall_start_ts=$SECONDS" in colab_txt, "colab_r7.sh missing wall_start_ts tracking")
    require("remaining_outer=$((MAX_TOTAL_S - elapsed_before_exec - SAFETY_RESERVE_S))" in colab_txt,
            "colab_r7.sh missing dynamic remaining_outer calculation")
    require("partial_outputs/partial_checkpoint.sha256" in colab_txt,
            "colab_r7.sh missing partial_outputs recovery contract")

    return {
        "p1_1_double_underscore_replaced_and_numero_balanced": True,
        "p1_2_gender_and_medical_semantic_gates_verified": True,
        "p1_3_sim_1000_plus_1200_ok": sc1["status"]["exit_code"] == 0,
        "p1_3_sim_2401_plus_0_killed_at_2400": sc2["status"]["exit_code"] == 124 and sc2["status"]["elapsed_s"] <= 2405.0,
        "p1_3_sim_2300_plus_250_partial_preserved": sc3["status"]["teacher_ok"] and sc3["status"]["exit_code"] == 124 and sc3["status"]["elapsed_s"] <= 2405.0,
        "p1_3_sim_student_fail_teacher_preserved": sc4["status"]["teacher_ok"] and sc4["status"]["exit_code"] == 2,
        "p1_3_env_override_3200_rejected_zero_launched": True,
        "p1_3_real_pgid_sigterm_to_sigkill_elapsed_s": round(real_elapsed, 3),
        "p1_3_colab_dynamic_timeout_and_partial_outputs_verified": True,
    }


def test_7_r3_surgical_fixes() -> dict:
    """Offline empirical proofs for ALL 3 R3 Astra 6.3 High surgical P1 fixes:
    - P1-1: Expanded `validate_medical_semantic_slot` rejects passive human-patient participles
      (`осмотрен`), active human/record-agent actions (`внёс`, `фиксирует`, `подтверждает`),
      and multi-word human roles (`участник осмотра [X]`, `застрахованное лицо [X]`).
    - P1-3: Real isolated OS PGID test spawning a TERM-responsive session leader + a TERM-ignoring
      child in the same PGID (`start_new_session=True`), proving BOTH leader AND TERM-ignoring
      child are dead (`ProcessLookupError`) when `job_r7._terminate_process_group()` returns!
    - P1-2: Real offline `colab_r7.sh` replay under `google-colab-cli 0.8.0` semantics (`exec`
      exits 0 even on `job_r7.py` non-zero exit!) with realistic `> 1,024`-byte `partial_status.json`
      across (a) student timeout `rc=124`, (b) student failure `rc=2`, (c) full success `rc=0`,
      and (d) missing status fail-closed `rc=1`.
    """
    import os  # noqa: PLC0415
    import signal  # noqa: PLC0415
    import gen_data7_v2 as g2  # noqa: PLC0415
    import job_r7 as jr  # noqa: PLC0415

    # --- 1. P1-1 medical semantic rejections ---
    r3_bad_cases = (
        ("[X] осмотрен в кабинете, акт комиссии № 8, строка 42.", "medical_passive_human_after_slot"),
        ("В кабинете осмотрен [X], акт комиссии № 8, строка 42.", "medical_passive_human_before_slot"),
        ("[X] фиксирует в журнале приёма № 71 запись по строке стандарта, наблюдение 30 дней.", "medical_human_action_after_slot"),
        ("[X] внёс в эпикриз отделения № 3, строка 34, запись наблюдения.", "medical_human_action_after_slot"),
        ("Эпикриз отделения № 3, строка 34, запись наблюдения подписал участник осмотра [X].", "medical_human_identity_slot_before"),
        ("Лист назначений № 9, фармакологическая схема 56, коррекция доз — застрахованное лицо [X].", "medical_human_identity_slot_before"),
        ("[X] подтверждает мой результат повторного контроля в карте приёма № 31.", "medical_human_action_after_slot"),
        ("[X] в назначении № 26 фиксирует мне непереносимость препарата.", "medical_human_action_after_slot"),
    )
    for tmpl, expected_reason in r3_bad_cases:
        ok_m, why_m = g2.validate_medical_semantic_slot(tmpl)
        require(not ok_m and why_m == expected_reason, f"expected {expected_reason} for {tmpl!r}, got {(ok_m, why_m)}")

    for clean_tmpl in (
        "Отметка врача в талоне осмотра № 52 подтверждает мою выписку: [X].",
        "Журнал наблюдения № 11, строка 62, содержит запись обследуемого лица — [X].",
        "Акт комиссии № 8, строка 42, графа таблицы, отмечен код [X].",
    ):
        ok_c, why_c = g2.validate_medical_semantic_slot(clean_tmpl)
        require(ok_c and why_c == "ok", f"falsely rejected clean medical phrasing {clean_tmpl!r}: {why_c}")

    # --- 2. P1-3 real OS PGID cleanup test: TERM-responsive leader + TERM-ignoring child ---
    child_pid_killed = False
    pgid_esrch_verified = False
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        tdir = Path(td)
        pid_file = tdir / "child.pid"
        leader_script = tdir / "leader_with_stubborn_child.py"
        child_script = tdir / "stubborn_child.py"
        child_script.write_text(
            "import os, signal, sys, time\n"
            "from pathlib import Path\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "p = Path(sys.argv[1])\n"
            "tmp = p.with_suffix('.tmp')\n"
            "tmp.write_text(f'{os.getpid()} {os.getpgrp()}\\n', encoding='utf-8')\n"
            "os.replace(tmp, p)\n"
            "time.sleep(60)\n",
            encoding="utf-8",
        )
        leader_script.write_text(
            "import signal, subprocess, sys, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_DFL)\n"
            "subprocess.Popen([sys.executable, sys.argv[1], sys.argv[2]])\n"
            "time.sleep(60)\n",
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            [sys.executable, str(leader_script), str(child_script), str(pid_file)],
            start_new_session=True,
        )
        child_pid = None
        try:
            wait_dl = time.monotonic() + 5.0
            while not pid_file.is_file() and time.monotonic() < wait_dl:
                time.sleep(0.02)
            require(pid_file.is_file(), "stubborn child failed to report PID")
            cpid_s, cpgid_s = pid_file.read_text(encoding="utf-8").strip().split()
            child_pid = int(cpid_s)
            child_pgid = int(cpgid_s)
            require(child_pgid == proc.pid, f"child PGID {child_pgid} != leader PGID {proc.pid}")
            # Confirm BOTH leader and TERM-ignoring child are alive before termination
            os.kill(proc.pid, 0)
            os.kill(child_pid, 0)

            t0 = time.monotonic()
            jr._terminate_process_group(proc, grace_secs=0.35)
            pgid_elapsed = time.monotonic() - t0

            require(proc.poll() is not None, "leader process still alive after _terminate_process_group")
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                child_pid_killed = True
            require(child_pid_killed, f"TERM-ignoring child pid={child_pid} survived leader exit!")
            try:
                os.killpg(proc.pid, 0)
            except ProcessLookupError:
                pgid_esrch_verified = True
            require(pgid_esrch_verified, f"PGID {proc.pid} still alive after _terminate_process_group!")
        finally:
            if child_pid is not None:
                try:
                    os.kill(child_pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass

    # --- 3. P1-2 offline colab_r7.sh replay under real colab-cli 0.8.0 (cli_rc=0!) + >1024B partial_status.json ---
    def run_colab_replay(case_name: str, status_payload: dict | None, remote_files: dict[str, bytes]) -> dict:
        with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
            sb = Path(td)
            fake_home = sb / "home"
            bin_dir = fake_home / ".local/bin"
            bin_dir.mkdir(parents=True)
            remote_dir = sb / "remote"
            remote_dir.mkdir()
            calls_log = sb / "stub_calls.log"
            tmp_dir = sb / "tmp"
            tmp_dir.mkdir()

            # Build real >1024-byte partial_status.json + outputs.txt + 4 MiB chunks in remote_dir
            status_bytes_len = 0
            if status_payload is not None:
                st_bytes = (json.dumps(status_payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
                status_bytes_len = len(st_bytes)
                require(status_bytes_len > 1024, f"{case_name}: test partial_status.json must be > 1024B, got {status_bytes_len}")
                (remote_dir / "partial_status.json").write_bytes(st_bytes)

            outputs_lines = []
            for fname, data in remote_files.items():
                (remote_dir / f"{fname}.0").write_bytes(data)
                h = hashlib.sha256(data).hexdigest()
                outputs_lines.append(f"{fname} {len(data)} {h}")
            if remote_files:
                (remote_dir / "outputs.txt").write_text("\n".join(outputs_lines) + "\n", encoding="utf-8")

            # Stub ~/.local/bin/uv (for lease.py new/release)
            uv_stub = bin_dir / "uv"
            uv_stub.write_text(
                f"#!/usr/bin/env bash\n"
                f"echo \"uv $*\" >> {calls_log}\n"
                f"exit 0\n",
                encoding="utf-8",
            )
            uv_stub.chmod(0o755)

            # Stub ~/.local/bin/colab reproducing colab-cli 0.8.0: ALWAYS exits 0 on `exec`!
            colab_stub = bin_dir / "colab"
            colab_stub.write_text(
                f"#!/usr/bin/env bash\n"
                f"set -euo pipefail\n"
                f"echo \"colab $*\" >> {calls_log}\n"
                f"while [[ $# -gt 0 ]]; do\n"
                f"  case \"$1\" in\n"
                f"    --auth=*) shift ;;\n"
                f"    --config) shift 2 ;;\n"
                f"    *) break ;;\n"
                f"  esac\n"
                f"done\n"
                f"cmd=$1; shift\n"
                f"case \"$cmd\" in\n"
                f"  exec)\n"
                f"    if [[ \"$*\" == *ready.py* ]]; then echo 'kernel-ready'; fi\n"
                f"    exit 0\n"
                f"    ;;\n"
                f"  upload|stop)\n"
                f"    exit 0\n"
                f"    ;;\n"
                f"  download)\n"
                f"    while [[ $# -gt 0 ]]; do\n"
                f"      if [[ \"$1\" == -s ]]; then shift 2; else break; fi\n"
                f"    done\n"
                f"    rname=$1; out=$2\n"
                f"    if [[ -f \"{remote_dir}/$rname\" ]]; then\n"
                f"      cp \"{remote_dir}/$rname\" \"$out\"\n"
                f"      exit 0\n"
                f"    fi\n"
                f"    exit 1\n"
                f"    ;;\n"
                f"  *) exit 2 ;;\n"
                f"esac\n",
                encoding="utf-8",
            )
            colab_stub.chmod(0o755)

            # Build valid mini sealed bundle matching colab_r7.sh integrity gates!
            # Mirror repo layout: sb/tools/gate2_lab/r7 + sb/.broxy/gate2-round7-v2/replay_job
            (sb / "tools/gate2_lab/r7").mkdir(parents=True)
            for fn in ("export_r7.sh", "export_r7.py", "promote_r7.sh", "validate_meta_r7.py",
                       "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
                       "job_r7.py", "lease.py", "colab_r7.sh"):
                shutil.copy2(R7_DIR / fn, sb / "tools/gate2_lab/r7" / fn)

            job = sb / ".broxy/gate2-round7-v2/replay_job"
            job.mkdir(parents=True)
            for fn in ("train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
                       "job_r7.py", "lease.py", "colab_r7.sh"):
                shutil.copy2(R7_DIR / fn, job / fn)
            (job / "train.jsonl").write_text('{"id":"train-0-0","text":"a","gold_spans":[]}\n', encoding="utf-8")
            (job / "val.jsonl").write_text('{"id":"val-0-0","text":"b","gold_spans":[]}\n', encoding="utf-8")
            (job / "canary_dev_r7_v2.jsonl").write_text('{"id":"c-0","text":"c","gold_spans":[]}\n', encoding="utf-8")
            (job / "dataset_registry_r7_v2.json").write_text('{"registry_version":"r7_v2_r3"}\n', encoding="utf-8")
            (job / "uv.lock").write_text("version = 1\n", encoding="utf-8")
            (job / "uv.sha256").write_text("0" * 64 + "\n", encoding="utf-8")
            (job / "experiment.toml").write_text("epochs = 3\n", encoding="utf-8")
            (job / "experiment_r7.toml").write_text("epochs = 3\n", encoding="utf-8")
            (job / "pyproject.toml").write_text("[project]\nname='r7'\n", encoding="utf-8")
            (job / "init_teacher.safetensors").write_bytes(b"init-t-fp32")
            (job / "init_student.safetensors").write_bytes(b"init-s-fp32")

            def _sha(p: Path) -> str:
                return hashlib.sha256(p.read_bytes()).hexdigest()

            (job / "init_weights.sha256").write_text(
                f"{_sha(job / 'init_teacher.safetensors')}  init_teacher.safetensors\n"
                f"{_sha(job / 'init_student.safetensors')}  init_student.safetensors\n",
                encoding="utf-8",
            )
            (job / "export.sha256").write_text(
                "".join(
                    f"{_sha(sb / 'tools/gate2_lab/r7' / f)}  ../../../tools/gate2_lab/r7/{f}\n"
                    for f in ("export_r7.sh", "export_r7.py", "promote_r7.sh", "validate_meta_r7.py",
                              "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py")
                ),
                encoding="utf-8",
            )
            in_names = (
                "train.jsonl", "val.jsonl", "canary_dev_r7_v2.jsonl", "dataset_registry_r7_v2.json",
                "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
                "uv.lock", "uv.sha256", "experiment.toml", "experiment_r7.toml", "pyproject.toml", "init_weights.sha256",
            )
            (job / "inputs.sha256").write_text(
                "".join(f"{_sha(job / f)}  {f}\n" for f in in_names),
                encoding="utf-8",
            )
            (job / "review.sha256").write_text(
                "".join(f"{_sha(job / f)}  {f}\n" for f in ("inputs.sha256", "job_r7.py", "lease.py", "colab_r7.sh", "export.sha256")),
                encoding="utf-8",
            )
            rev_sha = _sha(job / "review.sha256")

            env = dict(os.environ)
            env["HOME"] = str(fake_home)
            env["TMPDIR"] = str(tmp_dir)
            proc_run = subprocess.run(
                ["bash", str(job / "colab_r7.sh"), str(job), rev_sha],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            partial_ck_ok = False
            if (job / "partial_outputs/partial_checkpoint.sha256").is_file():
                r_ck = subprocess.run(
                    ["sha256sum", "--strict", "--quiet", "-c", "partial_checkpoint.sha256"],
                    cwd=str(job / "partial_outputs"),
                    capture_output=True,
                )
                partial_ck_ok = r_ck.returncode == 0
            full_ck_ok = False
            if (job / "checkpoint.sha256").is_file():
                r_fk = subprocess.run(
                    ["sha256sum", "--strict", "--quiet", "-c", "checkpoint.sha256"],
                    cwd=str(job),
                    capture_output=True,
                )
                full_ck_ok = r_fk.returncode == 0
            calls = calls_log.read_text(encoding="utf-8") if calls_log.is_file() else ""
            return {
                "rc": proc_run.returncode,
                "status_bytes": status_bytes_len,
                "executed_exists": (job / "executed").is_file(),
                "checkpoint_exists": (job / "checkpoint.sha256").is_file(),
                "checkpoint_ok": full_ck_ok,
                "released_confirmed": (job / "released").is_file() and (job / "released").read_text().strip() == "confirmed",
                "partial_status_exists": (job / "partial_outputs/partial_status.json").is_file(),
                "partial_teacher_ok": (job / "partial_outputs/teacher.safetensors").is_file() and (job / "partial_outputs/teacher.json").is_file(),
                "partial_checkpoint_ok": partial_ck_ok,
                "root_status_exists": (job / "partial_status.json").is_file(),
                "lease_released": "lease.py --auth=adc release" in calls,
                "session_stopped": "colab --auth=adc --config" in calls and " stop -s " in calls,
                "stderr": proc_run.stderr.strip(),
            }

    def mk_large_status(t_ok: bool, s_ok: bool, b_ex: bool, rc: int, files_map: dict[str, bytes]) -> dict:
        # Realistic >1,200-byte job_r7.py partial_status.json payload (exceeds old 1024B cap!)
        files = list(files_map.keys())
        return {
            "teacher_ok": t_ok,
            "student_ok": s_ok,
            "budget_exhausted": b_ex,
            "elapsed_s": 2401.2 if b_ex else 1850.4,
            "wall_budget_s": 2400.0,
            "max_wall_budget_s": 2400.0,
            "exit_code": rc,
            "artifacts_written": files,
            "artifact_entries": [
                {
                    "name": fn,
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "chunks": (len(data) + 4194303) // 4194304,
                }
                for fn, data in files_map.items()
            ],
            "roles": {
                "teacher": {
                    "launched": True,
                    "ok": t_ok,
                    "returncode": 0 if t_ok else 124,
                    "timed_out": not t_ok and b_ex,
                    "artifacts_present": t_ok,
                    "remaining_before_s": 2400.0,
                    "elapsed_s": 1150.3,
                    "notes": "fp32_warm_start_verified_zero_init_delta_canary_selected_half_epoch_4",
                },
                "student": {
                    "launched": True,
                    "ok": s_ok,
                    "returncode": 0 if s_ok else rc,
                    "timed_out": (not s_ok) and b_ex,
                    "artifacts_present": s_ok,
                    "remaining_before_s": 1249.7,
                    "elapsed_s": 1250.9 if b_ex else 700.1,
                    "notes": "student_kd_stage_monitored_under_hard_sealed_2400s_cumulative_wall_budget",
                },
            },
            "audit_metadata": {
                "colab_cli_compat": "0.8.0_zero_exit_on_notebook_error",
                "bundle_revision": "ft7_v2_r3",
                "padding_trace": "x" * 180,
            },
        }

    t_files = {"teacher.safetensors": b"verified-teacher-fp32-bytes", "teacher.json": b'{"role":"teacher","ok":true}\n'}
    all_files = {
        **t_files,
        "student.safetensors": b"verified-student-fp32-bytes",
        "student.json": b'{"role":"student","ok":true}\n',
    }

    # (a) colab-cli returns 0, partial_status.json (>1024B) says teacher_ok=True, student timed out (rc=124)!
    rep_a = run_colab_replay("student_timeout_cli0", mk_large_status(True, False, True, 124, t_files), t_files)
    require(
        rep_a["rc"] == 124 and not rep_a["executed_exists"] and not rep_a["checkpoint_exists"]
        and rep_a["partial_status_exists"] and rep_a["partial_teacher_ok"]
        and rep_a["partial_checkpoint_ok"] and rep_a["released_confirmed"] and rep_a["lease_released"],
        f"colab replay (a) student timeout failed: {rep_a}",
    )

    # (b) colab-cli returns 0, partial_status.json (>1024B) says teacher_ok=True, student failed (rc=2)!
    rep_b = run_colab_replay("student_fail_cli0", mk_large_status(True, False, False, 2, t_files), t_files)
    require(
        rep_b["rc"] == 2 and not rep_b["executed_exists"] and not rep_b["checkpoint_exists"]
        and rep_b["partial_status_exists"] and rep_b["partial_teacher_ok"]
        and rep_b["partial_checkpoint_ok"] and rep_b["released_confirmed"] and rep_b["lease_released"],
        f"colab replay (b) student fail failed: {rep_b}",
    )

    # (c) colab-cli returns 0, partial_status.json (>1024B) says both OK (rc=0)!
    rep_c = run_colab_replay("both_ok_cli0", mk_large_status(True, True, False, 0, all_files), all_files)
    require(
        rep_c["rc"] == 0 and rep_c["executed_exists"] and rep_c["checkpoint_exists"] and rep_c["checkpoint_ok"]
        and rep_c["root_status_exists"] and not rep_c["partial_status_exists"]
        and rep_c["released_confirmed"] and rep_c["lease_released"],
        f"colab replay (c) both ok failed: {rep_c}",
    )

    # (d) colab-cli returns 0, partial_status.json MISSING -> fail closed, NO executed!
    rep_d = run_colab_replay("missing_status_cli0", None, all_files)
    require(
        rep_d["rc"] != 0 and not rep_d["executed_exists"] and not rep_d["checkpoint_exists"]
        and rep_d["released_confirmed"] and rep_d["lease_released"],
        f"colab replay (d) missing status failed: {rep_d}",
    )

    return {
        "p1_1_r3_medical_semantic_cases_rejected": len(r3_bad_cases),
        "p1_3_real_pgid_leader_plus_term_ignoring_child_killed": child_pid_killed and pgid_esrch_verified,
        "p1_3_real_pgid_elapsed_s": round(pgid_elapsed, 3),
        "p1_2_replay_a_cli0_timeout124_status_bytes": rep_a["status_bytes"],
        "p1_2_replay_a_rc_124_no_executed_teacher_preserved": True,
        "p1_2_replay_b_cli0_fail2_status_bytes": rep_b["status_bytes"],
        "p1_2_replay_b_rc_2_no_executed_teacher_preserved": True,
        "p1_2_replay_c_cli0_both_ok_status_bytes": rep_c["status_bytes"],
        "p1_2_replay_c_rc_0_executed_and_4_artifacts_verified": True,
        "p1_2_replay_d_cli0_missing_status_fail_closed": True,
    }


def test_8_observability_and_registry() -> dict:
    """Offline empirical proofs for Wave 2 observability, failure artifact capture, and R3 P2 registry fixes:
    1. End-to-end replay of REAL `colab_r7.sh` + REAL `job_r7.run_roles()` (`default_spawn` with
       `PYTHONUNBUFFERED=1`, `stderr=STDOUT`, atomic bounded `{role}.failed.json` <= 256 KiB, and
       atomic UTF-8-safe `{role}.log` tail <= 128 KiB) under stubbed `colab-cli 0.8.0` returning `rc=0`
       while simulated teacher fails with `rc=1` and emits a `> 128 KiB` UTF-8 Cyrillic log + realistic
       6-half-epoch `teacher.failed.json`:
       - Proves BOTH `partial_outputs/teacher.failed.json` AND `partial_outputs/teacher.log` are
         downloaded & SHA-256 verified BEFORE `colab stop` and `lease.py release`, `executed` is NOT
         written, `colab_r7.sh` exits non-zero (`rc=1`), stderr prints concise failure diagnostics,
         and lease is released!
    2. Also verifies:
       - Non-zero `colab-cli` exit (`rc=7`) STILL downloads & verifies `teacher.failed.json` + `teacher.log`.
       - Full success (`teacher` + `student` `rc=0`) downloads & verifies BOTH `teacher.log` + `student.log`.
       - Tampered remote `teacher.log` (SHA-256 mismatch) is REJECTED fail-closed (never saved).
       - Oversized `> 256 KiB` `teacher.failed.json` is compacted/bounded to `<= 262144` bytes of valid JSON.
    3. Registry P2 cleanup:
       - `build_canary_dev_r7_v2.ALLOWED_ROLES` includes all 3 added training roles (`train_synthetic_v2`,
         `train_assembled_v2`, `train_provenance_map_v2`).
       - `check_invariants_r7.load_protected_corpus` validates real `id_mapping_v2_r3.jsonl` via `jsonl_id_mapping`.
       - `check_invariants_r7.validate_dataset_registry` validates `dataset_registry_r7_v2.json` (37/37)
         and `dataset_registry_r7_v2_r3.json` (40/40 including `jsonl_id_mapping` & upgraded `allowed_roles`)!
    """
    import os  # noqa: PLC0415
    import build_canary_dev_r7_v2 as bcan  # noqa: PLC0415
    import job_r7 as jr  # noqa: PLC0415

    def _sha_bytes(b: bytes) -> str:
        return hashlib.sha256(b).hexdigest()

    def _sha_file(p: Path) -> str:
        return _sha_bytes(p.read_bytes())

    def run_real_job_colab_replay(
        case_name: str,
        *,
        mode: str,
        colab_exec_rc: int = 0,
        tamper_remote_log: bool = False,
    ) -> dict:
        with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
            sb = Path(td)
            fake_home = sb / "home"
            bin_dir = fake_home / ".local/bin"
            bin_dir.mkdir(parents=True)
            remote_dir = sb / "remote"
            remote_dir.mkdir()
            calls_log = sb / "stub_calls.log"
            tmp_dir = sb / "tmp"
            tmp_dir.mkdir()

            # Realistic simulated train_r7.py executed by REAL job_r7.default_spawn!
            sim_train = sb / "sim_train_r7.py"
            sim_train.write_text(
                """import json, os, sys
from pathlib import Path

mode = sys.argv[1]
args = sys.argv[2:]
role = args[args.index("--fit7") + 1]
unbuf = os.environ.get("PYTHONUNBUFFERED", "")
print(f"[sim_train] start role={role} PYTHONUNBUFFERED={unbuf}")

if mode == "teacher_fail_big_log" and role == "teacher":
    # Emit > 150 KiB (> 128 KiB) of UTF-8 Cyrillic lines across stdout AND stderr!
    print("TRUNCATED_PREFIX_MARKER_0000")
    for idx in range(1800):
        print(f"шаг={idx:04d} потеря=0.4123 проверка=канарейка_r7_v2 строка_лога_кириллица")
    print("STDERR_DIAG_LINE: canary_cb_r7 detected zero feasible checkpoints across 6 half-epochs", file=sys.stderr)
    print("ValueError: teacher: no feasible checkpoint met canary-dev-v2 selection rules", file=sys.stderr)
    trace = []
    for he in range(1, 7):
        leaks = 18 - he
        t_star = round(4.05 + 0.11 * he, 2)
        reasons = [f"recall_leaks={leaks}>12"] if leaks > 12 else []
        if t_star > 4.5:
            reasons.append(f"T_star={t_star:.2f}>4.50")
        if not reasons:
            reasons.append("recall_leaks=13>12")
        trace.append({
            "half_epoch": he,
            "step": he * 215,
            "elapsed_secs": round(he * 205.5, 2),
            "remaining_secs": round(2400.0 - he * 205.5, 2),
            "expired": False,
            "feasible": False,
            "reject_reasons": reasons,
            "collapsed": False,
            "selected": False,
            "canary": {
                "decoder_errors": 0,
                "recall_leaks": leaks,
                "fullspan_misses": 1,
                "cascade_leaks": 0,
                "clean_fp": 3,
                "T_star": t_star,
            },
            "val_token_acc_report_only": 0.9812,
        })
    failed_diag = {
        "role": "teacher",
        "selection_status": "no_feasible_checkpoint",
        "aborted_reason": None,
        "wall_budget_secs": 2400.0,
        "deadline_monotonic": 12400.0,
        "elapsed_secs": 1233.0,
        "remaining_secs": 1167.0,
        "trace": trace,
    }
    Path("teacher.failed.json").write_text(
        json.dumps(failed_diag, indent=2, ensure_ascii=False) + "\\n",
        encoding="utf-8",
    )
    Path("stage.txt").write_text("epoch-2\\n", encoding="utf-8")
    sys.exit(1)

if mode == "both_ok":
    print(f"[{role}] training completed cleanly PYTHONUNBUFFERED={unbuf}")
    print(f"[{role}] stderr summary ok=true", file=sys.stderr)
    Path(f"{role}.safetensors").write_bytes(f"verified-{role}-fp32-bytes".encode("utf-8"))
    Path(f"{role}.json").write_text(json.dumps({"role": role, "ok": True}) + "\\n", encoding="utf-8")
    Path("stage.txt").write_text(f"trained-{role}\\n", encoding="utf-8")
    sys.exit(0)

sys.exit(2)
""",
                encoding="utf-8",
            )

            # Driver invoked by stubbed `colab exec -f job_r7.py`: calls REAL `job_r7.run_roles()`!
            driver = sb / "run_real_job.py"
            driver.write_text(
                f"""import sys
from pathlib import Path
sys.path.insert(0, {str(R7_DIR)!r})
import job_r7 as jr

remote = Path({str(remote_dir)!r})
st = jr.run_roles(
    [sys.executable, "-OB", {str(sim_train)!r}, {mode!r}],
    ablation="recall-anchor",
    canary_file="canary_dev_r7_v2.jsonl",
    wall_budget=120.0,
    root=remote,
    work_dir=remote,
)
if {tamper_remote_log!r}:
    tlog = remote / "teacher.log"
    if tlog.is_file():
        buf = bytearray(tlog.read_bytes())
        if buf:
            buf[-1] ^= 0x01
            tlog.write_bytes(bytes(buf))
sys.exit(int(st["exit_code"]))
""",
                encoding="utf-8",
            )

            uv_stub = bin_dir / "uv"
            uv_stub.write_text(
                f"#!/usr/bin/env bash\n"
                f"echo \"uv $*\" >> {calls_log}\n"
                f"exit 0\n",
                encoding="utf-8",
            )
            uv_stub.chmod(0o755)

            colab_stub = bin_dir / "colab"
            colab_stub.write_text(
                f"#!/usr/bin/env bash\n"
                f"set -euo pipefail\n"
                f"echo \"colab $*\" >> {calls_log}\n"
                f"while [[ $# -gt 0 ]]; do\n"
                f"  case \"$1\" in\n"
                f"    --auth=*) shift ;;\n"
                f"    --config) shift 2 ;;\n"
                f"    *) break ;;\n"
                f"  esac\n"
                f"done\n"
                f"cmd=$1; shift\n"
                f"case \"$cmd\" in\n"
                f"  exec)\n"
                f"    if [[ \"$*\" == *ready.py* ]]; then\n"
                f"      echo 'kernel-ready'\n"
                f"      exit 0\n"
                f"    fi\n"
                f"    \"{sys.executable}\" -OB \"{driver}\" || true\n"
                f"    exit {int(colab_exec_rc)}\n"
                f"    ;;\n"
                f"  upload|stop)\n"
                f"    exit 0\n"
                f"    ;;\n"
                f"  download)\n"
                f"    while [[ $# -gt 0 ]]; do\n"
                f"      if [[ \"$1\" == -s ]]; then shift 2; else break; fi\n"
                f"    done\n"
                f"    rname=$1; out=$2\n"
                f"    if [[ -f \"{remote_dir}/$rname\" ]]; then\n"
                f"      cp \"{remote_dir}/$rname\" \"$out\"\n"
                f"      exit 0\n"
                f"    fi\n"
                f"    exit 1\n"
                f"    ;;\n"
                f"  *) exit 2 ;;\n"
                f"esac\n",
                encoding="utf-8",
            )
            colab_stub.chmod(0o755)

            # Build valid mini sealed bundle matching colab_r7.sh integrity gates!
            (sb / "tools/gate2_lab/r7").mkdir(parents=True)
            for fn in ("export_r7.sh", "export_r7.py", "promote_r7.sh", "validate_meta_r7.py",
                       "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
                       "job_r7.py", "lease.py", "colab_r7.sh"):
                shutil.copy2(R7_DIR / fn, sb / "tools/gate2_lab/r7" / fn)

            job = sb / ".broxy/gate2-round7-v2/replay_obs_job"
            job.mkdir(parents=True)
            for fn in ("train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
                       "job_r7.py", "lease.py", "colab_r7.sh"):
                shutil.copy2(R7_DIR / fn, job / fn)
            (job / "train.jsonl").write_text('{"id":"train-0-0","text":"a","gold_spans":[]}\n', encoding="utf-8")
            (job / "val.jsonl").write_text('{"id":"val-0-0","text":"b","gold_spans":[]}\n', encoding="utf-8")
            (job / "canary_dev_r7_v2.jsonl").write_text('{"id":"c-0","text":"c","gold_spans":[]}\n', encoding="utf-8")
            (job / "dataset_registry_r7_v2.json").write_text('{"registry_version":"r7_v2_r4"}\n', encoding="utf-8")
            (job / "uv.lock").write_text("version = 1\n", encoding="utf-8")
            (job / "uv.sha256").write_text("0" * 64 + "\n", encoding="utf-8")
            (job / "experiment.toml").write_text("epochs = 3\n", encoding="utf-8")
            (job / "experiment_r7.toml").write_text("epochs = 3\n", encoding="utf-8")
            (job / "pyproject.toml").write_text("[project]\nname='r7'\n", encoding="utf-8")
            (job / "init_teacher.safetensors").write_bytes(b"init-t-fp32")
            (job / "init_student.safetensors").write_bytes(b"init-s-fp32")

            (job / "init_weights.sha256").write_text(
                f"{_sha_file(job / 'init_teacher.safetensors')}  init_teacher.safetensors\n"
                f"{_sha_file(job / 'init_student.safetensors')}  init_student.safetensors\n",
                encoding="utf-8",
            )
            (job / "export.sha256").write_text(
                "".join(
                    f"{_sha_file(sb / 'tools/gate2_lab/r7' / f)}  ../../../tools/gate2_lab/r7/{f}\n"
                    for f in ("export_r7.sh", "export_r7.py", "promote_r7.sh", "validate_meta_r7.py",
                              "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py")
                ),
                encoding="utf-8",
            )
            in_names = (
                "train.jsonl", "val.jsonl", "canary_dev_r7_v2.jsonl", "dataset_registry_r7_v2.json",
                "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
                "uv.lock", "uv.sha256", "experiment.toml", "experiment_r7.toml", "pyproject.toml", "init_weights.sha256",
            )
            (job / "inputs.sha256").write_text(
                "".join(f"{_sha_file(job / f)}  {f}\n" for f in in_names),
                encoding="utf-8",
            )
            (job / "review.sha256").write_text(
                "".join(f"{_sha_file(job / f)}  {f}\n" for f in ("inputs.sha256", "job_r7.py", "lease.py", "colab_r7.sh", "export.sha256")),
                encoding="utf-8",
            )
            rev_sha = _sha_file(job / "review.sha256")

            env = dict(os.environ)
            env["HOME"] = str(fake_home)
            env["TMPDIR"] = str(tmp_dir)
            proc_run = subprocess.run(
                ["bash", str(job / "colab_r7.sh"), str(job), rev_sha],
                env=env,
                capture_output=True,
                text=True,
                timeout=45,
            )

            status_path = job / "partial_status.json" if (job / "partial_status.json").is_file() else (job / "partial_outputs/partial_status.json")
            status_obj = json.loads(status_path.read_text(encoding="utf-8")) if status_path.is_file() else None

            po = job / "partial_outputs"
            t_fail = po / "teacher.failed.json"
            t_log = po / "teacher.log"
            s_log = po / "student.log"
            calls_lines = calls_log.read_text(encoding="utf-8").splitlines() if calls_log.is_file() else []

            return {
                "case": case_name,
                "rc": proc_run.returncode,
                "stderr": proc_run.stderr,
                "executed_exists": (job / "executed").is_file(),
                "checkpoint_exists": (job / "checkpoint.sha256").is_file(),
                "released_confirmed": (job / "released").is_file() and (job / "released").read_text().strip() == "confirmed",
                "status_obj": status_obj,
                "teacher_failed_exists": t_fail.is_file(),
                "teacher_failed_bytes": t_fail.read_bytes() if t_fail.is_file() else None,
                "teacher_log_exists": t_log.is_file(),
                "teacher_log_bytes": t_log.read_bytes() if t_log.is_file() else None,
                "student_log_exists": s_log.is_file(),
                "student_log_bytes": s_log.read_bytes() if s_log.is_file() else None,
                "calls_lines": calls_lines,
                "stray_dl_exists": (job / ".diag.dl").exists(),
            }

    # --- 1a. Primary replay: colab-cli returns rc=0 while teacher fails with rc=1 + >128 KiB Cyrillic log + 6-he failed.json ---
    rep_fail = run_real_job_colab_replay("teacher_fail_cli0_big_log", mode="teacher_fail_big_log", colab_exec_rc=0)
    st_f = rep_fail["status_obj"]
    require(rep_fail["rc"] == 1, f"expected colab_r7.sh rc=1, got {rep_fail['rc']} stderr={rep_fail['stderr']}")
    require(not rep_fail["executed_exists"] and not rep_fail["checkpoint_exists"], "executed/checkpoint must NOT exist on failure")
    require(rep_fail["released_confirmed"] and not rep_fail["stray_dl_exists"], "lease not released or stray .diag.dl left behind")
    require(st_f is not None, "partial_status.json missing")
    t_role = st_f["roles"]["teacher"]
    require(
        t_role["failed_json_present"] is True and isinstance(t_role["failed_json_sha256"], str)
        and t_role["log_present"] is True and isinstance(t_role["log_sha256"], str)
        and 120000 < t_role["log_bytes"] <= jr.MAX_LOG_TAIL_BYTES,
        f"unexpected teacher diagnostics in partial_status.json: {t_role}",
    )
    require(
        set(st_f["diagnostics"].keys()) == {"teacher", "student"}
        and st_f["diagnostics"]["teacher"]["failed_json_sha256"] == t_role["failed_json_sha256"]
        and st_f["diagnostics"]["student"]["failed_json_present"] is False
        and st_f["diagnostics"]["student"]["log_present"] is False
        and st_f["diagnostics"]["student"]["log_bytes"] == 0,
        f"unexpected top-level diagnostics in partial_status.json: {st_f['diagnostics']}",
    )
    require(rep_fail["teacher_failed_exists"] and rep_fail["teacher_log_exists"], "diagnostic artifacts missing from partial_outputs/")
    require(
        _sha_bytes(rep_fail["teacher_failed_bytes"]) == t_role["failed_json_sha256"],
        "teacher.failed.json SHA-256 mismatch vs partial_status.json!",
    )
    failed_parsed = json.loads(rep_fail["teacher_failed_bytes"].decode("utf-8"))
    require(
        len(failed_parsed["trace"]) == 6
        and failed_parsed["selection_status"] == "no_feasible_checkpoint"
        and all(bool(e["reject_reasons"]) for e in failed_parsed["trace"]),
        f"unexpected teacher.failed.json content: {failed_parsed}",
    )
    t_log_bytes = rep_fail["teacher_log_bytes"]
    require(
        len(t_log_bytes) == t_role["log_bytes"] <= jr.MAX_LOG_TAIL_BYTES
        and _sha_bytes(t_log_bytes) == t_role["log_sha256"],
        "teacher.log size or SHA-256 mismatch vs partial_status.json!",
    )
    t_log_txt = t_log_bytes.decode("utf-8")  # Strict UTF-8 proof despite >128 KiB multi-byte Cyrillic truncation!
    require(
        "TRUNCATED_PREFIX_MARKER_0000" not in t_log_txt
        and "STDERR_DIAG_LINE:" in t_log_txt
        and "ValueError: teacher: no feasible checkpoint" in t_log_txt,
        "teacher.log tail missing expected stderr/traceback or failed to truncate prefix!",
    )
    # Verify diagnostic downloads happened strictly BEFORE `colab stop` and `lease.py release`!
    calls = rep_fail["calls_lines"]
    idx_dl_fail = next((i for i, ln in enumerate(calls) if "download" in ln and "teacher.failed.json" in ln), -1)
    idx_dl_log = next((i for i, ln in enumerate(calls) if "download" in ln and "teacher.log" in ln), -1)
    idx_stop = next((i for i, ln in enumerate(calls) if " stop -s " in ln), -1)
    idx_rel = next((i for i, ln in enumerate(calls) if "lease.py --auth=adc release" in ln), -1)
    require(
        0 <= idx_dl_fail < idx_stop < idx_rel and 0 <= idx_dl_log < idx_stop < idx_rel,
        f"diagnostics were not downloaded BEFORE stop/release: {calls}",
    )
    # Verify concise stderr diagnostic summary printed on failure!
    require(
        "--- teacher.failed.json summary ---" in rep_fail["stderr"]
        and "he=6" in rep_fail["stderr"]
        and "T_star=4.71>4.50" in rep_fail["stderr"]
        and "--- teacher.log (last 20 lines) ---" in rep_fail["stderr"]
        and "ValueError: teacher: no feasible checkpoint" in rep_fail["stderr"],
        f"missing expected concise stderr diagnostic summary:\n{rep_fail['stderr']}",
    )

    # --- 1b. Non-zero colab-cli exit (rc=7) STILL downloads & verifies diagnostics before releasing lease! ---
    rep_cli7 = run_real_job_colab_replay("teacher_fail_cli7", mode="teacher_fail_big_log", colab_exec_rc=7)
    require(
        rep_cli7["rc"] == 7 and not rep_cli7["executed_exists"] and rep_cli7["released_confirmed"]
        and rep_cli7["teacher_failed_exists"] and rep_cli7["teacher_log_exists"]
        and _sha_bytes(rep_cli7["teacher_failed_bytes"]) == rep_cli7["status_obj"]["roles"]["teacher"]["failed_json_sha256"]
        and _sha_bytes(rep_cli7["teacher_log_bytes"]) == rep_cli7["status_obj"]["roles"]["teacher"]["log_sha256"],
        f"non-zero colab-cli replay failed: rc={rep_cli7['rc']}",
    )

    # --- 1c. Tampered remote teacher.log (1-byte flip, same size -> SHA-256 mismatch) MUST fail closed rc=75 (never masked by status_rc=1)! ---
    rep_tamper = run_real_job_colab_replay("tampered_log_rejected", mode="teacher_fail_big_log", tamper_remote_log=True)
    require(
        rep_tamper["rc"] == 75 and rep_tamper["teacher_failed_exists"] and not rep_tamper["teacher_log_exists"]
        and "diagnostic sha256 mismatch for teacher.log" in rep_tamper["stderr"]
        and not rep_tamper["stray_dl_exists"] and rep_tamper["released_confirmed"],
        f"tampered diagnostic artifact was NOT rejected fail-closed rc=75: rc={rep_tamper['rc']} stderr={rep_tamper['stderr']}",
    )

    # --- 1d. Full success run (both_ok) STILL downloads & SHA-256 verifies BOTH teacher.log & student.log! ---
    rep_ok = run_real_job_colab_replay("both_ok_logs_captured", mode="both_ok", colab_exec_rc=0)
    st_ok = rep_ok["status_obj"]
    require(
        rep_ok["rc"] == 0 and rep_ok["executed_exists"] and rep_ok["checkpoint_exists"] and rep_ok["released_confirmed"]
        and rep_ok["teacher_log_exists"] and rep_ok["student_log_exists"]
        and _sha_bytes(rep_ok["teacher_log_bytes"]) == st_ok["roles"]["teacher"]["log_sha256"]
        and _sha_bytes(rep_ok["student_log_bytes"]) == st_ok["roles"]["student"]["log_sha256"]
        and "PYTHONUNBUFFERED=1" in rep_ok["teacher_log_bytes"].decode("utf-8")
        and "PYTHONUNBUFFERED=1" in rep_ok["student_log_bytes"].decode("utf-8"),
        f"both_ok log capture failed: rc={rep_ok['rc']}, stderr={rep_ok['stderr']}",
    )

    # --- 1e. Oversized > 256 KiB failed.json is bounded <= 262144 bytes of valid JSON by job_r7.py! ---
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        base = Path(td)
        root_b = base / "root"
        work_b = base / "work"
        root_b.mkdir()
        work_b.mkdir()
        big_failed = {
            "role": "teacher",
            "selection_status": "no_feasible_checkpoint",
            "trace": [
                {
                    "half_epoch": i,
                    "step": i * 100,
                    "feasible": False,
                    "expired": False,
                    "collapsed": False,
                    "reject_reasons": ["recall_leaks=15>12"],
                    "decoder_error_samples": [{"pad": "z" * 40000}],
                }
                for i in range(1, 10)
            ],
        }
        big_bytes = (json.dumps(big_failed, indent=2) + "\n").encode("utf-8")
        require(len(big_bytes) > jr.MAX_FAILED_JSON_BYTES, "test fixture must exceed 256 KiB")

        def spawn_big(role: str, cmd: list[str], timeout_s: float) -> tuple[int, bool]:
            (work_b / f"{role}.failed.json").write_bytes(big_bytes)
            (work_b / f"{role}.log").write_text("short log\n", encoding="utf-8")
            return 1, False

        st_big = jr.run_roles(
            ["python", "-OB", "train_r7.py"],
            ablation="recall-anchor",
            canary_file="canary_dev_r7_v2.jsonl",
            wall_budget=60.0,
            root=root_b,
            work_dir=work_b,
            spawn_role=spawn_big,
        )
        out_big = (root_b / "teacher.failed.json").read_bytes()
        require(
            st_big["roles"]["teacher"]["failed_json_present"] is True
            and 0 < len(out_big) <= jr.MAX_FAILED_JSON_BYTES
            and _sha_bytes(out_big) == st_big["roles"]["teacher"]["failed_json_sha256"],
            f"oversized failed.json not bounded properly: len={len(out_big)}",
        )
        parsed_big = json.loads(out_big.decode("utf-8"))
        require(parsed_big.get("truncated") is True and parsed_big.get("original_bytes") == len(big_bytes), "missing truncation metadata")

    # --- 2. Registry P2 cleanup: allowed_roles & jsonl_id_mapping validation ---
    expected_added_roles = {"train_synthetic_v2", "train_assembled_v2", "train_provenance_map_v2"}
    require(
        expected_added_roles.issubset(set(bcan.ALLOWED_ROLES))
        and set(bcan.ALLOWED_ROLES) == set(inv.CANONICAL_ALLOWED_ROLES),
        f"ALLOWED_ROLES mismatch: build={bcan.ALLOWED_ROLES}, inv={sorted(inv.CANONICAL_ALLOWED_ROLES)}",
    )

    v2_dir = BROXY_ROOT / ".broxy/gate2-round7-v2"
    id_map_r3 = v2_dir / "id_mapping_v2_r3.jsonl"
    reg_v2_base = v2_dir / "dataset_registry_r7_v2.json"
    reg_v2_r3 = v2_dir / "dataset_registry_r7_v2_r3.json"

    # Direct jsonl_id_mapping load on real id_mapping_v2_r3.jsonl
    id_map_texts, id_map_shas = inv.load_protected_corpus(
        id_map_r3,
        "jsonl_id_mapping",
        min_items=23221,
        expected_sha256=_sha_file(id_map_r3),
    )
    require(len(id_map_texts) == 0 and len(id_map_shas) == 23221, f"unexpected id_mapping_v2_r3 counts: {len(id_map_texts)}, {len(id_map_shas)}")

    # Base v2 registry validates 37/37 cleanly
    base_reg_rep = inv.validate_dataset_registry(reg_v2_base, strict_allowed_roles=True)
    require(base_reg_rep["datasets_validated"] == 37 and base_reg_rep["all_roles_in_allowed_roles"], f"base registry failed: {base_reg_rep}")

    # Legacy sealed R3 registry: strict mode catches missing allowed_roles P2; all 40/40 disk datasets + jsonl_id_mapping validate!
    _expect_value_error(
        lambda: inv.validate_dataset_registry(reg_v2_r3, strict_allowed_roles=True),
        "not in registry allowed_roles",
        "legacy R3 registry unlisted roles caught",
    )
    r3_disk_rep = inv.validate_dataset_registry(reg_v2_r3, strict_allowed_roles=False)
    require(
        r3_disk_rep["datasets_validated"] == 40
        and r3_disk_rep["schemas_checked"].get("jsonl_id_mapping") == 1
        and set(r3_disk_rep["unlisted_roles"]) == expected_added_roles,
        f"unexpected R3 disk registry report: {r3_disk_rep}",
    )

    # Upgraded R3->R4 registry copy (in /dev/shm; zero edits to .broxy!) with build_canary_dev_r7_v2.ALLOWED_ROLES passes 40/40 strictly!
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        reg_upgraded_path = Path(td) / "dataset_registry_r7_v2_r3_upgraded.json"
        r3_obj = json.loads(reg_v2_r3.read_text(encoding="utf-8"))
        r3_obj["allowed_roles"] = list(bcan.ALLOWED_ROLES)
        reg_upgraded_path.write_text(json.dumps(r3_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        r3_strict_rep = inv.validate_dataset_registry(reg_upgraded_path, strict_allowed_roles=True)
        require(
            r3_strict_rep["datasets_validated"] == 40
            and r3_strict_rep["all_roles_in_allowed_roles"] is True
            and r3_strict_rep["schemas_checked"].get("jsonl_id_mapping") == 1,
            f"upgraded R3 registry strict validation failed: {r3_strict_rep}",
        )

    return {
        "replay_cli0_teacher_fail_rc": rep_fail["rc"],
        "replay_cli0_teacher_failed_json_sha256_verified": True,
        "replay_cli0_teacher_log_truncated_bytes": t_role["log_bytes"],
        "replay_cli0_teacher_log_utf8_and_sha256_verified": True,
        "replay_cli0_diagnostics_before_stop_and_release": True,
        "replay_cli0_stderr_summary_verified": True,
        "replay_cli7_nonzero_diagnostics_verified": True,
        "replay_tampered_log_rejected_fail_closed": True,
        "replay_both_ok_teacher_and_student_logs_verified": True,
        "oversized_failed_json_bounded_bytes": len(out_big),
        "allowed_roles_count": len(bcan.ALLOWED_ROLES),
        "id_mapping_v2_r3_rows_validated": len(id_map_shas),
        "dataset_registry_r7_v2_validated": base_reg_rep["datasets_validated"],
        "dataset_registry_r7_v2_r3_strict_upgraded_validated": r3_strict_rep["datasets_validated"],
    }


def test_9_r4_calibration_and_fallback() -> dict:
    """Offline empirical proofs for Wave 3 (`ft7_v2_r4`) calibration blueprint & `r4_fallback`:
    1. P0 `GradScaler` overflow backoff (`train_r7.step_with_scaler`):
       - Under enabled AMP `GradScaler`, `inf` grad does NOT raise, halves scale, skips `scheduler.step()`,
         and preserves weights; subsequent finite step advances `scheduler.step()` and updates weights.
       - Under disabled `GradScaler` (CPU / BF16), `inf` grad still fails closed with `ValueError`.
    2. §4.2 Calibration & Sampling contracts:
       - `experiment_r7.toml` pins exact `ft7_v2_r4` hyperparams (`logit_m_cap_teacher=10.5`,
         `logit_m_cap_student=5.5`, `logit_beta_cal_teacher=0.002`, `logit_beta_cal_student=0.01`,
         `risk_replay_pos_weight=1.0`, `r4_clean_risk_weight=0.10`, `data7_oversample=3`, etc.).
       - `compute_risk_weight_mult` returns `1.0` on replay positives (even hard strata), `2.5` on data7
         routine positives, `3.5` on data7 hard positives, `1.0` on clean.
       - `train4_r7.r4_teacher_replay_risk_anchor_loss` enforces symmetric clean replay anchor clamped
         at `-10.5` (`0.0` at `-11.0`, strong penalty at collapsed `-2.87`) and positive anchor at `+10.5`.
       - `CanarySelector` teacher rules enforce `max_recall_leaks=14`, `max_clean_fp=6`, `collapse_min_t_star=1.625`
         and reject `clean_fp=7` even when `recall_leaks=12`!
    3. End-to-end REAL `colab_r7.sh` + REAL `job_r7.run_roles()` replay of
       `teacher_fail (rc=1) -> r4_fallback -> student_ok` under `colab-cli rc=0`:
       - Proves `student` receives `--r4-teacher-fallback init_teacher.safetensors`,
       - Proves `partial_outputs/{student.safetensors,student.meta.json,student_checkpoint.sha256,
         teacher.failed.json,teacher.log,student.log,partial_status.json}` are ALL downloaded & SHA-256
         verified, `executed` and full `checkpoint.sha256` are NOT written, `colab_r7.sh` exits `10`,
         and Colab lease is released cleanly!
       - Also verifies `train4_r7.load_r4_fallback_teacher` verifies SHA-256 and rejects tampered weights,
         and `check_invariants_r7.validate_dataset_registry` passes 40/40 on `dataset_registry_r7_v2_r4.json`!
    """
    import os  # noqa: PLC0415
    import job_r7 as jr  # noqa: PLC0415
    import train4_r7 as t4  # noqa: PLC0415
    from safetensors.torch import save_model  # noqa: PLC0415

    def _sha_bytes(b: bytes) -> str:
        return hashlib.sha256(b).hexdigest()

    def _sha_file(p: Path) -> str:
        return _sha_bytes(p.read_bytes())

    # --- 1. GradScaler overflow backoff unit test ---
    class FakeAmpScaler:
        def __init__(self, init_scale: float = 64.0):
            self._scale = float(init_scale)
            self._found_inf = False

        def is_enabled(self) -> bool:
            return True

        def get_scale(self) -> float:
            return self._scale

        def unscale_(self, optimizer: torch.optim.Optimizer) -> None:
            self._found_inf = False
            for group in optimizer.param_groups:
                for p in group["params"]:
                    if p.grad is not None and not torch.isfinite(p.grad).all().item():
                        self._found_inf = True

        def step(self, optimizer: torch.optim.Optimizer) -> None:
            if not self._found_inf:
                optimizer.step()

        def update(self) -> None:
            if self._found_inf:
                self._scale *= 0.5
            self._found_inf = False

    lin = torch.nn.Linear(2, 1, bias=False)
    with torch.no_grad():
        lin.weight.fill_(1.0)
    opt = torch.optim.SGD(lin.parameters(), lr=0.1)
    sched = torch.optim.lr_scheduler.LambdaLR(opt, lambda s: 1.0 / (1.0 + s))
    amp_scaler = FakeAmpScaler(init_scale=64.0)
    w_before = lin.weight.detach().clone()

    # Step 1: inf gradient under enabled GradScaler -> backs off scale 64 -> 32, skips scheduler.step() & optim.step()!
    lin.weight.grad = torch.full_like(lin.weight, float("inf"))
    sched_steps_0 = sched._step_count
    gn_inf, did_upd_inf = tr.step_with_scaler(opt, sched, amp_scaler, list(lin.parameters()), max_norm=1.0)
    require(not did_upd_inf, "overflow step must return did_update=False")
    require(not math.isfinite(gn_inf), f"expected nonfinite grad_norm on overflow, got {gn_inf}")
    require(amp_scaler.get_scale() == 32.0, f"expected scale halved to 32.0, got {amp_scaler.get_scale()}")
    require(sched._step_count == sched_steps_0, "scheduler.step() MUST NOT run when GradScaler backs off!")
    require(torch.equal(lin.weight.detach(), w_before), "weights changed during skipped overflow step!")

    # Step 2: finite gradient -> steps optim & advances scheduler cleanly!
    lin.weight.grad = torch.full_like(lin.weight, 0.5)
    gn_ok, did_upd_ok = tr.step_with_scaler(opt, sched, amp_scaler, list(lin.parameters()), max_norm=1.0)
    require(did_upd_ok and math.isfinite(gn_ok), f"finite step failed: {(gn_ok, did_upd_ok)}")
    require(sched._step_count == sched_steps_0 + 1, "scheduler.step() failed to advance on valid step")
    require(not torch.equal(lin.weight.detach(), w_before), "weights did not update on valid step")

    # Step 3: disabled GradScaler (CPU / BF16) with inf grad -> STILL fails closed!
    dis_scaler = torch.amp.GradScaler("cuda", enabled=False)
    lin.weight.grad = torch.full_like(lin.weight, float("inf"))
    _expect_value_error(
        lambda: tr.step_with_scaler(opt, sched, dis_scaler, list(lin.parameters()), max_norm=1.0),
        "nonfinite grad norm",
        "disabled scaler nonfinite grad norm fail-closed",
    )

    # --- 2. §4.2 Calibration, risk_pos_weight=1.0 on replay, & symmetric clean replay anchor ---
    cfg = tomllib.loads((R7_DIR / "experiment_r7.toml").read_text(encoding="utf-8"))
    require(float(cfg["logit_m_cap_teacher"]) == 10.5 and float(cfg["logit_m_cap_student"]) == 5.5, "bad logit_m_cap per-role")
    require(float(cfg["logit_beta_cal_teacher"]) == 0.002 and float(cfg["logit_beta_cal_student"]) == 0.01, "bad logit_beta_cal per-role")
    require(float(cfg["lr_base_teacher"]) == 8e-6 and float(cfg["lr_head_teacher"]) == 2.0e-5, "bad teacher LR")
    require(float(cfg["l2sp_base"]) == 0.01 and float(cfg["l2sp_head"]) == 0.002, "bad L2-SP")
    require(float(cfg["r4_pos_risk_weight"]) == 0.25 and float(cfg["r4_clean_risk_weight"]) == 0.10, "bad R4 anchor weights")
    require(float(cfg["risk_replay_pos_weight"]) == 1.0 and int(cfg["data7_oversample"]) == 3, "bad replay pos weight or oversample")

    hard_row = {"stratum": "icd10_and_short_patient", "gold_spans": [{"kind": "patient", "substring": "J30.1"}]}
    rout_row = {"stratum": "bsl_1c_query_clean_vs_pii", "gold_spans": [{"kind": "person", "substring": "Иванов"}]}
    clean_row = {"stratum": "icd10_and_short_patient", "gold_spans": []}
    require(tr.compute_risk_weight_mult(hard_row, 1, 2.5, 3.5, is_replay=True, w_pos_replay=1.0) == 1.0, "replay hard pos must be 1.0")
    require(tr.compute_risk_weight_mult(rout_row, 1, 2.5, 3.5, is_replay=True, w_pos_replay=1.0) == 1.0, "replay routine pos must be 1.0")
    require(tr.compute_risk_weight_mult(clean_row, 0, 2.5, 3.5, is_replay=True, w_pos_replay=1.0) == 1.0, "replay clean must be 1.0")
    require(tr.compute_risk_weight_mult(hard_row, 1, 2.5, 3.5, is_replay=False, w_pos_replay=1.0) == 3.5, "data7 hard pos must be 3.5")
    require(tr.compute_risk_weight_mult(rout_row, 1, 2.5, 3.5, is_replay=False, w_pos_replay=1.0) == 2.5, "data7 routine pos must be 2.5")
    require(tr.compute_risk_weight_mult(clean_row, 0, 2.5, 3.5, is_replay=False, w_pos_replay=1.0) == 1.0, "data7 clean must be 1.0")

    # Symmetric clean replay anchor clamped at -10.5 and positive anchor clamped at +10.5
    seq_r4 = torch.tensor([[0.0, 12.5], [0.0, -11.94]], dtype=torch.float32)
    risk_y = torch.tensor([1, 0], dtype=torch.long)
    # No drift: pos=10.6 >= 10.5, cln=-11.0 <= -10.5 -> 0.0 loss
    seq_nodrift = torch.tensor([[0.0, 10.6], [0.0, -11.0]], dtype=torch.float32)
    anc_zero = float(t4.r4_teacher_replay_risk_anchor_loss(
        seq_nodrift, seq_r4, risk_y, replay_pos_rows_total=1, replay_clean_rows_total=1,
        m_cap=10.5, r4_pos_risk_weight=0.25, r4_clean_risk_weight=0.10,
    ).item())
    require(anc_zero == 0.0, f"expected 0.0 replay anchor loss without drift, got {anc_zero}")
    # Clean collapse (-11.94 -> -2.87) with pos intact (+11.0): exact clean penalty = 0.10 * (-2.87 - (-10.5))^2 = 5.82169
    seq_cln_collapse = torch.tensor([[0.0, 11.0], [0.0, -2.87]], dtype=torch.float32)
    anc_cln = float(t4.r4_teacher_replay_risk_anchor_loss(
        seq_cln_collapse, seq_r4, risk_y, replay_pos_rows_total=1, replay_clean_rows_total=1,
        m_cap=10.5, r4_pos_risk_weight=0.25, r4_clean_risk_weight=0.10,
    ).item())
    expected_cln = 0.10 * ((-2.87 - (-10.5)) ** 2)
    require(abs(anc_cln - expected_cln) < 1e-4, f"clean replay anchor mismatch: {anc_cln} vs {expected_cln}")
    # Pos collapse (+12.5 -> +5.5) with clean intact (-11.0): exact pos penalty = 0.25 * (10.5 - 5.5)^2 = 6.25
    seq_pos_collapse = torch.tensor([[0.0, 5.5], [0.0, -11.0]], dtype=torch.float32)
    anc_pos = float(t4.r4_teacher_replay_risk_anchor_loss(
        seq_pos_collapse, seq_r4, risk_y, replay_pos_rows_total=1, replay_clean_rows_total=1,
        m_cap=10.5, r4_pos_risk_weight=0.25, r4_clean_risk_weight=0.10,
    ).item())
    require(abs(anc_pos - 6.25) < 1e-4, f"pos replay anchor mismatch: {anc_pos} vs 6.25")

    # --- 3. CanarySelector teacher max_clean_fp=6 & max_recall_leaks=14 rules ---
    t_rules = cb.default_rules("teacher", smoke=False)
    s_rules = cb.default_rules("student", smoke=False)
    require(
        t_rules.max_recall_leaks == 14 and t_rules.max_fullspan_misses == 1 and t_rules.max_cascade_leaks == 0
        and t_rules.max_clean_fp == 6 and t_rules.min_t_star == 2.00 and t_rules.max_t_star == 4.50
        and t_rules.collapse_min_t_star == 1.625,
        f"unexpected teacher rules: {t_rules}",
    )
    require(
        s_rules.max_recall_leaks == 24 and s_rules.max_fullspan_misses == 12 and s_rules.max_cascade_leaks == 0
        and s_rules.min_t_star == 2.25 and s_rules.max_t_star == 7.00 and s_rules.min_clean_fast_exit_rate == 0.85,
        f"unexpected student rules: {s_rules}",
    )
    sel_t = cb.CanarySelector("teacher", t_rules, wall_budget_secs=2400.0)
    base_m = {
        "decoder_errors": 0, "recall_leaks": 14, "fullspan_misses": 1, "cascade_leaks": 0,
        "clean_fp": 6, "clean_fast_exit_rate": 0.94, "fragmentation_rate": 0.015,
        "T_star": 2.75, "pos_p05": 0.0001,
    }
    ok_edge, why_edge = sel_t.is_feasible(base_m)
    require(ok_edge and not why_edge, f"expected leaks=14, clean_fp=6 to be feasible, got {why_edge}")
    ok_fp7, why_fp7 = sel_t.is_feasible({**base_m, "recall_leaks": 12, "clean_fp": 7})
    require(not ok_fp7 and "clean_fp=7>6" in why_fp7, f"expected clean_fp=7>6 rejection, got {(ok_fp7, why_fp7)}")
    ok_lk15, why_lk15 = sel_t.is_feasible({**base_m, "recall_leaks": 15, "clean_fp": 3})
    require(not ok_lk15 and "recall_leaks=15>14" in why_lk15, f"expected recall_leaks=15>14 rejection, got {(ok_lk15, why_lk15)}")

    # --- 3b. train4_r7.load_r4_fallback_teacher SHA-256 verification & tamper rejection ---
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        tdir = Path(td)
        m_src = torch.nn.Linear(3, 2)
        m_dst = torch.nn.Linear(3, 2)
        fb_w = tdir / "init_teacher.safetensors"
        save_model(m_src, str(fb_w))
        fb_sha = _sha_file(fb_w)
        fb_man = tdir / "init_weights.sha256"
        fb_man.write_text(f"{fb_sha}  init_teacher.safetensors\n", encoding="utf-8")
        loaded_net, fb_meta = t4.load_r4_fallback_teacher(m_dst, fb_w, init_manifest_path=fb_man)
        require(
            fb_meta["teacher_source"] == "r4_fallback" and fb_meta["checkpoint_sha256"] == fb_sha
            and not loaded_net.training and not any(p.requires_grad for p in loaded_net.parameters()),
            f"unexpected load_r4_fallback_teacher result: {fb_meta}",
        )
        fb_man.write_text(f"{'0' * 64}  init_teacher.safetensors\n", encoding="utf-8")
        _expect_value_error(
            lambda: t4.load_r4_fallback_teacher(m_dst, fb_w, init_manifest_path=fb_man),
            "sha256 mismatch",
            "tampered r4 fallback teacher rejected",
        )

    # --- 4. Full colab_r7.sh + job_r7.py replay: teacher_fail (rc=1) -> r4_fallback -> student_ok (rc=10!) ---
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        sb = Path(td)
        fake_home = sb / "home"
        bin_dir = fake_home / ".local/bin"
        bin_dir.mkdir(parents=True)
        remote_dir = sb / "remote"
        remote_dir.mkdir()
        calls_log = sb / "stub_calls.log"
        tmp_dir = sb / "tmp"
        tmp_dir.mkdir()

        # Sealed init_teacher.safetensors + init_weights.sha256 in remote_dir (mirrors job_r7 reassembly!)
        init_t_bytes = b"sealed-fp32-r4-dual3-teacher-weights"
        init_s_bytes = b"sealed-fp32-r4-dual3-student-weights"
        (remote_dir / "init_teacher.safetensors").write_bytes(init_t_bytes)
        (remote_dir / "init_student.safetensors").write_bytes(init_s_bytes)
        init_t_sha = _sha_bytes(init_t_bytes)
        init_s_sha = _sha_bytes(init_s_bytes)
        (remote_dir / "init_weights.sha256").write_text(
            f"{init_t_sha}  init_teacher.safetensors\n{init_s_sha}  init_student.safetensors\n",
            encoding="utf-8",
        )

        sim_train = sb / "sim_train_fallback.py"
        sim_train.write_text(
            f"""import json, os, sys
from pathlib import Path

args = sys.argv[1:]
role = args[args.index("--fit7") + 1]
unbuf = os.environ.get("PYTHONUNBUFFERED", "")
print(f"[sim_r4_fb] role={{role}} PYTHONUNBUFFERED={{unbuf}}")

if role == "teacher":
    print("teacher canary evaluation: all 6 half-epochs exceeded clean_fp or recall_leaks", file=sys.stderr)
    diag = {{
        "role": "teacher",
        "selection_status": "no_feasible_checkpoint",
        "aborted_reason": None,
        "wall_budget_secs": 600.0,
        "deadline_monotonic": 10600.0,
        "elapsed_secs": 120.0,
        "remaining_secs": 480.0,
        "trace": [
            {{
                "half_epoch": he,
                "step": he * 250,
                "elapsed_secs": he * 20.0,
                "remaining_secs": 600.0 - he * 20.0,
                "expired": False,
                "feasible": False,
                "reject_reasons": ["recall_leaks=15>14", "clean_fp=7>6"],
                "collapsed": False,
                "selected": False,
                "canary": {{"decoder_errors": 0, "recall_leaks": 15, "fullspan_misses": 1, "cascade_leaks": 0, "clean_fp": 7, "T_star": 2.75}},
                "val_token_acc_report_only": 0.982,
            }}
            for he in range(1, 7)
        ],
    }}
    Path("teacher.failed.json").write_text(json.dumps(diag, indent=2) + "\\n", encoding="utf-8")
    Path("stage.txt").write_text("epoch-2\\n", encoding="utf-8")
    sys.exit(1)

if role == "student":
    if "--r4-teacher-fallback" not in args:
        print("MISSING --r4-teacher-fallback FLAG!", file=sys.stderr)
        sys.exit(9)
    fb_arg = args[args.index("--r4-teacher-fallback") + 1]
    if fb_arg != "init_teacher.safetensors":
        print(f"BAD FALLBACK ARG: {{fb_arg}}", file=sys.stderr)
        sys.exit(9)
    print(f"[student] distilled from frozen r4_fallback={{fb_arg}} ok=true")
    sw = b"verified-distilled-student-r4-fallback-fp32-bytes"
    Path("student.safetensors").write_bytes(sw)
    smeta = {{
        "role": "student",
        "selection_status": "selected",
        "teacher_source": "r4_fallback",
        "selected_teacher_sha256": {init_t_sha!r},
        "selected_teacher_half_epoch": 0,
        "selected_half_epoch": 4,
    }}
    Path("student.json").write_text(json.dumps(smeta, indent=2) + "\\n", encoding="utf-8")
    Path("stage.txt").write_text("trained-student\\n", encoding="utf-8")
    sys.exit(0)

sys.exit(2)
""",
            encoding="utf-8",
        )

        driver = sb / "run_r4_fb_job.py"
        driver.write_text(
            f"""import sys
from pathlib import Path
sys.path.insert(0, {str(R7_DIR)!r})
import job_r7 as jr

remote = Path({str(remote_dir)!r})
st = jr.run_roles(
    [sys.executable, "-OB", {str(sim_train)!r}],
    ablation="recall-anchor",
    canary_file="canary_dev_r7_v2.jsonl",
    wall_budget=600.0,
    root=remote,
    work_dir=remote,
)
sys.exit(int(st["exit_code"]))
""",
            encoding="utf-8",
        )

        uv_stub = bin_dir / "uv"
        uv_stub.write_text(f"#!/usr/bin/env bash\necho \"uv $*\" >> {calls_log}\nexit 0\n", encoding="utf-8")
        uv_stub.chmod(0o755)

        colab_stub = bin_dir / "colab"
        colab_stub.write_text(
            f"#!/usr/bin/env bash\n"
            f"set -euo pipefail\n"
            f"echo \"colab $*\" >> {calls_log}\n"
            f"while [[ $# -gt 0 ]]; do\n"
            f"  case \"$1\" in\n"
            f"    --auth=*) shift ;;\n"
            f"    --config) shift 2 ;;\n"
            f"    *) break ;;\n"
            f"  esac\n"
            f"done\n"
            f"cmd=$1; shift\n"
            f"case \"$cmd\" in\n"
            f"  exec)\n"
            f"    if [[ \"$*\" == *ready.py* ]]; then echo 'kernel-ready'; exit 0; fi\n"
            f"    \"{sys.executable}\" -OB \"{driver}\" || true\n"
            f"    exit 0\n"
            f"    ;;\n"
            f"  upload|stop) exit 0 ;;\n"
            f"  download)\n"
            f"    while [[ $# -gt 0 ]]; do\n"
            f"      if [[ \"$1\" == -s ]]; then shift 2; else break; fi\n"
            f"    done\n"
            f"    rname=$1; out=$2\n"
            f"    if [[ -f \"{remote_dir}/$rname\" ]]; then cp \"{remote_dir}/$rname\" \"$out\"; exit 0; fi\n"
            f"    exit 1\n"
            f"    ;;\n"
            f"  *) exit 2 ;;\n"
            f"esac\n",
            encoding="utf-8",
        )
        colab_stub.chmod(0o755)

        (sb / "tools/gate2_lab/r7").mkdir(parents=True)
        for fn in ("export_r7.sh", "export_r7.py", "promote_r7.sh", "validate_meta_r7.py",
                   "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
                   "job_r7.py", "lease.py", "colab_r7.sh"):
            shutil.copy2(R7_DIR / fn, sb / "tools/gate2_lab/r7" / fn)

        job = sb / ".broxy/gate2-round7-v2/replay_r4_fb_job"
        job.mkdir(parents=True)
        for fn in ("train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
                   "job_r7.py", "lease.py", "colab_r7.sh"):
            shutil.copy2(R7_DIR / fn, job / fn)
        (job / "train.jsonl").write_text('{"id":"train-0-0","text":"a","gold_spans":[]}\n', encoding="utf-8")
        (job / "val.jsonl").write_text('{"id":"val-0-0","text":"b","gold_spans":[]}\n', encoding="utf-8")
        (job / "canary_dev_r7_v2.jsonl").write_text('{"id":"c-0","text":"c","gold_spans":[]}\n', encoding="utf-8")
        (job / "dataset_registry_r7_v2.json").write_text('{"registry_version":"r7_v2_r4"}\n', encoding="utf-8")
        (job / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        (job / "uv.sha256").write_text("0" * 64 + "\n", encoding="utf-8")
        (job / "experiment.toml").write_text("epochs = 3\n", encoding="utf-8")
        (job / "experiment_r7.toml").write_text("epochs = 3\n", encoding="utf-8")
        (job / "pyproject.toml").write_text("[project]\nname='r7'\n", encoding="utf-8")
        (job / "init_teacher.safetensors").write_bytes(init_t_bytes)
        (job / "init_student.safetensors").write_bytes(init_s_bytes)
        (job / "init_weights.sha256").write_text(
            f"{init_t_sha}  init_teacher.safetensors\n{init_s_sha}  init_student.safetensors\n",
            encoding="utf-8",
        )
        (job / "export.sha256").write_text(
            "".join(
                f"{_sha_file(sb / 'tools/gate2_lab/r7' / f)}  ../../../tools/gate2_lab/r7/{f}\n"
                for f in ("export_r7.sh", "export_r7.py", "promote_r7.sh", "validate_meta_r7.py",
                          "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py")
            ),
            encoding="utf-8",
        )
        in_names = (
            "train.jsonl", "val.jsonl", "canary_dev_r7_v2.jsonl", "dataset_registry_r7_v2.json",
            "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
            "uv.lock", "uv.sha256", "experiment.toml", "experiment_r7.toml", "pyproject.toml", "init_weights.sha256",
        )
        (job / "inputs.sha256").write_text("".join(f"{_sha_file(job / f)}  {f}\n" for f in in_names), encoding="utf-8")
        (job / "review.sha256").write_text(
            "".join(f"{_sha_file(job / f)}  {f}\n" for f in ("inputs.sha256", "job_r7.py", "lease.py", "colab_r7.sh", "export.sha256")),
            encoding="utf-8",
        )
        rev_sha = _sha_file(job / "review.sha256")

        env = dict(os.environ)
        env["HOME"] = str(fake_home)
        env["TMPDIR"] = str(tmp_dir)
        p_fb = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), str(job), rev_sha],
            env=env, capture_output=True, text=True, timeout=45,
        )
        require(p_fb.returncode == 10, f"expected colab_r7.sh exit 10 on r4_fallback, got {p_fb.returncode}\nSTDERR:\n{p_fb.stderr}")
        require(not (job / "executed").exists(), "executed MUST NOT exist on r4_fallback!")
        require(not (job / "checkpoint.sha256").exists(), "full checkpoint.sha256 MUST NOT exist on r4_fallback!")
        require((job / "released").is_file() and (job / "released").read_text().strip() == "confirmed", "lease not released!")

        po = job / "partial_outputs"
        for req_f in (
            "partial_status.json",
            "student.safetensors",
            "student.meta.json",
            "student_checkpoint.sha256",
            "teacher.failed.json",
            "teacher.log",
            "student.log",
        ):
            require((po / req_f).is_file() and (po / req_f).stat().st_size > 0, f"missing partial_outputs/{req_f}")

        st_fb = json.loads((po / "partial_status.json").read_text(encoding="utf-8"))
        require(
            st_fb["teacher_ok"] is False and st_fb["student_ok"] is True
            and st_fb["teacher_source"] == "r4_fallback"
            and st_fb["r4_fallback_teacher_sha256"] == init_t_sha
            and st_fb["exit_code"] == 10
            and st_fb["artifacts_written"] == ["student.safetensors", "student.meta.json"],
            f"unexpected r4_fallback partial_status.json: {st_fb}",
        )
        require(
            _sha_file(po / "teacher.failed.json") == st_fb["roles"]["teacher"]["failed_json_sha256"]
            and _sha_file(po / "teacher.log") == st_fb["roles"]["teacher"]["log_sha256"]
            and _sha_file(po / "student.log") == st_fb["roles"]["student"]["log_sha256"],
            "diagnostic artifact SHA-256 mismatch on r4_fallback!",
        )
        ck_s = subprocess.run(
            ["sha256sum", "--strict", "--quiet", "-c", "student_checkpoint.sha256"],
            cwd=str(po), capture_output=True, text=True,
        )
        require(ck_s.returncode == 0, f"student_checkpoint.sha256 verification failed: {ck_s.stderr}")
        smeta_dl = json.loads((po / "student.meta.json").read_text(encoding="utf-8"))
        require(
            smeta_dl["teacher_source"] == "r4_fallback" and smeta_dl["selected_teacher_sha256"] == init_t_sha,
            f"unexpected student.meta.json: {smeta_dl}",
        )
        calls_fb = calls_log.read_text(encoding="utf-8").splitlines()
        idx_stop_fb = next((i for i, ln in enumerate(calls_fb) if " stop -s " in ln), -1)
        idx_rel_fb = next((i for i, ln in enumerate(calls_fb) if "lease.py --auth=adc release" in ln), -1)
        idx_s_dl = next((i for i, ln in enumerate(calls_fb) if "download" in ln and "student.safetensors.0" in ln), -1)
        require(0 <= idx_s_dl < idx_stop_fb < idx_rel_fb, f"downloads must precede stop/release: {calls_fb}")

    # --- 5. Validate real dataset_registry_r7_v2_r4.json (40/40 strict incl. 3x oversampled id_mapping) ---
    reg_v2_r4 = BROXY_ROOT / ".broxy/gate2-round7-v2/dataset_registry_r7_v2_r4.json"
    r4_reg_rep = inv.validate_dataset_registry(reg_v2_r4, strict_allowed_roles=True)
    require(
        r4_reg_rep["datasets_validated"] == 40
        and r4_reg_rep["all_roles_in_allowed_roles"] is True
        and r4_reg_rep["schemas_checked"].get("jsonl_id_mapping") == 1,
        f"dataset_registry_r7_v2_r4.json validation failed: {r4_reg_rep}",
    )

    return {
        "gradscaler_overflow_skips_scheduler_and_halves_scale": True,
        "gradscaler_disabled_fails_closed_on_inf": True,
        "replay_pos_risk_weight_is_1p0": True,
        "clean_replay_anchor_collapse_penalty": round(anc_cln, 5),
        "pos_replay_anchor_collapse_penalty": round(anc_pos, 5),
        "teacher_max_clean_fp_6_and_leaks_14_enforced": True,
        "r4_fallback_teacher_sha256_verified_and_tamper_rejected": True,
        "r4_fallback_replay_exit_code": p_fb.returncode,
        "r4_fallback_student_checkpoint_and_all_diagnostics_verified": True,
        "dataset_registry_r7_v2_r4_strict_validated": r4_reg_rep["datasets_validated"],
    }


def test_10_r5_audit_hardening() -> dict:
    """Offline empirical proofs for Astra 6.3 High `ft7_v2_r4` -> `ft7_v2_r5` P1 & P2 closures:
    - [P1-1] Diagnostic verification failure (`diag_failed != 0`) fails closed with `rc=75` on BOTH
      full success (`rc=0`) AND `r4_fallback` (`rc=10`), preserving independently verified model
      artifacts without writing `executed` and releasing the lease cleanly.
    - [P1-2] Exact distinct expected filenames enforced in BOTH `student_only_r4_fallback`
      (`student.safetensors` + `student.meta.json`) AND partial teacher recovery (`teacher.safetensors`
      + `teacher.json`/`teacher.meta.json`): duplicate lines (e.g., two `student.meta.json` lines
      with zero `student.safetensors`) or unexpected filenames fail closed with `rc=75` and publish
      NO `student_checkpoint.sha256` / `partial_checkpoint.sha256`.
    - [P2-1] Missing `init_weights.sha256` manifest fails closed independently in BOTH
      `job_r7._verify_r4_fallback_teacher` AND `train4_r7.load_r4_fallback_teacher`.
    - [P2-2] Short malformed/truncated `failed.json` (`<= 256 KiB`) is validated via `json.loads()`
      and wrapped in a valid bounded diagnostic JSON envelope (`status="malformed_failed_json"`,
      `raw_bytes`, `raw_preview`) so unparseable JSON never passes publication.
    """
    import os  # noqa: PLC0415
    import job_r7 as jr  # noqa: PLC0415
    import train4_r7 as t4  # noqa: PLC0415
    from safetensors.torch import save_model  # noqa: PLC0415

    def _sha_bytes(b: bytes) -> str:
        return hashlib.sha256(b).hexdigest()

    def _sha_file(p: Path) -> str:
        return _sha_bytes(p.read_bytes())

    def run_r5_colab_case(
        case_name: str,
        *,
        status_obj: dict,
        remote_chunks: dict[str, bytes],
        outputs_txt: str,
        remote_diags: dict[str, bytes],
    ) -> dict:
        with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
            sb = Path(td)
            fake_home = sb / "home"
            bin_dir = fake_home / ".local/bin"
            bin_dir.mkdir(parents=True)
            remote_dir = sb / "remote"
            remote_dir.mkdir()
            calls_log = sb / "stub_calls.log"
            tmp_dir = sb / "tmp"
            tmp_dir.mkdir()

            (remote_dir / "partial_status.json").write_text(
                json.dumps(status_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
            )
            (remote_dir / "outputs.txt").write_text(outputs_txt, encoding="utf-8")
            for cname, data in remote_chunks.items():
                (remote_dir / f"{cname}.0").write_bytes(data)
            for dname, data in remote_diags.items():
                (remote_dir / dname).write_bytes(data)

            uv_stub = bin_dir / "uv"
            uv_stub.write_text(f"#!/usr/bin/env bash\necho \"uv $*\" >> {calls_log}\nexit 0\n", encoding="utf-8")
            uv_stub.chmod(0o755)

            colab_stub = bin_dir / "colab"
            colab_stub.write_text(
                f"#!/usr/bin/env bash\n"
                f"set -euo pipefail\n"
                f"echo \"colab $*\" >> {calls_log}\n"
                f"while [[ $# -gt 0 ]]; do\n"
                f"  case \"$1\" in\n"
                f"    --auth=*) shift ;;\n"
                f"    --config) shift 2 ;;\n"
                f"    *) break ;;\n"
                f"  esac\n"
                f"done\n"
                f"cmd=$1; shift\n"
                f"case \"$cmd\" in\n"
                f"  exec)\n"
                f"    if [[ \"$*\" == *ready.py* ]]; then echo 'kernel-ready'; fi\n"
                f"    exit 0\n"
                f"    ;;\n"
                f"  upload|stop) exit 0 ;;\n"
                f"  download)\n"
                f"    while [[ $# -gt 0 ]]; do\n"
                f"      if [[ \"$1\" == -s ]]; then shift 2; else break; fi\n"
                f"    done\n"
                f"    rname=$1; out=$2\n"
                f"    if [[ -f \"{remote_dir}/$rname\" ]]; then cp \"{remote_dir}/$rname\" \"$out\"; exit 0; fi\n"
                f"    exit 1\n"
                f"    ;;\n"
                f"  *) exit 2 ;;\n"
                f"esac\n",
                encoding="utf-8",
            )
            colab_stub.chmod(0o755)

            (sb / "tools/gate2_lab/r7").mkdir(parents=True)
            for fn in ("export_r7.sh", "export_r7.py", "promote_r7.sh", "validate_meta_r7.py",
                       "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
                       "job_r7.py", "lease.py", "colab_r7.sh"):
                shutil.copy2(R7_DIR / fn, sb / "tools/gate2_lab/r7" / fn)

            job = sb / ".broxy/gate2-round7-v2/r5_replay_job"
            job.mkdir(parents=True)
            for fn in ("train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
                       "job_r7.py", "lease.py", "colab_r7.sh"):
                shutil.copy2(R7_DIR / fn, job / fn)
            (job / "train.jsonl").write_text('{"id":"train-0-0","text":"a","gold_spans":[]}\n', encoding="utf-8")
            (job / "val.jsonl").write_text('{"id":"val-0-0","text":"b","gold_spans":[]}\n', encoding="utf-8")
            (job / "canary_dev_r7_v2.jsonl").write_text('{"id":"c-0","text":"c","gold_spans":[]}\n', encoding="utf-8")
            (job / "dataset_registry_r7_v2.json").write_text('{"registry_version":"r7_v2_r4"}\n', encoding="utf-8")
            (job / "uv.lock").write_text("version = 1\n", encoding="utf-8")
            (job / "uv.sha256").write_text("0" * 64 + "\n", encoding="utf-8")
            (job / "experiment.toml").write_text("epochs = 3\n", encoding="utf-8")
            (job / "experiment_r7.toml").write_text("epochs = 3\n", encoding="utf-8")
            (job / "pyproject.toml").write_text("[project]\nname='r7'\n", encoding="utf-8")
            (job / "init_teacher.safetensors").write_bytes(b"init-t-fp32")
            (job / "init_student.safetensors").write_bytes(b"init-s-fp32")
            (job / "init_weights.sha256").write_text(
                f"{_sha_file(job / 'init_teacher.safetensors')}  init_teacher.safetensors\n"
                f"{_sha_file(job / 'init_student.safetensors')}  init_student.safetensors\n",
                encoding="utf-8",
            )
            (job / "export.sha256").write_text(
                "".join(
                    f"{_sha_file(sb / 'tools/gate2_lab/r7' / f)}  ../../../tools/gate2_lab/r7/{f}\n"
                    for f in ("export_r7.sh", "export_r7.py", "promote_r7.sh", "validate_meta_r7.py",
                              "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py")
                ),
                encoding="utf-8",
            )
            in_names = (
                "train.jsonl", "val.jsonl", "canary_dev_r7_v2.jsonl", "dataset_registry_r7_v2.json",
                "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
                "uv.lock", "uv.sha256", "experiment.toml", "experiment_r7.toml", "pyproject.toml", "init_weights.sha256",
            )
            (job / "inputs.sha256").write_text("".join(f"{_sha_file(job / f)}  {f}\n" for f in in_names), encoding="utf-8")
            (job / "review.sha256").write_text(
                "".join(f"{_sha_file(job / f)}  {f}\n" for f in ("inputs.sha256", "job_r7.py", "lease.py", "colab_r7.sh", "export.sha256")),
                encoding="utf-8",
            )
            rev_sha = _sha_file(job / "review.sha256")

            env = dict(os.environ)
            env["HOME"] = str(fake_home)
            env["TMPDIR"] = str(tmp_dir)
            p_run = subprocess.run(
                ["bash", str(job / "colab_r7.sh"), str(job), rev_sha],
                env=env, capture_output=True, text=True, timeout=45,
            )

            full_ck_ok = False
            if (job / "checkpoint.sha256").is_file():
                full_ck_ok = subprocess.run(
                    ["sha256sum", "--strict", "--quiet", "-c", "checkpoint.sha256"],
                    cwd=str(job), capture_output=True,
                ).returncode == 0
            po = job / "partial_outputs"
            stud_ck_ok = False
            if (po / "student_checkpoint.sha256").is_file():
                stud_ck_ok = subprocess.run(
                    ["sha256sum", "--strict", "--quiet", "-c", "student_checkpoint.sha256"],
                    cwd=str(po), capture_output=True,
                ).returncode == 0
            part_ck_ok = False
            if (po / "partial_checkpoint.sha256").is_file():
                part_ck_ok = subprocess.run(
                    ["sha256sum", "--strict", "--quiet", "-c", "partial_checkpoint.sha256"],
                    cwd=str(po), capture_output=True,
                ).returncode == 0
            calls = calls_log.read_text(encoding="utf-8") if calls_log.is_file() else ""
            return {
                "case": case_name,
                "rc": p_run.returncode,
                "stderr": p_run.stderr,
                "executed_exists": (job / "executed").is_file(),
                "checkpoint_exists": (job / "checkpoint.sha256").is_file(),
                "checkpoint_ok": full_ck_ok,
                "student_ckpt_exists": (po / "student_checkpoint.sha256").is_file(),
                "student_ckpt_ok": stud_ck_ok,
                "partial_ckpt_exists": (po / "partial_checkpoint.sha256").is_file(),
                "partial_ckpt_ok": part_ck_ok,
                "teacher_log_saved": (po / "teacher.log").is_file(),
                "student_log_saved": (po / "student.log").is_file(),
                "released_confirmed": (job / "released").is_file() and (job / "released").read_text().strip() == "confirmed",
                "lease_released": "lease.py --auth=adc release" in calls,
            }

    # --- [P1-1a] Both roles succeed (rc=0) + corrupted teacher.log -> rc=75, NO executed, models preserved, lease released! ---
    def _mk_ae(chunks_map: dict[str, bytes]) -> list[dict]:
        return [
            {
                "name": k,
                "size": len(v),
                "sha256": _sha_bytes(v),
                "chunks": (len(v) + 4194303) // 4194304,
            }
            for k, v in chunks_map.items()
        ]

    ok_chunks = {
        "teacher.safetensors": b"verified-teacher-fp32",
        "teacher.json": b'{"role":"teacher","ok":true}\n',
        "student.safetensors": b"verified-student-fp32",
        "student.json": b'{"role":"student","ok":true}\n',
    }
    ok_outputs_txt = "".join(f"{k} {len(v)} {_sha_bytes(v)}\n" for k, v in ok_chunks.items())
    t_log_good = b"teacher training log line ok\n"
    t_log_bad = b"teacher training log line XX\n"  # same byte length, flipped bytes -> sha256 mismatch!
    s_log_good = b"student training log line ok\n"
    st_both_ok_bad_diag = {
        "teacher_ok": True,
        "student_ok": True,
        "teacher_source": "trained",
        "budget_exhausted": False,
        "exit_code": 0,
        "artifact_entries": _mk_ae(ok_chunks),
        "roles": {
            "teacher": {
                "failed_json_present": False, "failed_json_sha256": None,
                "log_present": True, "log_bytes": len(t_log_good), "log_sha256": _sha_bytes(t_log_good),
            },
            "student": {
                "failed_json_present": False, "failed_json_sha256": None,
                "log_present": True, "log_bytes": len(s_log_good), "log_sha256": _sha_bytes(s_log_good),
            },
        },
    }
    r_p1a = run_r5_colab_case(
        "both_ok_corrupt_teacher_log",
        status_obj=st_both_ok_bad_diag,
        remote_chunks=ok_chunks,
        outputs_txt=ok_outputs_txt,
        remote_diags={"teacher.log": t_log_bad, "student.log": s_log_good},
    )
    require(
        r_p1a["rc"] == 75 and not r_p1a["executed_exists"]
        and r_p1a["checkpoint_exists"] and r_p1a["checkpoint_ok"]
        and not r_p1a["teacher_log_saved"] and r_p1a["student_log_saved"]
        and r_p1a["released_confirmed"] and r_p1a["lease_released"],
        f"P1-1a (both ok + corrupt teacher.log) failed: {r_p1a}",
    )

    # --- [P1-1b] r4_fallback succeeds (rc=10) + corrupted teacher.log -> rc=75, NO executed, student preserved, lease released! ---
    fb_chunks = {
        "student.safetensors": b"verified-fallback-student-fp32",
        "student.meta.json": b'{"role":"student","teacher_source":"r4_fallback"}\n',
    }
    fb_outputs_txt = "".join(f"{k} {len(v)} {_sha_bytes(v)}\n" for k, v in fb_chunks.items())
    t_fail_good = b'{"role":"teacher","selection_status":"no_feasible_checkpoint","trace":[]}\n'
    st_fb_bad_diag = {
        "teacher_ok": False,
        "student_ok": True,
        "teacher_source": "r4_fallback",
        "budget_exhausted": False,
        "exit_code": 10,
        "artifact_entries": _mk_ae(fb_chunks),
        "roles": {
            "teacher": {
                "failed_json_present": True, "failed_json_sha256": _sha_bytes(t_fail_good),
                "log_present": True, "log_bytes": len(t_log_good), "log_sha256": _sha_bytes(t_log_good),
            },
            "student": {
                "failed_json_present": False, "failed_json_sha256": None,
                "log_present": True, "log_bytes": len(s_log_good), "log_sha256": _sha_bytes(s_log_good),
            },
        },
    }
    r_p1b = run_r5_colab_case(
        "fallback_ok_corrupt_teacher_log",
        status_obj=st_fb_bad_diag,
        remote_chunks=fb_chunks,
        outputs_txt=fb_outputs_txt,
        remote_diags={"teacher.failed.json": t_fail_good, "teacher.log": t_log_bad, "student.log": s_log_good},
    )
    require(
        r_p1b["rc"] == 75 and not r_p1b["executed_exists"] and not r_p1b["checkpoint_exists"]
        and r_p1b["student_ckpt_exists"] and r_p1b["student_ckpt_ok"]
        and not r_p1b["teacher_log_saved"] and r_p1b["student_log_saved"]
        and r_p1b["released_confirmed"] and r_p1b["lease_released"],
        f"P1-1b (fallback ok + corrupt teacher.log) failed: {r_p1b}",
    )

    # --- [P1-2a] r4_fallback duplicate `student.meta.json` lines (zero `student.safetensors`) -> rc=75, NO student_checkpoint.sha256! ---
    s_meta_bytes = fb_chunks["student.meta.json"]
    dup_student_outputs = (
        f"student.meta.json {len(s_meta_bytes)} {_sha_bytes(s_meta_bytes)}\n"
        f"student.meta.json {len(s_meta_bytes)} {_sha_bytes(s_meta_bytes)}\n"
    )
    st_fb_good_diag = {
        "teacher_ok": False,
        "student_ok": True,
        "teacher_source": "r4_fallback",
        "budget_exhausted": False,
        "exit_code": 10,
        "artifact_entries": _mk_ae(fb_chunks),
        "roles": {
            "teacher": {
                "failed_json_present": True, "failed_json_sha256": _sha_bytes(t_fail_good),
                "log_present": True, "log_bytes": len(t_log_good), "log_sha256": _sha_bytes(t_log_good),
            },
            "student": {
                "failed_json_present": False, "failed_json_sha256": None,
                "log_present": True, "log_bytes": len(s_log_good), "log_sha256": _sha_bytes(s_log_good),
            },
        },
    }
    r_p1_2a = run_r5_colab_case(
        "fallback_duplicate_student_meta",
        status_obj=st_fb_good_diag,
        remote_chunks={"student.meta.json": s_meta_bytes},
        outputs_txt=dup_student_outputs,
        remote_diags={"teacher.failed.json": t_fail_good, "teacher.log": t_log_good, "student.log": s_log_good},
    )
    require(
        r_p1_2a["rc"] == 75 and not r_p1_2a["executed_exists"] and not r_p1_2a["student_ckpt_exists"]
        and r_p1_2a["released_confirmed"] and r_p1_2a["lease_released"],
        f"P1-2a (duplicate student.meta.json) failed: {r_p1_2a}",
    )

    # --- [P1-2b] Partial teacher recovery with duplicate `teacher.json` lines (zero `teacher.safetensors`) -> rc=75, NO partial_checkpoint.sha256! ---
    t_json_bytes = ok_chunks["teacher.json"]
    dup_teacher_outputs = (
        f"teacher.json {len(t_json_bytes)} {_sha_bytes(t_json_bytes)}\n"
        f"teacher.json {len(t_json_bytes)} {_sha_bytes(t_json_bytes)}\n"
    )
    st_part_t = {
        "teacher_ok": True,
        "student_ok": False,
        "teacher_source": "trained",
        "budget_exhausted": True,
        "exit_code": 124,
        "artifact_entries": _mk_ae({"teacher.safetensors": ok_chunks["teacher.safetensors"], "teacher.json": t_json_bytes}),
        "roles": {
            "teacher": {
                "failed_json_present": False, "failed_json_sha256": None,
                "log_present": True, "log_bytes": len(t_log_good), "log_sha256": _sha_bytes(t_log_good),
            },
        },
    }
    r_p1_2b = run_r5_colab_case(
        "partial_teacher_duplicate_json",
        status_obj=st_part_t,
        remote_chunks={"teacher.json": t_json_bytes},
        outputs_txt=dup_teacher_outputs,
        remote_diags={"teacher.log": t_log_good},
    )
    require(
        r_p1_2b["rc"] == 75 and not r_p1_2b["executed_exists"] and not r_p1_2b["partial_ckpt_exists"]
        and r_p1_2b["released_confirmed"] and r_p1_2b["lease_released"],
        f"P1-2b (duplicate teacher.json) failed: {r_p1_2b}",
    )

    # --- [P2-1] Missing `init_weights.sha256` manifest fails closed in BOTH job_r7.py & train4_r7.py! ---
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        tdir = Path(td)
        m_src = torch.nn.Linear(3, 2)
        m_dst = torch.nn.Linear(3, 2)
        fb_w = tdir / "init_teacher.safetensors"
        save_model(m_src, str(fb_w))
        # No init_weights.sha256 present in tdir!
        ok_j, sha_j = jr._verify_r4_fallback_teacher(tdir)
        require(not ok_j and sha_j is None, f"job_r7._verify_r4_fallback_teacher MUST fail closed when manifest missing: {(ok_j, sha_j)}")
        _expect_value_error(
            lambda: t4.load_r4_fallback_teacher(m_dst, fb_w, init_manifest_path=tdir / "init_weights.sha256"),
            "missing R4 fallback teacher manifest",
            "train4_r7 missing init_weights.sha256 fails closed",
        )

    # --- [P2-2] Short truncated/malformed `failed.json` (`<= 256 KiB`) wrapped in valid diagnostic JSON envelope! ---
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        tdir = Path(td)
        root_m = tdir / "root"
        work_m = tdir / "work"
        root_m.mkdir()
        work_m.mkdir()

        trunc_raw = b'{"role":"teacher","selection_status":"no_feasible_checkpoint","trace":[{"half_epoch":1'
        (work_m / "teacher.failed.json").write_bytes(trunc_raw)
        diag_trunc = jr._preserve_role_diagnostics(root_m, work_m, "teacher")
        require(diag_trunc["failed_json_present"] is True, "malformed failed.json should still publish bounded diagnostic envelope")
        pub_trunc = (root_m / "teacher.failed.json").read_bytes()
        require(_sha_bytes(pub_trunc) == diag_trunc["failed_json_sha256"], "malformed envelope sha256 mismatch")
        env_trunc = json.loads(pub_trunc.decode("utf-8"))
        require(
            env_trunc["status"] == "malformed_failed_json"
            and env_trunc["raw_bytes"] == len(trunc_raw)
            and '"half_epoch":1' in env_trunc["raw_preview"],
            f"unexpected malformed_failed_json envelope: {env_trunc}",
        )

        # Non-dict JSON (`[1,2,3]`) also wrapped!
        (work_m / "student.failed.json").write_bytes(b"[1, 2, 3]\n")
        diag_nondict = jr._preserve_role_diagnostics(root_m, work_m, "student")
        env_nondict = json.loads((root_m / "student.failed.json").read_text(encoding="utf-8"))
        require(
            diag_nondict["failed_json_present"] is True and env_nondict["status"] == "malformed_failed_json",
            f"non-dict failed.json not wrapped: {env_nondict}",
        )

        # Valid short dict JSON preserved byte-for-byte verbatim!
        valid_raw = b'{\n  "role": "teacher",\n  "selection_status": "no_feasible_checkpoint"\n}\n'
        (work_m / "teacher.failed.json").write_bytes(valid_raw)
        diag_valid = jr._preserve_role_diagnostics(root_m, work_m, "teacher")
        require((root_m / "teacher.failed.json").read_bytes() == valid_raw and diag_valid["failed_json_sha256"] == _sha_bytes(valid_raw),
                "valid short failed.json was not preserved verbatim")

    return {
        "p1_1a_both_ok_corrupt_log_rc_75_no_executed": True,
        "p1_1b_fallback_corrupt_log_rc_75_student_preserved": True,
        "p1_2a_fallback_dup_student_meta_rc_75_no_ckpt": True,
        "p1_2b_partial_teacher_dup_json_rc_75_no_ckpt": True,
        "p2_1_missing_init_manifest_fails_closed_both": True,
        "p2_2_short_malformed_failed_json_wrapped_valid_envelope": True,
    }


def test_11_restart_resilient_colab_runner() -> dict:
    """Offline empirical proofs for Wave 4 restart-resilient `colab_r7.sh` (`detach`, `status`, `resume`):
    1. `detach`: mocked `systemd-run` + `vintctl-rs`, verifying exact unit flags (`--user`,
       `--no-block`, `--unit=<name>`, `--collect`, `--service-type=oneshot`,
       `--property=KillMode=mixed`, `--property=TimeoutStopSec=720s`), live `colab_detached.log`, atomic `colab_detached.rc`,
       `colab_detached.json` metadata, graceful fallback without `vintctl-rs` + non-zero rc,
       `review.sha256` fail-closed mismatch, non-writable dir rejection (`rc=73`), invalid `--unit`
       rejection (`rc=73`), and pre-existing `session.id` rejection (`rc=72`).
    2. `status`: strictly read-only inspection across `missing` (`not_started`), `running` (even
       while bundle dir holds active `flock`!), `completed` (`rc=0`), and `failed` (`rc=75`),
       proving ZERO file mutations and `0` Colab calls.
    3. `resume`: mocked live session recovery (read-only poll + `[?]` endpoint SHA-256 match +
       full artifact & `partial_status.json` verification + stop & lease release, ZERO new VM
       allocation), `diag_failed != 0` -> `rc=75`, `r4_fallback` -> `rc=10`, duplicate partial
       filename -> `rc=75`, mocked expired/absent/other-endpoint session -> fail-closed exit `76`
       with ZERO new VM allocation, mismatched `review.sha256` -> fail-closed, and invalid /
       path-traversal / NUL / symlink `session.id` & malformed `endpoint.sha256` -> fail-closed
       exit `71` with ZERO Colab calls.
    """
    import fcntl  # noqa: PLC0415
    import os  # noqa: PLC0415

    def _sha_bytes(b: bytes) -> str:
        return hashlib.sha256(b).hexdigest()

    def _sha_file(p: Path) -> str:
        return _sha_bytes(p.read_bytes())

    def _build_mini_bundle(sb: Path, name: str = "r6_resilient_job") -> tuple[Path, str]:
        r7_sb = sb / "tools/gate2_lab/r7"
        r7_sb.mkdir(parents=True, exist_ok=True)
        for fn in (
            "export_r7.sh", "export_r7.py", "promote_r7.sh", "validate_meta_r7.py",
            "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
            "job_r7.py", "lease.py", "colab_r7.sh",
        ):
            shutil.copy2(R7_DIR / fn, r7_sb / fn)

        job = sb / ".broxy/gate2-round7-v2" / name
        job.mkdir(parents=True)
        for fn in (
            "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
            "job_r7.py", "lease.py", "colab_r7.sh",
        ):
            shutil.copy2(R7_DIR / fn, job / fn)
        (job / "train.jsonl").write_text('{"id":"train-0-0","text":"a","gold_spans":[]}\n', encoding="utf-8")
        (job / "val.jsonl").write_text('{"id":"val-0-0","text":"b","gold_spans":[]}\n', encoding="utf-8")
        (job / "canary_dev_r7_v2.jsonl").write_text('{"id":"c-0","text":"c","gold_spans":[]}\n', encoding="utf-8")
        (job / "dataset_registry_r7_v2.json").write_text('{"registry_version":"r7_v2_r4"}\n', encoding="utf-8")
        (job / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        (job / "uv.sha256").write_text("0" * 64 + "\n", encoding="utf-8")
        (job / "experiment.toml").write_text("epochs = 3\ngpu = \"T4\"\n", encoding="utf-8")
        (job / "experiment_r7.toml").write_text("epochs = 3\ngpu = \"T4\"\n", encoding="utf-8")
        (job / "pyproject.toml").write_text("[project]\nname='r7'\n", encoding="utf-8")
        (job / "init_teacher.safetensors").write_bytes(b"init-teacher-fp32-r6")
        (job / "init_student.safetensors").write_bytes(b"init-student-fp32-r6")
        (job / "init_weights.sha256").write_text(
            f"{_sha_file(job / 'init_teacher.safetensors')}  init_teacher.safetensors\n"
            f"{_sha_file(job / 'init_student.safetensors')}  init_student.safetensors\n",
            encoding="utf-8",
        )
        (job / "export.sha256").write_text(
            "".join(
                f"{_sha_file(r7_sb / f)}  ../../../tools/gate2_lab/r7/{f}\n"
                for f in (
                    "export_r7.sh", "export_r7.py", "promote_r7.sh", "validate_meta_r7.py",
                    "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
                )
            ),
            encoding="utf-8",
        )
        in_names = (
            "train.jsonl", "val.jsonl", "canary_dev_r7_v2.jsonl", "dataset_registry_r7_v2.json",
            "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
            "uv.lock", "uv.sha256", "experiment.toml", "experiment_r7.toml", "pyproject.toml", "init_weights.sha256",
        )
        (job / "inputs.sha256").write_text("".join(f"{_sha_file(job / f)}  {f}\n" for f in in_names), encoding="utf-8")
        (job / "review.sha256").write_text(
            "".join(
                f"{_sha_file(job / f)}  {f}\n"
                for f in ("inputs.sha256", "job_r7.py", "lease.py", "colab_r7.sh", "export.sha256")
            ),
            encoding="utf-8",
        )
        return job, _sha_file(job / "review.sha256")

    def _write_colab_and_uv_stubs(
        fake_home: Path,
        remote_dir: Path,
        calls_log: Path,
        *,
        sessions_output: str = "",
        sessions_rc: int = 0,
        poll_fail_count: int = 0,
        poll_counter_file: Path | None = None,
        check_cfg_endpoint: str | None = None,
    ) -> None:
        bin_dir = fake_home / ".local/bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        uv_stub = bin_dir / "uv"
        uv_stub.write_text(
            f"#!/usr/bin/env bash\necho \"uv $*\" >> {str(calls_log)!r}\nexit 0\n",
            encoding="utf-8",
        )
        uv_stub.chmod(0o755)

        sess_file = remote_dir / "_mock_sessions.txt"
        sess_file.write_text(sessions_output, encoding="utf-8")
        cnt_path = poll_counter_file or (remote_dir / "_poll_count.txt")
        cfg_ep_str = check_cfg_endpoint or ""

        colab_stub = bin_dir / "colab"
        colab_stub.write_text(
            f"""#!/usr/bin/env bash
set -euo pipefail
echo "colab $*" >> {str(calls_log)!r}
cfg_path=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --auth=*) shift ;;
    --config) cfg_path=$2; shift 2 ;;
    *) break ;;
  esac
done
cmd=$1; shift
case "$cmd" in
  sessions)
    cat {str(sess_file)!r}
    exit {int(sessions_rc)}
    ;;
  exec)
    if [[ "$*" == *ready.py* ]]; then echo 'kernel-ready'; fi
    exit 0
    ;;
  upload|stop)
    exit 0
    ;;
  download)
    while [[ $# -gt 0 ]]; do
      if [[ "$1" == -s ]]; then shift 2; else break; fi
    done
    rname=$1; out=$2
    if [[ -n {cfg_ep_str!r} && -n $cfg_path ]]; then
      grep -q {cfg_ep_str!r} "$cfg_path" || exit 9
    fi
    if [[ $rname == partial_status.json && {int(poll_fail_count)} -gt 0 ]]; then
      cur=0
      if [[ -f {str(cnt_path)!r} ]]; then cur=$(cat {str(cnt_path)!r}); fi
      cur=$((cur + 1))
      printf '%s\n' "$cur" > {str(cnt_path)!r}
      if ((cur <= {int(poll_fail_count)})); then
        exit 1
      fi
    fi
    if [[ -f {str(remote_dir)!r}/"$rname" ]]; then
      cp {str(remote_dir)!r}/"$rname" "$out"
      exit 0
    fi
    exit 1
    ;;
  *)
    exit 2
    ;;
esac
""",
            encoding="utf-8",
        )
        colab_stub.chmod(0o755)

    def _seed_remote_success(remote_dir: Path, *, corrupt_teacher_log: bool = False) -> dict[str, bytes]:
        ok_chunks = {
            "teacher.safetensors": b"r6-verified-teacher-fp32",
            "teacher.json": b'{"role":"teacher","ok":true}\n',
            "student.safetensors": b"r6-verified-student-fp32",
            "student.json": b'{"role":"student","ok":true}\n',
        }
        t_log = b"teacher ok log\n"
        s_log = b"student ok log\n"
        status_obj = {
            "teacher_ok": True,
            "student_ok": True,
            "teacher_source": "trained",
            "budget_exhausted": False,
            "exit_code": 0,
            "artifact_entries": [
                {
                    "name": k,
                    "size": len(v),
                    "sha256": _sha_bytes(v),
                    "chunks": (len(v) + 4194303) // 4194304,
                }
                for k, v in ok_chunks.items()
            ],
            "roles": {
                "teacher": {
                    "failed_json_present": False, "failed_json_sha256": None,
                    "log_present": True, "log_bytes": len(t_log), "log_sha256": _sha_bytes(t_log),
                },
                "student": {
                    "failed_json_present": False, "failed_json_sha256": None,
                    "log_present": True, "log_bytes": len(s_log), "log_sha256": _sha_bytes(s_log),
                },
            },
        }
        (remote_dir / "partial_status.json").write_text(json.dumps(status_obj, indent=2) + "\n", encoding="utf-8")
        (remote_dir / "outputs.txt").write_text(
            "".join(f"{k} {len(v)} {_sha_bytes(v)}\n" for k, v in ok_chunks.items()),
            encoding="utf-8",
        )
        for k, v in ok_chunks.items():
            (remote_dir / f"{k}.0").write_bytes(v)
        (remote_dir / "teacher.log").write_bytes(b"teacher XX log\n" if corrupt_teacher_log else t_log)
        (remote_dir / "student.log").write_bytes(s_log)
        return ok_chunks

    def _build_clean_path(mock_bin: Path, include_dir: Path | None = None) -> str:
        # Keep standard system dirs (/usr/bin, /bin) while hiding user's real ~/.local/bin (e.g. vintctl-rs)
        parts = [str(mock_bin)]
        if include_dir is not None:
            parts.append(str(include_dir))
        parts.extend(["/usr/bin", "/bin"])
        return ":".join(parts)

    # =========================================================================
    # A. `dry-run` subcommand-first AND legacy positional forms (0 VMs)
    # =========================================================================
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        sb = Path(td)
        job, rev_sha = _build_mini_bundle(sb, "r6_dryrun_job")
        p_d1 = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "dry-run", str(job), rev_sha],
            capture_output=True, text=True, timeout=20,
        )
        require(
            p_d1.returncode == 0 and "colab_r7_dry_run_ok" in p_d1.stdout and "colab_vms_allocated=0" in p_d1.stdout,
            f"subcommand dry-run failed: rc={p_d1.returncode} out={p_d1.stdout!r} err={p_d1.stderr!r}",
        )
        p_d2 = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), str(job), rev_sha, "dry-run"],
            capture_output=True, text=True, timeout=20,
        )
        require(
            p_d2.returncode == 0 and "colab_r7_dry_run_ok" in p_d2.stdout and "colab_vms_allocated=0" in p_d2.stdout,
            f"legacy dry-run failed: rc={p_d2.returncode} out={p_d2.stdout!r} err={p_d2.stderr!r}",
        )

    # =========================================================================
    # B. `detach` tests (mocked systemd-run + vintctl-rs, fail-closed checks)
    # =========================================================================
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        sb = Path(td)
        job, rev_sha = _build_mini_bundle(sb, "r6_detach_ok")
        fake_home = sb / "home"
        remote_dir = sb / "remote"
        remote_dir.mkdir()
        tmp_dir = sb / "tmp"
        tmp_dir.mkdir()
        calls_log = sb / "calls.log"
        mock_bin = sb / "mock_bin"
        mock_bin.mkdir()
        sd_args_file = sb / "systemd_run_args.json"
        inh_args_file = sb / "inhibit_args.json"

        _seed_remote_success(remote_dir)
        _write_colab_and_uv_stubs(fake_home, remote_dir, calls_log)

        # Mock `systemd-run`: record exact argv JSON and execute the wrapped command after `--`
        sd_stub = mock_bin / "systemd-run"
        sd_stub.write_text(
            f"""#!{sys.executable}
import json, subprocess, sys
from pathlib import Path

args = sys.argv[1:]
Path({str(sd_args_file)!r}).write_text(json.dumps(args), encoding="utf-8")
if "--" not in args:
    sys.exit(2)
sep = args.index("--")
cmd = args[sep + 1:]
proc = subprocess.run(cmd, check=False)
# systemd-run --no-block succeeds as long as unit launch succeeded
sys.exit(0)
""",
            encoding="utf-8",
        )
        sd_stub.chmod(0o755)

        # Mock `vintctl-rs`: record exact argv JSON and exec command after `--`
        inh_stub = mock_bin / "vintctl-rs"
        inh_stub.write_text(
            f"""#!{sys.executable}
import json, subprocess, sys
from pathlib import Path

args = sys.argv[1:]
Path({str(inh_args_file)!r}).write_text(json.dumps(args), encoding="utf-8")
if "--" not in args:
    sys.exit(2)
sep = args.index("--")
proc = subprocess.run(args[sep + 1:], check=False)
sys.exit(proc.returncode)
""",
            encoding="utf-8",
        )
        inh_stub.chmod(0o755)

        # Mock `systemctl` so unit-active pre-check is deterministic offline
        sc_stub = mock_bin / "systemctl"
        sc_stub.write_text("#!/usr/bin/env bash\nexit 3\n", encoding="utf-8")
        sc_stub.chmod(0o755)

        env = dict(os.environ)
        env["HOME"] = str(fake_home)
        env["TMPDIR"] = str(tmp_dir)
        env["PATH"] = _build_clean_path(mock_bin)

        # B1. Mismatched review.sha256 -> fail-closed BEFORE systemd-run or metadata creation!
        p_bad_rev = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "detach", str(job), "0" * 64, "--unit", "bad-rev-unit"],
            env=env, capture_output=True, text=True, timeout=20,
        )
        require(p_bad_rev.returncode != 0, "detach MUST fail closed on mismatched review.sha256")
        require(not sd_args_file.exists(), "systemd-run MUST NOT be invoked on review.sha256 mismatch!")
        require(not (job / "colab_detached.json").exists(), "colab_detached.json MUST NOT exist after mismatch")

        # B2. Invalid unit name -> fail-closed (rc=73), 0 systemd-run calls!
        p_bad_unit = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "detach", str(job), rev_sha, "--unit", "../evil unit"],
            env=env, capture_output=True, text=True, timeout=20,
        )
        require(p_bad_unit.returncode == 73 and not sd_args_file.exists(), f"bad unit not rejected: rc={p_bad_unit.returncode}")

        # B3. Non-writable directory -> fail-closed (rc=73), 0 systemd-run calls!
        job.chmod(0o500)
        try:
            p_ro = subprocess.run(
                ["bash", str(job / "colab_r7.sh"), "detach", str(job), rev_sha, "--unit", "ro-unit"],
                env=env, capture_output=True, text=True, timeout=20,
            )
            require(
                p_ro.returncode == 73 and "not writable" in p_ro.stderr and not sd_args_file.exists(),
                f"non-writable dir not rejected: rc={p_ro.returncode} stderr={p_ro.stderr!r}",
            )
        finally:
            job.chmod(0o700)

        # B4. Valid detach with --unit + vintctl-rs inhibit -> verifies unit flags, metadata, log, atomic rc=0!
        p_det = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "detach", str(job), rev_sha, "--unit", "ft7-r6-unit"],
            env=env, capture_output=True, text=True, timeout=45,
        )
        require(
            p_det.returncode == 0 and "colab_r7_detached unit=ft7-r6-unit.service" in p_det.stdout,
            f"detach failed: rc={p_det.returncode}\nOUT:{p_det.stdout}\nERR:{p_det.stderr}",
        )
        sd_args = json.loads(sd_args_file.read_text(encoding="utf-8"))
        for req_flag in (
            "--user", "--no-block", "--unit=ft7-r6-unit", "--collect",
            "--service-type=oneshot", "--property=KillMode=mixed", "--property=TimeoutStopSec=720s",
            f"--working-directory={job.resolve()}",
        ):
            require(req_flag in sd_args, f"missing systemd-run flag {req_flag!r} in {sd_args}")
        require("--property=KillMode=process" not in sd_args, f"KillMode=process must not be used: {sd_args}")
        inh_args = json.loads(inh_args_file.read_text(encoding="utf-8"))
        require(
            inh_args[:5] == ["inhibit", "--name", "ft7-r6-unit", "--class", "batch"]
            and "run" in inh_args and str(job.resolve()) in inh_args and rev_sha in inh_args,
            f"unexpected vintctl-rs inhibit args: {inh_args}",
        )
        meta_j = json.loads((job / "colab_detached.json").read_text(encoding="utf-8"))
        require(
            meta_j["unit"] == "ft7-r6-unit" and meta_j["unit_service"] == "ft7-r6-unit.service"
            and meta_j["review_sha256"] == rev_sha and meta_j["inhibit_bin"] == str(inh_stub)
            and meta_j["log_path"] == str(job.resolve() / "colab_detached.log")
            and meta_j["rc_path"] == str(job.resolve() / "colab_detached.rc"),
            f"unexpected colab_detached.json: {meta_j}",
        )
        require((job / "colab_detached.rc").read_text(encoding="utf-8").strip() == "0", "colab_detached.rc != 0")
        dlog = (job / "colab_detached.log").read_text(encoding="utf-8")
        require(
            "[detach] start_utc=" in dlog and re.search(r"\bpid=[0-9]+\b", dlog) is not None
            and "review.sha256: OK" in dlog and "finish_utc=" in dlog and "rc=0" in dlog,
            f"unexpected colab_detached.log:\n{dlog}",
        )
        require(not any("$" in arg for arg in sd_args), f"systemd-run argv must not contain '$' tokens: {sd_args}")
        require((job / "executed").is_file() and (job / "checkpoint.sha256").is_file(), "detached run did not complete")
        require(not list(job.glob(".colab_detached.rc.part.*")), "stray rc temp file left behind")

        # B5. Detach on already-started dir (session.id present) -> fail-closed rc=72!
        sd_args_file.unlink()
        p_dup = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "detach", str(job), rev_sha, "--unit", "dup-unit"],
            env=env, capture_output=True, text=True, timeout=20,
        )
        require(p_dup.returncode == 72 and not sd_args_file.exists(), f"duplicate detach not refused: rc={p_dup.returncode}")

    # B6. Detach WITHOUT vintctl-rs + failed child (diag_failed=1 -> rc=75 recorded atomically in colab_detached.rc!)
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        sb = Path(td)
        job, rev_sha = _build_mini_bundle(sb, "r6_detach_no_inhibit")
        fake_home = sb / "home"
        remote_dir = sb / "remote"
        remote_dir.mkdir()
        tmp_dir = sb / "tmp"
        tmp_dir.mkdir()
        calls_log = sb / "calls.log"
        mock_bin = sb / "mock_bin"
        mock_bin.mkdir()
        _seed_remote_success(remote_dir, corrupt_teacher_log=True)
        _write_colab_and_uv_stubs(fake_home, remote_dir, calls_log)

        sd_stub = mock_bin / "systemd-run"
        sd_stub.write_text(
            f"#!{sys.executable}\nimport subprocess, sys\nsep = sys.argv.index('--')\n"
            "subprocess.run(sys.argv[sep+1:], check=False)\nsys.exit(0)\n",
            encoding="utf-8",
        )
        sd_stub.chmod(0o755)
        sc_stub = mock_bin / "systemctl"
        sc_stub.write_text("#!/usr/bin/env bash\nexit 3\n", encoding="utf-8")
        sc_stub.chmod(0o755)

        env = dict(os.environ)
        env["HOME"] = str(fake_home)
        env["TMPDIR"] = str(tmp_dir)
        env["PATH"] = _build_clean_path(mock_bin)
        p_noinh = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "detach", str(job), rev_sha],
            env=env, capture_output=True, text=True, timeout=45,
        )
        require(p_noinh.returncode == 0, f"detach without vintctl-rs failed: {p_noinh.stderr}")
        meta_noinh = json.loads((job / "colab_detached.json").read_text(encoding="utf-8"))
        require(meta_noinh["inhibit_bin"] is None, f"expected inhibit_bin=None, got {meta_noinh}")
        require((job / "colab_detached.rc").read_text(encoding="utf-8").strip() == "75", "expected colab_detached.rc == 75")
        require(not (job / "executed").exists(), "executed must NOT exist on rc=75")

    # =========================================================================
    # C. `status` tests (missing, running under flock, completed rc=0, failed rc=75, strictly RO!)
    # =========================================================================
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        sb = Path(td)
        job, rev_sha = _build_mini_bundle(sb, "r6_status_job")
        mock_bin = sb / "mock_bin"
        mock_bin.mkdir()
        sc_mode_file = sb / "systemctl_out.txt"
        sc_stub = mock_bin / "systemctl"
        sc_stub.write_text(
            f"#!/usr/bin/env bash\ncat {str(sc_mode_file)!r}\nexit 0\n",
            encoding="utf-8",
        )
        sc_stub.chmod(0o755)
        env = dict(os.environ)
        env["PATH"] = _build_clean_path(mock_bin)

        def _dir_snapshot(d: Path) -> dict[str, bytes]:
            return {p.name: p.read_bytes() for p in sorted(d.iterdir()) if p.is_file() and not p.is_symlink()}

        # C1. Missing files -> state=not_started, rc=0, zero mutations!
        sc_mode_file.write_text("", encoding="utf-8")
        snap_before = _dir_snapshot(job)
        p_st_miss = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "status", str(job)],
            env=env, capture_output=True, text=True, timeout=20,
        )
        require(p_st_miss.returncode == 0, f"status(missing) failed: {p_st_miss.stderr}")
        require(
            "state=not_started" in p_st_miss.stdout and "unit=missing" in p_st_miss.stdout
            and "detached_rc=missing" in p_st_miss.stdout and "session_id=missing" in p_st_miss.stdout
            and "--- transfers.log (missing) ---" in p_st_miss.stdout
            and "--- colab_detached.log (missing) ---" in p_st_miss.stdout,
            f"unexpected status(missing) output:\n{p_st_miss.stdout}",
        )
        require(_dir_snapshot(job) == snap_before, "status(missing) mutated bundle directory!")

        # C2. Running (with active flock held on bundle dir + read-only check!)
        sid_val = str(uuid.uuid4())
        (job / "session.id").write_text(sid_val + "\n", encoding="utf-8")
        (job / "endpoint.sha256").write_text("a" * 64 + "\n", encoding="utf-8")
        (job / "transfers.log").write_text("uploaded_chunked chunks=1 size=10 name=init_teacher.safetensors\n", encoding="utf-8")
        (job / "colab_detached.log").write_text("[detach] start_utc=2026-12-25T14:50:00Z unit=u1\nstep 120 ok\n", encoding="utf-8")
        (job / "colab_detached.json").write_text(
            json.dumps({"unit": "u1", "unit_service": "u1.service", "review_sha256": rev_sha}) + "\n",
            encoding="utf-8",
        )
        sc_mode_file.write_text(
            "ActiveState=activating\nSubState=start\nResult=success\nMainPID=42424\nExecMainStatus=0\n",
            encoding="utf-8",
        )
        snap_run = _dir_snapshot(job)
        dir_fd = os.open(str(job), os.O_RDONLY)
        try:
            fcntl.flock(dir_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            p_st_run = subprocess.run(
                ["bash", str(job / "colab_r7.sh"), "status", str(job)],
                env=env, capture_output=True, text=True, timeout=20,
            )
        finally:
            fcntl.flock(dir_fd, fcntl.LOCK_UN)
            os.close(dir_fd)
        require(p_st_run.returncode == 0, f"status(running) failed under active flock: {p_st_run.stderr}")
        require(
            "state=running" in p_st_run.stdout and "unit=u1.service" in p_st_run.stdout
            and "unit_active_state=activating" in p_st_run.stdout and "unit_main_pid=42424" in p_st_run.stdout
            and "detached_rc=missing" in p_st_run.stdout and f"session_id={sid_val}" in p_st_run.stdout
            and f"session_name=broxy-{uuid.UUID(sid_val).hex}" in p_st_run.stdout
            and "uploaded_chunked chunks=1" in p_st_run.stdout and "step 120 ok" in p_st_run.stdout,
            f"unexpected status(running) output:\n{p_st_run.stdout}",
        )
        require(_dir_snapshot(job) == snap_run, "status(running) mutated bundle directory!")

        # C3. Completed rc=0 (also tested on 0500 read-only dir!)
        (job / "colab_detached.rc").write_text("0\n", encoding="utf-8")
        (job / "executed").write_text("confirmed\n", encoding="utf-8")
        sc_mode_file.write_text(
            "ActiveState=inactive\nSubState=dead\nResult=success\nMainPID=0\nExecMainStatus=0\n",
            encoding="utf-8",
        )
        snap_ok = _dir_snapshot(job)
        job.chmod(0o500)
        try:
            p_st_ok = subprocess.run(
                ["bash", str(job / "colab_r7.sh"), "status", str(job)],
                env=env, capture_output=True, text=True, timeout=20,
            )
        finally:
            job.chmod(0o700)
        require(p_st_ok.returncode == 0, f"status(completed) failed on RO dir: {p_st_ok.stderr}")
        require(
            "state=completed" in p_st_ok.stdout and "detached_rc=0" in p_st_ok.stdout and "executed=present" in p_st_ok.stdout,
            f"unexpected status(completed) output:\n{p_st_ok.stdout}",
        )
        require(_dir_snapshot(job) == snap_ok, "status(completed) mutated bundle directory!")

        # C4. Failed rc=75
        (job / "colab_detached.rc").write_text("75\n", encoding="utf-8")
        (job / "executed").unlink()
        sc_mode_file.write_text(
            "ActiveState=failed\nSubState=failed\nResult=exit-code\nMainPID=0\nExecMainStatus=75\n",
            encoding="utf-8",
        )
        snap_fail = _dir_snapshot(job)
        p_st_fail = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "status", str(job)],
            env=env, capture_output=True, text=True, timeout=20,
        )
        require(p_st_fail.returncode == 0, f"status(failed) failed: {p_st_fail.stderr}")
        require(
            "state=failed" in p_st_fail.stdout and "detached_rc=75" in p_st_fail.stdout and "executed=missing" in p_st_fail.stdout,
            f"unexpected status(failed) output:\n{p_st_fail.stdout}",
        )
        require(_dir_snapshot(job) == snap_fail, "status(failed) mutated bundle directory!")

    # =========================================================================
    # D. `resume` tests (live recovery + poll, diag_failed, r4_fallback, dup,
    #    expired -> exit 76, bad review_sha256, traversal/malformed session.id -> 71)
    # =========================================================================
    def _run_resume_case(
        case_name: str,
        *,
        sessions_output: str,
        remote_setup_fn=None,
        sid_bytes: bytes | None = None,
        sid_symlink: bool = False,
        ep_bytes: bytes | None = None,
        override_rev_sha: str | None = None,
        poll_fail_count: int = 0,
        check_cfg_endpoint: str | None = None,
    ) -> dict:
        with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
            sb = Path(td)
            job, rev_sha = _build_mini_bundle(sb, f"r6_resume_{case_name}")
            fake_home = sb / "home"
            remote_dir = sb / "remote"
            remote_dir.mkdir()
            tmp_dir = sb / "tmp"
            tmp_dir.mkdir()
            calls_log = sb / "calls.log"
            poll_cnt = remote_dir / "_poll_count.txt"

            live_ep = "m-s-live-t4-endpoint-001"
            live_ep_sha = _sha_bytes(live_ep.encode("utf-8"))
            default_sid = str(uuid.uuid4())

            if sid_symlink:
                (job / "session.id").symlink_to("/etc/hostname")
            elif sid_bytes is not None:
                (job / "session.id").write_bytes(sid_bytes)
            else:
                (job / "session.id").write_text(default_sid + "\n", encoding="utf-8")

            if ep_bytes is not None:
                if ep_bytes != b"<OMIT>":
                    (job / "endpoint.sha256").write_bytes(ep_bytes)
            else:
                (job / "endpoint.sha256").write_text(live_ep_sha + "\n", encoding="utf-8")

            if remote_setup_fn is not None:
                remote_setup_fn(remote_dir)

            _write_colab_and_uv_stubs(
                fake_home, remote_dir, calls_log,
                sessions_output=sessions_output,
                poll_fail_count=poll_fail_count,
                poll_counter_file=poll_cnt,
                check_cfg_endpoint=check_cfg_endpoint,
            )

            env = dict(os.environ)
            env["HOME"] = str(fake_home)
            env["TMPDIR"] = str(tmp_dir)
            env["COLAB_RESUME_POLL_SECS"] = "0"
            env["COLAB_RESUME_MAX_WAIT_SECS"] = "30"
            p = subprocess.run(
                ["bash", str(job / "colab_r7.sh"), "resume", str(job), override_rev_sha or rev_sha],
                env=env, capture_output=True, text=True, timeout=45,
            )
            calls = calls_log.read_text(encoding="utf-8").splitlines() if calls_log.is_file() else []
            ck_ok = False
            if (job / "checkpoint.sha256").is_file():
                ck_ok = subprocess.run(
                    ["sha256sum", "--strict", "--quiet", "-c", "checkpoint.sha256"],
                    cwd=str(job), capture_output=True,
                ).returncode == 0
            po = job / "partial_outputs"
            stud_ck_ok = False
            if (po / "student_checkpoint.sha256").is_file():
                stud_ck_ok = subprocess.run(
                    ["sha256sum", "--strict", "--quiet", "-c", "student_checkpoint.sha256"],
                    cwd=str(po), capture_output=True,
                ).returncode == 0
            stray_cfg = list(tmp_dir.glob("colab-r7-*"))
            return {
                "case": case_name,
                "rc": p.returncode,
                "stderr": p.stderr,
                "calls": calls,
                "polls": int(poll_cnt.read_text().strip()) if poll_cnt.is_file() else 0,
                "executed": (job / "executed").is_file(),
                "checkpoint_ok": ck_ok,
                "student_ckpt_exists": (po / "student_checkpoint.sha256").is_file(),
                "student_ckpt_ok": stud_ck_ok,
                "released": (job / "released").is_file() and (job / "released").read_text().strip() == "confirmed",
                "stray_cfg": len(stray_cfg),
                "has_new_alloc": any(" new" in c or "lease.py --auth=adc new" in c for c in calls),
                "has_exec": any(" exec " in c for c in calls),
                "has_stop": any(" stop -s " in c for c in calls),
                "has_release": any("lease.py --auth=adc release" in c for c in calls),
            }

    live_sessions_banner = (
        "[colab] A new version of Colab CLI is available: 0.8.1 (current: 0.8.0)\n"
        "[?] m-s-live-t4-endpoint-001 | Hardware: T4 | Shape: STANDARD | Variant: GPU\n"
    )

    # D1. Live session recovery with 1 poll retry + [?] orphan matching + banner tolerance -> rc=0, 0 new VMs!
    res_live = _run_resume_case(
        "live_ok",
        sessions_output=live_sessions_banner,
        remote_setup_fn=lambda r: _seed_remote_success(r, corrupt_teacher_log=False),
        poll_fail_count=1,
        check_cfg_endpoint="m-s-live-t4-endpoint-001",
    )
    require(
        res_live["rc"] == 0 and res_live["executed"] and res_live["checkpoint_ok"]
        and res_live["released"] and res_live["has_stop"] and res_live["has_release"]
        and not res_live["has_new_alloc"] and not res_live["has_exec"]
        and res_live["polls"] == 2 and res_live["stray_cfg"] == 0,
        f"D1 resume live recovery failed: {res_live}",
    )

    # D2. Live session recovery with corrupted teacher.log (`diag_failed != 0`) -> rc=75, NO executed, lease released!
    res_diag = _run_resume_case(
        "live_bad_diag",
        sessions_output=live_sessions_banner,
        remote_setup_fn=lambda r: _seed_remote_success(r, corrupt_teacher_log=True),
    )
    require(
        res_diag["rc"] == 75 and not res_diag["executed"] and res_diag["checkpoint_ok"]
        and res_diag["released"] and res_diag["has_stop"] and res_diag["has_release"]
        and not res_diag["has_new_alloc"],
        f"D2 resume diag_failed failed: {res_diag}",
    )

    # D3. Live session recovery with verified r4_fallback -> rc=10, student_checkpoint verified, NO executed!
    def _seed_r4_fb(rdir: Path, *, dup_meta: bool = False) -> None:
        sw = b"r6-resume-fallback-student-fp32"
        sm = b'{"role":"student","teacher_source":"r4_fallback"}\n'
        tf = b'{"role":"teacher","selection_status":"no_feasible_checkpoint","trace":[]}\n'
        tl = b"teacher log\n"
        sl = b"student log\n"
        st = {
            "teacher_ok": False, "student_ok": True, "teacher_source": "r4_fallback",
            "budget_exhausted": False, "exit_code": 10,
            "artifact_entries": [
                {"name": "student.safetensors", "size": len(sw), "sha256": _sha_bytes(sw), "chunks": 1},
                {"name": "student.meta.json", "size": len(sm), "sha256": _sha_bytes(sm), "chunks": 1},
            ],
            "roles": {
                "teacher": {
                    "failed_json_present": True, "failed_json_sha256": _sha_bytes(tf),
                    "log_present": True, "log_bytes": len(tl), "log_sha256": _sha_bytes(tl),
                },
                "student": {
                    "failed_json_present": False, "failed_json_sha256": None,
                    "log_present": True, "log_bytes": len(sl), "log_sha256": _sha_bytes(sl),
                },
            },
        }
        (rdir / "partial_status.json").write_text(json.dumps(st, indent=2) + "\n", encoding="utf-8")
        if dup_meta:
            (rdir / "outputs.txt").write_text(
                f"student.meta.json {len(sm)} {_sha_bytes(sm)}\nstudent.meta.json {len(sm)} {_sha_bytes(sm)}\n",
                encoding="utf-8",
            )
            (rdir / "student.meta.json.0").write_bytes(sm)
        else:
            (rdir / "outputs.txt").write_text(
                f"student.safetensors {len(sw)} {_sha_bytes(sw)}\nstudent.meta.json {len(sm)} {_sha_bytes(sm)}\n",
                encoding="utf-8",
            )
            (rdir / "student.safetensors.0").write_bytes(sw)
            (rdir / "student.meta.json.0").write_bytes(sm)
        (rdir / "teacher.failed.json").write_bytes(tf)
        (rdir / "teacher.log").write_bytes(tl)
        (rdir / "student.log").write_bytes(sl)

    res_fb = _run_resume_case("live_r4_fb", sessions_output=live_sessions_banner, remote_setup_fn=_seed_r4_fb)
    require(
        res_fb["rc"] == 10 and not res_fb["executed"] and res_fb["student_ckpt_ok"]
        and res_fb["released"] and not res_fb["has_new_alloc"],
        f"D3 resume r4_fallback failed: {res_fb}",
    )

    # D4. Live session recovery with duplicate student.meta.json -> rc=75, NO student_checkpoint.sha256!
    res_dup = _run_resume_case(
        "live_dup_meta",
        sessions_output=live_sessions_banner,
        remote_setup_fn=lambda r: _seed_r4_fb(r, dup_meta=True),
    )
    require(
        res_dup["rc"] == 75 and not res_dup["executed"] and not res_dup["student_ckpt_exists"]
        and res_dup["released"] and not res_dup["has_new_alloc"],
        f"D4 resume duplicate filename failed: {res_dup}",
    )

    # D5. Expired/absent session -> fail-closed exit 76 with ZERO new VM allocation!
    res_exp_none = _run_resume_case(
        "expired_none",
        sessions_output="[colab] No active sessions found on server.\n",
    )
    require(
        res_exp_none["rc"] == 76 and not res_exp_none["has_new_alloc"]
        and not res_exp_none["has_exec"] and not res_exp_none["has_stop"]
        and not res_exp_none["has_release"] and len(res_exp_none["calls"]) == 1
        and " sessions" in res_exp_none["calls"][0] and res_exp_none["stray_cfg"] == 0,
        f"D5a resume expired(none) failed: {res_exp_none}",
    )

    res_exp_other = _run_resume_case(
        "expired_other_ep",
        sessions_output="[?] m-s-different-endpoint-999 | Hardware: T4 | Shape: STANDARD | Variant: GPU\n",
    )
    require(
        res_exp_other["rc"] == 76 and not res_exp_other["has_new_alloc"]
        and len(res_exp_other["calls"]) == 1 and " sessions" in res_exp_other["calls"][0],
        f"D5b resume expired(other endpoint) failed: {res_exp_other}",
    )

    # D6. Mismatched review.sha256 -> fail-closed with ZERO Colab calls!
    res_bad_rev = _run_resume_case(
        "bad_review_sha",
        sessions_output=live_sessions_banner,
        override_rev_sha="f" * 64,
    )
    require(
        res_bad_rev["rc"] != 0 and len(res_bad_rev["calls"]) == 0,
        f"D6 resume mismatched review.sha256 must make 0 colab calls: {res_bad_rev}",
    )

    # D7. Invalid / path-traversal / multi-line / NUL / symlink session.id & bad endpoint.sha256 -> rc=71, 0 calls!
    bad_id_cases = [
        ("traversal_sid", b"../etc/passwd\n", None, False),
        ("multiline_sid", f"{uuid.uuid4()}\n../evil\n".encode("utf-8"), None, False),
        ("nul_sid", f"{uuid.uuid4()}\x00../evil\n".encode("utf-8"), None, False),
        ("symlink_sid", None, None, True),
        ("missing_ep", None, b"<OMIT>", False),
        ("malformed_ep", None, b"not-a-64-hex-sha\n", False),
    ]
    for cname, sbytes, ebytes, ssym in bad_id_cases:
        res_bad_id = _run_resume_case(
            cname,
            sessions_output=live_sessions_banner,
            sid_bytes=sbytes,
            sid_symlink=ssym,
            ep_bytes=ebytes,
        )
        require(
            res_bad_id["rc"] == 71 and len(res_bad_id["calls"]) == 0,
            f"D7 {cname} must fail closed rc=71 with 0 calls, got: {res_bad_id}",
        )

    return {
        "dry_run_subcommand_and_legacy_0_vms": True,
        "detach_unit_args_inhibit_log_rc_json_verified": True,
        "detach_fail_closed_mismatch_ro_bad_unit_dup": True,
        "detach_without_inhibit_propagates_rc_75": True,
        "status_missing_running_flock_completed_failed_ro_verified": True,
        "resume_live_poll_orphan_ep_verified_0_new_vms": True,
        "resume_diag_failed_r4_fallback_dup_enforced": True,
        "resume_expired_exit_76_0_new_vms": True,
        "resume_mismatched_review_and_traversal_sid_fail_closed": True,
    }


def test_12_astra_r6_audit_fixes() -> dict:
    """Offline empirical regression suite closing ALL 6 Astra 6.3 High findings on `ft7_v2_r6` (4 P1 + 2 P2):
    - [P1 #1] SIGTERM to `_detached-exec` forwards SIGTERM to child, waits for child cleanup
      (session stop + lease release + flock unlock) BEFORE publishing non-zero `colab_detached.rc`,
      `status` reports `state=failed` (NEVER `completed`/`rc=0`), and `detach` uses `KillMode=mixed`
      + `TimeoutStopSec=180s`.
    - [P1 #2] Concurrent and delayed double-launch `detach` calls fail closed atomically via
      `colab_detached.json` single-owner hardlink claim (`rc=72`/`74`), NEVER overwriting the
      winner's metadata or launching a second unit, and a rogue `_detached-exec` with wrong
      `launch_id` refuses to touch `colab_detached.rc` (`rc=74`).
    - [P1 #3] Pre-existing `$TMPDIR/upload.chunk/` directory does NOT abort `cleanup()` before
      session stop & lease release, unrelated `$TMPDIR/output.chunk` & scratch files are preserved
      untouched, and private per-invocation `SCRATCH_DIR` is removed cleanly after lease release.
    - [P1 #4] Failed diagnostic destination `mv` (both pre-existing directory `partial_outputs/teacher.log/`
      and read-only `0500` `partial_outputs/`) fails closed with `rc=75`, does NOT log `diag verified`,
      and does NOT write `executed`.
    - [P2 #1] Zero-byte model artifacts (`e3b0c442...`) and zero-byte diagnostics fail closed (`rc=75`,
      NO `executed`); `student`-only runs with `teacher_source="none"` are NOT misclassified as
      `r4_fallback` `rc=10` (fail closed with `rc=75`/`1`, NO `student_checkpoint.sha256`).
    - [P2 #2] Strict raw-byte validation rejects `<uuid>\\n\\n`, `<uuid>\\r\\n`, leading/trailing
      spaces, and `<ep_sha>\\n\\n`/`\\r\\n` with `rc=71` and ZERO Colab calls (never leaking to
      `sessions` -> `rc=76`), while accepting both `<uuid>` and `<uuid>\\n`.
    """
    import fcntl  # noqa: PLC0415
    import os  # noqa: PLC0415
    import signal  # noqa: PLC0415

    def _sha_bytes(b: bytes) -> str:
        return hashlib.sha256(b).hexdigest()

    def _sha_file(p: Path) -> str:
        return _sha_bytes(p.read_bytes())

    def _build_bundle(sb: Path, name: str) -> tuple[Path, str]:
        r7_sb = sb / "tools/gate2_lab/r7"
        r7_sb.mkdir(parents=True, exist_ok=True)
        for fn in (
            "export_r7.sh", "export_r7.py", "promote_r7.sh", "validate_meta_r7.py",
            "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
            "job_r7.py", "lease.py", "colab_r7.sh",
        ):
            shutil.copy2(R7_DIR / fn, r7_sb / fn)
        job = sb / ".broxy/gate2-round7-v2" / name
        job.mkdir(parents=True)
        for fn in (
            "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
            "job_r7.py", "lease.py", "colab_r7.sh",
        ):
            shutil.copy2(R7_DIR / fn, job / fn)
        (job / "train.jsonl").write_text('{"id":"train-0-0","text":"a","gold_spans":[]}\n', encoding="utf-8")
        (job / "val.jsonl").write_text('{"id":"val-0-0","text":"b","gold_spans":[]}\n', encoding="utf-8")
        (job / "canary_dev_r7_v2.jsonl").write_text('{"id":"c-0","text":"c","gold_spans":[]}\n', encoding="utf-8")
        (job / "dataset_registry_r7_v2.json").write_text('{"registry_version":"r7_v2_r4"}\n', encoding="utf-8")
        (job / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        (job / "uv.sha256").write_text("0" * 64 + "\n", encoding="utf-8")
        (job / "experiment.toml").write_text('epochs = 3\ngpu = "T4"\n', encoding="utf-8")
        (job / "experiment_r7.toml").write_text('epochs = 3\ngpu = "T4"\n', encoding="utf-8")
        (job / "pyproject.toml").write_text("[project]\nname='r7'\n", encoding="utf-8")
        (job / "init_teacher.safetensors").write_bytes(b"init-teacher-fp32-r6r2")
        (job / "init_student.safetensors").write_bytes(b"init-student-fp32-r6r2")
        (job / "init_weights.sha256").write_text(
            f"{_sha_file(job / 'init_teacher.safetensors')}  init_teacher.safetensors\n"
            f"{_sha_file(job / 'init_student.safetensors')}  init_student.safetensors\n",
            encoding="utf-8",
        )
        (job / "export.sha256").write_text(
            "".join(
                f"{_sha_file(r7_sb / f)}  ../../../tools/gate2_lab/r7/{f}\n"
                for f in (
                    "export_r7.sh", "export_r7.py", "promote_r7.sh", "validate_meta_r7.py",
                    "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
                )
            ),
            encoding="utf-8",
        )
        in_names = (
            "train.jsonl", "val.jsonl", "canary_dev_r7_v2.jsonl", "dataset_registry_r7_v2.json",
            "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
            "uv.lock", "uv.sha256", "experiment.toml", "experiment_r7.toml", "pyproject.toml", "init_weights.sha256",
        )
        (job / "inputs.sha256").write_text("".join(f"{_sha_file(job / f)}  {f}\n" for f in in_names), encoding="utf-8")
        (job / "review.sha256").write_text(
            "".join(
                f"{_sha_file(job / f)}  {f}\n"
                for f in ("inputs.sha256", "job_r7.py", "lease.py", "colab_r7.sh", "export.sha256")
            ),
            encoding="utf-8",
        )
        return job, _sha_file(job / "review.sha256")

    def _clean_path(mock_bin: Path) -> str:
        return f"{mock_bin}:/usr/bin:/bin"

    # =========================================================================
    # [P1 #1] SIGTERM to `_detached-exec` -> forwards SIGTERM, waits for child
    # cleanup & lease release, writes non-zero rc, status=failed (NEVER 0!)
    # =========================================================================
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        sb = Path(td)
        job, rev_sha = _build_bundle(sb, "p1_1_sigterm")
        fake_home = sb / "home"
        bin_dir = fake_home / ".local/bin"
        bin_dir.mkdir(parents=True)
        tmp_dir = sb / "tmp"
        tmp_dir.mkdir()
        mock_bin = sb / "mock_bin"
        mock_bin.mkdir()
        calls_log = sb / "calls.log"
        running_marker = sb / "child_exec_started"
        wrapper_pid_file = sb / "wrapper.pid"

        # Slow `lease.py release` (0.4s) to prove wrapper waits for child cleanup before writing .rc!
        uv_stub = bin_dir / "uv"
        uv_stub.write_text(
            f"""#!/usr/bin/env bash
echo "uv $*" >> {str(calls_log)!r}
if [[ "$*" == *" release"* ]]; then
  sleep 0.4
  echo "release_finished" >> {str(calls_log)!r}
fi
exit 0
""",
            encoding="utf-8",
        )
        uv_stub.chmod(0o755)

        colab_stub = bin_dir / "colab"
        colab_stub.write_text(
            f"""#!/usr/bin/env bash
set -euo pipefail
echo "colab $*" >> {str(calls_log)!r}
while [[ $# -gt 0 ]]; do case "$1" in --auth=*) shift;; --config) shift 2;; *) break;; esac; done
cmd=$1; shift
case "$cmd" in
  exec)
    if [[ "$*" == *ready.py* ]]; then echo 'kernel-ready'; exit 0; fi
    touch {str(running_marker)!r}
    sleep 30
    exit 0
    ;;
  upload|stop) exit 0 ;;
  download) exit 1 ;;
  *) exit 2 ;;
esac
""",
            encoding="utf-8",
        )
        colab_stub.chmod(0o755)

        # Mock `systemd-run`: spawn `_detached-exec` asynchronously in background, record its PID
        sd_stub = mock_bin / "systemd-run"
        sd_stub.write_text(
            f"""#!{sys.executable}
import subprocess, sys
from pathlib import Path
sep = sys.argv.index("--")
proc = subprocess.Popen(
    sys.argv[sep + 1:],
    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    start_new_session=True,
)
Path({str(wrapper_pid_file)!r}).write_text(str(proc.pid), encoding="utf-8")
sys.exit(0)
""",
            encoding="utf-8",
        )
        sd_stub.chmod(0o755)
        sc_stub = mock_bin / "systemctl"
        sc_stub.write_text("#!/usr/bin/env bash\nexit 3\n", encoding="utf-8")
        sc_stub.chmod(0o755)

        env = dict(os.environ)
        env["HOME"] = str(fake_home)
        env["TMPDIR"] = str(tmp_dir)
        env["PATH"] = _clean_path(mock_bin)

        p_det = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "detach", str(job), rev_sha, "--unit", "sigterm-unit"],
            env=env, capture_output=True, text=True, timeout=20,
        )
        require(p_det.returncode == 0, f"P1-1 detach failed: {p_det.stderr}")

        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and not running_marker.is_file():
            time.sleep(0.05)
        require(running_marker.is_file(), "P1-1 child never reached exec stage")
        wrapper_pid = int(wrapper_pid_file.read_text(encoding="utf-8").strip())
        require(not (job / "colab_detached.rc").exists(), "colab_detached.rc must not exist while running")

        # Send SIGTERM to `_detached-exec`!
        os.kill(wrapper_pid, signal.SIGTERM)
        # Immediately after SIGTERM, child is still in its 0.4s release sleep -> .rc must NOT appear prematurely!
        time.sleep(0.1)
        rc_early = (job / "colab_detached.rc").exists()
        require(not rc_early, "P1-1 wrapper published colab_detached.rc BEFORE child cleanup finished!")

        # Wait for wrapper to finish cleanly after child cleanup completes
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                os.kill(wrapper_pid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                break
        require((job / "colab_detached.rc").is_file(), "P1-1 colab_detached.rc missing after wrapper exited")
        rc_val = int((job / "colab_detached.rc").read_text(encoding="utf-8").strip())
        require(rc_val != 0, f"P1-1 SIGTERM wrapper MUST NEVER publish rc=0, got {rc_val}")
        require((job / "released").is_file() and (job / "released").read_text().strip() == "confirmed",
                "P1-1 child lease release did not complete on SIGTERM")
        calls_p1 = calls_log.read_text(encoding="utf-8")
        require(" stop -s " in calls_p1 and "release_finished" in calls_p1, f"P1-1 missing stop/release: {calls_p1}")

        # Verify bundle flock is free right after wrapper exits!
        fd_chk = os.open(str(job), os.O_RDONLY)
        try:
            fcntl.flock(fd_chk, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd_chk, fcntl.LOCK_UN)
        finally:
            os.close(fd_chk)

        # Verify `status` reports `state=failed` (NEVER `completed`!)
        p_st = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "status", str(job)],
            env=env, capture_output=True, text=True, timeout=15,
        )
        require(
            p_st.returncode == 0 and "state=failed" in p_st.stdout and f"detached_rc={rc_val}" in p_st.stdout,
            f"P1-1 status after SIGTERM wrong:\n{p_st.stdout}",
        )

    # =========================================================================
    # [P1 #2] Double-launch race in `detach` (delayed startup + simultaneous race + rogue launch_id)
    # =========================================================================
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        sb = Path(td)
        job, rev_sha = _build_bundle(sb, "p1_2_delayed_race")
        fake_home = sb / "home"
        bin_dir = fake_home / ".local/bin"
        bin_dir.mkdir(parents=True)
        remote = sb / "remote"
        remote.mkdir()
        tmp_dir = sb / "tmp"
        tmp_dir.mkdir()
        mock_bin = sb / "mock_bin"
        mock_bin.mkdir()
        sd_count_file = sb / "sd_invocations.log"

        ok_chunks = {
            "teacher.safetensors": b"p12-teacher-fp32",
            "teacher.json": b'{"role":"teacher","ok":true}\n',
            "student.safetensors": b"p12-student-fp32",
            "student.json": b'{"role":"student","ok":true}\n',
        }
        (remote / "partial_status.json").write_text(json.dumps({
            "teacher_ok": True, "student_ok": True, "teacher_source": "trained",
            "budget_exhausted": False, "exit_code": 0,
            "artifact_entries": [
                {"name": k, "size": len(v), "sha256": _sha_bytes(v), "chunks": 1}
                for k, v in ok_chunks.items()
            ],
            "roles": {},
        }) + "\n", encoding="utf-8")
        (remote / "outputs.txt").write_text(
            "".join(f"{k} {len(v)} {_sha_bytes(v)}\n" for k, v in ok_chunks.items()), encoding="utf-8",
        )
        for k, v in ok_chunks.items():
            (remote / f"{k}.0").write_bytes(v)

        (bin_dir / "uv").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        (bin_dir / "uv").chmod(0o755)
        (bin_dir / "colab").write_text(
            f"""#!/usr/bin/env bash
set -euo pipefail
while [[ $# -gt 0 ]]; do case "$1" in --auth=*) shift;; --config) shift 2;; *) break;; esac; done
cmd=$1; shift
case "$cmd" in
  exec) if [[ "$*" == *ready.py* ]]; then echo 'kernel-ready'; fi; exit 0 ;;
  upload|stop) exit 0 ;;
  download) while [[ $# -gt 0 ]]; do if [[ $1 == -s ]]; then shift 2; else break; fi; done; cp {str(remote)!r}/"$1" "$2" ;;
esac
""",
            encoding="utf-8",
        )
        (bin_dir / "colab").chmod(0o755)

        # Delayed systemd-run: waits on deterministic barrier file BEFORE starting _detached-exec!
        barrier_file = sb / "start_winner.go"
        sd_stub = mock_bin / "systemd-run"
        sd_stub.write_text(
            f"""#!{sys.executable}
import subprocess, sys
from pathlib import Path
with Path({str(sd_count_file)!r}).open("a", encoding="utf-8") as f:
    f.write(" ".join(sys.argv[1:]) + "\\n")
sep = sys.argv.index("--")
cmd = sys.argv[sep + 1:]
subprocess.Popen(
    [
        sys.executable, "-c",
        "import pathlib, subprocess, sys, time; "
        "b = pathlib.Path(sys.argv[1]); "
        "t0 = time.monotonic(); "
        "exec('while not b.exists() and time.monotonic() - t0 < 10: time.sleep(0.02)'); "
        "sys.exit(subprocess.call(sys.argv[2:]))",
        {str(barrier_file)!r}, *cmd,
    ],
    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    start_new_session=True,
)
sys.exit(0)
""",
            encoding="utf-8",
        )
        sd_stub.chmod(0o755)
        sc_stub = mock_bin / "systemctl"
        sc_stub.write_text("#!/usr/bin/env bash\nexit 3\n", encoding="utf-8")
        sc_stub.chmod(0o755)

        env = dict(os.environ)
        env["HOME"] = str(fake_home)
        env["TMPDIR"] = str(tmp_dir)
        env["PATH"] = _clean_path(mock_bin)

        # Launch #1 returns immediately (child waits on barrier before starting!)
        p1 = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "detach", str(job), rev_sha, "--unit", "winner-unit"],
            env=env, capture_output=True, text=True, timeout=20,
        )
        require(p1.returncode == 0, f"P1-2 first detach failed: {p1.stderr}")
        meta1 = json.loads((job / "colab_detached.json").read_text(encoding="utf-8"))
        require(meta1["unit"] == "winner-unit" and meta1.get("launch_id"), f"bad meta1: {meta1}")

        # Launch #2 arrives BEFORE child #1 starts or creates session.id!
        p2 = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "detach", str(job), rev_sha, "--unit", "loser-unit"],
            env=env, capture_output=True, text=True, timeout=20,
        )
        require(p2.returncode == 72, f"P1-2 second detach MUST fail closed rc=72, got {p2.returncode} stderr={p2.stderr}")
        meta_after = json.loads((job / "colab_detached.json").read_text(encoding="utf-8"))
        require(meta_after == meta1, "P1-2 second detach mutated winner's colab_detached.json!")
        require(len(sd_count_file.read_text(encoding="utf-8").splitlines()) == 1,
                "P1-2 systemd-run MUST only be called once!")

        # Rogue `_detached-exec` with wrong launch_id MUST fail closed (rc=74) and not write .rc!
        p_rogue = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "_detached-exec", str(job), rev_sha, "loser-unit", "none", str(uuid.uuid4())],
            env=env, capture_output=True, text=True, timeout=15,
        )
        require(p_rogue.returncode == 74 and not (job / "colab_detached.rc").exists(),
                f"P1-2 rogue _detached-exec was not rejected: rc={p_rogue.returncode}")

        # Release barrier and wait for real winner to finish cleanly!
        barrier_file.write_text("go\n", encoding="utf-8")
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline and not (job / "colab_detached.rc").is_file():
            time.sleep(0.05)
        require((job / "colab_detached.rc").read_text(encoding="utf-8").strip() == "0" and (job / "executed").is_file(),
                "P1-2 winner did not complete cleanly")

        # Rogue `_detached-exec` after winner finishes STILL fails rc=74 and does NOT clobber rc=0!
        p_rogue2 = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "_detached-exec", str(job), rev_sha, "winner-unit", "none", str(uuid.uuid4())],
            env=env, capture_output=True, text=True, timeout=15,
        )
        require(
            p_rogue2.returncode == 74 and (job / "colab_detached.rc").read_text(encoding="utf-8").strip() == "0",
            f"P1-2 post-finish rogue _detached-exec clobbered rc: {p_rogue2.returncode}",
        )

    # P1 #2b: Simultaneous parallel race (two `detach` calls launched concurrently via Popen)
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        sb = Path(td)
        job, rev_sha = _build_bundle(sb, "p1_2_parallel_race")
        tmp_dir = sb / "tmp"
        tmp_dir.mkdir()
        mock_bin = sb / "mock_bin"
        mock_bin.mkdir()
        sd_log = sb / "sd_race.log"
        sd_stub = mock_bin / "systemd-run"
        sd_stub.write_text(
            f"#!/usr/bin/env bash\necho \"$*\" >> {str(sd_log)!r}\nexit 0\n", encoding="utf-8",
        )
        sd_stub.chmod(0o755)
        sc_stub = mock_bin / "systemctl"
        sc_stub.write_text("#!/usr/bin/env bash\nexit 3\n", encoding="utf-8")
        sc_stub.chmod(0o755)
        env = dict(os.environ)
        env["HOME"] = str(sb / "home")
        env["TMPDIR"] = str(tmp_dir)
        env["PATH"] = _clean_path(mock_bin)
        pa = subprocess.Popen(
            ["bash", str(job / "colab_r7.sh"), "detach", str(job), rev_sha, "--unit", "race-a"],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        pb = subprocess.Popen(
            ["bash", str(job / "colab_r7.sh"), "detach", str(job), rev_sha, "--unit", "race-b"],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        _, err_a = pa.communicate(timeout=20)
        _, err_b = pb.communicate(timeout=20)
        rcs = sorted([pa.returncode, pb.returncode])
        require(rcs[0] == 0 and rcs[1] in (72, 74), f"P1-2b parallel race expected [0, 72|74], got {rcs} ({err_a!r}, {err_b!r})")
        sd_lines = sd_log.read_text(encoding="utf-8").splitlines()
        require(len(sd_lines) == 1, f"P1-2b parallel race called systemd-run {len(sd_lines)} times!")
        winner_meta = json.loads((job / "colab_detached.json").read_text(encoding="utf-8"))
        require(f"--unit={winner_meta['unit']}" in sd_lines[0], "P1-2b colab_detached.json unit != launched unit")

    # =========================================================================
    # [P1 #3] Pre-existing `$TMPDIR/upload.chunk/` directory & unrelated scratch files
    # =========================================================================
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        sb = Path(td)
        job, rev_sha = _build_bundle(sb, "p1_3_cleanup_resilience")
        fake_home = sb / "home"
        bin_dir = fake_home / ".local/bin"
        bin_dir.mkdir(parents=True)
        tmp_dir = sb / "tmp"
        tmp_dir.mkdir()
        calls_log = sb / "calls.log"

        # Pre-create Astrid's exact trap: `$TMPDIR/upload.chunk` as a DIRECTORY + unrelated `$TMPDIR/output.chunk`!
        up_dir = tmp_dir / "upload.chunk"
        up_dir.mkdir()
        (up_dir / "keep.txt").write_text("must-survive\n", encoding="utf-8")
        (tmp_dir / "output.chunk").write_bytes(b"unrelated-output-scratch")
        (tmp_dir / "unrelated.txt").write_bytes(b"keep-me")

        (bin_dir / "uv").write_text(f"#!/usr/bin/env bash\necho \"uv $*\" >> {str(calls_log)!r}\nexit 0\n", encoding="utf-8")
        (bin_dir / "uv").chmod(0o755)
        (bin_dir / "colab").write_text(
            f"""#!/usr/bin/env bash
set -euo pipefail
echo "colab $*" >> {str(calls_log)!r}
while [[ $# -gt 0 ]]; do case "$1" in --auth=*) shift;; --config) shift 2;; *) break;; esac; done
cmd=$1; shift
case "$cmd" in
  exec) if [[ "$*" == *ready.py* ]]; then echo 'kernel-ready'; exit 0; fi; exit 1 ;;
  upload) exit 5 ;;
  stop) exit 0 ;;
  download) exit 1 ;;
esac
""",
            encoding="utf-8",
        )
        (bin_dir / "colab").chmod(0o755)

        env = dict(os.environ)
        env["HOME"] = str(fake_home)
        env["TMPDIR"] = str(tmp_dir)
        p_c = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "run", str(job), rev_sha],
            env=env, capture_output=True, text=True, timeout=30,
        )
        require(p_c.returncode == 5, f"P1-3 expected upload failure rc=5, got {p_c.returncode} stderr={p_c.stderr}")
        calls_c = calls_log.read_text(encoding="utf-8")
        require(" stop -s " in calls_c and "lease.py --auth=adc release" in calls_c,
                f"P1-3 cleanup aborted before stop/release: {calls_c}")
        require((job / "released").is_file() and (job / "released").read_text().strip() == "confirmed",
                "P1-3 lease release not confirmed")
        require((up_dir / "keep.txt").read_text(encoding="utf-8") == "must-survive\n",
                "P1-3 pre-existing $TMPDIR/upload.chunk directory was damaged!")
        require((tmp_dir / "output.chunk").read_bytes() == b"unrelated-output-scratch",
                "P1-3 unrelated $TMPDIR/output.chunk was deleted/clobbered!")
        require((tmp_dir / "unrelated.txt").read_bytes() == b"keep-me",
                "P1-3 unrelated $TMPDIR/unrelated.txt was damaged!")
        require(not list(tmp_dir.glob("colab-r7-*")), "P1-3 private SCRATCH_DIR leaked in $TMPDIR!")

    # =========================================================================
    # [P1 #4] Diagnostic destination `mv` failure fails closed (rc=75, NO executed)
    # =========================================================================
    def _run_case_with_remote(
        case_name: str,
        *,
        status_obj: dict,
        outputs_txt: str,
        remote_chunks: dict[str, bytes],
        remote_diags: dict[str, bytes],
        pre_hook=None,
        post_cleanup=None,
    ) -> dict:
        with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
            sb = Path(td)
            job, rev_sha = _build_bundle(sb, case_name)
            fake_home = sb / "home"
            bin_dir = fake_home / ".local/bin"
            bin_dir.mkdir(parents=True)
            remote = sb / "remote"
            remote.mkdir()
            tmp_dir = sb / "tmp"
            tmp_dir.mkdir()
            calls_log = sb / "calls.log"

            (remote / "partial_status.json").write_text(json.dumps(status_obj, indent=2) + "\n", encoding="utf-8")
            (remote / "outputs.txt").write_text(outputs_txt, encoding="utf-8")
            for k, v in remote_chunks.items():
                (remote / f"{k}.0").write_bytes(v)
            for k, v in remote_diags.items():
                (remote / k).write_bytes(v)

            (bin_dir / "uv").write_text(f"#!/usr/bin/env bash\necho \"uv $*\" >> {str(calls_log)!r}\nexit 0\n", encoding="utf-8")
            (bin_dir / "uv").chmod(0o755)
            (bin_dir / "colab").write_text(
                f"""#!/usr/bin/env bash
set -euo pipefail
echo "colab $*" >> {str(calls_log)!r}
while [[ $# -gt 0 ]]; do case "$1" in --auth=*) shift;; --config) shift 2;; *) break;; esac; done
cmd=$1; shift
case "$cmd" in
  exec) if [[ "$*" == *ready.py* ]]; then echo 'kernel-ready'; fi; exit 0 ;;
  upload|stop) exit 0 ;;
  download)
    while [[ $# -gt 0 ]]; do if [[ $1 == -s ]]; then shift 2; else break; fi; done
    if [[ -f {str(remote)!r}/"$1" ]]; then cp {str(remote)!r}/"$1" "$2"; exit 0; fi
    exit 1
    ;;
esac
""",
                encoding="utf-8",
            )
            (bin_dir / "colab").chmod(0o755)

            if pre_hook is not None:
                pre_hook(job)
            try:
                env = dict(os.environ)
                env["HOME"] = str(fake_home)
                env["TMPDIR"] = str(tmp_dir)
                p = subprocess.run(
                    ["bash", str(job / "colab_r7.sh"), "run", str(job), rev_sha],
                    env=env, capture_output=True, text=True, timeout=45,
                )
                tlog = (job / "transfers.log").read_text(encoding="utf-8") if (job / "transfers.log").is_file() else ""
                po = job / "partial_outputs"
                return {
                    "rc": p.returncode,
                    "stderr": p.stderr,
                    "executed": (job / "executed").is_file(),
                    "checkpoint": (job / "checkpoint.sha256").is_file(),
                    "student_ckpt": (po / "student_checkpoint.sha256").is_file(),
                    "released": (job / "released").is_file() and (job / "released").read_text().strip() == "confirmed",
                    "transfers_log": tlog,
                    "teacher_log_is_file": (po / "teacher.log").is_file() and not (po / "teacher.log").is_symlink(),
                }
            finally:
                if post_cleanup is not None:
                    post_cleanup(job)

    good_chunks = {
        "teacher.safetensors": b"good-teacher-fp32",
        "teacher.json": b'{"role":"teacher","ok":true}\n',
        "student.safetensors": b"good-student-fp32",
        "student.json": b'{"role":"student","ok":true}\n',
    }
    good_ae = [
        {"name": k, "size": len(v), "sha256": _sha_bytes(v), "chunks": 1}
        for k, v in good_chunks.items()
    ]
    good_outputs = "".join(f"{k} {len(v)} {_sha_bytes(v)}\n" for k, v in good_chunks.items())
    t_log_ok = b"teacher training completed ok\n"
    st_ok_with_tlog = {
        "teacher_ok": True, "student_ok": True, "teacher_source": "trained",
        "budget_exhausted": False, "exit_code": 0,
        "artifact_entries": good_ae,
        "roles": {
            "teacher": {
                "failed_json_present": False, "failed_json_sha256": None,
                "log_present": True, "log_bytes": len(t_log_ok), "log_sha256": _sha_bytes(t_log_ok),
            },
        },
    }

    # P1 #4a: `partial_outputs/teacher.log` is a pre-existing directory -> mv impossible -> rc=75, NO executed!
    r_mv_dir = _run_case_with_remote(
        "p1_4_diag_mv_dir",
        status_obj=st_ok_with_tlog,
        outputs_txt=good_outputs,
        remote_chunks=good_chunks,
        remote_diags={"teacher.log": t_log_ok},
        pre_hook=lambda j: (j / "partial_outputs/teacher.log").mkdir(parents=True),
    )
    require(
        r_mv_dir["rc"] == 75 and not r_mv_dir["executed"] and r_mv_dir["released"]
        and "diag verified name=teacher.log" not in r_mv_dir["transfers_log"]
        and not r_mv_dir["teacher_log_is_file"],
        f"P1-4a blocking dir diag mv MUST fail closed rc=75: {r_mv_dir}",
    )

    # P1 #4b: `partial_outputs/` is read-only (0500) -> mv fails -> rc=75, NO executed!
    def _mk_ro_po(j: Path) -> None:
        (j / "partial_outputs").mkdir()
        (j / "partial_outputs").chmod(0o500)

    def _restore_po(j: Path) -> None:
        if (j / "partial_outputs").exists():
            (j / "partial_outputs").chmod(0o700)

    r_mv_ro = _run_case_with_remote(
        "p1_4_diag_mv_ro",
        status_obj=st_ok_with_tlog,
        outputs_txt=good_outputs,
        remote_chunks=good_chunks,
        remote_diags={"teacher.log": t_log_ok},
        pre_hook=_mk_ro_po,
        post_cleanup=_restore_po,
    )
    require(
        r_mv_ro["rc"] == 75 and not r_mv_ro["executed"] and r_mv_ro["released"]
        and "diag verified name=teacher.log" not in r_mv_ro["transfers_log"],
        f"P1-4b read-only partial_outputs diag mv MUST fail closed rc=75: {r_mv_ro}",
    )

    # =========================================================================
    # [P2 #1] Zero-byte artifacts rejected (rc=75) & student-only teacher_source=none NOT rc=10
    # =========================================================================
    empty_sha = _sha_bytes(b"")
    zero_outputs = (
        f"teacher.safetensors 0 {empty_sha}\n"
        + "".join(
            f"{k} {len(v)} {_sha_bytes(v)}\n"
            for k, v in good_chunks.items() if k != "teacher.safetensors"
        )
    )
    r_zero_model = _run_case_with_remote(
        "p2_1_zero_model",
        status_obj={
            "teacher_ok": True, "student_ok": True, "teacher_source": "trained",
            "budget_exhausted": False, "exit_code": 0,
            "artifact_entries": [{"name": "teacher.safetensors", "size": 0, "sha256": empty_sha, "chunks": 0}] + good_ae[1:],
            "roles": {},
        },
        outputs_txt=zero_outputs,
        remote_chunks=good_chunks,
        remote_diags={},
    )
    require(
        r_zero_model["rc"] == 75 and not r_zero_model["executed"] and not r_zero_model["checkpoint"]
        and r_zero_model["released"],
        f"P2-1a 0-byte model artifact MUST fail closed rc=75: {r_zero_model}",
    )

    r_zero_diag = _run_case_with_remote(
        "p2_1_zero_diag",
        status_obj={
            "teacher_ok": True, "student_ok": True, "teacher_source": "trained",
            "budget_exhausted": False, "exit_code": 0,
            "artifact_entries": good_ae,
            "roles": {
                "teacher": {
                    "failed_json_present": False, "failed_json_sha256": None,
                    "log_present": True, "log_bytes": 0, "log_sha256": empty_sha,
                },
            },
        },
        outputs_txt=good_outputs,
        remote_chunks=good_chunks,
        remote_diags={"teacher.log": b""},
    )
    require(
        r_zero_diag["rc"] == 75 and not r_zero_diag["executed"] and not r_zero_diag["teacher_log_is_file"]
        and r_zero_diag["released"],
        f"P2-1b 0-byte diagnostic MUST fail closed rc=75: {r_zero_diag}",
    )

    stud_only_chunks = {
        "student.safetensors": b"student-weights-no-fallback",
        "student.meta.json": b'{"role":"student","teacher_source":"none"}\n',
    }
    stud_only_ae = [
        {"name": k, "size": len(v), "sha256": _sha_bytes(v), "chunks": 1}
        for k, v in stud_only_chunks.items()
    ]
    stud_only_outputs = "".join(f"{k} {len(v)} {_sha_bytes(v)}\n" for k, v in stud_only_chunks.items())
    r_src_none_10 = _run_case_with_remote(
        "p2_1_student_source_none_rc10",
        status_obj={
            "teacher_ok": False, "student_ok": True, "teacher_source": "none",
            "budget_exhausted": False, "exit_code": 10,
            "artifact_entries": stud_only_ae,
            "roles": {},
        },
        outputs_txt=stud_only_outputs,
        remote_chunks=stud_only_chunks,
        remote_diags={},
    )
    require(
        r_src_none_10["rc"] == 75 and not r_src_none_10["executed"] and not r_src_none_10["student_ckpt"]
        and r_src_none_10["released"],
        f"P2-1c student-only teacher_source=none exit_code=10 MUST NOT return 10: {r_src_none_10}",
    )

    r_src_none_0 = _run_case_with_remote(
        "p2_1_student_source_none_rc0",
        status_obj={
            "teacher_ok": False, "student_ok": True, "teacher_source": "none",
            "budget_exhausted": False, "exit_code": 0,
            "artifact_entries": stud_only_ae,
            "roles": {},
        },
        outputs_txt=stud_only_outputs,
        remote_chunks=stud_only_chunks,
        remote_diags={},
    )
    require(
        r_src_none_0["rc"] not in (0, 10) and not r_src_none_0["executed"] and not r_src_none_0["student_ckpt"]
        and r_src_none_0["released"],
        f"P2-1d student-only teacher_source=none exit_code=0 MUST fail closed: {r_src_none_0}",
    )

    # =========================================================================
    # [P2 #2] Strict trailing-newline / CR / whitespace validation on session.id & endpoint.sha256
    # =========================================================================
    live_ep = "m-s-p22-strict-endpoint"
    live_ep_sha = _sha_bytes(live_ep.encode("utf-8"))
    sample_u = str(uuid.uuid4())
    p22_bad_cases = [
        ("double_nl_sid", f"{sample_u}\n\n".encode("ascii"), f"{live_ep_sha}\n".encode("ascii")),
        ("crlf_sid", f"{sample_u}\r\n".encode("ascii"), f"{live_ep_sha}\n".encode("ascii")),
        ("lead_space_sid", f" {sample_u}\n".encode("ascii"), f"{live_ep_sha}\n".encode("ascii")),
        ("trail_space_sid", f"{sample_u} \n".encode("ascii"), f"{live_ep_sha}\n".encode("ascii")),
        ("double_nl_ep", f"{sample_u}\n".encode("ascii"), f"{live_ep_sha}\n\n".encode("ascii")),
        ("crlf_ep", f"{sample_u}\n".encode("ascii"), f"{live_ep_sha}\r\n".encode("ascii")),
    ]
    for cname, sbytes, ebytes in p22_bad_cases:
        with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
            sb = Path(td)
            job, rev_sha = _build_bundle(sb, f"p2_2_{cname}")
            fake_home = sb / "home"
            bin_dir = fake_home / ".local/bin"
            bin_dir.mkdir(parents=True)
            tmp_dir = sb / "tmp"
            tmp_dir.mkdir()
            calls_log = sb / "calls.log"
            (bin_dir / "colab").write_text(f"#!/usr/bin/env bash\necho \"colab $*\" >> {str(calls_log)!r}\nexit 0\n", encoding="utf-8")
            (bin_dir / "colab").chmod(0o755)
            (job / "session.id").write_bytes(sbytes)
            (job / "endpoint.sha256").write_bytes(ebytes)
            env = dict(os.environ)
            env["HOME"] = str(fake_home)
            env["TMPDIR"] = str(tmp_dir)
            p_bad = subprocess.run(
                ["bash", str(job / "colab_r7.sh"), "resume", str(job), rev_sha],
                env=env, capture_output=True, text=True, timeout=20,
            )
            calls_made = calls_log.read_text(encoding="utf-8").splitlines() if calls_log.is_file() else []
            require(
                p_bad.returncode == 71 and len(calls_made) == 0,
                f"P2-2 {cname} MUST fail closed rc=71 with 0 colab calls, got rc={p_bad.returncode} calls={calls_made} stderr={p_bad.stderr!r}",
            )

    # Also verify no-newline valid session.id & endpoint.sha256 passes validation cleanly (reaches sessions -> 76)
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        sb = Path(td)
        job, rev_sha = _build_bundle(sb, "p2_2_no_nl_ok")
        fake_home = sb / "home"
        bin_dir = fake_home / ".local/bin"
        bin_dir.mkdir(parents=True)
        tmp_dir = sb / "tmp"
        tmp_dir.mkdir()
        (bin_dir / "colab").write_text("#!/usr/bin/env bash\necho '[colab] No active sessions found on server.'\nexit 0\n", encoding="utf-8")
        (bin_dir / "colab").chmod(0o755)
        (job / "session.id").write_bytes(sample_u.encode("ascii"))
        (job / "endpoint.sha256").write_bytes(live_ep_sha.encode("ascii"))
        env = dict(os.environ)
        env["HOME"] = str(fake_home)
        env["TMPDIR"] = str(tmp_dir)
        p_ok = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "resume", str(job), rev_sha],
            env=env, capture_output=True, text=True, timeout=20,
        )
        require(p_ok.returncode == 76, f"P2-2 valid no-newline session.id should reach sessions -> rc=76, got {p_ok.returncode}")

    return {
        "p1_1_sigterm_forwards_waits_cleanup_nonzero_rc_failed_status": True,
        "p1_2_delayed_and_parallel_double_detach_single_owner_enforced": True,
        "p1_3_cleanup_survives_upload_chunk_dir_and_preserves_unrelated_tmp": True,
        "p1_4_failed_diag_mv_dir_and_ro_fail_closed_rc_75_no_executed": True,
        "p2_1_zero_byte_artifacts_and_student_source_none_rejected": True,
        "p2_2_double_newline_crlf_whitespace_rejected_rc_71_zero_calls": True,
    }


def test_13_r3_timeout_stop_budget_and_delayed_release() -> dict:
    """Offline empirical regression suite closing Astra 6.3 High R2 final P1 (`TimeoutStopSec` alignment):
    1. Mathematical budget invariant: `DETACH_TIMEOUT_STOP_S` (`720s`) strictly covers worst-case
       synchronous allocation (`MAX_SYNC_OP_S=380s`) + full sequential EXIT cleanup
       (`30s phase + 60s stop + 150s release = 240s`, total `620s`) with `100s` margin, and
       `detach` emits `--property=TimeoutStopSec=720s` alongside `--property=KillMode=mixed`.
    2. Process-group interruption without `vintctl-rs`: `setsid` + `kill -TERM -- "-$child_pid"`
       immediately interrupts a blocking 30s foreground `lease new` on `SIGTERM`, runs delayed
       `stop` + `lease release` to completion (`released=confirmed`), waits before publishing
       non-zero `colab_detached.rc`, unlocks `flock`, and reports `state=failed`.
    3. Scaled delayed-release test (`1/200` scale): an uninterruptible TERM-ignoring sync op
       (`0.60s`) + delayed `stop` (`0.15s`) + delayed `release` (`0.35s`, total `>= 1.10s`, exceeding
       old scaled `180s -> 0.90s`!) completes `stop`, `release` (`released=confirmed`), and non-zero
       `.rc` publication strictly before the scaled `720s -> 3.60s` stop deadline!
    """
    import fcntl  # noqa: PLC0415
    import os  # noqa: PLC0415
    import signal  # noqa: PLC0415

    def _sha_file(p: Path) -> str:
        return hashlib.sha256(p.read_bytes()).hexdigest()

    def _build_bundle(sb: Path, name: str) -> tuple[Path, str]:
        r7_sb = sb / "tools/gate2_lab/r7"
        r7_sb.mkdir(parents=True, exist_ok=True)
        for fn in (
            "export_r7.sh", "export_r7.py", "promote_r7.sh", "validate_meta_r7.py",
            "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
            "job_r7.py", "lease.py", "colab_r7.sh",
        ):
            shutil.copy2(R7_DIR / fn, r7_sb / fn)
        job = sb / ".broxy/gate2-round7-v2" / name
        job.mkdir(parents=True)
        for fn in (
            "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
            "job_r7.py", "lease.py", "colab_r7.sh",
        ):
            shutil.copy2(R7_DIR / fn, job / fn)
        (job / "train.jsonl").write_text('{"id":"t0","text":"a","gold_spans":[]}\n', encoding="utf-8")
        (job / "val.jsonl").write_text('{"id":"v0","text":"b","gold_spans":[]}\n', encoding="utf-8")
        (job / "canary_dev_r7_v2.jsonl").write_text('{"id":"c0","text":"c","gold_spans":[]}\n', encoding="utf-8")
        (job / "dataset_registry_r7_v2.json").write_text('{"registry_version":"r7_v2_r4"}\n', encoding="utf-8")
        (job / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        (job / "uv.sha256").write_text("0" * 64 + "\n", encoding="utf-8")
        (job / "experiment.toml").write_text('epochs = 3\ngpu = "T4"\n', encoding="utf-8")
        (job / "experiment_r7.toml").write_text('epochs = 3\ngpu = "T4"\n', encoding="utf-8")
        (job / "pyproject.toml").write_text("[project]\nname='r7'\n", encoding="utf-8")
        (job / "init_teacher.safetensors").write_bytes(b"init-teacher-r6r3")
        (job / "init_student.safetensors").write_bytes(b"init-student-r6r3")
        (job / "init_weights.sha256").write_text(
            f"{_sha_file(job / 'init_teacher.safetensors')}  init_teacher.safetensors\n"
            f"{_sha_file(job / 'init_student.safetensors')}  init_student.safetensors\n",
            encoding="utf-8",
        )
        (job / "export.sha256").write_text(
            "".join(
                f"{_sha_file(r7_sb / f)}  ../../../tools/gate2_lab/r7/{f}\n"
                for f in (
                    "export_r7.sh", "export_r7.py", "promote_r7.sh", "validate_meta_r7.py",
                    "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
                )
            ),
            encoding="utf-8",
        )
        in_names = (
            "train.jsonl", "val.jsonl", "canary_dev_r7_v2.jsonl", "dataset_registry_r7_v2.json",
            "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
            "uv.lock", "uv.sha256", "experiment.toml", "experiment_r7.toml", "pyproject.toml", "init_weights.sha256",
        )
        (job / "inputs.sha256").write_text("".join(f"{_sha_file(job / f)}  {f}\n" for f in in_names), encoding="utf-8")
        (job / "review.sha256").write_text(
            "".join(
                f"{_sha_file(job / f)}  {f}\n"
                for f in ("inputs.sha256", "job_r7.py", "lease.py", "colab_r7.sh", "export.sha256")
            ),
            encoding="utf-8",
        )
        return job, _sha_file(job / "review.sha256")

    # --- 1. Mathematical budget invariant (source constants + emitted systemd-run argv) ---
    colab_txt = (R7_DIR / "colab_r7.sh").read_text(encoding="utf-8")

    def _const_int(name: str) -> int:
        m = re.search(rf"^{name}=([0-9]+)\b", colab_txt, re.M)
        require(m is not None, f"missing constant {name} in colab_r7.sh")
        return int(m.group(1))

    max_sync = _const_int("MAX_SYNC_OP_S")
    c_phase = _const_int("CLEANUP_PHASE_S")
    c_stop = _const_int("CLEANUP_STOP_S")
    c_rel = _const_int("CLEANUP_RELEASE_S")
    margin = _const_int("DETACH_STOP_MARGIN_S")
    cleanup_budget = c_phase + c_stop + c_rel
    expected_timeout_stop = max_sync + cleanup_budget + margin
    require(
        max_sync == 380 and cleanup_budget == 240 and margin >= 100 and expected_timeout_stop == 720,
        f"unexpected stop budget constants: sync={max_sync} cleanup={cleanup_budget} margin={margin}",
    )
    require(
        expected_timeout_stop >= max_sync + cleanup_budget,
        f"timeout_stop ({expected_timeout_stop}) < max_sync ({max_sync}) + cleanup ({cleanup_budget})",
    )
    require(
        'lease "$MAX_SYNC_OP_S" new' in colab_txt
        and 'client "$CLEANUP_STOP_S" stop' in colab_txt
        and 'lease "$CLEANUP_RELEASE_S" release' in colab_txt,
        "colab_r7.sh timeout sites not wired to single-source constants",
    )

    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        sb = Path(td)
        job, rev_sha = _build_bundle(sb, "r3_budget_argv")
        tmp_dir = sb / "tmp"
        tmp_dir.mkdir()
        mock_bin = sb / "mock_bin"
        mock_bin.mkdir()
        sd_args_f = sb / "sd_args.json"
        sd_stub = mock_bin / "systemd-run"
        sd_stub.write_text(
            f"#!{sys.executable}\nimport json, sys\nfrom pathlib import Path\n"
            f"Path({str(sd_args_f)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\nsys.exit(0)\n",
            encoding="utf-8",
        )
        sd_stub.chmod(0o755)
        sc_stub = mock_bin / "systemctl"
        sc_stub.write_text("#!/usr/bin/env bash\nexit 3\n", encoding="utf-8")
        sc_stub.chmod(0o755)
        env = dict(os.environ)
        env["HOME"] = str(sb / "home")
        env["TMPDIR"] = str(tmp_dir)
        env["PATH"] = f"{mock_bin}:/usr/bin:/bin"
        p = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "detach", str(job), rev_sha, "--unit", "r3-budget-unit"],
            env=env, capture_output=True, text=True, timeout=20,
        )
        require(p.returncode == 0, f"detach budget test failed: {p.stderr}")
        sd_args = json.loads(sd_args_f.read_text(encoding="utf-8"))
        m_ts = next((re.fullmatch(r"--property=TimeoutStopSec=([0-9]+)s", a) for a in sd_args if a.startswith("--property=TimeoutStopSec=")), None)
        require(m_ts is not None, f"TimeoutStopSec property missing from systemd-run args: {sd_args}")
        emitted_timeout_stop = int(m_ts.group(1))
        require(
            emitted_timeout_stop == expected_timeout_stop and emitted_timeout_stop >= max_sync + cleanup_budget,
            f"emitted TimeoutStopSec={emitted_timeout_stop}s violates budget {max_sync}+{cleanup_budget}={max_sync + cleanup_budget}s",
        )

    # --- 2. PGID interruption during blocking 30s `lease new` (without vintctl-rs) + delayed stop/release ---
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        sb = Path(td)
        job, rev_sha = _build_bundle(sb, "r3_pgrp_interrupt")
        fake_home = sb / "home"
        bin_dir = fake_home / ".local/bin"
        bin_dir.mkdir(parents=True)
        tmp_dir = sb / "tmp"
        tmp_dir.mkdir()
        mock_bin = sb / "mock_bin"
        mock_bin.mkdir()
        calls_log = sb / "calls.log"
        new_started = sb / "lease_new_started"
        wrapper_pid_file = sb / "wrapper.pid"

        # Blocking 30s `lease new` (interruptible via PGID SIGTERM) + delayed 0.35s `lease release`
        (bin_dir / "uv").write_text(
            f"""#!/usr/bin/env bash
echo "uv $*" >> {str(calls_log)!r}
if [[ "$*" == *" new"* ]]; then
  touch {str(new_started)!r}
  sleep 30
  exit 0
fi
if [[ "$*" == *" release"* ]]; then
  sleep 0.35
  echo "release_done" >> {str(calls_log)!r}
fi
exit 0
""",
            encoding="utf-8",
        )
        (bin_dir / "uv").chmod(0o755)
        (bin_dir / "colab").write_text(
            f"""#!/usr/bin/env bash
echo "colab $*" >> {str(calls_log)!r}
while [[ $# -gt 0 ]]; do case "$1" in --auth=*) shift;; --config) shift 2;; *) break;; esac; done
if [[ $1 == stop ]]; then
  sleep 0.2
  echo "stop_done" >> {str(calls_log)!r}
  exit 0
fi
exit 1
""",
            encoding="utf-8",
        )
        (bin_dir / "colab").chmod(0o755)
        (mock_bin / "systemd-run").write_text(
            f"""#!{sys.executable}
import subprocess, sys
from pathlib import Path
sep = sys.argv.index("--")
proc = subprocess.Popen(
    sys.argv[sep + 1:],
    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    start_new_session=True,
)
Path({str(wrapper_pid_file)!r}).write_text(str(proc.pid), encoding="utf-8")
sys.exit(0)
""",
            encoding="utf-8",
        )
        (mock_bin / "systemd-run").chmod(0o755)
        (mock_bin / "systemctl").write_text("#!/usr/bin/env bash\nexit 3\n", encoding="utf-8")
        (mock_bin / "systemctl").chmod(0o755)

        env = dict(os.environ)
        env["HOME"] = str(fake_home)
        env["TMPDIR"] = str(tmp_dir)
        env["PATH"] = f"{mock_bin}:/usr/bin:/bin"

        p = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "detach", str(job), rev_sha, "--unit", "r3-pgrp-unit"],
            env=env, capture_output=True, text=True, timeout=20,
        )
        require(p.returncode == 0, f"R3 pgrp detach failed: {p.stderr}")
        t_wait0 = time.monotonic()
        while time.monotonic() - t_wait0 < 10.0 and not new_started.is_file():
            time.sleep(0.05)
        require(new_started.is_file(), "R3 blocking lease new never started")
        wpid = int(wrapper_pid_file.read_text(encoding="utf-8").strip())

        t_term = time.monotonic()
        os.kill(wpid, signal.SIGTERM)
        while time.monotonic() - t_term < 10.0:
            try:
                os.kill(wpid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                break
        pgrp_elapsed = time.monotonic() - t_term
        require(pgrp_elapsed < 4.0, f"PGID SIGTERM failed to interrupt 30s blocking lease new promptly: {pgrp_elapsed:.2f}s")
        rc_pgrp = int((job / "colab_detached.rc").read_text(encoding="utf-8").strip())
        require(rc_pgrp != 0, f"R3 pgrp SIGTERM rc must be non-zero, got {rc_pgrp}")
        require((job / "released").is_file() and (job / "released").read_text().strip() == "confirmed",
                "R3 pgrp release not confirmed")
        log_pgrp = calls_log.read_text(encoding="utf-8")
        require("stop_done" in log_pgrp and "release_done" in log_pgrp, f"R3 pgrp missing stop/release: {log_pgrp}")
        fd_p = os.open(str(job), os.O_RDONLY)
        try:
            fcntl.flock(fd_p, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd_p, fcntl.LOCK_UN)
        finally:
            os.close(fd_p)

    # --- 3. Scaled delayed-release completion (uninterruptible sync op + sequential stop + delayed release) ---
    # Scale factor: 1/200 (0.005s per real second):
    #   old 180s stop deadline -> 0.90s (FAILS — expires before stop+release!)
    #   new 720s stop deadline -> 3.60s (PASSES with wide headroom!)
    #   sync op (ignores SIGTERM for 0.60s) + stop (0.15s) + release (0.35s) = >= 1.10s
    with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
        sb = Path(td)
        job, rev_sha = _build_bundle(sb, "r3_scaled_delayed_release")
        fake_home = sb / "home"
        bin_dir = fake_home / ".local/bin"
        bin_dir.mkdir(parents=True)
        tmp_dir = sb / "tmp"
        tmp_dir.mkdir()
        mock_bin = sb / "mock_bin"
        mock_bin.mkdir()
        timeline_log = sb / "timeline.log"
        new_started = sb / "sync_op_started"
        wrapper_pid_file = sb / "wrapper.pid"

        # TERM-ignoring synchronous `lease new` (0.60s) + delayed `lease release` (0.35s)
        (bin_dir / "uv").write_text(
            f"""#!/usr/bin/env bash
if [[ "$*" == *" new"* ]]; then
  trap '' TERM
  touch {str(new_started)!r}
  echo "new_start" >> {str(timeline_log)!r}
  sleep 0.60
  echo "new_end" >> {str(timeline_log)!r}
  exit 0
fi
if [[ "$*" == *" release"* ]]; then
  echo "release_start" >> {str(timeline_log)!r}
  sleep 0.35
  echo "release_end" >> {str(timeline_log)!r}
fi
exit 0
""",
            encoding="utf-8",
        )
        (bin_dir / "uv").chmod(0o755)
        (bin_dir / "colab").write_text(
            f"""#!/usr/bin/env bash
while [[ $# -gt 0 ]]; do case "$1" in --auth=*) shift;; --config) shift 2;; *) break;; esac; done
if [[ $1 == stop ]]; then
  echo "stop_start" >> {str(timeline_log)!r}
  sleep 0.15
  echo "stop_end" >> {str(timeline_log)!r}
  exit 0
fi
exit 1
""",
            encoding="utf-8",
        )
        (bin_dir / "colab").chmod(0o755)
        (mock_bin / "systemd-run").write_text(
            f"""#!{sys.executable}
import subprocess, sys
from pathlib import Path
sep = sys.argv.index("--")
proc = subprocess.Popen(
    sys.argv[sep + 1:],
    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    start_new_session=True,
)
Path({str(wrapper_pid_file)!r}).write_text(str(proc.pid), encoding="utf-8")
sys.exit(0)
""",
            encoding="utf-8",
        )
        (mock_bin / "systemd-run").chmod(0o755)
        (mock_bin / "systemctl").write_text("#!/usr/bin/env bash\nexit 3\n", encoding="utf-8")
        (mock_bin / "systemctl").chmod(0o755)

        env = dict(os.environ)
        env["HOME"] = str(fake_home)
        env["TMPDIR"] = str(tmp_dir)
        env["PATH"] = f"{mock_bin}:/usr/bin:/bin"

        p = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "detach", str(job), rev_sha, "--unit", "r3-scaled-unit"],
            env=env, capture_output=True, text=True, timeout=20,
        )
        require(p.returncode == 0, f"R3 scaled detach failed: {p.stderr}")
        t0 = time.monotonic()
        while time.monotonic() - t0 < 10.0 and not new_started.is_file():
            time.sleep(0.02)
        require(new_started.is_file(), "R3 scaled sync op never started")
        wpid = int(wrapper_pid_file.read_text(encoding="utf-8").strip())

        old_scaled_deadline = 180.0 / 200.0  # 0.90s
        new_scaled_deadline = float(emitted_timeout_stop) / 200.0  # 3.60s
        t_stop = time.monotonic()
        os.kill(wpid, signal.SIGTERM)
        rc_existed_at_old_deadline = False
        while time.monotonic() - t_stop < new_scaled_deadline:
            elapsed_now = time.monotonic() - t_stop
            if elapsed_now < old_scaled_deadline and (job / "colab_detached.rc").exists():
                rc_existed_at_old_deadline = True
            try:
                os.kill(wpid, 0)
                time.sleep(0.03)
            except ProcessLookupError:
                break
        scaled_elapsed = time.monotonic() - t_stop
        require(not rc_existed_at_old_deadline, "R3 scaled test published .rc prematurely before delayed release!")
        require(
            old_scaled_deadline < scaled_elapsed < new_scaled_deadline,
            f"R3 scaled stop elapsed {scaled_elapsed:.3f}s not in ({old_scaled_deadline:.2f}s, {new_scaled_deadline:.2f}s)",
        )
        require((job / "released").is_file() and (job / "released").read_text().strip() == "confirmed",
                "R3 scaled delayed release not confirmed before stop deadline")
        rc_scaled = int((job / "colab_detached.rc").read_text(encoding="utf-8").strip())
        require(rc_scaled != 0, f"R3 scaled rc must be non-zero, got {rc_scaled}")
        events = timeline_log.read_text(encoding="utf-8").splitlines()
        require(
            events == ["new_start", "new_end", "stop_start", "stop_end", "release_start", "release_end"],
            f"R3 scaled event sequence mismatch: {events}",
        )
        p_st = subprocess.run(
            ["bash", str(job / "colab_r7.sh"), "status", str(job)],
            env=env, capture_output=True, text=True, timeout=15,
        )
        require(
            p_st.returncode == 0 and "state=failed" in p_st.stdout and f"detached_rc={rc_scaled}" in p_st.stdout,
            f"R3 scaled status wrong:\n{p_st.stdout}",
        )

    return {
        "max_sync_op_s": max_sync,
        "cleanup_budget_s": cleanup_budget,
        "emitted_timeout_stop_s": emitted_timeout_stop,
        "budget_invariant_satisfied": emitted_timeout_stop >= max_sync + cleanup_budget + 100,
        "pgrp_interrupt_elapsed_s": round(pgrp_elapsed, 3),
        "scaled_delayed_release_elapsed_s": round(scaled_elapsed, 3),
        "scaled_delayed_release_completed_before_720s_deadline": True,
    }


def test_14_astra_r7_p8e_p1_fixes() -> dict:
    """Offline empirical regression suite closing ALL 3 Astra 6.3 XHigh #3 P1 findings (Wave 5 P8-E):
    1. [P1 #1] Real `SIGKILL` (`-9`) of child `student` process (`job_r7.py` + `colab_r7.sh`):
       - `job_r7.py` normalizes negative signal return codes (`rc < 0` -> `128 + abs(rc)`, e.g.
         `-9 -> 137`, preserving `signal=9`) so `partial_status.json` always writes POSIX `0..255`.
       - `colab_r7.sh` validates POSIX `0..255` AND tolerates/normalizes legacy negative signal
         codes (`-127..-1` -> `128 + abs(rc)`) without discarding `partial_status.json`, preserving
         already-finished `teacher` artifacts + `partial_checkpoint.sha256` AND BOTH `teacher.log`
         and `student.log` while rejecting out-of-range codes (`-128`, `256`, `True`) with `rc=75`.
    2. [P1 #2] `artifact_entries` strict cross-verification (`colab_r7.sh`):
       - Tampering `artifact_entries[0]["sha256"]`, `size`, `name`, or omitting `artifact_entries`
         while keeping `outputs.txt` intact fails closed with `rc=75` and ZERO `executed` /
         `checkpoint.sha256` across full success, partial teacher, AND `r4_fallback` paths.
    3. [P1 #3] Reserved `rc=10` guard & `diag_failed` / `partial_integrity_failed` dominance:
       - `cli_rc=10` with `student_ok=false` (or missing `partial_status.json`, or missing student
         artifact) fails closed with `rc=75` (NEVER `10`!), while verified `r4_fallback` with
         `cli_rc=10` and landed student artifacts + `diag_failed=0` legitimately returns `rc=10`.
       - Corrupt or missing diagnostics (`diag_failed != 0`) ALWAYS return `rc=75` even when
         `status_rc=1` or `cli_rc=7`, never masked as ordinary training failure `rc=1`!
    """
    import os  # noqa: PLC0415
    import job_r7 as jr  # noqa: PLC0415

    def _sha_bytes(b: bytes) -> str:
        return hashlib.sha256(b).hexdigest()

    def _sha_file(p: Path) -> str:
        return _sha_bytes(p.read_bytes())

    def _mk_ae(chunks_map: dict[str, bytes]) -> list[dict]:
        return [
            {
                "name": k,
                "size": len(v),
                "sha256": _sha_bytes(v),
                "chunks": (len(v) + 4194303) // 4194304,
            }
            for k, v in chunks_map.items()
        ]

    def _build_bundle(sb: Path, name: str) -> tuple[Path, str]:
        r7_sb = sb / "tools/gate2_lab/r7"
        r7_sb.mkdir(parents=True, exist_ok=True)
        for fn in (
            "export_r7.sh", "export_r7.py", "promote_r7.sh", "validate_meta_r7.py",
            "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
            "job_r7.py", "lease.py", "colab_r7.sh",
        ):
            shutil.copy2(R7_DIR / fn, r7_sb / fn)
        job = sb / ".broxy/gate2-round7-v2" / name
        job.mkdir(parents=True)
        for fn in (
            "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
            "job_r7.py", "lease.py", "colab_r7.sh",
        ):
            shutil.copy2(R7_DIR / fn, job / fn)
        (job / "train.jsonl").write_text('{"id":"t0","text":"a","gold_spans":[]}\n', encoding="utf-8")
        (job / "val.jsonl").write_text('{"id":"v0","text":"b","gold_spans":[]}\n', encoding="utf-8")
        (job / "canary_dev_r7_v2.jsonl").write_text('{"id":"c0","text":"c","gold_spans":[]}\n', encoding="utf-8")
        (job / "dataset_registry_r7_v2.json").write_text('{"registry_version":"r7_v2_r4"}\n', encoding="utf-8")
        (job / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        (job / "uv.sha256").write_text("0" * 64 + "\n", encoding="utf-8")
        (job / "experiment.toml").write_text('epochs = 3\ngpu = "T4"\n', encoding="utf-8")
        (job / "experiment_r7.toml").write_text('epochs = 3\ngpu = "T4"\n', encoding="utf-8")
        (job / "pyproject.toml").write_text("[project]\nname='r7'\n", encoding="utf-8")
        (job / "init_teacher.safetensors").write_bytes(b"init-teacher-p8e")
        (job / "init_student.safetensors").write_bytes(b"init-student-p8e")
        (job / "init_weights.sha256").write_text(
            f"{_sha_file(job / 'init_teacher.safetensors')}  init_teacher.safetensors\n"
            f"{_sha_file(job / 'init_student.safetensors')}  init_student.safetensors\n",
            encoding="utf-8",
        )
        (job / "export.sha256").write_text(
            "".join(
                f"{_sha_file(r7_sb / f)}  ../../../tools/gate2_lab/r7/{f}\n"
                for f in (
                    "export_r7.sh", "export_r7.py", "promote_r7.sh", "validate_meta_r7.py",
                    "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
                )
            ),
            encoding="utf-8",
        )
        in_names = (
            "train.jsonl", "val.jsonl", "canary_dev_r7_v2.jsonl", "dataset_registry_r7_v2.json",
            "train_r7.py", "train4_r7.py", "canary_cb_r7.py", "viterbi_r7.py",
            "uv.lock", "uv.sha256", "experiment.toml", "experiment_r7.toml", "pyproject.toml", "init_weights.sha256",
        )
        (job / "inputs.sha256").write_text("".join(f"{_sha_file(job / f)}  {f}\n" for f in in_names), encoding="utf-8")
        (job / "review.sha256").write_text(
            "".join(
                f"{_sha_file(job / f)}  {f}\n"
                for f in ("inputs.sha256", "job_r7.py", "lease.py", "colab_r7.sh", "export.sha256")
            ),
            encoding="utf-8",
        )
        return job, _sha_file(job / "review.sha256")

    def _run_remote_case(
        case_name: str,
        *,
        status_obj: dict | None,
        outputs_txt: str | None,
        remote_chunks: dict[str, bytes],
        remote_diags: dict[str, bytes],
        colab_exec_rc: int = 0,
        exec_driver_py: str | None = None,
    ) -> dict:
        with tempfile.TemporaryDirectory(dir="/dev/shm") as td:
            sb = Path(td)
            job, rev_sha = _build_bundle(sb, case_name)
            fake_home = sb / "home"
            bin_dir = fake_home / ".local/bin"
            bin_dir.mkdir(parents=True)
            remote = sb / "remote"
            remote.mkdir()
            tmp_dir = sb / "tmp"
            tmp_dir.mkdir()
            calls_log = sb / "calls.log"

            if status_obj is not None:
                (remote / "partial_status.json").write_text(
                    json.dumps(status_obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
                )
            if outputs_txt is not None:
                (remote / "outputs.txt").write_text(outputs_txt, encoding="utf-8")
            for k, v in remote_chunks.items():
                (remote / f"{k}.0").write_bytes(v)
            for k, v in remote_diags.items():
                (remote / k).write_bytes(v)

            driver_exec_line = ""
            if exec_driver_py is not None:
                driver_path = sb / "exec_driver.py"
                driver_path.write_text(exec_driver_py.replace("__REMOTE_DIR__", str(remote)), encoding="utf-8")
                driver_exec_line = f'"{sys.executable}" -OB "{driver_path}" || true\n'

            (bin_dir / "uv").write_text(
                f"#!/usr/bin/env bash\necho \"uv $*\" >> {str(calls_log)!r}\nexit 0\n", encoding="utf-8",
            )
            (bin_dir / "uv").chmod(0o755)
            (bin_dir / "colab").write_text(
                f"""#!/usr/bin/env bash
set -euo pipefail
echo "colab $*" >> {str(calls_log)!r}
while [[ $# -gt 0 ]]; do case "$1" in --auth=*) shift;; --config) shift 2;; *) break;; esac; done
cmd=$1; shift
case "$cmd" in
  exec)
    if [[ "$*" == *ready.py* ]]; then echo 'kernel-ready'; exit 0; fi
    {driver_exec_line}exit {int(colab_exec_rc)}
    ;;
  upload|stop) exit 0 ;;
  download)
    while [[ $# -gt 0 ]]; do if [[ $1 == -s ]]; then shift 2; else break; fi; done
    if [[ -f {str(remote)!r}/"$1" ]]; then cp {str(remote)!r}/"$1" "$2"; exit 0; fi
    exit 1
    ;;
esac
""",
                encoding="utf-8",
            )
            (bin_dir / "colab").chmod(0o755)

            env = dict(os.environ)
            env["HOME"] = str(fake_home)
            env["TMPDIR"] = str(tmp_dir)
            p = subprocess.run(
                ["bash", str(job / "colab_r7.sh"), "run", str(job), rev_sha],
                env=env, capture_output=True, text=True, timeout=90,
            )

            po = job / "partial_outputs"
            full_ck_ok = (
                (job / "checkpoint.sha256").is_file()
                and subprocess.run(
                    ["sha256sum", "--strict", "--quiet", "-c", "checkpoint.sha256"],
                    cwd=str(job), capture_output=True,
                ).returncode == 0
            )
            part_ck_ok = (
                (po / "partial_checkpoint.sha256").is_file()
                and subprocess.run(
                    ["sha256sum", "--strict", "--quiet", "-c", "partial_checkpoint.sha256"],
                    cwd=str(po), capture_output=True,
                ).returncode == 0
            )
            stud_ck_ok = (
                (po / "student_checkpoint.sha256").is_file()
                and subprocess.run(
                    ["sha256sum", "--strict", "--quiet", "-c", "student_checkpoint.sha256"],
                    cwd=str(po), capture_output=True,
                ).returncode == 0
            )
            st_path = (
                job / "partial_status.json"
                if (job / "partial_status.json").is_file()
                else (po / "partial_status.json")
            )
            st_disk = None
            if st_path.is_file():
                try:
                    st_disk = json.loads(st_path.read_text(encoding="utf-8"))
                except Exception:
                    st_disk = None
            calls = calls_log.read_text(encoding="utf-8") if calls_log.is_file() else ""
            return {
                "case": case_name,
                "rc": p.returncode,
                "stderr": p.stderr,
                "executed": (job / "executed").is_file(),
                "checkpoint_exists": (job / "checkpoint.sha256").is_file(),
                "checkpoint_ok": full_ck_ok,
                "partial_ckpt_exists": (po / "partial_checkpoint.sha256").is_file(),
                "partial_ckpt_ok": part_ck_ok,
                "student_ckpt_exists": (po / "student_checkpoint.sha256").is_file(),
                "student_ckpt_ok": stud_ck_ok,
                "partial_teacher_w": (po / "teacher.safetensors").read_bytes() if (po / "teacher.safetensors").is_file() else None,
                "partial_teacher_m": (po / "teacher.json").read_bytes() if (po / "teacher.json").is_file() else None,
                "teacher_log": (po / "teacher.log").read_bytes() if (po / "teacher.log").is_file() else None,
                "student_log": (po / "student.log").read_bytes() if (po / "student.log").is_file() else None,
                "status_disk": st_disk,
                "released": (job / "released").is_file() and (job / "released").read_text().strip() == "confirmed",
                "lease_released": "lease.py --auth=adc release" in calls,
            }

    # =========================================================================
    # [P1 #1] Real SIGKILL (-9) of child student process + legacy -9 tolerance
    # =========================================================================
    require(jr._normalize_exit_code(0) == (0, None), "normalize(0) wrong")
    require(jr._normalize_exit_code(2) == (2, None), "normalize(2) wrong")
    require(jr._normalize_exit_code(-9) == (137, 9), "normalize(-9) must be (137, 9)")
    require(jr._normalize_exit_code(-15) == (143, 15), "normalize(-15) must be (143, 15)")
    require(jr._normalize_exit_code(-127) == (255, 127), "normalize(-127) must be (255, 127)")
    require(jr._normalize_exit_code(-200) == (255, 200), "normalize(-200) must clamp to 255")
    require(jr._normalize_exit_code(256) == (1, None), "normalize(256) must not wrap to 0")

    # 1b. End-to-end REAL OS SIGKILL (-9) of child student process through REAL job_r7.run_roles() + REAL colab_r7.sh!
    sigkill_driver = f"""import json, os, signal, sys
from pathlib import Path

sys.path.insert(0, {str(R7_DIR)!r})
import job_r7 as jr

remote = Path("__REMOTE_DIR__")
sim_child = remote / "_sim_sigkill_train.py"
sim_child.write_text(
    '''import json, os, signal, sys
from pathlib import Path
args = sys.argv[1:]
role = args[args.index("--fit7") + 1]
if role == "teacher":
    print("[teacher] finished cleanly before student SIGKILL", flush=True)
    Path("teacher.safetensors").write_bytes(b"real-sigkill-finished-teacher-fp32")
    Path("teacher.json").write_text(json.dumps({{"role": "teacher", "ok": True}}) + "\\\\n", encoding="utf-8")
    Path("stage.txt").write_text("trained-teacher\\\\n", encoding="utf-8")
    sys.exit(0)
print("[student] starting training step=1 before real SIGKILL OOM", flush=True)
sys.stdout.flush()
os.kill(os.getpid(), signal.SIGKILL)
''',
    encoding="utf-8",
)
st = jr.run_roles(
    [sys.executable, "-OB", str(sim_child)],
    ablation="recall-anchor",
    canary_file="canary_dev_r7_v2.jsonl",
    wall_budget=120.0,
    root=remote,
    work_dir=remote,
)
sys.exit(int(st["exit_code"]))
"""
    r_sigkill = _run_remote_case(
        "p8e_p1_1_real_sigkill_student",
        status_obj=None,
        outputs_txt=None,
        remote_chunks={},
        remote_diags={},
        colab_exec_rc=0,
        exec_driver_py=sigkill_driver,
    )
    st_sk = r_sigkill["status_disk"]
    require(
        r_sigkill["rc"] == 137
        and not r_sigkill["executed"]
        and not r_sigkill["checkpoint_exists"]
        and r_sigkill["partial_ckpt_exists"] and r_sigkill["partial_ckpt_ok"]
        and r_sigkill["partial_teacher_w"] == b"real-sigkill-finished-teacher-fp32"
        and r_sigkill["partial_teacher_m"] is not None
        and r_sigkill["teacher_log"] is not None and b"finished cleanly before student SIGKILL" in r_sigkill["teacher_log"]
        and r_sigkill["student_log"] is not None and b"before real SIGKILL OOM" in r_sigkill["student_log"]
        and r_sigkill["released"] and r_sigkill["lease_released"]
        and st_sk is not None
        and st_sk["teacher_ok"] is True and st_sk["student_ok"] is False
        and st_sk["exit_code"] == 137 and st_sk.get("signal") == 9
        and st_sk["roles"]["student"]["returncode"] == 137
        and st_sk["roles"]["student"].get("signal") == 9
        and _sha_bytes(r_sigkill["teacher_log"]) == st_sk["roles"]["teacher"]["log_sha256"]
        and _sha_bytes(r_sigkill["student_log"]) == st_sk["roles"]["student"]["log_sha256"],
        f"P1 #1 real SIGKILL student replay failed: {r_sigkill}",
    )

    # 1c. Legacy negative exit_code=-9 in partial_status.json tolerated & normalized by colab_r7.sh!
    t_legacy_chunks = {
        "teacher.safetensors": b"legacy-neg9-teacher-fp32",
        "teacher.json": b'{"role":"teacher","ok":true}\n',
    }
    t_legacy_out = "".join(f"{k} {len(v)} {_sha_bytes(v)}\n" for k, v in t_legacy_chunks.items())
    t_log_leg = b"legacy teacher log ok\n"
    s_log_leg = b"legacy student log before SIGKILL\n"
    r_leg_neg9 = _run_remote_case(
        "p8e_p1_1_legacy_neg9",
        status_obj={
            "teacher_ok": True,
            "student_ok": False,
            "teacher_source": "trained",
            "budget_exhausted": False,
            "exit_code": -9,
            "artifacts_written": list(t_legacy_chunks.keys()),
            "artifact_entries": _mk_ae(t_legacy_chunks),
            "roles": {
                "teacher": {
                    "failed_json_present": False, "failed_json_sha256": None,
                    "log_present": True, "log_bytes": len(t_log_leg), "log_sha256": _sha_bytes(t_log_leg),
                },
                "student": {
                    "failed_json_present": False, "failed_json_sha256": None,
                    "log_present": True, "log_bytes": len(s_log_leg), "log_sha256": _sha_bytes(s_log_leg),
                },
            },
        },
        outputs_txt=t_legacy_out,
        remote_chunks=t_legacy_chunks,
        remote_diags={"teacher.log": t_log_leg, "student.log": s_log_leg},
    )
    require(
        r_leg_neg9["rc"] == 137
        and not r_leg_neg9["executed"]
        and r_leg_neg9["partial_ckpt_ok"]
        and r_leg_neg9["partial_teacher_w"] == t_legacy_chunks["teacher.safetensors"]
        and r_leg_neg9["teacher_log"] == t_log_leg
        and r_leg_neg9["student_log"] == s_log_leg
        and r_leg_neg9["released"],
        f"P1 #1 legacy exit_code=-9 tolerance failed: {r_leg_neg9}",
    )

    # 1d. Out-of-range invalid exit_code values (-128, 256, True) still fail closed rc=75!
    for bad_label, bad_rc in (("neg128", -128), ("pos256", 256), ("bool_true", True)):
        r_bad_rc = _run_remote_case(
            f"p8e_p1_1_bad_rc_{bad_label}",
            status_obj={
                "teacher_ok": True, "student_ok": False, "teacher_source": "trained",
                "budget_exhausted": False, "exit_code": bad_rc,
                "artifact_entries": _mk_ae(t_legacy_chunks), "roles": {},
            },
            outputs_txt=t_legacy_out,
            remote_chunks=t_legacy_chunks,
            remote_diags={},
        )
        require(
            r_bad_rc["rc"] == 75 and not r_bad_rc["executed"] and not r_bad_rc["partial_ckpt_exists"]
            and r_bad_rc["released"],
            f"P1 #1 invalid exit_code={bad_rc!r} must fail closed rc=75: {r_bad_rc}",
        )

    # =========================================================================
    # [P1 #2] artifact_entries tamper rejected fail-closed (rc=75, NO executed)
    # =========================================================================
    full_chunks = {
        "teacher.safetensors": b"p8e-teacher-fp32-bytes",
        "teacher.json": b'{"role":"teacher","ok":true}\n',
        "student.safetensors": b"p8e-student-fp32-bytes",
        "student.json": b'{"role":"student","ok":true}\n',
    }
    full_out = "".join(f"{k} {len(v)} {_sha_bytes(v)}\n" for k, v in full_chunks.items())
    full_ae = _mk_ae(full_chunks)

    # 2a. Tamper first artifact_entries SHA-256 while keeping outputs.txt and chunks 100% intact!
    tampered_sha_ae = [dict(e) for e in full_ae]
    orig_sha0 = tampered_sha_ae[0]["sha256"]
    tampered_sha_ae[0]["sha256"] = orig_sha0[:-1] + ("0" if orig_sha0[-1] != "0" else "1")
    r_ae_sha = _run_remote_case(
        "p8e_p1_2_tamper_first_sha",
        status_obj={
            "teacher_ok": True, "student_ok": True, "teacher_source": "trained",
            "budget_exhausted": False, "exit_code": 0,
            "artifacts_written": list(full_chunks.keys()),
            "artifact_entries": tampered_sha_ae,
            "roles": {},
        },
        outputs_txt=full_out,
        remote_chunks=full_chunks,
        remote_diags={},
    )
    require(
        r_ae_sha["rc"] == 75 and not r_ae_sha["executed"] and not r_ae_sha["checkpoint_exists"]
        and "artifact_entries verification failed" in r_ae_sha["stderr"]
        and r_ae_sha["released"] and r_ae_sha["lease_released"],
        f"P1 #2 tampered artifact_entries[0].sha256 MUST fail closed rc=75: {r_ae_sha}",
    )

    # 2b. Tamper artifact_entries[0].size while keeping outputs.txt intact -> rc=75, NO executed!
    tampered_size_ae = [dict(e) for e in full_ae]
    tampered_size_ae[0]["size"] = int(tampered_size_ae[0]["size"]) + 1
    r_ae_size = _run_remote_case(
        "p8e_p1_2_tamper_first_size",
        status_obj={
            "teacher_ok": True, "student_ok": True, "teacher_source": "trained",
            "budget_exhausted": False, "exit_code": 0,
            "artifacts_written": list(full_chunks.keys()),
            "artifact_entries": tampered_size_ae,
            "roles": {},
        },
        outputs_txt=full_out,
        remote_chunks=full_chunks,
        remote_diags={},
    )
    require(
        r_ae_size["rc"] == 75 and not r_ae_size["executed"] and not r_ae_size["checkpoint_exists"]
        and r_ae_size["released"],
        f"P1 #2 tampered artifact_entries[0].size MUST fail closed rc=75: {r_ae_size}",
    )

    # 2c. Omitted artifact_entries in full run -> rc=75, NO executed!
    r_ae_missing = _run_remote_case(
        "p8e_p1_2_missing_artifact_entries",
        status_obj={
            "teacher_ok": True, "student_ok": True, "teacher_source": "trained",
            "budget_exhausted": False, "exit_code": 0,
            "roles": {},
        },
        outputs_txt=full_out,
        remote_chunks=full_chunks,
        remote_diags={},
    )
    require(
        r_ae_missing["rc"] == 75 and not r_ae_missing["executed"] and not r_ae_missing["checkpoint_exists"]
        and r_ae_missing["released"],
        f"P1 #2 missing artifact_entries MUST fail closed rc=75: {r_ae_missing}",
    )

    # 2d. Tamper artifact_entries[0].sha256 on partial teacher AND on r4_fallback -> rc=75 (NEVER 124 / NEVER 10)!
    t_tamper_ae = _mk_ae(t_legacy_chunks)
    t_tamper_ae[0]["sha256"] = t_tamper_ae[0]["sha256"][:-1] + ("0" if t_tamper_ae[0]["sha256"][-1] != "0" else "1")
    r_ae_part = _run_remote_case(
        "p8e_p1_2_partial_teacher_tamper",
        status_obj={
            "teacher_ok": True, "student_ok": False, "teacher_source": "trained",
            "budget_exhausted": True, "exit_code": 124,
            "artifact_entries": t_tamper_ae, "roles": {},
        },
        outputs_txt=t_legacy_out,
        remote_chunks=t_legacy_chunks,
        remote_diags={},
    )
    require(
        r_ae_part["rc"] == 75 and not r_ae_part["executed"] and not r_ae_part["partial_ckpt_exists"]
        and r_ae_part["released"],
        f"P1 #2 partial teacher tampered artifact_entries MUST fail closed rc=75: {r_ae_part}",
    )

    fb_chunks = {
        "student.safetensors": b"p8e-r4-fallback-student-fp32",
        "student.meta.json": b'{"role":"student","teacher_source":"r4_fallback"}\n',
    }
    fb_out = "".join(f"{k} {len(v)} {_sha_bytes(v)}\n" for k, v in fb_chunks.items())
    fb_tamper_ae = _mk_ae(fb_chunks)
    fb_tamper_ae[0]["sha256"] = fb_tamper_ae[0]["sha256"][:-1] + ("0" if fb_tamper_ae[0]["sha256"][-1] != "0" else "1")
    r_ae_fb = _run_remote_case(
        "p8e_p1_2_r4_fallback_tamper",
        status_obj={
            "teacher_ok": False, "student_ok": True, "teacher_source": "r4_fallback",
            "budget_exhausted": False, "exit_code": 10,
            "artifact_entries": fb_tamper_ae, "roles": {},
        },
        outputs_txt=fb_out,
        remote_chunks=fb_chunks,
        remote_diags={},
    )
    require(
        r_ae_fb["rc"] == 75 and not r_ae_fb["executed"] and not r_ae_fb["student_ckpt_exists"]
        and r_ae_fb["released"],
        f"P1 #2 r4_fallback tampered artifact_entries MUST fail closed rc=75 (not 10): {r_ae_fb}",
    )

    # =========================================================================
    # [P1 #3] Reserved rc=10 guard & diag_failed / integrity never masked by status_rc=1
    # =========================================================================
    # 3a. cli_rc=10 with student_ok=false -> rc=75 (NEVER 10!)
    r_cli10_no_student = _run_remote_case(
        "p8e_p1_3_cli10_student_false",
        status_obj={
            "teacher_ok": False, "student_ok": False, "teacher_source": "none",
            "budget_exhausted": False, "exit_code": 1,
            "artifact_entries": [], "roles": {},
        },
        outputs_txt="",
        remote_chunks={},
        remote_diags={},
        colab_exec_rc=10,
    )
    require(
        r_cli10_no_student["rc"] == 75 and not r_cli10_no_student["executed"]
        and not r_cli10_no_student["student_ckpt_exists"] and r_cli10_no_student["released"],
        f"P1 #3 cli_rc=10 with student_ok=false MUST fail closed rc=75: {r_cli10_no_student}",
    )

    # 3b. cli_rc=10 with missing partial_status.json -> rc=75 (NEVER 10!)
    r_cli10_no_status = _run_remote_case(
        "p8e_p1_3_cli10_missing_status",
        status_obj=None,
        outputs_txt=None,
        remote_chunks={},
        remote_diags={},
        colab_exec_rc=10,
    )
    require(
        r_cli10_no_status["rc"] == 75 and not r_cli10_no_status["executed"]
        and not r_cli10_no_status["student_ckpt_exists"] and r_cli10_no_status["released"],
        f"P1 #3 cli_rc=10 with missing status MUST fail closed rc=75: {r_cli10_no_status}",
    )

    # 3c. cli_rc=10 with student_ok=true + teacher_source=r4_fallback, BUT missing student.safetensors chunk -> rc=75 (NEVER 10!)
    r_cli10_missing_art = _run_remote_case(
        "p8e_p1_3_cli10_missing_student_artifact",
        status_obj={
            "teacher_ok": False, "student_ok": True, "teacher_source": "r4_fallback",
            "budget_exhausted": False, "exit_code": 10,
            "artifact_entries": _mk_ae(fb_chunks), "roles": {},
        },
        outputs_txt=fb_out,
        remote_chunks={"student.meta.json": fb_chunks["student.meta.json"]},  # student.safetensors missing!
        remote_diags={},
        colab_exec_rc=10,
    )
    require(
        r_cli10_missing_art["rc"] == 75 and not r_cli10_missing_art["executed"]
        and not r_cli10_missing_art["student_ckpt_exists"] and r_cli10_missing_art["released"],
        f"P1 #3 cli_rc=10 with missing student artifact MUST fail closed rc=75: {r_cli10_missing_art}",
    )

    # 3d. Positive control: cli_rc=10 with student_ok=true + teacher_source=r4_fallback + verified student landed + diag_failed=0 -> rc=10!
    r_cli10_valid_fb = _run_remote_case(
        "p8e_p1_3_cli10_valid_r4_fallback",
        status_obj={
            "teacher_ok": False, "student_ok": True, "teacher_source": "r4_fallback",
            "budget_exhausted": False, "exit_code": 10,
            "artifact_entries": _mk_ae(fb_chunks),
            "roles": {
                "teacher": {
                    "failed_json_present": False, "failed_json_sha256": None,
                    "log_present": True, "log_bytes": len(t_log_leg), "log_sha256": _sha_bytes(t_log_leg),
                },
                "student": {
                    "failed_json_present": False, "failed_json_sha256": None,
                    "log_present": True, "log_bytes": len(s_log_leg), "log_sha256": _sha_bytes(s_log_leg),
                },
            },
        },
        outputs_txt=fb_out,
        remote_chunks=fb_chunks,
        remote_diags={"teacher.log": t_log_leg, "student.log": s_log_leg},
        colab_exec_rc=10,
    )
    require(
        r_cli10_valid_fb["rc"] == 10 and not r_cli10_valid_fb["executed"]
        and r_cli10_valid_fb["student_ckpt_ok"] and r_cli10_valid_fb["released"],
        f"P1 #3 valid r4_fallback with cli_rc=10 MUST return 10: {r_cli10_valid_fb}",
    )

    # 3e. Corrupt diagnostic (SHA-256 mismatch) with status_rc=1 -> rc=75 (NEVER masked as rc=1)!
    t_log_good = b"teacher failure log line ok\n"
    t_log_corrupt = b"teacher failure log line XX\n"
    r_corrupt_diag_rc1 = _run_remote_case(
        "p8e_p1_3_corrupt_diag_status_rc1",
        status_obj={
            "teacher_ok": False, "student_ok": False, "teacher_source": "none",
            "budget_exhausted": False, "exit_code": 1,
            "artifact_entries": [],
            "roles": {
                "teacher": {
                    "failed_json_present": False, "failed_json_sha256": None,
                    "log_present": True, "log_bytes": len(t_log_good), "log_sha256": _sha_bytes(t_log_good),
                },
            },
        },
        outputs_txt="",
        remote_chunks={},
        remote_diags={"teacher.log": t_log_corrupt},
        colab_exec_rc=0,
    )
    require(
        r_corrupt_diag_rc1["rc"] == 75 and not r_corrupt_diag_rc1["executed"]
        and r_corrupt_diag_rc1["teacher_log"] is None
        and "diagnostic sha256 mismatch for teacher.log" in r_corrupt_diag_rc1["stderr"]
        and r_corrupt_diag_rc1["released"],
        f"P1 #3 corrupt diagnostic with status_rc=1 MUST return rc=75 (not 1): {r_corrupt_diag_rc1}",
    )

    # 3f. Missing diagnostic with status_rc=1 AND corrupt diagnostic with cli_rc=7 -> BOTH return rc=75!
    r_missing_diag_rc1 = _run_remote_case(
        "p8e_p1_3_missing_diag_status_rc1",
        status_obj={
            "teacher_ok": False, "student_ok": False, "teacher_source": "none",
            "budget_exhausted": False, "exit_code": 1,
            "artifact_entries": [],
            "roles": {
                "teacher": {
                    "failed_json_present": True, "failed_json_sha256": _sha_bytes(b'{"role":"teacher"}\n'),
                    "log_present": False, "log_bytes": 0, "log_sha256": None,
                },
            },
        },
        outputs_txt="",
        remote_chunks={},
        remote_diags={},  # teacher.failed.json missing on remote!
        colab_exec_rc=0,
    )
    require(
        r_missing_diag_rc1["rc"] == 75 and not r_missing_diag_rc1["executed"] and r_missing_diag_rc1["released"],
        f"P1 #3 missing diagnostic with status_rc=1 MUST return rc=75: {r_missing_diag_rc1}",
    )

    r_corrupt_diag_cli7 = _run_remote_case(
        "p8e_p1_3_corrupt_diag_cli7",
        status_obj={
            "teacher_ok": False, "student_ok": False, "teacher_source": "none",
            "budget_exhausted": False, "exit_code": 1,
            "artifact_entries": [],
            "roles": {
                "teacher": {
                    "failed_json_present": False, "failed_json_sha256": None,
                    "log_present": True, "log_bytes": len(t_log_good), "log_sha256": _sha_bytes(t_log_good),
                },
            },
        },
        outputs_txt="",
        remote_chunks={},
        remote_diags={"teacher.log": t_log_corrupt},
        colab_exec_rc=7,
    )
    require(
        r_corrupt_diag_cli7["rc"] == 75 and not r_corrupt_diag_cli7["executed"] and r_corrupt_diag_cli7["released"],
        f"P1 #3 corrupt diagnostic with cli_rc=7 MUST return rc=75: {r_corrupt_diag_cli7}",
    )

    return {
        "p1_1_real_sigkill_student_exit_137_preserves_teacher_and_both_logs": True,
        "p1_1_legacy_neg9_normalized_137_preserves_teacher_and_both_logs": True,
        "p1_1_invalid_exit_codes_fail_closed_rc_75": True,
        "p1_2_tampered_artifact_entries_sha_size_missing_fail_closed_rc_75": True,
        "p1_2_partial_and_fallback_tampered_artifact_entries_fail_closed_rc_75": True,
        "p1_3_cli10_without_verified_student_fails_closed_rc_75": True,
        "p1_3_cli10_valid_r4_fallback_returns_10": True,
        "p1_3_corrupt_and_missing_diag_with_status_rc_1_or_cli7_returns_75": True,
    }


def main() -> None:
    require(not __debug__, "test_audit_fixes_r7.py MUST be executed under `python3 -O`!")
    results = {
        "python_optimize_no_debug": not __debug__,
        "item_1_deadline_and_decoder": test_1_deadline_and_decoder_errors(),
        "item_2_colab_promote_validate": test_2_colab_promote_and_validate_meta(),
        "item_3_stratum_and_ablation": test_3_stratum_mapping_and_warm_start_ablation(),
        "item_4_allowlist_sanitizer_invariants_v2": test_4_allowlist_sanitizer_invariants_and_prompt_v2(),
        "item_5_round2_surgical_blockers": test_5_round2_surgical_blockers(),
        "item_6_p1_pre_colab_hardening": test_6_p1_pre_colab_hardening(),
        "item_7_r3_surgical_fixes": test_7_r3_surgical_fixes(),
        "item_8_observability_and_registry": test_8_observability_and_registry(),
        "item_9_r4_calibration_and_fallback": test_9_r4_calibration_and_fallback(),
        "item_10_r5_audit_hardening": test_10_r5_audit_hardening(),
        "item_11_restart_resilient_colab_runner": test_11_restart_resilient_colab_runner(),
        "item_12_astra_r6_audit_fixes": test_12_astra_r6_audit_fixes(),
        "item_13_r3_timeout_stop_budget_and_delayed_release": test_13_r3_timeout_stop_budget_and_delayed_release(),
        "item_14_astra_r7_p8e_p1_fixes": test_14_astra_r7_p8e_p1_fixes(),
        "verdict": "PASS",
    }
    print(json.dumps(results, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
