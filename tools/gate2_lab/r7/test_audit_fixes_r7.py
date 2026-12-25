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
R7_DIR = BROXY_ROOT / "tools/gate2_lab/r7"
R6_DIR = BROXY_ROOT / "tools/gate2_lab/r6"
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
    require("remaining = deadline_monotonic - time.monotonic()" in job_src, "job_r7.py missing pre-role remaining check")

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

    require(hard_seen == tr.HARD_BUCKETS, f"expected all 5 hard buckets in pilot35, saw {hard_seen}")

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


def main() -> None:
    require(not __debug__, "test_audit_fixes_r7.py MUST be executed under `python3 -O`!")
    results = {
        "python_optimize_no_debug": not __debug__,
        "item_1_deadline_and_decoder": test_1_deadline_and_decoder_errors(),
        "item_2_colab_promote_validate": test_2_colab_promote_and_validate_meta(),
        "item_3_stratum_and_ablation": test_3_stratum_mapping_and_warm_start_ablation(),
        "item_4_allowlist_sanitizer_invariants_v2": test_4_allowlist_sanitizer_invariants_and_prompt_v2(),
        "item_5_round2_surgical_blockers": test_5_round2_surgical_blockers(),
        "verdict": "PASS",
    }
    print(json.dumps(results, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
