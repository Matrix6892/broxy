# Round 7 (`ft7_v2_r3`) Colab T4 Run & Evaluation Report

- **Date (UTC):** `2026-12-25`
- **Verdict:** **`HOLD_R4` — Colab T4 Teacher Failed Closed at `epoch-2` (`rc=1`, `0` Checkpoints Produced; Export/Eval Skipped)**
- **Colab VMs Allocated:** `1` (exact single authorized run; **`0` active Colab VMs** verified post-run)
- **Additional DeepSeek API Spend:** `$0.00`
- **Cargo Builds / Arena Writes / Live Candidate Touches:** `0`

---

## 1. Execution Summary (Single Authorized Colab T4 Run)

- **Bundle:** `.broxy/gate2-round7-v2/ft7_v2_r3`
- **Approved `review.sha256` SHA-256:** `a4861493781350e19439ed8ba22a7a2d1f9fba5a15acf01618f403af84732fb9` (verified `OK` before and after run)
- **Wrapper:** `vintctl-rs inhibit --name ft7-v2-r3-colab --class batch --ttl 7200`
- **Session:** `broxy-e85472f7441141b5a4daedcba28a1d3a` (endpoint `gpu-t4-s-ft-usw1b1-1gjiw7z7jk481`, `T4` STANDARD)
- **Timeline (UTC):**
  - `08:20:13Z`: Launched (`review.sha256: OK`, `ACTIVE_COLAB_ASSIGNMENTS=0`).
  - `08:20:20Z` – `08:20:23Z`: T4 VM allocated and `kernel-ready` confirmed.
  - `08:20:24Z` – `08:25:58Z` (`5m34s`): Uploaded `gate2.tar.gz` (`1.07 MB`), `init_teacher.safetensors` (`143` chunks, `596,111,084` bytes), and `init_student.safetensors` (`33` chunks, `137,593,500` bytes).
  - `08:25:59Z` – `08:48:19Z` (`22m20s`): `job_r7.py` completed `uv sync`, FP32 init-weight SHA-256 reassembly, and launched `train_r7.py --fit7 teacher --recall-anchor`.
  - `08:48:19Z`: `train_r7.py` exited with **`returncode=1`** at **`phase.txt = epoch-2`** after **`elapsed_s = 1248.182 s`** (`20m48s` out of `2400.0 s` hard-sealed wall budget; `budget_exhausted = false`, `timed_out = false`, `artifacts_present = false`). Student was not launched.
  - `08:48:20Z` – `08:48:51Z`: `google-colab-cli 0.8.0` returned **`cli_rc = 0`** despite `job_r7.py` raising `SystemExit(1)`. Our R3 P1-2 guard in `colab_r7.sh` downloaded and validated `partial_status.json`, caught `teacher_ok=0, status_rc=1`, refused to write `executed` or `checkpoint.sha256`, preserved `partial_outputs/partial_status.json` and `phase.txt`, terminated the session, and confirmed `lease.py release` (`released = confirmed`).
- **Total Wall Time:** `1,718 s` (`28m38s`)
- **Post-Run Active Colab Assignments:** **`0`** (verified twice via `colab_cli.common.state.client.list_assignments()`).
- **Log & Preserved Artifacts:**
  - `.broxy/gate2-round7-v2/colab_ft7_v2_r3.log`
  - `.broxy/gate2-round7-v2/ft7_v2_r3/partial_outputs/partial_status.json`
  - `.broxy/gate2-round7-v2/ft7_v2_r3/phase.txt` (`epoch-2`)
  - `.broxy/gate2-round7-v2/ft7_v2_r3/released` (`confirmed`)

---

## 2. Exact `partial_status.json` Recorded on Colab T4

```json
{
  "teacher_ok": false,
  "student_ok": false,
  "budget_exhausted": false,
  "elapsed_s": 1248.184,
  "wall_budget_s": 2400.0,
  "max_wall_budget_s": 2400.0,
  "exit_code": 1,
  "artifacts_written": [],
  "artifact_entries": [],
  "roles": {
    "teacher": {
      "launched": true,
      "ok": false,
      "returncode": 1,
      "timed_out": false,
      "artifacts_present": false,
      "remaining_before_s": 2400.0,
      "elapsed_s": 1248.182
    }
  }
}
```

---

## 3. Empirical Root-Cause Analysis & Observability Findings

### 3.1 Baseline Equivalence Check on `canary_dev_r7_v2.jsonl` (100% Local CPU)
Evaluated sealed FP32 `R4-teacher` (`.broxy/gate2-round4/dual3/teacher.safetensors`) locally on both `canary_dev_v2.jsonl` (`v1`) and `canary_dev_r7_v2.jsonl` (`v2`):
- **Both yield identical baseline scores:** `recall_leaks=18` (`12` in `icd10_short_patient`, `4` in `typo_doc_id`, `2` in `short_comm_no_nda`), `fullspan_misses=1` (`informal_addr_city`), `cascade_leaks=0`, `clean_fp=3`, `fragmentation_rate=0.0122`, `T_star=4.0`, `decoder_errors=0`.
- Thus replacing the 4 overlapping clean rows in `canary_dev_r7_v2.jsonl` did **not** shift the R4 baseline.

### 3.2 Why Teacher Exited `returncode=1` at `epoch-2` (`1,248.2 s`)
1. `phase.txt = epoch-2` is the **3rd and final epoch** (`epochs = 3`, 0-indexed `epoch-0`, `epoch-1`, `epoch-2`, ~`416 s` / `6.9 min` per epoch), and `artifacts_present = false`.
2. In `train_r7.py`, the exact fail-closed path after `epoch-2` (before `stage("trained-teacher")`) is `selector.finalize_or_fail(Path("."))` (`canary_cb_r7.py:469-490`), which deletes any `teacher.{safetensors,json}`, writes `teacher.failed.json`, and raises `ValueError("teacher: no feasible checkpoint met canary-dev-v2 selection rules")` (alternatively, `require(updates >= steps * 0.95)` or `two_consecutive_collapses` / nonfinite loss inside `epoch-2` also exits `1`).
3. Note two structural bottlenecks visible in `experiment.toml` + `canary_cb_r7.py`:
   - **Strict teacher feasibility bar vs conservative regularization:** `teacher` starts at `recall_leaks=18` (with `12/24` in `icd10_short_patient`), and `default_rules("teacher")` requires `recall_leaks <= 12`, `fullspan_misses <= 1`, `cascade_leaks == 0`, AND `T_star <= 4.50` (starting from `4.00`), while `data7_v2_r3` contributes `107` `icd10_and_short_patient` pairs (`0.9%` of the `23,221`-row train set) under conservative `lr_base_teacher=6e-6`, `l2sp_base=0.02`, `r4_pos_risk_weight=0.25`, `r4_pos_bio_weight=0.15`.
   - **CRITICAL Observability Gap Exposed on Real Colab (`job_r7.py` + `colab_r7.sh`):**
     - `job_r7.py:130` runs `subprocess.Popen(cmd, start_new_session=True, cwd=str(wdir))` inheriting container OS FD 1/2, which IPython's kernel does **not** capture into Jupyter cell stream outputs (and `colab_r7.sh:231` also redirected `colab exec` stdout/stderr to `/dev/null`).
     - `job_r7.py` did **not** copy `teacher.failed.json` / `student.failed.json` (containing the full 6-half-epoch `canary_trace` and `reject_reasons`) or child `stdout`/`stderr` tail into `root` (`partial_status.json`), and `colab_r7.sh` did **not** download `*.failed.json` or `role_logs.txt` into `partial_outputs/`.
     - Consequently, the exact per-half-epoch `canary_eval` metrics and Python traceback were discarded when the T4 VM was terminated.

---

## 4. Recommended Pre-Retry Fixes (Before Any Future `ft7_v2_r4` Authorization)

1. **Fix Remote Observability in `job_r7.py` & `colab_r7.sh` (P0 before any second VM):**
   - Redirect each role subprocess's combined stdout+stderr to `wdir / f"{role}.log"`, embed the tail (and parsed `canary_eval` JSON lines + `failed.json` content if present!) directly inside `partial_status.json` (or copy `{role}.failed.json` + `{role}.log` to `root` and download into `partial_outputs/` in `colab_r7.sh`), and log `colab exec` output locally to `exec.log` instead of `/dev/null`.
2. **Verify `eval_v2` / `diag_v2` / OOD:**
   - Not executed for `ft7_v2_r3` because teacher failed closed with `0` checkpoints (`artifacts_written = []`), and per the single-run authorization boundary no second VM was allocated.
   - **Champion Recommendation:** **`HOLD_R4`** (keep `.broxy/gate2-candidate/` untouched on `R4 + Stage::Cascade`).

---

## 5. Follow-Up Runs & Wave 5 Empirical Falsification Summary (`2026-12-25`)

All observability and resilience gaps in §4 were implemented and verified offline (`14/14` `test_audit_fixes_r7.py`, detached `systemd-run --user` with `KillMode=mixed` and `TimeoutStopSec=720s`, strict `artifact_entries` SHA-256 verification, and `SIGKILL`/`rc=75` normalization merged in PR #7 & PR #11).

1. **Detached Colab T4 Run (`ft7_v2_r6_r3`, `review.sha256 = dc14a1b8…`) — `HOLD_R4`:**
   - Executed `47m34s` cleanly inside `broxy-colab-ft7-v2-r6-r3.service`, verified `FINAL_ACTIVE_COLAB_ASSIGNMENTS=0`, captured `4/4` SHA-256 diagnostics in `.broxy/gate2-round7-v2/ft7_v2_r6_r3/partial_outputs/`.
   - Both roles completed all 6 half-epochs without crash, collapse, or decoder errors and failed closed at `CanarySelector.finalize_or_fail()`: calibration eliminated collapse (`teacher` `clean_fp=0` on `5/6` half-epochs, `recall_leaks=17` vs `<= 14`); `student` cut leaks `45 -> 16–20` (`fullspan 15 -> 7–10`, `cascade=0`), missing only `clean_fast_exit_rate >= 0.85` (`0.6875–0.8359`). Champion remained `R4`.
2. **Zero-GPU Selective INT8 Experiment (`.broxy/selective-int8-exp/RESULTS-SELECTIVE-INT8.md`, SHA-256 `8b36f4c0…`) — `HOLD`:**
   - Excluding ModernBERT GeGLU top-8 `mlp/Wo` + `/risk/Gemm_MatMul` (`V3`, `+20.3 MiB`, latency-neutral `28.3 ms/doc`) cut `risk_rmse` `3.62x`, closed `4/4` `ood_cal-pairs` `patient` misses (`4 -> 0/108`), and cut `Diagonal` leaks `5 -> 0/400`, but surfaced 2 intrinsic FP32 `R4-teacher` leaks (`E3 #36`, `E4_152 #26`).
3. **Wave 5 Falsification Tests (`0` Colab VMs, `$0.003628` total spend, `.broxy/ood-exam-v3/` untouched `uses: 0`):**
   - **Test 1 — CPU `Global-Tail L8..L11` + `Exact Bias-Free SmoothQuant V7c`** (`.broxy/ambitious-tests-20261225/test1_cpu_globaltail_v7c/TEST1-RESULTS.md`, SHA-256 `36bb5c11…`): Strict end-to-end promotion on old `data7_v2_r3` **`FALSIFIED` (`HOLD`)**, while both sub-primitives **`CONFIRMED`**: `7.2 min` CPU `Global-Tail` beat the 47-min T4 run (first checkpoint ever to pass all R7 student FP32 gates: `fullspan=4`, `cascade=0`, `fastExit=0.8750`); `V7c` (`+0.188 MiB`) cut token flips `-3.34x` (`+1.45 MiB` `L05/L07 mlp/Wo` recovers ONNX `fastExit=0.8594`, `VmHWM=470.2 MiB`). Isolated exact two `data7_v2_r3` walls: `0` clean regional geography counterfactuals (`20/21` missed fast-exits + `+27` `public4` FPs) and `0` `<ICD10>+{{ref:...}}` rows (`12/22` remaining canary leaks).
   - **Test 2 — Zero-GPU `CanonView` + Surgical `NON_NAME_SUFFIXES` + Eponym Policy + Typed `guards.rs`** (`.broxy/ambitious-tests-20261225/test2_canonview_guards/TEST2-RESULTS.md`, SHA-256 `81147bef…`): **`CONFIRMED`** (`$0`): capitalized/structured multi-ethnic leaks `214 -> 0 / 1,040 (0.00%)`, clean eponym FP `67.27% -> 7.27%`, `ood_cal FastSafe 55.86% -> 79.66%`, `ood_cal FP 15.52% -> 2.59%`, `0` safety-floor regressions across 9 suites; falsified blind full deletion of `NON_NAME_SUFFIXES` and disabling `refs > 0 -> explicit_anchor`.
   - **Test 3 — 3 HEAD Oracles + 5-min `ddmin` + `$0.003628` `Zero-CoT` DeepSeek Pilot** (`.broxy/ambitious-tests-20261225/test3_oracles_zerocot/TEST3-RESULTS.md`, SHA-256 `4a604ada…`): **Both `CONFIRMED`**: proved 7/7 live bypass classes + 5/5 crash-consistency gaps + 17 minimal `ddmin` leaks; `Zero-CoT` DeepSeek (`B=8, thinking=disabled`, `0` CoT tokens persisted) achieved `87.5%` accepted 3-way counterfactuals, **`0.0%` `V3_clean_FP`**, `$0.0996 / 1k` triplets (`6.29x` cheaper, `17.48x` faster) — directly closing Test 1's two data walls for Wave 6.
