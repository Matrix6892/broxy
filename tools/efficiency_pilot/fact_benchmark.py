"""Synthetic minimal pairs and independent checks of missing-detail attribution.

Uses only synthetic fixtures and a simulator inside `$TMPDIR`
without using live data. Each call starts a local CLI simulator.

Usage inside RAMshift:
  uv run --offline --no-project --no-env-file python3 -I -B tools/efficiency_pilot/fact_benchmark.py
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
_TOOLS_DIR = _THIS_DIR.parent
for _p in (str(_THIS_DIR), str(_TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from agent_actions import BroxyActions, Reason, VerificationVerdict  # noqa: E402
import fact_compare  # noqa: E402
from fact_ledger import DetailClaim, FactTrialAdapter  # noqa: E402
from fact_predicates import FactCondition  # noqa: E402
from fact_schema import classify_chain  # noqa: E402
import pilot  # noqa: E402
from step_ledger import TrialStore  # noqa: E402


# Deterministic synthetic Broxy CLI that echoes controlled stdout/stderr payloads
# (simulating either preservation or compression drop of a fact) while writing
# genuine `0.2.7-efficiency1` records. Also increments an invocation counter file
# to compare the observed number of invocations to the planned total.
_FACT_SIM_BROXY = r'''#!{python}
import json
import os
from pathlib import Path
import sys

BUILD = "0.2.7-efficiency1"
DAY = int(os.environ.get("SIM_UTC_DAY", "1000"))
GROUPS = ("pairs", "logs", "raw", "local")
FORCED = ("missing_detail", "capture_gap", "reference_unavailable")
PURPOSE = ("initial", "verify", "drill", "retry", "unknown")
REASON = (
    "planned", "missing_detail", "capture_gap", "reference_unavailable",
    "filter_failure", "child_failure", "wrong_request", "changed_input",
    "other", "unknown",
)
SWITCH = ("unchanged", "to_raw", "to_summary", "to_triage", "other", "unknown")


def drill_bucket(p, r):
    if p == "unknown" or (p == "drill" and r in ("unknown", "other")):
        return "unknown"
    return "forced" if p == "drill" and r in FORCED else "other"


def resolve_labels(env):
    p = env.get("BROXY_EFFICIENCY_PURPOSE")
    r = env.get("BROXY_EFFICIENCY_REASON")
    if "BROXY_EFFICIENCY_PURPOSE" not in env and "BROXY_EFFICIENCY_REASON" not in env:
        sig = env.get("BROXY_EFFICIENCY_ACTION", "")
        act, sep, detail = sig.partition(":")
        if act in ("read", "repeat"):
            p = "drill" if act == "read" else "retry"
            r = detail if sep else "unknown"
        elif sig == "start":
            p, r = "initial", "unknown"
        elif sig == "check":
            p, r = "verify", "planned"
        else:
            p, r = "unknown", "unknown"
    p = p if p in PURPOSE else "unknown"
    r = r if r in REASON else "unknown"
    s = env.get("BROXY_EFFICIENCY_SWITCH", "unknown")
    s = s if s in SWITCH else "unknown"
    return p, r, s


def store_path():
    return Path(os.environ["XDG_STATE_HOME"]) / "sim-efficiency1.json"


def load_store():
    p = store_path()
    if not p.exists():
        return {"events": [], "steps": {}, "dropped": 0}
    return json.loads(p.read_text(encoding="utf-8"))


def save_store(data):
    p = store_path()
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)


def main():
    args = sys.argv[1:]
    if args == ["feedback", "efficiency"]:
        data = load_store()
        metrics = {g: dict(calls=0, complete=0, input_bytes=0, output_bytes=0) for g in GROUPS}
        counts = {
            "purpose": {}, "reason": {}, "mode_switch": {},
            "log_purpose": {}, "log_drill": {},
            "operations": {}, "retry_reasons": {}, "drill_reasons": {},
            "steps": dict(data["steps"]),
        }
        def add_vol(tbl, key, size):
            e = tbl.setdefault(key, dict(calls=0, output_bytes=0))
            e["calls"] += 1
            e["output_bytes"] += size
        op_for_group = {"pairs": "run", "logs": "slice", "raw": "raw", "local": "project"}
        for g, p, r, s, comp, inp, out in data["events"]:
            size = out if comp else 0
            m = metrics[g]
            m["calls"] += 1
            if comp:
                m["complete"] += 1
                m["input_bytes"] += inp
                m["output_bytes"] += size
            add_vol(counts["purpose"], p, size)
            add_vol(counts["reason"], r, size)
            add_vol(counts["mode_switch"], s, size)
            if g == "logs":
                add_vol(counts["log_purpose"], p, size)
                add_vol(counts["log_drill"], drill_bucket(p, r), size)
            op = op_for_group[g]
            op_row = counts["operations"].setdefault(
                op, dict(calls=0, complete=0, input_bytes=0, output_bytes=0, expanded_bytes=0)
            )
            op_row["calls"] += 1
            if comp:
                op_row["complete"] += 1
                op_row["input_bytes"] += inp
                op_row["output_bytes"] += size
            if p == "retry":
                b = counts["retry_reasons"].setdefault(op, {})
                b[r] = b.get(r, 0) + 1
            elif p == "drill":
                b = counts["drill_reasons"].setdefault(op, {})
                b[r] = b.get(r, 0) + 1
        logs = metrics["logs"]
        pairs = metrics["pairs"]
        forced = counts["log_drill"].get("forced", {}).get("output_bytes", 0)
        unk_calls = counts["log_drill"].get("unknown", {}).get("calls", 0)
        unk_bytes = counts["log_drill"].get("unknown", {}).get("output_bytes", 0)
        steps = counts["steps"]
        evaluable = sum(steps.get(k, 0) for k in ("first_pass", "recovered", "unresolved"))
        known_p = sum(v["calls"] for k, v in counts["purpose"].items() if k != "unknown")
        retries = counts["purpose"].get("retry", {}).get("calls", 0)
        ratio = lambda n, d: n / d if d else None
        metrics.update(
            log_call_coverage=ratio(logs["calls"] - unk_calls, logs["calls"]),
            log_byte_coverage=ratio(logs["output_bytes"] - unk_bytes, logs["output_bytes"]),
            log_read_share=ratio(logs["output_bytes"], pairs["input_bytes"]),
            forced_lower=ratio(forced, pairs["input_bytes"]),
            forced_upper=ratio(forced + unk_bytes, pairs["input_bytes"]),
            first_pass_rate=ratio(steps.get("first_pass", 0), evaluable),
            retry_rate=ratio(retries, known_p),
        )
        storage = {
            "status": "best_effort",
            "efficiency": {"fallback_writes": 0, "dropped": 0, "dropped_by_reason": {}},
            "reasons": {"fallback_writes": 0, "dropped": 0, "dropped_by_reason": {}},
        }
        window = {"counts": counts, "metrics": metrics, "storage": storage}
        sys.stdout.write(json.dumps({"build": BUILD, "utc_day": DAY, "last_7_days": window, "last_30_days": window}, sort_keys=True))
        return 0

    if len(args) == 4 and args[:3] == ["feedback", "step", "--case"]:
        if os.environ.get("BROXY_FEEDBACK") == "1" and os.environ.get("BROXY_EFFICIENCY") == "1":
            data = load_store()
            data["steps"][args[3]] = data["steps"].get(args[3], 0) + 1
            save_store(data)
        sys.stdout.write("recorded locally\n")
        return 0

    # Record invocation count for zero-rerun verification.
    counter_path = os.environ.get("SIM_CALL_COUNTER")
    if counter_path:
        cp = Path(counter_path)
        prev = int(cp.read_text(encoding="utf-8")) if cp.exists() else 0
        cp.write_text(str(prev + 1), encoding="utf-8")

    group = "logs" if args and args[0] == "log" else "pairs"
    payload = os.environ.get("SIM_STDOUT", "summary ok\n").encode("utf-8")
    in_bytes = int(os.environ.get("SIM_IN_BYTES", str(len(payload))))
    refuse = os.environ.get("SIM_REFUSE") == "1"
    collected = os.environ.get("BROXY_FEEDBACK") == "1" and os.environ.get("BROXY_EFFICIENCY") == "1"

    if collected:
        data = load_store()
        p, r, s = resolve_labels(os.environ)
        data["events"].append([group, p, r, s, not refuse, in_bytes if not refuse and group == "pairs" else 0, 0 if refuse else len(payload)])
        save_store(data)

    if refuse:
        sys.stderr.write("broxy: child status 0, output presentation refused (stage=redaction, reason=malformed_json, safe_summary=none): synthetic\n")
        return 2

    sys.stdout.buffer.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def create_fact_sim_broxy(base: Path) -> Path:
    cli = base / "fact-sim-broxy"
    script = _FACT_SIM_BROXY.replace("{python}", sys.executable)
    with os.fdopen(os.open(cli, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o700), "w", encoding="utf-8") as f:
        f.write(script)
    return cli


def run_minimal_pair_matrix() -> dict[str, Any]:
    """Verify every single-variable counterfactual flip across all 7 outcomes and unknowns."""
    pairs = [
        (
            "source_flip_absent_vs_filter",
            classify_chain(source="absent", broxy_first="absent", client_visible="absent", final_answer="absent"),
            classify_chain(source="present", broxy_first="absent", client_visible="absent", final_answer="absent"),
            ("absent_in_source", None),
            ("lost_in_filter", None),
        ),
        (
            "broxy_flip_filter_vs_client",
            classify_chain(source="present", broxy_first="absent", client_visible="absent", final_answer="absent"),
            classify_chain(source="present", broxy_first="present", client_visible="absent", final_answer="absent"),
            ("lost_in_filter", None),
            ("lost_in_client", None),
        ),
        (
            "client_flip_client_vs_delivered_not_used",
            classify_chain(source="present", broxy_first="present", client_visible="absent", final_answer="absent"),
            classify_chain(source="present", broxy_first="present", client_visible="present", final_answer="absent"),
            ("lost_in_client", None),
            ("delivered_not_used", None),
        ),
        (
            "answer_flip_delivered_not_used_vs_success",
            classify_chain(source="present", broxy_first="present", client_visible="present", final_answer="absent"),
            classify_chain(source="present", broxy_first="present", client_visible="present", final_answer="present"),
            ("delivered_not_used", None),
            ("success", None),
        ),
        (
            "timing_flip_pre_call_vs_new_question",
            classify_chain(source="present", broxy_first="absent", client_visible="absent", final_answer="absent", declared_before_first_call=True),
            classify_chain(source="present", broxy_first="absent", client_visible="absent", final_answer="absent", declared_before_first_call=False),
            ("lost_in_filter", None),
            ("new_question", None),
        ),
        (
            "source_observability_flip_filter_vs_unknown",
            classify_chain(source="present", broxy_first="absent", client_visible="absent", final_answer="absent"),
            classify_chain(source="unknown", broxy_first="absent", client_visible="absent", final_answer="absent"),
            ("lost_in_filter", None),
            ("unknown", "source_unobserved"),
        ),
        (
            "inversion_flip_absent_source_vs_contradiction",
            classify_chain(source="absent", broxy_first="absent", client_visible="absent", final_answer="absent"),
            classify_chain(source="absent", broxy_first="present", client_visible="absent", final_answer="absent"),
            ("absent_in_source", None),
            ("unknown", "stage_inversion"),
        ),
    ]
    rows = []
    passed = 0
    for name, a, b, exp_a, exp_b in pairs:
        ok = (a == exp_a and b == exp_b)
        passed += int(ok)
        rows.append({"pair": name, "a": list(a), "b": list(b), "ok": ok})
    return {"total_pairs": len(pairs), "passed": passed, "rows": rows}


def run_attribution_benchmark(tmp_root: str) -> dict[str, Any]:
    """Observe the reported cause on ten synthetic `missing_detail` steps.

    Measures:
    - 5 non-filter `missing_detail` classes:
      1. `new_question` (post-call scope drift)
      2. `absent_in_source` (fact absent from raw output)
      3. `lost_in_client` (Broxy delivered fact; client truncated output)
      4. `delivered_not_used` (Broxy + client delivered fact; answer omitted it)
      5. `success` (fact already delivered & answered; redundant `missing_detail` drill)
    - 2 omissions on first output (`lost_in_filter`):
      6. Compression drop (`complete` delivery), recovered by drill
      7. Protection refusal (`failed` delivery), unrecovered
    - 3 honest `unknown` boundary cases (physical/epistemic limits):
      8. Source unobserved + Broxy absent (zero-rerun wall -> `source_unobserved`)
      9. Unverifiable / undeclared `missing_detail` (`unverifiable_question`)
      10. Client view unobserved while Broxy delivered (`client_visible_unobserved`, filter exonerated!)
    """
    with tempfile.TemporaryDirectory(dir=tmp_root) as raw_dir:
        base = Path(raw_dir)
        cli = create_fact_sim_broxy(base)
        trial_dir = base / "trial"
        trial_dir.mkdir(mode=0o700)
        counter_file = base / "calls.count"
        env = {
            "PATH": "/usr/bin:/bin",
            "XDG_STATE_HOME": str(trial_dir),
            "PILOT_BROXY": str(cli),
            "BROXY_FEEDBACK": "1",
            "BROXY_EFFICIENCY": "1",
            "SIM_UTC_DAY": "1000",
        }
        store = TrialStore.init(trial_dir, sample="lab", env=env, day=1000, day_provider=lambda: 1000)
        facts = FactTrialAdapter(store)
        arm = facts.arm("variant")

        def arm_env(stdout_text: str, *, refuse: bool = False) -> dict[str, str]:
            return {
                "PATH": "/usr/bin:/bin",
                "XDG_STATE_HOME": str(arm.root),
                "BROXY_FEEDBACK": "1",
                "BROXY_EFFICIENCY": "1",
                "SIM_UTC_DAY": "1000",
                "SIM_STDOUT": stdout_text,
                "SIM_IN_BYTES": "1200",
                "SIM_REFUSE": "1" if refuse else "0",
                "SIM_CALL_COUNTER": str(counter_file),
            }

        actions = BroxyActions(cli, env=arm_env("summary\n"))
        expected_cli_calls = 0
        previous = {}
        observed = []

        def check_step(expected):
            # Deltas only on isolated, single-writer synthetic data. Comparing
            # totals alone misses a swap between two scenarios.
            matrix = arm.load(required=True)["outcome_by_claim"]
            counts = {name: row["missing_detail"] for name, row in matrix.items()}
            observed.append(all(n - previous.get(name, 0) == int(name == expected)
                                for name, n in counts.items()) and expected in counts)
            previous.update(counts)

        # 1. new_question: pre-call condition satisfied, then post-call new question triggers drill.
        with arm.step(actions, conditions=[FactCondition.key_value("status", "ok")], day=1000) as s:
            s.observe_source("row 1 status=ok\n")
            s.call(["run", "--", "task"], env=arm_env("row 1 status=ok\n"))
            expected_cli_calls += 1
            s.observe_client_visible("row 1 status=ok\n")
            nq = s.record_new_question(claim=DetailClaim.MISSING_DETAIL)
            s.read(["log", "slice", "ref_1", "1..5"], reason=Reason.MISSING_DETAIL, env=arm_env("extra=99\n"))
            expected_cli_calls += 1
            s.mark_claim(s.lease.condition_handles[0], DetailClaim.NON_FORCED)
            s.mark_claim(nq, DetailClaim.MISSING_DETAIL)
            s.confirm_solved()
        s.observe_final_answer("status=ok and extra=99")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        check_step("new_question")
        # 2. absent_in_source: fact not in raw source at all.
        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("row 1 status=ok (no value field)\n")
            s.call(["run", "--", "task"], env=arm_env("row 1 status=ok\n"))
            expected_cli_calls += 1
            s.observe_client_visible("row 1 status=ok\n")
            s.read(["log", "grep", "ref_2", "cobalt"], reason=Reason.MISSING_DETAIL, env=arm_env("no matches\n"))
            expected_cli_calls += 1
            s.mark_unresolved()
        s.observe_final_answer("value not present")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        check_step("absent_in_source")
        # 3. lost_in_client: Broxy delivered fact, client truncated tail.
        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("header\nproof value=cobalt\n")
            s.call(["run", "--", "task"], env=arm_env("header\nproof value=cobalt\n"))
            expected_cli_calls += 1
            s.observe_client_visible("header\n[client truncated]\n")
            s.read(["log", "slice", "ref_3", "1..2"], reason=Reason.MISSING_DETAIL, env=arm_env("proof value=cobalt\n"))
            expected_cli_calls += 1
            s.confirm_solved()
        s.observe_final_answer("value=cobalt")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        check_step("lost_in_client")
        # 4. delivered_not_used: Broxy + client delivered fact, final answer missed it.
        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("proof value=cobalt\n")
            s.call(["run", "--", "task"], env=arm_env("proof value=cobalt\n"))
            expected_cli_calls += 1
            s.observe_client_visible("proof value=cobalt\n")
            s.read(["log", "slice", "ref_4", "1..2"], reason=Reason.MISSING_DETAIL, env=arm_env("proof value=cobalt\n"))
            expected_cli_calls += 1
            s.confirm_solved()
        s.observe_final_answer("value=crimson")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_WRONG, day=1000)

        check_step("delivered_not_used")
        # 5. success with redundant missing_detail drill.
        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("proof value=cobalt\n")
            s.call(["run", "--", "task"], env=arm_env("proof value=cobalt\n"))
            expected_cli_calls += 1
            s.observe_client_visible("proof value=cobalt\n")
            s.read(["log", "slice", "ref_5", "1..2"], reason=Reason.MISSING_DETAIL, env=arm_env("proof value=cobalt\n"))
            expected_cli_calls += 1
            s.confirm_solved()
        s.observe_final_answer("value=cobalt")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        check_step("success")
        # 6. TRUE lost_in_filter (digest compression drop), recovered via drill.
        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("noisy\nproof value=cobalt\n")
            s.call(["run", "--", "task"], env=arm_env("digest: 100 lines folded\n"))
            expected_cli_calls += 1
            s.observe_client_visible("digest: 100 lines folded\n")
            s.read(["log", "facts", "ref_6", "proof"], reason=Reason.MISSING_DETAIL, env=arm_env("proof value=cobalt\n"))
            expected_cli_calls += 1
            s.confirm_solved()
        s.observe_final_answer("value=cobalt")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        check_step("lost_in_filter")
        # 7. TRUE lost_in_filter (protection refusal on complete source), unrecovered.
        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("proof value=cobalt\n")
            s.call(["run", "--", "task"], env=arm_env("", refuse=True))
            expected_cli_calls += 1
            s.observe_client_visible("")
            s.read(["log", "slice", "ref_7", "1..2"], reason=Reason.MISSING_DETAIL, env=arm_env("", refuse=True))
            expected_cli_calls += 1
            s.mark_unresolved()
        s.observe_final_answer("unable to read")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_WRONG, day=1000)

        check_step("lost_in_filter")
        # 8. HONEST UNKNOWN (zero-rerun wall): source unobserved, Broxy first absent.
        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.call(["run", "--", "task"], env=arm_env("summary without field\n"))
            expected_cli_calls += 1
            s.observe_client_visible("summary without field\n")
            s.read(["log", "slice", "ref_8", "1..2"], reason=Reason.MISSING_DETAIL, env=arm_env("no field\n"))
            expected_cli_calls += 1
            s.mark_unresolved()
        s.observe_final_answer("missing")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        check_step("unknown")
        # 9. HONEST UNKNOWN (unverifiable / undeclared missing_detail).
        with arm.step(actions, conditions=[], day=1000) as s:
            s.call(["run", "--", "task"], env=arm_env("prose output\n"))
            expected_cli_calls += 1
            s.read(["log", "slice", "ref_9", "1..5"], reason=Reason.MISSING_DETAIL, env=arm_env("more prose\n"))
            expected_cli_calls += 1
            s.confirm_solved()
        s.lease.finish(verification=VerificationVerdict.UNVERIFIED, day=1000)

        check_step("unknown")
        # 10. HONEST UNKNOWN with filter exoneration: Broxy delivered fact, client unobserved.
        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("proof value=cobalt\n")
            s.call(["run", "--", "task"], env=arm_env("proof value=cobalt\n"))
            expected_cli_calls += 1
            # client_visible intentionally omitted!
            s.read(["log", "slice", "ref_10", "1..2"], reason=Reason.MISSING_DETAIL, env=arm_env("proof value=cobalt\n"))
            expected_cli_calls += 1
            s.confirm_solved()
        s.observe_final_answer("value=cobalt")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        check_step("unknown")
        actual_cli_calls = int(counter_file.read_text(encoding="utf-8"))
        fact_state = arm.load(required=True)
        trial_state = store.arm("variant").load()
        reconciled = fact_compare.reconcile_fact_arm_with_trial(fact_state, trial_state, day=1000)
        eff_window, _ = pilot.efficiency(arm.root, env, 1000)
        detail_reads = sum(row.get("missing_detail", 0)
                           for row in eff_window["counts"]["drill_reasons"].values())

        return {
            "minimal_pairs": run_minimal_pair_matrix(),
            "call_count_matched": actual_cli_calls == expected_cli_calls,
            "expected_cli_calls": expected_cli_calls,
            "actual_cli_calls": actual_cli_calls,
            "missing_detail_reads": detail_reads,
            "checked_steps": len(observed),
            "matched_steps": sum(observed),
            "missing_detail_summary": reconciled["missing_detail"],
            "filter_loss_diagnostics": reconciled["filter_loss_diagnostics"],
            "trial_reconciliation": reconciled["trial_reconciliation"],
            "blind_spots": reconciled["blind_spots"],
        }


if __name__ == "__main__":
    tmp_dir = os.environ.get("TMPDIR", "/tmp")
    result = run_attribution_benchmark(tmp_dir)
    print(json.dumps(result, indent=2, sort_keys=True))
    ok = (
        result["minimal_pairs"]["passed"] == result["minimal_pairs"]["total_pairs"]
        and result["call_count_matched"]
        and result["missing_detail_reads"] == result["checked_steps"] == result["matched_steps"] == 10
        and result["missing_detail_summary"]["proven_filter_loss"] == 2
        and result["missing_detail_summary"]["proven_false_accusations"] == 5
        and result["missing_detail_summary"]["filter_exonerated_unknown"] == 1
        and result["missing_detail_summary"]["filter_possible_unknown"] == 2
    )
    raise SystemExit(0 if ok else 1)
