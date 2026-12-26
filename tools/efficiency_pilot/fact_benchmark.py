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
from scenario import create_sim_broxy as create_fact_sim_broxy  # noqa: E402
from step_ledger import TrialStore  # noqa: E402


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
        counter_file = base / "invocations.count"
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
                "SIM_REFUSE_PRESENTATION": "1" if refuse else "0",
                "SIM_CALL_COUNTER": "1",
            }

        actions = BroxyActions(cli, env=arm_env("summary\n"))
        expected_calls = b"PL" * 10  # One command and one log read for every fixture.
        previous = {}
        observed = []

        expected_ops = {}

        def check_step(session, expected, answer, op, size, unknown=None):
            # Deltas only on isolated, single-writer synthetic data. Comparing
            # totals alone misses a swap between two scenarios.
            matrix = arm.load(required=True)["outcome_by_claim"]
            counts = {name: row["missing_detail"] for name, row in matrix.items()}
            deltas = {name: n - previous.get(name, 0) for name, n in counts.items()}
            declared = [(c.outcome, c.final_answer_state, c.unknown_reason)
                        for c in session.lease.last_classifications if c.claim == "missing_detail"]
            # Model the original efficiency1 operation vocabulary. An enhanced
            # reader must never reinterpret old grep_view records as facts.
            attempts, volume = expected_ops.get(op, (0, 0))
            expected_ops[op] = (attempts + 1, volume + size)
            window, _ = pilot.efficiency(arm.root, env, 1000)
            actual_ops = {name: (entry["calls"], entry["output_bytes"])
                          for name, entry in window["counts"]["operations"].items() if name != "run"}
            observed.append({k: v for k, v in deltas.items() if v} == {expected: 1}
                            and declared == [(expected, answer, unknown)]
                            and actual_ops == expected_ops)
            previous.update(counts)

        # 1. new_question: pre-call condition satisfied, then post-call new question triggers drill.
        with arm.step(actions, conditions=[FactCondition.key_value("status", "ok")], day=1000) as s:
            s.observe_source("row 1 status=ok\n")
            s.call(["run", "--", "task"], env=arm_env("row 1 status=ok\n"))
            s.observe_client_visible("row 1 status=ok\n")
            nq = s.record_new_question(claim=DetailClaim.MISSING_DETAIL)
            s.read(["log", "slice", "ref_1", "1..5"], reason=Reason.MISSING_DETAIL, env=arm_env("extra=99\n"))
            s.mark_claim(s.lease.condition_handles[0], DetailClaim.NON_FORCED)
            s.mark_claim(nq, DetailClaim.MISSING_DETAIL)
            s.confirm_solved()
        s.observe_final_answer("status=ok and extra=99")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        check_step(s, "new_question", "unknown", "slice", 9)
        # 2. absent_in_source: fact not in raw source at all.
        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("row 1 status=ok (no value field)\n")
            s.call(["run", "--", "task"], env=arm_env("row 1 status=ok\n"))
            s.observe_client_visible("row 1 status=ok\n")
            s.read(["log", "grep", "ref_2", "cobalt"], reason=Reason.MISSING_DETAIL, env=arm_env("no matches\n"))
            s.mark_unresolved()
        s.observe_final_answer("value not present")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        check_step(s, "absent_in_source", "absent", "grep", 11)
        # 3. lost_in_client: Broxy delivered fact, client truncated tail.
        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("header\nproof value=cobalt\n")
            s.call(["run", "--", "task"], env=arm_env("header\nproof value=cobalt\n"))
            s.observe_client_visible("header\n[client truncated]\n")
            s.read(["log", "slice", "ref_3", "1..2"], reason=Reason.MISSING_DETAIL, env=arm_env("proof value=cobalt\n"))
            s.confirm_solved()
        s.observe_final_answer("value=cobalt")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        check_step(s, "lost_in_client", "present", "slice", 19)
        # 4. delivered_not_used: Broxy + client delivered fact, final answer missed it.
        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("proof value=cobalt\n")
            s.call(["run", "--", "task"], env=arm_env("proof value=cobalt\n"))
            s.observe_client_visible("proof value=cobalt\n")
            s.read(["log", "slice", "ref_4", "1..2"], reason=Reason.MISSING_DETAIL, env=arm_env("proof value=cobalt\n"))
            s.confirm_solved()
        s.observe_final_answer("value=crimson")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_WRONG, day=1000)

        check_step(s, "delivered_not_used", "absent", "slice", 19)
        # 5. success with redundant missing_detail drill.
        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("proof value=cobalt\n")
            s.call(["run", "--", "task"], env=arm_env("proof value=cobalt\n"))
            s.observe_client_visible("proof value=cobalt\n")
            s.read(["log", "slice", "ref_5", "1..2"], reason=Reason.MISSING_DETAIL, env=arm_env("proof value=cobalt\n"))
            s.confirm_solved()
        s.observe_final_answer("value=cobalt")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        check_step(s, "success", "present", "slice", 19)
        # 6. TRUE lost_in_filter (digest compression drop), recovered via drill.
        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("noisy\nproof value=cobalt\n")
            s.call(["run", "--", "task"], env=arm_env("digest: 100 lines folded\n"))
            s.observe_client_visible("digest: 100 lines folded\n")
            s.read(["log", "facts", "ref_6", "proof"], reason=Reason.MISSING_DETAIL, env=arm_env("proof value=cobalt\n"))
            s.confirm_solved()
        s.observe_final_answer("value=cobalt")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        check_step(s, "lost_in_filter", "present", "grep_view", 19)
        # 7. TRUE lost_in_filter (protection refusal on complete source), unrecovered.
        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("proof value=cobalt\n")
            s.call(["run", "--", "task"], env=arm_env("", refuse=True))
            s.observe_client_visible("")
            s.read(["log", "slice", "ref_7", "1..2"], reason=Reason.MISSING_DETAIL, env=arm_env("", refuse=True))
            s.mark_unresolved()
        s.observe_final_answer("unable to read")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_WRONG, day=1000)

        check_step(s, "lost_in_filter", "absent", "slice", 0)
        # 8. HONEST UNKNOWN (zero-rerun wall): source unobserved, Broxy first absent.
        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.call(["run", "--", "task"], env=arm_env("summary without field\n"))
            s.observe_client_visible("summary without field\n")
            s.read(["log", "slice", "ref_8", "1..2"], reason=Reason.MISSING_DETAIL, env=arm_env("no field\n"))
            s.mark_unresolved()
        s.observe_final_answer("missing")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        check_step(s, "unknown", "absent", "slice", 9, "source_unobserved")
        # 9. HONEST UNKNOWN (unverifiable / undeclared missing_detail).
        with arm.step(actions, conditions=[], day=1000) as s:
            s.call(["run", "--", "task"], env=arm_env("prose output\n"))
            s.read(["log", "slice", "ref_9", "1..5"], reason=Reason.MISSING_DETAIL, env=arm_env("more prose\n"))
            s.confirm_solved()
        s.lease.finish(verification=VerificationVerdict.UNVERIFIED, day=1000)

        check_step(s, "unknown", "unknown", "slice", 11, "unverifiable_question")
        # 10. HONEST UNKNOWN with filter exoneration: Broxy delivered fact, client unobserved.
        with arm.step(actions, conditions=[FactCondition.key_value("value", "cobalt")], day=1000) as s:
            s.observe_source("proof value=cobalt\n")
            s.call(["run", "--", "task"], env=arm_env("proof value=cobalt\n"))
            # client_visible intentionally omitted!
            s.read(["log", "slice", "ref_10", "1..2"], reason=Reason.MISSING_DETAIL, env=arm_env("proof value=cobalt\n"))
            s.confirm_solved()
        s.observe_final_answer("value=cobalt")
        s.lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, day=1000)

        check_step(s, "unknown", "present", "slice", 19, "client_visible_unobserved")
        observed_calls = counter_file.read_bytes()
        fact_state = arm.load(required=True)
        trial_state = store.arm("variant").load()
        reconciled = fact_compare.reconcile_fact_arm_with_trial(fact_state, trial_state, day=1000)
        eff_window, _ = pilot.efficiency(arm.root, env, 1000)
        detail_reads = sum(row.get("missing_detail", 0)
                           for row in eff_window["counts"]["drill_reasons"].values())

        return {
            "minimal_pairs": run_minimal_pair_matrix(),
            "call_count_matched": len(observed_calls) == len(expected_calls),
            "call_sequence_matched": observed_calls == expected_calls,
            "expected_cli_calls": len(expected_calls),
            "actual_cli_calls": len(observed_calls),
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
        and result["call_sequence_matched"]
        and result["missing_detail_reads"] == result["checked_steps"] == result["matched_steps"] == 10
        and result["missing_detail_summary"]["proven_filter_loss"] == 2
        and result["missing_detail_summary"]["proven_false_accusations"] == 5
        and result["missing_detail_summary"]["filter_exonerated_unknown"] == 1
        and result["missing_detail_summary"]["filter_possible_unknown"] == 2
    )
    raise SystemExit(0 if ok else 1)
