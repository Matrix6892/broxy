"""Unit and optional real-CLI tests for `tools/log_lookup.py` and `tools/log_lookup_matrix.py`."""

from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import log_lookup as ll
import log_lookup_matrix as llm


class LookupSpecAndRoutingTests(unittest.TestCase):
    def test_strategy_selection_maps_each_question_class_to_its_optimal_command(self) -> None:
        ref = "{{ref:log_demo}}"
        p_facts = ll.choose_initial_call(ref, ll.LookupSpec.key_fields("k01", ("status", "value")))
        self.assertEqual(p_facts.op, ll.LookupOp.FACTS_PROJECTED)
        self.assertEqual(p_facts.args[:6], ("log", "facts", "--field", "status", "--field", "value"))
        self.assertEqual(p_facts.args[-3:], ("--", ref, "k01"))

        p_grep = ll.choose_initial_call(ref, ll.LookupSpec.exact_text("error[E0308]"))
        self.assertEqual(p_grep.op, ll.LookupOp.GREP_VIEW)
        self.assertIn("-C", p_grep.args)
        self.assertEqual(p_grep.args[p_grep.args.index("-C") + 1], "0")
        self.assertEqual(p_grep.args[-1], r"error\[E0308\]")

        p_regex = ll.choose_initial_call(
            ref, ll.LookupSpec.exact_text(r"error\[E0(308|425)\]", regex=True)
        )
        self.assertEqual(p_regex.args[-1], r"error\[E0(308|425)\]")

        p_ctx = ll.choose_initial_call(ref, ll.LookupSpec.context_window("Traceback", context=4))
        self.assertEqual(p_ctx.op, ll.LookupOp.GREP_VIEW)
        self.assertEqual(p_ctx.args[p_ctx.args.index("-C") + 1], "4")

        p_slice = ll.choose_initial_call(ref, ll.LookupSpec.addressed_slice(51, 64))
        self.assertEqual(p_slice.op, ll.LookupOp.SLICE_BUDGET)
        self.assertEqual(p_slice.args[-2:], (ref, "51..64"))

        p_raw = ll.choose_initial_call(ref, ll.LookupSpec.addressed_slice(42, 42, raw=True))
        self.assertEqual(p_raw.op, ll.LookupOp.SLICE_RAW)
        self.assertIn("--raw", p_raw.args)

    def test_validation_rejects_bad_inputs_without_echoing_private_markers(self) -> None:
        canary = "canary_marker_7731"
        for bad_call in (
            lambda: ll.LookupSpec.key_fields("", ("status",)),
            lambda: ll.LookupSpec.key_fields(f"{canary}\nline2", ("status",)),
            lambda: ll.LookupSpec.key_fields(canary, ()),
            lambda: ll.LookupSpec.key_fields("k1", (canary, canary)),
            lambda: ll.LookupSpec.key_fields("k1", (f" {canary}",)),
            lambda: ll.LookupSpec.exact_text(""),
            lambda: ll.LookupSpec.exact_text(f"{canary}\x00nul"),
            lambda: ll.LookupSpec.context_window("err", context=0),
            lambda: ll.LookupSpec.addressed_slice(0, 5),
            lambda: ll.LookupSpec.addressed_slice(10, 5),
        ):
            with self.assertRaises(ValueError) as ctx:
                bad_call()
            self.assertNotIn(canary, str(ctx.exception))


class NoticeParsingAndBoundedFallbackTests(unittest.TestCase):
    def test_parses_broxy_stderr_notices_and_line_pointers(self) -> None:
        stderr = (
            b"broxy: long value truncated at line 29, next: broxy log slice --raw '{{ref:log_1}}' 29..29"
            b" | ambiguous: conflicting field #1 at lines 3, 8"
            b" | match limit, reuse key: broxy log facts --field \"$field1\" --from 44 -C 4 --max-bytes 16384 --limit 50 -- '{{ref:log_1}}' \"$key\"\n"
        )
        parsed = ll.parse_notices(stderr)
        self.assertIn(ll.NoticeKind.LONG_VALUE, parsed.kinds)
        self.assertIn(ll.NoticeKind.AMBIGUOUS, parsed.kinds)
        self.assertIn(ll.NoticeKind.MATCH_LIMIT, parsed.kinds)
        self.assertEqual(parsed.long_value_lines, (29,))
        self.assertEqual(parsed.ambiguous_lines, (3, 8))
        self.assertEqual(parsed.next_from, 44)
        self.assertEqual(parsed.next_slice_range, (29, 29, True))

    def test_long_value_notice_triggers_single_raw_line_slice_and_counts_all_bytes(self) -> None:
        calls: list[tuple[str, ...]] = []

        def fake_runner(args, _env):
            calls.append(tuple(args))
            if len(calls) == 1:
                return ll.CliOutput(
                    0,
                    b"19: [event k01] status=ok\n29: [proof k01] note=long...\n",
                    b"broxy: long value truncated at line 29, next: broxy log slice --raw '{{ref:log_x}}' 29..29\n",
                )
            return ll.CliOutput(0, b"proof k01 note=full_untruncated_value_here\n", b"")

        res = ll.execute_lookup(
            fake_runner,
            "{{ref:log_x}}",
            ll.LookupSpec.key_fields("k01", ("status", "note")),
            budget=ll.LookupBudget(max_calls=3, max_total_bytes=4096),
        )
        self.assertEqual(res.status, ll.LookupStatus.COMPLETE_WITH_FALLBACK)
        self.assertEqual(res.calls, 2)
        self.assertEqual(res.failed_calls, 1)
        self.assertFalse(res.first_pass)
        self.assertGreater(res.total_bytes, res.first_bytes)
        self.assertEqual(calls[1], ("log", "slice", "--raw", "--", "{{ref:log_x}}", "29..29"))
        summary = res.to_summary_dict()
        serialized = json.dumps(summary)
        self.assertNotIn("k01", serialized)
        self.assertNotIn("full_untruncated_value_here", serialized)

    def test_budget_hard_cap_prevents_unbounded_paging_loops(self) -> None:
        def endless_pages(_args, _env):
            return ll.CliOutput(
                0,
                b"1: [event k01] status=ok\n",
                b"broxy: match limit, reuse key: broxy log facts --from 10 -C 4 --max-bytes 16384 --limit 1 -- '{{ref:log_x}}' \"$key\"\n",
            )

        res = ll.execute_lookup(
            endless_pages,
            "{{ref:log_x}}",
            ll.LookupSpec.key_fields("k01", ("status",), limit=1),
            budget=ll.LookupBudget(max_calls=2, max_total_bytes=4096),
        )
        self.assertEqual(res.calls, 2)
        self.assertEqual(res.status, ll.LookupStatus.BUDGET_EXHAUSTED)

    def test_no_matches_on_key_fields_does_bounded_grep_fallback_then_stops(self) -> None:
        calls: list[tuple[str, ...]] = []

        def fake_runner(args, _env):
            calls.append(tuple(args))
            if args[:2] == ("log", "facts"):
                return ll.CliOutput(0, b"", b"broxy: no matches\n")
            return ll.CliOutput(0, b'12: id=99 message="k01 mentioned in free text"\n', b"")

        res = ll.execute_lookup(
            fake_runner,
            "{{ref:log_x}}",
            ll.LookupSpec.key_fields("k01", ("status",)),
            budget=ll.LookupBudget(max_calls=3, max_total_bytes=4096),
        )
        self.assertEqual(res.status, ll.LookupStatus.COMPLETE_WITH_FALLBACK)
        self.assertEqual(res.calls, 2)
        self.assertEqual(calls[1][:4], ("log", "grep", "-C", "0"))


class RealCliIntegrationTests(unittest.TestCase):
    def test_full_matrix_when_cli_env_supplied(self) -> None:
        cli_env = os.environ.get("BROXY_TEST_CLI")
        if not cli_env:
            self.skipTest("set BROXY_TEST_CLI to run real-CLI matrix verification")
        result = llm.measure(Path(cli_env), facts=True, session_cli=None, include_strategy=True)
        strat = result["strategy_benchmark"]
        # 1. Core exact key+fields class achieves >=10x reduction vs oracle_slice AND grep -C 3!
        kf = strat["suites"]["key_fields"]["policies"]
        self.assertEqual(kf["strategy_router"]["verified"], kf["strategy_router"]["tasks"])
        self.assertGreaterEqual(
            kf["oracle_slice"]["total_bytes"] / kf["strategy_router"]["total_bytes"], 10.0
        )
        self.assertGreaterEqual(
            kf["always_grep_c3"]["total_bytes"] / kf["strategy_router"]["total_bytes"], 10.0
        )
        # 2. Exact text class: grep beats blind facts decisively (lower bytes & fewer calls).
        et = strat["suites"]["exact_text"]["policies"]
        self.assertEqual(et["strategy_router"]["verified"], et["strategy_router"]["tasks"])
        self.assertLess(et["strategy_router"]["total_bytes"], et["always_facts"]["total_bytes"])
        self.assertLess(et["always_grep_c0"]["calls"], et["always_facts"]["calls"])
        # 3. Context window class: grep -C beats both blind facts and grep -C 0.
        cw = strat["suites"]["context_window"]["policies"]
        self.assertEqual(cw["strategy_router"]["verified"], cw["strategy_router"]["tasks"])
        self.assertLess(cw["strategy_router"]["calls"], cw["always_grep_c0"]["calls"])
        self.assertLess(cw["strategy_router"]["calls"], cw["always_facts"]["calls"])
        # 4. Addressed slice class: slice beats both grep and facts.
        sl = strat["suites"]["addressed_slice"]["policies"]
        self.assertEqual(sl["strategy_router"]["verified"], sl["strategy_router"]["tasks"])
        self.assertLess(sl["strategy_router"]["total_bytes"], sl["always_grep_c0"]["total_bytes"])
        # 5. Physical floor limit honestly stays below 10x on short d=0 rows.
        lim = strat["suites"]["limits_and_counterexamples"]["subcases"]["short_d0_floor"]
        self.assertLess(lim["oracle_vs_router_ratio"], 2.0)
        # 6. Rust efficiency accounting reconciles log_facts separately from grep_view!
        eff = strat["efficiency_reconciliation"]
        self.assertEqual(eff["status"], "complete")
        self.assertEqual(eff["unattributed_calls"], 0)
        self.assertTrue(eff["exact_match"])


if __name__ == "__main__":
    unittest.main()
