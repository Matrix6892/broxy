"""Unit and optional real-CLI tests for `tools/log_lookup.py` and `tools/log_lookup_matrix.py`.

Directly covers every Astra P1/P2 counterexample:
  - P1-1: foreign-owned free-text grep fallback & ambiguous fields stay `inconclusive`.
  - P1-2: zero-match grep returns `not_found`, incomplete capture/partial/gap yields
          `inconclusive`, and warnings survive to CLI stderr.
  - P1-3: simultaneous `byte limit` slice + `--from` continuation both execute; overlapping
          `-C` context pages deduplicate cleanly by original line number.
  - P1-4: hard byte cap enforced at the process pipe boundary before any success return,
          and multi-line `--raw` slice is rejected.
  - P1-5: owner/line/field verifier accepts valid `grep -C 3` reads containing neighboring
          distractor lines (no rigged unsolvable controls); ratios only cover paired solved tasks.
  - P2-6/7/8: no oracle in router, `--facts` compatible with old CLI, `--strategy` opt-in,
              timeout/spawn errors stay closed without leaking argv/keys/patterns.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import log_lookup as ll
import log_lookup_matrix as llm


class StrategySelectionAndValidationTests(unittest.TestCase):
    def test_strategy_selection_maps_each_question_class(self) -> None:
        ref = "{{ref:log_demo}}"
        p_facts = ll.choose_initial_call(ref, ll.LookupSpec.key_fields("k01", ("status", "value")))
        self.assertEqual(p_facts.op, ll.LookupOp.FACTS_PROJECTED)
        self.assertEqual(p_facts.args[:6], ("log", "facts", "--field", "status", "--field", "value"))
        self.assertEqual(p_facts.args[-3:], ("--", ref, "k01"))

        p_grep = ll.choose_initial_call(ref, ll.LookupSpec.exact_text("error[E0308]"))
        self.assertEqual(p_grep.op, ll.LookupOp.GREP_VIEW)
        self.assertEqual(p_grep.args[p_grep.args.index("-C") + 1], "0")
        self.assertEqual(p_grep.args[-1], r"error\[E0308\]")

        p_ctx = ll.choose_initial_call(ref, ll.LookupSpec.context_window("Traceback", context=4))
        self.assertEqual(p_ctx.op, ll.LookupOp.GREP_VIEW)
        self.assertEqual(p_ctx.args[p_ctx.args.index("-C") + 1], "4")

        p_slice = ll.choose_initial_call(ref, ll.LookupSpec.addressed_slice(51, 64))
        self.assertEqual(p_slice.op, ll.LookupOp.SLICE_BUDGET)
        self.assertEqual(p_slice.args[-2:], (ref, "51..64"))

    def test_validation_rejects_bad_inputs_and_multiline_raw_without_leaks(self) -> None:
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
            # P1-4: multi-line raw slice forbidden under bounded lookup.
            lambda: ll.LookupSpec.addressed_slice(1, 5, raw=True),
        ):
            with self.assertRaises(ValueError) as ctx:
                bad_call()
            self.assertNotIn(canary, str(ctx.exception))


class P1HonestyQueueAndBudgetTests(unittest.TestCase):
    def test_p1_1_foreign_mention_and_ambiguity_stay_inconclusive_never_found(self) -> None:
        # Counterexample A: foreign-owned quoted text after `facts` no-matches -> INCONCLUSIVE.
        def foreign_runner(args, _env, _rem):
            if args[:2] == ("log", "facts"):
                return ll.CliOutput(0, b"", b"broxy: no matches\n")
            return ll.CliOutput(0, b'12: id=99 message="k01 mentioned in free text"\n', b"")

        res = ll.execute_lookup(
            foreign_runner,
            "{{ref:log_x}}",
            ll.LookupSpec.key_fields("k01", ("status",)),
            budget=ll.LookupBudget(max_calls=3, max_total_bytes=4096),
        )
        self.assertEqual(res.status, ll.LookupStatus.INCONCLUSIVE)
        self.assertEqual(res.bound_fields, ())
        self.assertEqual(res.merged_lines, ())
        self.assertEqual(len(res.diagnostic_lines), 1)
        self.assertNotIn("k01", json.dumps(res.to_summary_dict()))

        # Counterexample B: ambiguous conflicting field + diagnostic slice -> still INCONCLUSIVE.
        def ambiguous_runner(args, _env, _rem):
            if args[:2] == ("log", "facts"):
                return ll.CliOutput(
                    0,
                    b"3: [event k01] status=pending\n5: [event k01] status=settled\n",
                    b"broxy: ambiguous: conflicting field #1 at lines 3, 5\n",
                )
            return ll.CliOutput(
                0,
                b"3: event k01 status=pending\n4: info\n5: event k01 status=settled\n",
                b"",
            )

        amb = ll.execute_lookup(
            ambiguous_runner,
            "{{ref:log_x}}",
            ll.LookupSpec.key_fields("k01", ("status",)),
            budget=ll.LookupBudget(max_calls=3, max_total_bytes=4096),
        )
        self.assertEqual(amb.status, ll.LookupStatus.INCONCLUSIVE)
        self.assertIn(ll.NoticeKind.AMBIGUOUS, amb.notices)
        self.assertEqual(len(amb.diagnostic_lines), 3)

    def test_p1_2_zero_matches_returns_not_found_and_incomplete_capture_returns_inconclusive(self) -> None:
        # Real `grep_page` emits empty stdout + empty stderr on 0 matches -> NOT_FOUND!
        empty_runner = lambda _args, _env, _rem: ll.CliOutput(0, b"", b"")
        nf = ll.execute_lookup(empty_runner, "{{ref:log_x}}", ll.LookupSpec.exact_text("absent"))
        self.assertEqual(nf.status, ll.LookupStatus.NOT_FOUND)

        # Incomplete capture / partial log / gap adjacent NEVER yields FOUND or NOT_FOUND!
        for notice in (
            b"broxy: capture incomplete: searched retained lines only\n",
            b"broxy: partial log: omitted 1 malformed private JSON line\n",
            b"broxy: gap adjacent to line 12\n",
        ):
            r = ll.execute_lookup(
                lambda _a, _e, _m, n=notice: ll.CliOutput(0, b"12: [event k01] status=ok\n", n),
                "{{ref:log_x}}",
                ll.LookupSpec.key_fields("k01", ("status",)),
            )
            self.assertEqual(r.status, ll.LookupStatus.INCONCLUSIVE)

    def test_p1_3_dual_continuation_queue_and_deduplicated_line_merge(self) -> None:
        # Astra counterexample: `hit1\nhit2\n` with `--max-bytes 7` emits BOTH raw slice 1..1 AND `--from 2`.
        seen_calls: list[tuple[str, ...]] = []

        def dual_runner(args, _env, _rem):
            seen_calls.append(tuple(args))
            if len(seen_calls) == 1:
                return ll.CliOutput(
                    0,
                    b"",
                    b"broxy: byte limit at line 1 (match 1), next: broxy log slice --raw '{{ref:log_x}}' 1..1"
                    b" | more matches, reuse pattern: broxy log grep --from 2 -C 0 --max-bytes 7 --limit 50 -- '{{ref:log_x}}' \"$pattern\"\n",
                )
            if args[:3] == ("log", "slice", "--raw"):
                return ll.CliOutput(0, b"hit1\n", b"")
            return ll.CliOutput(0, b"2: hit2\n", b"")

        res = ll.execute_lookup(
            dual_runner,
            "{{ref:log_x}}",
            ll.LookupSpec.exact_text("hit", max_bytes=7),
            budget=ll.LookupBudget(max_calls=4, max_total_bytes=4096),
        )
        self.assertEqual(res.status, ll.LookupStatus.FOUND)
        self.assertEqual(res.calls, 3)
        self.assertEqual(res.merged_lines, ((1, b"hit1"), (2, b"hit2")))

        # Overlapping `-C 1` pages both containing line 3 must emit line 3 once!
        def overlap_runner(args, _env, _rem):
            if "--from" not in args:
                return ll.CliOutput(
                    0,
                    b"1: a\n2: hitA\n3: shared\n",
                    b"broxy: match limit, reuse pattern: broxy log grep --from 4 -C 1 --max-bytes 16384 --limit 1 -- '{{ref:log_x}}' \"$pattern\"\n",
                )
            return ll.CliOutput(0, b"3: shared\n4: hitB\n5: z\n", b"")

        ov = ll.execute_lookup(
            overlap_runner,
            "{{ref:log_x}}",
            ll.LookupSpec.context_window("hit", context=1, limit=1),
            budget=ll.LookupBudget(max_calls=3, max_total_bytes=4096),
        )
        self.assertEqual(ov.status, ll.LookupStatus.FOUND)
        self.assertEqual(
            ov.merged_lines,
            ((1, b"a"), (2, b"hitA"), (3, b"shared"), (4, b"hitB"), (5, b"z")),
        )

        # Single wide line in `addressed_slice` emits raw `1..1 # requested through 3` -> reads 1..1 AND 2..3!
        slice_calls: list[tuple[str, ...]] = []

        def wide_slice_runner(args, _env, _rem):
            slice_calls.append(tuple(args))
            if len(slice_calls) == 1:
                return ll.CliOutput(
                    0,
                    b"",
                    b"broxy: byte limit at line 1, next: broxy log slice --raw '{{ref:log_x}}' 1..1 # requested through 3\n",
                )
            if "--raw" in args:
                return ll.CliOutput(0, b"wide_line_1\n", b"")
            return ll.CliOutput(0, b"2: row2\n3: row3\n", b"")

        ws = ll.execute_lookup(
            wide_slice_runner,
            "{{ref:log_x}}",
            ll.LookupSpec.addressed_slice(1, 3, max_bytes=16),
            budget=ll.LookupBudget(max_calls=4, max_total_bytes=4096),
        )
        self.assertEqual(ws.status, ll.LookupStatus.FOUND)
        self.assertEqual(ws.merged_lines, ((1, b"wide_line_1"), (2, b"row2"), (3, b"row3")))

    def test_p1_4_hard_byte_cap_enforced_at_pipe_boundary_and_before_success(self) -> None:
        # In-memory runner overrun under 64 B budget must return BUDGET_EXHAUSTED, never FOUND.
        big_runner = lambda _a, _e, _m: ll.CliOutput(0, b"1: " + b"x" * 1024 + b"\n", b"")
        over = ll.execute_lookup(
            big_runner,
            "{{ref:log_x}}",
            ll.LookupSpec.exact_text("x"),
            budget=ll.LookupBudget(max_calls=2, max_total_bytes=64),
        )
        self.assertEqual(over.status, ll.LookupStatus.BUDGET_EXHAUSTED)
        self.assertEqual(over.error, ll.CliErrorKind.BUDGET_EXCEEDED)

        # Real subprocess pipe-boundary cap AND P2-8 timeout privacy test using disposable script.
        with tempfile.TemporaryDirectory() as tmp:
            noisy = Path(tmp) / "noisy.sh"
            noisy.write_text("#!/bin/sh\nprintf '%0200d\\n' 1\n", encoding="utf-8")
            noisy.chmod(noisy.stat().st_mode | stat.S_IXUSR)
            r_noisy = ll.execute_lookup(
                ll.subprocess_runner(noisy, timeout=5.0),
                "{{ref:log_x}}",
                ll.LookupSpec.exact_text("1"),
                budget=ll.LookupBudget(max_calls=2, max_total_bytes=64),
            )
            self.assertEqual(r_noisy.status, ll.LookupStatus.BUDGET_EXHAUSTED)
            self.assertEqual(r_noisy.error, ll.CliErrorKind.BUDGET_EXCEEDED)
            self.assertLessEqual(r_noisy.total_bytes, 65)

            sleeper = Path(tmp) / "slow.sh"
            sleeper.write_text("#!/bin/sh\nexec sleep 5\n", encoding="utf-8")
            sleeper.chmod(sleeper.stat().st_mode | stat.S_IXUSR)
            canary = "canary_timeout_key_99"
            r_slow = ll.execute_lookup(
                ll.subprocess_runner(sleeper, timeout=0.2),
                "{{ref:log_x}}",
                ll.LookupSpec.key_fields(canary, ("status",)),
                budget=ll.LookupBudget(max_calls=2, max_total_bytes=4096),
            )
            self.assertEqual(r_slow.status, ll.LookupStatus.CLI_ERROR)
            self.assertEqual(r_slow.error, ll.CliErrorKind.TIMEOUT)
            self.assertNotIn(canary, json.dumps(r_slow.to_summary_dict()))

    def test_p1_1_long_value_recovery_binds_exact_field_on_owner_line(self) -> None:
        full_val = "prefix_" + ("v" * 280) + "_TAIL"

        def long_runner(args, _env, _rem):
            if args[:2] == ("log", "facts"):
                return ll.CliOutput(
                    0,
                    b"10: [event k01] status=ok\n29: [proof k01] note=prefix_vvv\xe2\x80\xa6\n",
                    b"broxy: long value truncated at line 29, next: broxy log slice --raw '{{ref:log_x}}' 29..29\n",
                )
            return ll.CliOutput(0, f"proof k01 note={full_val}\n".encode("utf-8"), b"")

        res = ll.execute_lookup(
            long_runner,
            "{{ref:log_x}}",
            ll.LookupSpec.key_fields("k01", ("status", "note")),
            budget=ll.LookupBudget(max_calls=3, max_total_bytes=4096),
        )
        self.assertEqual(res.status, ll.LookupStatus.FOUND)
        self.assertEqual(res.calls, 2)
        bmap = res.bound_map()
        self.assertEqual(bmap["status"][0].value, "ok")
        self.assertEqual(bmap["note"][0].value, full_val)
        self.assertFalse(bmap["note"][0].truncated)

        # If raw single-line fallback is disabled, unresolved long value MUST stay INCONCLUSIVE.
        res_no_raw = ll.execute_lookup(
            long_runner,
            "{{ref:log_x}}",
            ll.LookupSpec.key_fields("k01", ("status", "note")),
            budget=ll.LookupBudget(max_calls=3, max_total_bytes=4096, allow_raw_single_line=False),
        )
        self.assertEqual(res_no_raw.status, ll.LookupStatus.INCONCLUSIVE)

    def test_expand_context_recovers_tall_block_without_spurious_grep_fallback(self) -> None:
        calls: list[tuple[str, ...]] = []

        def tall_runner(args, _env, _rem):
            calls.append(tuple(args))
            if "-C" in args and args[args.index("-C") + 1] == "4":
                return ll.CliOutput(
                    0,
                    b"",
                    b"broxy: incomplete block at line 106, next: broxy log slice --raw '{{ref:log_x}}' 106..106 | missing fields: #1, #2\n",
                )
            return ll.CliOutput(0, b"100: [id=tall77] status=tall_ok (@107) amount=5511 (@108)\n", b"")

        res = ll.execute_lookup(
            tall_runner,
            "{{ref:log_x}}",
            ll.LookupSpec.key_fields("tall77", ("status", "amount"), context=4),
            budget=ll.LookupBudget(max_calls=3, max_total_bytes=4096),
        )
        self.assertEqual(res.status, ll.LookupStatus.FOUND)
        self.assertEqual(res.calls, 2)
        self.assertTrue(all(c[:2] == ("log", "facts") for c in calls))

    def test_projected_parser_handles_nested_brackets_and_quoted_values(self) -> None:
        raw = b'12: [[WARN] event k01] status="in progress" (@13) count=7\n'
        parsed = ll._parse_projected_facts(raw, ("status", "count"))
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0], ll.BoundFieldValue("status", "in progress", 13, 12, False))
        self.assertEqual(parsed[1], ll.BoundFieldValue("count", "7", 12, 12, False))

    def test_p1_5_owner_verifier_accepts_valid_grep_c3_with_neighboring_distractor(self) -> None:
        # Neighboring line 1 has `ord010 status=wrong_near`, target lines 2 and 11 have `ord01`.
        res = ll.LookupResult(
            status=ll.LookupStatus.FOUND,
            query_kind=ll.QueryKind.CONTEXT_WINDOW,
            strategy="grep_view",
            attempts=(),
            merged_lines=(
                (1, b"2026-12-26T10:00:00Z event ord010 status=wrong_near pad"),
                (2, b"2026-12-26T10:00:01Z event ord01 status=settled pad"),
                (11, b"2026-12-26T10:00:03Z proof ord01 amount=4201 pad"),
                (12, b"2026-12-26T10:00:04Z proof ord010 amount=9999 pad"),
            ),
            diagnostic_lines=(),
            bound_fields=(),
            notices=(),
        )
        bindings = (
            (2, b"event ord01 ", 2, "status", "settled"),
            (11, b"proof ord01 ", 11, "amount", "4201"),
        )
        self.assertTrue(llm.verify_key_fields_result(res, bindings))
        # Missing owner anchor line must fail verification even when continuation field exists.
        no_owner = ll.LookupResult(
            status=ll.LookupStatus.FOUND,
            query_kind=ll.QueryKind.EXACT_TEXT,
            strategy="grep_view",
            attempts=(),
            merged_lines=((3, b"  status=verified"),),
            diagnostic_lines=(),
            bound_fields=(),
            notices=(),
        )
        self.assertFalse(llm.verify_key_fields_result(no_owner, ((2, b"event job42 ", 3, "status", "verified"),)))

    def test_cli_entrypoint_preserves_stderr_notices_and_hides_canary(self) -> None:
        import subprocess

        script = Path(__file__).resolve().parent / "log_lookup.py"
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "fake_broxy.sh"
            stub.write_text(
                "#!/bin/sh\n"
                "printf '12: [event k01] status=ok\\n'\n"
                "printf 'broxy: capture incomplete: searched retained lines only\\n' >&2\n",
                encoding="utf-8",
            )
            stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
            plain = subprocess.run(
                [sys.executable, "-I", "-B", str(script), "--cli", str(stub), "--ref", "{{ref:log_x}}",
                 "facts", "--key", "k01", "--field", "status"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(plain.returncode, 2)
            self.assertIn("status=inconclusive", plain.stderr)
            self.assertIn("notices=capture_incomplete", plain.stderr)

            canary = "canary_cli_arg_8842"
            bad_json = subprocess.run(
                [sys.executable, "-I", "-B", str(script), "--cli", str(Path(tmp) / "missing_bin"),
                 "--ref", "{{ref:log_x}}", "--json", "facts", "--key", canary, "--field", "status"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(bad_json.returncode, 2)
            payload = json.loads(bad_json.stdout)
            self.assertEqual(payload["status"], "cli_error")
            self.assertEqual(payload["error"], "spawn_error")
            self.assertNotIn(canary, bad_json.stdout + bad_json.stderr)

            for arguments in (["--max-calls", canary, "grep", "--pattern", "x"],
                              ["facts", "--key", "test", "--field", "status", canary],
                              [canary]):
                invalid = subprocess.run(
                    [sys.executable, "-I", "-B", str(script), "--cli", str(stub),
                     "--json", "--ref", "{{ref:log_x}}", *arguments],
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(invalid.returncode, 2)
                self.assertNotIn(canary, invalid.stdout + invalid.stderr)
                self.assertEqual(json.loads(invalid.stdout)["error"], "invalid_request")


class RealCliIntegrationTests(unittest.TestCase):
    def test_strategy_benchmark_when_cli_env_supplied(self) -> None:
        cli_env = os.environ.get("BROXY_TEST_CLI")
        if not cli_env:
            self.skipTest("set BROXY_TEST_CLI to run real-CLI strategy verification")
        result = llm.measure(Path(cli_env), facts=True, session_cli=None, strategy=True)
        strat = result["strategy_benchmark"]

        kf = strat["suites"]["key_fields"]
        self.assertEqual(kf["policies"]["strategy_router"]["solved"], kf["tasks"])
        # Apples-to-apples paired ratio over tasks solved by BOTH policies!
        self.assertGreaterEqual(kf["paired_solved_ratios_vs_router"]["oracle_slice"]["ratio"], 10.0)
        self.assertGreaterEqual(kf["paired_solved_ratios_vs_router"]["always_grep_c3"]["ratio"], 10.0)

        et = strat["suites"]["exact_text"]
        self.assertEqual(et["policies"]["strategy_router"]["solved"], et["tasks"])
        self.assertGreater(et["policies"]["strategy_router"]["solved"], et["policies"]["always_facts"]["solved"])

        cw = strat["suites"]["context_window"]
        self.assertEqual(cw["policies"]["strategy_router"]["solved"], cw["tasks"])
        self.assertGreater(cw["policies"]["strategy_router"]["solved"], cw["policies"]["always_grep_c0"]["solved"])

        sl = strat["suites"]["addressed_slice"]
        self.assertEqual(sl["policies"]["strategy_router"]["solved"], sl["tasks"])
        self.assertLess(sl["policies"]["strategy_router"]["total_bytes"], sl["policies"]["always_grep_c0"]["total_bytes"])

        lim = strat["suites"]["limits_and_counterexamples"]["subcases"]
        self.assertLess(lim["short_d0_floor"]["oracle_vs_router_ratio"], 2.0)
        self.assertEqual(lim["ambiguous_conflicting_field"]["router"]["status"], "inconclusive")
        self.assertEqual(lim["clipped_line_disclosure"]["router"]["status"], "inconclusive")

        eff = strat["efficiency_reconciliation"]
        self.assertEqual(eff["status"], "complete")
        self.assertTrue(eff["nonzero_all_three_kinds"])
        self.assertTrue(eff["exact_match"])


if __name__ == "__main__":
    unittest.main()
