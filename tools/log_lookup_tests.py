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

        # Astra #5: primary addressed_slice enforces max_slice_span and allow_raw_single_line=False.
        p_capped = ll.choose_initial_call(
            ref,
            ll.LookupSpec.addressed_slice(1, 50),
            budget=ll.LookupBudget(max_slice_span=10),
        )
        self.assertEqual(p_capped.op, ll.LookupOp.SLICE_BUDGET)
        self.assertEqual(p_capped.args[-2:], (ref, "1..10"))
        with self.assertRaises(ValueError):
            ll.choose_initial_call(
                ref,
                ll.LookupSpec.addressed_slice(5, 5, raw=True),
                budget=ll.LookupBudget(allow_raw_single_line=False),
            )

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

        # Incomplete capture / partial log / gap adjacent / incomplete page NEVER yield FOUND or NOT_FOUND!
        for notice in (
            b"broxy: capture incomplete: searched retained lines only\n",
            b"broxy: partial log: omitted 1 malformed private JSON line\n",
            b"broxy: gap adjacent to line 12\n",
            b"broxy: incomplete page (byte limit at line 12), next: broxy log slice --raw '{{ref:log_x}}' 12..12, or retry -C 0 --from 13\n",
        ):
            r = ll.execute_lookup(
                lambda _a, _e, _m, n=notice: ll.CliOutput(0, b"12: [event k01] status=ok\n", n),
                "{{ref:log_x}}",
                ll.LookupSpec.key_fields("k01", ("status",)),
            )
            self.assertEqual(r.status, ll.LookupStatus.INCONCLUSIVE)

    def test_astra_2_diagnostic_grep_dual_continuation_dispatches_on_plan_op(self) -> None:
        # Two foreign-owned lines mentioning k01 under --max-bytes 7:
        # facts -> no matches -> diagnostic grep -> simultaneous slice --raw 1..1 AND grep --from 2.
        # Router MUST dispatch on plan.op (continue grep, NOT facts --from 2!) and inherit diagnostic_only.
        def make_runner(calls_log: list[tuple[str, ...]]):
            def runner(args, _env, _rem):
                targs = tuple(args)
                calls_log.append(targs)
                if targs[:2] == ("log", "facts"):
                    return ll.CliOutput(0, b"", b"broxy: no matches\n")
                if targs[:3] == ("log", "slice", "--raw"):
                    rng = targs[-1]
                    if rng == "1..1":
                        return ll.CliOutput(0, b'id=98 message="k01 mentioned"\n', b"")
                    if rng == "2..2":
                        return ll.CliOutput(0, b'id=99 message="k01 mentioned"\n', b"")
                    return ll.CliOutput(0, b"", b"")
                if targs[:2] == ("log", "grep"):
                    if "--from" not in targs:
                        return ll.CliOutput(
                            0,
                            b"",
                            b"broxy: byte limit at line 1 (match 1), next: broxy log slice --raw '{{ref:log_x}}' 1..1"
                            b" | more matches, reuse pattern: broxy log grep --from 2 -C 0 --max-bytes 7 --limit 50 -- '{{ref:log_x}}' \"$pattern\"\n",
                        )
                    return ll.CliOutput(
                        0,
                        b"",
                        b"broxy: byte limit at line 2 (match 2), next: broxy log slice --raw '{{ref:log_x}}' 2..2\n",
                    )
                raise AssertionError(f"unexpected args: {targs}")
            return runner

        # Case A: raw single-line allowed -> runs grep_fallback, raw 1..1, grep --from 2, raw 2..2 (all diagnostic).
        calls_a: list[tuple[str, ...]] = []
        res_a = ll.execute_lookup(
            make_runner(calls_a),
            "{{ref:log_x}}",
            ll.LookupSpec.key_fields("k01", ("status",), max_bytes=7),
            budget=ll.LookupBudget(max_calls=5, max_total_bytes=4096, allow_raw_single_line=True),
        )
        self.assertEqual(res_a.status, ll.LookupStatus.INCONCLUSIVE)
        self.assertEqual(res_a.merged_lines, ())
        self.assertEqual(res_a.bound_fields, ())
        self.assertEqual(
            res_a.diagnostic_lines,
            (
                (1, b'id=98 message="k01 mentioned"'),
                (2, b'id=99 message="k01 mentioned"'),
            ),
        )
        self.assertEqual([c[:2] for c in calls_a], [
            ("log", "facts"),
            ("log", "grep"),
            ("log", "slice"),
            ("log", "grep"),
            ("log", "slice"),
        ])
        self.assertFalse(any(c[:2] == ("log", "facts") and "--from" in c for c in calls_a))

        # Case B: raw single-line disabled -> diagnostic output stays empty, MUST stay INCONCLUSIVE (never NOT_FOUND!).
        calls_b: list[tuple[str, ...]] = []
        res_b = ll.execute_lookup(
            make_runner(calls_b),
            "{{ref:log_x}}",
            ll.LookupSpec.key_fields("k01", ("status",), max_bytes=7),
            budget=ll.LookupBudget(max_calls=5, max_total_bytes=4096, allow_raw_single_line=False),
        )
        self.assertEqual(res_b.status, ll.LookupStatus.INCONCLUSIVE)
        self.assertEqual(res_b.merged_lines, ())
        self.assertEqual(res_b.diagnostic_lines, ())
        self.assertEqual([c[:2] for c in calls_b], [("log", "facts"), ("log", "grep"), ("log", "grep")])
        self.assertFalse(any(c[:2] == ("log", "facts") and "--from" in c for c in calls_b))

        # Case C: call budget exhausted before grep --from 2 runs -> BUDGET_EXHAUSTED (never NOT_FOUND!).
        calls_c: list[tuple[str, ...]] = []
        res_c = ll.execute_lookup(
            make_runner(calls_c),
            "{{ref:log_x}}",
            ll.LookupSpec.key_fields("k01", ("status",), max_bytes=7),
            budget=ll.LookupBudget(max_calls=3, max_total_bytes=4096, allow_raw_single_line=True),
        )
        self.assertEqual(res_c.status, ll.LookupStatus.BUDGET_EXHAUSTED)
        self.assertEqual(res_c.calls, 3)

    def test_astra_5_primary_addressed_slice_enforces_no_raw_and_max_slice_span(self) -> None:
        # 1. allow_raw_single_line=False blocks primary addressed_slice(..., raw=True) with 0 CLI calls.
        invoked: list[tuple[str, ...]] = []

        def forbid_runner(args, _env, _rem):
            invoked.append(tuple(args))
            return ll.CliOutput(0, b"raw line\n", b"")

        no_raw = ll.execute_lookup(
            forbid_runner,
            "{{ref:log_x}}",
            ll.LookupSpec.addressed_slice(5, 5, raw=True),
            budget=ll.LookupBudget(allow_raw_single_line=False),
        )
        self.assertEqual(no_raw.status, ll.LookupStatus.INCONCLUSIVE)
        self.assertEqual(no_raw.calls, 0)
        self.assertEqual(invoked, [])

        # 2. max_slice_span chunks primary addressed_slice(1, 25) strictly to <= 10 lines per call.
        slice_ranges: list[str] = []

        def span_runner(args, _env, _rem):
            rng = args[-1]
            slice_ranges.append(rng)
            left, right = (int(x) for x in rng.split(".."))
            self.assertLessEqual(right - left + 1, 10)
            body = "".join(f"{n}: row_{n}\n" for n in range(left, right + 1)).encode("utf-8")
            return ll.CliOutput(0, body, b"")

        chunked_ok = ll.execute_lookup(
            span_runner,
            "{{ref:log_x}}",
            ll.LookupSpec.addressed_slice(1, 25),
            budget=ll.LookupBudget(max_calls=3, max_total_bytes=4096, max_slice_span=10),
        )
        self.assertEqual(chunked_ok.status, ll.LookupStatus.FOUND)
        self.assertEqual(slice_ranges, ["1..10", "11..20", "21..25"])
        self.assertEqual(len(chunked_ok.merged_lines), 25)

        # 3. With max_calls=2, remaining 21..25 cannot run -> BUDGET_EXHAUSTED (never FOUND).
        slice_ranges.clear()
        chunked_cut = ll.execute_lookup(
            span_runner,
            "{{ref:log_x}}",
            ll.LookupSpec.addressed_slice(1, 25),
            budget=ll.LookupBudget(max_calls=2, max_total_bytes=4096, max_slice_span=10),
        )
        self.assertEqual(chunked_cut.status, ll.LookupStatus.BUDGET_EXHAUSTED)
        self.assertEqual(slice_ranges, ["1..10", "11..20"])

    def test_dual_byte_limit_notices_preserve_both_slice_hints(self) -> None:
        parsed = ll.parse_notices(
            b"broxy: agent byte limit at line 5 through 15, next: broxy log slice --raw \"$log\" 5..5"
            b" | byte limit at line 16, next: broxy log slice --max-bytes 100 '{{ref:log_x}}' 16..20\n"
        )
        self.assertEqual(len(parsed.slice_hints), 2)
        self.assertEqual(parsed.slice_hints[0], ll.SliceHint(5, 5, True, 15))
        self.assertEqual(parsed.slice_hints[1], ll.SliceHint(16, 20, False, None))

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
                return ll.CliOutput(0, {"1..1": b"hit1\n", "2..2": b"hit2\n"}[args[-1]], b"")
            self.assertEqual(args[args.index("--from") + 1], "2")
            # Both numbered lines take 8 bytes, exceeding the 7-byte page.
            return ll.CliOutput(
                0, b"",
                b"broxy: byte limit at line 2 (match 2), next: broxy log slice --raw '{{ref:log_x}}' 2..2\n",
            )

        res = ll.execute_lookup(
            dual_runner,
            "{{ref:log_x}}",
            ll.LookupSpec.exact_text("hit", max_bytes=7),
            budget=ll.LookupBudget(max_calls=4, max_total_bytes=4096),
        )
        self.assertEqual(res.status, ll.LookupStatus.FOUND)
        self.assertEqual(res.calls, 4)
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
                return ll.CliOutput(0, b"wide_line_12345\n", b"")
            return ll.CliOutput(0, b"2: row2\n3: row3\n", b"")

        ws = ll.execute_lookup(
            wide_slice_runner,
            "{{ref:log_x}}",
            ll.LookupSpec.addressed_slice(1, 3, max_bytes=16),
            budget=ll.LookupBudget(max_calls=4, max_total_bytes=4096),
        )
        self.assertEqual(ws.status, ll.LookupStatus.FOUND)
        self.assertEqual(ws.merged_lines, ((1, b"wide_line_12345"), (2, b"row2"), (3, b"row3")))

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

            # Astra #7: timeout MUST preserve all stdout/stderr bytes already read in cost accounting.
            sleeper = Path(tmp) / "slow.sh"
            sleeper.write_text(
                "#!/bin/sh\n"
                "printf 'partial_out_12345'\n"
                "printf 'partial_err_6789' >&2\n"
                "exec sleep 5\n",
                encoding="utf-8",
            )
            sleeper.chmod(sleeper.stat().st_mode | stat.S_IXUSR)
            canary = "canary_timeout_key_99"
            r_slow = ll.execute_lookup(
                ll.subprocess_runner(sleeper, timeout=0.5),
                "{{ref:log_x}}",
                ll.LookupSpec.key_fields(canary, ("status",)),
                budget=ll.LookupBudget(max_calls=2, max_total_bytes=4096),
            )
            self.assertEqual(r_slow.status, ll.LookupStatus.CLI_ERROR)
            self.assertEqual(r_slow.error, ll.CliErrorKind.TIMEOUT)
            self.assertEqual(r_slow.attempts[0].stdout_bytes, 17)
            self.assertEqual(r_slow.attempts[0].stderr_bytes, 16)
            self.assertEqual(r_slow.total_bytes, 33)
            self.assertEqual(r_slow.first_bytes, 33)
            self.assertEqual(r_slow.merged_lines, ())
            self.assertEqual(r_slow.diagnostic_lines, ())
            self.assertNotIn(canary, json.dumps(r_slow.to_summary_dict()))

    def test_p1_1_long_value_recovery_binds_exact_field_on_owner_line(self) -> None:
        full_val = "prefix_" + ("v" * 280) + "_TAIL"

        def long_runner(args, _env, _rem):
            if args[:2] == ("log", "facts"):
                return ll.CliOutput(
                    0,
                    f"10: [event k01] status=ok\n29: [proof k01] note={full_val[:256]}…\n".encode(),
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

    def test_raw_slices_with_loss_notices_cannot_establish_a_match(self) -> None:
        for notice in (
            b"broxy: [broxy log truncated: retained lines 1..=1]\n",
            b"broxy: [broxy log incomplete: omitted 1 malformed private JSON line]\n",
        ):
            with self.subTest(notice=notice):
                read = ll.execute_lookup(
                    lambda *_: ll.CliOutput(0, b"apparently complete\n", notice),
                    "{{ref:log_x}}", ll.LookupSpec.addressed_slice(1, 1, raw=True),
                )
                self.assertEqual(read.status, ll.LookupStatus.INCONCLUSIVE)
                self.assertTrue(set(read.notices) & ll.SOURCE_INCOMPLETE_NOTICES)

    def test_raw_projection_requires_one_owner_and_the_same_long_value(self) -> None:
        prefix = "x" * 256
        target = prefix + "-correct"
        sibling = prefix + "-other"
        projection = f"1: [id=job42] status={prefix}…\n".encode()
        hint = b"broxy: long value truncated at line 1, next: broxy log slice --raw '{{ref:log_x}}' 1..1\n"

        def resolve(row, notice=b""):
            def run(args, _env, _rem):
                if args[:2] == ("log", "facts"):
                    return ll.CliOutput(0, projection, hint)
                self.assertIn("--raw", args)
                return ll.CliOutput(0, row.encode() + b"\n", notice)
            return ll.execute_lookup(run, "{{ref:log_x}}", ll.LookupSpec.key_fields("job42", ("status",)))

        child = {"id": "job42", "status": target}
        nested = json.dumps({"id": "job420", "status": sibling, "child": child})
        good = resolve(nested)
        self.assertEqual(good.status, ll.LookupStatus.FOUND)
        self.assertEqual(good.bound_map()["status"][0].value, target)
        for invalid in (
            json.dumps({"id": "job420", "status": target}),
            json.dumps({"id": "job42", "status": "z" * 300}),
            json.dumps([child, {"id": "job42", "status": sibling}]),
            '{"id":"job42","status":"wrong","status":"' + target + '"}',
            json.dumps({"status": target}),
            "id=job420 status=" + target,
            "id=job42 status=" + prefix,
        ):
            self.assertEqual(resolve(invalid).status, ll.LookupStatus.INCONCLUSIVE)
        # The last complete UTF-8 character can end before the byte cap.
        prefix = "x" * 255
        unicode_target = prefix + "猫tail"
        projection = f"1: [id=job42] status={prefix}…\n".encode()
        unicode_read = resolve(json.dumps({"id": "job42", "status": unicode_target}))
        self.assertEqual(unicode_read.status, ll.LookupStatus.FOUND)
        self.assertEqual(unicode_read.bound_map()["status"][0].value, unicode_target)
        partial = resolve(json.dumps({"id": "job42", "status": unicode_target}),
                          b"broxy: [broxy log truncated: retained lines 1..=1]\n")
        self.assertEqual(partial.status, ll.LookupStatus.INCONCLUSIVE)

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
        self.assertEqual(parsed[0], ll.BoundFieldValue("status", "in progress", 13, 12, False, "[WARN] event k01"))
        self.assertEqual(parsed[1], ll.BoundFieldValue("count", "7", 12, 12, False, "[WARN] event k01"))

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
            llm.ExpectedBinding(2, 2, b"event ord01 ", "event ord01", 2, "status", "settled"),
            llm.ExpectedBinding(11, 11, b"proof ord01 ", "proof ord01", 11, "amount", "4201"),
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
        job_binding = (
            llm.ExpectedBinding(2, 2, b"event job42 ", "event job42", 3, "status", "verified"),
        )
        self.assertFalse(llm.verify_key_fields_result(no_owner, job_binding))

    def test_astra_3_source_line_verifier_rejects_missing_middle_lines_and_expands_repeats(self) -> None:
        # Suite 4 (55..81 with 25 repeated heartbeat rows): grep -C 0 misses 56..80 -> MUST fail!
        s4_data, s4_tasks = llm._build_addressed_slice_suite()
        s4_rows = s4_data.decode("utf-8").splitlines()
        s4_task = s4_tasks[0]
        self.assertEqual(s4_task.oracle_range, (55, 81))

        grep_c0_only = ll.LookupResult(
            status=ll.LookupStatus.FOUND,
            query_kind=ll.QueryKind.EXACT_TEXT,
            strategy="grep_view",
            attempts=(),
            merged_lines=tuple(
                (i + 1, row.encode("utf-8"))
                for i, row in enumerate(s4_rows)
                if "diagnostic" in row
            ),
            diagnostic_lines=(),
            bound_fields=(),
            notices=(),
        )
        self.assertFalse(s4_task.verify(grep_c0_only, s4_rows))

        # Repeat-folded slice output `56..80: INFO heartbeat steady_state=ok` expands to all 27 exact lines -> PASS!
        folded_res = ll.execute_lookup(
            lambda _a, _e, _m: ll.CliOutput(
                0,
                b"55: SECTION_BEGIN diagnostic\n"
                b"56..80: INFO heartbeat steady_state=ok\n"
                b"81: RESULT diagnostic_verdict=PASS_CODE_73\n",
                b"",
            ),
            "{{ref:log_x}}",
            s4_task.router_spec,
        )
        self.assertEqual(folded_res.status, ll.LookupStatus.FOUND)
        self.assertEqual(len(folded_res.merged_lines), 27)
        self.assertTrue(s4_task.verify(folded_res, s4_rows))

        # Corrupting one middle line (line 68) MUST fail exact source comparison.
        tampered = ll.LookupResult(
            status=ll.LookupStatus.FOUND,
            query_kind=ll.QueryKind.ADDRESSED_SLICE,
            strategy="slice_budget",
            attempts=(),
            merged_lines=tuple(
                (ln, b"INFO heartbeat steady_state=TAMPERED" if ln == 68 else body)
                for ln, body in folded_res.merged_lines
            ),
            diagnostic_lines=(),
            bound_fields=(),
            notices=(),
        )
        self.assertFalse(s4_task.verify(tampered, s4_rows))

        # Suite 3 (traceback_context): boundaries WITHOUT the ValueError line MUST fail!
        s3_data, s3_tasks = llm._build_context_window_suite()
        s3_rows = s3_data.decode("utf-8").splitlines()
        tb_task = next(t for t in s3_tasks if t.name == "traceback_context")
        t_start, t_end = tb_task.oracle_range
        boundaries_only = ll.LookupResult(
            status=ll.LookupStatus.FOUND,
            query_kind=ll.QueryKind.CONTEXT_WINDOW,
            strategy="grep_view",
            attempts=(),
            merged_lines=(
                (t_start, s3_rows[t_start - 1].encode("utf-8")),
                (t_end, s3_rows[t_end - 1].encode("utf-8")),
            ),
            diagnostic_lines=(),
            bound_fields=(),
            notices=(),
        )
        self.assertFalse(tb_task.verify(boundaries_only, s3_rows))

        full_tb = ll.LookupResult(
            status=ll.LookupStatus.FOUND,
            query_kind=ll.QueryKind.CONTEXT_WINDOW,
            strategy="grep_view",
            attempts=(),
            merged_lines=tuple(
                (ln, s3_rows[ln - 1].encode("utf-8")) for ln in range(t_start, t_end + 1)
            ),
            diagnostic_lines=(),
            bound_fields=(),
            notices=(),
        )
        self.assertTrue(tb_task.verify(full_tb, s3_rows))

    def test_astra_4_projected_owner_and_multiline_json_start_verification(self) -> None:
        # Projected `1: [event job420] status=verified (@3)` MUST fail for `event job42` at line 2 -> field at line 3!
        expected = (
            llm.ExpectedBinding(2, 2, b"event job42 ", "event job42", 3, "status", "verified"),
        )
        for bad_stdout in (
            b"1: [event job420] status=verified (@3)\n",
            b"2: [event job420] status=verified (@3)\n",
            b"1: [event job42] status=verified (@3)\n",
        ):
            bad_res = ll.execute_lookup(
                lambda _a, _e, _m, s=bad_stdout: ll.CliOutput(0, s, b""),
                "{{ref:log_x}}",
                ll.LookupSpec.key_fields("job42", ("status",)),
            )
            self.assertEqual(bad_res.status, ll.LookupStatus.FOUND)
            self.assertFalse(llm.verify_key_fields_result(bad_res, expected), bad_stdout)

        good_res = ll.execute_lookup(
            lambda _a, _e, _m: ll.CliOutput(0, b"2: [event job42] status=verified (@3)\n", b""),
            "{{ref:log_x}}",
            ll.LookupSpec.key_fields("job42", ("status",)),
        )
        self.assertTrue(llm.verify_key_fields_result(good_res, expected))

        # Multiline JSON (`tall_multiline_json_fallback`): must verify opening `{` line and owner!
        s1_data, s1_tasks = llm._build_key_fields_suite()
        s1_rows = s1_data.decode("utf-8").splitlines()
        tall_task = next(t for t in s1_tasks if t.name == "tall_multiline_json_fallback")
        tev, tpr = tall_task.oracle_range
        self.assertEqual(s1_rows[tev - 1], "{")
        self.assertEqual(s1_rows[tpr - 1], "}")

        # Projected with correct multiline JSON start line `tev` and owner `id=tall77` -> PASS.
        tall_proj_ok = ll.execute_lookup(
            lambda _a, _e, _m: ll.CliOutput(
                0,
                f"{tev}: [id=tall77] status=tall_ok (@{tev + 7}) amount=5511 (@{tev + 8})\n".encode("utf-8"),
                b"",
            ),
            "{{ref:log_x}}",
            tall_task.router_spec,
        )
        self.assertTrue(tall_task.verify(tall_proj_ok, s1_rows))

        # Projected anchoring on `tev + 6` instead of multiline start `tev` -> FAIL.
        tall_proj_wrong_start = ll.execute_lookup(
            lambda _a, _e, _m: ll.CliOutput(
                0,
                f"{tev + 6}: [id=tall77] status=tall_ok (@{tev + 7}) amount=5511 (@{tev + 8})\n".encode("utf-8"),
                b"",
            ),
            "{{ref:log_x}}",
            tall_task.router_spec,
        )
        self.assertFalse(tall_task.verify(tall_proj_wrong_start, s1_rows))

        # Raw grep -C 3 around `tev + 6` (lines `tev+3..tev+9`, missing `{` on `tev`) -> FAIL!
        tall_grep_missing_open = ll.LookupResult(
            status=ll.LookupStatus.FOUND,
            query_kind=ll.QueryKind.CONTEXT_WINDOW,
            strategy="grep_view",
            attempts=(),
            merged_lines=tuple(
                (ln, s1_rows[ln - 1].encode("utf-8")) for ln in range(tev + 3, tpr + 1)
            ),
            diagnostic_lines=(),
            bound_fields=(),
            notices=(),
        )
        self.assertFalse(tall_task.verify(tall_grep_missing_open, s1_rows))

        # Full multiline JSON block `tev..=tpr` -> PASS!
        tall_slice_ok = ll.LookupResult(
            status=ll.LookupStatus.FOUND,
            query_kind=ll.QueryKind.ADDRESSED_SLICE,
            strategy="slice_budget",
            attempts=(),
            merged_lines=tuple(
                (ln, s1_rows[ln - 1].encode("utf-8")) for ln in range(tev, tpr + 1)
            ),
            diagnostic_lines=(),
            bound_fields=(),
            notices=(),
        )
        self.assertTrue(tall_task.verify(tall_slice_ok, s1_rows))

    def test_astra_6_key_only_control_requires_found_and_exact_marker_alpha_line(self) -> None:
        s2_data, s2_tasks = llm._build_exact_text_suite()
        s2_rows = s2_data.decode("utf-8").splitlines()
        marker_task = next(t for t in s2_tasks if t.name == "single_line_no_continuation_bloat")
        ld = marker_task.oracle_range[0]
        self.assertIn("marker_alpha", s2_rows[ld - 1])

        ok_probe = ll.LookupResult(
            status=ll.LookupStatus.FOUND,
            query_kind=ll.QueryKind.KEY_ONLY,
            strategy="log_facts_key_only",
            attempts=(),
            merged_lines=((ld, s2_rows[ld - 1].encode("utf-8")),),
            diagnostic_lines=(),
            bound_fields=(),
            notices=(),
        )
        self.assertTrue(llm.verify_key_only_control(ok_probe, s2_rows, ld))

        # Non-FOUND statuses, wrong line number, wrong content, or wrong query_kind MUST fail.
        for bad_probe in (
            ll.LookupResult(ll.LookupStatus.NOT_FOUND, ll.QueryKind.KEY_ONLY, "log_facts_key_only", (), (), (), (), ()),
            ll.LookupResult(
                ll.LookupStatus.INCONCLUSIVE,
                ll.QueryKind.KEY_ONLY,
                "log_facts_key_only",
                (),
                ((ld, s2_rows[ld - 1].encode("utf-8")),),
                (),
                (),
                (),
            ),
            ll.LookupResult(
                ll.LookupStatus.FOUND,
                ll.QueryKind.KEY_ONLY,
                "log_facts_key_only",
                (),
                ((ld + 1, s2_rows[ld - 1].encode("utf-8")),),
                (),
                (),
                (),
            ),
            ll.LookupResult(
                ll.LookupStatus.FOUND,
                ll.QueryKind.KEY_ONLY,
                "log_facts_key_only",
                (),
                ((ld, b"marker_alpha summary=WRONG score=0"),),
                (),
                (),
                (),
            ),
            ll.LookupResult(
                ll.LookupStatus.FOUND,
                ll.QueryKind.EXACT_TEXT,
                "grep_view",
                (),
                ((ld, s2_rows[ld - 1].encode("utf-8")),),
                (),
                (),
                (),
            ),
        ):
            self.assertFalse(llm.verify_key_only_control(bad_probe, s2_rows, ld))

    def test_strategy_suites_fit_real_cli_retention_window_without_scanner_redaction(self) -> None:
        # Every suite must exceed triage::BUDGET (16 KiB) to emit `{{ref:log_*}}` under BROXY_AGENT=1,
        # stay below Window head threshold (192 KiB) for complete capture, and avoid `.local` hostnames.
        for builder in (
            llm._build_key_fields_suite,
            llm._build_exact_text_suite,
            llm._build_context_window_suite,
            llm._build_addressed_slice_suite,
            llm._build_limits_suite,
        ):
            data, tasks = builder()
            self.assertGreater(len(data), 16_384, builder.__name__)
            self.assertLess(len(data), 180_000, builder.__name__)
            self.assertNotIn(b".local", data, builder.__name__)
            self.assertTrue(tasks, builder.__name__)

    def test_cli_entrypoint_preserves_stderr_notices_and_hides_canary(self) -> None:
        import subprocess

        # Astra #1: `sys` is imported and `log_lookup.py` executes cleanly as a standalone script.
        self.assertTrue(hasattr(ll, "sys"))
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

            # CLI `--no-raw-single-line` blocks primary `slice --raw` without invoking stub.
            no_raw_cli = subprocess.run(
                [sys.executable, "-I", "-B", str(script), "--cli", str(stub), "--ref", "{{ref:log_x}}",
                 "--no-raw-single-line", "--json", "slice", "--range", "5..5", "--raw"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(no_raw_cli.returncode, 2)
            no_raw_doc = json.loads(no_raw_cli.stdout)
            self.assertEqual(no_raw_doc["status"], "inconclusive")
            self.assertEqual(no_raw_doc["calls"], 0)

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
        self.assertEqual(sl["policies"]["always_grep_c0"]["solved"], 0)
        self.assertLess(sl["policies"]["strategy_router"]["total_bytes"], sl["policies"]["always_grep_c0"]["total_bytes"])

        lim = strat["suites"]["limits_and_counterexamples"]["subcases"]
        self.assertLess(lim["short_d0_floor"]["oracle_vs_router_ratio"], 2.0)
        self.assertEqual(lim["ambiguous_conflicting_field"]["router"]["status"], "inconclusive")
        self.assertEqual(lim["clipped_line_disclosure"]["router"]["status"], "inconclusive")

        ko = strat["key_only_control"]
        self.assertTrue(ko["verified"])
        self.assertEqual(ko["status"], "found")

        eff = strat["efficiency_reconciliation"]
        self.assertEqual(eff["status"], "complete")
        self.assertTrue(eff["nonzero_all_three_kinds"])
        self.assertTrue(eff["exact_match"])


if __name__ == "__main__":
    unittest.main()
