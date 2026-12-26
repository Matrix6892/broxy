"""Tests for whole-step accounting, verification, recovery causes, and observer hooks."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

if __package__:
    from . import (
        ActionSpec,
        BroxyActions,
        BroxyGroup,
        CallDeliveryOutcome,
        Reason,
        RecoveredCause,
        StepClosedError,
        StepDelivery,
        StepOutcome,
        StepReceipt,
        StepSummarySnapshot,
        Switch,
        VerificationVerdict,
        classify_broxy_group,
        classify_reason_family,
        parse_recovered_cause,
        parse_verification,
        resolve_recovered_cause,
    )
    from .test_agent_actions import FAKE_CLI_SCRIPT, _require_tmpdir
else:
    _TOOLS_DIR = str(Path(__file__).resolve().parent.parent)
    if _TOOLS_DIR not in sys.path:
        sys.path.insert(0, _TOOLS_DIR)
    from agent_actions import (  # noqa: E402
        ActionSpec,
        BroxyActions,
        BroxyGroup,
        CallDeliveryOutcome,
        Reason,
        RecoveredCause,
        StepClosedError,
        StepDelivery,
        StepOutcome,
        StepReceipt,
        StepSummarySnapshot,
        Switch,
        VerificationVerdict,
        classify_broxy_group,
        classify_reason_family,
        parse_recovered_cause,
        parse_verification,
        resolve_recovered_cause,
    )
    from agent_actions.test_agent_actions import FAKE_CLI_SCRIPT, _require_tmpdir  # noqa: E402


class _RecordingObserver:
    def __init__(self) -> None:
        self.events: list[tuple[object, ...]] = []
        self.closed_snapshots: list[StepSummarySnapshot] = []

    def on_step_started(self) -> None:
        self.events.append(("started",))

    def on_call_before(
        self, group: BroxyGroup, action: ActionSpec, *, collected: bool
    ) -> None:
        self.events.append(("before", group, action.purpose.value, action.reason.value, collected))

    def on_call_after(
        self,
        group: BroxyGroup,
        action: ActionSpec,
        outcome: CallDeliveryOutcome,
        *,
        output_bytes: int | None,
        duration_ms: int | None,
        collected: bool,
    ) -> None:
        self.events.append((
            "after",
            group,
            action.purpose.value,
            outcome,
            output_bytes,
            duration_ms is not None,
            collected,
        ))

    def on_external_call_before(self) -> None:
        self.events.append(("ext_before",))

    def on_external_call_after(
        self, *, output_bytes: int | None, duration_ms: int | None
    ) -> None:
        self.events.append(("ext_after", output_bytes, duration_ms))

    def on_lifecycle_incomplete(self) -> None:
        self.events.append(("lifecycle_incomplete",))

    def on_step_closed(self, snapshot: StepSummarySnapshot) -> None:
        self.events.append(("closed", snapshot.effective_outcome, snapshot.verification))
        self.closed_snapshots.append(snapshot)


class AccountingModelTests(unittest.TestCase):
    def test_classify_broxy_group_matches_cli_grammar(self) -> None:
        cases = (
            (["run", "--", "echo", "hi"], BroxyGroup.PAIRS),
            (["run", "--triage", "--", "echo", "hi"], BroxyGroup.PAIRS),
            (["run", "--socket", "/tmp/s", "--", "cmd", "--raw"], BroxyGroup.PAIRS),
            (["run", "echo", "--raw"], BroxyGroup.PAIRS),
            (["run", "--raw", "--", "echo", "hi"], BroxyGroup.RAW),
            (["run", "--socket", "/tmp/s", "--raw", "--stdin", "--", "cat"], BroxyGroup.RAW),
            (["--", "git", "status"], BroxyGroup.PAIRS),
            (["-"], BroxyGroup.PAIRS),
            (["-", "--project"], BroxyGroup.LOCAL),
            (["scan"], BroxyGroup.PAIRS),
            (["scan", "--handoff"], BroxyGroup.LOCAL),
            (["scan", "--project", "--compare", "before.json"], BroxyGroup.LOCAL),
            (["scan", "--rehydrate"], BroxyGroup.OTHER),
            (["log", "slice", "ref_a", "1..5"], BroxyGroup.LOGS),
            (["log", "grep", "--raw", "ref_a", "err"], BroxyGroup.LOGS),
            (["log", "facts", "--field", "status", "ref_a", "01"], BroxyGroup.LOGS),
            (["log", "facts", "--help"], BroxyGroup.OTHER),
            (["log", "triage", "ref_a"], BroxyGroup.LOGS),
            (["reconcile", "--key", "id", "a", "b"], BroxyGroup.LOCAL),
            (["diff", "--summary", "a", "b"], BroxyGroup.OTHER),
            (["eq", "a", "b"], BroxyGroup.OTHER),
            (["validate", "json", "a.json"], BroxyGroup.OTHER),
            (["run", "--help"], BroxyGroup.OTHER),
            (["log", "slice", "--help"], BroxyGroup.OTHER),
            (["reconcile", "-h"], BroxyGroup.OTHER),
            ([], BroxyGroup.OTHER),
        )
        for argv, expected in cases:
            with self.subTest(argv=argv):
                self.assertEqual(classify_broxy_group(argv), expected)

    def test_recovered_cause_and_reason_families(self) -> None:
        self.assertEqual(classify_reason_family(Reason.MISSING_DETAIL), "broxy_forced")
        self.assertEqual(classify_reason_family(Reason.FILTER_FAILURE), "broxy_forced")
        self.assertEqual(classify_reason_family(Reason.CHILD_FAILURE), "task_fix")
        self.assertEqual(classify_reason_family(Reason.PLANNED), "planned")
        self.assertEqual(classify_reason_family(Reason.OTHER), "unknown")

        self.assertEqual(
            resolve_recovered_cause(
                had_recovery=False, had_broxy_forced=True, had_task_fix=True, had_unknown=True
            ),
            RecoveredCause.NONE,
        )
        self.assertEqual(
            resolve_recovered_cause(
                had_recovery=True, had_broxy_forced=True, had_task_fix=False, had_unknown=False
            ),
            RecoveredCause.BROXY_FORCED,
        )
        self.assertEqual(
            resolve_recovered_cause(
                had_recovery=True, had_broxy_forced=False, had_task_fix=True, had_unknown=False
            ),
            RecoveredCause.TASK_FIX,
        )
        self.assertEqual(
            resolve_recovered_cause(
                had_recovery=True, had_broxy_forced=True, had_task_fix=True, had_unknown=False
            ),
            RecoveredCause.MIXED,
        )
        self.assertEqual(
            resolve_recovered_cause(
                had_recovery=True, had_broxy_forced=False, had_task_fix=False, had_unknown=True
            ),
            RecoveredCause.UNKNOWN_CAUSE,
        )
        self.assertEqual(
            resolve_recovered_cause(
                had_recovery=True, had_broxy_forced=True, had_task_fix=False, had_unknown=True
            ),
            RecoveredCause.UNKNOWN_CAUSE,
        )

    def test_strict_parsers_reject_invalid_values(self) -> None:
        for v in VerificationVerdict:
            self.assertIs(parse_verification(v), v)
            self.assertIs(parse_verification(v.value), v)
        for bad in ("", "ok", "secret_canary", 123, None):
            with self.assertRaises(ValueError):
                parse_verification(bad)  # type: ignore[arg-type]
        for c in RecoveredCause:
            self.assertIs(parse_recovered_cause(c), c)
            self.assertIs(parse_recovered_cause(c.value), c)
        with self.assertRaises(ValueError):
            parse_recovered_cause("secret_cause")


class StepObserverAndVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_require_tmpdir())
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.log_dir = self.root / "logs"
        self.log_dir.mkdir(mode=0o700)
        self.cli = self.root / "fake-broxy"
        with os.fdopen(
            os.open(self.cli, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o700),
            "w",
            encoding="utf-8",
        ) as f:
            f.write(FAKE_CLI_SCRIPT)
        self.base_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.root),
            "XDG_STATE_HOME": str(self.root),
            "BROXY_FEEDBACK": "1",
            "BROXY_EFFICIENCY": "1",
            "FAKE_LOG_DIR": str(self.log_dir),
        }

    def test_observer_loss_never_replaces_completed_work(self):
        class FailingObserver(_RecordingObserver):
            def on_call_after(self, *args, **kwargs):
                raise OSError("unavailable ledger")

            def on_step_closed(self, snapshot):
                raise OSError("unavailable ledger")

        actions = BroxyActions(self.cli, env={**self.base_env, "FAKE_CMD_STDOUT": "done"})
        with actions.step(observer=FailingObserver()) as step:
            result = step.call(["run", "--", "once"])
            self.assertEqual(result.stdout, b"done")
            step.confirm_solved()
        self.assertTrue(step.observer_failed)
        self.assertEqual(step.close().delivery, StepDelivery.CONFIRMED)
        self.assertEqual(len(list(self.log_dir.glob("*.rec"))), 2)

    def test_reservation_and_launch_share_one_environment_snapshot(self):
        override = {**self.base_env, "BROXY_EFFICIENCY": "0"}

        class MutableSource(_RecordingObserver):
            def on_call_before(self, group, action, *, collected):
                super().on_call_before(group, action, collected=collected)
                override["BROXY_EFFICIENCY"] = "1"

        with BroxyActions(self.cli, env=self.base_env).step(observer=MutableSource()) as step:
            step.call(["run", "--", "once"], env=override)
        self.assertEqual(step.receipt.collected_calls, 0)
        self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        self.assertEqual((self.log_dir / "0.rec").read_bytes().split(b"\0")[1], b"+0")

    def test_incorrect_answer_requires_new_work_before_regrading(self):
        from agent_actions import StepStateError

        with BroxyActions(self.cli, env=self.base_env).step() as step:
            step.verify_wrong()
            step.verify_wrong()
            with step.retry_attempt():
                for update in (step.mark_unverified, step.mark_verification_error, step.verify_correct):
                    with self.assertRaises(StepStateError):
                        update()
                self.assertEqual(step.verification.value, "verified_wrong")
                step.call(["run", "--", "corrected"])
            step.verify_correct()
            self.assertEqual(step.verification.value, "verified_correct")
            step.verify_wrong()
            with step.external_call() as ext:
                ext.record(output_bytes=3, duration_ms=5)
            self.assertEqual(step.verification.value, "unverified")
            step.verify_correct()

    def test_external_work_invalidates_prior_verification(self):
        with BroxyActions(self.cli, env=self.base_env).step() as step:
            step.verify_correct()
            with step.external_call() as ext:
                ext.record(output_bytes=3, duration_ms=5)
            self.assertEqual(step.verification, VerificationVerdict.UNVERIFIED)
            self.assertEqual(step.accounting.max_call_duration_ms, 5)

    def test_observer_captures_zero_call_and_false_pass_steps_before_first_call(self) -> None:
        obs_empty = _RecordingObserver()
        actions = BroxyActions(self.cli, env=self.base_env)
        with actions.step(observer=obs_empty) as step:
            self.assertEqual(obs_empty.events, [("started",)])
            step.verify_wrong()
        self.assertEqual(step.receipt, StepReceipt(None, StepDelivery.SKIPPED_EMPTY, 0, 0, False, True))
        self.assertEqual(len(obs_empty.closed_snapshots), 1)
        snap = obs_empty.closed_snapshots[0]
        self.assertTrue(snap.zero_broxy_call)
        self.assertTrue(snap.zero_read)
        self.assertEqual(snap.effective_outcome, StepOutcome.UNKNOWN)
        self.assertEqual(snap.verification, VerificationVerdict.VERIFIED_WRONG)
        self.assertFalse(snap.is_false_pass)

        # Zero-call abort by exception becomes ABANDONED in whole-step accounting.
        obs_abort = _RecordingObserver()
        try:
            with actions.step(observer=obs_abort):
                raise RuntimeError("early_abort")
        except RuntimeError:
            pass
        self.assertEqual(obs_abort.closed_snapshots[0].effective_outcome, StepOutcome.ABANDONED)
        self.assertTrue(obs_abort.closed_snapshots[0].zero_broxy_call)

        # Claimed first_pass + verified_wrong => false_pass!
        obs_fp = _RecordingObserver()
        with actions.step(observer=obs_fp) as fp_step:
            fp_step.call(
                ["run", "--", "task"],
                env={**self.base_env, "FAKE_CMD_STDOUT": "hello"},
            )
            fp_step.confirm_solved()
            fp_step.verify_wrong()
        snap_fp = obs_fp.closed_snapshots[0]
        self.assertEqual(snap_fp.outcome, StepOutcome.FIRST_PASS)
        self.assertEqual(snap_fp.verification, VerificationVerdict.VERIFIED_WRONG)
        self.assertTrue(snap_fp.is_false_pass)
        self.assertTrue(snap_fp.zero_read)
        self.assertFalse(snap_fp.zero_broxy_call)
        self.assertEqual(snap_fp.observed_output_bytes, 5)

    def test_new_call_invalidates_stale_verification_and_tracks_recovered_causes(self) -> None:
        obs = _RecordingObserver()
        actions = BroxyActions(self.cli, env=self.base_env, observer_factory=lambda: obs)
        with actions.step() as step:
            step.call(["run", "--", "task"], env={**self.base_env, "FAKE_CMD_STDOUT": "abc"})
            step.confirm_solved()
            step.verify_correct()
            self.assertEqual(step.verification, VerificationVerdict.VERIFIED_CORRECT)
            # Subsequent forced drill invalidates prior verification and sets BROXY_FORCED.
            step.read(
                ["log", "slice", "ref_1", "1..5"],
                reason=Reason.MISSING_DETAIL,
                env={**self.base_env, "FAKE_CMD_STDOUT": "123456"},
            )
            self.assertEqual(step.verification, VerificationVerdict.UNVERIFIED)
            self.assertEqual(step.recovered_cause, RecoveredCause.BROXY_FORCED)
            # Adding a task_fix retry turns cause into MIXED.
            with step.retry_attempt(reason=Reason.WRONG_REQUEST):
                step.call(
                    ["run", "--raw", "--", "task"],
                    switch=Switch.TO_RAW,
                    env={**self.base_env, "FAKE_CMD_STDOUT": "raw-output"},
                )
            self.assertEqual(step.recovered_cause, RecoveredCause.MIXED)
            with step.external_call() as ext:
                ext.record(output_bytes=42, duration_ms=5)
            step.confirm_solved()
            step.verify_correct()
        # Repeated close notifies observer at most once.
        step.close()
        self.assertEqual(len(obs.closed_snapshots), 1)
        snap = obs.closed_snapshots[0]
        self.assertEqual(snap.outcome, StepOutcome.RECOVERED)
        self.assertEqual(snap.recovered_cause, RecoveredCause.MIXED)
        self.assertEqual(snap.verification, VerificationVerdict.VERIFIED_CORRECT)
        self.assertEqual(snap.log_reads, 1)
        self.assertEqual(snap.raw_calls, 1)
        self.assertEqual(snap.raw_switch_calls, 1)
        self.assertEqual(snap.external_calls, 1)
        self.assertTrue(snap.had_raw_fallback)
        self.assertEqual(snap.observed_output_bytes, 3 + 6 + 10 + 42)
        self.assertEqual(snap.unmeasured_output_calls, 0)
        self.assertGreaterEqual(snap.max_call_duration_ms, 5)
        with self.assertRaises(StepClosedError):
            with step.external_call() as ext:
                ext.record(output_bytes=1)

    def test_unmeasured_capture_timeout_and_presentation_refusal(self) -> None:
        obs = _RecordingObserver()
        actions = BroxyActions(self.cli, env=self.base_env)
        with actions.step(observer=obs) as step:
            # capture_output=False -> UNKNOWN delivery, unmeasured output.
            step.call(["run", "--", "task"], capture_output=False)
            # Presentation refusal header -> FAILED delivery + stderr bytes counted.
            refusal_msg = (
                "broxy: child status 0, output presentation refused "
                "(stage=redaction, reason=malformed_json, safe_summary=none): secret_canary\n"
            )
            step.call(
                ["run", "--", "task"],
                env={**self.base_env, "FAKE_CMD_RC": "2", "FAKE_CMD_STDERR": refusal_msg},
            )
            # Timeout -> PARTIAL delivery, unmeasured output.
            with self.assertRaises(subprocess.TimeoutExpired):
                step.call(
                    ["run", "--", "slow"],
                    env={**self.base_env, "FAKE_CMD_SLEEP": "1.5"},
                    timeout=0.05,
                )
            step.mark_unresolved()
            step.mark_verification_error()
        snap = obs.closed_snapshots[0]
        self.assertEqual(snap.unmeasured_output_calls, 2)
        self.assertEqual(snap.observed_output_bytes, len(refusal_msg.encode("utf-8")))
        self.assertEqual(snap.verification, VerificationVerdict.VERIFICATION_ERROR)
        after_outcomes = [ev[3] for ev in obs.events if ev[0] == "after"]
        self.assertEqual(
            after_outcomes,
            [
                CallDeliveryOutcome.UNKNOWN,
                CallDeliveryOutcome.FAILED,
                CallDeliveryOutcome.PARTIAL,
            ],
        )
        # No raw canary string ever appears in receipt or summary snapshot.
        self.assertNotIn("secret_canary", repr(step.receipt) + repr(snap))

    def test_observer_factory_skipped_when_flags_disabled(self) -> None:
        factory_calls = 0

        def factory() -> _RecordingObserver:
            nonlocal factory_calls
            factory_calls += 1
            return _RecordingObserver()

        for disabled in (
            {**self.base_env, "BROXY_FEEDBACK": "0"},
            {**self.base_env, "BROXY_EFFICIENCY": "0"},
            {k: v for k, v in self.base_env.items() if k != "BROXY_FEEDBACK"},
            {k: v for k, v in self.base_env.items() if k != "BROXY_EFFICIENCY"},
        ):
            with self.subTest(disabled=disabled):
                actions = BroxyActions(self.cli, env=disabled, observer_factory=factory)
                with actions.step() as step:
                    res = step.call(["diff", "--summary", "a", "b"])
                    self.assertEqual(res.returncode, 0)
                    with step.external_call() as ext:
                        ext.record(output_bytes=50, duration_ms=5)
                    step.confirm_solved()
                self.assertEqual(factory_calls, 0)
                self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)

        # Step-level env override also skips observer_factory even if BroxyActions default is enabled.
        enabled_actions = BroxyActions(self.cli, env=self.base_env, observer_factory=factory)
        with enabled_actions.step(env={**self.base_env, "BROXY_EFFICIENCY": "0"}) as step:
            step.call(["run", "--", "once"])
            step.confirm_solved()
        self.assertEqual(factory_calls, 0)

    def test_external_call_pre_reserves_before_effect_and_preserves_after_error(self) -> None:
        class TwoPhaseObserver(_RecordingObserver):
            def __init__(self, *, fail_before: bool = False, fail_after: bool = False) -> None:
                super().__init__()
                self.fail_before = fail_before
                self.fail_after = fail_after

            def on_external_call_before(self) -> None:
                self.events.append(("ext_before",))
                if self.fail_before:
                    raise RuntimeError("busy_before")

            def on_external_call_after(
                self, *, output_bytes: int | None, duration_ms: int | None
            ) -> None:
                self.events.append(("ext_after", output_bytes, duration_ms))
                if self.fail_after:
                    raise OSError("busy_after")

        # 1. Pre-effect failure aborts BEFORE the external command runs.
        obs_fail_before = TwoPhaseObserver(fail_before=True)
        effect_ran = False
        with BroxyActions(self.cli, env=self.base_env).step(observer=obs_fail_before) as step:
            with self.assertRaisesRegex(RuntimeError, "busy_before"):
                with step.external_call() as ext:
                    effect_ran = True
                    ext.record(output_bytes=100, duration_ms=5)
            self.assertFalse(effect_ran)
            self.assertEqual(step.accounting.external_calls, 0)
            self.assertFalse(step.observer_failed)

        # 2. Post-effect failure preserves completed work and sets observer_failed.
        obs_fail_after = TwoPhaseObserver(fail_after=True)
        with BroxyActions(self.cli, env=self.base_env).step(observer=obs_fail_after) as step:
            step.verify_correct()
            with step.external_call() as ext:
                result_value = "completed-external-payload"
                ext.record(output_bytes=10_000, duration_ms=15)
            self.assertEqual(result_value, "completed-external-payload")
            self.assertTrue(step.observer_failed)
            self.assertEqual(step.verification, VerificationVerdict.UNVERIFIED)
            self.assertEqual(step.accounting.external_calls, 1)
            self.assertEqual(step.accounting.observed_output_bytes, 10_000)
            self.assertEqual(step.accounting.max_call_duration_ms, 15)
            self.assertTrue(step.accounting.observer_failed)

        # 3. Single-phase record_external_call is removed; ExternalCallScope is one-shot and closes on exit.
        from agent_actions import Step, StepStateError
        self.assertFalse(hasattr(Step, "record_external_call"))
        with BroxyActions(self.cli, env=self.base_env).step() as step:
            with step.external_call() as ext:
                ext.record(output_bytes=100, duration_ms=5)
                with self.assertRaises(StepStateError):
                    ext.record(output_bytes=10, duration_ms=1)
            with self.assertRaises(StepStateError):
                ext.record(output_bytes=10, duration_ms=1)

        # 4. lifecycle_incomplete notifies observer (and skips when flags disabled).
        obs_inc = _RecordingObserver()
        with BroxyActions(self.cli, env=self.base_env).step(observer=obs_inc) as step:
            step.mark_lifecycle_incomplete()
        self.assertIn(("lifecycle_incomplete",), obs_inc.events)
        self.assertFalse(obs_inc.closed_snapshots[0].lifecycle_complete)

        obs_init_inc = _RecordingObserver()
        with BroxyActions(self.cli, env=self.base_env).step(
            complete_lifecycle=False, observer=obs_init_inc
        ):
            pass
        self.assertIn(("lifecycle_incomplete",), obs_init_inc.events)
        self.assertFalse(obs_init_inc.closed_snapshots[0].lifecycle_complete)

    def test_third_party_observers_legacy_and_call_fenced_both_work(self) -> None:
        from unittest.mock import patch

        # 1. Legacy observer (no call_seq param) works on normal, nested external, timeout, and spawn error.
        legacy = _RecordingObserver()
        with BroxyActions(self.cli, env=self.base_env).step(observer=legacy) as step:
            step.call(["run", "--", "ok"], env={**self.base_env, "FAKE_CMD_STDOUT": "abc"})
            with step.external_call() as outer:
                with step.external_call() as inner:
                    inner.record(output_bytes=10, duration_ms=2)
                outer.record(output_bytes=20, duration_ms=5)
            with self.assertRaises(subprocess.TimeoutExpired):
                step.call(
                    ["run", "--", "slow"],
                    env={**self.base_env, "FAKE_CMD_SLEEP": "1.5"},
                    timeout=0.05,
                )
            step.confirm_solved()
        self.assertFalse(step.observer_failed)
        self.assertEqual([ev[0] for ev in legacy.events].count("ext_after"), 2)

        # 2. Legacy observer accidentally returning non-None from before without call_seq param in after.
        class _ReturningLegacyObserver(_RecordingObserver):
            def on_call_before(self, group, action, *, collected):
                super().on_call_before(group, action, collected=collected)
                return "opaque_non_none"

            def on_external_call_before(self):
                super().on_external_call_before()
                return 999

        ret_legacy = _ReturningLegacyObserver()
        with BroxyActions(self.cli, env=self.base_env).step(observer=ret_legacy) as step2:
            step2.call(["run", "--", "ok"])
            with step2.external_call() as ext:
                ext.record(output_bytes=5, duration_ms=1)
            step2.confirm_solved()
        self.assertFalse(step2.observer_failed)
        self.assertEqual([ev[0] for ev in ret_legacy.events].count("after"), 1)
        self.assertEqual([ev[0] for ev in ret_legacy.events].count("ext_after"), 1)

        # 3. Forwarding (*args, **kwargs) proxy around legacy observer (before returns None).
        inner_legacy = _RecordingObserver()

        class _ProxyObserver:
            def on_step_started(self):
                return inner_legacy.on_step_started()

            def on_call_before(self, *args, **kwargs):
                return inner_legacy.on_call_before(*args, **kwargs)

            def on_call_after(self, *args, **kwargs):
                return inner_legacy.on_call_after(*args, **kwargs)

            def on_external_call_before(self, *args, **kwargs):
                return inner_legacy.on_external_call_before(*args, **kwargs)

            def on_external_call_after(self, *args, **kwargs):
                return inner_legacy.on_external_call_after(*args, **kwargs)

            def on_lifecycle_incomplete(self):
                return inner_legacy.on_lifecycle_incomplete()

            def on_step_closed(self, snapshot):
                return inner_legacy.on_step_closed(snapshot)

        with BroxyActions(self.cli, env=self.base_env).step(observer=_ProxyObserver()) as step3:
            step3.call(["run", "--", "proxy"])
            with step3.external_call() as ext:
                ext.record(output_bytes=7, duration_ms=1)
            step3.confirm_solved()
        self.assertFalse(step3.observer_failed)
        self.assertEqual([ev[0] for ev in inner_legacy.events].count("after"), 1)
        self.assertEqual([ev[0] for ev in inner_legacy.events].count("ext_after"), 1)

        # 4. Strict third-party fenced observer REQUIRING call_seq (no default) receives exact tokens!
        class _StrictFencedObserver:
            def __init__(self) -> None:
                self._seq = 100
                self.open_tokens: dict[int, str] = {}
                self.closed_pairs: list[tuple[str, int]] = []

            def on_step_started(self) -> None:
                pass

            def on_call_before(self, group: BroxyGroup, action: ActionSpec, *, collected: bool) -> int:
                self._seq += 1
                self.open_tokens[self._seq] = f"call:{group.value}"
                return self._seq

            def on_call_after(
                self,
                group: BroxyGroup,
                action: ActionSpec,
                outcome: CallDeliveryOutcome,
                *,
                output_bytes: int | None,
                duration_ms: int | None,
                collected: bool,
                call_seq: int,
            ) -> None:
                expected = self.open_tokens.pop(call_seq)
                assert expected == f"call:{group.value}"
                self.closed_pairs.append((outcome.value, call_seq))

            def on_external_call_before(self) -> int:
                self._seq += 1
                self.open_tokens[self._seq] = "external"
                return self._seq

            def on_external_call_after(
                self,
                *,
                output_bytes: int | None,
                duration_ms: int | None,
                call_seq: int,
            ) -> None:
                expected = self.open_tokens.pop(call_seq)
                assert expected == "external"
                self.closed_pairs.append(("external", call_seq))

            def on_lifecycle_incomplete(self) -> None:
                pass

            def on_step_closed(self, snapshot: StepSummarySnapshot) -> None:
                pass

        fenced = _StrictFencedObserver()
        with BroxyActions(self.cli, env=self.base_env).step(observer=fenced) as step4:
            with step4.external_call() as outer:
                with step4.external_call() as inner:
                    inner.record(output_bytes=1, duration_ms=1)
                step4.call(["run", "--", "ok"])
                outer.record(output_bytes=2, duration_ms=2)
            with patch("agent_actions.adapter._spawn_process", side_effect=OSError("spawn_err")):
                with self.assertRaises(OSError):
                    step4.call(["run", "--", "fail"])
            step4.confirm_solved()
        self.assertEqual(fenced.open_tokens, {})
        self.assertEqual(
            fenced.closed_pairs,
            [("external", 102), ("complete", 103), ("external", 101), ("failed", 104)],
        )
