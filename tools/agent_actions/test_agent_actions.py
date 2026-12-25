"""Contract, stateful, and fake-CLI tests for tools/agent_actions (stdlib only)."""

from __future__ import annotations

import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

if __package__:
    from . import (
        ActionKind,
        ActionSpec,
        BroxyActions,
        ENV_ACTION,
        ENV_EFFICIENCY,
        ENV_FEEDBACK,
        ENV_PURPOSE,
        ENV_REASON,
        ENV_SWITCH,
        LABEL_ENV_KEYS,
        LabelProtocol,
        MAX_LABEL_BYTES,
        Purpose,
        Reason,
        Step,
        StepClosedError,
        StepDelivery,
        StepMachine,
        StepOutcome,
        StepReceipt,
        StepStateError,
        Switch,
        classify_feedback_result,
        is_collection_enabled,
        prepare_call_env,
        prepare_feedback_env,
    )
    from . import examples
else:
    _TOOLS_DIR = str(Path(__file__).resolve().parent.parent)
    if _TOOLS_DIR not in sys.path:
        sys.path.insert(0, _TOOLS_DIR)
    from agent_actions import (
        ActionKind,
        ActionSpec,
        BroxyActions,
        ENV_ACTION,
        ENV_EFFICIENCY,
        ENV_FEEDBACK,
        ENV_PURPOSE,
        ENV_REASON,
        ENV_SWITCH,
        LABEL_ENV_KEYS,
        LabelProtocol,
        MAX_LABEL_BYTES,
        Purpose,
        Reason,
        Step,
        StepClosedError,
        StepDelivery,
        StepMachine,
        StepOutcome,
        StepReceipt,
        StepStateError,
        Switch,
        classify_feedback_result,
        is_collection_enabled,
        prepare_call_env,
        prepare_feedback_env,
    )
    from agent_actions import examples


# Records one NUL-terminated sequence per invocation to $FAKE_LOG_DIR/<n>.rec:
# 0..5: feedback, efficiency, action, purpose, reason, switch (each prefixed with
# '+' if set or '-' if unset) followed by exact argv[1..N].
FAKE_CLI_SCRIPT = r"""#!/bin/sh
set -eu
seq=0
while :; do
    rec="$FAKE_LOG_DIR/$seq.rec"
    if (set -C; : > "$rec") 2>/dev/null; then
        break
    fi
    seq=$((seq + 1))
done
emit_var() {
    eval "if [ \"\${$1+x}\" = x ]; then printf '+%s\0' \"\${$1}\"; else printf -- '-\0'; fi"
}
{
    emit_var BROXY_FEEDBACK
    emit_var BROXY_EFFICIENCY
    emit_var BROXY_EFFICIENCY_ACTION
    emit_var BROXY_EFFICIENCY_PURPOSE
    emit_var BROXY_EFFICIENCY_REASON
    emit_var BROXY_EFFICIENCY_SWITCH
    for arg in "$@"; do
        printf '%s\0' "$arg"
    done
} > "$rec"

if [ "${1:-}" = "feedback" ] && [ "${2:-}" = "step" ]; then
    if [ -n "${FAKE_EXPECT_CWD:-}" ] && [ "$(pwd -P)" != "$FAKE_EXPECT_CWD" ]; then
        exit 71
    fi
    mode="${FAKE_FB_MODE:-ok}"
    case "$mode" in
        ok)
            printf 'recorded locally\n'
            exit 0 ;;
        empty_zero)
            exit 0 ;;
        wrong_text)
            printf 'unexpected reply\n'
            exit 0 ;;
        fail2)
            printf 'step rejected\n' >&2
            exit 2 ;;
        sleep)
            sleep 2
            printf 'recorded locally\n'
            exit 0 ;;
        signal)
            kill -TERM $$ ;;
        *)
            exit 99 ;;
    esac
fi

if [ -n "${FAKE_LATE_WRITE:-}" ]; then
    (sleep 0.55 && printf late > "$FAKE_LATE_WRITE") &
    wait
fi
if [ "${FAKE_CMD_SLEEP:-0}" != "0" ]; then
    sleep "$FAKE_CMD_SLEEP"
fi
if [ "${FAKE_ECHO_STDIN:-0}" = "1" ]; then
    cat
fi
if [ -n "${FAKE_CMD_STDOUT:-}" ]; then
    printf '%s' "$FAKE_CMD_STDOUT"
fi
if [ -n "${FAKE_CMD_STDERR:-}" ]; then
    printf '%s' "$FAKE_CMD_STDERR" >&2
fi
exit "${FAKE_CMD_RC:-0}"
"""


def _require_tmpdir() -> str:
    tmp = os.environ.get("TMPDIR", "")
    if not tmp or not os.path.isabs(tmp) or not os.path.isdir(tmp):
        raise AssertionError("tests require an absolute TMPDIR (run inside RAMshift)")
    return tmp


def _decode_var(raw: bytes) -> str | None:
    if raw == b"-":
        return None
    if raw.startswith(b"+"):
        return raw[1:].decode("utf-8")
    raise AssertionError(f"unexpected fake-cli marker: {raw!r}")


def _read_records(log_dir: Path) -> list[dict[str, object]]:
    files = sorted(log_dir.glob("*.rec"), key=lambda p: int(p.stem))
    records: list[dict[str, object]] = []
    for path in files:
        parts = path.read_bytes().split(b"\x00")
        assert parts[-1] == b""
        parts = parts[:-1]
        assert len(parts) >= 6
        records.append({
            "feedback": _decode_var(parts[0]),
            "efficiency": _decode_var(parts[1]),
            "action": _decode_var(parts[2]),
            "purpose": _decode_var(parts[3]),
            "reason": _decode_var(parts[4]),
            "switch": _decode_var(parts[5]),
            "argv": [p.decode("utf-8") for p in parts[6:]],
        })
    return records


class ModelContractTests(unittest.TestCase):
    def test_action_encoding_round_trip_and_byte_bounds(self) -> None:
        cases = [
            (ActionSpec.start(), "start", ("initial", "unknown"), False),
            (ActionSpec.check(), "check", ("verify", "planned"), False),
        ]
        for reason in Reason:
            read_tok = "read" if reason is Reason.UNKNOWN else f"read:{reason.value}"
            cases.append((
                ActionSpec.read(reason=reason),
                read_tok,
                ("drill", reason.value),
                reason not in (Reason.PLANNED, Reason.UNKNOWN, Reason.OTHER),
            ))
            rep_tok = "repeat" if reason is Reason.UNKNOWN else f"repeat:{reason.value}"
            cases.append((
                ActionSpec.repeat(reason=reason),
                rep_tok,
                ("retry", reason.value),
                reason is not Reason.PLANNED,
            ))

        for spec, expected_tok, expected_pair, expected_recovery in cases:
            encoded = spec.to_action_value()
            self.assertEqual(encoded, expected_tok)
            self.assertLessEqual(len(encoded.encode("utf-8")), MAX_LABEL_BYTES)
            self.assertEqual(ActionSpec.parse(encoded), spec)
            self.assertEqual(spec.to_legacy_pair(), expected_pair)
            self.assertEqual(spec.is_recovery, expected_recovery)

    def test_invalid_specs_and_tokens_rejected(self) -> None:
        with self.assertRaises(ValueError):
            ActionSpec(ActionKind.START, Reason.PLANNED)
        with self.assertRaises(ValueError):
            ActionSpec(ActionKind.CHECK, Reason.UNKNOWN)
        for bad in (
            "",
            "start:unknown",
            "start:planned",
            "check:planned",
            "read:",
            "repeat:",
            "read:not_a_reason",
            "repeat:not_a_reason",
            "START",
            "read:planned ",
            "x" * (MAX_LABEL_BYTES + 1),
        ):
            with self.assertRaises(ValueError, msg=f"should reject {bad!r}"):
                ActionSpec.parse(bad)

    def test_double_opt_in_and_env_scrubbing(self) -> None:
        disabled_pairs = [
            {},
            {ENV_FEEDBACK: "1"},
            {ENV_EFFICIENCY: "1"},
            {ENV_FEEDBACK: "0", ENV_EFFICIENCY: "1"},
            {ENV_FEEDBACK: "1", ENV_EFFICIENCY: "0"},
            {ENV_FEEDBACK: "0", ENV_EFFICIENCY: "0"},
            {ENV_FEEDBACK: "true", ENV_EFFICIENCY: "1"},
            {ENV_FEEDBACK: "1", ENV_EFFICIENCY: "yes"},
            {ENV_FEEDBACK: "1 ", ENV_EFFICIENCY: "1"},
        ]
        stale = {
            ENV_ACTION: "repeat:other",
            ENV_PURPOSE: "retry",
            ENV_REASON: "wrong_request",
            ENV_SWITCH: "to_raw",
        }
        spec = ActionSpec.read(reason=Reason.MISSING_DETAIL, switch=Switch.TO_TRIAGE)
        for base_flags in disabled_pairs:
            base = {**base_flags, **stale}
            snapshot = dict(base)
            self.assertFalse(is_collection_enabled(base))
            out_env, active = prepare_call_env(base, spec, LabelProtocol.ACTION)
            self.assertFalse(active)
            self.assertEqual(base, snapshot)
            for key in LABEL_ENV_KEYS:
                self.assertNotIn(key, out_env)
            self.assertEqual(out_env[ENV_FEEDBACK], base_flags.get(ENV_FEEDBACK) or "0")
            self.assertEqual(out_env[ENV_EFFICIENCY], base_flags.get(ENV_EFFICIENCY) or "0")

        enabled_base = {ENV_FEEDBACK: "1", ENV_EFFICIENCY: "1", **stale}
        act_env, active = prepare_call_env(enabled_base, ActionSpec.start(), LabelProtocol.ACTION)
        self.assertTrue(active)
        self.assertEqual(act_env[ENV_ACTION], "start")
        self.assertNotIn(ENV_PURPOSE, act_env)
        self.assertNotIn(ENV_REASON, act_env)
        self.assertNotIn(ENV_SWITCH, act_env)

        leg_env, active = prepare_call_env(enabled_base, spec, LabelProtocol.LEGACY_PAIR)
        self.assertTrue(active)
        self.assertNotIn(ENV_ACTION, leg_env)
        self.assertEqual(leg_env[ENV_PURPOSE], "drill")
        self.assertEqual(leg_env[ENV_REASON], "missing_detail")
        self.assertEqual(leg_env[ENV_SWITCH], "to_triage")

        fb_env, fb_active = prepare_feedback_env(enabled_base)
        self.assertTrue(fb_active)
        for key in LABEL_ENV_KEYS:
            self.assertNotIn(key, fb_env)

    def test_feedback_result_classification(self) -> None:
        self.assertEqual(classify_feedback_result(0, b"recorded locally\n"), StepDelivery.CONFIRMED)
        self.assertEqual(classify_feedback_result(0, b"recorded locally"), StepDelivery.CONFIRMED)
        self.assertEqual(classify_feedback_result(0, b""), StepDelivery.LOST)
        self.assertEqual(classify_feedback_result(0, b"ok\n"), StepDelivery.LOST)
        self.assertEqual(classify_feedback_result(-15, b"recorded locally\n"), StepDelivery.LOST)
        self.assertEqual(classify_feedback_result(1, b""), StepDelivery.FAILED)
        self.assertEqual(classify_feedback_result(2, b"step requires flags"), StepDelivery.FAILED)

    def test_stateful_fsm_invariants(self) -> None:
        rng = random.Random(20261225)
        reasons = list(Reason)
        for _ in range(300):
            complete = rng.choice([True, False])
            machine = StepMachine(complete_lifecycle=complete)
            expected_calls = 0
            expected_recovery = False
            uncertain_attempt = False
            expected_complete = complete
            expected_declared: str | None = None
            in_retry = False
            retry_reason: Reason | None = None

            for _step in range(rng.randint(0, 12)):
                op = rng.choice([
                    "call", "check", "read", "repeat",
                    "enter_retry", "exit_retry",
                    "solved", "unresolved", "abandon", "lost", "unknown", "incomplete",
                ])
                if op == "call":
                    spec = machine.plan_call()
                    if in_retry:
                        self.assertEqual(spec.kind, ActionKind.REPEAT)
                        self.assertEqual(spec.reason, retry_reason)
                    elif not expected_complete:
                        self.assertEqual(spec.kind, ActionKind.UNKNOWN)
                    else:
                        self.assertEqual(spec.kind, ActionKind.START)
                    machine.record_call_started(spec, collected=True)
                    expected_calls += 1
                    expected_recovery = expected_recovery or spec.is_recovery
                    expected_declared = None
                elif op == "check":
                    spec = machine.plan_check()
                    self.assertEqual(spec.kind, ActionKind.CHECK)
                    machine.record_call_started(spec, collected=True)
                    expected_calls += 1
                    expected_declared = None
                elif op == "read":
                    reason = rng.choice(reasons)
                    spec = machine.plan_read(reason=reason)
                    machine.record_call_started(spec, collected=True)
                    expected_calls += 1
                    expected_recovery |= reason not in (Reason.PLANNED, Reason.OTHER, Reason.UNKNOWN)
                    uncertain_attempt |= reason in (Reason.UNKNOWN, Reason.OTHER)
                    expected_declared = None
                elif op == "repeat":
                    reason = rng.choice([None, *reasons])
                    spec = machine.plan_repeat(reason=reason)
                    machine.record_call_started(spec, collected=True)
                    expected_calls += 1
                    expected_recovery |= spec.reason is not Reason.PLANNED
                    expected_declared = None
                elif op == "enter_retry":
                    reason = rng.choice(reasons)
                    if in_retry:
                        with self.assertRaises(StepStateError):
                            machine.begin_retry_attempt(reason=reason)
                    else:
                        machine.begin_retry_attempt(reason=reason)
                        in_retry = True
                        retry_reason = reason
                        if reason is not Reason.PLANNED:
                            expected_recovery = True
                            expected_declared = None
                elif op == "exit_retry":
                    machine.end_retry_attempt()
                    in_retry = False
                    retry_reason = None
                elif op == "solved":
                    machine.confirm_solved()
                    expected_declared = "solved"
                elif op == "unresolved":
                    machine.mark_unresolved()
                    expected_declared = "unresolved"
                elif op == "abandon":
                    machine.abandon()
                    expected_declared = "abandoned"
                elif op == "lost":
                    machine.mark_confirmation_lost()
                    expected_declared = "unknown"
                elif op == "unknown":
                    machine.mark_unknown()
                    expected_declared = "unknown"
                elif op == "incomplete":
                    machine.mark_lifecycle_incomplete()
                    expected_complete = False

                self.assertEqual(machine.calls, expected_calls)
                self.assertEqual(machine.had_recovery, expected_recovery)
                self.assertEqual(machine.lifecycle_complete, expected_complete)

            aborted = rng.choice([True, False])
            outcome = machine.begin_close(aborted_by_exception=aborted)
            if expected_calls == 0 and expected_declared is None:
                self.assertIsNone(outcome)
            elif expected_declared == "solved":
                if not expected_complete or (uncertain_attempt and not expected_recovery):
                    self.assertEqual(outcome, StepOutcome.UNKNOWN)
                elif expected_recovery:
                    self.assertEqual(outcome, StepOutcome.RECOVERED)
                else:
                    self.assertEqual(outcome, StepOutcome.FIRST_PASS)
            elif expected_declared == "unresolved":
                self.assertEqual(outcome, StepOutcome.UNRESOLVED)
            elif expected_declared == "abandoned":
                self.assertEqual(outcome, StepOutcome.ABANDONED)
            elif expected_declared == "unknown":
                self.assertEqual(outcome, StepOutcome.UNKNOWN)
            elif aborted:
                self.assertEqual(outcome, StepOutcome.ABANDONED)
            else:
                self.assertEqual(outcome, StepOutcome.UNKNOWN)

            with self.assertRaises(StepClosedError):
                machine.plan_call()
            with self.assertRaises(StepClosedError):
                machine.confirm_solved()


class FakeCliAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(dir=_require_tmpdir())
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.log_dir = self.base / "records"
        self.log_dir.mkdir(mode=0o700)
        self.cli = self.base / "fake-broxy"
        with os.fdopen(
            os.open(self.cli, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o700),
            "w",
            encoding="utf-8",
        ) as handle:
            handle.write(FAKE_CLI_SCRIPT)
        self.base_env = {
            "PATH": "/usr/bin:/bin",
            ENV_FEEDBACK: "1",
            ENV_EFFICIENCY: "1",
            "FAKE_LOG_DIR": str(self.log_dir),
        }

    def _records(self) -> list[dict[str, object]]:
        return _read_records(self.log_dir)

    def test_no_second_act_wrapper_or_effect_before_validation(self) -> None:
        with BroxyActions(self.cli, env=self.base_env).step() as step:
            with self.assertRaises(ValueError):
                step.check(["act", "repeat:child_failure", "--", "printf", "ok"])
            self.assertEqual(self._records(), [])
            step.check(["--", "act", "arg"])
            step.confirm_solved()
        self.assertEqual(self._records()[0]["argv"], ["--", "act", "arg"])
        self.assertEqual(step.receipt.calls, 1)

    def test_step_submission_uses_configured_working_directory(self) -> None:
        env = dict(self.base_env, FAKE_EXPECT_CWD=str(self.base.resolve()))
        with BroxyActions(self.cli, env=env, cwd=self.base).step() as step:
            step.check(["run", "--", "ok"])
            step.confirm_solved()
        self.assertIs(step.receipt.delivery, StepDelivery.CONFIRMED)

    def test_disabled_wrapper_defaults_cannot_reenable_counters(self) -> None:
        for key in (ENV_FEEDBACK, ENV_EFFICIENCY):
            for value in (None, ""):
                env = dict(self.base_env)
                if value is None:
                    del env[key]
                else:
                    env[key] = value
                with BroxyActions(self.cli, env=env).step() as step:
                    step.call(["run", "--", "ok"])
                rec = self._records()[-1]
                self.assertEqual(rec["feedback" if key == ENV_FEEDBACK else "efficiency"], "0")

    def test_unlabelled_call_and_partial_history_keep_uncertainty(self) -> None:
        actions = BroxyActions(self.cli, env=self.base_env)
        for complete in (True, False):
            with actions.step(complete_lifecycle=complete) as step:
                if complete:
                    step.call(["run", "--", "a"], known=False)
                else:
                    step.call(["run", "--", "a"])
                step.confirm_solved()
            self.assertIsNone(self._records()[-2]["action"])
            self.assertEqual(step.receipt.outcome, StepOutcome.UNKNOWN)
        with actions.step() as step:
            step.read(["log", "slice", "h", "1..2"])
            step.confirm_solved()
        self.assertEqual(step.receipt.outcome, StepOutcome.UNKNOWN)

    def test_owner_step_without_commands_and_split_state(self) -> None:
        env = dict(self.base_env, XDG_STATE_HOME="/a")
        actions = BroxyActions(self.cli, env=env)
        with actions.step() as real:
            real.abandon()
        self.assertEqual(real.receipt.outcome, StepOutcome.ABANDONED)
        self.assertEqual(real.receipt.delivery, StepDelivery.CONFIRMED)
        with actions.step() as split:
            split.call(["run", "--", "a"], env=dict(env, XDG_STATE_HOME="/b"))
            split.confirm_solved()
        self.assertEqual(split.receipt.delivery, StepDelivery.SKIPPED_SCOPE)
        self.assertEqual(len(self._records()), 2)

    def test_unstarted_call_in_other_scope_preserves_owner_outcome(self) -> None:
        env = dict(self.base_env, XDG_STATE_HOME="/a")
        other = dict(env, XDG_STATE_HOME="/b")
        with BroxyActions(self.cli, env=env).step() as step:
            with self.assertRaises(UnicodeEncodeError):
                step.call(["run", "--", "ok"], env=other, cwd=chr(0xD800))
            with self.assertRaises(FileNotFoundError):
                step.call(["run", "--", "ok"], env=other, cwd=self.base / "absent")
            step.abandon()
        self.assertEqual(step.calls, 0)
        self.assertEqual(step.receipt.outcome, StepOutcome.ABANDONED)
        self.assertEqual(step.receipt.delivery, StepDelivery.CONFIRMED)
        self.assertEqual(len(self._records()), 1)

    def test_no_step_forgery_or_pre_spawn_count(self) -> None:
        actions = BroxyActions(self.cli, env=self.base_env)
        for args in (["feedback", "step", "--case", "first_pass"],
                     ["feedback", "--case", "first_pass", "step"], ["run", "--", "\ud800"]):
            with self.assertRaises(ValueError):
                with actions.step() as step:
                    step.call(args)
            self.assertEqual(step.calls, 0)
        self.assertEqual(self._records(), [])

    def test_feedback_interruption_does_not_hide_owner_exception(self) -> None:
        actions = BroxyActions(self.cli, env=self.base_env)
        step = actions.step()
        with patch.object(step, "_emit_step_once", side_effect=KeyboardInterrupt):
            with self.assertRaisesRegex(RuntimeError, "owner"):
                with step:
                    step.call(["run", "--", "a"])
                    raise RuntimeError("owner")
        self.assertEqual(step.receipt.delivery, StepDelivery.LOST)

    def test_action_protocol_all_methods_and_reasons(self) -> None:
        actions = BroxyActions(self.cli, protocol=LabelProtocol.ACTION, env=self.base_env)
        with actions.step() as step:
            step.call(["run", "--", "alpha"])
            step.check(["run", "--", "beta"])
            for reason in Reason:
                step.read(["log", "slice", "h", "1..2"], reason=reason)
                step.repeat(["run", "--", "gamma"], reason=reason)
            step.confirm_solved()

        recs = self._records()
        # 1 start + 1 check + 10 read + 10 repeat + 1 feedback step = 23
        self.assertEqual(len(recs), 23)
        self.assertEqual(recs[0]["action"], "start")
        self.assertIsNone(recs[0]["purpose"])
        self.assertIsNone(recs[0]["reason"])
        self.assertEqual(recs[1]["action"], "check")

        idx = 2
        for reason in Reason:
            expected_read = "read" if reason is Reason.UNKNOWN else f"read:{reason.value}"
            expected_rep = "repeat" if reason is Reason.UNKNOWN else f"repeat:{reason.value}"
            self.assertEqual(recs[idx]["action"], expected_read)
            self.assertIsNone(recs[idx]["purpose"])
            self.assertIsNone(recs[idx]["reason"])
            self.assertEqual(recs[idx + 1]["action"], expected_rep)
            self.assertIsNone(recs[idx + 1]["purpose"])
            self.assertIsNone(recs[idx + 1]["reason"])
            idx += 2

        self.assertEqual(recs[-1]["argv"], ["feedback", "step", "--case", "recovered"])
        self.assertIsNone(recs[-1]["action"])
        self.assertEqual(step.receipt, StepReceipt(
            outcome=StepOutcome.RECOVERED,
            delivery=StepDelivery.CONFIRMED,
            calls=22,
            collected_calls=22,
            had_recovery=True,
            lifecycle_complete=True,
            feedback_returncode=0,
        ))

    def test_legacy_pair_protocol_and_stale_env_scrubbing(self) -> None:
        dirty_env = {
            **self.base_env,
            ENV_ACTION: "repeat:other",
            ENV_PURPOSE: "retry",
            ENV_REASON: "wrong_request",
            ENV_SWITCH: "to_raw",
        }
        dirty_copy = dict(dirty_env)

        legacy = BroxyActions(self.cli, protocol=LabelProtocol.LEGACY_PAIR, env=dirty_env)
        with legacy.step() as step:
            step.call(["run", "--", "one"])
            step.check(["run", "--", "two"])
            step.read(["log", "grep", "h", "err"], reason=Reason.CAPTURE_GAP, switch=Switch.TO_TRIAGE)
            step.repeat(["run", "--", "three"], reason=Reason.FILTER_FAILURE)
            step.confirm_solved()

        self.assertEqual(dirty_env, dirty_copy)
        recs = self._records()
        self.assertEqual(len(recs), 5)
        self.assertEqual(
            [(r["action"], r["purpose"], r["reason"], r["switch"]) for r in recs],
            [
                (None, "initial", "unknown", None),
                (None, "verify", "planned", None),
                (None, "drill", "capture_gap", "to_triage"),
                (None, "retry", "filter_failure", None),
                (None, None, None, None),
            ],
        )
        self.assertEqual(recs[-1]["argv"], ["feedback", "step", "--case", "recovered"])

    def test_action_protocol_scrubs_legacy_pair_so_it_cannot_override(self) -> None:
        dirty_env = {
            **self.base_env,
            ENV_PURPOSE: "retry",
            ENV_REASON: "wrong_request",
            ENV_SWITCH: "to_summary",
        }
        actions = BroxyActions(self.cli, protocol=LabelProtocol.ACTION, env=dirty_env)
        with actions.step() as step:
            step.call(["run", "--", "cmd"])
            step.confirm_solved()

        recs = self._records()
        self.assertEqual(len(recs), 2)
        self.assertEqual(recs[0]["action"], "start")
        self.assertIsNone(recs[0]["purpose"])
        self.assertIsNone(recs[0]["reason"])
        self.assertIsNone(recs[0]["switch"])
        self.assertEqual(recs[1]["argv"], ["feedback", "step", "--case", "first_pass"])
        self.assertIsNone(recs[1]["purpose"])
        self.assertIsNone(recs[1]["reason"])
        self.assertIsNone(recs[1]["switch"])

    def test_independent_calls_and_planned_reads_stay_first_pass(self) -> None:
        actions = BroxyActions(self.cli, env=self.base_env)
        with actions.step() as step:
            step.call(["run", "--", "same", "cmd"])
            step.call(["run", "--", "same", "cmd"])
            step.check(["run", "--", "git", "status"])
            step.read(["log", "slice", "h", "1..5"], reason=Reason.PLANNED)
            step.confirm_solved()

        recs = self._records()
        self.assertEqual([r["action"] for r in recs[:4]], ["start", "start", "check", "read:planned"])
        self.assertEqual(recs[4]["argv"], ["feedback", "step", "--case", "first_pass"])
        assert step.receipt is not None
        self.assertEqual(step.receipt.outcome, StepOutcome.FIRST_PASS)
        self.assertFalse(step.receipt.had_recovery)

    def test_explicit_retry_attempt_scope_and_nesting_guard(self) -> None:
        actions = BroxyActions(self.cli, env=self.base_env)
        with actions.step() as step:
            step.call(["run", "--", "first"])
            with step.retry_attempt(reason=Reason.CHILD_FAILURE):
                step.call(["run", "--", "clean"])
                step.call(["run", "--", "rebuild"])
                step.check(["run", "--", "verify"])
                step.read(["log", "slice", "h", "1..9"], reason=Reason.MISSING_DETAIL)
                step.repeat(["run", "--", "inherit-reason"])
                step.repeat(["run", "--", "override-reason"], reason=Reason.CHANGED_INPUT)
                with self.assertRaises(StepStateError):
                    with step.retry_attempt(reason=Reason.OTHER):
                        pass
            # Independent new action after retry_attempt returns to initial.
            step.call(["run", "--", "independent-after"])
            step.confirm_solved()

        recs = self._records()
        self.assertEqual(
            [r["action"] for r in recs[:-1]],
            [
                "start",
                "repeat:child_failure",
                "repeat:child_failure",
                "check",
                "read:missing_detail",
                "repeat:child_failure",
                "repeat:changed_input",
                "start",
            ],
        )
        self.assertEqual(recs[-1]["argv"], ["feedback", "step", "--case", "recovered"])

    def test_retry_attempt_clears_on_exception(self) -> None:
        actions = BroxyActions(self.cli, env=self.base_env)
        with actions.step() as step:
            with self.assertRaises(RuntimeError):
                with step.retry_attempt(reason=Reason.WRONG_REQUEST):
                    step.call(["run", "--", "in-retry"])
                    raise RuntimeError("abort retry block")
            # Next call outside retry_attempt must be initial again.
            step.call(["run", "--", "fresh"])
            step.confirm_solved()

        recs = self._records()
        self.assertEqual([r["action"] for r in recs[:-1]], ["repeat:wrong_request", "start"])
        self.assertEqual(recs[-1]["argv"], ["feedback", "step", "--case", "recovered"])

    def test_no_guessing_from_exit_argv_or_switch(self) -> None:
        # 1. Non-zero exit code + --raw/--triage in argv does not guess switch or unresolved.
        fail_env = {**self.base_env, "FAKE_CMD_RC": "127"}
        actions = BroxyActions(self.cli, env=fail_env)
        with actions.step() as step:
            res = step.call(["run", "--raw", "--triage", "--", "missing-bin"])
            self.assertEqual(res.returncode, 127)
            step.confirm_solved()

        recs = self._records()
        self.assertEqual(recs[0]["action"], "start")
        self.assertIsNone(recs[0]["switch"])
        self.assertEqual(recs[1]["argv"], ["feedback", "step", "--case", "first_pass"])

        # 2. Exit 0 without owner confirmation does NOT guess first_pass; emits unknown.
        ok_actions = BroxyActions(self.cli, env=self.base_env)
        with ok_actions.step() as unfinished:
            res = unfinished.call(["log", "slice", "h", "1..5"])
            self.assertEqual(res.returncode, 0)

        recs = self._records()
        self.assertEqual(recs[2]["action"], "start")
        self.assertEqual(recs[3]["argv"], ["feedback", "step", "--case", "unknown"])

        # 3. Direct switch works once and does not bleed into the next call.
        with ok_actions.step() as sw_step:
            sw_step.call(["run", "--", "a"], switch=Switch.TO_RAW)
            sw_step.call(["run", "--", "b"])
            sw_step.confirm_solved()
        recs = self._records()
        self.assertEqual(recs[4]["switch"], "to_raw")
        self.assertIsNone(recs[5]["switch"])

    def test_incomplete_lifecycle_confirmation_lost_and_stale_confirmation(self) -> None:
        actions = BroxyActions(self.cli, env=self.base_env)

        with actions.step(complete_lifecycle=False) as s1:
            s1.call(["run", "--", "a"])
            s1.confirm_solved()

        with actions.step() as s2:
            s2.call(["run", "--", "a"])
            s2.repeat(["run", "--", "b"], reason=Reason.WRONG_REQUEST)
            s2.mark_lifecycle_incomplete()
            s2.confirm_solved()

        with actions.step() as s3:
            s3.call(["run", "--", "a"])
            s3.confirm_solved()
            s3.mark_confirmation_lost()

        # New call after confirm_solved invalidates stale confirmation.
        with actions.step() as s4:
            s4.call(["run", "--", "a"])
            s4.confirm_solved()
            s4.call(["run", "--", "b"])

        # Incomplete lifecycle still allows explicit unresolved and abandoned.
        with actions.step(complete_lifecycle=False) as s5:
            s5.call(["run", "--", "a"])
            s5.mark_unresolved()

        with actions.step(complete_lifecycle=False) as s6:
            s6.call(["run", "--", "a"])
            s6.abandon()

        feedback_cases = [
            r["argv"][3] for r in self._records() if r["argv"][:2] == ["feedback", "step"]
        ]
        self.assertEqual(
            feedback_cases,
            ["unknown", "unknown", "unknown", "unknown", "unresolved", "abandoned"],
        )

    def test_exceptions_empty_step_and_repeated_close(self) -> None:
        actions = BroxyActions(self.cli, env=self.base_env)

        # Unhandled exception after call -> abandoned, original exception preserved.
        with self.assertRaisesRegex(ValueError, "owner failure"):
            with actions.step() as exc_step:
                exc_step.call(["run", "--", "a"])
                raise ValueError("owner failure")
        assert exc_step.receipt is not None
        self.assertEqual(exc_step.receipt.outcome, StepOutcome.ABANDONED)
        self.assertEqual(exc_step.receipt.delivery, StepDelivery.CONFIRMED)

        # Explicit unresolved preserved when re-raising exception.
        with self.assertRaisesRegex(RuntimeError, "re-raised"):
            with actions.step() as unres_step:
                unres_step.call(["run", "--", "a"])
                unres_step.mark_unresolved()
                raise RuntimeError("re-raised")
        assert unres_step.receipt is not None
        self.assertEqual(unres_step.receipt.outcome, StepOutcome.UNRESOLVED)

        # A confirmed zero-call step is real. Unused contexts do not create a step.
        with actions.step() as empty_plain:
            pass
        with actions.step() as empty_confirmed:
            empty_confirmed.confirm_solved()
        with self.assertRaises(KeyError):
            with actions.step() as empty_exc:
                raise KeyError("before broxy")
        self.assertEqual(empty_confirmed.receipt.outcome, StepOutcome.FIRST_PASS)
        for s in (empty_plain, empty_exc):
            assert s.receipt is not None
            self.assertIsNone(s.receipt.outcome)
            self.assertEqual(s.receipt.delivery, StepDelivery.SKIPPED_EMPTY)
            self.assertEqual(s.receipt.calls, 0)

        # Repeated close inside with + __exit__ emits exactly once; post-close calls fail.
        with actions.step() as dup_step:
            dup_step.call(["run", "--", "once"])
            dup_step.confirm_solved()
            r1 = dup_step.close()
            r2 = dup_step.close()
            with self.assertRaises(StepClosedError):
                dup_step.call(["run", "--", "after-close"])
            with self.assertRaises(StepClosedError):
                dup_step.confirm_solved()
            with self.assertRaises(StepClosedError):
                with dup_step.retry_attempt(reason=Reason.OTHER):
                    pass
        self.assertEqual(r1, r2)
        self.assertEqual(r1, dup_step.receipt)

        # Closing while inside retry_attempt cleanly closes without crashing on exit.
        with actions.step() as close_in_retry:
            with close_in_retry.retry_attempt(reason=Reason.OTHER):
                close_in_retry.call(["run", "--", "in-retry"])
                close_in_retry.confirm_solved()
                close_in_retry.close()
        assert close_in_retry.receipt is not None
        self.assertEqual(close_in_retry.receipt.outcome, StepOutcome.RECOVERED)

        # Includes empty_confirmed exactly once.
        feedback_cases = [
            r["argv"][3] for r in self._records() if r["argv"][:2] == ["feedback", "step"]
        ]
        self.assertEqual(feedback_cases, ["abandoned", "unresolved", "first_pass", "first_pass", "recovered"])

    def test_fault_isolation_feedback_failures_and_confirmation_loss(self) -> None:
        scenarios = [
            ("fail2", StepDelivery.FAILED, 2),
            ("empty_zero", StepDelivery.LOST, 0),
            ("wrong_text", StepDelivery.LOST, 0),
            ("sleep", StepDelivery.LOST, None),
            ("signal", StepDelivery.LOST, -15),
        ]
        for mode, expected_delivery, expected_rc in scenarios:
            with self.subTest(mode=mode):
                run_dir = self.base / f"rec-{mode}"
                run_dir.mkdir(mode=0o700)
                env = {**self.base_env, "FAKE_LOG_DIR": str(run_dir), "FAKE_FB_MODE": mode}
                actions = BroxyActions(self.cli, env=env, feedback_timeout=0.15)
                with actions.step() as step:
                    res = step.call(["run", "--", "side-effect"])
                    self.assertEqual(res.returncode, 0)
                    step.confirm_solved()

                assert step.receipt is not None
                self.assertEqual(step.receipt.outcome, StepOutcome.FIRST_PASS)
                self.assertEqual(step.receipt.delivery, expected_delivery)
                self.assertEqual(step.receipt.feedback_returncode, expected_rc)
                recs = _read_records(run_dir)
                # Command ran once, feedback step attempted once (never retried).
                self.assertEqual(len(recs), 2)
                self.assertEqual(recs[0]["argv"], ["run", "--", "side-effect"])
                self.assertEqual(recs[1]["argv"], ["feedback", "step", "--case", "first_pass"])

    def test_feedback_failure_never_hides_owner_exception(self) -> None:
        env = {**self.base_env, "FAKE_FB_MODE": "fail2"}
        actions = BroxyActions(self.cli, env=env)
        with self.assertRaisesRegex(RuntimeError, "primary owner crash"):
            with actions.step() as step:
                step.call(["run", "--", "critical"])
                raise RuntimeError("primary owner crash")

        assert step.receipt is not None
        self.assertEqual(step.receipt.outcome, StepOutcome.ABANDONED)
        self.assertEqual(step.receipt.delivery, StepDelivery.FAILED)
        self.assertEqual(step.receipt.feedback_returncode, 2)
        recs = self._records()
        self.assertEqual(len(recs), 2)

    def test_timeout_stops_the_command_group(self) -> None:
        marker = self.base / "late-write"
        env = dict(self.base_env, FAKE_LATE_WRITE=str(marker))
        with self.assertRaises(subprocess.TimeoutExpired):
            with BroxyActions(self.cli, env=env).step() as step:
                step.call(["run", "--", "work"], timeout=0.2)
        self.assertEqual(step.calls, 1)
        time.sleep(0.65)
        self.assertFalse(marker.exists())
        self.assertEqual(len(self._records()), 2)

    def test_recovery_with_only_a_check_or_external_work(self) -> None:
        actions = BroxyActions(self.cli, env=self.base_env)
        with actions.step() as step:
            with step.retry_attempt(reason=Reason.CHILD_FAILURE):
                step.check(["run", "--", "verify"])
            step.confirm_solved()
        self.assertEqual(self._records()[0]["action"], "check")
        self.assertEqual(step.receipt.outcome, StepOutcome.RECOVERED)
        with actions.step() as external:
            with external.retry_attempt():
                external.confirm_solved()
        self.assertEqual(external.receipt.outcome, StepOutcome.RECOVERED)
        with actions.step() as planned:
            with planned.retry_attempt(reason=Reason.PLANNED):
                planned.check(["run", "--", "verify"])
            planned.confirm_solved()
        self.assertEqual(planned.receipt.outcome, StepOutcome.FIRST_PASS)

    def test_equivalent_state_directories_share_one_outcome(self) -> None:
        state = self.base / "state"
        state.mkdir()
        alias = self.base / "alias"
        alias.symlink_to(state)
        env = dict(self.base_env, XDG_STATE_HOME=str(state))
        with BroxyActions(self.cli, env=env).step() as step:
            for path in (str(state) + "/", str(alias)):
                step.check(["run", "--", "ok"], env=dict(env, XDG_STATE_HOME=path))
            step.confirm_solved()
        self.assertEqual(step.receipt.delivery, StepDelivery.CONFIRMED)
        self.assertEqual(len(self._records()), 3)

    def test_owner_command_timeout_and_spawn_error(self) -> None:
        # Command timeout propagates untouched, does not retry command, emits abandoned.
        slow_env = {**self.base_env, "FAKE_CMD_SLEEP": "2"}
        actions = BroxyActions(self.cli, env=slow_env, timeout=0.15)
        with self.assertRaises(subprocess.TimeoutExpired):
            with actions.step() as timeout_step:
                timeout_step.call(["run", "--", "slow"])
        assert timeout_step.receipt is not None
        self.assertEqual(timeout_step.receipt.calls, 1)
        self.assertEqual(timeout_step.receipt.outcome, StepOutcome.ABANDONED)
        self.assertEqual(timeout_step.receipt.delivery, StepDelivery.CONFIRMED)
        recs = self._records()
        self.assertEqual(len(recs), 2)
        self.assertEqual(recs[1]["argv"], ["feedback", "step", "--case", "abandoned"])

        # CLI disappears after init -> OSError propagates, 0 calls recorded, skipped_empty.
        ephemeral = self.base / "vanish-broxy"
        ephemeral.write_text(FAKE_CLI_SCRIPT, encoding="utf-8")
        ephemeral.chmod(0o700)
        vanishing = BroxyActions(ephemeral, env=self.base_env)
        with self.assertRaises(FileNotFoundError):
            with vanishing.step() as spawn_fail:
                ephemeral.unlink()
                spawn_fail.call(["run", "--", "never-ran"])
        assert spawn_fail.receipt is not None
        self.assertEqual(spawn_fail.receipt.calls, 0)
        self.assertIsNone(spawn_fail.receipt.outcome)
        self.assertEqual(spawn_fail.receipt.delivery, StepDelivery.SKIPPED_EMPTY)

    def test_keyboard_interrupt_during_feedback_keeps_receipt_consistent(self) -> None:
        actions = BroxyActions(self.cli, env=self.base_env)
        with self.assertRaises(KeyboardInterrupt):
            with actions.step() as step:
                step.call(["run", "--", "work"])
                step.confirm_solved()
                with patch.object(step, "_emit_step_once", side_effect=KeyboardInterrupt):
                    step.close()
        self.assertTrue(step.is_closed)
        assert step.receipt is not None
        self.assertEqual(step.receipt.outcome, StepOutcome.FIRST_PASS)
        self.assertEqual(step.receipt.delivery, StepDelivery.LOST)
        self.assertEqual(step.close(), step.receipt)

    def test_double_opt_in_and_opt_out_respected(self) -> None:
        cases = [
            {"PATH": "/usr/bin:/bin", "FAKE_LOG_DIR": str(self.log_dir)},
            {"PATH": "/usr/bin:/bin", "FAKE_LOG_DIR": str(self.log_dir), ENV_FEEDBACK: "1"},
            {"PATH": "/usr/bin:/bin", "FAKE_LOG_DIR": str(self.log_dir), ENV_EFFICIENCY: "1"},
            {"PATH": "/usr/bin:/bin", "FAKE_LOG_DIR": str(self.log_dir), ENV_FEEDBACK: "0", ENV_EFFICIENCY: "1"},
            {"PATH": "/usr/bin:/bin", "FAKE_LOG_DIR": str(self.log_dir), ENV_FEEDBACK: "1", ENV_EFFICIENCY: "0"},
            {"PATH": "/usr/bin:/bin", "FAKE_LOG_DIR": str(self.log_dir), ENV_FEEDBACK: "0", ENV_EFFICIENCY: "0"},
        ]
        for idx, env in enumerate(cases):
            actions = BroxyActions(self.cli, env={**env, ENV_PURPOSE: "retry", ENV_SWITCH: "to_raw"})
            with actions.step() as step:
                step.call(["run", "--", f"case-{idx}"])
                step.confirm_solved()
            assert step.receipt is not None
            self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
            self.assertEqual(step.receipt.calls, 1)
            self.assertEqual(step.receipt.collected_calls, 0)

        recs = self._records()
        # Only the 6 owner commands ran; zero feedback step invocations.
        self.assertEqual(len(recs), len(cases))
        for rec, env in zip(recs, cases):
            self.assertEqual(rec["feedback"], env.get(ENV_FEEDBACK) or "0")
            self.assertEqual(rec["efficiency"], env.get(ENV_EFFICIENCY) or "0")
            self.assertIsNone(rec["action"])
            self.assertIsNone(rec["purpose"])
            self.assertIsNone(rec["reason"])
            self.assertIsNone(rec["switch"])

        # Close-time opt-out via live os.environ is also respected without mutating os.environ.
        live_env = {**self.base_env}
        with patch.dict(os.environ, live_env, clear=True):
            live_actions = BroxyActions(self.cli)
            with live_actions.step() as live_step:
                live_step.call(["run", "--", "enabled-then-disabled"])
                live_step.confirm_solved()
                os.environ[ENV_EFFICIENCY] = "0"
            assert live_step.receipt is not None
            self.assertEqual(live_step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
            self.assertEqual(live_step.receipt.collected_calls, 1)

    def test_security_no_shell_privacy_and_global_env_immutability(self) -> None:
        # Reject relative, nonexistent, directory, and non-executable CLI paths.
        with self.assertRaises(ValueError):
            BroxyActions("fake-broxy")
        with self.assertRaises(ValueError):
            BroxyActions(self.base / "does-not-exist")
        with self.assertRaises(ValueError):
            BroxyActions(self.base)
        non_exec = self.base / "plain-file"
        non_exec.write_text("#!/bin/sh\n", encoding="utf-8")
        non_exec.chmod(0o600)
        with self.assertRaises(ValueError):
            BroxyActions(non_exec)
        with self.assertRaises(ValueError):
            Step(cli="relative-broxy")
        with self.assertRaises(ValueError):
            BroxyActions(self.cli, timeout=0)
        with self.assertRaises(ValueError):
            BroxyActions(self.cli, feedback_timeout=True)  # type: ignore[arg-type]

        actions = BroxyActions(self.cli, env=self.base_env)
        pwned = self.base / "pwned"
        secret_arg = f"secret-handle-42; touch {pwned}; $(id)"
        env_before = dict(os.environ)

        with actions.step() as step:
            with self.assertRaises(TypeError):
                step.call("run -- echo hi")  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                step.call([])
            with self.assertRaises(ValueError):
                step.read(["log", "slice", "h", "1..2"], reason="invented_reason")
            with self.assertRaises(ValueError):
                step.call(["run", "--", "ok"], switch="invented_switch")

            res = step.call(
                ["run", "--", secret_arg],
                env={**self.base_env, "FAKE_CMD_STDOUT": "sensitive-stdout-token"},
            )
            self.assertEqual(res.stdout, b"sensitive-stdout-token")
            step.confirm_solved()

        self.assertFalse(pwned.exists())
        self.assertEqual(dict(os.environ), env_before)
        recs = self._records()
        # Rejected validation calls must not have spawned CLI; only 1 call + 1 feedback ran.
        self.assertEqual(len(recs), 2)
        self.assertEqual(recs[0]["argv"], ["run", "--", secret_arg])

        # Receipt holds zero commands, secrets, paths, or output.
        receipt_text = repr(step.receipt)
        self.assertNotIn("secret-handle-42", receipt_text)
        self.assertNotIn("sensitive-stdout-token", receipt_text)
        self.assertNotIn(str(self.base), receipt_text)

    def test_stdin_piping_io_validation_and_context_reentry_guards(self) -> None:
        env = {**self.base_env, "FAKE_ECHO_STDIN": "1"}
        actions = BroxyActions(self.cli, env=env)
        step = actions.step()
        with step:
            with self.assertRaises(StepStateError):
                with step:
                    pass
            with self.assertRaises(TypeError):
                step.call(["scan"], input="str-without-text", text=False)
            with self.assertRaises(TypeError):
                step.call(["scan"], input=b"bytes-with-text", text=True)

            raw_res = step.call(["scan"], input=b"hello-bytes")
            self.assertEqual(raw_res.stdout, b"hello-bytes")
            txt_res = step.call(["scan"], input="hello-text", text=True)
            self.assertEqual(txt_res.stdout, "hello-text")
            step.confirm_solved()

        with self.assertRaises(StepClosedError):
            with step:
                pass

        recs = self._records()
        # Only the 2 valid scan calls + 1 feedback step ran; invalid I/O calls never spawned CLI.
        self.assertEqual(len(recs), 3)
        self.assertEqual(recs[2]["argv"], ["feedback", "step", "--case", "first_pass"])

    def test_examples_run_cleanly(self) -> None:
        summary = examples.run_examples(_require_tmpdir())
        self.assertEqual(summary["first_pass"], {"outcome": "first_pass", "delivery": "confirmed"})
        self.assertEqual(summary["recovered"], {"outcome": "recovered", "delivery": "confirmed"})
        self.assertEqual(
            summary["incomplete_lifecycle_legacy"],
            {"outcome": "unknown", "delivery": "confirmed"},
        )
        self.assertEqual(
            summary["disabled_opt_in"],
            {"outcome": "first_pass", "delivery": "skipped_disabled"},
        )
        self.assertEqual(summary["recorded_invocations"], 12)


if __name__ == "__main__":
    unittest.main()
