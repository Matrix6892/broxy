"""Consent-alignment, monotonic opt-out, and child-env scrubbing tests for tools/agent_actions."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import (
        ActionSpec,
        BroxyActions,
        BroxyGroup,
        CallDeliveryOutcome,
        ENV_ACTION,
        ENV_EFFICIENCY,
        ENV_FEEDBACK,
        ENV_PURPOSE,
        ENV_REASON,
        ENV_SWITCH,
        StepDelivery,
        StepObserver,
        StepStateError,
        StepSummarySnapshot,
    )
    from .accounting import (
        ConsentGate,
        ConsentObserver,
        bind_observer_consent_source,
        consent_flags_env,
        disable_collection_in_env,
        notify_collection_disabled,
        query_consent_gate,
    )
    from .test_agent_actions import FAKE_CLI_SCRIPT, _read_records, _require_tmpdir
else:
    _TOOLS_DIR = str(Path(__file__).resolve().parent.parent)
    if _TOOLS_DIR not in sys.path:
        sys.path.insert(0, _TOOLS_DIR)
    from agent_actions import (  # noqa: E402
        ActionSpec,
        BroxyActions,
        BroxyGroup,
        CallDeliveryOutcome,
        ENV_ACTION,
        ENV_EFFICIENCY,
        ENV_FEEDBACK,
        ENV_PURPOSE,
        ENV_REASON,
        ENV_SWITCH,
        StepDelivery,
        StepObserver,
        StepStateError,
        StepSummarySnapshot,
    )
    from agent_actions.accounting import (  # noqa: E402
        ConsentGate,
        ConsentObserver,
        bind_observer_consent_source,
        consent_flags_env,
        disable_collection_in_env,
        notify_collection_disabled,
        query_consent_gate,
    )
    from agent_actions.test_agent_actions import (  # noqa: E402
        FAKE_CLI_SCRIPT,
        _read_records,
        _require_tmpdir,
    )


class _ConsentAwareObserver:
    def __init__(self, *, allowed: bool = True) -> None:
        self.allowed = allowed
        self.disabled_notified = 0
        self.bound_sources: list[object] = []
        self.events: list[tuple[object, ...]] = []
        self.closed_snapshots: list[StepSummarySnapshot] = []

    def is_collection_allowed(self) -> bool:
        return self.allowed

    def bind_consent_source(self, source) -> None:
        self.bound_sources.append(source)

    def on_collection_disabled(self) -> None:
        self.disabled_notified += 1
        self.allowed = False

    def on_step_started(self) -> None:
        self.events.append(("started",))

    def on_call_before(self, group: BroxyGroup, action: ActionSpec, *, collected: bool) -> None:
        self.events.append(("before", group, collected))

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
        self.events.append(("after", group, outcome, collected))

    def on_external_call_before(self) -> None:
        self.events.append(("ext_before",))

    def on_external_call_after(
        self, *, output_bytes: int | None, duration_ms: int | None
    ) -> None:
        self.events.append(("ext_after", output_bytes, duration_ms))

    def on_lifecycle_incomplete(self) -> None:
        self.events.append(("lifecycle_incomplete",))

    def on_step_closed(self, snapshot: StepSummarySnapshot) -> None:
        self.events.append(("closed", snapshot.collection_disabled))
        self.closed_snapshots.append(snapshot)


class _LegacyObserver:
    def on_step_started(self) -> None: ...
    def on_call_before(self, group, action, *, collected) -> None: ...
    def on_call_after(self, group, action, outcome, *, output_bytes, duration_ms, collected) -> None: ...
    def on_external_call_before(self) -> None: ...
    def on_external_call_after(self, *, output_bytes, duration_ms) -> None: ...
    def on_lifecycle_incomplete(self) -> None: ...
    def on_step_closed(self, snapshot) -> None: ...


class ConsentHelpersUnitTests(unittest.TestCase):
    def test_protocols_and_pure_helpers(self) -> None:
        legacy = _LegacyObserver()
        aware = _ConsentAwareObserver()
        self.assertIsInstance(legacy, StepObserver)
        self.assertNotIsInstance(legacy, ConsentGate)
        self.assertIsInstance(aware, StepObserver)
        self.assertIsInstance(aware, ConsentGate)
        self.assertIsInstance(aware, ConsentObserver)

        # Legacy targets without is_collection_allowed default to True.
        self.assertTrue(query_consent_gate(legacy))
        self.assertTrue(query_consent_gate(object()))

        # Strict bool check (non-bool truthy values fail closed).
        class _TruthyFakeGate:
            def is_collection_allowed(self):
                return "yes"

        self.assertFalse(query_consent_gate(_TruthyFakeGate()))
        self.assertTrue(query_consent_gate(aware))
        aware.allowed = False
        self.assertFalse(query_consent_gate(aware))

        # disable_collection_in_env only overwrites when both flags are "1", never mutating input.
        enabled = {ENV_FEEDBACK: "1", ENV_EFFICIENCY: "1", "PATH": "/usr/bin"}
        scrubbed = disable_collection_in_env(enabled)
        self.assertEqual(scrubbed[ENV_FEEDBACK], "0")
        self.assertEqual(scrubbed[ENV_EFFICIENCY], "0")
        self.assertEqual(enabled[ENV_FEEDBACK], "1")
        self.assertEqual(enabled[ENV_EFFICIENCY], "1")

        partial = {ENV_FEEDBACK: "0", ENV_EFFICIENCY: "1"}
        self.assertIs(disable_collection_in_env(partial), partial)

        # notify / bind helpers ignore None and legacy objects cleanly.
        notify_collection_disabled(None)
        notify_collection_disabled(legacy)
        bind_observer_consent_source(None, lambda: {})
        bind_observer_consent_source(legacy, lambda: {})
        bind_observer_consent_source(aware, lambda: enabled)
        notify_collection_disabled(aware)
        self.assertEqual(len(aware.bound_sources), 1)
        self.assertEqual(aware.disabled_notified, 1)
        self.assertEqual(dict(consent_flags_env(True)), {ENV_FEEDBACK: "1", ENV_EFFICIENCY: "1"})
        self.assertEqual(dict(consent_flags_env(False)), {ENV_FEEDBACK: "0", ENV_EFFICIENCY: "0"})


class AdapterConsentAlignmentTests(unittest.TestCase):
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
            ENV_FEEDBACK: "1",
            ENV_EFFICIENCY: "1",
            "FAKE_LOG_DIR": str(self.log_dir),
        }

    def test_consent_callback_binding_can_supply_the_lock_probe(self) -> None:
        class Observer(_ConsentAwareObserver):
            owned = False

            def bind_consent_source(self, source):
                self.bound_sources.append(source)
                return lambda: self.owned

        observer = Observer()
        step = BroxyActions(self.cli, env=self.base_env).step(observer=observer)
        observer.owned = True
        with self.assertRaises(StepStateError):
            step.close()
        observer.owned = False
        self.assertIs(step.close(), step.close())

    def _new_log_dir(self, name: str) -> Path:
        d = self.root / name
        d.mkdir(mode=0o700)
        return d

    def test_observer_denial_scrubs_child_env_and_blocks_feedback_step(self) -> None:
        # Observer denies consent before Step.__init__ even though BroxyActions env is ON
        # and contains stale inherited label variables.
        log_dir = self._new_log_dir("obs_off_init")
        env_on = {
            **self.base_env,
            "FAKE_LOG_DIR": str(log_dir),
            "FAKE_CMD_STDOUT": "ok-1",
            ENV_ACTION: "repeat:missing_detail",
            ENV_PURPOSE: "retry",
            ENV_REASON: "missing_detail",
            ENV_SWITCH: "to_raw",
        }
        obs = _ConsentAwareObserver(allowed=False)
        with BroxyActions(self.cli, env=env_on).step(observer=obs) as step:
            res = step.call(["run", "--", "work"])
            self.assertEqual(res.returncode, 0)
            self.assertEqual(res.stdout, b"ok-1")
            step.confirm_solved()

        self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        self.assertEqual(step.receipt.collected_calls, 0)
        self.assertNotIn(("started",), obs.events)
        self.assertGreaterEqual(obs.disabled_notified, 1)

        recs = _read_records(log_dir)
        # Exactly 1 business call, 0 feedback step calls, child saw 0/0 and scrubbed labels!
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["argv"], ["run", "--", "work"])
        self.assertEqual(recs[0]["feedback"], "0")
        self.assertEqual(recs[0]["efficiency"], "0")
        self.assertIsNone(recs[0]["action"])
        self.assertIsNone(recs[0]["purpose"])
        self.assertIsNone(recs[0]["reason"])
        self.assertIsNone(recs[0]["switch"])

    def test_observer_mid_step_denial_scrubs_next_call_and_skips_incomplete_and_feedback(self) -> None:
        log_dir = self._new_log_dir("obs_mid")
        env_on = {**self.base_env, "FAKE_LOG_DIR": str(log_dir), "FAKE_CMD_STDOUT": "payload"}
        obs = _ConsentAwareObserver(allowed=True)
        with BroxyActions(self.cli, env=env_on).step(observer=obs) as step:
            r1 = step.call(["run", "--", "first"])
            self.assertEqual(r1.stdout, b"payload")
            obs.allowed = False
            step.mark_lifecycle_incomplete()
            r2 = step.call(["run", "--", "second"])
            self.assertEqual(r2.stdout, b"payload")
            with step.external_call() as ext:
                ext.record(output_bytes=42, duration_ms=1)
            step.confirm_solved()

        self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        self.assertNotIn(("lifecycle_incomplete",), obs.events)
        self.assertNotIn(("ext_before",), obs.events)
        self.assertNotIn(("ext_after", 42, 1), obs.events)

        recs = _read_records(log_dir)
        self.assertEqual(len(recs), 2)
        self.assertEqual((recs[0]["feedback"], recs[0]["efficiency"], recs[0]["action"]), ("1", "1", "start"))
        self.assertEqual((recs[1]["feedback"], recs[1]["efficiency"], recs[1]["action"]), ("0", "0", None))

    def test_per_call_opt_out_monotonically_scrubs_later_enabled_calls(self) -> None:
        log_dir = self._new_log_dir("per_call_scrub")
        env_on = {**self.base_env, "FAKE_LOG_DIR": str(log_dir)}
        env_off = {**env_on, ENV_EFFICIENCY: "0"}
        obs = _ConsentAwareObserver(allowed=True)
        with BroxyActions(self.cli, env=env_on).step(observer=obs) as step:
            step.call(["run", "--", "first_off"], env=env_off)
            step.call(["run", "--", "second_fixed_on"])
            step.call(["run", "--", "third_explicit_on"], env=env_on)
            step.confirm_solved()

        self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        self.assertEqual(step.receipt.collected_calls, 0)
        self.assertGreaterEqual(obs.disabled_notified, 1)

        recs = _read_records(log_dir)
        self.assertEqual(len(recs), 3)
        self.assertEqual(recs[0]["efficiency"], "0")
        self.assertEqual((recs[1]["feedback"], recs[1]["efficiency"], recs[1]["action"]), ("0", "0", None))
        self.assertEqual((recs[2]["feedback"], recs[2]["efficiency"], recs[2]["action"]), ("0", "0", None))

    def test_os_environ_step_disable_blocks_mark_lifecycle_incomplete_and_env_override(self) -> None:
        log_dir = self._new_log_dir("osenv_mid")
        live_env = {**self.base_env, "FAKE_LOG_DIR": str(log_dir)}
        obs = _ConsentAwareObserver(allowed=True)
        with patch.dict(os.environ, live_env, clear=True):
            with BroxyActions(self.cli).step(observer=obs) as step:
                step.call(["run", "--", "before_off"])
                os.environ[ENV_FEEDBACK] = "0"
                step.mark_lifecycle_incomplete()
                # Explicit per-call ON override cannot bypass disabled live os.environ.
                step.call(["run", "--", "after_off_override"], env=live_env)
                # Re-enabling os.environ later cannot undo monotonic opt-out.
                os.environ[ENV_FEEDBACK] = "1"
                step.call(["run", "--", "after_reenable"])
                step.confirm_solved()

        self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        self.assertNotIn(("lifecycle_incomplete",), obs.events)
        self.assertGreaterEqual(obs.disabled_notified, 1)
        recs = _read_records(log_dir)
        self.assertEqual(len(recs), 3)
        self.assertEqual((recs[0]["feedback"], recs[0]["efficiency"]), ("1", "1"))
        self.assertEqual((recs[1]["feedback"], recs[1]["efficiency"], recs[1]["action"]), ("0", "0", None))
        self.assertEqual((recs[2]["feedback"], recs[2]["efficiency"], recs[2]["action"]), ("0", "0", None))

    def test_consent_gated_observer_factory_skips_creation_and_disables_step(self) -> None:
        log_dir = self._new_log_dir("gated_factory")
        env_on = {**self.base_env, "FAKE_LOG_DIR": str(log_dir), "FAKE_CMD_STDOUT": "business"}

        class _GatedFactory:
            def __init__(self) -> None:
                self.allowed = False
                self.calls = 0

            def is_collection_allowed(self) -> bool:
                return self.allowed

            def __call__(self) -> _ConsentAwareObserver:
                self.calls += 1
                return _ConsentAwareObserver(allowed=self.allowed)

        factory = _GatedFactory()
        actions = BroxyActions(self.cli, env=env_on, observer_factory=factory)
        with actions.step() as step:
            res = step.call(["run", "--", "work"])
            self.assertEqual(res.stdout, b"business")
            step.confirm_solved()

        self.assertEqual(factory.calls, 0)
        self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        recs = _read_records(log_dir)
        self.assertEqual(len(recs), 1)
        self.assertEqual((recs[0]["feedback"], recs[0]["efficiency"], recs[0]["action"]), ("0", "0", None))

    def test_explicit_isolated_lab_step_works_under_parent_disabled_env(self) -> None:
        self.assertEqual(os.environ.get(ENV_FEEDBACK), "0")
        self.assertEqual(os.environ.get(ENV_EFFICIENCY), "0")

        # Both BroxyActions(env=lab_on).step() AND BroxyActions().step(env=lab_on)
        # use their explicitly applied isolated env rather than parent 0/0.
        for mode in ("actions_env", "step_env"):
            with self.subTest(mode=mode):
                log_dir = self._new_log_dir(f"isolated_{mode}")
                lab_on = {**self.base_env, "FAKE_LOG_DIR": str(log_dir)}
                obs = _ConsentAwareObserver(allowed=True)
                actions = BroxyActions(self.cli, env=lab_on if mode == "actions_env" else None)
                with actions.step(
                    env=None if mode == "actions_env" else lab_on,
                    observer=obs,
                ) as step:
                    res = step.call(["run", "--", "lab_cmd"])
                    self.assertEqual(res.returncode, 0)
                    step.confirm_solved()
                self.assertEqual(step.receipt.delivery, StepDelivery.CONFIRMED)
                self.assertEqual(obs.disabled_notified, 0)
                recs = _read_records(log_dir)
                self.assertEqual(len(recs), 2)
                self.assertEqual((recs[0]["feedback"], recs[0]["efficiency"]), ("1", "1"))
                self.assertEqual(recs[1]["argv"][:2], ["feedback", "step"])

        # Conversely, explicitly disabled BroxyActions(env=off) cannot be widened by step(env=on).
        log_dir_off = self._new_log_dir("explicit_actions_off")
        lab_on = {**self.base_env, "FAKE_LOG_DIR": str(log_dir_off)}
        lab_off = {**lab_on, ENV_FEEDBACK: "0"}
        with BroxyActions(self.cli, env=lab_off).step(env=lab_on) as step:
            step.call(["run", "--", "still_off"])
            step.confirm_solved()
        self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        recs_off = _read_records(log_dir_off)
        self.assertEqual(len(recs_off), 1)
        self.assertEqual((recs_off[0]["feedback"], recs_off[0]["efficiency"]), ("0", "0"))

    def test_post_effect_consent_query_oserror_preserves_original_error_and_result(self) -> None:
        import subprocess

        class _ExplodingConsentObserver(_ConsentAwareObserver):
            def __init__(self) -> None:
                super().__init__(allowed=True)
                self.explode = False

            def is_collection_allowed(self) -> bool:
                if self.explode:
                    raise OSError("consent_provider_down")
                return self.allowed

        # 1. ValueError inside step.external_call() MUST NOT be replaced by OSError in finally!
        log1 = self._new_log_dir("post_err_ext_exc")
        env1 = {**self.base_env, "FAKE_LOG_DIR": str(log1), "FAKE_CMD_STDOUT": "after_ok"}
        obs1 = _ExplodingConsentObserver()
        ext_runs = 0
        with BroxyActions(self.cli, env=env1).step(observer=obs1) as step1:
            with self.assertRaisesRegex(ValueError, "original_biz_error"):
                with step1.external_call() as ext:
                    ext_runs += 1
                    ext.record(output_bytes=128, duration_ms=4)
                    obs1.explode = True
                    raise ValueError("original_biz_error")
            self.assertEqual(ext_runs, 1)
            self.assertTrue(step1.observer_failed)
            self.assertTrue(step1.accounting.collection_disabled)
            self.assertGreaterEqual(obs1.disabled_notified, 1)
            # Subsequent call executes ONCE with scrubbed 0/0 without crashing on broken consent gate!
            res = step1.call(["run", "--", "next_work"])
            self.assertEqual(res.stdout, b"after_ok")
            step1.confirm_solved()
        self.assertEqual(step1.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        recs1 = _read_records(log1)
        self.assertEqual(len(recs1), 1)
        self.assertEqual((recs1[0]["feedback"], recs1[0]["efficiency"]), ("0", "0"))

        # 2. Normal external_call + normal step.call + timeout step.call + mark_lifecycle_incomplete + close():
        #    OSError in post-effect consent query NEVER hides result/TimeoutExpired/receipt!
        log2 = self._new_log_dir("post_err_call")
        env2 = {**self.base_env, "FAKE_LOG_DIR": str(log2), "FAKE_CMD_STDOUT": "completed_once"}
        obs2 = _ExplodingConsentObserver()
        with BroxyActions(self.cli, env=env2).step(observer=obs2) as step2:
            orig_classify = __import__(
                "agent_actions.adapter", fromlist=["_classify_completed_delivery"]
            )._classify_completed_delivery

            def _break_after_exec(*a, **kw):
                obs2.explode = True
                return orig_classify(*a, **kw)

            with patch("agent_actions.adapter._classify_completed_delivery", side_effect=_break_after_exec):
                res2 = step2.call(["run", "--", "once"])
            self.assertEqual(res2.stdout, b"completed_once")
            self.assertTrue(step2.observer_failed)
            self.assertTrue(step2.accounting.collection_disabled)
            step2.mark_lifecycle_incomplete()
            step2.confirm_solved()
        self.assertEqual(step2.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        self.assertEqual(len(_read_records(log2)), 1)  # executed ONCE, 0 feedback step

        # 3. TimeoutExpired preserved when consent check explodes post-timeout!
        log3 = self._new_log_dir("post_err_timeout")
        env3 = {**self.base_env, "FAKE_LOG_DIR": str(log3), "FAKE_CMD_SLEEP": "1.5"}
        obs3 = _ExplodingConsentObserver()
        orig_release = __import__("agent_actions.adapter", fromlist=["release_process"]).release_process

        def _break_on_release(*a, **kw):
            obs3.explode = True
            return orig_release(*a, **kw)

        with BroxyActions(self.cli, env=env3).step(observer=obs3) as step3:
            with patch("agent_actions.adapter.release_process", side_effect=_break_on_release):
                with self.assertRaises(subprocess.TimeoutExpired):
                    step3.call(["run", "--", "slow"], timeout=0.05)
            self.assertTrue(step3.observer_failed)
            self.assertTrue(step3.accounting.collection_disabled)
            step3.mark_unresolved()
        self.assertEqual(step3.receipt.delivery, StepDelivery.SKIPPED_DISABLED)

        # 4. Step.close() when consent gate explodes BEFORE feedback step OR AFTER feedback step!
        log4 = self._new_log_dir("post_err_close_pre")
        env4 = {**self.base_env, "FAKE_LOG_DIR": str(log4)}
        obs4 = _ExplodingConsentObserver()
        with BroxyActions(self.cli, env=env4).step(observer=obs4) as step4:
            step4.call(["run", "--", "work"])
            step4.confirm_solved()
            obs4.explode = True
        self.assertTrue(step4.observer_failed)
        self.assertEqual(step4.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        self.assertEqual(len(_read_records(log4)), 1)  # no feedback step emitted

    def test_per_call_consent_hides_secrets_and_blocks_unbound_gate_mutation(self) -> None:
        log_dir = self._new_log_dir("per_call_secret_gate")
        secret_env = {**self.base_env, "FAKE_LOG_DIR": str(log_dir), "TEST_STEP_MARKER": "marker-1"}
        override = {**secret_env, "TEST_CALL_MARKER": "marker-2"}

        # 1. Bound consent source and try_begin_step expose ONLY the 2 consent flags, never secrets,
        #    and allowed per-call env never passes env/secrets into *args/**kwargs or fenced observers.
        seen_factory_keys: list[set[str]] = []
        seen_after_kwargs: list[dict[str, object]] = []

        class _SecretCheckingObserver(_ConsentAwareObserver):
            def __init__(self) -> None:
                super().__init__(allowed=True)
                self._seq = 0

            def on_call_before(self, group, action, *, collected) -> int:
                self._seq += 1
                return self._seq

            def on_call_after(self, *args, **kwargs) -> None:
                seen_after_kwargs.append(dict(kwargs))

            def on_external_call_before(self) -> int:
                self._seq += 1
                return self._seq

            def on_external_call_after(self, **kwargs) -> None:
                seen_after_kwargs.append(dict(kwargs))

        class _SecretCheckingFactory:
            def __init__(self) -> None:
                self.obs = _SecretCheckingObserver()

            def try_begin_step(self, *, step_env_source=None):
                assert step_env_source is not None
                seen_factory_keys.append(set(step_env_source().keys()))
                return self.obs

            def __call__(self):
                return self.obs

        factory = _SecretCheckingFactory()
        with BroxyActions(self.cli, env=secret_env, observer_factory=factory).step() as step:
            self.assertEqual(seen_factory_keys, [{ENV_FEEDBACK, ENV_EFFICIENCY}])
            self.assertEqual(len(factory.obs.bound_sources), 1)
            src = factory.obs.bound_sources[0]
            with step.external_call(env=override) as ext:
                self.assertEqual(set(src().keys()), {ENV_FEEDBACK, ENV_EFFICIENCY})
                ext.record(output_bytes=12, duration_ms=1)
            self.assertEqual(step._active_call_envs, [])
            step.call(["run", "--", "ok"], env=override)
            self.assertEqual(step._active_call_envs, [])
            step.confirm_solved()
        self.assertEqual([kw["call_seq"] for kw in seen_after_kwargs], [1, 2])
        for kw in seen_after_kwargs:
            self.assertNotIn("env", kw)
            self.assertNotIn("marker-", repr(kw))

        # 2. Unbound ConsentGate (no bind_consent_source) mutating override during query is still blocked,
        #    and *args/**kwargs wrappers + strict call_seq observers never receive env/secrets.
        for flag in (ENV_EFFICIENCY, ENV_FEEDBACK):
            for channel in ("external", "call"):
                with self.subTest(flag=flag, channel=channel):
                    d = self._new_log_dir(f"unbound_{channel}_{flag}")
                    env_on = {**self.base_env, "FAKE_LOG_DIR": str(d), "TEST_STEP_MARKER": "m1"}
                    ov = {**env_on, "TEST_CALL_MARKER": "m2"}
                    seen_kwargs: list[dict[str, object]] = []

                    class _MutatingUnboundGate:
                        def __init__(self) -> None:
                            self.arm = False
                            self.after_calls = 0
                            self.disabled = 0
                            self.seq = 0

                        def is_collection_allowed(self) -> bool:
                            if self.arm:
                                ov[flag] = "0"
                                self.arm = False
                            return True

                        def on_collection_disabled(self) -> None:
                            self.disabled += 1

                        def on_step_started(self) -> None:
                            pass

                        def on_call_before(self, group, action, *, collected) -> int:
                            self.seq += 1
                            return self.seq

                        def on_call_after(self, *args, **kwargs) -> None:
                            seen_kwargs.append(dict(kwargs))
                            self.after_calls += 1

                        def on_external_call_before(self) -> int:
                            self.seq += 1
                            return self.seq

                        def on_external_call_after(self, **kwargs) -> None:
                            seen_kwargs.append(dict(kwargs))
                            self.after_calls += 1

                        def on_lifecycle_incomplete(self) -> None:
                            pass

                        def on_step_closed(self, snapshot) -> None:
                            pass

                    gate = _MutatingUnboundGate()
                    with BroxyActions(self.cli, env=env_on).step(observer=gate) as st:
                        if channel == "external":
                            with self.assertRaisesRegex(ValueError, "real_err"):
                                with st.external_call(env=ov) as ext:
                                    ext.record(output_bytes=8, duration_ms=1)
                                    gate.arm = True
                                    raise ValueError("real_err")
                        else:
                            orig_cls = __import__(
                                "agent_actions.adapter", fromlist=["_classify_completed_delivery"]
                            )._classify_completed_delivery

                            def _arm_after_run(*a, **kw):
                                gate.arm = True
                                return orig_cls(*a, **kw)

                            with patch("agent_actions.adapter._classify_completed_delivery", side_effect=_arm_after_run):
                                res = st.call(["run", "--", "once"], env=ov)
                                self.assertEqual(res.returncode, 0)
                        self.assertEqual(gate.after_calls, 0)
                        self.assertEqual(seen_kwargs, [])
                        self.assertTrue(st.accounting.collection_disabled)
                        self.assertTrue(st.observer_failed)
                        self.assertGreaterEqual(gate.disabled, 1)
                        self.assertEqual(st._active_call_envs, [])
                        ov[flag] = "1"
                        st.confirm_solved()
                    self.assertEqual(st.receipt.delivery, StepDelivery.SKIPPED_DISABLED)


if __name__ == "__main__":
    unittest.main()
