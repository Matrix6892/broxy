"""Exhaustive consent-alignment & transition-space verification across independent sources.

Closes the entire class of post-disable telemetry divergence reported by Astra on dd8aed1:
1. Dynamic `env_provider` disabled + pre-created enabled `BroxyActions`: zero writes to
   BOTH `pilot-steps-v1.json` and `sim-efficiency1.json` (zero calls, zero `feedback step`),
   business commands execute exactly once without retry.
2. `os.environ` disabled + fixed-env `ArmLedger`: `mark_lifecycle_incomplete()`,
   `external_call()`, `lease.external_call()`, `lease.finish()`, and `on_step_closed()`
   leave `pilot-steps-v1.json` byte-for-byte unchanged.
3. Programmatic traversal across independent consent topologies, flag variants,
   mid-step transition points, `OFF -> ON` flapping, direct ledger/store overrides,
   mid-lock TOCTOU races, and `observer_factory`.
4. Explicit isolated `lab` environment with both flags enabled continues to work under
   parent `BROXY_FEEDBACK=0 BROXY_EFFICIENCY=0`.
5. Empirical demonstration of the physical post-`exec` subprocess wall.
"""

from __future__ import annotations

import itertools
import json
import os
from pathlib import Path
import select
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

_THIS_DIR = Path(__file__).resolve().parent
_TOOLS_DIR = _THIS_DIR.parent
for _p in (str(_THIS_DIR), str(_TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from agent_actions import (  # noqa: E402
    ActionSpec,
    BroxyActions,
    BroxyGroup,
    Reason,
    StepDelivery,
    StepOutcome,
    StepStateError,
    Switch,
    VerificationVerdict,
)
import pilot  # noqa: E402
import scenario  # noqa: E402
import step_ledger  # noqa: E402
from step_ledger import ArmLedger, TrialStore  # noqa: E402
import step_schema  # noqa: E402


def _require_ram_tmpdir() -> str:
    tmp = os.environ.get("TMPDIR", "")
    if not tmp or not os.path.isabs(tmp) or not os.path.isdir(tmp):
        raise RuntimeError("tests require an absolute RAM TMPDIR (run inside vint-ramshift)")
    return tmp


def _create_counting_sim_broxy(base: Path) -> Path:
    """Extend `scenario.SIM_BROXY_PY` with a business-exec counter outside trial dirs."""
    hook = (
        "    if args and args[0] != 'feedback':\n"
        "        cpath = os.environ.get('SIM_EXEC_COUNTER_FILE')\n"
        "        if cpath:\n"
        "            with open(cpath, 'a', encoding='utf-8') as cf:\n"
        "                cf.write('1\\n')\n"
        "        if os.environ.get('SIM_READY_SIGNAL') == '1':\n"
        "            os.write(1, b'!')\n"
        "        delay = float(os.environ.get('SIM_SLEEP_SECONDS', '0'))\n"
        "        if delay > 0:\n"
        "            import time as _t\n"
        "            _t.sleep(delay)\n"
    )
    marker = "    if not args:\n"
    assert marker in scenario.SIM_BROXY_PY
    script = scenario.SIM_BROXY_PY.replace(marker, hook + marker, 1).replace(
        "{python}", sys.executable
    )
    cli = base / "counting-sim-broxy"
    with os.fdopen(
        os.open(cli, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o700),
        "w",
        encoding="utf-8",
    ) as f:
        f.write(script)
    return cli


def _snapshot_files(root: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            out[str(p.relative_to(root))] = p.read_bytes()
    return out


def _eff_counts(arm_root: Path) -> tuple[bool, int, int]:
    p = arm_root / "sim-efficiency1.json"
    if not p.exists():
        return (False, 0, 0)
    data = json.loads(p.read_text(encoding="utf-8"))
    return (True, len(data.get("events", [])), sum(data.get("steps", {}).values()))


def _exec_count(counter_file: Path) -> int:
    if not counter_file.exists():
        return 0
    return len(counter_file.read_text(encoding="utf-8").splitlines())


def _apply_flag_disable(target: dict[str, str], variant: str) -> None:
    if variant == "fb_zero":
        target["BROXY_FEEDBACK"] = "0"
    elif variant == "eff_zero":
        target["BROXY_EFFICIENCY"] = "0"
    elif variant == "both_zero":
        target["BROXY_FEEDBACK"] = "0"
        target["BROXY_EFFICIENCY"] = "0"
    elif variant == "fb_unset":
        target.pop("BROXY_FEEDBACK", None)
    elif variant == "eff_empty":
        target["BROXY_EFFICIENCY"] = ""
    else:
        raise AssertionError(f"unknown disable variant: {variant}")


def _restore_flags_on(target: dict[str, str]) -> None:
    target["BROXY_FEEDBACK"] = "1"
    target["BROXY_EFFICIENCY"] = "1"


class ConsentAlignmentTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(dir=_require_ram_tmpdir())
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.cli = _create_counting_sim_broxy(self.base)

    def _init_trial(
        self,
        name: str,
        *,
        dyn_provider: bool = False,
        osenv_store: bool = False,
        day: int = 1000,
        seed_control: bool = True,
    ) -> tuple[Path, dict[str, str], dict[str, str], TrialStore]:
        tdir = self.base / name
        tdir.mkdir(mode=0o700)
        base_env = {
            "PATH": "/usr/bin:/bin",
            "XDG_STATE_HOME": str(tdir),
            "PILOT_BROXY": str(self.cli),
            "BROXY_FEEDBACK": "1",
            "BROXY_EFFICIENCY": "1",
            "SIM_UTC_DAY": str(day),
        }
        live_flags = dict(base_env)
        store = TrialStore.init(
            tdir,
            sample="lab",
            env=base_env,
            env_provider=(lambda: live_flags) if dyn_provider else None,
            bypass_observability="controller_observed",
            token_truth="api_usage",
            day=day,
            day_provider=lambda: day,
        )
        if seed_control:
            ctrl = store.arm("control")
            c_lease = ctrl.begin_step(auto_finish=False, day=day)
            with BroxyActions(self.cli, env=scenario._arm_env(ctrl, day=day)).step(observer=c_lease) as c_step:
                c_step.call(
                    ["run", "--", "baseline"],
                    env=scenario._sim_env(ctrl, in_bytes=2000, out_bytes=2000, day=day),
                )
                c_step.confirm_solved()
            c_lease.finish(
                verification=VerificationVerdict.VERIFIED_CORRECT,
                wall_duration_ms=1000,
                tokens=(500, 0, 100),
                day=day,
            )
        if osenv_store:
            store = TrialStore(tdir, sample="lab", day_provider=lambda: day)
        return tdir, base_env, live_flags, store

    def test_consent_callback_close_never_waits_for_lease_owner(self) -> None:
        _, _, _, store = self._init_trial("callback-close", seed_control=False)
        arm = store.arm("variant")
        lease = arm.begin_step(auto_finish=False)
        env = scenario._arm_env(arm)
        step = BroxyActions(self.cli, env=env).step(observer=lease)
        outcomes = []

        class Override(dict):
            armed = False

            def get(self, key, default=None):
                if self.armed and lease._lock._is_owned() and not step._state_rlock._is_owned():
                    self.armed = False
                    # A concurrent closer can already be waiting for this lease.
                    # Detect inversion without blocking the test on a real deadlock.
                    with patch.object(step, "_close_lock", wraps=step._close_lock) as lock:
                        lock.acquire.side_effect = AssertionError("waited for close")
                        try:
                            step.close()
                        except StepStateError:
                            outcomes.append("rejected")
                        except AssertionError:
                            outcomes.append("waited")
                return super().get(key, default)

        override = Override(env)
        with step.external_call(env=override):
            override.armed = True
        self.assertEqual(outcomes, ["rejected"])
        self.assertIs(step.close(), step.close())

    def test_consent_callback_close_on_disabled_lease_never_waits(self) -> None:
        _, _, _, store = self._init_trial("disabled-close", seed_control=False)
        arm = store.arm("variant")
        lease = arm.begin_step(auto_finish=False)
        env = scenario._arm_env(arm, extra={"BROXY_FEEDBACK": "0"})
        step = BroxyActions(self.cli, env=env).step(observer=lease)
        with step.external_call():
            # Model an interruption of on_collection_disabled even though no
            # live source was bound when the step was constructed.
            with lease._lock, patch.object(step, "_close_lock", wraps=step._close_lock) as lock:
                lock.acquire.side_effect = AssertionError("waited for close")
                with self.assertRaises(StepStateError):
                    step.close()
                lock.acquire.assert_not_called()
        self.assertIs(step.close(), step.close())

    def test_consent_callback_flapping_mapping_cannot_erase_a_denial(self) -> None:
        root, enabled, _, _ = self._init_trial("flap", seed_control=False)

        class Flap(dict):
            def get(self, key, default=None):
                value = super().get(key, default)
                if key == "BROXY_FEEDBACK":
                    self[key] = "1"
                return value

        for first in (False, True):
            with self.subTest(first=first):
                live = Flap(enabled, BROXY_FEEDBACK="0")
                store = TrialStore(root, sample="lab", env_provider=lambda: live if first else enabled)
                arm = store.arm("variant", env_provider=lambda: enabled if first else live)
                self.assertFalse(arm.has_consent())

    def test_consent_callback_store_and_arm_both_retain_denials(self) -> None:
        _, _, live, store = self._init_trial("composed", dyn_provider=True, seed_control=False)
        live["BROXY_FEEDBACK"] = "0"

        def enable_store():
            live["BROXY_FEEDBACK"] = "1"
            return live

        self.assertFalse(store.arm("variant", env_provider=enable_store).has_consent())

    def test_consent_callback_init_checks_last_provider_change(self) -> None:
        root = self.base / "trial-init"
        root.mkdir(mode=0o700)
        env = {
            "PATH": "/usr/bin:/bin", "PILOT_BROXY": str(self.cli), "SIM_UTC_DAY": "1000",
            "BROXY_FEEDBACK": "1", "BROXY_EFFICIENCY": "1", "XDG_STATE_HOME": str(root),
        }
        provider_env = dict(env)

        def withdraw():
            if all((root / arm / step_schema.ARM_FILE).is_file() for arm in step_schema.ARMS):
                env["BROXY_FEEDBACK"] = "0"
            return provider_env

        with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
            TrialStore.init(root, sample="lab", day=1000, env=env, env_provider=withdraw)
        self.assertEqual(list(root.iterdir()), [])

    def test_consent_callback_cannot_clear_nested_override_denial(self) -> None:
        for flag in ("BROXY_FEEDBACK", "BROXY_EFFICIENCY"):
            with self.subTest(flag=flag):
                tdir, _, live, _ = self._init_trial(f"nested-{flag}", seed_control=False)
                override = {}

                def provider():
                    override[flag] = "1"
                    return live

                arm = TrialStore(tdir, sample="lab", env_provider=provider, day_provider=lambda: 1000).arm("variant")
                lease = arm.begin_step(auto_finish=False)
                override.update(scenario._arm_env(arm))
                with BroxyActions(self.cli, env=override).step(observer=lease) as step:
                    with step.external_call(env=override):
                        before = _snapshot_files(tdir)
                        override[flag] = "0"
                        self.assertFalse(lease.is_collection_allowed())
                        override[flag] = "1"
                self.assertFalse(lease.is_collection_allowed())
                self.assertEqual(_snapshot_files(tdir), before)

    def test_consent_callback_cannot_clear_initial_override_denial(self) -> None:
        for flag, path in itertools.product(("BROXY_FEEDBACK", "BROXY_EFFICIENCY"), ("call", "lease")):
            with self.subTest(flag=flag, path=path):
                tdir, _, live, _ = self._init_trial(f"{path}-{flag}", seed_control=False)
                override = {}

                def provider():
                    override[flag] = "1"
                    return live

                arm = TrialStore(tdir, sample="lab", env_provider=provider, day_provider=lambda: 1000).arm("variant")
                lease = arm.begin_step(auto_finish=False)
                env = scenario._sim_env(arm, in_bytes=2000, out_bytes=100)
                step = BroxyActions(self.cli, env=env).step(observer=lease)
                override.update(env)
                override[flag] = "0"
                before = _snapshot_files(tdir)
                if path == "lease":
                    with lease.external_call(env=override):
                        pass
                    # Even the next ordinary call must respect a prior opt-out.
                    self.assertFalse(lease.is_collection_allowed())
                    override[flag] = "1"
                result = step.call(["run", "--", "task"], env=override)
                self.assertEqual(len(result.stdout), 100)
                self.assertEqual(step.close().delivery, StepDelivery.SKIPPED_DISABLED)
                self.assertEqual(_snapshot_files(tdir), before)
                self.assertFalse(lease.is_collection_allowed())

    def _assert_not_a_win(self, tdir: Path, base_env: dict[str, str], day: int = 1000) -> dict:
        off_env = {**base_env, "BROXY_FEEDBACK": "0", "BROXY_EFFICIENCY": "0"}
        cmp = pilot.execute(["lab", "trial", "compare"], off_env, day)
        self.assertNotIn(
            cmp["verdict"]["status"],
            ("broxy_scoped_win", "full_observed_win"),
            f"opt-out trial must never be marked as win: {cmp['verdict']}",
        )
        return cmp

    # ------------------------------------------------------------------
    # 1. Direct reproductions of Astra's two counterexamples on dd8aed1
    # ------------------------------------------------------------------

    def test_astra_counterexample_1_dynamic_env_provider_off_with_precreated_enabled_broxy_actions(self) -> None:
        tdir, base_env, live_flags, store = self._init_trial("astra1", dyn_provider=True)
        var = store.arm("variant")
        counter = self.base / "astra1.count"
        actions = BroxyActions(
            self.cli,
            env=scenario._arm_env(
                var,
                extra={
                    "SIM_IN_BYTES": "2000",
                    "SIM_OUT_BYTES": "120",
                    "SIM_EXEC_COUNTER_FILE": str(counter),
                },
            ),
        )
        lease = var.begin_step(auto_finish=False)

        # Turn off dynamic env_provider AFTER BroxyActions was created with enabled env!
        live_flags["BROXY_FEEDBACK"] = "0"
        snap_before = _snapshot_files(tdir)
        eff_before = _eff_counts(var.root)

        with actions.step(observer=lease) as step:
            res = step.call(["run", "--", "task"])
            self.assertEqual(res.returncode, 0)
            self.assertEqual(len(res.stdout), 120)
            step.confirm_solved()

        # Business command ran ONCE; ZERO ledger writes; ZERO efficiency1 file/calls/steps!
        self.assertEqual(_exec_count(counter), 1)
        self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        self.assertEqual(_snapshot_files(tdir), snap_before)
        self.assertEqual(_eff_counts(var.root), (False, 0, 0))
        self.assertEqual(_eff_counts(var.root), eff_before)

        # Even re-enabling env_provider cannot let lease finish or produce a win!
        live_flags["BROXY_FEEDBACK"] = "1"
        with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
            lease.finish(
                verification=VerificationVerdict.VERIFIED_CORRECT,
                wall_duration_ms=200,
                tokens=(10, 0, 5),
            )
        self.assertEqual(_snapshot_files(tdir), snap_before)
        self._assert_not_a_win(tdir, base_env)
        step_schema.validate_arm_state(var.load(), "lab", "variant")

    def test_astra_counterexample_2_os_environ_off_with_fixed_ledger_mark_lifecycle_incomplete(self) -> None:
        tdir, base_env, _, store = self._init_trial("astra2", dyn_provider=False)
        var = store.arm("variant")
        counter = self.base / "astra2.count"
        dyn_env = scenario._arm_env(
            var,
            extra={
                "SIM_IN_BYTES": "2000",
                "SIM_OUT_BYTES": "150",
                "SIM_EXEC_COUNTER_FILE": str(counter),
            },
        )

        with patch.dict(os.environ, dyn_env, clear=True):
            lease = var.begin_step(auto_finish=False)
            with BroxyActions(self.cli).step(observer=lease) as step:
                res = step.call(["run", "--", "task"])
                self.assertEqual(res.returncode, 0)
                self.assertEqual(len(res.stdout), 150)

                # Disable via os.environ while ArmLedger still has fixed ON env!
                os.environ["BROXY_EFFICIENCY"] = "0"
                snap_before = _snapshot_files(tdir)
                eff_before = _eff_counts(var.root)

                step.mark_lifecycle_incomplete()
                # File MUST remain byte-for-byte identical!
                self.assertEqual(_snapshot_files(tdir), snap_before)
                step.confirm_solved()

            self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
            self.assertEqual(_snapshot_files(tdir), snap_before)
            self.assertEqual(_eff_counts(var.root), eff_before)

            # Even restoring os.environ cannot undo opt-out!
            os.environ["BROXY_EFFICIENCY"] = "1"
            with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
                lease.finish(
                    verification=VerificationVerdict.VERIFIED_CORRECT,
                    wall_duration_ms=200,
                    tokens=(10, 0, 5),
                )
            self.assertEqual(_snapshot_files(tdir), snap_before)

        self.assertEqual(_exec_count(counter), 1)
        self._assert_not_a_win(tdir, base_env)
        step_schema.validate_arm_state(var.load(), "lab", "variant")

    # ------------------------------------------------------------------
    # 2. Programmatic Exhaustive Transition-Space Enumerator
    # ------------------------------------------------------------------

    def test_exhaustive_transition_matrix_zero_post_disable_writes_across_all_topologies(self) -> None:
        topologies = (
            "T1_fixed_step_dyn_ledger",
            "T2_osenv_step_fixed_ledger",
            "T3_fixed_step_osenv_ledger",
            "T4_osenv_step_dyn_ledger_flip_os",
            "T5_osenv_step_dyn_ledger_flip_dyn",
            "T6_fixed_both_per_call_off",
        )
        points = (
            "P0_before_step_init",
            "P0b_before_step_init_incomplete",
            "P1_before_first_call",
            "P2_before_second_call",
            "P3_during_call_before_after",
            "P4_before_mark_lifecycle_incomplete",
            "P5_before_step_external_call",
            "P6_during_step_external_call",
            "P6b_during_step_external_call_exc",
            "P7_before_step_close",
            "P8_after_step_close_before_lease_ext",
            "P9_after_step_close_before_lease_finish",
        )
        flag_variants = ("fb_zero", "eff_zero", "both_zero", "fb_unset", "eff_empty")

        total_cases = 0
        post_disable_ledger_writes = 0
        post_disable_eff_writes = 0
        false_wins = 0
        wrong_exec_counts = 0

        for idx, (topo, pt) in enumerate(itertools.product(topologies, points)):
            # T6 tests per-call env=off (valid only at call/external_call entry points).
            if topo == "T6_fixed_both_per_call_off" and pt not in (
                "P1_before_first_call",
                "P2_before_second_call",
                "P5_before_step_external_call",
                "P8_after_step_close_before_lease_ext",
                "P9_after_step_close_before_lease_finish",
            ):
                continue

            flag_variant = flag_variants[idx % len(flag_variants)]
            flap_back_on = (idx % 2 == 1)
            total_cases += 1

            dyn_provider = topo in (
                "T1_fixed_step_dyn_ledger",
                "T4_osenv_step_dyn_ledger_flip_os",
                "T5_osenv_step_dyn_ledger_flip_dyn",
            )
            osenv_store = topo == "T3_fixed_step_osenv_ledger"
            osenv_step = topo in (
                "T2_osenv_step_fixed_ledger",
                "T4_osenv_step_dyn_ledger_flip_os",
                "T5_osenv_step_dyn_ledger_flip_dyn",
            )
            need_osenv_patch = osenv_store or osenv_step

            tdir, base_env, live_flags, store = self._init_trial(
                f"mat_{idx}_{topo}_{pt}",
                dyn_provider=dyn_provider,
                osenv_store=osenv_store,
                seed_control=(idx % 6 == 0),
            )
            counter = self.base / f"mat_{idx}.count"
            var_root = tdir / "variant"
            arm_env_base = {
                "PATH": "/usr/bin:/bin",
                "XDG_STATE_HOME": str(var_root),
                "BROXY_FEEDBACK": "1",
                "BROXY_EFFICIENCY": "1",
                "SIM_UTC_DAY": "1000",
                "SIM_IN_BYTES": "2000",
                "SIM_OUT_BYTES": "120",
                "SIM_EXEC_COUNTER_FILE": str(counter),
            }
            off_override_env = dict(arm_env_base)
            _apply_flag_disable(off_override_env, flag_variant)

            snap_after_disable: dict[str, bytes] | None = None
            eff_after_disable: tuple[bool, int, int] | None = None
            expected_execs = 0
            expected_ext_runs = 0
            actual_ext_runs = 0

            def trigger_disable() -> None:
                nonlocal snap_after_disable, eff_after_disable
                if topo in ("T1_fixed_step_dyn_ledger", "T5_osenv_step_dyn_ledger_flip_dyn"):
                    _apply_flag_disable(live_flags, flag_variant)
                elif topo in (
                    "T2_osenv_step_fixed_ledger",
                    "T3_fixed_step_osenv_ledger",
                    "T4_osenv_step_dyn_ledger_flip_os",
                ):
                    _apply_flag_disable(os.environ, flag_variant)
                snap_after_disable = _snapshot_files(tdir)
                eff_after_disable = _eff_counts(var_root)

            def maybe_flap_back_on() -> None:
                if not flap_back_on:
                    return
                if topo in ("T1_fixed_step_dyn_ledger", "T5_osenv_step_dyn_ledger_flip_dyn"):
                    _restore_flags_on(live_flags)
                elif topo in (
                    "T2_osenv_step_fixed_ledger",
                    "T3_fixed_step_osenv_ledger",
                    "T4_osenv_step_dyn_ledger_flip_os",
                ):
                    _restore_flags_on(os.environ)

            ctx = (
                patch.dict(os.environ, arm_env_base, clear=True)
                if need_osenv_patch
                else patch.dict(os.environ, {}, clear=False)
            )
            with ctx:
                var = store.arm("variant")
                actions = BroxyActions(
                    self.cli,
                    env=None if osenv_step else arm_env_base,
                )
                lease = var.begin_step(auto_finish=False)

                if pt in ("P0_before_step_init", "P0b_before_step_init_incomplete"):
                    trigger_disable()

                complete_lc = pt != "P0b_before_step_init_incomplete"
                with actions.step(observer=lease, complete_lifecycle=complete_lc) as step:
                    if pt == "P1_before_first_call":
                        if topo == "T6_fixed_both_per_call_off":
                            snap_after_disable = _snapshot_files(tdir)
                            eff_after_disable = _eff_counts(var_root)
                            res1 = step.call(["run", "--", "c1"], env=off_override_env)
                            expected_execs += 1
                            self.assertEqual(res1.returncode, 0)
                            # Follow-up ON call MUST stay disabled!
                            res2 = step.call(["run", "--", "c2"], env=arm_env_base)
                            expected_execs += 1
                            self.assertEqual(res2.returncode, 0)
                        else:
                            trigger_disable()
                            res1 = step.call(["run", "--", "c1"])
                            expected_execs += 1
                            self.assertEqual(res1.returncode, 0)
                            maybe_flap_back_on()
                            res2 = step.call(["run", "--", "c2"])
                            expected_execs += 1
                            self.assertEqual(res2.returncode, 0)

                    elif pt == "P3_during_call_before_after":
                        # Flip OFF right after child completes (simulating async opt-out
                        # that arrived while child was running).
                        orig_classify = __import__(
                            "agent_actions.adapter", fromlist=["_classify_completed_delivery"]
                        )._classify_completed_delivery

                        def _flip_during_call(*a, **kw):
                            out = orig_classify(*a, **kw)
                            trigger_disable()
                            return out

                        with patch(
                            "agent_actions.adapter._classify_completed_delivery",
                            side_effect=_flip_during_call,
                        ):
                            res1 = step.call(["run", "--", "c1"])
                            expected_execs += 1
                            self.assertEqual(res1.returncode, 0)
                        maybe_flap_back_on()
                        res2 = step.call(["run", "--", "c2_after_mid_off"])
                        expected_execs += 1
                        self.assertEqual(res2.returncode, 0)

                    else:
                        # Normal first call (unless P0 already disabled).
                        res1 = step.call(["run", "--", "c1"])
                        expected_execs += 1
                        self.assertEqual(res1.returncode, 0)

                        if pt == "P2_before_second_call":
                            if topo == "T6_fixed_both_per_call_off":
                                snap_after_disable = _snapshot_files(tdir)
                                eff_after_disable = _eff_counts(var_root)
                                res2 = step.call(["run", "--", "c2"], env=off_override_env)
                                expected_execs += 1
                                self.assertEqual(res2.returncode, 0)
                                res3 = step.check(["log", "slice", "ref_1", "1..5"], env=arm_env_base)
                                expected_execs += 1
                                self.assertEqual(res3.returncode, 0)
                            else:
                                trigger_disable()
                                res2 = step.call(["run", "--", "c2"])
                                expected_execs += 1
                                self.assertEqual(res2.returncode, 0)
                                maybe_flap_back_on()
                                res3 = step.repeat(["run", "--raw", "--", "c3"], reason=Reason.MISSING_DETAIL, switch=Switch.TO_RAW)
                                expected_execs += 1
                                self.assertEqual(res3.returncode, 0)

                        elif pt == "P4_before_mark_lifecycle_incomplete":
                            trigger_disable()
                            step.mark_lifecycle_incomplete()
                            maybe_flap_back_on()
                            step.mark_lifecycle_incomplete()
                            res2 = step.call(["run", "--", "c2_after_inc"])
                            expected_execs += 1
                            self.assertEqual(res2.returncode, 0)

                        elif pt == "P5_before_step_external_call":
                            if topo == "T6_fixed_both_per_call_off":
                                snap_after_disable = _snapshot_files(tdir)
                                eff_after_disable = _eff_counts(var_root)
                                with step.external_call(env=off_override_env) as ext:
                                    actual_ext_runs += 1
                                    expected_ext_runs += 1
                                    ext.record(output_bytes=4096, duration_ms=5)
                                res2 = step.call(["run", "--", "c2_after_ext"], env=arm_env_base)
                                expected_execs += 1
                                self.assertEqual(res2.returncode, 0)
                            else:
                                trigger_disable()
                                with step.external_call() as ext:
                                    actual_ext_runs += 1
                                    expected_ext_runs += 1
                                    ext.record(output_bytes=4096, duration_ms=5)
                                maybe_flap_back_on()
                                res2 = step.call(["run", "--", "c2_after_ext"])
                                expected_execs += 1
                                self.assertEqual(res2.returncode, 0)

                        elif pt == "P6_during_step_external_call":
                            with step.external_call() as ext:
                                actual_ext_runs += 1
                                expected_ext_runs += 1
                                trigger_disable()
                                ext.record(output_bytes=4096, duration_ms=5)
                            maybe_flap_back_on()
                            res2 = step.call(["run", "--", "c2_after_mid_ext"])
                            expected_execs += 1
                            self.assertEqual(res2.returncode, 0)

                        elif pt == "P6b_during_step_external_call_exc":
                            with self.assertRaisesRegex(RuntimeError, "biz_error"):
                                with step.external_call() as ext:
                                    actual_ext_runs += 1
                                    expected_ext_runs += 1
                                    trigger_disable()
                                    ext.record(output_bytes=4096, duration_ms=5)
                                    raise RuntimeError("biz_error")
                            maybe_flap_back_on()

                        elif pt == "P7_before_step_close":
                            step.confirm_solved()
                            trigger_disable()

                    if pt != "P7_before_step_close":
                        step.confirm_solved()

                # Post-close transitions on StepLease
                if pt == "P8_after_step_close_before_lease_ext":
                    if topo == "T6_fixed_both_per_call_off":
                        snap_after_disable = _snapshot_files(tdir)
                        eff_after_disable = _eff_counts(var_root)
                        with lease.external_call(env=off_override_env) as ext:
                            actual_ext_runs += 1
                            expected_ext_runs += 1
                            ext.record(output_bytes=512, duration_ms=3)
                    else:
                        trigger_disable()
                        with lease.external_call() as ext:
                            actual_ext_runs += 1
                            expected_ext_runs += 1
                            ext.record(output_bytes=512, duration_ms=3)
                        maybe_flap_back_on()

                elif pt == "P9_after_step_close_before_lease_finish":
                    if topo == "T6_fixed_both_per_call_off":
                        snap_after_disable = _snapshot_files(tdir)
                        eff_after_disable = _eff_counts(var_root)
                    else:
                        trigger_disable()

                # Attempting lease.finish() MUST be refused with flags_off and write 0 bytes!
                finish_env = (
                    off_override_env
                    if (topo == "T6_fixed_both_per_call_off" and pt == "P9_after_step_close_before_lease_finish")
                    else arm_env_base
                )
                with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
                    lease.finish(
                        verification=VerificationVerdict.VERIFIED_CORRECT,
                        wall_duration_ms=500,
                        tokens=(50, 0, 10),
                        env=finish_env,
                    )

                assert snap_after_disable is not None
                assert eff_after_disable is not None
                snap_end = _snapshot_files(tdir)
                eff_end = _eff_counts(var_root)

                # Oracle 1: zero post-disable ledger / trial file writes or new files
                if snap_end != snap_after_disable:
                    # Distinguish ledger vs efficiency1 file diffs for diagnostics
                    for k in set(snap_end) | set(snap_after_disable):
                        if k.endswith("sim-efficiency1.json"):
                            continue
                        if snap_end.get(k) != snap_after_disable.get(k):
                            post_disable_ledger_writes += 1
                            self.fail(f"Post-disable ledger write in {topo}/{pt} ({flag_variant}, flap={flap_back_on}): {k}")

                # Oracle 2: zero post-disable efficiency1 writes
                if eff_end != eff_after_disable:
                    post_disable_eff_writes += 1
                    self.fail(
                        f"Post-disable efficiency1 write in {topo}/{pt} ({flag_variant}, flap={flap_back_on}): "
                        f"{eff_after_disable} -> {eff_end}"
                    )

                # Oracle 4: business work ran exact number of times (zero retries!)
                if _exec_count(counter) != expected_execs or actual_ext_runs != expected_ext_runs:
                    wrong_exec_counts += 1
                    self.fail(
                        f"Business execution mismatch in {topo}/{pt}: "
                        f"calls={_exec_count(counter)}!={expected_execs}, ext={actual_ext_runs}!={expected_ext_runs}"
                    )

                # Oracle 5: schema invariants intact
                step_schema.validate_arm_state(var.load(), "lab", "variant")

            # Oracle 3: compare NEVER marks opt-out arm as a win
            if idx % 6 == 0:
                cmp = self._assert_not_a_win(tdir, base_env)
                if cmp["verdict"]["status"] in ("broxy_scoped_win", "full_observed_win"):
                    false_wins += 1

        self.assertGreaterEqual(total_cases, 65)
        self.assertEqual(post_disable_ledger_writes, 0)
        self.assertEqual(post_disable_eff_writes, 0)
        self.assertEqual(false_wins, 0)
        self.assertEqual(wrong_exec_counts, 0)

    # ------------------------------------------------------------------
    # 3. observer_factory with disabled env_provider (incl. mid-lock race)
    # ------------------------------------------------------------------

    def test_observer_factory_respects_disabled_env_provider_and_mid_lock_race(self) -> None:
        for auto_finish in (True, False):
            for race_inside_lock in (False, True):
                with self.subTest(auto_finish=auto_finish, race_inside_lock=race_inside_lock):
                    tdir, base_env, live_flags, store = self._init_trial(
                        f"fac_{auto_finish}_{race_inside_lock}", dyn_provider=True
                    )
                    var = store.arm("variant")
                    counter = self.base / f"fac_{auto_finish}_{race_inside_lock}.count"
                    arm_env = scenario._arm_env(
                        var,
                        extra={
                            "SIM_IN_BYTES": "2000",
                            "SIM_OUT_BYTES": "100",
                            "SIM_EXEC_COUNTER_FILE": str(counter),
                        },
                    )
                    factory = var.observer_factory(auto_finish=auto_finish)
                    actions = BroxyActions(self.cli, env=arm_env, observer_factory=factory)

                    if not race_inside_lock:
                        live_flags["BROXY_EFFICIENCY"] = "0"
                        snap0 = _snapshot_files(tdir)
                        with actions.step() as step:
                            res = step.call(["run", "--", "task"])
                            self.assertEqual(res.returncode, 0)
                            self.assertEqual(len(res.stdout), 100)
                            step.confirm_solved()
                    else:
                        # Flip env_provider OFF right inside _read_private_json (under _locked_dir!)
                        orig_read = step_ledger._read_private_json
                        flipped = False

                        def flip_under_lock(path: Path):
                            nonlocal flipped
                            data = orig_read(path)
                            if not flipped and path == var.root / step_schema.ARM_FILE:
                                flipped = True
                                live_flags["BROXY_EFFICIENCY"] = "0"
                            return data

                        snap0 = _snapshot_files(tdir)
                        with patch.object(step_ledger, "_read_private_json", side_effect=flip_under_lock):
                            with actions.step() as step:
                                res = step.call(["run", "--", "task"])
                                self.assertEqual(res.returncode, 0)
                                self.assertEqual(len(res.stdout), 100)
                                step.confirm_solved()

                    self.assertEqual(_exec_count(counter), 1)
                    self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
                    self.assertEqual(_snapshot_files(tdir), snap0)
                    self.assertEqual(_eff_counts(var.root), (False, 0, 0))
                    # Direct call on factory() STILL raises Refusal("flags_off").
                    with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
                        factory()
                    self._assert_not_a_win(tdir, base_env)

        # Also cover BroxyActions(env=None, observer_factory=var.observer_factory(auto_finish=True))
        # with fixed ON ledger when os.environ flips OFF mid-step before mark_lifecycle_incomplete / close.
        tdir_os, base_env_os, _, store_os = self._init_trial("fac_osenv_mid", dyn_provider=False)
        var_os = store_os.arm("variant")
        counter_os = self.base / "fac_osenv_mid.count"
        live_os = scenario._arm_env(
            var_os,
            extra={
                "SIM_IN_BYTES": "2000",
                "SIM_OUT_BYTES": "100",
                "SIM_EXEC_COUNTER_FILE": str(counter_os),
            },
        )
        with patch.dict(os.environ, live_os, clear=True):
            actions_os = BroxyActions(self.cli, observer_factory=var_os.observer_factory(auto_finish=True))
            with actions_os.step() as step_os:
                self.assertEqual(step_os.call(["run", "--", "first"]).returncode, 0)
                os.environ["BROXY_FEEDBACK"] = "0"
                snap_mid = _snapshot_files(tdir_os)
                eff_mid = _eff_counts(var_os.root)
                step_os.mark_lifecycle_incomplete()
                self.assertEqual(step_os.call(["run", "--", "second"]).returncode, 0)
                step_os.confirm_solved()
        self.assertEqual(_exec_count(counter_os), 2)
        self.assertEqual(step_os.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        self.assertEqual(_snapshot_files(tdir_os), snap_mid)
        self.assertEqual(_eff_counts(var_os.root), eff_mid)
        self._assert_not_a_win(tdir_os, base_env_os)

        # Preflight failure on a call with env=off MUST still propagate opt-out to the attached lease.
        tdir_pf, _, _, store_pf = self._init_trial("preflight_opt_out", dyn_provider=False, seed_control=False)
        var_pf = store_pf.arm("variant")
        lease_pf = var_pf.begin_step(auto_finish=False)
        arm_env_pf = scenario._arm_env(var_pf)
        with BroxyActions(self.cli, env=arm_env_pf).step(observer=lease_pf) as step_pf:
            snap_pf = _snapshot_files(tdir_pf)
            with self.assertRaises(FileNotFoundError):
                step_pf.call(
                    ["run", "--", "missing_cwd"],
                    cwd=self.base / "does-not-exist",
                    env={**arm_env_pf, "BROXY_EFFICIENCY": "0"},
                )
            # Even direct lease mutations BEFORE step close must see opt-out and write 0 bytes!
            lease_pf.on_lifecycle_incomplete()
            with lease_pf.external_call() as ext:
                ext.record(output_bytes=50, duration_ms=1)
            self.assertEqual(_snapshot_files(tdir_pf), snap_pf)
        with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
            lease_pf.finish(
                outcome=StepOutcome.FIRST_PASS,
                verification=VerificationVerdict.VERIFIED_CORRECT,
                ack=StepDelivery.SKIPPED_DISABLED,
            )
        self.assertEqual(_snapshot_files(tdir_pf), snap_pf)

    # ------------------------------------------------------------------
    # 4. Direct Store / ArmLedger / StepLease mutations, overrides & TOCTOU
    # ------------------------------------------------------------------

    def test_direct_store_and_ledger_mutations_block_override_bypasses_and_toctou(self) -> None:
        # 4a. TrialStore.init(env=on, env_provider=off) creates ZERO files!
        init_off_dir = self.base / "init_prov_off"
        init_off_dir.mkdir(mode=0o700)
        on_env = {
            "PATH": "/usr/bin:/bin",
            "XDG_STATE_HOME": str(init_off_dir),
            "PILOT_BROXY": str(self.cli),
            "BROXY_FEEDBACK": "1",
            "BROXY_EFFICIENCY": "1",
        }
        off_env = {**on_env, "BROXY_EFFICIENCY": "0"}
        with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
            TrialStore.init(
                init_off_dir, sample="lab", env=on_env, env_provider=lambda: off_env, day=1000
            )
        self.assertEqual(list(init_off_dir.rglob("*")), [])

        # 4b. TrialStore.init mid-init flip cleans up all created directories and files!
        init_race_dir = self.base / "init_race"
        init_race_dir.mkdir(mode=0o700)
        race_flags = {**on_env, "XDG_STATE_HOME": str(init_race_dir)}
        orig_check = step_ledger._check_empty_efficiency_baseline

        def flip_mid_init(*a, **kw):
            orig_check(*a, **kw)
            race_flags["BROXY_FEEDBACK"] = "0"

        with patch.object(step_ledger, "_check_empty_efficiency_baseline", side_effect=flip_mid_init):
            with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
                TrialStore.init(
                    init_race_dir,
                    sample="lab",
                    env=dict(race_flags),
                    env_provider=lambda: race_flags,
                    day=1000,
                )
        self.assertEqual(list(init_race_dir.rglob("*")), [])

        # 4c. store.arm(..., env=on) CANNOT bypass a disabled store env_provider!
        tdir, base_env, live_flags, store = self._init_trial("override_sweep", dyn_provider=True, seed_control=False)
        arm = store.arm("variant")
        # Open a manual step + in-flight call + in-flight external call while ON so all 8 write methods are reachable!
        arm.record_begin_manual_step(day=1000)
        arm.record_call_before(
            group="pairs", purpose="initial", reason="unknown", switch="unchanged",
            collected=True, expected_step_seq=1, day=1000,
        )
        arm.record_external_call_before(expected_step_seq=1, day=1000)

        live_flags["BROXY_FEEDBACK"] = "0"
        snap0 = _snapshot_files(tdir)

        bypass_arm = store.arm("variant", env=base_env)
        for label, fn in (
            ("store_arm_override_begin", lambda: bypass_arm.begin_step(env=base_env)),
            ("begin_step_env_on", lambda: arm.begin_step(env=base_env)),
            ("begin_manual_env_on", lambda: arm.record_begin_manual_step(env=base_env)),
            ("call_before_env_on", lambda: arm.record_call_before(
                group="pairs", purpose="initial", reason="unknown", switch="unchanged",
                collected=True, expected_step_seq=1, env=base_env,
            )),
            ("call_after_env_on", lambda: arm.record_call_after(
                group="pairs", outcome="complete", purpose="initial", output_bytes=10, duration_ms=1,
                expected_step_seq=1, expected_call_seq=1, env=base_env,
            )),
            ("ext_before_env_on", lambda: arm.record_external_call_before(expected_step_seq=1, env=base_env)),
            ("ext_after_env_on", lambda: arm.record_external_call_after(
                output_bytes=10, duration_ms=1, expected_step_seq=1, expected_call_seq=2, env=base_env
            )),
            ("step_incomplete_env_on", lambda: arm.record_step_incomplete(
                expected_step_seq=1, expected_owner="manual", env=base_env
            )),
            ("finish_step_env_on", lambda: arm.record_finish_step(
                outcome="first_pass", verification="verified_correct", ack="confirmed",
                expected_step_seq=1, env=base_env,
            )),
        ):
            with self.subTest(mutation=label):
                with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
                    fn()
                self.assertEqual(_snapshot_files(tdir), snap0)

        # 4d. Under-lock TOCTOU flip in _mutate refuses BEFORE on_before_write & writes 0 bytes!
        live_flags["BROXY_FEEDBACK"] = "1"
        ctrl = store.arm("control")
        lease = ctrl.begin_step(auto_finish=False, day=1000)
        snap_ctrl = _snapshot_files(tdir)
        orig_read = step_ledger._read_private_json

        def flip_on_read(path: Path):
            data = orig_read(path)
            if path == ctrl.root / step_schema.ARM_FILE:
                live_flags["BROXY_EFFICIENCY"] = "0"
            return data

        with patch.object(step_ledger, "_read_private_json", side_effect=flip_on_read):
            lease.on_call_before(BroxyGroup.PAIRS, ActionSpec.start(), collected=True)
        # Cleanly opted out BEFORE write -> lease stays ACTIVE (not UNCERTAIN), 0 bytes written!
        self.assertFalse(lease.is_uncertain)
        self.assertEqual(_snapshot_files(tdir), snap_ctrl)
        live_flags["BROXY_EFFICIENCY"] = "1"
        with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
            lease.finish(
                outcome=StepOutcome.FIRST_PASS,
                verification=VerificationVerdict.VERIFIED_CORRECT,
                ack=StepDelivery.SKIPPED_EMPTY,
            )

        # 4e. Post-ARM_FILE write flip before _advance_trial_day skips mutating trial-v1.json!
        tdir2, base_env2, live2, store2 = self._init_trial("post_write_day", dyn_provider=True, day=1000, seed_control=False)
        arm2 = store2.arm("variant")
        lease2 = arm2.begin_step(auto_finish=False, day=1000)
        trial_file = tdir2 / step_schema.TRIAL_FILE
        trial_before = trial_file.read_bytes()
        orig_write = step_ledger._write_private_json

        def flip_after_arm_write(root: Path, directory: int, name: str, data: dict):
            orig_write(root, directory, name, data)
            if name == step_schema.ARM_FILE:
                live2["BROXY_FEEDBACK"] = "0"

        with patch.object(step_ledger, "_write_private_json", side_effect=flip_after_arm_write):
            with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
                lease2.finish(
                    outcome=StepOutcome.FIRST_PASS,
                    verification=VerificationVerdict.VERIFIED_CORRECT,
                    ack=StepDelivery.SKIPPED_EMPTY,
                    day=1001,
                )
        # trial-v1.json was NOT mutated after opt-out, and lease2 is permanently UNCERTAIN!
        self.assertEqual(trial_file.read_bytes(), trial_before)
        self.assertTrue(lease2.is_uncertain)

        # 4f. lease.on_lifecycle_incomplete() latches opt-out monotonically across OFF -> ON flap!
        tdir3, _, live3, store3 = self._init_trial("lease_inc_flap", dyn_provider=True, seed_control=False)
        arm3 = store3.arm("variant")
        lease3 = arm3.begin_step(auto_finish=False)
        live3["BROXY_FEEDBACK"] = "0"
        snap3 = _snapshot_files(tdir3)
        lease3.on_lifecycle_incomplete()
        live3["BROXY_FEEDBACK"] = "1"
        lease3.on_lifecycle_incomplete()
        self.assertEqual(_snapshot_files(tdir3), snap3)
        with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
            lease3.finish(
                outcome=StepOutcome.FIRST_PASS,
                verification=VerificationVerdict.VERIFIED_CORRECT,
                ack=StepDelivery.SKIPPED_EMPTY,
            )

    # ------------------------------------------------------------------
    # 5. Isolated lab environment with both flags ON works under parent 0/0
    # ------------------------------------------------------------------

    def test_explicit_isolated_lab_trial_succeeds_under_parent_disabled_flags(self) -> None:
        # Confirm harness parent environment genuinely disables both flags!
        self.assertEqual(os.environ.get("BROXY_FEEDBACK"), "0")
        self.assertEqual(os.environ.get("BROXY_EFFICIENCY"), "0")

        tdir, base_env, _, store = self._init_trial("isolated_lab", dyn_provider=False, seed_control=True)
        var = store.arm("variant")

        # Pattern A: BroxyActions(env=lab_on) + observer_factory(auto_finish=False)
        actions_a = BroxyActions(
            self.cli,
            env=scenario._arm_env(var, extra={"SIM_IN_BYTES": "2000", "SIM_OUT_BYTES": "400"}),
        )
        lease1 = var.begin_step(auto_finish=False)
        with actions_a.step(observer=lease1) as step1:
            res1 = step1.call(["run", "--", "task1"])
            self.assertEqual(len(res1.stdout), 400)
            with step1.external_call() as ext:
                ext.record(output_bytes=50, duration_ms=5)
            step1.confirm_solved()
        self.assertEqual(step1.receipt.delivery, StepDelivery.CONFIRMED)
        lease1.finish(
            verification=VerificationVerdict.VERIFIED_CORRECT,
            wall_duration_ms=400,
            tokens=(200, 0, 50),
        )

        # Pattern B: BroxyActions(env=None).step(env=lab_on) + ArmLedger(env=lab_on)
        direct_var = ArmLedger(var.root, sample="lab", arm="variant", env=base_env, day_provider=lambda: 1000)
        lease2 = direct_var.begin_step(auto_finish=False)
        with BroxyActions(self.cli).step(
            env=scenario._arm_env(var, extra={"SIM_IN_BYTES": "2000", "SIM_OUT_BYTES": "300"}),
            observer=lease2,
        ) as step2:
            res2 = step2.call(["run", "--", "task2"])
            self.assertEqual(len(res2.stdout), 300)
            step2.confirm_solved()
        self.assertEqual(step2.receipt.delivery, StepDelivery.CONFIRMED)
        lease2.finish(
            verification=VerificationVerdict.VERIFIED_CORRECT,
            wall_duration_ms=300,
            tokens=(150, 0, 40),
        )

        # Pattern C: observer_factory with explicit lab_on works cleanly under parent 0/0!
        actions_c = BroxyActions(
            self.cli,
            env=scenario._arm_env(var, extra={"SIM_IN_BYTES": "2000", "SIM_OUT_BYTES": "250"}),
            observer_factory=var.observer_factory(auto_finish=True),
        )
        with actions_c.step() as step3:
            res3 = step3.call(["run", "--", "task3"])
            self.assertEqual(len(res3.stdout), 250)
            step3.confirm_solved()
            step3.verify_correct()
        self.assertEqual(step3.receipt.delivery, StepDelivery.CONFIRMED)
        self.assertFalse(step3.observer_failed)

        state = var.load()
        self.assertEqual(state["steps"]["finished"], 3)
        self.assertEqual(_eff_counts(var.root), (True, 3, 3))
        step_schema.validate_arm_state(state, "lab", "variant")

    # ------------------------------------------------------------------
    # 6. Empirical Proof of the Irreducible Post-Exec Subprocess Wall
    # ------------------------------------------------------------------

    def test_measured_physical_wall_already_spawned_child_vs_zero_subsequent_writes(self) -> None:
        """Demonstrate the exact OS process boundary (post-exec child env is frozen).

        Once `Popen` has already spawned a Broxy child while all consent sources were ON,
        flipping `env_provider` OFF asynchronously while that child is executing cannot
        change the already-running child's kernel `environ` (that single in-flight child
        completes its 1 efficiency1 record). Every subsequent transition (`on_call_after`,
        call 2, `mark_lifecycle_incomplete`, `feedback step`, `on_step_closed`, `finish`)
        MUST produce ZERO further writes to either store.
        """
        tdir, base_env, live_flags, store = self._init_trial("wall_post_exec", dyn_provider=True)
        var = store.arm("variant")
        counter = self.base / "wall.count"
        arm_env = scenario._arm_env(
            var,
            extra={
                "SIM_IN_BYTES": "2000",
                "SIM_OUT_BYTES": "100",
                "SIM_EXEC_COUNTER_FILE": str(counter),
            },
        )
        actions = BroxyActions(self.cli, env=arm_env)
        lease = var.begin_step(auto_finish=False)

        with actions.step(observer=lease) as step:
            # Spawn Call 1 while ON (0.2s sleep); flip live_flags OFF asynchronously at 0.05s!
            def flip_mid_flight() -> None:
                time.sleep(0.05)
                live_flags["BROXY_FEEDBACK"] = "0"

            t = threading.Thread(target=flip_mid_flight)
            t.start()
            res1 = step.call(["run", "--", "in_flight"], env={**arm_env, "SIM_SLEEP_SECONDS": "0.2"})
            t.join()
            self.assertEqual(res1.returncode, 0)
            self.assertEqual(live_flags["BROXY_FEEDBACK"], "0")

            # Physical wall: Call 1's already-spawned child wrote 1 event (and 0 steps),
            # while `on_call_after` observed the flip and wrote ZERO bytes to pilot-steps-v1.json!
            self.assertTrue(step.observer_failed)
            self.assertEqual(var.load()["active_step"]["in_flight_calls"], 1)
            snap_post_wall = _snapshot_files(tdir)
            eff_post_wall = _eff_counts(var.root)
            self.assertEqual(eff_post_wall[1], 1)  # 1 in-flight child event (the physical wall)
            self.assertEqual(eff_post_wall[2], 0)  # 0 steps

            # Everything AFTER the in-flight child writes ZERO bytes to BOTH stores!
            step.mark_lifecycle_incomplete()
            res2 = step.call(["run", "--", "after_wall"])
            self.assertEqual(res2.returncode, 0)
            with step.external_call() as ext:
                ext.record(output_bytes=500, duration_ms=2)
            step.confirm_solved()

        self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
            lease.finish(
                verification=VerificationVerdict.VERIFIED_CORRECT,
                wall_duration_ms=500,
                tokens=(10, 0, 5),
            )
        self.assertEqual(_snapshot_files(tdir), snap_post_wall)
        self.assertEqual(_eff_counts(var.root), eff_post_wall)
        self.assertEqual(_exec_count(counter), 2)
        self._assert_not_a_win(tdir, base_env)

    # ------------------------------------------------------------------
    # 7. Astra review 2dd39f0 finding #2: env_provider OSError in post-effect
    #    notifications must NEVER replace original exception/result or retry
    # ------------------------------------------------------------------

    def test_astra_env_provider_oserror_in_external_call_finally_preserves_value_error(self) -> None:
        tdir, base_env, live_flags, _ = self._init_trial("astra_oserr_ext", dyn_provider=False)
        provider_broken = False

        def flaky_provider() -> dict[str, str]:
            if provider_broken:
                raise OSError("env_provider_io_error")
            return live_flags

        store = TrialStore(
            tdir, sample="lab", env_provider=flaky_provider, day_provider=lambda: 1000
        )
        var = store.arm("variant")
        counter = self.base / "astra_oserr_ext.count"
        arm_env = scenario._arm_env(
            var,
            extra={
                "SIM_IN_BYTES": "2000",
                "SIM_OUT_BYTES": "120",
                "SIM_EXEC_COUNTER_FILE": str(counter),
            },
        )
        lease = var.begin_step(auto_finish=False)
        ext_runs = 0

        with BroxyActions(self.cli, env=arm_env).step(observer=lease) as step:
            with self.assertRaisesRegex(ValueError, "business_value_error"):
                with step.external_call() as ext:
                    ext_runs += 1
                    ext.record(output_bytes=10_000, duration_ms=15)
                    snap_before_fail = _snapshot_files(tdir)
                    eff_before_fail = _eff_counts(var.root)
                    provider_broken = True
                    raise ValueError("business_value_error")

            # Original ValueError preserved; external effect ran ONCE; opt-out & observer_failed latched!
            self.assertEqual(ext_runs, 1)
            self.assertTrue(step.observer_failed)
            self.assertTrue(step.accounting.collection_disabled)
            self.assertFalse(lease.is_collection_allowed())
            self.assertTrue(lease.accounting_incomplete)
            self.assertEqual(_snapshot_files(tdir), snap_before_fail)
            self.assertEqual(_eff_counts(var.root), eff_before_fail)

            # Subsequent call runs ONCE with scrubbed 0/0 env even while provider stays broken!
            res = step.call(["run", "--", "after_err"])
            self.assertEqual(res.returncode, 0)
            step.confirm_solved()

        self.assertEqual(_exec_count(counter), 1)
        self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
        self.assertEqual(_snapshot_files(tdir), snap_before_fail)
        self.assertEqual(_eff_counts(var.root), eff_before_fail)

        # Even after env_provider recovers to ON, monotonic opt-out permanently blocks finish & win!
        provider_broken = False
        with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
            lease.finish(
                verification=VerificationVerdict.VERIFIED_CORRECT,
                wall_duration_ms=200,
                tokens=(10, 0, 5),
            )
        self.assertEqual(_snapshot_files(tdir), snap_before_fail)
        self._assert_not_a_win(tdir, base_env)

    def test_env_provider_oserror_protected_across_all_post_effect_paths(self) -> None:
        import subprocess
        from agent_actions import StepClosedError

        # Sub-case 1: Normal exit of step.external_call() preserves value + latches opt-out & observer_failed.
        # Sub-case 2: Nested step.external_call() raising ValueError preserves ValueError through BOTH finallies.
        # Sub-case 3: Direct lease.external_call() raising ValueError preserves ValueError & latches opt-out.
        # Sub-case 4: Normal step.call() preserves CompletedProcess without retry.
        # Sub-case 5: TimeoutExpired step.call() preserves TimeoutExpired.
        # Sub-case 6: step.close() (before and after feedback) returns receipt without raising OSError.
        # Sub-case 7: step.mark_lifecycle_incomplete() latches opt-out without raising OSError.
        # Sub-case 8: _enter_external StepClosedError preserved when env_provider explodes.

        for mode in (
            "ext_normal",
            "ext_nested_exc",
            "ext_mid_lock_after_oserror",
            "lease_ext_exc",
            "call_normal",
            "call_timeout",
            "close_pre_feedback",
            "close_post_feedback",
            "mark_incomplete",
            "enter_ext_closed",
        ):
            with self.subTest(mode=mode):
                tdir, base_env, live_flags, _ = self._init_trial(f"oserr_{mode}", dyn_provider=False)
                broken = False

                def prov() -> dict[str, str]:
                    if broken:
                        raise OSError(f"boom_{mode}")
                    return live_flags

                store = TrialStore(tdir, sample="lab", env_provider=prov, day_provider=lambda: 1000)
                var = store.arm("variant")
                counter = self.base / f"oserr_{mode}.count"
                arm_env = scenario._arm_env(
                    var,
                    extra={
                        "SIM_IN_BYTES": "2000",
                        "SIM_OUT_BYTES": "100",
                        "SIM_EXEC_COUNTER_FILE": str(counter),
                    },
                )
                lease = var.begin_step(auto_finish=False)

                if mode == "ext_normal":
                    with BroxyActions(self.cli, env=arm_env).step(observer=lease) as step:
                        with step.external_call() as ext:
                            result = "completed_payload"
                            ext.record(output_bytes=500, duration_ms=5)
                            snap = _snapshot_files(tdir)
                            broken = True
                        self.assertEqual(result, "completed_payload")
                        self.assertTrue(step.observer_failed)
                        self.assertTrue(step.accounting.collection_disabled)
                        step.confirm_solved()
                    self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
                    self.assertEqual(_snapshot_files(tdir), snap)

                elif mode == "ext_nested_exc":
                    with BroxyActions(self.cli, env=arm_env).step(observer=lease) as step:
                        with self.assertRaisesRegex(ValueError, "inner_val_err"):
                            with step.external_call() as outer:
                                with step.external_call() as inner:
                                    inner.record(output_bytes=50, duration_ms=2)
                                    snap = _snapshot_files(tdir)
                                    broken = True
                                    raise ValueError("inner_val_err")
                        self.assertTrue(step.observer_failed)
                        self.assertTrue(step.accounting.collection_disabled)
                    self.assertEqual(_snapshot_files(tdir), snap)

                elif mode == "ext_mid_lock_after_oserror":
                    # TOCTOU: env_provider succeeds in adapter's post-effect consent check,
                    # then explodes inside StepLease.on_external_call_after under _locked_dir!
                    orig_read = step_ledger._read_private_json
                    armed = False

                    def _break_under_lock(path: Path):
                        nonlocal broken
                        data = orig_read(path)
                        if armed and path == var.root / step_schema.ARM_FILE:
                            broken = True
                        return data

                    with patch.object(step_ledger, "_read_private_json", side_effect=_break_under_lock):
                        with BroxyActions(self.cli, env=arm_env).step(observer=lease) as step:
                            with self.assertRaisesRegex(ValueError, "toctou_val_err"):
                                with step.external_call() as ext:
                                    ext.record(output_bytes=500, duration_ms=5)
                                    snap = _snapshot_files(tdir)
                                    armed = True
                                    raise ValueError("toctou_val_err")
                            self.assertTrue(step.observer_failed)
                            self.assertTrue(step.accounting.collection_disabled)
                            self.assertFalse(lease.is_collection_allowed())
                            step.confirm_solved()
                    self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
                    self.assertEqual(_snapshot_files(tdir), snap)

                elif mode == "lease_ext_exc":
                    with self.assertRaisesRegex(ValueError, "direct_lease_val"):
                        with lease.external_call() as ext:
                            ext.record(output_bytes=500, duration_ms=5)
                            snap = _snapshot_files(tdir)
                            broken = True
                            raise ValueError("direct_lease_val")
                    self.assertTrue(lease.accounting_incomplete)
                    # Monotonic opt-out latched even after env_provider recovers!
                    broken = False
                    self.assertFalse(lease.is_collection_allowed())
                    with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
                        lease.finish(
                            outcome=StepOutcome.FIRST_PASS,
                            verification=VerificationVerdict.VERIFIED_CORRECT,
                            ack=StepDelivery.SKIPPED_EMPTY,
                        )
                    self.assertEqual(_snapshot_files(tdir), snap)

                elif mode == "call_normal":
                    orig_classify = __import__(
                        "agent_actions.adapter", fromlist=["_classify_completed_delivery"]
                    )._classify_completed_delivery

                    def _break_after_call(*a, **kw):
                        nonlocal broken, snap
                        snap = _snapshot_files(tdir)
                        broken = True
                        return orig_classify(*a, **kw)

                    snap = _snapshot_files(tdir)
                    with BroxyActions(self.cli, env=arm_env).step(observer=lease) as step:
                        with patch("agent_actions.adapter._classify_completed_delivery", side_effect=_break_after_call):
                            res = step.call(["run", "--", "once"])
                        self.assertEqual(res.returncode, 0)
                        self.assertEqual(len(res.stdout), 100)
                        self.assertTrue(step.observer_failed)
                        self.assertTrue(step.accounting.collection_disabled)
                        step.confirm_solved()
                    self.assertEqual(_exec_count(counter), 1)
                    self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
                    self.assertEqual(_snapshot_files(tdir), snap)

                elif mode == "call_timeout":
                    orig_release = __import__(
                        "agent_actions.adapter", fromlist=["release_process"]
                    ).release_process

                    def _break_on_timeout(*a, **kw):
                        nonlocal broken, snap
                        snap = _snapshot_files(tdir)
                        broken = True
                        return orig_release(*a, **kw)

                    snap = _snapshot_files(tdir)
                    with BroxyActions(self.cli, env={**arm_env, "SIM_SLEEP_SECONDS": "1.5"}).step(observer=lease) as step:
                        with patch("agent_actions.adapter.release_process", side_effect=_break_on_timeout):
                            with self.assertRaises(subprocess.TimeoutExpired):
                                step.call(["run", "--", "slow"], timeout=0.05)
                        self.assertTrue(step.observer_failed)
                        self.assertTrue(step.accounting.collection_disabled)
                        step.mark_unresolved()
                    self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
                    self.assertEqual(_snapshot_files(tdir), snap)

                elif mode == "close_pre_feedback":
                    with BroxyActions(self.cli, env=arm_env).step(observer=lease) as step:
                        res = step.call(["run", "--", "work"])
                        self.assertEqual(res.returncode, 0)
                        step.confirm_solved()
                        snap = _snapshot_files(tdir)
                        broken = True
                    self.assertTrue(step.observer_failed)
                    self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
                    self.assertEqual(_snapshot_files(tdir), snap)

                elif mode == "close_post_feedback":
                    step = BroxyActions(self.cli, env=arm_env).step(observer=lease)
                    step.call(["run", "--", "work"])
                    step.confirm_solved()
                    orig_emit = step._emit_step_ticket

                    def _break_after_emit(*a, **kw):
                        nonlocal broken, snap
                        out = orig_emit(*a, **kw)
                        snap = _snapshot_files(tdir)
                        broken = True
                        return out

                    snap = _snapshot_files(tdir)
                    with patch.object(step, "_emit_step_ticket", side_effect=_break_after_emit):
                        receipt = step.close()
                    self.assertEqual(receipt.delivery, StepDelivery.CONFIRMED)
                    self.assertTrue(step.observer_failed)
                    self.assertFalse(lease.is_collection_allowed())
                    self.assertEqual(_snapshot_files(tdir), snap)

                elif mode == "mark_incomplete":
                    with BroxyActions(self.cli, env=arm_env).step(observer=lease) as step:
                        step.call(["run", "--", "work"])
                        snap = _snapshot_files(tdir)
                        broken = True
                        step.mark_lifecycle_incomplete()
                        self.assertTrue(step.observer_failed)
                        self.assertTrue(step.accounting.collection_disabled)
                        step.confirm_solved()
                    self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
                    self.assertEqual(_snapshot_files(tdir), snap)

                elif mode == "enter_ext_closed":
                    step = BroxyActions(self.cli, env=arm_env).step(observer=lease)
                    orig_run_st = step._run_state_transition

                    def _close_and_break_at_enter(fn, *a, **kw):
                        nonlocal broken, snap
                        if getattr(fn, "__name__", "") == "_enter_external":
                            snap = _snapshot_files(tdir)
                            step._machine.plan_close(
                                aborted_by_exception=False, feedback_enabled=False, scope_consistent=True
                            )
                            broken = True
                        return orig_run_st(fn, *a, **kw)

                    snap = _snapshot_files(tdir)
                    with patch.object(step, "_run_state_transition", side_effect=_close_and_break_at_enter):
                        with self.assertRaises(StepClosedError):
                            with step.external_call():
                                pass
                    self.assertTrue(step.observer_failed)
                    self.assertFalse(lease.is_collection_allowed())
                    self.assertEqual(_snapshot_files(tdir), snap)

                broken = False
                self._assert_not_a_win(tdir, base_env)

    # ------------------------------------------------------------------
    # 8. Astra review b1948a4 finding #4: mutable per-call env in
    #    step.external_call(env=override) & step.call(..., env=override)
    # ------------------------------------------------------------------

    def test_astra_b1948a4_mutable_per_call_env_external_call_and_call(self) -> None:
        import subprocess
        from collections.abc import Mapping as AbcMapping
        from agent_actions import StepClosedError

        # A. step.external_call(env=override): both flags, before & after, during query & under lock,
        #    normal exit & business ValueError & _enter_external StepClosedError!
        ext_modes = (
            "query_before",
            "under_lock_before",
            "query_after_normal",
            "query_after_exc",
            "under_lock_after_normal",
            "under_lock_after_exc",
            "enter_ext_closed_query",
            "enter_ext_closed_lock",
        )
        for flag in ("BROXY_EFFICIENCY", "BROXY_FEEDBACK"):
            for mode in ext_modes:
                with self.subTest(channel="external", flag=flag, mode=mode):
                    tdir, base_env, live_flags, _ = self._init_trial(
                        f"a4_ext_{flag}_{mode}", dyn_provider=False, seed_control=False
                    )
                    counter = self.base / f"a4_ext_{flag}_{mode}.count"
                    arm_env = scenario._arm_env(
                        ArmLedger(tdir / "variant", sample="lab", arm="variant", env=base_env),
                        extra={
                            "SIM_IN_BYTES": "2000",
                            "SIM_OUT_BYTES": "100",
                            "SIM_EXEC_COUNTER_FILE": str(counter),
                            "TEST_STEP_MARKER": "step-marker-val",
                        },
                    )
                    override = {**arm_env, "TEST_CALL_MARKER": "call-marker-val"}
                    arm_mutate_on_provider = False
                    provider_mutated = False

                    def mutating_provider() -> dict[str, str]:
                        nonlocal arm_mutate_on_provider, provider_mutated
                        if arm_mutate_on_provider:
                            override[flag] = "0"
                            arm_mutate_on_provider = False
                            provider_mutated = True
                        return live_flags

                    store = TrialStore(
                        tdir, sample="lab", env_provider=mutating_provider, day_provider=lambda: 1000
                    )
                    var = store.arm("variant")
                    lease = var.begin_step(auto_finish=False)
                    ext_runs = 0
                    snap_at_disable: dict[str, bytes] | None = None

                    orig_read = step_ledger._read_private_json
                    arm_under_lock = False

                    def flip_under_lock(path: Path):
                        nonlocal arm_under_lock, arm_mutate_on_provider, snap_at_disable
                        data = orig_read(path)
                        if arm_under_lock and path == var.root / step_schema.ARM_FILE:
                            arm_under_lock = False
                            snap_at_disable = _snapshot_files(tdir)
                            arm_mutate_on_provider = True
                        return data

                    with patch.object(step_ledger, "_read_private_json", side_effect=flip_under_lock):
                        with BroxyActions(self.cli, env=arm_env).step(observer=lease) as step:
                            if mode == "query_before":
                                snap_at_disable = _snapshot_files(tdir)
                                arm_mutate_on_provider = True
                                with step.external_call(env=override) as ext:
                                    ext_runs += 1
                                    ext.record(output_bytes=32, duration_ms=2)
                                self.assertTrue(provider_mutated)
                            elif mode == "under_lock_before":
                                arm_under_lock = True
                                with step.external_call(env=override) as ext:
                                    ext_runs += 1
                                    ext.record(output_bytes=32, duration_ms=2)
                                self.assertTrue(provider_mutated)
                                self.assertFalse(lease.is_uncertain)
                            elif mode in ("query_after_normal", "query_after_exc"):
                                def _run_ext_after_query() -> None:
                                    nonlocal ext_runs, snap_at_disable, arm_mutate_on_provider
                                    with step.external_call(env=override) as ext:
                                        ext_runs += 1
                                        ext.record(output_bytes=64, duration_ms=3)
                                        snap_at_disable = _snapshot_files(tdir)
                                        arm_mutate_on_provider = True
                                        if mode == "query_after_exc":
                                            raise ValueError("real_ext_value_error")

                                if mode == "query_after_exc":
                                    with self.assertRaisesRegex(ValueError, "real_ext_value_error"):
                                        _run_ext_after_query()
                                else:
                                    _run_ext_after_query()
                                self.assertTrue(provider_mutated)
                            elif mode in ("under_lock_after_normal", "under_lock_after_exc"):
                                def _run_ext_after_lock() -> None:
                                    nonlocal ext_runs, arm_under_lock
                                    with step.external_call(env=override) as ext:
                                        ext_runs += 1
                                        ext.record(output_bytes=64, duration_ms=3)
                                        arm_under_lock = True
                                        if mode == "under_lock_after_exc":
                                            raise ValueError("real_lock_value_error")

                                if mode == "under_lock_after_exc":
                                    with self.assertRaisesRegex(ValueError, "real_lock_value_error"):
                                        _run_ext_after_lock()
                                else:
                                    _run_ext_after_lock()
                                self.assertTrue(provider_mutated)
                            else:
                                orig_st = step._run_state_transition

                                def _close_on_enter(fn, *a, **kw):
                                    nonlocal snap_at_disable, arm_mutate_on_provider, arm_under_lock
                                    if getattr(fn, "__name__", "") == "_enter_external":
                                        step._machine.plan_close(
                                            aborted_by_exception=False,
                                            feedback_enabled=False,
                                            scope_consistent=True,
                                        )
                                        if mode == "enter_ext_closed_query":
                                            snap_at_disable = _snapshot_files(tdir)
                                            arm_mutate_on_provider = True
                                        else:
                                            arm_under_lock = True
                                    return orig_st(fn, *a, **kw)

                                with patch.object(step, "_run_state_transition", side_effect=_close_on_enter):
                                    with self.assertRaises(StepClosedError):
                                        with step.external_call(env=override):
                                            ext_runs += 1

                            expected_runs = 0 if mode.startswith("enter_ext_closed") else 1
                            self.assertEqual(ext_runs, expected_runs)
                            self.assertEqual(step._active_call_envs, [])
                            self.assertTrue(step.accounting.collection_disabled)
                            self.assertFalse(lease.is_collection_allowed())
                            self.assertIsNotNone(snap_at_disable)
                            self.assertEqual(_snapshot_files(tdir), snap_at_disable)

                            # Flapping override back ON cannot undo monotonic opt-out!
                            override[flag] = "1"
                            if not mode.startswith("enter_ext_closed"):
                                res = step.call(["run", "--", "after_off"], env=override)
                                self.assertEqual(res.returncode, 0)
                                self.assertEqual(_exec_count(counter), 1)
                                step.confirm_solved()

                    self.assertEqual(_snapshot_files(tdir), snap_at_disable)
                    self.assertEqual(_eff_counts(var.root), (False, 0, 0))
                    # Temporary override never stored in StepLease, ArmLedger, or disk files!
                    self.assertNotIn("TEST_CALL_MARKER", repr(lease.__dict__))
                    self.assertNotIn("TEST_CALL_MARKER", repr(var.__dict__))
                    for raw_bytes in _snapshot_files(tdir).values():
                        self.assertNotIn(b"TEST_CALL_MARKER", raw_bytes)
                        self.assertNotIn(b"TEST_STEP_MARKER", raw_bytes)
                    with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
                        lease.finish(
                            outcome=StepOutcome.FIRST_PASS,
                            verification=VerificationVerdict.VERIFIED_CORRECT,
                            ack=StepDelivery.SKIPPED_DISABLED,
                            env=override,
                        )
                    self.assertEqual(_snapshot_files(tdir), snap_at_disable)

        # B. Exploding custom Mapping passed as per-call env during external_call exception:
        #    preserves real ValueError, writes 0 bytes, latches opt-out on both Step and StepLease.
        tdir_e, base_env_e, live_e, store_e = self._init_trial("a4_ext_map_err", dyn_provider=True, seed_control=False)
        var_e = store_e.arm("variant")
        arm_env_e = scenario._arm_env(var_e)
        explode_override = False

        class _ExplodingOverride(AbcMapping):
            def __getitem__(self, key: str) -> str:
                if explode_override:
                    raise OSError("override_io_error")
                return arm_env_e[key]

            def __iter__(self):
                return iter(arm_env_e)

            def __len__(self) -> int:
                return len(arm_env_e)

        lease_e = var_e.begin_step(auto_finish=False)
        with BroxyActions(self.cli, env=arm_env_e).step(observer=lease_e) as step_e:
            with self.assertRaisesRegex(ValueError, "real_biz_err"):
                with step_e.external_call(env=_ExplodingOverride()) as ext:
                    ext.record(output_bytes=16, duration_ms=1)
                    snap_e = _snapshot_files(tdir_e)
                    explode_override = True
                    raise ValueError("real_biz_err")
            self.assertTrue(step_e.observer_failed)
            self.assertTrue(step_e.accounting.collection_disabled)
            self.assertFalse(lease_e.is_collection_allowed())
            self.assertEqual(_snapshot_files(tdir_e), snap_e)
            step_e.confirm_solved()
        explode_override = False
        with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
            lease_e.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=10)
        self.assertEqual(_snapshot_files(tdir_e), snap_e)

        # C. Same class in ordinary step.call(..., env=override): both flags, before & after,
        #    during query & under lock, normal + TimeoutExpired + spawn OSError!
        call_modes = (
            "query_before",
            "under_lock_before",
            "query_after_normal",
            "query_after_timeout",
            "query_after_spawn_oserror",
            "under_lock_after_normal",
            "under_lock_after_timeout",
        )
        for flag in ("BROXY_EFFICIENCY", "BROXY_FEEDBACK"):
            for mode in call_modes:
                with self.subTest(channel="call", flag=flag, mode=mode):
                    tdir, base_env, live_flags, _ = self._init_trial(
                        f"a4_call_{flag}_{mode}", dyn_provider=False, seed_control=False
                    )
                    counter = self.base / f"a4_call_{flag}_{mode}.count"
                    extra_env = {
                        "SIM_IN_BYTES": "2000",
                        "SIM_OUT_BYTES": "100",
                        "SIM_EXEC_COUNTER_FILE": str(counter),
                        "TEST_CALL_MARKER": "call-marker-val",
                    }
                    if "timeout" in mode:
                        extra_env["SIM_SLEEP_SECONDS"] = "5"
                        extra_env["SIM_READY_SIGNAL"] = "1"
                    arm_env = scenario._arm_env(
                        ArmLedger(tdir / "variant", sample="lab", arm="variant", env=base_env),
                        extra=extra_env,
                    )
                    override = dict(arm_env)
                    arm_mutate_on_provider = False
                    provider_mutated = False

                    def mutating_provider_call() -> dict[str, str]:
                        nonlocal arm_mutate_on_provider, provider_mutated
                        if arm_mutate_on_provider:
                            override[flag] = "0"
                            arm_mutate_on_provider = False
                            provider_mutated = True
                        return live_flags

                    store = TrialStore(
                        tdir, sample="lab", env_provider=mutating_provider_call, day_provider=lambda: 1000
                    )
                    var = store.arm("variant")
                    lease = var.begin_step(auto_finish=False)
                    snap_at_disable: dict[str, bytes] | None = None
                    arm_under_lock = False
                    orig_read = step_ledger._read_private_json

                    def flip_under_lock_call(path: Path):
                        nonlocal arm_under_lock, arm_mutate_on_provider, snap_at_disable
                        data = orig_read(path)
                        if arm_under_lock and path == var.root / step_schema.ARM_FILE:
                            arm_under_lock = False
                            snap_at_disable = _snapshot_files(tdir)
                            arm_mutate_on_provider = True
                        return data

                    orig_cls = __import__(
                        "agent_actions.adapter", fromlist=["_classify_completed_delivery"]
                    )._classify_completed_delivery
                    orig_rel = __import__(
                        "agent_actions.adapter", fromlist=["release_process"]
                    ).release_process

                    with patch.object(step_ledger, "_read_private_json", side_effect=flip_under_lock_call):
                        with BroxyActions(self.cli, env=arm_env).step(observer=lease) as step:
                            if mode == "query_before":
                                snap_at_disable = _snapshot_files(tdir)
                                arm_mutate_on_provider = True
                                res = step.call(["run", "--", "work"], env=override)
                                self.assertEqual(res.returncode, 0)
                                self.assertTrue(provider_mutated)
                                self.assertEqual(_eff_counts(var.root), (False, 0, 0))
                            elif mode == "under_lock_before":
                                arm_under_lock = True
                                res = step.call(["run", "--", "work"], env=override)
                                self.assertEqual(res.returncode, 0)
                                self.assertTrue(provider_mutated)
                                self.assertFalse(lease.is_uncertain)
                                self.assertEqual(_eff_counts(var.root), (False, 0, 0))
                            elif mode in ("query_after_normal", "under_lock_after_normal"):
                                def _arm_on_classify(*a, **kw):
                                    nonlocal snap_at_disable, arm_mutate_on_provider, arm_under_lock
                                    out = orig_cls(*a, **kw)
                                    if mode == "query_after_normal":
                                        snap_at_disable = _snapshot_files(tdir)
                                        arm_mutate_on_provider = True
                                    else:
                                        arm_under_lock = True
                                    return out

                                with patch("agent_actions.adapter._classify_completed_delivery", side_effect=_arm_on_classify):
                                    res = step.call(["run", "--", "work"], env=override)
                                self.assertEqual(res.returncode, 0)
                                self.assertTrue(provider_mutated)
                            elif mode in ("query_after_timeout", "under_lock_after_timeout"):
                                def _arm_on_release(*a, **kw):
                                    nonlocal snap_at_disable, arm_mutate_on_provider, arm_under_lock
                                    out = orig_rel(*a, **kw)
                                    if mode == "query_after_timeout":
                                        snap_at_disable = _snapshot_files(tdir)
                                        arm_mutate_on_provider = True
                                    else:
                                        arm_under_lock = True
                                    return out

                                communicate = subprocess.Popen.communicate

                                def after_start(process, *args, **kwargs):
                                    # Start the timeout after the simulator has committed the
                                    # execution marker, even under slow interpreter startup.
                                    ready, _, _ = select.select([process.stdout], [], [], 4)
                                    self.assertTrue(ready)
                                    return communicate(process, *args, **kwargs)

                                with patch("agent_actions.adapter.release_process", side_effect=_arm_on_release), \
                                     patch.object(subprocess.Popen, "communicate", after_start):
                                    with self.assertRaises(subprocess.TimeoutExpired):
                                        step.call(["run", "--", "slow"], env=override, timeout=0.05)
                                self.assertTrue(provider_mutated)
                            elif mode == "query_after_spawn_oserror":
                                def _fail_spawn(*a, **kw):
                                    nonlocal snap_at_disable, arm_mutate_on_provider
                                    snap_at_disable = _snapshot_files(tdir)
                                    arm_mutate_on_provider = True
                                    raise OSError("spawn_boom")

                                with patch("agent_actions.adapter._spawn_process", side_effect=_fail_spawn):
                                    with self.assertRaisesRegex(OSError, "spawn_boom"):
                                        step.call(["run", "--", "fail"], env=override)
                                self.assertTrue(provider_mutated)

                            self.assertEqual(step._active_call_envs, [])
                            self.assertTrue(step.accounting.collection_disabled)
                            self.assertFalse(lease.is_collection_allowed())
                            self.assertIsNotNone(snap_at_disable)
                            self.assertEqual(_snapshot_files(tdir), snap_at_disable)
                            expected_execs = 0 if mode == "query_after_spawn_oserror" else 1
                            self.assertEqual(_exec_count(counter), expected_execs)

                            # Flap override back ON -> still permanently disabled!
                            override[flag] = "1"
                            override.pop("SIM_SLEEP_SECONDS", None)
                            override.pop("SIM_READY_SIGNAL", None)
                            step.call(["run", "--", "followup"], env=override)
                            self.assertEqual(_exec_count(counter), expected_execs + 1)
                            step.confirm_solved()

                    self.assertEqual(step.receipt.delivery, StepDelivery.SKIPPED_DISABLED)
                    self.assertEqual(_snapshot_files(tdir), snap_at_disable)
                    with self.assertRaisesRegex(step_schema.Refusal, "flags_off"):
                        lease.finish(
                            outcome=StepOutcome.FIRST_PASS,
                            verification=VerificationVerdict.VERIFIED_CORRECT,
                            ack=StepDelivery.SKIPPED_DISABLED,
                            env=override,
                        )
                    self.assertEqual(_snapshot_files(tdir), snap_at_disable)


if __name__ == "__main__":
    unittest.main()
