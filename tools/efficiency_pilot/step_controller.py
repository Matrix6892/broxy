"""Local controller interface for paired comparable whole-step Broxy trials.

Connects `agent_actions.BroxyActions`, `TrialStore` / `ArmLedger` / `StepLease`,
and `step_compare.compare_arms` so local adapters (including `fact_*` and
`recovery*` adapters) can run identical task sets on `control` and `variant`
without ever persisting task IDs, commands, handles, paths, or free text to disk.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import sys
import time
from typing import Any, Callable, Generic, Mapping, Sequence, TypeVar

_TOOLS_DIR = Path(__file__).resolve().parent.parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from agent_actions import (  # noqa: E402
    BroxyActions,
    LabelProtocol,
    RecoveredCause,
    Step,
    StepOutcome,
    VerificationVerdict,
    parse_recovered_cause,
    parse_verification,
)

if __package__:
    from . import pilot as _pilot
    from .step_compare import build_trial_compare_report, reconcile_arm
    from .step_ledger import ArmLedger, StepLease, TrialStore
    from .step_schema import (
        ARMS,
        SIDE_EFFECT_STATES,
        TaskProfile,
        TrialPlan,
        number,
        require,
    )
else:
    import pilot as _pilot  # type: ignore[no-redef]
    from step_compare import build_trial_compare_report, reconcile_arm  # type: ignore[no-redef]
    from step_ledger import ArmLedger, StepLease, TrialStore  # type: ignore[no-redef]
    from step_schema import (  # type: ignore[no-redef]
        ARMS,
        SIDE_EFFECT_STATES,
        TaskProfile,
        TrialPlan,
        number,
        require,
    )


T = TypeVar("T")
R = TypeVar("R")


def _utc_day() -> int:
    return int(time.time()) // 86400


@dataclass(frozen=True)
class StepAssessment:
    """Independent post-step oracle verdict combining correctness, side effects, and tokens."""

    verification: VerificationVerdict | str = VerificationVerdict.UNVERIFIED
    side_effect: str | None = None
    repeated_effect_count: int = 0
    outcome: StepOutcome | str | None = None
    recovered_cause: RecoveredCause | str | None = None
    wall_duration_ms: int | None = None
    tokens: tuple[int, int, int] | None = None

    def __post_init__(self) -> None:
        parsed_ver = parse_verification(self.verification)
        object.__setattr__(self, "verification", parsed_ver)
        if self.side_effect is not None:
            require(
                isinstance(self.side_effect, str) and self.side_effect in SIDE_EFFECT_STATES,
                "invalid_side_effect",
            )
        rep = number(self.repeated_effect_count)
        if self.side_effect in ("clean", "unknown", "not_observed"):
            require(rep == 0, "inconsistent_side_effect")
        if self.outcome is not None:
            if isinstance(self.outcome, StepOutcome):
                pass
            else:
                require(isinstance(self.outcome, str), "invalid_outcome")
                object.__setattr__(self, "outcome", StepOutcome(self.outcome))
        if self.recovered_cause is not None:
            object.__setattr__(self, "recovered_cause", parse_recovered_cause(self.recovered_cause))
        if self.wall_duration_ms is not None:
            number(self.wall_duration_ms)
        if self.tokens is not None:
            require(isinstance(self.tokens, tuple) and len(self.tokens) == 3, "invalid_tokens")
            for val in self.tokens:
                number(val)


@dataclass(frozen=True)
class PairedTask(Generic[T]):
    """One paired synthetic/local task whose exogenous `profile` is comparable across arms.

    `payload` stays strictly in process memory and is never written to disk.
    """

    profile: TaskProfile
    payload: T

    def __post_init__(self) -> None:
        require(isinstance(self.profile, TaskProfile), "invalid_config")


class LocalTrialController:
    """Ergonomic local controller wiring `TrialStore`, `BroxyActions`, and `compare_arms`."""

    def __init__(
        self,
        store: TrialStore,
        *,
        broxy_cli: str | os.PathLike[str],
        env: Mapping[str, str],
        day_provider: Callable[[], int] = _utc_day,
    ) -> None:
        cli_str = os.fspath(broxy_cli)
        require(isinstance(cli_str, str) and os.path.isabs(cli_str), "need_absolute_cli")
        require(isinstance(env, Mapping), "invalid_config")
        self._store = store
        self._broxy_cli = Path(cli_str)
        self._env = dict(env)
        self._env["PILOT_BROXY"] = cli_str
        self._day_provider = day_provider

    @classmethod
    def init(
        cls,
        root: str | os.PathLike[str],
        *,
        sample: str = "lab",
        env: Mapping[str, str],
        broxy_cli: str | os.PathLike[str],
        bypass_observability: str = "controller_observed",
        side_effect_observability: str = "controller_observed",
        token_truth: str = "unmeasured",
        day: int | None = None,
        day_provider: Callable[[], int] = _utc_day,
        env_provider: Callable[[], Mapping[str, str]] | None = None,
    ) -> LocalTrialController:
        """Initialize an isolated private trial directory and return a ready controller."""
        cli_str = os.fspath(broxy_cli)
        require(isinstance(cli_str, str) and os.path.isabs(cli_str), "need_absolute_cli")
        init_env = dict(env)
        init_env["PILOT_BROXY"] = cli_str
        store = TrialStore.init(
            root,
            sample=sample,
            env=init_env,
            bypass_observability=bypass_observability,
            token_truth=token_truth,
            side_effect_observability=side_effect_observability,
            day=day,
            day_provider=day_provider,
            env_provider=env_provider,
        )
        return cls(store, broxy_cli=cli_str, env=init_env, day_provider=day_provider)

    @property
    def store(self) -> TrialStore:
        return self._store

    @property
    def broxy_cli(self) -> Path:
        return self._broxy_cli

    def arm(self, arm_name: str) -> ArmLedger:
        return self._store.arm(arm_name)

    def arm_env(
        self,
        arm_name: str,
        *,
        extra: Mapping[str, str] | None = None,
    ) -> dict[str, str]:
        arm_ledger = self.arm(arm_name)
        merged = dict(self._env)
        merged["XDG_STATE_HOME"] = str(arm_ledger.root)
        if extra is not None:
            merged.update(extra)
        return merged

    def actions(
        self,
        arm_name: str,
        *,
        protocol: LabelProtocol | str = LabelProtocol.ACTION,
        cwd: str | os.PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> BroxyActions:
        resolved_env = self.arm_env(arm_name) if env is None else dict(env)
        return BroxyActions(
            self._broxy_cli,
            protocol=protocol,
            cwd=cwd,
            env=resolved_env,
            timeout=timeout,
        )

    def run_step(
        self,
        arm_name: str,
        *,
        profile: TaskProfile,
        execute: Callable[[Step, StepLease], Any],
        verify: Callable[[Any, StepLease], StepAssessment] | None = None,
        protocol: LabelProtocol | str = LabelProtocol.ACTION,
        cwd: str | os.PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
        day: int | None = None,
    ) -> tuple[dict[str, Any], StepAssessment]:
        """Execute one whole logical step with durable pre-call reservation and independent verification."""
        require(isinstance(profile, TaskProfile), "invalid_config")
        arm_ledger = self.arm(arm_name)
        actions = self.actions(
            arm_name, protocol=protocol, cwd=cwd, env=env, timeout=timeout
        )
        lease = arm_ledger.begin_step(auto_finish=False, profile=profile, day=day)
        with actions.step(observer=lease) as step:
            raw_result = execute(step, lease)
        if verify is not None:
            assessment = verify(raw_result, lease)
        else:
            assessment = raw_result
        require(isinstance(assessment, StepAssessment), "invalid_config")
        state = lease.finish(assessment=assessment, day=day)
        return state, assessment

    def run_paired(
        self,
        tasks: Sequence[PairedTask[T]],
        *,
        control_execute: Callable[[T, Step, StepLease], Any],
        variant_execute: Callable[[T, Step, StepLease], Any],
        verify: Callable[[T, Any, StepLease], StepAssessment] | None = None,
        interleave: bool = True,
        protocol: LabelProtocol | str = LabelProtocol.ACTION,
        cwd: str | os.PathLike[str] | None = None,
        timeout: float | None = None,
        target_loss_class: str | None = None,
        day: int | None = None,
    ) -> dict[str, Any]:
        """Run the exact same paired task list on Control and Variant against a pre-built TrialPlan."""
        require(isinstance(tasks, Sequence) and len(tasks) > 0, "invalid_plan")
        for task in tasks:
            require(isinstance(task, PairedTask), "invalid_plan")
        plan = TrialPlan.from_profiles([task.profile for task in tasks])

        for idx, task in enumerate(tasks):
            order = (
                ("control", "variant")
                if (not interleave or idx % 2 == 0)
                else ("variant", "control")
            )
            for arm_name in order:
                exec_fn = control_execute if arm_name == "control" else variant_execute
                self.run_step(
                    arm_name,
                    profile=task.profile,
                    execute=lambda step, lease, fn=exec_fn, payload=task.payload: fn(
                        payload, step, lease
                    ),
                    verify=(
                        None
                        if verify is None
                        else (
                            lambda res, lease, vfn=verify, payload=task.payload: vfn(
                                payload, res, lease
                            )
                        )
                    ),
                    protocol=protocol,
                    cwd=cwd,
                    timeout=timeout,
                    day=day,
                )

        report = self.compare(
            plan=plan,
            target_loss_class=target_loss_class,
            day=day,
        )
        # Pairing holds strictly for this in-memory session; disk stores zero task IDs.
        report["comparability"] = {
            **report["comparability"],
            "pairing_guarantee": "in_memory_paired_session",
        }
        return report

    def compare(
        self,
        *,
        expected_steps: int | None = None,
        plan: TrialPlan | None = None,
        target_loss_class: str | None = None,
        day: int | None = None,
    ) -> dict[str, Any]:
        """Reconcile both arms with `efficiency1` and evaluate anti-false-win + 10x criteria."""
        effective_day = self._day_provider() if day is None else day
        meta = self._store.load_meta()
        reconciled: dict[str, Any] = {}
        for name in ARMS:
            arm_ledger = self._store.arm(name)
            state = arm_ledger.load()
            report = _pilot.efficiency(arm_ledger.root, self._env, effective_day)
            reconciled[name] = reconcile_arm(state, report, effective_day)
        return build_trial_compare_report(
            self._store.sample,
            meta,
            reconciled,
            day=effective_day,
            expected_steps=expected_steps,
            plan=plan,
            target_loss_class=target_loss_class,
        )
