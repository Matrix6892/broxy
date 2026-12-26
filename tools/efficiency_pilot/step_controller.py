"""Local controller interface for paired comparable whole-step Broxy trials.

Connects `agent_actions.BroxyActions`, `TrialStore` / `ArmLedger` / `StepLease`,
and `step_compare` so local adapters can run identical pre-frozen task pairs on
`control` and `variant` without ever persisting task IDs, commands, handles,
paths, or free text to disk.

Only `LocalTrialController.run_paired(...)` with an independent verifier (which
receives only `(oracle_reference, raw_result)` with no `StepLease` access) and
exact built-in deeply immutable task inputs can emit `verified_paired_protocol`
wins or `tenfold = "proven"`. Public `compare` and `compare_aggregate_only` are
strictly aggregate-only diagnostics.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import sys
import time
from types import MappingProxyType
from typing import Any, Callable, Generic, Iterator, Mapping, Sequence, TypeVar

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
    from .step_compare import (
        _SHIFT_COMPANIONS,
        _PairedSessionContext,
        _build_trial_compare_report_internal,
        build_trial_compare_report,
        reconcile_arm,
    )
    from .step_ledger import ArmLedger, StepLease, TrialStore
    from .step_schema import (
        ARMS,
        FORCED_REWORK,
        PLANNED_REWORK,
        SIDE_EFFECT_STATES,
        TASK_FIX_REWORK,
        UNKNOWN_REWORK,
        Refusal,
        TaskProfile,
        TrialPlan,
        number,
        require,
    )
else:
    import pilot as _pilot  # type: ignore[no-redef]
    from step_compare import (  # type: ignore[no-redef]
        _SHIFT_COMPANIONS,
        _PairedSessionContext,
        _build_trial_compare_report_internal,
        build_trial_compare_report,
        reconcile_arm,
    )
    from step_ledger import ArmLedger, StepLease, TrialStore  # type: ignore[no-redef]
    from step_schema import (  # type: ignore[no-redef]
        ARMS,
        FORCED_REWORK,
        PLANNED_REWORK,
        SIDE_EFFECT_STATES,
        TASK_FIX_REWORK,
        UNKNOWN_REWORK,
        Refusal,
        TaskProfile,
        TrialPlan,
        number,
        require,
    )


T = TypeVar("T")

# Restrict deeply immutable paired data strictly to exact built-in value types:
# no dataclasses (blocks @cached_property), no memoryview/bytearray, no subclasses,
# and no custom objects with hidden mutable state or descriptors.
_EXACT_ATOMIC_BUILTINS = (type(None), bool, int, float, complex, str, bytes)


def freeze_value(
    value: Any,
    *,
    message: str = "mutable_task_input",
    _active: set[int] | None = None,
) -> Any:
    """Deep-freeze task inputs, oracle references, and executor results to exact built-ins.

    Accepts ONLY exact built-in primitives (`None`, `bool`, `int`, `float`, `complex`,
    `str`, `bytes`) and exact built-in containers (`tuple`/`list` -> `tuple`,
    `frozenset`/`set` -> `frozenset`, `dict`/`MappingProxyType` -> fresh private
    `MappingProxyType`). Rejects dataclasses, `memoryview`, `bytearray`, mocks
    (e.g. `unittest.mock.ANY`), subclasses, custom objects, and cycles fail-closed.
    """
    val_type = type(value)
    # Membership would invoke a foreign metaclass's equality operator.
    if any(val_type is allowed for allowed in _EXACT_ATOMIC_BUILTINS):
        return value

    active = set() if _active is None else _active
    oid = id(value)
    require(oid not in active, "cyclic_task_input")
    active.add(oid)
    try:
        if val_type is tuple or val_type is list:
            return tuple(freeze_value(item, message=message, _active=active) for item in value)
        if val_type is frozenset or val_type is set:
            return frozenset(freeze_value(item, message=message, _active=active) for item in value)
        if val_type is dict or val_type is MappingProxyType:
            copied: dict[Any, Any] = {}
            for k, v in value.items():
                fk = freeze_value(k, message=message, _active=active)
                try:
                    hash(fk)
                except TypeError as exc:
                    raise Refusal(message) from exc
                copied[fk] = freeze_value(v, message=message, _active=active)
            return MappingProxyType(copied)
        raise Refusal(message)
    finally:
        active.remove(oid)


def _step_channel_totals(state: Mapping[str, Any]) -> dict[str, int]:
    """Extract cumulative exact channel/bucket integers from an arm ledger state."""
    groups = state["groups"]
    purpose = state["purpose"]
    rr = state["retry_reason"]
    dr = state["drill_reason"]
    recovered = state["recovered_causes"]
    return {
        "forced_recovered_steps": recovered["broxy_forced"] + recovered["mixed"],
        "unknown_purpose_calls_per_step": purpose["unknown"]["calls"],
        "unknown_drill_calls_per_step": sum(dr[r] for r in UNKNOWN_REWORK),
        "pairs_output_bytes_per_step": groups["pairs"]["observed_output_bytes"],
        "raw_output_bytes_per_step": groups["raw"]["observed_output_bytes"],
        "local_output_bytes_per_step": groups["local"]["observed_output_bytes"],
        "initial_output_bytes_per_step": purpose["initial"]["observed_output_bytes"],
        "verify_output_bytes_per_step": purpose["verify"]["observed_output_bytes"],
        "forced_retry_calls_per_step": sum(rr[r] for r in FORCED_REWORK),
        "planned_retry_calls_per_step": sum(rr[r] for r in PLANNED_REWORK),
        "task_fix_retry_calls_per_step": sum(rr[r] for r in TASK_FIX_REWORK),
        "unknown_retry_calls_per_step": sum(rr[r] for r in UNKNOWN_REWORK),
        "planned_drill_calls_per_step": sum(dr[r] for r in PLANNED_REWORK),
        "task_fix_drill_calls_per_step": sum(dr[r] for r in TASK_FIX_REWORK),
        "verify_calls_per_step": purpose["verify"]["calls"],
        "initial_calls_per_step": purpose["initial"]["calls"],
    }


def _utc_day() -> int:
    return int(time.time()) // 86400


class _ExecutorLeaseProxy:
    """Restricted execution-time handle exposing only side-effect repeat latching.

    Hides `StepLease.finish`, `expire`, `external_call`, `verification`, and
    `step_snapshot` so executors cannot prematurely settle the lease, bypass `Step`
    accounting, or inspect/tamper with verification state. Execution-time external
    calls must go through `step.external_call()`.
    """

    __slots__ = ("_lease",)

    def __init__(self, lease: StepLease) -> None:
        self._lease = lease

    def record_repeated_side_effect(
        self,
        count: int = 1,
        *,
        day: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        return self._lease.record_repeated_side_effect(count=count, day=day, env=env)


class _ExecutorStepProxy:
    """Execution-time `Step` facade enforcing verification ownership and monotonicity.

    - When `allow_verification=False` (independent verifier owns verification), any
      attempt by an executor to call `verify_*` or `record_verification` raises
      `Refusal("executor_must_not_self_assess")`.
    - When `allow_verification=True` (unverified self-assessment mode), enforces a
      monotonic verification latch BEFORE `step.close()` so `verify_wrong()` can
      never be erased by a later `verify_correct()` inside the same step.
    """

    __slots__ = ("_step", "_allow_verification", "_latched_verification", "_conflict")

    def __init__(self, step: Step, *, allow_verification: bool) -> None:
        self._step = step
        self._allow_verification = allow_verification
        self._latched_verification: VerificationVerdict | None = None
        self._conflict = False

    @property
    def verification_conflict(self) -> bool:
        return self._conflict

    def call(self, *args: Any, **kwargs: Any) -> Any:
        before_calls = self._step.calls
        try:
            return self._step.call(*args, **kwargs)
        finally:
            if self._step.calls > before_calls:
                self._latched_verification = None

    def check(self, *args: Any, **kwargs: Any) -> Any:
        before_calls = self._step.calls
        try:
            return self._step.check(*args, **kwargs)
        finally:
            if self._step.calls > before_calls:
                self._latched_verification = None

    def read(self, *args: Any, **kwargs: Any) -> Any:
        before_calls = self._step.calls
        try:
            return self._step.read(*args, **kwargs)
        finally:
            if self._step.calls > before_calls:
                self._latched_verification = None

    def repeat(self, *args: Any, **kwargs: Any) -> Any:
        before_calls = self._step.calls
        try:
            return self._step.repeat(*args, **kwargs)
        finally:
            if self._step.calls > before_calls:
                self._latched_verification = None

    @contextmanager
    def retry_attempt(self, *args: Any, **kwargs: Any) -> Iterator[_ExecutorStepProxy]:
        # Always yield the proxy itself so executors can never obtain the raw Step.
        with self._step.retry_attempt(*args, **kwargs):
            yield self

    @contextmanager
    def external_call(self, *args: Any, **kwargs: Any) -> Iterator[Any]:
        # Step.external_call resets StepMachine.verification on entry; mirror that
        # reset on the proxy once the external call actually enters (never on preflight error).
        with self._step.external_call(*args, **kwargs) as scope:
            self._latched_verification = None
            yield scope

    def confirm_solved(self) -> None:
        self._step.confirm_solved()

    def mark_unresolved(self) -> None:
        self._step.mark_unresolved()

    def abandon(self) -> None:
        self._step.abandon()

    def mark_unknown(self) -> None:
        self._step.mark_unknown()

    def mark_confirmation_lost(self) -> None:
        self._step.mark_confirmation_lost()

    def mark_lifecycle_incomplete(self) -> None:
        self._step.mark_lifecycle_incomplete()

    def record_verification(self, verdict: VerificationVerdict | str) -> None:
        if not self._allow_verification:
            raise Refusal("executor_must_not_self_assess")
        parsed = parse_verification(verdict)
        prev = self._latched_verification
        if prev is VerificationVerdict.VERIFIED_WRONG and parsed is not VerificationVerdict.VERIFIED_WRONG:
            self._conflict = True
            raise Refusal("conflicting_verification")
        if (
            prev is VerificationVerdict.VERIFICATION_ERROR
            and parsed is VerificationVerdict.VERIFIED_CORRECT
        ):
            self._conflict = True
            raise Refusal("conflicting_verification")
        if prev is VerificationVerdict.VERIFIED_CORRECT and parsed is not VerificationVerdict.VERIFIED_CORRECT:
            self._conflict = True
        self._latched_verification = parsed
        self._step.record_verification(parsed)

    def verify_correct(self) -> None:
        self.record_verification(VerificationVerdict.VERIFIED_CORRECT)

    def verify_wrong(self) -> None:
        self.record_verification(VerificationVerdict.VERIFIED_WRONG)

    def mark_unverified(self) -> None:
        self.record_verification(VerificationVerdict.UNVERIFIED)

    def mark_verification_error(self) -> None:
        self.record_verification(VerificationVerdict.VERIFICATION_ERROR)


@dataclass(frozen=True)
class StepAssessment:
    """Post-step oracle verdict combining correctness, side effects, and optional tokens.

    In `LocalTrialController.run_paired`, `wall_duration_ms` MUST stay `None` because
    the controller measures full monotonic elapsed wall time through end of `verify`.
    """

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
    """One pre-frozen paired task with exact built-in immutable input and separate frozen oracle.

    Inputs (`payload`) and `oracle_reference` stay strictly in process memory, are
    recursively frozen to exact built-in immutable types at construction time, and
    are never written to disk.
    """

    profile: TaskProfile
    payload: Any = None
    oracle_reference: Any = None

    def __post_init__(self) -> None:
        require(type(self.profile) is TaskProfile, "invalid_config")
        object.__setattr__(self, "payload", freeze_value(self.payload))
        object.__setattr__(self, "oracle_reference", freeze_value(self.oracle_reference))

    @classmethod
    def from_immutable(
        cls,
        profile: TaskProfile,
        input_data: Any,
        *,
        oracle_reference: Any = None,
    ) -> PairedTask[Any]:
        """Create a pre-frozen paired task with deeply immutable built-in input and separate oracle."""
        return cls(
            profile=profile,
            payload=freeze_value(input_data),
            oracle_reference=freeze_value(oracle_reference),
        )

    @property
    def input_data(self) -> Any:
        return self.payload

    def make_isolated_pair(self) -> tuple[Any, Any]:
        """Return two freshly frozen built-in copies `(control_input, variant_input)`."""
        return freeze_value(self.payload), freeze_value(self.payload)


class LocalTrialController:
    """Ergonomic local controller wiring `TrialStore`, `BroxyActions`, and `step_compare`."""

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
        """Initialize an isolated private extended trial directory and return a ready controller."""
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
            extended=True,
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

    def _run_step_checked(
        self,
        arm_name: str,
        *,
        profile: TaskProfile,
        execute: Callable[[Any, Any], Any],
        verify: Callable[[Any], StepAssessment] | None = None,
        controller_owns_wall_duration: bool = False,
        protocol: LabelProtocol | str = LabelProtocol.ACTION,
        cwd: str | os.PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
        day: int | None = None,
    ) -> tuple[dict[str, Any], StepAssessment, bool, int | None]:
        require(type(profile) is TaskProfile, "invalid_config")
        if verify is not None:
            require(callable(verify) and verify is not execute, "invalid_config")
        arm_ledger = self.arm(arm_name)
        actions = self.actions(
            arm_name, protocol=protocol, cwd=cwd, env=env, timeout=timeout
        )
        lease = arm_ledger.begin_step(auto_finish=False, profile=profile, day=day)
        lease_proxy = _ExecutorLeaseProxy(lease)
        step_proxy: _ExecutorStepProxy | None = None
        with actions.step(observer=lease) as step:
            step_proxy = _ExecutorStepProxy(step, allow_verification=(verify is None))
            raw_result = execute(step_proxy, lease_proxy)
        if verify is not None:
            require(not isinstance(raw_result, StepAssessment), "executor_must_not_self_assess")
            snap = lease.step_snapshot
            require(
                snap is None or snap.verification is VerificationVerdict.UNVERIFIED,
                "executor_must_not_self_assess",
            )
            # Freeze and validate raw_result to exact built-in immutable values BEFORE
            # verify so custom __eq__ objects (e.g. unittest.mock.ANY) can never pass.
            frozen_result = freeze_value(raw_result, message="invalid_step_result")
            assessment = verify(frozen_result)
        else:
            assessment = raw_result
        require(isinstance(assessment, StepAssessment), "invalid_config")
        if controller_owns_wall_duration:
            require(assessment.wall_duration_ms is None, "controller_owns_wall_duration")
        state = lease.finish(assessment=assessment, day=day)
        had_conflict = lease.verification_conflict or (
            step_proxy is not None and step_proxy.verification_conflict
        )
        return state, assessment, had_conflict, lease.wall_duration_ns

    def run_step(
        self,
        arm_name: str,
        *,
        profile: TaskProfile,
        execute: Callable[[Any, Any], Any],
        verify: Callable[[Any], StepAssessment] | None = None,
        protocol: LabelProtocol | str = LabelProtocol.ACTION,
        cwd: str | os.PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
        day: int | None = None,
    ) -> tuple[dict[str, Any], StepAssessment]:
        """Execute one whole logical step with durable pre-call reservation and optional verifier.

        When `verify` is provided, `raw_result` is frozen to exact built-ins and `verify`
        receives ONLY `frozen_result` (no `StepLease`), while executors cannot self-verify.
        """
        state, assessment, _, _ = self._run_step_checked(
            arm_name,
            profile=profile,
            execute=execute,
            verify=verify,
            controller_owns_wall_duration=False,
            protocol=protocol,
            cwd=cwd,
            env=env,
            timeout=timeout,
            day=day,
        )
        return state, assessment

    def run_paired(
        self,
        tasks: Sequence[PairedTask[T]],
        *,
        control_execute: Callable[[T, Any, Any], Any],
        variant_execute: Callable[[T, Any, Any], Any],
        verify: Callable[[Any, Any], StepAssessment] | None = None,
        strict_protocol: bool = False,
        interleave: bool = True,
        protocol: LabelProtocol | str = LabelProtocol.ACTION,
        cwd: str | os.PathLike[str] | None = None,
        timeout: float | None = None,
        target_loss_class: str | None = None,
        day: int | None = None,
    ) -> dict[str, Any]:
        """Run pre-frozen immutable paired tasks with an independent verifier and owned timing.

        This is the ONLY method that can emit `evidence_level == "verified_paired_protocol"`,
        `full_observed_win`, `broxy_scoped_win`, or `tenfold == "proven"`:
        - Every task's input and oracle_reference are frozen to exact built-in immutable types.
        - Executors receive only `(arm_input, step_proxy, lease_proxy)` and cannot see
          `oracle_reference` or self-verify when `verify` is provided.
        - `verify(oracle_reference, raw_result) -> StepAssessment` receives NO `StepLease`.
        - Wall time is measured strictly by the controller through the end of `verify`
          (`StepAssessment.wall_duration_ms` must be `None`).
        - When `verify is None` and `strict_protocol=False`, returns an honest
          `unverified_protocol` / `inconclusive` report (`proven_scope == "none"`,
          `tenfold.any_proven == False`).
        """
        require(isinstance(tasks, Sequence) and len(tasks) > 0, "invalid_plan")
        require(callable(control_execute) and callable(variant_execute), "invalid_config")
        require(isinstance(strict_protocol, bool) and isinstance(interleave, bool), "invalid_config")
        if verify is None:
            require(not strict_protocol, "independent_verifier_required")
            independent_verifier = False
        else:
            require(
                callable(verify)
                and verify is not control_execute
                and verify is not variant_execute,
                "invalid_config",
            )
            independent_verifier = True

        for arm_name in ARMS:
            require(self.arm(arm_name).load()["steps"]["started"] == 0, "trial_arm_not_empty")

        frozen_tasks = tuple(tasks)
        for task in frozen_tasks:
            require(type(task) is PairedTask, "invalid_plan")
            require(type(object.__getattribute__(task, "profile")) is TaskProfile, "invalid_plan")
        planned_profiles = tuple(object.__getattribute__(task, "profile") for task in frozen_tasks)
        plan = TrialPlan.from_profiles(planned_profiles)

        control_profiles: list[TaskProfile] = []
        variant_profiles: list[TaskProfile] = []
        verifier_conflicts = 0
        wall_ns_sums: dict[str, int] = {"control": 0, "variant": 0}
        prev_totals: dict[str, dict[str, int]] = {
            arm_name: _step_channel_totals(self.arm(arm_name).load()) for arm_name in ARMS
        }
        per_pair_shift_sums: dict[str, int] = dict.fromkeys(_SHIFT_COMPANIONS, 0)

        for idx, task in enumerate(frozen_tasks):
            # Copy and freeze inputs/oracle directly inside the controller rather than
            # trusting any method on `task`.
            raw_payload = object.__getattribute__(task, "payload")
            raw_oracle = object.__getattribute__(task, "oracle_reference")
            task_profile: TaskProfile = object.__getattribute__(task, "profile")
            ctrl_in = freeze_value(raw_payload)
            var_in = freeze_value(raw_payload)
            oracle_ref = freeze_value(raw_oracle)

            order = (
                ("control", "variant")
                if (not interleave or idx % 2 == 0)
                else ("variant", "control")
            )
            pair_deltas: dict[str, dict[str, int]] = {}
            for arm_name in order:
                exec_fn = control_execute if arm_name == "control" else variant_execute
                arm_input = ctrl_in if arm_name == "control" else var_in
                if arm_name == "control":
                    control_profiles.append(task_profile)
                else:
                    variant_profiles.append(task_profile)
                state_after, _, conflict, wall_ns = self._run_step_checked(
                    arm_name,
                    profile=task_profile,
                    execute=lambda step, lease, fn=exec_fn, inp=arm_input: fn(inp, step, lease),
                    verify=(
                        None
                        if verify is None
                        else (lambda res, vfn=verify, oracle=oracle_ref: vfn(oracle, res))
                    ),
                    controller_owns_wall_duration=True,
                    protocol=protocol,
                    cwd=cwd,
                    timeout=timeout,
                    day=day,
                )
                if conflict:
                    verifier_conflicts += 1
                require(wall_ns is not None, "inconsistent_step_duration")
                assert wall_ns is not None
                wall_ns_sums[arm_name] += wall_ns
                after_totals = _step_channel_totals(state_after)
                pair_deltas[arm_name] = {
                    k: after_totals[k] - prev_totals[arm_name][k] for k in after_totals
                }
                prev_totals[arm_name] = after_totals

            c_delta = pair_deltas["control"]
            v_delta = pair_deltas["variant"]
            for loss_cls, companion_keys in _SHIFT_COMPANIONS.items():
                if loss_cls == "broxy_forced_recovery_rate":
                    # The numerator is steps. A recovery can move to several
                    # other buckets, but each paired step contributes at most once.
                    if (c_delta["forced_recovered_steps"] > v_delta["forced_recovered_steps"]
                            and any(v_delta[k] > c_delta[k] for k in companion_keys)):
                        per_pair_shift_sums[loss_cls] += 1
                    continue
                for key in companion_keys:
                    diff = v_delta[key] - c_delta[key]
                    if diff > 0:
                        per_pair_shift_sums[loss_cls] += diff

        session = _PairedSessionContext(
            plan=plan,
            planned_profiles=planned_profiles,
            control_profiles=tuple(control_profiles),
            variant_profiles=tuple(variant_profiles),
            inputs_isolated=True,
            independent_verifier=independent_verifier,
            verifier_conflicts=verifier_conflicts,
            interleaved=interleave,
            control_wall_ns_sum=wall_ns_sums["control"],
            variant_wall_ns_sum=wall_ns_sums["variant"],
            per_pair_shift_sums=per_pair_shift_sums,
        )
        effective_day = self._day_provider() if day is None else day
        meta = self._store.load_meta()
        reconciled = self._reconcile_arms(effective_day)
        return _build_trial_compare_report_internal(
            self._store.sample,
            meta,
            reconciled,
            day=effective_day,
            plan=plan,
            session=session,
            target_loss_class=target_loss_class,
        )

    def _reconcile_arms(self, effective_day: int) -> dict[str, Any]:
        reconciled: dict[str, Any] = {}
        for name in ARMS:
            arm_ledger = self._store.arm(name)
            state = arm_ledger.load()
            report = _pilot.efficiency(arm_ledger.root, self._env, effective_day)
            reconciled[name] = reconcile_arm(state, report, effective_day)
        return reconciled

    def compare_aggregate_only(
        self,
        *,
        expected_steps: int | None = None,
        plan: TrialPlan | None = None,
        target_loss_class: str | None = None,
        day: int | None = None,
    ) -> dict[str, Any]:
        """Compare arms using aggregate disk ledgers only (diagnostics; never proves wins/10x)."""
        return self.compare(
            expected_steps=expected_steps,
            plan=plan,
            target_loss_class=target_loss_class,
            day=day,
        )

    def compare(
        self,
        *,
        expected_steps: int | None = None,
        plan: TrialPlan | None = None,
        target_loss_class: str | None = None,
        day: int | None = None,
    ) -> dict[str, Any]:
        """Reconcile both arms with `efficiency1` for aggregate-only diagnostics (never proves wins/10x)."""
        effective_day = self._day_provider() if day is None else day
        meta = self._store.load_meta()
        reconciled = self._reconcile_arms(effective_day)
        return build_trial_compare_report(
            self._store.sample,
            meta,
            reconciled,
            day=effective_day,
            expected_steps=expected_steps,
            plan=plan,
            target_loss_class=target_loss_class,
        )
