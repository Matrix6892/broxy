"""Local controller interface for paired comparable whole-step Broxy trials.

Connects `agent_actions.BroxyActions`, `TrialStore` / `ArmLedger` / `StepLease`,
and `step_compare.compare_arms` so local adapters (including `fact_*` and
`recovery*` adapters) can run identical task sets on `control` and `variant`
without ever persisting task IDs, commands, handles, paths, or free text to disk.
"""

from __future__ import annotations

from dataclasses import dataclass, fields as dc_fields, is_dataclass
from enum import Enum
import os
from pathlib import Path, PosixPath, PurePath, PurePosixPath, PureWindowsPath, WindowsPath
import sys
import time
from types import MappingProxyType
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
        PairedProtocolProof,
        Refusal,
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
        PairedProtocolProof,
        Refusal,
        TaskProfile,
        TrialPlan,
        number,
        require,
    )


T = TypeVar("T")
R = TypeVar("R")

_EXACT_ATOMIC_TYPES = (
    type(None),
    bool,
    int,
    float,
    complex,
    str,
    bytes,
    PurePath,
    PurePosixPath,
    PureWindowsPath,
    Path,
    PosixPath,
    WindowsPath,
)


def _is_atomic_immutable(value: Any) -> bool:
    if type(value) in _EXACT_ATOMIC_TYPES:
        return True
    if isinstance(value, Enum):
        return all(k.startswith("_") for k in getattr(value, "__dict__", ()))
    return False


def _is_strictly_immutable(value: Any, _seen: set[int] | None = None) -> bool:
    """Return True iff `value` cannot be mutated anywhere in its object graph without copying."""
    if _is_atomic_immutable(value):
        return True
    if type(value) in (tuple, frozenset) or (
        isinstance(value, tuple)
        and hasattr(value, "_fields")
        and not hasattr(value, "__dict__")
    ):
        seen = set() if _seen is None else _seen
        oid = id(value)
        if oid in seen:
            return False
        seen.add(oid)
        try:
            return all(_is_strictly_immutable(item, seen) for item in value)
        finally:
            seen.remove(oid)
    if is_dataclass(value) and not isinstance(value, type):
        params = getattr(value, "__dataclass_params__", None)
        if not getattr(params, "frozen", False):
            return False
        seen = set() if _seen is None else _seen
        oid = id(value)
        if oid in seen:
            return False
        seen.add(oid)
        try:
            field_names = {f.name for f in dc_fields(value)}
            if hasattr(value, "__dict__") and set(vars(value).keys()) != field_names:
                return False
            return all(
                _is_strictly_immutable(getattr(value, f.name), seen) for f in dc_fields(value)
            )
        finally:
            seen.remove(oid)
    return False


def freeze_value(value: Any, *, _active: set[int] | None = None) -> Any:
    """Deep-freeze task inputs and oracle references so neither arm can mutate or share state.

    Converts `dict`/`MappingProxyType` into fresh private `MappingProxyType` copies,
    `list` into `tuple`, `set` into `frozenset`, and `bytearray`/`memoryview` into
    `bytes`. Frozen dataclasses whose fields are strictly immutable (or reconstructible
    from fresh frozen `MappingProxyType`s) are accepted; arbitrary mutable objects,
    mutable subclasses, and cycles are refused fail-closed.
    """
    if _is_atomic_immutable(value):
        return value
    if type(value) in (bytearray, memoryview):
        return bytes(value)

    active = set() if _active is None else _active
    oid = id(value)
    require(oid not in active, "cyclic_task_input")
    active.add(oid)
    try:
        if type(value) is tuple:
            return tuple(freeze_value(item, _active=active) for item in value)
        if (
            isinstance(value, tuple)
            and hasattr(value, "_fields")
            and not hasattr(value, "__dict__")
            and callable(getattr(type(value), "_make", None))
        ):
            frozen_items = tuple(freeze_value(item, _active=active) for item in value)
            return type(value)._make(frozen_items)
        if type(value) is list:
            return tuple(freeze_value(item, _active=active) for item in value)
        if type(value) in (set, frozenset):
            return frozenset(freeze_value(item, _active=active) for item in value)
        if type(value) in (dict, MappingProxyType):
            copied: dict[Any, Any] = {}
            for k, v in value.items():
                fk = freeze_value(k, _active=active)
                try:
                    hash(fk)
                except TypeError as exc:
                    raise Refusal("mutable_task_input") from exc
                copied[fk] = freeze_value(v, _active=active)
            return MappingProxyType(copied)
        if is_dataclass(value) and not isinstance(value, type):
            params = getattr(value, "__dataclass_params__", None)
            require(bool(getattr(params, "frozen", False)), "mutable_task_input")
            fields = dc_fields(value)
            field_names = {f.name for f in fields}
            if hasattr(value, "__dict__"):
                require(set(vars(value).keys()) == field_names, "mutable_task_input")
            if all(_is_strictly_immutable(getattr(value, f.name)) for f in fields):
                return value
            # Only allow frozen dataclasses containing MappingProxyType if every field is
            # strictly immutable or MappingProxyType and all fields can be cleanly rebuilt
            # with fresh private backing dicts; reject mutable dict/list/set fields.
            rebuilt_kwargs: dict[str, Any] = {}
            for f in fields:
                fval = getattr(value, f.name)
                if _is_strictly_immutable(fval):
                    rebuilt_kwargs[f.name] = fval
                elif type(fval) is MappingProxyType:
                    require(f.init, "mutable_task_input")
                    rebuilt_kwargs[f.name] = freeze_value(fval, _active=active)
                else:
                    raise Refusal("mutable_task_input")
            if not all(f.init for f in fields):
                raise Refusal("mutable_task_input")
            try:
                return type(value)(**rebuilt_kwargs)
            except Exception as exc:
                raise Refusal("mutable_task_input") from exc
        raise Refusal("mutable_task_input")
    finally:
        active.remove(oid)


def _collect_trackable_ids(value: Any, *, visited: set[int], trackable: set[int]) -> None:
    if _is_atomic_immutable(value):
        return
    oid = id(value)
    if oid in visited:
        return
    visited.add(oid)
    if not _is_strictly_immutable(value):
        trackable.add(oid)
    if isinstance(value, (dict, MappingProxyType)):
        for k, v in value.items():
            _collect_trackable_ids(k, visited=visited, trackable=trackable)
            _collect_trackable_ids(v, visited=visited, trackable=trackable)
        return
    if isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            _collect_trackable_ids(item, visited=visited, trackable=trackable)
        return
    if hasattr(value, "__dict__"):
        for attr_val in vars(value).values():
            _collect_trackable_ids(attr_val, visited=visited, trackable=trackable)
    for cls in type(value).__mro__:
        slots = getattr(cls, "__slots__", ())
        if isinstance(slots, str):
            slots = (slots,)
        for slot in slots:
            if slot in ("__dict__", "__weakref__"):
                continue
            if hasattr(value, slot):
                _collect_trackable_ids(getattr(value, slot), visited=visited, trackable=trackable)


def assert_disjoint_mutables(left: Any, right: Any) -> None:
    """Refuse if `left` and `right` share any mutable or proxy container anywhere in their graphs."""
    left_ids: set[int] = set()
    right_ids: set[int] = set()
    _collect_trackable_ids(left, visited=set(), trackable=left_ids)
    _collect_trackable_ids(right, visited=set(), trackable=right_ids)
    require(left_ids.isdisjoint(right_ids), "shared_mutable_input")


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
    """One paired synthetic/local task with isolated arm inputs and separate frozen oracle.

    Inputs (`payload` or `input_factory`) and `oracle_reference` stay strictly in
    process memory and are never written to disk. Use `PairedTask.from_immutable(...)`
    for pre-frozen immutable pairs or `PairedTask.from_factory(...)` when each arm
    needs its own fresh disjoint working object.
    """

    profile: TaskProfile
    payload: Any = None
    oracle_reference: Any = None
    input_factory: Callable[[], T] | None = None

    def __post_init__(self) -> None:
        require(isinstance(self.profile, TaskProfile), "invalid_config")
        if self.input_factory is not None:
            require(callable(self.input_factory), "invalid_config")
            require(self.payload is None, "invalid_config")
        else:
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
        """Create a pre-frozen paired task with deeply immutable arm input and separate oracle."""
        return cls(
            profile=profile,
            payload=freeze_value(input_data),
            oracle_reference=freeze_value(oracle_reference),
        )

    @classmethod
    def from_factory(
        cls,
        profile: TaskProfile,
        input_factory: Callable[[], T],
        *,
        oracle_reference: Any = None,
    ) -> PairedTask[T]:
        """Create a paired task that constructs two equal, disjoint arm inputs at pair start."""
        require(callable(input_factory), "invalid_config")
        return cls(
            profile=profile,
            payload=None,
            oracle_reference=freeze_value(oracle_reference),
            input_factory=input_factory,
        )

    @property
    def input_data(self) -> Any:
        require(self.input_factory is None, "invalid_config")
        return self.payload

    @property
    def is_immutable_input(self) -> bool:
        return self.input_factory is None

    def make_isolated_pair(self) -> tuple[Any, Any]:
        """Return isolated `(control_input, variant_input)` guaranteed disjoint from each other and oracle."""
        if self.input_factory is None:
            return self.payload, self.payload
        ctrl_in = self.input_factory()
        var_in = self.input_factory()
        require(ctrl_in == var_in, "non_identical_factory_inputs")
        assert_disjoint_mutables(ctrl_in, var_in)
        assert_disjoint_mutables(ctrl_in, self.oracle_reference)
        assert_disjoint_mutables(var_in, self.oracle_reference)
        return ctrl_in, var_in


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

    def _run_step_checked(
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
    ) -> tuple[dict[str, Any], StepAssessment, bool]:
        require(isinstance(profile, TaskProfile), "invalid_config")
        if verify is not None:
            require(callable(verify) and verify is not execute, "invalid_config")
        arm_ledger = self.arm(arm_name)
        actions = self.actions(
            arm_name, protocol=protocol, cwd=cwd, env=env, timeout=timeout
        )
        lease = arm_ledger.begin_step(auto_finish=False, profile=profile, day=day)
        with actions.step(observer=lease) as step:
            raw_result = execute(step, lease)
        if verify is not None:
            require(not isinstance(raw_result, StepAssessment), "executor_must_not_self_assess")
            assessment = verify(raw_result, lease)
        else:
            assessment = raw_result
        require(isinstance(assessment, StepAssessment), "invalid_config")
        state = lease.finish(assessment=assessment, day=day)
        return state, assessment, lease.verification_conflict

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
        state, assessment, _ = self._run_step_checked(
            arm_name,
            profile=profile,
            execute=execute,
            verify=verify,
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
        control_execute: Callable[[T, Step, StepLease], Any],
        variant_execute: Callable[[T, Step, StepLease], Any],
        verify: Callable[[Any, Any, StepLease], StepAssessment] | None = None,
        strict_protocol: bool = False,
        interleave: bool = True,
        protocol: LabelProtocol | str = LabelProtocol.ACTION,
        cwd: str | os.PathLike[str] | None = None,
        timeout: float | None = None,
        target_loss_class: str | None = None,
        day: int | None = None,
    ) -> dict[str, Any]:
        """Run pre-frozen paired tasks with isolated arm inputs and an independent oracle.

        When `verify` is provided (independent callable distinct from both executors),
        each arm receives only its own isolated input (`ctrl_in` / `var_in`) while
        `verify(task.oracle_reference, raw_result, lease)` evaluates against a separate
        deeply frozen oracle reference, yielding `evidence_level == "verified_paired_protocol"`.
        When `verify is None` and `strict_protocol=False`, the run still enforces input
        isolation and records all diagnostics, but explicitly returns an unverified
        protocol status (`evidence_level == "unverified_protocol"`, `proven_scope == "none"`,
        `tenfold.any_proven == False`). Pass `strict_protocol=True` to refuse `verify=None`.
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
            require(isinstance(task, PairedTask), "invalid_plan")
        planned_profiles = tuple(task.profile for task in frozen_tasks)
        plan = TrialPlan.from_profiles(planned_profiles)

        control_profiles: list[TaskProfile] = []
        variant_profiles: list[TaskProfile] = []
        verifier_conflicts = 0

        for idx, task in enumerate(frozen_tasks):
            ctrl_in, var_in = task.make_isolated_pair()
            order = (
                ("control", "variant")
                if (not interleave or idx % 2 == 0)
                else ("variant", "control")
            )
            for arm_name in order:
                exec_fn = control_execute if arm_name == "control" else variant_execute
                arm_input = ctrl_in if arm_name == "control" else var_in
                if arm_name == "control":
                    control_profiles.append(task.profile)
                else:
                    variant_profiles.append(task.profile)
                _, _, conflict = self._run_step_checked(
                    arm_name,
                    profile=task.profile,
                    execute=lambda step, lease, fn=exec_fn, inp=arm_input: fn(inp, step, lease),
                    verify=(
                        None
                        if verify is None
                        else (
                            lambda res, lease, vfn=verify, oracle=task.oracle_reference: vfn(
                                oracle, res, lease
                            )
                        )
                    ),
                    protocol=protocol,
                    cwd=cwd,
                    timeout=timeout,
                    day=day,
                )
                if conflict:
                    verifier_conflicts += 1

        proof = PairedProtocolProof(
            plan=plan,
            planned_profiles=planned_profiles,
            control_profiles=tuple(control_profiles),
            variant_profiles=tuple(variant_profiles),
            inputs_isolated=True,
            independent_verifier=independent_verifier,
            verifier_conflicts=verifier_conflicts,
            interleaved=interleave,
        )
        return self.compare(
            plan=plan,
            protocol_proof=proof,
            target_loss_class=target_loss_class,
            day=day,
        )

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
            protocol_proof=None,
            target_loss_class=target_loss_class,
            day=day,
        )

    def compare(
        self,
        *,
        expected_steps: int | None = None,
        plan: TrialPlan | None = None,
        protocol_proof: PairedProtocolProof | None = None,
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
            protocol_proof=protocol_proof,
            target_loss_class=target_loss_class,
        )
