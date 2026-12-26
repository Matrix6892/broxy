"""Pure Sans-I/O schema, constants, and cross-table invariants for whole-step trials.

Stores only closed categories, integer counts, byte sums, elapsed millisecond
totals, coarse duration histogram buckets, and whole UTC day numbers.
Never stores IDs, commands, arguments, paths, handles, text, or exact timestamps.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import os
from types import MappingProxyType
from typing import Any

if __package__:
    from . import pilot as _pilot
else:
    import pilot as _pilot  # type: ignore[no-redef]


TRIAL_VERSION = 1
TRIAL_EXTENDED_VERSION = 2
TRIAL_SUPPORTED_VERSIONS = (TRIAL_VERSION, TRIAL_EXTENDED_VERSION)
TRIAL_FILE = "trial-v1.json"
ARM_FILE = "pilot-steps-v1.json"
MAX_LEDGER_BYTES = 32 * 1024

ARMS = ("control", "variant")
SAMPLES = ("lab", "live")
GROUPS = _pilot.GROUPS
OUTCOMES = _pilot.OUTCOMES
STEPS = _pilot.STEPS
PURPOSE = _pilot.PURPOSE
REASON = _pilot.REASON
SWITCH = _pilot.SWITCH
FORCED = _pilot.FORCED
FORCED_REWORK = _pilot.FORCED_REWORK
PLANNED_REWORK = _pilot.PLANNED_REWORK
TASK_FIX_REWORK = _pilot.TASK_FIX_REWORK
UNKNOWN_REWORK = _pilot.UNKNOWN_REWORK
UNKNOWN_DRILL_REASON = _pilot.UNKNOWN_DRILL_REASON
OTHER_DRILL_REASON = _pilot.OTHER_DRILL_REASON

VERIFICATIONS = (
    "verified_correct",
    "verified_wrong",
    "unverified",
    "verification_error",
)

RECOVERED_CAUSES = (
    "broxy_forced",
    "task_fix",
    "mixed",
    "unknown_cause",
)

STEP_ACKS = (
    "confirmed",
    "failed",
    "lost",
    "skipped_disabled",
    "skipped_scope",
    "skipped_empty",
    "not_sent",
)

SENT_ACKS = frozenset(("confirmed", "failed", "lost"))
UNSENT_ACKS = frozenset(("skipped_disabled", "skipped_scope", "skipped_empty", "not_sent"))

BYPASS_MODES = ("unobserved", "controller_observed")
SIDE_EFFECT_MODES = ("unobserved", "controller_observed")
SIDE_EFFECT_STATES = ("clean", "repeated", "unknown", "not_observed")
TOKEN_MODES = ("unmeasured", "api_usage", "pinned_tokenizer")

STEP_DIFFICULTIES = ("easy", "standard", "hard", "unspecified")
TASK_KINDS = (
    "inspect",
    "diagnose",
    "recover",
    "modify",
    "verify_only",
    "mixed",
    "unspecified",
)

WORK_UNIT_BUCKETS = (
    "0",
    "1",
    "2_3",
    "4_7",
    "8_15",
    "16_31",
    "32_63",
    "64_255",
    "ge_256",
    "unmeasured",
)

WORK_UNIT_BUCKET_EDGES: dict[str, tuple[int, int | None]] = {
    "0": (0, 0),
    "1": (1, 1),
    "2_3": (2, 3),
    "4_7": (4, 7),
    "8_15": (8, 15),
    "16_31": (16, 31),
    "32_63": (32, 63),
    "64_255": (64, 255),
    "ge_256": (256, None),
    "unmeasured": (0, None),
}

BYTE_SCOPE_BUCKETS = (
    "0",
    "1_1k",
    "1k_16k",
    "16k_64k",
    "64k_256k",
    "256k_1m",
    "ge_1m",
    "unmeasured",
)

BYTE_SCOPE_BUCKET_EDGES: dict[str, tuple[int, int | None]] = {
    "0": (0, 0),
    "1_1k": (1, 1024),
    "1k_16k": (1025, 16384),
    "16k_64k": (16385, 65536),
    "64k_256k": (65537, 262144),
    "256k_1m": (262145, 1048576),
    "ge_1m": (1048577, None),
    "unmeasured": (0, None),
}

LOSS_CLASSES = (
    "forced_rework_calls_per_step",
    "forced_drill_calls_per_step",
    "broxy_forced_recovery_rate",
    "repeated_side_effect_rate",
    "rework_output_bytes_per_step",
    "log_read_output_bytes_per_step",
    "total_output_bytes_per_verified_correct_step",
    "wall_ms_per_verified_correct_step",
    "verified_wrong_rate",
    "false_pass_rate",
    "unfinished_or_dropped_rate",
)

DURATION_BUCKETS = (
    "lt_100ms",
    "100ms_1s",
    "1s_5s",
    "5s_30s",
    "30s_120s",
    "ge_120s",
    "unmeasured",
)

DURATION_BUCKET_EDGES_MS: dict[str, tuple[int, int | None]] = {
    "lt_100ms": (0, 100),
    "100ms_1s": (100, 1000),
    "1s_5s": (1000, 5000),
    "5s_30s": (5000, 30000),
    "30s_120s": (30000, 120000),
    "ge_120s": (120000, None),
    "unmeasured": (0, None),
}

LEGACY_TRIAL_META_KEYS = frozenset((
    "version",
    "sample",
    "start_day",
    "last_day",
    "arms",
    "bypass_observability",
    "token_truth",
))

TRIAL_META_KEYS = LEGACY_TRIAL_META_KEYS | frozenset((
    "side_effect_observability",
))

LEGACY_ARM_TOP_KEYS = frozenset((
    "version",
    "sample",
    "arm",
    "start",
    "last",
    "bypass_observability",
    "token_truth",
    "steps",
    "outcomes",
    "ack",
    "outcome_by_ack",
    "verification",
    "outcome_by_verification",
    "zero_read_by_verification",
    "zero_broxy_call_by_verification",
    "recovered_causes",
    "recovered_causes_by_verification",
    "groups",
    "other_broxy",
    "purpose",
    "reason",
    "mode_switch",
    "log_purpose",
    "log_reason",
    "log_mode_switch",
    "log_drill",
    "retry_reason",
    "drill_reason",
    "log_retry_reason",
    "log_drill_reason",
    "external_calls",
    "timing",
    "tokens",
    "active_step",
))

ARM_TOP_KEYS = LEGACY_ARM_TOP_KEYS | frozenset((
    "side_effect_observability",
    "side_effects",
    "workload",
    "strata",
))

ALL_CALL_GROUPS = (*GROUPS, "other")
ALL_CALL_CHANNELS = (*ALL_CALL_GROUPS, "external")
IN_FLIGHT_SLOT_KEYS = frozenset(("group", "purpose", "prior_ms"))
ACTIVE_STEP_OWNERS = ("manual", "controller")

LEGACY_ACTIVE_STEP_KEYS = frozenset((
    "step_seq",
    "owner",
    "accounting_complete",
    "call_seq",
    "in_flight_slots",
    "peak_in_flight_calls",
    "broxy_calls",
    "collected_calls",
    "eff_calls",
    "log_reads",
    "raw_calls",
    "raw_switch_calls",
    "other_broxy_calls",
    "in_flight_calls",
    "in_flight_by_group",
    "broxy_output_bytes",
    "broxy_unmeasured_output_calls",
    "broxy_duration_ms",
    "broxy_duration_missing_calls",
    "external_calls",
    "external_in_flight",
    "external_output_bytes",
    "external_unmeasured_output_calls",
    "external_duration_ms",
    "external_duration_missing_calls",
    "max_call_duration_ms",
    "min_wall_duration_ms",
))

ACTIVE_STEP_KEYS = LEGACY_ACTIVE_STEP_KEYS | frozenset((
    "difficulty",
    "work_units",
    "input_scope_bytes",
    "task_kind",
    "repeated_effects",
    "forced_rework_calls",
    "incomplete_delivery_calls",
))

SIDE_EFFECT_KEYS = frozenset((
    "clean",
    "repeated",
    "unknown",
    "not_observed",
    "repeat_events",
    "repeated_on_verified_correct",
    "expired_repeated",
    "expired_repeat_events",
))

WORKLOAD_KEYS = frozenset((
    "work_units_measured",
    "work_units_missing",
    "work_units_sum",
    "work_units_sq_sum",
    "work_units_min",
    "work_units_max",
    "work_units_buckets",
    "input_bytes_measured",
    "input_bytes_missing",
    "input_bytes_sum",
    "input_bytes_min",
    "input_bytes_max",
    "input_bytes_buckets",
    "task_kinds",
    "by_difficulty",
))

WORKLOAD_TIER_KEYS = frozenset((
    "work_units_measured",
    "work_units_missing",
    "work_units_sum",
    "input_bytes_measured",
    "input_bytes_missing",
    "input_bytes_sum",
))

STRATUM_KEYS = frozenset((
    "started",
    "finished",
    "in_flight",
    "expired",
    "verified_correct",
    "verified_wrong",
    "unverified",
    "verification_error",
    "false_pass",
    "unfinished_outcomes",
    "broxy_forced_recovered",
    "recovered_unknown_cause",
    "zero_read",
    "zero_broxy_call",
    "raw_fallback",
    "repeated_effect_steps",
    "side_effect_unknown_steps",
    "output_bytes_sum",
    "output_unmeasured_steps",
    "calls_sum",
    "wall_ms_sum",
    "wall_missing",
    "forced_rework_calls",
))

EXPECTED_SNAPSHOT_KEYS = frozenset((
    "broxy_calls",
    "collected_calls",
    "eff_calls",
    "log_reads",
    "raw_calls",
    "raw_switch_calls",
    "other_broxy_calls",
    "external_calls",
    "observed_output_bytes",
    "unmeasured_output_calls",
    "broxy_duration_ms",
    "broxy_duration_missing_calls",
    "max_call_duration_ms",
))

STEP_COUNTER_KEYS = frozenset((
    "started",
    "finished",
    "in_flight",
    "expired",
    "zero_broxy_call",
    "zero_read",
    "with_raw_fallback",
    "with_external_calls",
))

GROUP_ROW_KEYS = frozenset((
    "calls",
    "complete",
    "partial",
    "failed",
    "unknown",
    "in_flight",
    "uncollected_calls",
    "observed_output_bytes",
    "unmeasured_output_calls",
    "broxy_duration_ms_sum",
    "duration_measured_calls",
    "duration_missing_calls",
))

OTHER_BROXY_KEYS = GROUP_ROW_KEYS - frozenset(("uncollected_calls",))

EXTERNAL_CALL_KEYS = frozenset((
    "calls",
    "observed_output_bytes",
    "unmeasured_output_calls",
    "duration_ms_sum",
    "duration_measured_calls",
    "duration_missing_calls",
))

TIMING_KEYS = frozenset((
    "step_wall_ms_sum",
    "step_measured",
    "step_missing",
    "verified_correct_wall_ms_sum",
    "verified_correct_measured",
    "verified_correct_missing",
    "step_buckets",
    "verified_correct_buckets",
))

TOKEN_KEYS = frozenset((
    "measured_steps",
    "missing_steps",
    "prompt_uncached_tokens",
    "cached_input_tokens",
    "output_tokens",
))

Refusal = _pilot.Refusal
Busy = _pilot.Busy
require = _pilot.require
number = _pilot.number


def duration_bucket(duration_ms: int | None) -> str:
    """Map an elapsed millisecond duration into a closed coarse histogram bucket."""
    if duration_ms is None:
        return "unmeasured"
    number(duration_ms)
    if duration_ms < 100:
        return "lt_100ms"
    if duration_ms < 1000:
        return "100ms_1s"
    if duration_ms < 5000:
        return "1s_5s"
    if duration_ms < 30000:
        return "5s_30s"
    if duration_ms < 120000:
        return "30s_120s"
    return "ge_120s"


def work_unit_bucket(units: int | None) -> str:
    """Map exogenous task work units (e.g. checked file count) into a dyadic closed bucket."""
    if units is None:
        return "unmeasured"
    number(units)
    if units == 0:
        return "0"
    if units == 1:
        return "1"
    if units <= 3:
        return "2_3"
    if units <= 7:
        return "4_7"
    if units <= 15:
        return "8_15"
    if units <= 31:
        return "16_31"
    if units <= 63:
        return "32_63"
    if units <= 255:
        return "64_255"
    return "ge_256"


def byte_scope_bucket(size_bytes: int | None) -> str:
    """Map exogenous task input-corpus byte size into a closed coarse bucket."""
    if size_bytes is None:
        return "unmeasured"
    number(size_bytes)
    if size_bytes == 0:
        return "0"
    if size_bytes <= 1024:
        return "1_1k"
    if size_bytes <= 16384:
        return "1k_16k"
    if size_bytes <= 65536:
        return "16k_64k"
    if size_bytes <= 262144:
        return "64k_256k"
    if size_bytes <= 1048576:
        return "256k_1m"
    return "ge_1m"


@dataclass(frozen=True)
class TaskProfile:
    """Privacy-safe exogenous workload descriptor declared strictly BEFORE the first call."""

    difficulty: str = "standard"
    work_units: int | None = None
    input_scope_bytes: int | None = None
    task_kind: str = "unspecified"

    def __post_init__(self) -> None:
        require(isinstance(self.difficulty, str) and self.difficulty in STEP_DIFFICULTIES, "invalid_difficulty")
        require(isinstance(self.task_kind, str) and self.task_kind in TASK_KINDS, "invalid_task_kind")
        if self.work_units is not None:
            wu = number(self.work_units)
            require(wu * wu < 2**64, "invalid_number")
        if self.input_scope_bytes is not None:
            number(self.input_scope_bytes)


def _freeze_closed_counts(
    raw: Mapping[str, int] | None,
    allowed: tuple[str, ...],
    *,
    expected_total: int | None = None,
    message: str = "invalid_plan",
) -> Mapping[str, int] | None:
    if raw is None:
        return None
    require(isinstance(raw, Mapping), message)
    allowed_set = set(allowed)
    require(set(raw.keys()) <= allowed_set, message)
    normalized = {k: number(raw.get(k, 0)) for k in allowed}
    if expected_total is not None:
        require(sum(normalized.values()) == expected_total, message)
    return MappingProxyType(normalized)


@dataclass(frozen=True)
class TrialPlan:
    """Independent planned-workload contract computed before running either arm.

    Never stores task IDs, paths, commands, or free text. Used by `compare_arms`
    to verify that both Control and Variant executed the planned step count,
    difficulty strata (including hard steps), task kinds, and workload shape.
    """

    expected_steps: int
    expected_by_difficulty: Mapping[str, int] | None = None
    expected_hard_steps: int | None = None
    expected_task_kinds: Mapping[str, int] | None = None
    expected_work_units_sum: int | None = None
    expected_work_units_sq_sum: int | None = None
    expected_work_units_min: int | None = None
    expected_work_units_max: int | None = None
    expected_work_units_buckets: Mapping[str, int] | None = None
    expected_work_units_by_difficulty: Mapping[str, int] | None = None
    expected_input_bytes_sum: int | None = None
    expected_input_bytes_min: int | None = None
    expected_input_bytes_max: int | None = None
    expected_input_bytes_buckets: Mapping[str, int] | None = None
    expected_input_bytes_by_difficulty: Mapping[str, int] | None = None

    def __post_init__(self) -> None:
        require(number(self.expected_steps) > 0, "invalid_expected_steps")
        by_diff = _freeze_closed_counts(
            self.expected_by_difficulty,
            STEP_DIFFICULTIES,
            expected_total=self.expected_steps,
            message="invalid_plan",
        )
        object.__setattr__(self, "expected_by_difficulty", by_diff)
        if self.expected_hard_steps is not None:
            hard = number(self.expected_hard_steps)
            require(hard <= self.expected_steps, "invalid_plan")
            if by_diff is not None:
                require(by_diff["hard"] == hard, "invalid_plan")
        kinds = _freeze_closed_counts(
            self.expected_task_kinds,
            TASK_KINDS,
            expected_total=self.expected_steps,
            message="invalid_plan",
        )
        object.__setattr__(self, "expected_task_kinds", kinds)
        for field_name in (
            "expected_work_units_sum",
            "expected_work_units_sq_sum",
            "expected_work_units_min",
            "expected_work_units_max",
            "expected_input_bytes_sum",
            "expected_input_bytes_min",
            "expected_input_bytes_max",
        ):
            val = getattr(self, field_name)
            if val is not None:
                number(val)
        if (
            self.expected_work_units_min is not None
            and self.expected_work_units_max is not None
        ):
            require(self.expected_work_units_min <= self.expected_work_units_max, "invalid_plan")
        if (
            self.expected_input_bytes_min is not None
            and self.expected_input_bytes_max is not None
        ):
            require(self.expected_input_bytes_min <= self.expected_input_bytes_max, "invalid_plan")
        wu_buckets = _freeze_closed_counts(
            self.expected_work_units_buckets,
            WORK_UNIT_BUCKETS,
            expected_total=self.expected_steps,
            message="invalid_plan",
        )
        object.__setattr__(self, "expected_work_units_buckets", wu_buckets)
        wu_by_diff = _freeze_closed_counts(
            self.expected_work_units_by_difficulty,
            STEP_DIFFICULTIES,
            expected_total=self.expected_work_units_sum,
            message="invalid_plan",
        )
        object.__setattr__(self, "expected_work_units_by_difficulty", wu_by_diff)
        ib_buckets = _freeze_closed_counts(
            self.expected_input_bytes_buckets,
            BYTE_SCOPE_BUCKETS,
            expected_total=self.expected_steps,
            message="invalid_plan",
        )
        object.__setattr__(self, "expected_input_bytes_buckets", ib_buckets)
        ib_by_diff = _freeze_closed_counts(
            self.expected_input_bytes_by_difficulty,
            STEP_DIFFICULTIES,
            expected_total=self.expected_input_bytes_sum,
            message="invalid_plan",
        )
        object.__setattr__(self, "expected_input_bytes_by_difficulty", ib_by_diff)

    @classmethod
    def from_profiles(cls, profiles: Sequence[TaskProfile]) -> TrialPlan:
        """Build an exact independent TrialPlan from the frozen sequence of task profiles."""
        require(isinstance(profiles, Sequence) and len(profiles) > 0, "invalid_plan")
        items = list(profiles)
        for item in items:
            require(isinstance(item, TaskProfile), "invalid_plan")
        by_diff = dict.fromkeys(STEP_DIFFICULTIES, 0)
        kinds = dict.fromkeys(TASK_KINDS, 0)
        for item in items:
            by_diff[item.difficulty] += 1
            kinds[item.task_kind] += 1

        wu_present = [item.work_units for item in items if item.work_units is not None]
        require(len(wu_present) in (0, len(items)), "incomplete_workload_plan")
        wu_sum: int | None = None
        wu_sq_sum: int | None = None
        wu_min: int | None = None
        wu_max: int | None = None
        wu_buckets: dict[str, int] | None = None
        wu_by_diff: dict[str, int] | None = None
        if wu_present:
            wu_sum = sum(wu_present)
            wu_sq_sum = sum(u * u for u in wu_present)
            require(wu_sum < 2**64 and wu_sq_sum < 2**64, "invalid_number")
            wu_min = min(wu_present)
            wu_max = max(wu_present)
            wu_buckets = dict.fromkeys(WORK_UNIT_BUCKETS, 0)
            wu_by_diff = dict.fromkeys(STEP_DIFFICULTIES, 0)
            for item in items:
                assert item.work_units is not None
                wu_buckets[work_unit_bucket(item.work_units)] += 1
                wu_by_diff[item.difficulty] += item.work_units

        ib_present = [item.input_scope_bytes for item in items if item.input_scope_bytes is not None]
        require(len(ib_present) in (0, len(items)), "incomplete_workload_plan")
        ib_sum: int | None = None
        ib_min: int | None = None
        ib_max: int | None = None
        ib_buckets: dict[str, int] | None = None
        ib_by_diff: dict[str, int] | None = None
        if ib_present:
            ib_sum = sum(ib_present)
            require(ib_sum < 2**64, "invalid_number")
            ib_min = min(ib_present)
            ib_max = max(ib_present)
            ib_buckets = dict.fromkeys(BYTE_SCOPE_BUCKETS, 0)
            ib_by_diff = dict.fromkeys(STEP_DIFFICULTIES, 0)
            for item in items:
                assert item.input_scope_bytes is not None
                ib_buckets[byte_scope_bucket(item.input_scope_bytes)] += 1
                ib_by_diff[item.difficulty] += item.input_scope_bytes

        return cls(
            expected_steps=len(items),
            expected_by_difficulty=by_diff,
            expected_hard_steps=by_diff["hard"],
            expected_task_kinds=kinds,
            expected_work_units_sum=wu_sum,
            expected_work_units_sq_sum=wu_sq_sum,
            expected_work_units_min=wu_min,
            expected_work_units_max=wu_max,
            expected_work_units_buckets=wu_buckets,
            expected_work_units_by_difficulty=wu_by_diff,
            expected_input_bytes_sum=ib_sum,
            expected_input_bytes_min=ib_min,
            expected_input_bytes_max=ib_max,
            expected_input_bytes_buckets=ib_buckets,
            expected_input_bytes_by_difficulty=ib_by_diff,
        )


def is_legacy_trial_meta(meta: Mapping[str, Any]) -> bool:
    return (
        type(meta) is dict
        and meta.get("version") == TRIAL_VERSION
        and meta.keys() == LEGACY_TRIAL_META_KEYS
    )


def is_legacy_arm_state(state: Mapping[str, Any]) -> bool:
    return (
        type(state) is dict
        and state.get("version") == TRIAL_VERSION
        and state.keys() == LEGACY_ARM_TOP_KEYS
    )


def fresh_trial_meta(
    sample: str,
    day: int,
    *,
    bypass_observability: str = "unobserved",
    token_truth: str = "unmeasured",
    side_effect_observability: str = "unobserved",
    extended: bool | None = None,
) -> dict[str, Any]:
    require(sample in SAMPLES, "wrong_sample")
    require(bypass_observability in BYPASS_MODES, "invalid_config")
    require(token_truth in TOKEN_MODES, "invalid_config")
    require(side_effect_observability in SIDE_EFFECT_MODES, "invalid_config")
    if extended is not None:
        require(isinstance(extended, bool), "invalid_config")
    number(day)
    use_extended = (
        (side_effect_observability != "unobserved") if extended is None else extended
    )
    if not use_extended:
        require(side_effect_observability == "unobserved", "invalid_config")
        return {
            "version": TRIAL_VERSION,
            "sample": sample,
            "start_day": day,
            "last_day": day,
            "arms": list(ARMS),
            "bypass_observability": bypass_observability,
            "token_truth": token_truth,
        }
    return {
        "version": TRIAL_EXTENDED_VERSION,
        "sample": sample,
        "start_day": day,
        "last_day": day,
        "arms": list(ARMS),
        "bypass_observability": bypass_observability,
        "token_truth": token_truth,
        "side_effect_observability": side_effect_observability,
    }


def _zero_group_row(*, include_uncollected: bool = True) -> dict[str, int]:
    keys = GROUP_ROW_KEYS if include_uncollected else OTHER_BROXY_KEYS
    return dict.fromkeys(sorted(keys), 0)


def _zero_stratum_row() -> dict[str, int]:
    return dict.fromkeys(sorted(STRATUM_KEYS), 0)


def _zero_workload_tier_row() -> dict[str, int]:
    return dict.fromkeys(sorted(WORKLOAD_TIER_KEYS), 0)


def fresh_active_step(
    step_seq: int,
    *,
    owner: str = "manual",
    difficulty: str = "unspecified",
    work_units: int | None = None,
    input_scope_bytes: int | None = None,
    task_kind: str = "unspecified",
) -> dict[str, Any]:
    require(number(step_seq) >= 1, "invalid_data")
    require(owner in ACTIVE_STEP_OWNERS, "invalid_config")
    require(difficulty in STEP_DIFFICULTIES, "invalid_difficulty")
    require(task_kind in TASK_KINDS, "invalid_task_kind")
    if work_units is not None:
        wu = number(work_units)
        require(wu * wu < 2**64, "invalid_number")
    if input_scope_bytes is not None:
        number(input_scope_bytes)
    return {
        "step_seq": step_seq,
        "owner": owner,
        "accounting_complete": True,
        "difficulty": difficulty,
        "work_units": work_units,
        "input_scope_bytes": input_scope_bytes,
        "task_kind": task_kind,
        "repeated_effects": 0,
        "forced_rework_calls": 0,
        "incomplete_delivery_calls": 0,
        "call_seq": 0,
        "in_flight_slots": {},
        "peak_in_flight_calls": 0,
        "broxy_calls": 0,
        "collected_calls": 0,
        "eff_calls": 0,
        "log_reads": 0,
        "raw_calls": 0,
        "raw_switch_calls": 0,
        "other_broxy_calls": 0,
        "in_flight_calls": 0,
        "in_flight_by_group": dict.fromkeys(ALL_CALL_GROUPS, 0),
        "broxy_output_bytes": 0,
        "broxy_unmeasured_output_calls": 0,
        "broxy_duration_ms": 0,
        "broxy_duration_missing_calls": 0,
        "external_calls": 0,
        "external_in_flight": 0,
        "external_output_bytes": 0,
        "external_unmeasured_output_calls": 0,
        "external_duration_ms": 0,
        "external_duration_missing_calls": 0,
        "max_call_duration_ms": 0,
        "min_wall_duration_ms": 0,
    }


def _fresh_legacy_active_step(step_seq: int, *, owner: str = "manual") -> dict[str, Any]:
    full = fresh_active_step(step_seq, owner=owner)
    return {k: full[k] for k in LEGACY_ACTIVE_STEP_KEYS}


def fresh_arm_state(
    sample: str,
    arm: str,
    day: int,
    *,
    bypass_observability: str = "unobserved",
    token_truth: str = "unmeasured",
    side_effect_observability: str = "unobserved",
    extended: bool | None = None,
) -> dict[str, Any]:
    require(sample in SAMPLES, "wrong_sample")
    require(arm in ARMS, "invalid_arm")
    require(bypass_observability in BYPASS_MODES, "invalid_config")
    require(token_truth in TOKEN_MODES, "invalid_config")
    require(side_effect_observability in SIDE_EFFECT_MODES, "invalid_config")
    if extended is not None:
        require(isinstance(extended, bool), "invalid_config")
    number(day)
    use_extended = (
        (side_effect_observability != "unobserved") if extended is None else extended
    )
    if not use_extended:
        require(side_effect_observability == "unobserved", "invalid_config")
    base_state: dict[str, Any] = {
        "version": TRIAL_EXTENDED_VERSION if use_extended else TRIAL_VERSION,
        "sample": sample,
        "arm": arm,
        "start": day,
        "last": day,
        "bypass_observability": bypass_observability,
        "token_truth": token_truth,
        "steps": dict.fromkeys(sorted(STEP_COUNTER_KEYS), 0),
        "outcomes": dict.fromkeys(STEPS, 0),
        "ack": dict.fromkeys(STEP_ACKS, 0),
        "outcome_by_ack": {
            o: dict.fromkeys(STEP_ACKS, 0) for o in STEPS
        },
        "verification": dict.fromkeys(VERIFICATIONS, 0),
        "outcome_by_verification": {
            o: dict.fromkeys(VERIFICATIONS, 0) for o in STEPS
        },
        "zero_read_by_verification": dict.fromkeys(VERIFICATIONS, 0),
        "zero_broxy_call_by_verification": dict.fromkeys(VERIFICATIONS, 0),
        "recovered_causes": dict.fromkeys(RECOVERED_CAUSES, 0),
        "recovered_causes_by_verification": {
            c: dict.fromkeys(VERIFICATIONS, 0) for c in RECOVERED_CAUSES
        },
        "groups": {g: _zero_group_row(include_uncollected=True) for g in GROUPS},
        "other_broxy": _zero_group_row(include_uncollected=False),
        "purpose": {p: {"calls": 0, "observed_output_bytes": 0} for p in PURPOSE},
        "reason": dict.fromkeys(REASON, 0),
        "mode_switch": dict.fromkeys(SWITCH, 0),
        "log_purpose": dict.fromkeys(PURPOSE, 0),
        "log_reason": dict.fromkeys(REASON, 0),
        "log_mode_switch": dict.fromkeys(SWITCH, 0),
        "log_drill": {"forced": 0, "unknown": 0, "other": 0},
        "retry_reason": dict.fromkeys(REASON, 0),
        "drill_reason": dict.fromkeys(REASON, 0),
        "log_retry_reason": dict.fromkeys(REASON, 0),
        "log_drill_reason": dict.fromkeys(REASON, 0),
        "external_calls": dict.fromkeys(sorted(EXTERNAL_CALL_KEYS), 0),
        "timing": {
            "step_wall_ms_sum": 0,
            "step_measured": 0,
            "step_missing": 0,
            "verified_correct_wall_ms_sum": 0,
            "verified_correct_measured": 0,
            "verified_correct_missing": 0,
            "step_buckets": dict.fromkeys(DURATION_BUCKETS, 0),
            "verified_correct_buckets": dict.fromkeys(DURATION_BUCKETS, 0),
        },
        "tokens": dict.fromkeys(sorted(TOKEN_KEYS), 0),
        "active_step": None,
    }
    if not use_extended:
        return base_state
    base_state.update({
        "side_effect_observability": side_effect_observability,
        "side_effects": dict.fromkeys(sorted(SIDE_EFFECT_KEYS), 0),
        "workload": {
            "work_units_measured": 0,
            "work_units_missing": 0,
            "work_units_sum": 0,
            "work_units_sq_sum": 0,
            "work_units_min": None,
            "work_units_max": None,
            "work_units_buckets": dict.fromkeys(WORK_UNIT_BUCKETS, 0),
            "input_bytes_measured": 0,
            "input_bytes_missing": 0,
            "input_bytes_sum": 0,
            "input_bytes_min": None,
            "input_bytes_max": None,
            "input_bytes_buckets": dict.fromkeys(BYTE_SCOPE_BUCKETS, 0),
            "task_kinds": dict.fromkeys(TASK_KINDS, 0),
            "by_difficulty": {t: _zero_workload_tier_row() for t in STEP_DIFFICULTIES},
        },
        "strata": {t: _zero_stratum_row() for t in STEP_DIFFICULTIES},
    })
    return base_state


def normalized_arm_view(state: dict[str, Any]) -> dict[str, Any]:
    """Return a pure read-only extended view for both legacy v1 and current arm states."""
    if not is_legacy_arm_state(state):
        return state
    steps = state["steps"]
    started = steps["started"]
    finished = steps["finished"]
    outcomes = state["outcomes"]
    ver = state["verification"]
    ov = state["outcome_by_verification"]
    rc = state["recovered_causes"]
    timing = state["timing"]
    groups = state["groups"]
    other = state["other_broxy"]
    ext = state["external_calls"]
    active = state["active_step"]
    active_calls = (active["broxy_calls"] + active["external_calls"]) if active is not None else 0
    active_bytes = (
        (active["broxy_output_bytes"] + active["external_output_bytes"]) if active is not None else 0
    )
    total_calls = sum(groups[g]["calls"] for g in GROUPS) + other["calls"] + ext["calls"]
    total_bytes = (
        sum(groups[g]["observed_output_bytes"] for g in GROUPS)
        + other["observed_output_bytes"]
        + ext["observed_output_bytes"]
    )
    total_forced_rework = sum(
        state["retry_reason"][r] + state["drill_reason"][r] for r in FORCED_REWORK
    )
    unspec_stratum = {
        "started": started,
        "finished": finished,
        "in_flight": steps["in_flight"],
        "expired": steps["expired"],
        "verified_correct": ver["verified_correct"],
        "verified_wrong": ver["verified_wrong"],
        "unverified": ver["unverified"],
        "verification_error": ver["verification_error"],
        "false_pass": ov["first_pass"]["verified_wrong"] + ov["recovered"]["verified_wrong"],
        "unfinished_outcomes": outcomes["abandoned"] + outcomes["unresolved"] + outcomes["unknown"],
        "broxy_forced_recovered": rc["broxy_forced"] + rc["mixed"],
        "recovered_unknown_cause": rc["unknown_cause"],
        "zero_read": steps["zero_read"],
        "zero_broxy_call": steps["zero_broxy_call"],
        "raw_fallback": steps["with_raw_fallback"],
        "repeated_effect_steps": 0,
        "side_effect_unknown_steps": 0,
        "output_bytes_sum": max(0, total_bytes - active_bytes),
        "output_unmeasured_steps": 0,
        "calls_sum": max(0, total_calls - active_calls),
        "wall_ms_sum": timing["step_wall_ms_sum"],
        "wall_missing": timing["step_missing"],
        "forced_rework_calls": total_forced_rework,
    }
    strata = {
        t: (unspec_stratum if t == "unspecified" else _zero_stratum_row())
        for t in STEP_DIFFICULTIES
    }
    wu_buckets = dict.fromkeys(WORK_UNIT_BUCKETS, 0)
    wu_buckets["unmeasured"] = started
    ib_buckets = dict.fromkeys(BYTE_SCOPE_BUCKETS, 0)
    ib_buckets["unmeasured"] = started
    task_kinds = dict.fromkeys(TASK_KINDS, 0)
    task_kinds["unspecified"] = started
    by_diff = {t: _zero_workload_tier_row() for t in STEP_DIFFICULTIES}
    by_diff["unspecified"]["work_units_missing"] = started
    by_diff["unspecified"]["input_bytes_missing"] = started
    return {
        **state,
        "side_effect_observability": "unobserved",
        "side_effects": {
            "clean": 0,
            "repeated": 0,
            "unknown": 0,
            "not_observed": finished,
            "repeat_events": 0,
            "repeated_on_verified_correct": 0,
            "expired_repeated": 0,
            "expired_repeat_events": 0,
        },
        "workload": {
            "work_units_measured": 0,
            "work_units_missing": started,
            "work_units_sum": 0,
            "work_units_sq_sum": 0,
            "work_units_min": None,
            "work_units_max": None,
            "work_units_buckets": wu_buckets,
            "input_bytes_measured": 0,
            "input_bytes_missing": started,
            "input_bytes_sum": 0,
            "input_bytes_min": None,
            "input_bytes_max": None,
            "input_bytes_buckets": ib_buckets,
            "task_kinds": task_kinds,
            "by_difficulty": by_diff,
        },
        "strata": strata,
    }


def _check_int_map(obj: Any, expected_keys: set[str] | frozenset[str], message: str = "invalid_data") -> None:
    require(type(obj) is dict and obj.keys() == set(expected_keys), message)
    for v in obj.values():
        number(v)


def validate_trial_meta(meta: Any, sample: str) -> None:
    require(type(meta) is dict and "version" in meta, "invalid_data")
    ver = number(meta["version"])
    if ver == TRIAL_VERSION:
        require(meta.keys() == LEGACY_TRIAL_META_KEYS, "invalid_data")
    elif ver == TRIAL_EXTENDED_VERSION:
        require(meta.keys() == TRIAL_META_KEYS, "invalid_data")
        require(meta["side_effect_observability"] in SIDE_EFFECT_MODES, "invalid_data")
    else:
        raise Refusal("invalid_data")
    require(meta["sample"] == sample, "wrong_sample")
    require(number(meta["start_day"]) <= number(meta["last_day"]), "invalid_data")
    require(meta["arms"] == list(ARMS), "invalid_data")
    require(meta["bypass_observability"] in BYPASS_MODES, "invalid_data")
    require(meta["token_truth"] in TOKEN_MODES, "invalid_data")


def _validate_distribution_stats(
    started: int,
    measured: int,
    missing: int,
    total_sum: int,
    min_val: Any,
    max_val: Any,
    buckets: Any,
    ordered_buckets: tuple[str, ...],
    edges: dict[str, tuple[int, int | None]],
    *,
    sq_sum: int | None = None,
) -> None:
    number(measured)
    number(missing)
    number(total_sum)
    if sq_sum is not None:
        number(sq_sum)
    require(measured + missing == started, "invalid_data")
    _check_int_map(buckets, set(ordered_buckets))
    require(sum(buckets.values()) == started, "invalid_data")
    require(buckets["unmeasured"] == missing, "invalid_data")
    if measured == 0:
        require(total_sum == 0 and min_val is None and max_val is None, "invalid_data")
        if sq_sum is not None:
            require(sq_sum == 0, "invalid_data")
        return
    lo_val = number(min_val)
    hi_val = number(max_val)
    require(lo_val <= hi_val, "invalid_data")
    require(measured * lo_val <= total_sum <= measured * hi_val, "invalid_data")
    if sq_sum is not None:
        # Cauchy-Schwarz and range variance bounds prevent forged distribution moments.
        require(total_sum * total_sum <= measured * sq_sum, "invalid_data")
        require(lo_val * total_sum <= sq_sum <= hi_val * total_sum, "invalid_data")
        if measured == 1:
            require(lo_val == hi_val == total_sum and sq_sum == total_sum * total_sum, "invalid_data")
    elif measured == 1:
        require(lo_val == hi_val == total_sum, "invalid_data")
    nonempty = [
        (b, buckets[b], edges[b])
        for b in ordered_buckets
        if b != "unmeasured" and buckets[b] > 0
    ]
    require(len(nonempty) >= 1, "invalid_data")
    require(total_sum >= sum(cnt * edge_lo for _, cnt, (edge_lo, _) in nonempty), "invalid_data")
    if all(edge_hi is not None for _, _, (_, edge_hi) in nonempty):
        require(
            total_sum <= sum(cnt * edge_hi for _, cnt, (_, edge_hi) in nonempty if edge_hi is not None),
            "invalid_data",
        )
    first_lo, first_hi = nonempty[0][2]
    last_lo, last_hi = nonempty[-1][2]
    require(lo_val >= first_lo and (first_hi is None or lo_val <= first_hi), "invalid_data")
    require(hi_val >= last_lo and (last_hi is None or hi_val <= last_hi), "invalid_data")


def _validate_group_row(row: Any, *, include_uncollected: bool) -> None:
    keys = GROUP_ROW_KEYS if include_uncollected else OTHER_BROXY_KEYS
    _check_int_map(row, keys)
    finished_calls = sum(row[k] for k in OUTCOMES)
    require(row["calls"] == finished_calls + row["in_flight"])
    if include_uncollected:
        require(row["uncollected_calls"] <= row["calls"])
    require(row["unmeasured_output_calls"] <= finished_calls)
    require(
        row["duration_measured_calls"] + row["duration_missing_calls"] == finished_calls
    )
    require(row["duration_measured_calls"] > 0 or row["broxy_duration_ms_sum"] == 0)
    if finished_calls == row["unmeasured_output_calls"]:
        require(row["observed_output_bytes"] == 0)


def validate_arm_state(state: Any, sample: str, arm: str) -> None:
    """Enforce every structural, privacy, and algebraic invariant on pilot-steps-v1.json."""
    require(type(state) is dict and "version" in state, "invalid_data")
    ver = number(state["version"])
    if ver == TRIAL_VERSION:
        require(state.keys() == LEGACY_ARM_TOP_KEYS, "invalid_data")
        legacy = True
    elif ver == TRIAL_EXTENDED_VERSION:
        require(state.keys() == ARM_TOP_KEYS, "invalid_data")
        legacy = False
    else:
        raise Refusal("invalid_data")
    require(state["sample"] == sample, "wrong_sample")
    require(state["arm"] == arm, "wrong_arm")
    require(number(state["start"]) <= number(state["last"]), "invalid_data")
    bypass = state["bypass_observability"]
    token_truth = state["token_truth"]
    require(bypass in BYPASS_MODES, "invalid_data")
    require(token_truth in TOKEN_MODES, "invalid_data")
    side_effect_mode = "unobserved" if legacy else state["side_effect_observability"]
    require(side_effect_mode in SIDE_EFFECT_MODES, "invalid_data")

    steps = state["steps"]
    _check_int_map(steps, STEP_COUNTER_KEYS)
    require(steps["in_flight"] in (0, 1))
    require(steps["started"] == steps["finished"] + steps["in_flight"] + steps["expired"])
    finished = steps["finished"]
    require(steps["zero_broxy_call"] <= steps["zero_read"] <= finished)
    require(steps["with_raw_fallback"] <= finished - steps["zero_broxy_call"])
    require(steps["with_external_calls"] <= finished)

    outcomes = state["outcomes"]
    _check_int_map(outcomes, set(STEPS))
    require(sum(outcomes.values()) == finished)

    ack = state["ack"]
    _check_int_map(ack, set(STEP_ACKS))
    require(sum(ack.values()) == finished)
    require(ack["skipped_empty"] <= steps["zero_broxy_call"])

    oa = state["outcome_by_ack"]
    require(type(oa) is dict and oa.keys() == set(STEPS))
    for o in STEPS:
        _check_int_map(oa[o], set(STEP_ACKS))
        require(sum(oa[o].values()) == outcomes[o])
    for a in STEP_ACKS:
        require(sum(oa[o][a] for o in STEPS) == ack[a])

    verification = state["verification"]
    _check_int_map(verification, set(VERIFICATIONS))
    require(sum(verification.values()) == finished)

    ov = state["outcome_by_verification"]
    require(type(ov) is dict and ov.keys() == set(STEPS))
    for o in STEPS:
        _check_int_map(ov[o], set(VERIFICATIONS))
        require(sum(ov[o].values()) == outcomes[o])
    for v in VERIFICATIONS:
        require(sum(ov[o][v] for o in STEPS) == verification[v])

    zrv = state["zero_read_by_verification"]
    zbv = state["zero_broxy_call_by_verification"]
    _check_int_map(zrv, set(VERIFICATIONS))
    _check_int_map(zbv, set(VERIFICATIONS))
    require(sum(zrv.values()) == steps["zero_read"])
    require(sum(zbv.values()) == steps["zero_broxy_call"])
    for v in VERIFICATIONS:
        require(zbv[v] <= zrv[v] <= verification[v])

    rc = state["recovered_causes"]
    _check_int_map(rc, set(RECOVERED_CAUSES))
    require(sum(rc.values()) == outcomes["recovered"])

    rcv = state["recovered_causes_by_verification"]
    require(type(rcv) is dict and rcv.keys() == set(RECOVERED_CAUSES))
    for c in RECOVERED_CAUSES:
        _check_int_map(rcv[c], set(VERIFICATIONS))
        require(sum(rcv[c].values()) == rc[c])
    for v in VERIFICATIONS:
        require(sum(rcv[c][v] for c in RECOVERED_CAUSES) == ov["recovered"][v])

    groups = state["groups"]
    require(type(groups) is dict and groups.keys() == set(GROUPS))
    for g in GROUPS:
        _validate_group_row(groups[g], include_uncollected=True)
    _validate_group_row(state["other_broxy"], include_uncollected=False)

    total_eff_calls = sum(groups[g]["calls"] for g in GROUPS)
    total_eff_bytes = sum(groups[g]["observed_output_bytes"] for g in GROUPS)
    log_calls = groups["logs"]["calls"]

    purpose = state["purpose"]
    require(type(purpose) is dict and purpose.keys() == set(PURPOSE))
    purpose_calls: dict[str, int] = {}
    purpose_bytes = 0
    for p in PURPOSE:
        _check_int_map(purpose[p], {"calls", "observed_output_bytes"})
        purpose_calls[p] = purpose[p]["calls"]
        purpose_bytes += purpose[p]["observed_output_bytes"]
        require(purpose[p]["calls"] > 0 or purpose[p]["observed_output_bytes"] == 0)
    require(sum(purpose_calls.values()) == total_eff_calls)
    require(purpose_bytes == total_eff_bytes)

    _check_int_map(state["reason"], set(REASON))
    _check_int_map(state["mode_switch"], set(SWITCH))
    _check_int_map(state["log_purpose"], set(PURPOSE))
    _check_int_map(state["log_reason"], set(REASON))
    _check_int_map(state["log_mode_switch"], set(SWITCH))
    _check_int_map(state["log_drill"], {"forced", "unknown", "other"})
    _check_int_map(state["retry_reason"], set(REASON))
    _check_int_map(state["drill_reason"], set(REASON))
    _check_int_map(state["log_retry_reason"], set(REASON))
    _check_int_map(state["log_drill_reason"], set(REASON))

    require(sum(state["reason"].values()) == total_eff_calls)
    require(sum(state["mode_switch"].values()) == total_eff_calls)
    require(sum(state["log_purpose"].values()) == log_calls)
    require(sum(state["log_reason"].values()) == log_calls)
    require(sum(state["log_mode_switch"].values()) == log_calls)
    require(sum(state["log_drill"].values()) == log_calls)

    for r in REASON:
        require(state["log_reason"][r] <= state["reason"][r])
    for s in SWITCH:
        require(state["log_mode_switch"][s] <= state["mode_switch"][s])

    label_proxy = {
        "purpose": purpose_calls,
        "reason": state["reason"],
        "mode_switch": state["mode_switch"],
        "log_purpose": state["log_purpose"],
        "log_reason": state["log_reason"],
        "log_drill": state["log_drill"],
        "retry_reason": state["retry_reason"],
        "drill_reason": state["drill_reason"],
        "log_retry_reason": state["log_retry_reason"],
        "log_drill_reason": state["log_drill_reason"],
    }
    _pilot.validate_labels(label_proxy)
    _pilot.validate_rework_tables(label_proxy)

    ext = state["external_calls"]
    _check_int_map(ext, EXTERNAL_CALL_KEYS)
    require(ext["unmeasured_output_calls"] <= ext["calls"])
    require(ext["duration_measured_calls"] + ext["duration_missing_calls"] == ext["calls"])
    require(ext["duration_measured_calls"] > 0 or ext["duration_ms_sum"] == 0)
    if ext["calls"] == ext["unmeasured_output_calls"]:
        require(ext["observed_output_bytes"] == 0)
    if bypass == "unobserved":
        require(steps["with_external_calls"] == 0)
        require(all(v == 0 for v in ext.values()))

    timing = state["timing"]
    require(type(timing) is dict and timing.keys() == TIMING_KEYS)
    for k in (
        "step_wall_ms_sum",
        "step_measured",
        "step_missing",
        "verified_correct_wall_ms_sum",
        "verified_correct_measured",
        "verified_correct_missing",
    ):
        number(timing[k])
    _check_int_map(timing["step_buckets"], set(DURATION_BUCKETS))
    _check_int_map(timing["verified_correct_buckets"], set(DURATION_BUCKETS))
    require(timing["step_measured"] + timing["step_missing"] == finished)
    require(timing["step_measured"] > 0 or timing["step_wall_ms_sum"] == 0)
    require(sum(timing["step_buckets"].values()) == finished)
    require(timing["step_buckets"]["unmeasured"] == timing["step_missing"])
    vc = verification["verified_correct"]
    require(timing["verified_correct_measured"] + timing["verified_correct_missing"] == vc)
    require(timing["verified_correct_measured"] > 0 or timing["verified_correct_wall_ms_sum"] == 0)
    require(sum(timing["verified_correct_buckets"].values()) == vc)
    require(timing["verified_correct_buckets"]["unmeasured"] == timing["verified_correct_missing"])
    require(timing["verified_correct_wall_ms_sum"] <= timing["step_wall_ms_sum"])
    for b in DURATION_BUCKETS:
        require(timing["verified_correct_buckets"][b] <= timing["step_buckets"][b])

    tokens = state["tokens"]
    _check_int_map(tokens, TOKEN_KEYS)
    require(tokens["measured_steps"] + tokens["missing_steps"] == finished)
    if token_truth == "unmeasured":
        require(tokens["measured_steps"] == 0)
        require(tokens["prompt_uncached_tokens"] == 0)
        require(tokens["cached_input_tokens"] == 0)
        require(tokens["output_tokens"] == 0)
    elif tokens["measured_steps"] == 0:
        require(
            tokens["prompt_uncached_tokens"] == 0
            and tokens["cached_input_tokens"] == 0
            and tokens["output_tokens"] == 0
        )

    active = state["active_step"]
    expected_active_keys = LEGACY_ACTIVE_STEP_KEYS if legacy else ACTIVE_STEP_KEYS
    if steps["in_flight"] == 0:
        require(active is None, "invalid_data")
        if steps["expired"] == 0:
            for g in GROUPS:
                require(groups[g]["in_flight"] == 0)
            require(state["other_broxy"]["in_flight"] == 0)
    else:
        require(type(active) is dict and active.keys() == expected_active_keys, "invalid_data")
        require(steps["expired"] == 0, "invalid_data")
        require(active["owner"] in ACTIVE_STEP_OWNERS, "invalid_data")
        require(type(active["accounting_complete"]) is bool, "invalid_data")
        non_int_active_keys = frozenset((
            "in_flight_by_group",
            "in_flight_slots",
            "owner",
            "accounting_complete",
            "difficulty",
            "work_units",
            "input_scope_bytes",
            "task_kind",
        ))
        for key in expected_active_keys - non_int_active_keys:
            number(active[key])
        if not legacy:
            require(active["difficulty"] in STEP_DIFFICULTIES, "invalid_data")
            require(active["task_kind"] in TASK_KINDS, "invalid_data")
            if active["work_units"] is not None:
                wu = number(active["work_units"])
                require(wu * wu < 2**64, "invalid_data")
            if active["input_scope_bytes"] is not None:
                number(active["input_scope_bytes"])
            if side_effect_mode == "unobserved":
                require(active["repeated_effects"] == 0, "invalid_data")
        _check_int_map(active["in_flight_by_group"], set(ALL_CALL_GROUPS))
        require(active["step_seq"] == steps["started"] and active["step_seq"] >= 1)
        require(active["broxy_calls"] == active["eff_calls"] + active["other_broxy_calls"])
        require(active["call_seq"] == active["broxy_calls"] + active["external_calls"])
        require(active["collected_calls"] <= active["broxy_calls"])
        require(active["log_reads"] + active["raw_calls"] <= active["eff_calls"])
        require(active["raw_switch_calls"] <= active["eff_calls"])
        require(active["in_flight_calls"] == sum(active["in_flight_by_group"].values()))
        require(active["in_flight_calls"] <= active["broxy_calls"])
        for g in GROUPS:
            require(active["in_flight_by_group"][g] == groups[g]["in_flight"])
        require(active["in_flight_by_group"]["other"] == state["other_broxy"]["in_flight"])
        finished_active_broxy = active["broxy_calls"] - active["in_flight_calls"]
        if not legacy:
            require(active["forced_rework_calls"] <= active["eff_calls"], "invalid_data")
            require(active["incomplete_delivery_calls"] <= finished_active_broxy, "invalid_data")
        require(active["broxy_unmeasured_output_calls"] <= finished_active_broxy)
        require(active["broxy_duration_missing_calls"] <= finished_active_broxy)
        if active["broxy_unmeasured_output_calls"] == finished_active_broxy:
            require(active["broxy_output_bytes"] == 0)
        if active["broxy_duration_missing_calls"] == finished_active_broxy:
            require(active["broxy_duration_ms"] == 0)
        require(active["external_in_flight"] <= active["external_calls"])
        require(active["external_in_flight"] <= active["external_unmeasured_output_calls"] <= active["external_calls"])
        require(active["external_in_flight"] <= active["external_duration_missing_calls"] <= active["external_calls"])
        if active["external_unmeasured_output_calls"] == active["external_calls"]:
            require(active["external_output_bytes"] == 0)
        if active["external_duration_missing_calls"] == active["external_calls"]:
            require(active["external_duration_ms"] == 0)
        total_in_flight = active["in_flight_calls"] + active["external_in_flight"]
        peak = active["peak_in_flight_calls"]
        require(total_in_flight <= peak <= active["call_seq"])
        if active["call_seq"] > 0:
            require(peak >= 1)
        broxy_measured = finished_active_broxy - active["broxy_duration_missing_calls"]
        ext_measured = active["external_calls"] - active["external_duration_missing_calls"]
        max_dur = active["max_call_duration_ms"]
        min_wall = active["min_wall_duration_ms"]
        total_dur = active["broxy_duration_ms"] + active["external_duration_ms"]
        require(max_dur <= max(active["broxy_duration_ms"], active["external_duration_ms"]))
        require(max_dur <= min_wall <= total_dur)
        # Helly + Dilworth on the call interval order: peak simultaneous calls * critical path >= total work.
        require(peak * min_wall >= total_dur)
        if broxy_measured == 0 and ext_measured == 0:
            require(max_dur == 0 and min_wall == 0)
        if broxy_measured > 0:
            require(max_dur * broxy_measured >= active["broxy_duration_ms"])
        if ext_measured > 0:
            require(max_dur * ext_measured >= active["external_duration_ms"])
        slots = active["in_flight_slots"]
        require(type(slots) is dict and len(slots) == total_in_flight, "invalid_data")
        slot_counts = dict.fromkeys(ALL_CALL_CHANNELS, 0)
        for raw_seq, slot in slots.items():
            require(
                type(raw_seq) is str
                and raw_seq.isascii()
                and raw_seq.isdigit()
                and not raw_seq.startswith("0"),
                "invalid_data",
            )
            seq = int(raw_seq)
            require(1 <= seq <= active["call_seq"], "invalid_data")
            require(type(slot) is dict and slot.keys() == IN_FLIGHT_SLOT_KEYS, "invalid_data")
            slot_group = slot["group"]
            slot_purpose = slot["purpose"]
            slot_prior = number(slot["prior_ms"])
            require(slot_group in ALL_CALL_CHANNELS, "invalid_data")
            if slot_group in GROUPS:
                require(slot_purpose in PURPOSE and state["purpose"][slot_purpose]["calls"] > 0, "invalid_data")
            else:
                require(slot_purpose == "none", "invalid_data")
            require(slot_prior <= min_wall, "invalid_data")
            slot_counts[slot_group] += 1
        for g in ALL_CALL_GROUPS:
            require(slot_counts[g] == active["in_flight_by_group"][g], "invalid_data")
        require(slot_counts["external"] == active["external_in_flight"], "invalid_data")
        if bypass == "unobserved":
            require(active["external_calls"] == 0)

    active_broxy = active["broxy_calls"] if active is not None else 0
    active_eff = active["eff_calls"] if active is not None else 0
    active_other = active["other_broxy_calls"] if active is not None else 0
    active_logs = active["log_reads"] if active is not None else 0
    active_raw = active["raw_calls"] if active is not None else 0
    active_raw_switch = active["raw_switch_calls"] if active is not None else 0
    active_ext = active["external_calls"] if active is not None else 0

    total_broxy_calls = total_eff_calls + state["other_broxy"]["calls"]
    total_broxy_bytes = total_eff_bytes + state["other_broxy"]["observed_output_bytes"]
    total_broxy_unmeasured = (
        sum(groups[g]["unmeasured_output_calls"] for g in GROUPS)
        + state["other_broxy"]["unmeasured_output_calls"]
    )
    total_broxy_dur_ms = (
        sum(groups[g]["broxy_duration_ms_sum"] for g in GROUPS)
        + state["other_broxy"]["broxy_duration_ms_sum"]
    )
    total_broxy_dur_missing = (
        sum(groups[g]["duration_missing_calls"] for g in GROUPS)
        + state["other_broxy"]["duration_missing_calls"]
    )

    if active is not None:
        require(active_eff <= total_eff_calls)
        require(active_other <= state["other_broxy"]["calls"])
        require(active_logs <= log_calls)
        require(active_raw <= groups["raw"]["calls"])
        require(active_raw_switch <= state["mode_switch"]["to_raw"])
        require(active["broxy_output_bytes"] <= total_broxy_bytes)
        require(active["broxy_unmeasured_output_calls"] <= total_broxy_unmeasured)
        require(active["broxy_duration_ms"] <= total_broxy_dur_ms)
        require(active["broxy_duration_missing_calls"] <= total_broxy_dur_missing)
        require(active_ext <= ext["calls"])
        require(active["external_output_bytes"] <= ext["observed_output_bytes"])
        require(active["external_unmeasured_output_calls"] <= ext["unmeasured_output_calls"])
        require(active["external_duration_ms"] <= ext["duration_ms_sum"])
        require(active["external_duration_missing_calls"] <= ext["duration_missing_calls"])

    # Conservation laws across finished steps + active step: prevent impossible zero/flag claims.
    require(total_broxy_calls >= (finished - steps["zero_broxy_call"]) + active_broxy)
    require(log_calls >= (finished - steps["zero_read"]) + active_logs)
    require(groups["raw"]["calls"] + state["mode_switch"]["to_raw"] >= steps["with_raw_fallback"])
    require(ext["calls"] >= steps["with_external_calls"] + active_ext)

    if legacy:
        return

    se = state["side_effects"]
    _check_int_map(se, SIDE_EFFECT_KEYS)
    require(se["clean"] + se["repeated"] + se["unknown"] + se["not_observed"] == finished)
    require(se["repeated"] <= se["repeat_events"])
    require((se["repeated"] > 0) == (se["repeat_events"] > 0))
    require(se["repeated_on_verified_correct"] <= se["repeated"])
    require(se["repeated_on_verified_correct"] <= verification["verified_correct"])
    require(se["expired_repeated"] <= steps["expired"])
    require(se["expired_repeated"] <= se["expired_repeat_events"])
    require((se["expired_repeated"] > 0) == (se["expired_repeat_events"] > 0))
    if side_effect_mode == "unobserved":
        require(
            se["clean"] == 0
            and se["repeated"] == 0
            and se["unknown"] == 0
            and se["repeat_events"] == 0
            and se["repeated_on_verified_correct"] == 0
            and se["expired_repeated"] == 0
            and se["expired_repeat_events"] == 0
            and se["not_observed"] == finished
        )
    else:
        require(se["not_observed"] == 0)

    started = steps["started"]
    wl = state["workload"]
    require(type(wl) is dict and wl.keys() == WORKLOAD_KEYS, "invalid_data")
    _validate_distribution_stats(
        started,
        wl["work_units_measured"],
        wl["work_units_missing"],
        wl["work_units_sum"],
        wl["work_units_min"],
        wl["work_units_max"],
        wl["work_units_buckets"],
        WORK_UNIT_BUCKETS,
        WORK_UNIT_BUCKET_EDGES,
        sq_sum=wl["work_units_sq_sum"],
    )
    _validate_distribution_stats(
        started,
        wl["input_bytes_measured"],
        wl["input_bytes_missing"],
        wl["input_bytes_sum"],
        wl["input_bytes_min"],
        wl["input_bytes_max"],
        wl["input_bytes_buckets"],
        BYTE_SCOPE_BUCKETS,
        BYTE_SCOPE_BUCKET_EDGES,
    )
    _check_int_map(wl["task_kinds"], set(TASK_KINDS))
    require(sum(wl["task_kinds"].values()) == started)

    wl_by_diff = wl["by_difficulty"]
    require(type(wl_by_diff) is dict and wl_by_diff.keys() == set(STEP_DIFFICULTIES), "invalid_data")

    strata = state["strata"]
    require(type(strata) is dict and strata.keys() == set(STEP_DIFFICULTIES), "invalid_data")
    for tier in STEP_DIFFICULTIES:
        srow = strata[tier]
        _check_int_map(srow, STRATUM_KEYS)
        trow = wl_by_diff[tier]
        _check_int_map(trow, WORKLOAD_TIER_KEYS)
        require(srow["started"] == srow["finished"] + srow["in_flight"] + srow["expired"])
        require(srow["in_flight"] in (0, 1))
        t_fin = srow["finished"]
        require(
            srow["verified_correct"]
            + srow["verified_wrong"]
            + srow["unverified"]
            + srow["verification_error"]
            == t_fin
        )
        require(srow["false_pass"] <= srow["verified_wrong"])
        require(srow["unfinished_outcomes"] <= t_fin)
        require(srow["broxy_forced_recovered"] + srow["recovered_unknown_cause"] <= t_fin)
        require(srow["zero_broxy_call"] <= srow["zero_read"] <= t_fin)
        require(srow["raw_fallback"] <= t_fin - srow["zero_broxy_call"])
        require(srow["repeated_effect_steps"] + srow["side_effect_unknown_steps"] <= t_fin)
        require(srow["output_unmeasured_steps"] <= t_fin)
        require(srow["wall_missing"] <= t_fin)
        require((t_fin - srow["wall_missing"]) > 0 or srow["wall_ms_sum"] == 0)
        require(srow["calls_sum"] >= t_fin - srow["zero_broxy_call"])
        require(srow["forced_rework_calls"] <= srow["calls_sum"])
        require(trow["work_units_measured"] + trow["work_units_missing"] == srow["started"])
        require(trow["input_bytes_measured"] + trow["input_bytes_missing"] == srow["started"])
        if trow["work_units_measured"] == 0:
            require(trow["work_units_sum"] == 0)
        else:
            require(wl["work_units_min"] is not None and wl["work_units_max"] is not None)
            require(
                trow["work_units_measured"] * wl["work_units_min"]
                <= trow["work_units_sum"]
                <= trow["work_units_measured"] * wl["work_units_max"]
            )
        if trow["input_bytes_measured"] == 0:
            require(trow["input_bytes_sum"] == 0)
        else:
            require(wl["input_bytes_min"] is not None and wl["input_bytes_max"] is not None)
            require(
                trow["input_bytes_measured"] * wl["input_bytes_min"]
                <= trow["input_bytes_sum"]
                <= trow["input_bytes_measured"] * wl["input_bytes_max"]
            )

    require(sum(wl_by_diff[t]["work_units_measured"] for t in STEP_DIFFICULTIES) == wl["work_units_measured"])
    require(sum(wl_by_diff[t]["work_units_missing"] for t in STEP_DIFFICULTIES) == wl["work_units_missing"])
    require(sum(wl_by_diff[t]["work_units_sum"] for t in STEP_DIFFICULTIES) == wl["work_units_sum"])
    require(sum(wl_by_diff[t]["input_bytes_measured"] for t in STEP_DIFFICULTIES) == wl["input_bytes_measured"])
    require(sum(wl_by_diff[t]["input_bytes_missing"] for t in STEP_DIFFICULTIES) == wl["input_bytes_missing"])
    require(sum(wl_by_diff[t]["input_bytes_sum"] for t in STEP_DIFFICULTIES) == wl["input_bytes_sum"])

    # Exact cross-table conservation laws between strata and top-level counters.
    require(sum(strata[t]["started"] for t in STEP_DIFFICULTIES) == started)
    require(sum(strata[t]["finished"] for t in STEP_DIFFICULTIES) == finished)
    require(sum(strata[t]["in_flight"] for t in STEP_DIFFICULTIES) == steps["in_flight"])
    require(sum(strata[t]["expired"] for t in STEP_DIFFICULTIES) == steps["expired"])
    require(sum(strata[t]["verified_correct"] for t in STEP_DIFFICULTIES) == verification["verified_correct"])
    require(sum(strata[t]["verified_wrong"] for t in STEP_DIFFICULTIES) == verification["verified_wrong"])
    require(sum(strata[t]["unverified"] for t in STEP_DIFFICULTIES) == verification["unverified"])
    require(sum(strata[t]["verification_error"] for t in STEP_DIFFICULTIES) == verification["verification_error"])
    require(
        sum(strata[t]["false_pass"] for t in STEP_DIFFICULTIES)
        == ov["first_pass"]["verified_wrong"] + ov["recovered"]["verified_wrong"]
    )
    require(
        sum(strata[t]["unfinished_outcomes"] for t in STEP_DIFFICULTIES)
        == outcomes["abandoned"] + outcomes["unresolved"] + outcomes["unknown"]
    )
    require(
        sum(strata[t]["broxy_forced_recovered"] for t in STEP_DIFFICULTIES)
        == rc["broxy_forced"] + rc["mixed"]
    )
    require(
        sum(strata[t]["recovered_unknown_cause"] for t in STEP_DIFFICULTIES)
        == rc["unknown_cause"]
    )
    require(sum(strata[t]["zero_read"] for t in STEP_DIFFICULTIES) == steps["zero_read"])
    require(sum(strata[t]["zero_broxy_call"] for t in STEP_DIFFICULTIES) == steps["zero_broxy_call"])
    require(sum(strata[t]["raw_fallback"] for t in STEP_DIFFICULTIES) == steps["with_raw_fallback"])
    require(sum(strata[t]["repeated_effect_steps"] for t in STEP_DIFFICULTIES) == se["repeated"])
    require(sum(strata[t]["side_effect_unknown_steps"] for t in STEP_DIFFICULTIES) == se["unknown"])
    require(sum(strata[t]["wall_ms_sum"] for t in STEP_DIFFICULTIES) == timing["step_wall_ms_sum"])
    require(sum(strata[t]["wall_missing"] for t in STEP_DIFFICULTIES) == timing["step_missing"])

    total_forced_rework = sum(
        state["retry_reason"][r] + state["drill_reason"][r] for r in FORCED_REWORK
    )
    total_inc_delivery = (
        sum(groups[g]["partial"] + groups[g]["failed"] + groups[g]["unknown"] for g in GROUPS)
        + state["other_broxy"]["partial"]
        + state["other_broxy"]["failed"]
        + state["other_broxy"]["unknown"]
    )
    strata_calls = sum(strata[t]["calls_sum"] for t in STEP_DIFFICULTIES)
    strata_bytes = sum(strata[t]["output_bytes_sum"] for t in STEP_DIFFICULTIES)
    strata_forced = sum(strata[t]["forced_rework_calls"] for t in STEP_DIFFICULTIES)
    strata_unmeas_out = sum(strata[t]["output_unmeasured_steps"] for t in STEP_DIFFICULTIES)
    active_total_calls = active_broxy + active_ext
    active_total_bytes = (
        (active["broxy_output_bytes"] + active["external_output_bytes"]) if active is not None else 0
    )
    active_forced = active["forced_rework_calls"] if active is not None else 0
    if steps["expired"] == 0:
        require(strata_calls + active_total_calls == total_broxy_calls + ext["calls"])
        require(strata_bytes + active_total_bytes == total_broxy_bytes + ext["observed_output_bytes"])
        require(strata_forced + active_forced == total_forced_rework)
    else:
        require(strata_calls + active_total_calls <= total_broxy_calls + ext["calls"])
        require(strata_bytes + active_total_bytes <= total_broxy_bytes + ext["observed_output_bytes"])
        require(strata_forced + active_forced <= total_forced_rework)
    require(strata_unmeas_out <= total_broxy_unmeasured + ext["unmeasured_output_calls"] + total_inc_delivery)

    if active is not None:
        a_diff = active["difficulty"]
        require(strata[a_diff]["in_flight"] == 1)
        for tier in STEP_DIFFICULTIES:
            if tier != a_diff:
                require(strata[tier]["in_flight"] == 0)
        require(wl["task_kinds"][active["task_kind"]] >= 1)
        require(active["incomplete_delivery_calls"] <= total_inc_delivery)
        if active["work_units"] is not None:
            wu = active["work_units"]
            require(wl["work_units_measured"] >= 1)
            require(wl["work_units_min"] <= wu <= wl["work_units_max"])
            require(wu <= wl["work_units_sum"] and wu * wu <= wl["work_units_sq_sum"])
            require(wl["work_units_buckets"][work_unit_bucket(wu)] >= 1)
            require(wl_by_diff[a_diff]["work_units_measured"] >= 1)
            require(wu <= wl_by_diff[a_diff]["work_units_sum"])
        else:
            require(wl["work_units_missing"] >= 1)
            require(wl_by_diff[a_diff]["work_units_missing"] >= 1)
        if active["input_scope_bytes"] is not None:
            ib = active["input_scope_bytes"]
            require(wl["input_bytes_measured"] >= 1)
            require(wl["input_bytes_min"] <= ib <= wl["input_bytes_max"])
            require(ib <= wl["input_bytes_sum"])
            require(wl["input_bytes_buckets"][byte_scope_bucket(ib)] >= 1)
            require(wl_by_diff[a_diff]["input_bytes_measured"] >= 1)
            require(ib <= wl_by_diff[a_diff]["input_bytes_sum"])
        else:
            require(wl["input_bytes_missing"] >= 1)
            require(wl_by_diff[a_diff]["input_bytes_missing"] >= 1)


def _require_active_step(
    state: dict[str, Any],
    *,
    expected_step_seq: int,
    expected_owner: str | None = None,
) -> dict[str, Any]:
    active = state["active_step"]
    require(active is not None and state["steps"]["in_flight"] == 1, "no_step_in_flight")
    require(active["step_seq"] == state["steps"]["started"], "invalid_data")
    require(expected_step_seq is not None, "missing_step_seq")
    require(number(expected_step_seq) == active["step_seq"], "stale_step_lease")
    if expected_owner is not None:
        require(expected_owner in ACTIVE_STEP_OWNERS, "invalid_config")
        require(active["owner"] == expected_owner, "step_owner_mismatch")
    return active


def apply_begin_step(
    state: dict[str, Any],
    day: int,
    *,
    owner: str = "manual",
    difficulty: str | None = None,
    work_units: int | None = None,
    input_scope_bytes: int | None = None,
    task_kind: str | None = None,
    profile: TaskProfile | None = None,
) -> None:
    require(state["last"] <= day < state["start"] + 30, "outside_window")
    require(state["active_step"] is None and state["steps"]["in_flight"] == 0, "step_already_active")
    require(owner in ACTIVE_STEP_OWNERS, "invalid_config")
    if profile is not None:
        require(isinstance(profile, TaskProfile), "invalid_config")
        require(
            difficulty is None
            and work_units is None
            and input_scope_bytes is None
            and task_kind is None,
            "invalid_config",
        )
        resolved_diff = profile.difficulty
        resolved_wu = profile.work_units
        resolved_ib = profile.input_scope_bytes
        resolved_kind = profile.task_kind
    else:
        resolved_diff = "unspecified" if difficulty is None else difficulty
        resolved_wu = work_units
        resolved_ib = input_scope_bytes
        resolved_kind = "unspecified" if task_kind is None else task_kind
        TaskProfile(
            difficulty=resolved_diff,
            work_units=resolved_wu,
            input_scope_bytes=resolved_ib,
            task_kind=resolved_kind,
        )

    legacy = is_legacy_arm_state(state)
    if legacy:
        require(
            resolved_diff == "unspecified"
            and resolved_wu is None
            and resolved_ib is None
            and resolved_kind == "unspecified",
            "legacy_schema_unsupported",
        )
        state["steps"]["started"] += 1
        state["steps"]["in_flight"] = 1
        state["active_step"] = _fresh_legacy_active_step(state["steps"]["started"], owner=owner)
        state["last"] = max(state["last"], day)
        return

    wl = state["workload"]
    if resolved_wu is not None:
        require(wl["work_units_sum"] + resolved_wu < 2**64, "invalid_number")
        require(wl["work_units_sq_sum"] + resolved_wu * resolved_wu < 2**64, "invalid_number")
    if resolved_ib is not None:
        require(wl["input_bytes_sum"] + resolved_ib < 2**64, "invalid_number")

    state["steps"]["started"] += 1
    state["steps"]["in_flight"] = 1
    state["active_step"] = fresh_active_step(
        state["steps"]["started"],
        owner=owner,
        difficulty=resolved_diff,
        work_units=resolved_wu,
        input_scope_bytes=resolved_ib,
        task_kind=resolved_kind,
    )
    state["strata"][resolved_diff]["started"] += 1
    state["strata"][resolved_diff]["in_flight"] = 1
    wl["task_kinds"][resolved_kind] += 1
    trow = wl["by_difficulty"][resolved_diff]
    if resolved_wu is None:
        wl["work_units_missing"] += 1
        wl["work_units_buckets"]["unmeasured"] += 1
        trow["work_units_missing"] += 1
    else:
        wl["work_units_measured"] += 1
        wl["work_units_sum"] += resolved_wu
        wl["work_units_sq_sum"] += resolved_wu * resolved_wu
        wl["work_units_min"] = (
            resolved_wu if wl["work_units_min"] is None else min(wl["work_units_min"], resolved_wu)
        )
        wl["work_units_max"] = (
            resolved_wu if wl["work_units_max"] is None else max(wl["work_units_max"], resolved_wu)
        )
        wl["work_units_buckets"][work_unit_bucket(resolved_wu)] += 1
        trow["work_units_measured"] += 1
        trow["work_units_sum"] += resolved_wu
    if resolved_ib is None:
        wl["input_bytes_missing"] += 1
        wl["input_bytes_buckets"]["unmeasured"] += 1
        trow["input_bytes_missing"] += 1
    else:
        wl["input_bytes_measured"] += 1
        wl["input_bytes_sum"] += resolved_ib
        wl["input_bytes_min"] = (
            resolved_ib if wl["input_bytes_min"] is None else min(wl["input_bytes_min"], resolved_ib)
        )
        wl["input_bytes_max"] = (
            resolved_ib if wl["input_bytes_max"] is None else max(wl["input_bytes_max"], resolved_ib)
        )
        wl["input_bytes_buckets"][byte_scope_bucket(resolved_ib)] += 1
        trow["input_bytes_measured"] += 1
        trow["input_bytes_sum"] += resolved_ib
    state["last"] = max(state["last"], day)


def _open_in_flight_slot(
    active: dict[str, Any],
    *,
    group: str,
    purpose: str,
) -> int:
    call_seq = active["call_seq"] + 1
    active["call_seq"] = call_seq
    active["in_flight_slots"][str(call_seq)] = {
        "group": group,
        "purpose": purpose,
        "prior_ms": active["min_wall_duration_ms"],
    }
    total_in_flight = active["in_flight_calls"] + active["external_in_flight"]
    if total_in_flight > active["peak_in_flight_calls"]:
        active["peak_in_flight_calls"] = total_in_flight
    return call_seq


def _lookup_in_flight_slot(
    active: dict[str, Any],
    *,
    expected_call_seq: int,
    expected_group: str,
) -> tuple[str, dict[str, Any]]:
    require(expected_call_seq is not None, "missing_call_seq")
    seq = number(expected_call_seq)
    require(seq >= 1, "invalid_number")
    slots = active["in_flight_slots"]
    key = str(seq)
    if key not in slots:
        if seq <= active["call_seq"]:
            raise Refusal("stale_call_lease")
        raise Refusal(
            "no_external_call_in_flight" if expected_group == "external" else "no_call_in_flight"
        )
    slot = slots[key]
    require(slot["group"] == expected_group, "call_group_mismatch")
    return key, slot


def apply_call_before(
    state: dict[str, Any],
    group: str,
    purpose: str,
    reason: str,
    switch: str,
    *,
    collected: bool,
    expected_step_seq: int,
    expected_owner: str = "manual",
    day: int,
) -> int:
    require(state["last"] <= day < state["start"] + 30, "outside_window")
    active = _require_active_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    require(group in ALL_CALL_GROUPS, "invalid_group")
    if group == "other":
        state["other_broxy"]["calls"] += 1
        state["other_broxy"]["in_flight"] += 1
        active["broxy_calls"] += 1
        if collected:
            active["collected_calls"] += 1
        active["other_broxy_calls"] += 1
        active["in_flight_calls"] += 1
        active["in_flight_by_group"]["other"] += 1
        call_seq = _open_in_flight_slot(active, group="other", purpose="none")
        state["last"] = max(state["last"], day)
        return call_seq
    require(purpose in PURPOSE and reason in REASON and switch in SWITCH, "invalid_labels")
    row = state["groups"][group]
    row["calls"] += 1
    row["in_flight"] += 1
    if not collected:
        row["uncollected_calls"] += 1
    state["purpose"][purpose]["calls"] += 1
    state["reason"][reason] += 1
    state["mode_switch"][switch] += 1
    if purpose == "retry":
        state["retry_reason"][reason] += 1
    elif purpose == "drill":
        state["drill_reason"][reason] += 1
    if group == "logs":
        state["log_purpose"][purpose] += 1
        state["log_reason"][reason] += 1
        state["log_mode_switch"][switch] += 1
        state["log_drill"][_pilot.drill(purpose, reason)] += 1
        if purpose == "retry":
            state["log_retry_reason"][reason] += 1
        elif purpose == "drill":
            state["log_drill_reason"][reason] += 1
    active["broxy_calls"] += 1
    if collected:
        active["collected_calls"] += 1
    active["eff_calls"] += 1
    if group == "logs":
        active["log_reads"] += 1
    elif group == "raw":
        active["raw_calls"] += 1
    if switch == "to_raw":
        active["raw_switch_calls"] += 1
    if not is_legacy_arm_state(state) and purpose in ("retry", "drill") and reason in FORCED_REWORK:
        active["forced_rework_calls"] += 1
    active["in_flight_calls"] += 1
    active["in_flight_by_group"][group] += 1
    call_seq = _open_in_flight_slot(active, group=group, purpose=purpose)
    state["last"] = max(state["last"], day)
    return call_seq


def apply_call_after(
    state: dict[str, Any],
    group: str,
    outcome: str,
    *,
    purpose: str | None = None,
    output_bytes: int | None = None,
    duration_ms: int | None = None,
    expected_step_seq: int,
    expected_call_seq: int,
    expected_owner: str = "manual",
    day: int,
) -> None:
    require(day >= state["last"], "outside_window")
    active = _require_active_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    require(group in ALL_CALL_GROUPS, "invalid_group")
    require(outcome in OUTCOMES, "invalid_outcome")
    slot_key, slot = _lookup_in_flight_slot(
        active, expected_call_seq=expected_call_seq, expected_group=group
    )
    row = state["other_broxy"] if group == "other" else state["groups"][group]
    require(row["in_flight"] > 0 and active["in_flight_by_group"][group] > 0, "no_call_in_flight")
    if output_bytes is not None:
        number(output_bytes)
    if duration_ms is not None:
        number(duration_ms)
    if group != "other":
        if purpose is not None:
            require(
                purpose in PURPOSE
                and purpose == slot["purpose"]
                and state["purpose"][purpose]["calls"] > 0,
                "invalid_labels",
            )
        elif output_bytes is not None and output_bytes > 0:
            raise Refusal("invalid_labels")
    del active["in_flight_slots"][slot_key]
    row["in_flight"] -= 1
    row[outcome] += 1
    if not is_legacy_arm_state(state) and outcome in ("partial", "failed", "unknown"):
        active["incomplete_delivery_calls"] += 1
    active["in_flight_calls"] -= 1
    active["in_flight_by_group"][group] -= 1
    if output_bytes is None:
        row["unmeasured_output_calls"] += 1
        active["broxy_unmeasured_output_calls"] += 1
    else:
        row["observed_output_bytes"] += output_bytes
        active["broxy_output_bytes"] += output_bytes
        if group != "other" and output_bytes > 0:
            assert purpose is not None
            state["purpose"][purpose]["observed_output_bytes"] += output_bytes
    if duration_ms is None:
        row["duration_missing_calls"] += 1
        active["broxy_duration_missing_calls"] += 1
    else:
        row["duration_measured_calls"] += 1
        row["broxy_duration_ms_sum"] += duration_ms
        active["broxy_duration_ms"] += duration_ms
        if duration_ms > active["max_call_duration_ms"]:
            active["max_call_duration_ms"] = duration_ms
        candidate_wall = slot["prior_ms"] + duration_ms
        if candidate_wall > active["min_wall_duration_ms"]:
            active["min_wall_duration_ms"] = candidate_wall
    state["last"] = max(state["last"], day)


def apply_external_call_before(
    state: dict[str, Any],
    *,
    expected_step_seq: int,
    expected_owner: str = "manual",
    day: int,
) -> int:
    require(state["bypass_observability"] == "controller_observed", "bypass_unobserved")
    require(state["last"] <= day < state["start"] + 30, "outside_window")
    active = _require_active_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    ext = state["external_calls"]
    ext["calls"] += 1
    ext["unmeasured_output_calls"] += 1
    ext["duration_missing_calls"] += 1
    active["external_calls"] += 1
    active["external_in_flight"] += 1
    active["external_unmeasured_output_calls"] += 1
    active["external_duration_missing_calls"] += 1
    call_seq = _open_in_flight_slot(active, group="external", purpose="none")
    state["last"] = max(state["last"], day)
    return call_seq


def apply_external_call_after(
    state: dict[str, Any],
    *,
    output_bytes: int | None = None,
    duration_ms: int | None = None,
    expected_step_seq: int,
    expected_call_seq: int,
    expected_owner: str = "manual",
    day: int,
) -> None:
    require(state["bypass_observability"] == "controller_observed", "bypass_unobserved")
    require(day >= state["last"], "outside_window")
    active = _require_active_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    slot_key, slot = _lookup_in_flight_slot(
        active, expected_call_seq=expected_call_seq, expected_group="external"
    )
    require(active["external_in_flight"] > 0, "no_external_call_in_flight")
    if output_bytes is not None:
        number(output_bytes)
    if duration_ms is not None:
        number(duration_ms)
    del active["in_flight_slots"][slot_key]
    ext = state["external_calls"]
    active["external_in_flight"] -= 1
    if output_bytes is not None:
        ext["unmeasured_output_calls"] -= 1
        ext["observed_output_bytes"] += output_bytes
        active["external_unmeasured_output_calls"] -= 1
        active["external_output_bytes"] += output_bytes
    if duration_ms is not None:
        ext["duration_missing_calls"] -= 1
        ext["duration_measured_calls"] += 1
        ext["duration_ms_sum"] += duration_ms
        active["external_duration_missing_calls"] -= 1
        active["external_duration_ms"] += duration_ms
        if duration_ms > active["max_call_duration_ms"]:
            active["max_call_duration_ms"] = duration_ms
        candidate_wall = slot["prior_ms"] + duration_ms
        if candidate_wall > active["min_wall_duration_ms"]:
            active["min_wall_duration_ms"] = candidate_wall
    state["last"] = max(state["last"], day)


def apply_mark_step_incomplete(
    state: dict[str, Any],
    *,
    expected_step_seq: int,
    expected_owner: str = "controller",
    day: int,
) -> None:
    """Durably taint the active step so neither in-process nor restarted callers may finish it."""
    require(day >= state["last"], "outside_window")
    active = _require_active_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    active["accounting_complete"] = False
    state["last"] = max(state["last"], day)


def apply_record_side_effect_repeat(
    state: dict[str, Any],
    *,
    count: int = 1,
    expected_step_seq: int,
    expected_owner: str = "manual",
    day: int,
) -> None:
    """Durably latch one or more observed repeated side effects on the active step."""
    require(not is_legacy_arm_state(state), "side_effects_unobserved")
    require(state["side_effect_observability"] == "controller_observed", "side_effects_unobserved")
    require(day >= state["last"], "outside_window")
    require(number(count) >= 1, "invalid_number")
    active = _require_active_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    require(active["repeated_effects"] + count < 2**64, "invalid_number")
    active["repeated_effects"] += count
    state["last"] = max(state["last"], day)


def _check_expected_snapshot(
    active: dict[str, Any],
    expected_snapshot: Mapping[str, Any],
) -> None:
    require(
        isinstance(expected_snapshot, Mapping)
        and set(expected_snapshot.keys()) == EXPECTED_SNAPSHOT_KEYS,
        "incomplete_step_accounting",
    )
    for key in (
        "broxy_calls",
        "collected_calls",
        "eff_calls",
        "log_reads",
        "raw_calls",
        "raw_switch_calls",
        "other_broxy_calls",
        "external_calls",
        "broxy_duration_missing_calls",
        "max_call_duration_ms",
    ):
        require(active[key] == number(expected_snapshot[key]), "incomplete_step_accounting")
    require(
        active["broxy_output_bytes"] + active["external_output_bytes"]
        == number(expected_snapshot["observed_output_bytes"]),
        "incomplete_step_accounting",
    )
    require(
        active["broxy_unmeasured_output_calls"] + active["external_unmeasured_output_calls"]
        == number(expected_snapshot["unmeasured_output_calls"]),
        "incomplete_step_accounting",
    )
    exp_dur = expected_snapshot["broxy_duration_ms"]
    if exp_dur is None:
        require(active["broxy_duration_missing_calls"] > 0, "incomplete_step_accounting")
    else:
        require(
            active["broxy_duration_missing_calls"] == 0
            and active["broxy_duration_ms"] == number(exp_dur),
            "incomplete_step_accounting",
        )


def apply_finish_step(
    state: dict[str, Any],
    *,
    outcome: str,
    verification: str,
    ack: str,
    recovered_cause: str = "none",
    side_effect: str | None = None,
    repeated_effect_count: int = 0,
    zero_read: bool | None = None,
    zero_broxy_call: bool | None = None,
    had_raw_fallback: bool | None = None,
    had_external_calls: bool | None = None,
    wall_duration_ms: int | None = None,
    tokens: tuple[int, int, int] | None = None,
    expected_step_seq: int,
    expected_owner: str = "manual",
    expected_snapshot: Mapping[str, Any] | None = None,
    day: int,
) -> None:
    require(day >= state["last"], "outside_window")
    active = _require_active_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    require(active["accounting_complete"], "incomplete_step_accounting")
    require(
        active["in_flight_calls"] == 0 and active["external_in_flight"] == 0,
        "call_in_flight",
    )
    if active["owner"] == "controller":
        require(expected_snapshot is not None, "incomplete_step_accounting")
    if expected_snapshot is not None:
        _check_expected_snapshot(active, expected_snapshot)

    require(outcome in STEPS, "invalid_outcome")
    require(verification in VERIFICATIONS, "invalid_verification")
    require(ack in STEP_ACKS, "invalid_ack")
    legacy = is_legacy_arm_state(state)
    if outcome == "recovered":
        require(recovered_cause in RECOVERED_CAUSES, "invalid_recovered_cause")
        if not legacy and active["forced_rework_calls"] > 0:
            require(
                recovered_cause in ("broxy_forced", "mixed"),
                "inconsistent_recovered_cause",
            )
    else:
        require(recovered_cause == "none", "invalid_recovered_cause")

    side_effect_mode = "unobserved" if legacy else state["side_effect_observability"]
    rep_count = number(repeated_effect_count)
    active_repeats = 0 if legacy else active["repeated_effects"]
    if side_effect_mode == "unobserved":
        require(side_effect in (None, "not_observed"), "side_effects_unobserved")
        require(rep_count == 0, "side_effects_unobserved")
        resolved_side_effect = "not_observed"
        resolved_rep_count = 0
    else:
        if side_effect is None:
            if active_repeats > 0:
                resolved_side_effect = "repeated"
            elif rep_count > 0:
                raise Refusal("inconsistent_side_effect")
            else:
                resolved_side_effect = "unknown"
        else:
            require(
                isinstance(side_effect, str) and side_effect in ("clean", "repeated", "unknown"),
                "invalid_side_effect",
            )
            resolved_side_effect = side_effect
        if active_repeats > 0:
            require(resolved_side_effect == "repeated", "inconsistent_side_effect")
        if resolved_side_effect == "repeated":
            if rep_count == 0:
                resolved_rep_count = max(1, active_repeats)
            else:
                require(rep_count >= max(1, active_repeats), "inconsistent_side_effect")
                resolved_rep_count = rep_count
        else:
            require(rep_count == 0 and active_repeats == 0, "inconsistent_side_effect")
            resolved_rep_count = 0

    actual_zero_broxy = active["broxy_calls"] == 0
    # An empty step can still be reported explicitly. The converse is invalid.
    require(ack != "skipped_empty" or actual_zero_broxy, "invalid_ack")
    actual_zero_read = active["log_reads"] == 0
    actual_raw_fallback = active["raw_calls"] > 0 or active["raw_switch_calls"] > 0
    actual_external_calls = active["external_calls"] > 0

    for passed, actual in (
        (zero_broxy_call, actual_zero_broxy),
        (zero_read, actual_zero_read),
        (had_raw_fallback, actual_raw_fallback),
        (had_external_calls, actual_external_calls),
    ):
        if passed is not None:
            require(isinstance(passed, bool) and passed is actual, "inconsistent_step_flags")

    if actual_external_calls:
        require(state["bypass_observability"] == "controller_observed", "bypass_unobserved")
    if wall_duration_ms is not None:
        number(wall_duration_ms)
        require(
            wall_duration_ms >= active["min_wall_duration_ms"],
            "inconsistent_step_duration",
        )
    if tokens is not None:
        require(state["token_truth"] != "unmeasured", "tokens_unmeasured")
        require(isinstance(tokens, tuple) and len(tokens) == 3, "invalid_tokens")
        for val in tokens:
            number(val)

    steps = state["steps"]
    steps["in_flight"] = 0
    steps["finished"] += 1
    if actual_zero_read:
        steps["zero_read"] += 1
        state["zero_read_by_verification"][verification] += 1
    if actual_zero_broxy:
        steps["zero_broxy_call"] += 1
        state["zero_broxy_call_by_verification"][verification] += 1
    if actual_raw_fallback:
        steps["with_raw_fallback"] += 1
    if actual_external_calls:
        steps["with_external_calls"] += 1

    state["outcomes"][outcome] += 1
    state["ack"][ack] += 1
    state["outcome_by_ack"][outcome][ack] += 1
    state["verification"][verification] += 1
    state["outcome_by_verification"][outcome][verification] += 1
    if outcome == "recovered":
        state["recovered_causes"][recovered_cause] += 1
        state["recovered_causes_by_verification"][recovered_cause][verification] += 1

    if not legacy:
        se = state["side_effects"]
        se[resolved_side_effect] += 1
        if resolved_side_effect == "repeated":
            se["repeat_events"] += resolved_rep_count
            if verification == "verified_correct":
                se["repeated_on_verified_correct"] += 1

        srow = state["strata"][active["difficulty"]]
        srow["in_flight"] = 0
        srow["finished"] += 1
        srow[verification] += 1
        if outcome in ("first_pass", "recovered") and verification == "verified_wrong":
            srow["false_pass"] += 1
        if outcome in ("abandoned", "unresolved", "unknown"):
            srow["unfinished_outcomes"] += 1
        if outcome == "recovered":
            if recovered_cause in ("broxy_forced", "mixed"):
                srow["broxy_forced_recovered"] += 1
            elif recovered_cause == "unknown_cause":
                srow["recovered_unknown_cause"] += 1
        if actual_zero_read:
            srow["zero_read"] += 1
        if actual_zero_broxy:
            srow["zero_broxy_call"] += 1
        if actual_raw_fallback:
            srow["raw_fallback"] += 1
        if resolved_side_effect == "repeated":
            srow["repeated_effect_steps"] += 1
        elif resolved_side_effect == "unknown":
            srow["side_effect_unknown_steps"] += 1
        srow["output_bytes_sum"] += active["broxy_output_bytes"] + active["external_output_bytes"]
        if (
            active["broxy_unmeasured_output_calls"]
            + active["external_unmeasured_output_calls"]
            + active["incomplete_delivery_calls"]
            > 0
        ):
            srow["output_unmeasured_steps"] += 1
        srow["calls_sum"] += active["broxy_calls"] + active["external_calls"]
        if wall_duration_ms is None:
            srow["wall_missing"] += 1
        else:
            srow["wall_ms_sum"] += wall_duration_ms
        srow["forced_rework_calls"] += active["forced_rework_calls"]

    timing = state["timing"]
    bucket = duration_bucket(wall_duration_ms)
    timing["step_buckets"][bucket] += 1
    if wall_duration_ms is None:
        timing["step_missing"] += 1
    else:
        timing["step_measured"] += 1
        timing["step_wall_ms_sum"] += wall_duration_ms
    if verification == "verified_correct":
        timing["verified_correct_buckets"][bucket] += 1
        if wall_duration_ms is None:
            timing["verified_correct_missing"] += 1
        else:
            timing["verified_correct_measured"] += 1
            timing["verified_correct_wall_ms_sum"] += wall_duration_ms

    tok = state["tokens"]
    if tokens is None:
        tok["missing_steps"] += 1
    else:
        tok["measured_steps"] += 1
        tok["prompt_uncached_tokens"] += tokens[0]
        tok["cached_input_tokens"] += tokens[1]
        tok["output_tokens"] += tokens[2]

    state["active_step"] = None
    state["last"] = max(state["last"], day)


def apply_expire_step(
    state: dict[str, Any],
    day: int,
    *,
    expected_step_seq: int,
) -> None:
    require(day >= state["last"], "outside_window")
    require(day >= state["start"] + 30, "window_open")
    active = _require_active_step(state, expected_step_seq=expected_step_seq)
    if not is_legacy_arm_state(state):
        srow = state["strata"][active["difficulty"]]
        srow["in_flight"] = 0
        srow["expired"] += 1
        if active["repeated_effects"] > 0:
            state["side_effects"]["expired_repeated"] += 1
            state["side_effects"]["expired_repeat_events"] += active["repeated_effects"]
    state["steps"]["in_flight"] = 0
    state["steps"]["expired"] += 1
    state["active_step"] = None
    state["last"] = max(state["last"], day)
