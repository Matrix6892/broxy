"""Pure Sans-I/O schema, causal-chain classifier, and invariants for fact observation.

Localizes verifiable pre-call questions across four concrete pipeline stages
(source -> broxy_first -> client_visible -> final_answer) into a closed 7-way
partition (`new_question`, `absent_in_source`, `lost_in_filter`,
`lost_in_client`, `delivered_not_used`, `success`, `unknown`) and stores ONLY
closed joint integer sums and whole UTC day numbers.

Never stores texts, IDs, keys, predicates, patterns, paths, handles, exact
timestamps, or hashes of any user or command content.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

if __package__:
    from . import pilot as _pilot
    from .step_schema import VERIFICATIONS
else:
    import pilot as _pilot  # type: ignore[no-redef]
    from step_schema import VERIFICATIONS  # type: ignore[no-redef]


FACT_VERSION = 1
FACT_FILE = "pilot-facts-v1.json"
MAX_FACT_LEDGER_BYTES = 32 * 1024

FACT_ARMS = ("control", "variant", "standalone")
FACT_SAMPLES = ("lab", "live")
FACT_OWNERS = ("controller", "manual")

STAGE_NAMES = (
    "source",
    "broxy_first",
    "client_visible",
    "final_answer",
)

STAGE_STATES = (
    "present",
    "absent",
    "unknown",
)

CHAIN_OUTCOMES = (
    "new_question",
    "absent_in_source",
    "lost_in_filter",
    "lost_in_client",
    "delivered_not_used",
    "success",
    "unknown",
)

NON_FILTER_PROVEN_OUTCOMES = frozenset((
    "new_question",
    "absent_in_source",
    "lost_in_client",
    "delivered_not_used",
    "success",
))

PRE_CALL_OUTCOMES = tuple(o for o in CHAIN_OUTCOMES if o != "new_question")

DETAIL_CLAIMS = (
    "missing_detail",
    "other_forced",
    "non_forced",
    "unknown_claim",
)

UNKNOWN_REASONS = (
    "unverifiable_question",
    "source_unobserved",
    "broxy_first_unobserved",
    "client_visible_unobserved",
    "final_answer_unobserved",
    "incomplete_capture",
    "evaluator_error",
    "stage_inversion",
    "step_incomplete",
)

# Reasons where Broxy's first output was cleanly proven `present` (and not
# contradicted by `source=absent`), so the filter is provably NOT where the
# fact was lost even though downstream stages remain unknown.
FILTER_EXONERATED_UNKNOWN_REASONS = frozenset((
    "client_visible_unobserved",
    "final_answer_unobserved",
))

# Reasons where a filter loss cannot be ruled out fail-closed.
FILTER_POSSIBLE_UNKNOWN_REASONS = frozenset(UNKNOWN_REASONS) - FILTER_EXONERATED_UNKNOWN_REASONS

# Reasons where both Broxy's first output AND client-visible output were cleanly
# proven `present`, so neither filter nor client lost the fact.
CLIENT_EXONERATED_UNKNOWN_REASONS = frozenset((
    "final_answer_unobserved",
))

BROXY_DELIVERIES = (
    "complete",
    "partial",
    "failed",
    "unknown",
    "no_broxy_call",
)

FACT_TOP_KEYS = frozenset((
    "version",
    "sample",
    "arm",
    "start",
    "last",
    "steps",
    "checks",
    "outcomes",
    "claims",
    "outcome_by_claim",
    "unknown_reasons",
    "unknown_by_claim",
    "stage_counts",
    "outcome_by_source",
    "outcome_by_answer",
    "outcome_by_broxy_delivery",
    "outcome_by_step_verification",
    "active_step",
))

FACT_STEP_KEYS = frozenset((
    "started",
    "finished",
    "in_flight",
    "expired",
    "with_declared_condition",
    "without_declared_condition",
    "with_new_question",
    "with_missing_detail_claim",
    "missing_detail_proven_filter_loss",
    "missing_detail_false_accusation",
    "missing_detail_uncertain",
    "with_proven_filter_loss",
    "with_client_loss",
    "with_delivered_not_used",
    "with_absent_in_source",
))

FACT_CHECK_KEYS = frozenset((
    "total",
    "pre_call",
    "new_question",
    "undeclared_unknown",
))

FACT_ACTIVE_STEP_KEYS = frozenset((
    "step_seq",
    "trial_step_seq",
    "owner",
    "pre_call_sealed",
    "declared_conditions",
    "new_questions",
    "accounting_complete",
))

Refusal = _pilot.Refusal
Busy = _pilot.Busy
require = _pilot.require
number = _pilot.number


@dataclass(frozen=True)
class CheckClassification:
    """Pure closed-enum localization result for one verifiable question/check."""

    outcome: str
    unknown_reason: str | None
    claim: str
    source_state: str
    broxy_first_state: str
    client_visible_state: str
    final_answer_state: str
    broxy_delivery: str
    is_new_question: bool = False
    is_undeclared_fallback: bool = False

    def __post_init__(self) -> None:
        require(self.outcome in CHAIN_OUTCOMES, "invalid_data")
        if self.outcome == "unknown":
            require(self.unknown_reason in UNKNOWN_REASONS, "invalid_data")
        else:
            require(self.unknown_reason is None, "invalid_data")
        require(self.claim in DETAIL_CLAIMS, "invalid_claim")
        for st in (
            self.source_state,
            self.broxy_first_state,
            self.client_visible_state,
            self.final_answer_state,
        ):
            require(st in STAGE_STATES, "invalid_data")
        require(self.broxy_delivery in BROXY_DELIVERIES, "invalid_data")
        require(type(self.is_new_question) is bool, "invalid_data")
        require(type(self.is_undeclared_fallback) is bool, "invalid_data")
        if self.is_new_question:
            require(self.outcome == "new_question" and not self.is_undeclared_fallback, "invalid_data")
            require(
                self.source_state == "unknown"
                and self.broxy_first_state == "unknown"
                and self.client_visible_state == "unknown"
                and self.final_answer_state == "unknown",
                "invalid_data",
            )
        if self.is_undeclared_fallback:
            require(
                self.outcome == "unknown" and self.unknown_reason == "unverifiable_question",
                "invalid_data",
            )


def classify_chain(
    *,
    source: str,
    broxy_first: str,
    client_visible: str,
    final_answer: str,
    declared_before_first_call: bool = True,
    verifiable: bool = True,
    source_incomplete_capture: bool = False,
    broxy_first_incomplete_capture: bool = False,
    evaluator_error: bool = False,
    step_incomplete: bool = False,
) -> tuple[str, str | None]:
    """Deterministically localize a single question across the 4-stage pipeline.

    Returns `(outcome, unknown_reason)` where `unknown_reason` is non-None iff
    `outcome == "unknown"`.

    Soundness rules:
    1. Any post-call question (`declared_before_first_call=False`) is strictly
       `new_question` and can never blame the initial filter.
    2. Unverifiable questions, incomplete step accounting, and evaluator errors
       fail closed to `unknown`.
    3. Monotonicity across `source -> broxy_first -> client_visible` is checked
       explicitly: if an earlier stage proved `absent` while a later filter/client
       stage proved `present`, fail closed to `unknown("stage_inversion")`.
    4. `lost_in_filter` requires proof of BOTH `source == "present"` and
       `broxy_first == "absent"` (without client inversion).
    5. `absent_in_source` requires proof of `source == "absent"` (without
       broxy/client inversion).
    6. `lost_in_client`, `delivered_not_used`, and `success` require
       `broxy_first == "present"` (and `source != "absent"`), enabling real
       zero-rerun localization even when raw source cannot be tapped.
    7. When `source == "unknown"` and `broxy_first == "absent"`, `absent_in_source`
       and `lost_in_filter` are indistinguishable without re-running the command,
       so the result is strictly `unknown("source_unobserved")`.
    """
    require(type(declared_before_first_call) is bool, "invalid_data")
    require(type(verifiable) is bool, "invalid_data")
    require(type(source_incomplete_capture) is bool, "invalid_data")
    require(type(broxy_first_incomplete_capture) is bool, "invalid_data")
    require(type(evaluator_error) is bool, "invalid_data")
    require(type(step_incomplete) is bool, "invalid_data")
    for st in (source, broxy_first, client_visible, final_answer):
        require(st in STAGE_STATES, "invalid_data")

    if not declared_before_first_call:
        return "new_question", None
    if not verifiable:
        return "unknown", "unverifiable_question"
    if step_incomplete:
        return "unknown", "step_incomplete"
    if evaluator_error:
        return "unknown", "evaluator_error"

    # Monotonicity checks on source -> broxy_first -> client_visible.
    if source == "absent" and (broxy_first == "present" or client_visible == "present"):
        return "unknown", "stage_inversion"
    if broxy_first == "absent" and client_visible == "present":
        return "unknown", "stage_inversion"

    # Stage 1: absent in source (not contradicted by broxy_first or client_visible).
    if source == "absent":
        return "absent_in_source", None

    # Stage 2: lost in Broxy filter (proven present in source, absent in first Broxy output).
    if source == "present" and broxy_first == "absent":
        return "lost_in_filter", None

    # Source unobserved + Broxy absent => indistinguishable without re-running command.
    if source == "unknown" and broxy_first == "absent":
        if source_incomplete_capture:
            return "unknown", "incomplete_capture"
        return "unknown", "source_unobserved"

    # Broxy first output unobserved => cannot determine whether filter kept or dropped fact.
    if broxy_first == "unknown":
        if broxy_first_incomplete_capture:
            return "unknown", "incomplete_capture"
        return "unknown", "broxy_first_unobserved"

    # Here source in {"present", "unknown"} and broxy_first == "present".
    if client_visible == "absent":
        return "lost_in_client", None
    if client_visible == "unknown":
        return "unknown", "client_visible_unobserved"

    # Here broxy_first == "present" and client_visible == "present".
    if final_answer == "absent":
        return "delivered_not_used", None
    if final_answer == "present":
        return "success", None
    return "unknown", "final_answer_unobserved"


def fresh_active_fact_step(
    step_seq: int,
    *,
    owner: str = "controller",
    trial_step_seq: int | None = None,
) -> dict[str, Any]:
    require(number(step_seq) >= 1, "invalid_data")
    if trial_step_seq is not None:
        require(number(trial_step_seq) >= 1, "invalid_data")
    require(owner in FACT_OWNERS, "invalid_config")
    return {
        "step_seq": step_seq,
        "trial_step_seq": trial_step_seq,
        "owner": owner,
        "pre_call_sealed": False,
        "declared_conditions": 0,
        "new_questions": 0,
        "accounting_complete": True,
    }


def fresh_fact_state(
    sample: str,
    arm: str,
    day: int,
) -> dict[str, Any]:
    require(sample in FACT_SAMPLES, "wrong_sample")
    require(arm in FACT_ARMS, "invalid_arm")
    number(day)
    return {
        "version": FACT_VERSION,
        "sample": sample,
        "arm": arm,
        "start": day,
        "last": day,
        "steps": dict.fromkeys(sorted(FACT_STEP_KEYS), 0),
        "checks": dict.fromkeys(sorted(FACT_CHECK_KEYS), 0),
        "outcomes": dict.fromkeys(CHAIN_OUTCOMES, 0),
        "claims": dict.fromkeys(DETAIL_CLAIMS, 0),
        "outcome_by_claim": {
            o: dict.fromkeys(DETAIL_CLAIMS, 0) for o in CHAIN_OUTCOMES
        },
        "unknown_reasons": dict.fromkeys(UNKNOWN_REASONS, 0),
        "unknown_by_claim": {
            r: dict.fromkeys(DETAIL_CLAIMS, 0) for r in UNKNOWN_REASONS
        },
        "stage_counts": {
            st: dict.fromkeys(STAGE_STATES, 0) for st in STAGE_NAMES
        },
        "outcome_by_source": {
            o: dict.fromkeys(STAGE_STATES, 0) for o in CHAIN_OUTCOMES
        },
        "outcome_by_answer": {
            o: dict.fromkeys(STAGE_STATES, 0) for o in CHAIN_OUTCOMES
        },
        "outcome_by_broxy_delivery": {
            o: dict.fromkeys(BROXY_DELIVERIES, 0) for o in CHAIN_OUTCOMES
        },
        "outcome_by_step_verification": {
            o: dict.fromkeys(VERIFICATIONS, 0) for o in CHAIN_OUTCOMES
        },
        "active_step": None,
    }


def _check_int_map(
    obj: Any,
    expected_keys: set[str] | frozenset[str],
    message: str = "invalid_data",
) -> None:
    require(type(obj) is dict and obj.keys() == set(expected_keys), message)
    for v in obj.values():
        number(v)


def _check_matrix(
    obj: Any,
    row_keys: Sequence[str],
    col_keys: Sequence[str],
    row_totals: Mapping[str, int],
    col_totals: Mapping[str, int] | None = None,
) -> None:
    require(type(obj) is dict and obj.keys() == set(row_keys), "invalid_data")
    col_set = set(col_keys)
    for r in row_keys:
        _check_int_map(obj[r], col_set)
        require(sum(obj[r].values()) == row_totals[r], "invalid_data")
    if col_totals is not None:
        for c in col_keys:
            require(sum(obj[r][c] for r in row_keys) == col_totals[c], "invalid_data")


def validate_fact_state(state: Any, sample: str, arm: str) -> None:
    """Enforce every structural, privacy, and algebraic invariant on pilot-facts-v1.json."""
    require(type(state) is dict and state.keys() == FACT_TOP_KEYS, "invalid_data")
    require(number(state["version"]) == FACT_VERSION, "invalid_data")
    require(state["sample"] == sample, "wrong_sample")
    require(state["arm"] == arm, "wrong_arm")
    require(number(state["start"]) <= number(state["last"]), "invalid_data")

    steps = state["steps"]
    _check_int_map(steps, FACT_STEP_KEYS)
    require(steps["in_flight"] in (0, 1))
    require(steps["started"] == steps["finished"] + steps["in_flight"] + steps["expired"])
    finished = steps["finished"]
    require(steps["with_declared_condition"] + steps["without_declared_condition"] == finished)
    require(steps["with_new_question"] <= finished)
    require(steps["with_missing_detail_claim"] <= finished)
    require(
        steps["missing_detail_proven_filter_loss"]
        + steps["missing_detail_false_accusation"]
        + steps["missing_detail_uncertain"]
        == steps["with_missing_detail_claim"]
    )
    require(steps["missing_detail_proven_filter_loss"] <= steps["with_proven_filter_loss"] <= finished)
    require(steps["with_client_loss"] <= finished)
    require(steps["with_delivered_not_used"] <= finished)
    require(steps["with_absent_in_source"] <= finished)

    checks = state["checks"]
    _check_int_map(checks, FACT_CHECK_KEYS)
    require(
        checks["pre_call"] + checks["new_question"] + checks["undeclared_unknown"]
        == checks["total"]
    )
    total_checks = checks["total"]

    outcomes = state["outcomes"]
    _check_int_map(outcomes, set(CHAIN_OUTCOMES))
    require(sum(outcomes.values()) == total_checks)
    require(checks["new_question"] == outcomes["new_question"])

    claims = state["claims"]
    _check_int_map(claims, set(DETAIL_CLAIMS))
    require(sum(claims.values()) == total_checks)

    _check_matrix(
        state["outcome_by_claim"],
        CHAIN_OUTCOMES,
        DETAIL_CLAIMS,
        outcomes,
        claims,
    )

    unknown_reasons = state["unknown_reasons"]
    _check_int_map(unknown_reasons, set(UNKNOWN_REASONS))
    require(sum(unknown_reasons.values()) == outcomes["unknown"])
    require(checks["undeclared_unknown"] <= unknown_reasons["unverifiable_question"])

    _check_matrix(
        state["unknown_by_claim"],
        UNKNOWN_REASONS,
        DETAIL_CLAIMS,
        unknown_reasons,
        state["outcome_by_claim"]["unknown"],
    )
    require(
        checks["undeclared_unknown"]
        <= state["unknown_by_claim"]["unverifiable_question"]["missing_detail"]
    )

    non_new_checks = total_checks - outcomes["new_question"]
    stage_counts = state["stage_counts"]
    require(type(stage_counts) is dict and stage_counts.keys() == set(STAGE_NAMES), "invalid_data")
    for st in STAGE_NAMES:
        _check_int_map(stage_counts[st], set(STAGE_STATES))
        require(sum(stage_counts[st].values()) == non_new_checks)

    obs_src = state["outcome_by_source"]
    _check_matrix(obs_src, CHAIN_OUTCOMES, STAGE_STATES, outcomes)
    require(obs_src["new_question"]["present"] == 0 and obs_src["new_question"]["absent"] == 0)
    require(obs_src["absent_in_source"]["present"] == 0 and obs_src["absent_in_source"]["unknown"] == 0)
    require(obs_src["lost_in_filter"]["absent"] == 0 and obs_src["lost_in_filter"]["unknown"] == 0)
    require(obs_src["lost_in_client"]["absent"] == 0)
    require(obs_src["delivered_not_used"]["absent"] == 0)
    require(obs_src["success"]["absent"] == 0)
    for st_val in STAGE_STATES:
        require(
            sum(obs_src[o][st_val] for o in PRE_CALL_OUTCOMES)
            == stage_counts["source"][st_val]
        )

    obs_ans = state["outcome_by_answer"]
    _check_matrix(obs_ans, CHAIN_OUTCOMES, STAGE_STATES, outcomes)
    require(obs_ans["new_question"]["present"] == 0 and obs_ans["new_question"]["absent"] == 0)
    require(obs_ans["delivered_not_used"]["present"] == 0 and obs_ans["delivered_not_used"]["unknown"] == 0)
    require(obs_ans["success"]["absent"] == 0 and obs_ans["success"]["unknown"] == 0)
    for st_val in STAGE_STATES:
        require(
            sum(obs_ans[o][st_val] for o in PRE_CALL_OUTCOMES)
            == stage_counts["final_answer"][st_val]
        )

    _check_matrix(
        state["outcome_by_broxy_delivery"],
        CHAIN_OUTCOMES,
        BROXY_DELIVERIES,
        outcomes,
    )
    _check_matrix(
        state["outcome_by_step_verification"],
        CHAIN_OUTCOMES,
        VERIFICATIONS,
        outcomes,
    )

    # Cross-level step <-> check conservation laws.
    require(steps["with_declared_condition"] <= checks["pre_call"])
    require(steps["with_new_question"] <= outcomes["new_question"])
    require(steps["with_proven_filter_loss"] <= outcomes["lost_in_filter"])
    require(steps["with_client_loss"] <= outcomes["lost_in_client"])
    require(steps["with_delivered_not_used"] <= outcomes["delivered_not_used"])
    require(steps["with_absent_in_source"] <= outcomes["absent_in_source"])
    require(checks["undeclared_unknown"] <= steps["without_declared_condition"])
    require(checks["undeclared_unknown"] <= steps["with_missing_detail_claim"])
    require(checks["undeclared_unknown"] <= steps["missing_detail_uncertain"])

    # Active step validation.
    active = state["active_step"]
    if steps["in_flight"] == 0:
        require(active is None, "invalid_data")
    else:
        require(type(active) is dict and active.keys() == FACT_ACTIVE_STEP_KEYS, "invalid_data")
        require(steps["expired"] == 0, "invalid_data")
        require(number(active["step_seq"]) == steps["started"] and active["step_seq"] >= 1)
        if active["trial_step_seq"] is not None:
            require(number(active["trial_step_seq"]) >= 1)
        require(active["owner"] in FACT_OWNERS)
        require(type(active["pre_call_sealed"]) is bool)
        require(type(active["accounting_complete"]) is bool)
        number(active["declared_conditions"])
        number(active["new_questions"])
        if active["new_questions"] > 0:
            require(active["pre_call_sealed"], "invalid_data")


def _require_active_fact_step(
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
        require(expected_owner in FACT_OWNERS, "invalid_config")
        require(active["owner"] == expected_owner, "step_owner_mismatch")
    return active


def apply_fact_begin(
    state: dict[str, Any],
    day: int,
    *,
    owner: str = "controller",
    trial_step_seq: int | None = None,
    declared_conditions: int = 0,
) -> None:
    require(state["last"] <= day < state["start"] + 30, "outside_window")
    require(state["active_step"] is None and state["steps"]["in_flight"] == 0, "step_already_active")
    require(owner in FACT_OWNERS, "invalid_config")
    number(declared_conditions)
    state["steps"]["started"] += 1
    state["steps"]["in_flight"] = 1
    active = fresh_active_fact_step(
        state["steps"]["started"],
        owner=owner,
        trial_step_seq=trial_step_seq,
    )
    active["declared_conditions"] = declared_conditions
    state["active_step"] = active
    state["last"] = max(state["last"], day)


def apply_fact_declare(
    state: dict[str, Any],
    day: int,
    *,
    expected_step_seq: int,
    expected_owner: str = "controller",
    count: int = 1,
) -> None:
    require(state["last"] <= day < state["start"] + 30, "outside_window")
    require(number(count) >= 1, "invalid_number")
    active = _require_active_fact_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    require(not active["pre_call_sealed"], "pre_call_sealed")
    active["declared_conditions"] += count
    state["last"] = max(state["last"], day)


def apply_fact_seal(
    state: dict[str, Any],
    day: int,
    *,
    expected_step_seq: int,
    expected_owner: str = "controller",
) -> None:
    require(day >= state["last"], "outside_window")
    active = _require_active_fact_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    active["pre_call_sealed"] = True
    state["last"] = max(state["last"], day)


def apply_fact_new_question(
    state: dict[str, Any],
    day: int,
    *,
    expected_step_seq: int,
    expected_owner: str = "controller",
    count: int = 1,
) -> None:
    require(day >= state["last"], "outside_window")
    require(number(count) >= 1, "invalid_number")
    active = _require_active_fact_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    require(active["pre_call_sealed"], "pre_call_not_sealed")
    active["new_questions"] += count
    state["last"] = max(state["last"], day)


def apply_fact_mark_incomplete(
    state: dict[str, Any],
    day: int,
    *,
    expected_step_seq: int,
    expected_owner: str = "controller",
) -> None:
    require(day >= state["last"], "outside_window")
    active = _require_active_fact_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    active["accounting_complete"] = False
    state["last"] = max(state["last"], day)


def apply_fact_finish(
    state: dict[str, Any],
    day: int,
    *,
    expected_step_seq: int,
    expected_owner: str = "controller",
    checks: Sequence[CheckClassification],
    verification: str,
    step_had_missing_detail_claim: bool,
) -> None:
    require(day >= state["last"], "outside_window")
    active = _require_active_fact_step(
        state, expected_step_seq=expected_step_seq, expected_owner=expected_owner
    )
    require(active["accounting_complete"], "incomplete_step_accounting")
    require(verification in VERIFICATIONS, "invalid_verification")
    require(type(step_had_missing_detail_claim) is bool, "invalid_data")

    pre_call_n = 0
    new_q_n = 0
    undeclared_n = 0
    for item in checks:
        require(isinstance(item, CheckClassification), "invalid_data")
        if item.is_new_question:
            new_q_n += 1
        elif item.is_undeclared_fallback:
            undeclared_n += 1
        else:
            pre_call_n += 1

    require(pre_call_n == active["declared_conditions"], "incomplete_step_accounting")
    require(new_q_n == active["new_questions"], "incomplete_step_accounting")
    if step_had_missing_detail_claim and pre_call_n == 0 and new_q_n == 0:
        require(undeclared_n == 1, "incomplete_step_accounting")
    else:
        require(undeclared_n == 0, "incomplete_step_accounting")

    steps = state["steps"]
    steps["in_flight"] = 0
    steps["finished"] += 1
    if pre_call_n > 0:
        steps["with_declared_condition"] += 1
    else:
        steps["without_declared_condition"] += 1
    if new_q_n > 0:
        steps["with_new_question"] += 1

    has_filter_loss = any(c.outcome == "lost_in_filter" for c in checks)
    has_filter_possible_unknown = any(
        c.outcome == "unknown" and c.unknown_reason in FILTER_POSSIBLE_UNKNOWN_REASONS
        for c in checks
    )
    if has_filter_loss:
        steps["with_proven_filter_loss"] += 1
    if any(c.outcome == "lost_in_client" for c in checks):
        steps["with_client_loss"] += 1
    if any(c.outcome == "delivered_not_used" for c in checks):
        steps["with_delivered_not_used"] += 1
    if any(c.outcome == "absent_in_source" for c in checks):
        steps["with_absent_in_source"] += 1

    if step_had_missing_detail_claim:
        steps["with_missing_detail_claim"] += 1
        if has_filter_loss:
            steps["missing_detail_proven_filter_loss"] += 1
        elif has_filter_possible_unknown:
            steps["missing_detail_uncertain"] += 1
        else:
            steps["missing_detail_false_accusation"] += 1

    ch = state["checks"]
    ch["total"] += len(checks)
    ch["pre_call"] += pre_call_n
    ch["new_question"] += new_q_n
    ch["undeclared_unknown"] += undeclared_n

    for item in checks:
        o = item.outcome
        cl = item.claim
        state["outcomes"][o] += 1
        state["claims"][cl] += 1
        state["outcome_by_claim"][o][cl] += 1
        if o == "unknown":
            assert item.unknown_reason is not None
            state["unknown_reasons"][item.unknown_reason] += 1
            state["unknown_by_claim"][item.unknown_reason][cl] += 1
        if not item.is_new_question:
            state["stage_counts"]["source"][item.source_state] += 1
            state["stage_counts"]["broxy_first"][item.broxy_first_state] += 1
            state["stage_counts"]["client_visible"][item.client_visible_state] += 1
            state["stage_counts"]["final_answer"][item.final_answer_state] += 1
        state["outcome_by_source"][o][item.source_state] += 1
        state["outcome_by_answer"][o][item.final_answer_state] += 1
        state["outcome_by_broxy_delivery"][o][item.broxy_delivery] += 1
        state["outcome_by_step_verification"][o][verification] += 1

    state["active_step"] = None
    state["last"] = max(state["last"], day)


def apply_fact_expire(
    state: dict[str, Any],
    day: int,
    *,
    expected_step_seq: int,
) -> None:
    require(day >= state["last"], "outside_window")
    require(day >= state["start"] + 30, "window_open")
    _require_active_fact_step(state, expected_step_seq=expected_step_seq)
    state["steps"]["in_flight"] = 0
    state["steps"]["expired"] += 1
    state["active_step"] = None
    state["last"] = max(state["last"], day)
