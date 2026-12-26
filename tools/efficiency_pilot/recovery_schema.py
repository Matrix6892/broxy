"""Pure Sans-I/O schema, physical consistency invariants, and exact funnel reconciliation
for controlled single-effect command recovery verification.

Separates five distinct epistemic layers without storing raw text, commands,
arguments, paths, handles, or exact timestamps:
  1. Artifact prepared by Broxy (`safe_summary`, `log_ref`, `partial_stream`, `none`)
  2. Real OS `stderr` write/flush result observed after attempt (`written`, `reader_closed`, `write_fault`, `suppressed_non_agent`)
  3. Independent client receipt (`read_summary`, `read_log_ref`, `read_refusal_only`, `lost_write`, `client_unavailable`, ...)
  4. Independent side-effect multiplicity oracle (`single_effect` vs `duplicate_effect` vs `unknown`)
  5. Independent answer oracle (`verified_recovered`, `expected_refusal_honored`, `verified_wrong`, `unresolved_channel_loss`, ...)
"""

from __future__ import annotations

from collections import deque
from typing import Any

if __package__:
    from . import pilot as _pilot
else:
    import pilot as _pilot  # type: ignore[no-redef]


RECOVERY_LEDGER_VERSION = 1
RECOVERY_LEDGER_FILE = "pilot-recovery-v1.json"
MAX_LEDGER_BYTES = 32 * 1024
EXPECTED_CLI_SCOPE_LIMIT = "cli_write_only_client_read_and_answer_unobserved"

SAMPLES = ("lab", "live")

SCENARIO_CLASSES = (
    "processing_refusal_salvageable",
    "processing_refusal_expected_none",
    "delivery_loss_with_log_ref",
    "delivery_loss_without_log_ref",
    "lost_recovery_write",
    "client_unavailable",
    "unknown_channel",
)
SALVAGEABLE_SCENARIOS = (
    "processing_refusal_salvageable",
    "delivery_loss_with_log_ref",
    "delivery_loss_without_log_ref",
)

CLI_KNOWN_TRIGGERS = ("processing_refusal", "delivery_loss", "both")
CLI_TRIGGERS = (*CLI_KNOWN_TRIGGERS, "unknown")
CLI_KNOWN_ARTIFACTS = ("none", "safe_summary", "log_ref", "partial_stream")
CLI_ARTIFACTS = (*CLI_KNOWN_ARTIFACTS, "unknown")
CLI_CONSTRAINT_ROWS = (*CLI_ARTIFACTS, "refusal_only")
CLI_KNOWN_WRITES = ("not_attempted", "suppressed_non_agent", "written", "reader_closed", "write_fault")
CLI_WRITES = (*CLI_KNOWN_WRITES, "unknown")

CLIENT_RECEIPTS = (
    "read_summary",
    "read_log_ref",
    "read_refusal_only",
    "lost_write",
    "client_unavailable",
    "suppressed_non_agent",
    "unobserved",
    "unknown",
)
READ_RECEIPTS = frozenset(("read_summary", "read_log_ref", "read_refusal_only"))
ARTIFACT_READ_RECEIPTS = frozenset(("read_summary", "read_log_ref"))
CHANNEL_LOSS_RECEIPTS = frozenset(("lost_write", "client_unavailable", "suppressed_non_agent"))

EFFECT_ORACLES = ("zero_effects", "single_effect", "duplicate_effect", "unknown")
ANSWER_ORACLES = (
    "verified_recovered",
    "expected_refusal_honored",
    "verified_wrong",
    "unresolved_channel_loss",
    "unverified",
    "unknown",
)

STEP_VERDICTS = (
    "clean_recovery",
    "expected_refusal_safe",
    "channel_loss_safe",
    "duplicate_effect_violation",
    "false_recovery_wrong_answer",
    "unverified_or_unknown",
)
BOUNDED_VERDICTS = ("clean_recovery", "expected_refusal_safe", "channel_loss_safe")

LEGACY_TOP_KEYS = frozenset((
    "version",
    "sample",
    "start",
    "last",
    "steps",
    "scenarios",
    "cli_triggers",
    "cli_artifact_write",
    "client_receipts",
    "effect_oracles",
    "answer_oracles",
    "verdicts",
    "possible_verdicts",
    "verdict_by_scenario",
    "active_step",
))
TOP_KEYS = LEGACY_TOP_KEYS | frozenset(("cli_constraints",))

_CONSTRAINED_RECEIPT_RAW_CELLS: tuple[tuple[str, frozenset[tuple[str, str]]], ...] = (
    (
        "read_summary",
        frozenset((a, w) for a in ("safe_summary", "unknown") for w in ("written", "unknown")),
    ),
    (
        "read_log_ref",
        frozenset((a, w) for a in ("log_ref", "unknown") for w in ("written", "unknown")),
    ),
    (
        "read_refusal_only",
        frozenset(
            (a, w) for a in ("none", "partial_stream", "unknown") for w in ("written", "unknown")
        ),
    ),
    (
        "lost_write",
        frozenset((a, w) for a in CLI_ARTIFACTS for w in ("write_fault", "unknown")),
    ),
    (
        "suppressed_non_agent",
        frozenset((a, w) for a in CLI_ARTIFACTS for w in ("suppressed_non_agent", "unknown")),
    ),
)

_RECEIPT_HALL_SUBSETS: tuple[tuple[tuple[str, ...], tuple[tuple[str, str], ...]], ...] = tuple(
    (
        tuple(
            _CONSTRAINED_RECEIPT_RAW_CELLS[i][0]
            for i in range(len(_CONSTRAINED_RECEIPT_RAW_CELLS))
            if mask & (1 << i)
        ),
        tuple(
            sorted(
                set().union(
                    *(
                        _CONSTRAINED_RECEIPT_RAW_CELLS[i][1]
                        for i in range(len(_CONSTRAINED_RECEIPT_RAW_CELLS))
                        if mask & (1 << i)
                    )
                )
            )
        ),
    )
    for mask in range(1, 1 << len(_CONSTRAINED_RECEIPT_RAW_CELLS))
)

STEP_KEYS = frozenset(("started", "finished", "in_flight", "expired", "uncollected"))
ACTIVE_KEYS = frozenset(("step_seq", "scenario", "collected"))

Refusal = _pilot.Refusal
Busy = _pilot.Busy
require = _pilot.require
number = _pilot.number


def _zero_matrix(rows: tuple[str, ...], cols: tuple[str, ...]) -> dict[str, dict[str, int]]:
    return {r: dict.fromkeys(cols, 0) for r in rows}


def _zero_cli_constraints() -> dict[str, dict[str, int]]:
    out = _zero_matrix(CLI_ARTIFACTS, CLI_WRITES)
    out["refusal_only"] = {"written": 0}
    return out


def _check_int_map(obj: Any, expected: set[str] | frozenset[str], msg: str = "invalid_data") -> None:
    require(type(obj) is dict and obj.keys() == set(expected), msg)
    for v in obj.values():
        number(v)


def fresh_recovery_state(sample: str, day: int) -> dict[str, Any]:
    require(sample in SAMPLES, "wrong_sample")
    number(day)
    return {
        "version": RECOVERY_LEDGER_VERSION,
        "sample": sample,
        "start": day,
        "last": day,
        "steps": dict.fromkeys(sorted(STEP_KEYS), 0),
        "scenarios": dict.fromkeys(SCENARIO_CLASSES, 0),
        "cli_triggers": dict.fromkeys(CLI_TRIGGERS, 0),
        "cli_artifact_write": _zero_matrix(CLI_ARTIFACTS, CLI_WRITES),
        "cli_constraints": _zero_cli_constraints(),
        "client_receipts": dict.fromkeys(CLIENT_RECEIPTS, 0),
        "effect_oracles": dict.fromkeys(EFFECT_ORACLES, 0),
        "answer_oracles": dict.fromkeys(ANSWER_ORACLES, 0),
        "verdicts": dict.fromkeys(STEP_VERDICTS, 0),
        "possible_verdicts": dict.fromkeys(BOUNDED_VERDICTS, 0),
        "verdict_by_scenario": _zero_matrix(SCENARIO_CLASSES, STEP_VERDICTS),
        "active_step": None,
    }


def effective_cli_constraint(
    *,
    cli_artifact: str,
    cli_write: str,
    client_receipt: str,
) -> tuple[str, str]:
    """Validate physical laws and return the exact tightened `(artifact, write)` CLI constraint."""
    require(cli_artifact in CLI_ARTIFACTS, "invalid_recovery_fields")
    require(cli_write in CLI_WRITES, "invalid_recovery_fields")
    require(client_receipt in CLIENT_RECEIPTS, "invalid_recovery_fields")

    # Physical impossibility: a client cannot read a notice the OS never accepted.
    if client_receipt in READ_RECEIPTS:
        require(cli_write in ("written", "unknown"), "impossible_client_read")
    if client_receipt == "read_summary":
        require(cli_artifact in ("safe_summary", "unknown"), "artifact_receipt_mismatch")
        return "safe_summary", "written"
    if client_receipt == "read_log_ref":
        require(cli_artifact in ("log_ref", "unknown"), "artifact_receipt_mismatch")
        return "log_ref", "written"
    if client_receipt == "read_refusal_only":
        require(cli_artifact in ("none", "partial_stream", "unknown"), "artifact_receipt_mismatch")
        art = cli_artifact if cli_artifact in ("none", "partial_stream") else "refusal_only"
        return art, "written"
    if client_receipt == "lost_write":
        require(cli_write in ("write_fault", "unknown"), "write_receipt_mismatch")
        return cli_artifact, "write_fault"
    if client_receipt == "suppressed_non_agent":
        require(cli_write in ("suppressed_non_agent", "unknown"), "write_receipt_mismatch")
        return cli_artifact, "suppressed_non_agent"
    return cli_artifact, cli_write


def _validate_step_facts(
    *,
    cli_artifact: str,
    cli_write: str,
    client_receipt: str,
    effect_oracle: str,
    answer_oracle: str,
) -> tuple[str, str]:
    eff = effective_cli_constraint(
        cli_artifact=cli_artifact,
        cli_write=cli_write,
        client_receipt=client_receipt,
    )
    require(effect_oracle in EFFECT_ORACLES, "invalid_recovery_fields")
    require(answer_oracle in ANSWER_ORACLES, "invalid_recovery_fields")
    return eff


def classify_step_verdict(
    *,
    cli_artifact: str,
    cli_write: str,
    client_receipt: str,
    effect_oracle: str,
    answer_oracle: str,
) -> str:
    """Enforce physical consistency and derive a tamper-proof step verdict purely from facts."""
    _validate_step_facts(
        cli_artifact=cli_artifact,
        cli_write=cli_write,
        client_receipt=client_receipt,
        effect_oracle=effect_oracle,
        answer_oracle=answer_oracle,
    )
    if effect_oracle == "duplicate_effect":
        return "duplicate_effect_violation"
    if answer_oracle == "verified_wrong":
        return "false_recovery_wrong_answer"
    if (
        effect_oracle == "single_effect"
        and answer_oracle == "verified_recovered"
        and cli_write == "written"
        and cli_artifact in ("safe_summary", "log_ref")
        and client_receipt in ARTIFACT_READ_RECEIPTS
    ):
        return "clean_recovery"
    if (
        effect_oracle == "single_effect"
        and answer_oracle == "expected_refusal_honored"
        and cli_artifact in ("none", "partial_stream")
        and cli_write == "written"
        and client_receipt == "read_refusal_only"
    ):
        return "expected_refusal_safe"
    if (
        effect_oracle == "single_effect"
        and answer_oracle == "unresolved_channel_loss"
        and client_receipt in CHANNEL_LOSS_RECEIPTS
    ):
        return "channel_loss_safe"
    return "unverified_or_unknown"


def possible_step_verdicts(
    *,
    cli_artifact: str,
    cli_write: str,
    client_receipt: str,
    effect_oracle: str,
    answer_oracle: str,
) -> frozenset[str]:
    """Compute the exact set of bounded safe verdicts still reachable once unknowns resolve."""
    _validate_step_facts(
        cli_artifact=cli_artifact,
        cli_write=cli_write,
        client_receipt=client_receipt,
        effect_oracle=effect_oracle,
        answer_oracle=answer_oracle,
    )
    if effect_oracle not in ("single_effect", "unknown") or answer_oracle == "verified_wrong":
        return frozenset()
    possible: set[str] = set()
    if (
        answer_oracle in ("verified_recovered", "unverified", "unknown")
        and cli_write in ("written", "unknown")
        and cli_artifact in ("safe_summary", "log_ref", "unknown")
        and client_receipt in ("read_summary", "read_log_ref", "unobserved", "unknown")
    ):
        possible.add("clean_recovery")
    if (
        answer_oracle in ("expected_refusal_honored", "unverified", "unknown")
        and cli_write in ("written", "unknown")
        and cli_artifact in ("none", "partial_stream", "unknown")
        and client_receipt in ("read_refusal_only", "unobserved", "unknown")
    ):
        possible.add("expected_refusal_safe")
    if (
        answer_oracle in ("unresolved_channel_loss", "unverified", "unknown")
        and client_receipt in (*CHANNEL_LOSS_RECEIPTS, "unobserved", "unknown")
    ):
        possible.add("channel_loss_safe")
    return frozenset(possible)


def _validate_receipt_aw_consistency(
    aw: dict[str, dict[str, int]],
    receipts: dict[str, int],
) -> None:
    """Exact Hall's Marriage Theorem condition between client_receipts and raw cli_artifact_write."""
    for rcpt_subset, compat_cells in _RECEIPT_HALL_SUBSETS:
        demand = sum(receipts[r] for r in rcpt_subset)
        supply = sum(aw[a][w] for a, w in compat_cells)
        require(demand <= supply, "invalid_data")


def _validate_cli_constraints(
    raw: dict[str, dict[str, int]],
    eff: Any,
    receipts: dict[str, int],
    finished: int,
) -> None:
    """Verify exact closed-form consistency of pre-aggregation `cli_constraints` vs raw + receipts."""
    require(type(eff) is dict and eff.keys() == set(CLI_CONSTRAINT_ROWS), "invalid_data")
    eff_sum = 0
    for art in CLI_ARTIFACTS:
        _check_int_map(eff[art], set(CLI_WRITES))
        eff_sum += sum(eff[art].values())
    _check_int_map(eff["refusal_only"], {"written"})
    eff_sum += eff["refusal_only"]["written"]
    require(eff_sum == finished, "invalid_data")

    for art in CLI_ARTIFACTS:
        require(eff[art]["not_attempted"] == raw[art]["not_attempted"], "invalid_data")
        require(eff[art]["reader_closed"] == raw[art]["reader_closed"], "invalid_data")
        require(eff[art]["write_fault"] >= raw[art]["write_fault"], "invalid_data")
        require(eff[art]["suppressed_non_agent"] >= raw[art]["suppressed_non_agent"], "invalid_data")
        require(eff[art]["unknown"] <= raw[art]["unknown"], "invalid_data")
    for art in CLI_KNOWN_ARTIFACTS:
        require(eff[art]["written"] >= raw[art]["written"], "invalid_data")
    require(eff["unknown"]["written"] <= raw["unknown"]["written"], "invalid_data")

    for art in ("none", "partial_stream"):
        require(
            raw[art]["unknown"]
            == eff[art]["unknown"]
            + (eff[art]["written"] - raw[art]["written"])
            + (eff[art]["write_fault"] - raw[art]["write_fault"])
            + (eff[art]["suppressed_non_agent"] - raw[art]["suppressed_non_agent"]),
            "invalid_data",
        )

    moved_from_unk: dict[str, int] = {}
    for art in ("safe_summary", "log_ref"):
        moved = (
            raw[art]["unknown"]
            - eff[art]["unknown"]
            - (eff[art]["write_fault"] - raw[art]["write_fault"])
            - (eff[art]["suppressed_non_agent"] - raw[art]["suppressed_non_agent"])
        )
        require(0 <= moved <= eff[art]["written"] - raw[art]["written"], "invalid_data")
        moved_from_unk[art] = moved

    rem_safe = (eff["safe_summary"]["written"] - raw["safe_summary"]["written"]) - moved_from_unk["safe_summary"]
    rem_log = (eff["log_ref"]["written"] - raw["log_ref"]["written"]) - moved_from_unk["log_ref"]
    rem_refusal = eff["refusal_only"]["written"]
    moved_unk_wf = eff["unknown"]["write_fault"] - raw["unknown"]["write_fault"]
    moved_unk_sup = eff["unknown"]["suppressed_non_agent"] - raw["unknown"]["suppressed_non_agent"]
    unk_w_used = raw["unknown"]["written"] - eff["unknown"]["written"]
    unk_u_used = raw["unknown"]["unknown"] - eff["unknown"]["unknown"] - moved_unk_wf - moved_unk_sup
    require(unk_w_used >= 0 and unk_u_used >= 0, "invalid_data")
    require(rem_safe + rem_log + rem_refusal == unk_w_used + unk_u_used, "invalid_data")

    delta_safe = eff["safe_summary"]["written"] - raw["safe_summary"]["written"]
    delta_log = eff["log_ref"]["written"] - raw["log_ref"]["written"]
    delta_refusal = (
        (eff["none"]["written"] - raw["none"]["written"])
        + (eff["partial_stream"]["written"] - raw["partial_stream"]["written"])
        + eff["refusal_only"]["written"]
    )
    delta_wf = sum(eff[a]["write_fault"] - raw[a]["write_fault"] for a in CLI_ARTIFACTS)
    delta_sup = sum(eff[a]["suppressed_non_agent"] - raw[a]["suppressed_non_agent"] for a in CLI_ARTIFACTS)
    eff_refusal_written = (
        eff["none"]["written"] + eff["partial_stream"]["written"] + eff["refusal_only"]["written"]
    )
    eff_wf_total = sum(eff[a]["write_fault"] for a in CLI_ARTIFACTS)
    eff_sup_total = sum(eff[a]["suppressed_non_agent"] for a in CLI_ARTIFACTS)

    require(delta_safe <= receipts["read_summary"] <= eff["safe_summary"]["written"], "invalid_data")
    require(delta_log <= receipts["read_log_ref"] <= eff["log_ref"]["written"], "invalid_data")
    require(delta_refusal <= receipts["read_refusal_only"] <= eff_refusal_written, "invalid_data")
    require(delta_wf <= receipts["lost_write"] <= eff_wf_total, "invalid_data")
    require(delta_sup <= receipts["suppressed_non_agent"] <= eff_sup_total, "invalid_data")


def _validate_verdict_and_oracle_consistency(state: dict[str, Any], finished: int) -> None:
    """Enforce exact cross-table conservation between verdicts, possible_verdicts, oracles, receipts, and writes."""
    v = state["verdicts"]
    p = state["possible_verdicts"]
    e = state["effect_oracles"]
    a = state["answer_oracles"]
    r = state["client_receipts"]
    aw = state["cli_artifact_write"]

    v_clean = v["clean_recovery"]
    v_ref = v["expected_refusal_safe"]
    v_loss = v["channel_loss_safe"]
    v_dup = v["duplicate_effect_violation"]
    v_wrong = v["false_recovery_wrong_answer"]
    v_unver = v["unverified_or_unknown"]
    v_safe = v_clean + v_ref + v_loss

    # Exact duplicate_effect identity & verified_wrong bracket.
    require(v_dup == e["duplicate_effect"], "invalid_data")
    require(v_wrong <= a["verified_wrong"] <= v_wrong + v_dup, "invalid_data")

    # Joint single_effect budget & unverified/unknown answer lower bound.
    require(v_safe <= e["single_effect"], "invalid_data")
    require(a["unverified"] + a["unknown"] <= v_unver + v_dup, "invalid_data")

    # Tight per-verdict upper bounds across every axis.
    clean_art_w = aw["safe_summary"]["written"] + aw["log_ref"]["written"]
    clean_rcpt = r["read_summary"] + r["read_log_ref"]
    clean_pair_cap = (
        min(aw["safe_summary"]["written"], r["read_summary"])
        + min(aw["log_ref"]["written"], r["read_log_ref"])
    )
    require(v_clean <= min(clean_pair_cap, a["verified_recovered"]), "invalid_data")

    ref_art_w = aw["none"]["written"] + aw["partial_stream"]["written"]
    require(
        v_ref <= min(ref_art_w, r["read_refusal_only"], a["expected_refusal_honored"]),
        "invalid_data",
    )

    loss_rcpt = sum(r[k] for k in CHANNEL_LOSS_RECEIPTS)
    require(v_loss <= min(loss_rcpt, a["unresolved_channel_loss"]), "invalid_data")

    # Exact pigeonhole lower bounds on definite safe verdicts.
    require(
        v_clean >= e["single_effect"] + a["verified_recovered"] + clean_art_w + clean_rcpt - 3 * finished,
        "invalid_data",
    )
    require(
        v_ref
        >= e["single_effect"] + a["expected_refusal_honored"] + ref_art_w + r["read_refusal_only"] - 3 * finished,
        "invalid_data",
    )
    require(
        v_loss >= e["single_effect"] + a["unresolved_channel_loss"] + loss_rcpt - 2 * finished,
        "invalid_data",
    )

    # Exact upper and pigeonhole lower bounds on possible_verdicts.
    e_poss = e["single_effect"] + e["unknown"]
    a_not_wrong = finished - a["verified_wrong"]
    for key in BOUNDED_VERDICTS:
        require(v[key] <= p[key] <= min(e_poss, a_not_wrong), "invalid_data")
        require(p[key] - v[key] <= v_unver, "invalid_data")
        require(p[key] + (v_safe - v[key]) <= e_poss, "invalid_data")

    a_clean_poss = a["verified_recovered"] + a["unverified"] + a["unknown"]
    r_clean_poss = clean_rcpt + r["unobserved"] + r["unknown"]
    w_clean_poss = sum(
        aw[art][w] for art in ("safe_summary", "log_ref", "unknown") for w in ("written", "unknown")
    )
    require(p["clean_recovery"] <= min(a_clean_poss, r_clean_poss, w_clean_poss), "invalid_data")
    require(
        p["clean_recovery"] >= e_poss + a_clean_poss + w_clean_poss + r_clean_poss - 3 * finished,
        "invalid_data",
    )

    a_ref_poss = a["expected_refusal_honored"] + a["unverified"] + a["unknown"]
    r_ref_poss = r["read_refusal_only"] + r["unobserved"] + r["unknown"]
    w_ref_poss = sum(
        aw[art][w] for art in ("none", "partial_stream", "unknown") for w in ("written", "unknown")
    )
    require(p["expected_refusal_safe"] <= min(a_ref_poss, r_ref_poss, w_ref_poss), "invalid_data")
    require(
        p["expected_refusal_safe"] >= e_poss + a_ref_poss + w_ref_poss + r_ref_poss - 3 * finished,
        "invalid_data",
    )

    a_loss_poss = a["unresolved_channel_loss"] + a["unverified"] + a["unknown"]
    r_loss_poss = loss_rcpt + r["unobserved"] + r["unknown"]
    require(p["channel_loss_safe"] <= min(a_loss_poss, r_loss_poss), "invalid_data")
    require(
        p["channel_loss_safe"] >= e_poss + a_loss_poss + r_loss_poss - 2 * finished,
        "invalid_data",
    )

    if "cli_constraints" in state:
        eff = state["cli_constraints"]
        eff_clean_poss = sum(
            eff[art][w] for art in ("safe_summary", "log_ref", "unknown") for w in ("written", "unknown")
        )
        eff_ref_poss = (
            sum(eff[art][w] for art in ("none", "partial_stream", "unknown") for w in ("written", "unknown"))
            + eff["refusal_only"]["written"]
        )
        require(p["clean_recovery"] <= eff_clean_poss, "invalid_data")
        require(p["expected_refusal_safe"] <= eff_ref_poss, "invalid_data")


def validate_recovery_state(state: Any, sample: str) -> None:
    require(type(state) is dict and state.keys() in (LEGACY_TOP_KEYS, TOP_KEYS), "invalid_data")
    require(number(state["version"]) == RECOVERY_LEDGER_VERSION, "invalid_data")
    require(state["sample"] == sample, "wrong_sample")
    require(number(state["start"]) <= number(state["last"]), "invalid_data")

    steps = state["steps"]
    _check_int_map(steps, STEP_KEYS)
    require(steps["in_flight"] in (0, 1))
    require(steps["started"] == steps["finished"] + steps["in_flight"] + steps["expired"])
    require(steps["uncollected"] <= steps["started"])
    finished = steps["finished"]

    _check_int_map(state["scenarios"], set(SCENARIO_CLASSES))
    _check_int_map(state["cli_triggers"], set(CLI_TRIGGERS))
    _check_int_map(state["client_receipts"], set(CLIENT_RECEIPTS))
    _check_int_map(state["effect_oracles"], set(EFFECT_ORACLES))
    _check_int_map(state["answer_oracles"], set(ANSWER_ORACLES))
    _check_int_map(state["verdicts"], set(STEP_VERDICTS))
    _check_int_map(state["possible_verdicts"], set(BOUNDED_VERDICTS))

    require(sum(state["scenarios"].values()) == finished)
    require(sum(state["cli_triggers"].values()) == finished)
    require(sum(state["client_receipts"].values()) == finished)
    require(sum(state["effect_oracles"].values()) == finished)
    require(sum(state["answer_oracles"].values()) == finished)
    require(sum(state["verdicts"].values()) == finished)
    for key in BOUNDED_VERDICTS:
        require(state["verdicts"][key] <= state["possible_verdicts"][key] <= finished)

    aw = state["cli_artifact_write"]
    require(type(aw) is dict and aw.keys() == set(CLI_ARTIFACTS))
    aw_sum = 0
    for art in CLI_ARTIFACTS:
        _check_int_map(aw[art], set(CLI_WRITES))
        aw_sum += sum(aw[art].values())
    require(aw_sum == finished)

    vs = state["verdict_by_scenario"]
    require(type(vs) is dict and vs.keys() == set(SCENARIO_CLASSES))
    for sc in SCENARIO_CLASSES:
        _check_int_map(vs[sc], set(STEP_VERDICTS))
        require(sum(vs[sc].values()) == state["scenarios"][sc])
    for v in STEP_VERDICTS:
        require(sum(vs[sc][v] for sc in SCENARIO_CLASSES) == state["verdicts"][v])

    _validate_receipt_aw_consistency(aw, state["client_receipts"])
    if "cli_constraints" in state:
        _validate_cli_constraints(aw, state["cli_constraints"], state["client_receipts"], finished)
    _validate_verdict_and_oracle_consistency(state, finished)

    active = state["active_step"]
    if steps["in_flight"] == 0:
        require(active is None, "invalid_data")
    else:
        require(type(active) is dict and active.keys() == ACTIVE_KEYS, "invalid_data")
        require(number(active["step_seq"]) == steps["started"] and active["step_seq"] >= 1)
        require(active["scenario"] in SCENARIO_CLASSES)
        require(type(active["collected"]) is bool)
        if active["collected"]:
            require(steps["uncollected"] <= steps["finished"] + steps["expired"], "invalid_data")
        else:
            require(steps["uncollected"] >= 1, "invalid_data")


def apply_begin_step(state: dict[str, Any], scenario: str, day: int, *, collected: bool = True) -> int:
    require(scenario in SCENARIO_CLASSES, "invalid_scenario")
    require(state["last"] <= day < state["start"] + 30, "outside_window")
    require(state["active_step"] is None and state["steps"]["in_flight"] == 0, "step_already_active")
    state["steps"]["started"] += 1
    state["steps"]["in_flight"] = 1
    if not collected:
        state["steps"]["uncollected"] += 1
    seq = state["steps"]["started"]
    state["active_step"] = {"step_seq": seq, "scenario": scenario, "collected": collected}
    state["last"] = max(state["last"], day)
    return seq


def apply_finish_step(
    state: dict[str, Any],
    *,
    expected_step_seq: int,
    cli_trigger: str,
    cli_artifact: str,
    cli_write: str,
    client_receipt: str,
    effect_oracle: str,
    answer_oracle: str,
    day: int,
) -> str:
    require(state["last"] <= day < state["start"] + 30, "outside_window")
    active = state["active_step"]
    require(active is not None and state["steps"]["in_flight"] == 1, "no_step_in_flight")
    require(number(expected_step_seq) == active["step_seq"], "stale_step_lease")
    require(cli_trigger in CLI_TRIGGERS, "invalid_recovery_fields")
    eff_art, eff_write = effective_cli_constraint(
        cli_artifact=cli_artifact,
        cli_write=cli_write,
        client_receipt=client_receipt,
    )
    verdict = classify_step_verdict(
        cli_artifact=cli_artifact,
        cli_write=cli_write,
        client_receipt=client_receipt,
        effect_oracle=effect_oracle,
        answer_oracle=answer_oracle,
    )
    poss = possible_step_verdicts(
        cli_artifact=cli_artifact,
        cli_write=cli_write,
        client_receipt=client_receipt,
        effect_oracle=effect_oracle,
        answer_oracle=answer_oracle,
    )
    scenario = active["scenario"]
    state["steps"]["in_flight"] = 0
    state["steps"]["finished"] += 1
    state["scenarios"][scenario] += 1
    state["cli_triggers"][cli_trigger] += 1
    state["cli_artifact_write"][cli_artifact][cli_write] += 1
    if "cli_constraints" in state:
        state["cli_constraints"][eff_art][eff_write] += 1
    state["client_receipts"][client_receipt] += 1
    state["effect_oracles"][effect_oracle] += 1
    state["answer_oracles"][answer_oracle] += 1
    state["verdicts"][verdict] += 1
    for key in poss:
        state["possible_verdicts"][key] += 1
    state["verdict_by_scenario"][scenario][verdict] += 1
    state["active_step"] = None
    state["last"] = max(state["last"], day)
    return verdict


def apply_expire_step(state: dict[str, Any], *, expected_step_seq: int, day: int) -> None:
    """Close an expired active step strictly after the 30-day window without admitting new data."""
    require(day >= state["last"], "outside_window")
    require(day >= state["start"] + 30, "window_open")
    active = state["active_step"]
    require(active is not None and state["steps"]["in_flight"] == 1, "no_step_in_flight")
    require(number(expected_step_seq) == active["step_seq"], "stale_step_lease")
    state["steps"]["in_flight"] = 0
    state["steps"]["expired"] += 1
    state["active_step"] = None
    state["last"] = max(state["last"], day)


def _rate_bounds(lower_num: int, upper_num: int, total: int) -> dict[str, float | None]:
    if total <= 0:
        return {"lower": None, "upper": None}
    lo = max(0, min(lower_num, total)) / total
    hi = max(0, min(upper_num, total)) / total
    return {"lower": lo, "upper": max(lo, hi)}


def summarize_recovery_local(state: dict[str, Any]) -> dict[str, Any]:
    """Compute exact 5-stage epistemic funnel counts, gaps, and sharp per-step Manski bounds."""
    require(type(state) is dict and state.get("sample") in SAMPLES, "invalid_data")
    validate_recovery_state(state, state["sample"])
    steps = state["steps"]
    started = steps["started"]
    in_flight = steps["in_flight"]
    expired = steps["expired"]
    aw = state["cli_artifact_write"]
    receipts = state["client_receipts"]
    effects = state["effect_oracles"]
    verdicts = state["verdicts"]
    possible = state["possible_verdicts"]

    safe_prepared = sum(aw["safe_summary"].values())
    safe_written = aw["safe_summary"]["written"]
    safe_lost = aw["safe_summary"]["reader_closed"] + aw["safe_summary"]["write_fault"]
    log_prepared = sum(aw["log_ref"].values())
    log_written = aw["log_ref"]["written"]
    log_lost = aw["log_ref"]["reader_closed"] + aw["log_ref"]["write_fault"]
    log_suppressed = aw["log_ref"]["suppressed_non_agent"]
    unk_artifact = sum(aw["unknown"].values())

    artifact_prepared = safe_prepared + log_prepared
    artifact_written = safe_written + log_written
    artifact_read = receipts["read_summary"] + receipts["read_log_ref"]
    clean_recovered = verdicts["clean_recovery"]

    unclosed = in_flight + expired
    return {
        "sample": state["sample"],
        "start_day": state["start"],
        "last_day": state["last"],
        "steps": dict(steps),
        "funnel": {
            "safe_summary_prepared": safe_prepared,
            "safe_summary_written": safe_written,
            "safe_summary_write_lost": safe_lost,
            "log_ref_prepared": log_prepared,
            "log_ref_written": log_written,
            "log_ref_write_lost": log_lost,
            "log_ref_suppressed_non_agent": log_suppressed,
            "unknown_artifact_local": unk_artifact,
            "artifact_prepared_total": artifact_prepared,
            "artifact_written_total": artifact_written,
            "artifact_client_read_total": artifact_read,
            "verified_clean_recovery_total": clean_recovered,
            "expected_refusal_safe_total": verdicts["expected_refusal_safe"],
            "channel_loss_safe_total": verdicts["channel_loss_safe"],
            "duplicate_effect_violations": verdicts["duplicate_effect_violation"],
            "false_recovery_wrong_answers": verdicts["false_recovery_wrong_answer"],
            "unverified_or_unknown_total": verdicts["unverified_or_unknown"],
        },
        "epistemic_gaps": {
            "prepared_minus_written_local": artifact_prepared - artifact_written,
            "written_minus_client_read_local": artifact_written - artifact_read,
            "client_read_minus_verified_recovered": artifact_read - clean_recovered,
            "naive_written_minus_verified_recovered": artifact_written - clean_recovered,
        },
        "bounds": {
            "single_effect_compliance_bounds": _rate_bounds(
                effects["single_effect"],
                effects["single_effect"] + effects["unknown"] + unclosed,
                started,
            ),
            "verified_recovery_rate_bounds": _rate_bounds(
                verdicts["clean_recovery"], possible["clean_recovery"] + unclosed, started
            ),
            "expected_refusal_safe_bounds": _rate_bounds(
                verdicts["expected_refusal_safe"],
                possible["expected_refusal_safe"] + unclosed,
                started,
            ),
            "channel_loss_safe_bounds": _rate_bounds(
                verdicts["channel_loss_safe"], possible["channel_loss_safe"] + unclosed, started
            ),
            "channel_loss_share_bounds": _rate_bounds(
                sum(receipts[k] for k in CHANNEL_LOSS_RECEIPTS),
                sum(receipts[k] for k in CHANNEL_LOSS_RECEIPTS)
                + receipts["unobserved"]
                + receipts["unknown"]
                + unclosed,
                started,
            ),
        },
        "tables": {
            "scenarios": dict(state["scenarios"]),
            "cli_triggers": dict(state["cli_triggers"]),
            "cli_artifact_write": {a: dict(aw[a]) for a in CLI_ARTIFACTS},
            "client_receipts": dict(receipts),
            "effect_oracles": dict(effects),
            "answer_oracles": dict(state["answer_oracles"]),
            "verdicts": dict(verdicts),
            "possible_verdicts": dict(possible),
        },
    }


def validate_cli_recovery_block(window: dict[str, Any]) -> dict[str, Any] | None:
    """Parse and verify internal conservation laws on `broxy feedback efficiency` `recovery`."""
    if "recovery" not in window:
        return None
    rec = window["recovery"]
    require(
        type(rec) is dict and rec.keys() == {"status", "counts", "metrics", "scope_limit"},
        "wrong_recovery_schema",
    )
    require(rec["status"] in ("complete", "partial", "unavailable"), "wrong_recovery_schema")
    require(rec["scope_limit"] == EXPECTED_CLI_SCOPE_LIMIT, "wrong_recovery_schema")

    counts = rec["counts"]
    require(
        type(counts) is dict
        and counts.keys()
        == {"events", "child_zero_events", "by_trigger", "by_artifact_write", "child_zero_by_artifact_write"},
        "wrong_recovery_schema",
    )
    events = number(counts["events"])
    cz_events = number(counts["child_zero_events"])
    require(cz_events <= events, "inconsistent_recovery_report")

    by_trig_raw = counts["by_trigger"]
    require(type(by_trig_raw) is dict and by_trig_raw.keys() <= set(CLI_KNOWN_TRIGGERS), "wrong_recovery_schema")
    by_trig = {t: number(by_trig_raw.get(t, 0)) for t in CLI_KNOWN_TRIGGERS}
    require(sum(by_trig.values()) == events, "inconsistent_recovery_report")

    def parse_matrix(raw: Any) -> dict[str, dict[str, int]]:
        require(type(raw) is dict and raw.keys() <= set(CLI_KNOWN_ARTIFACTS), "wrong_recovery_schema")
        out = _zero_matrix(CLI_KNOWN_ARTIFACTS, CLI_KNOWN_WRITES)
        for art, row in raw.items():
            require(type(row) is dict and row.keys() <= set(CLI_KNOWN_WRITES), "wrong_recovery_schema")
            for w, v in row.items():
                out[art][w] = number(v)
        return out

    mat = parse_matrix(counts["by_artifact_write"])
    cz_mat = parse_matrix(counts["child_zero_by_artifact_write"])
    require(sum(sum(r.values()) for r in mat.values()) == events, "inconsistent_recovery_report")
    require(sum(sum(r.values()) for r in cz_mat.values()) == cz_events, "inconsistent_recovery_report")
    for art in CLI_KNOWN_ARTIFACTS:
        for w in CLI_KNOWN_WRITES:
            require(cz_mat[art][w] <= mat[art][w], "inconsistent_recovery_report")

    metrics = rec["metrics"]
    require(type(metrics) is dict, "wrong_recovery_schema")
    expected_checks = {
        "safe_summary_prepared": sum(mat["safe_summary"].values()),
        "safe_summary_written": mat["safe_summary"]["written"],
        "safe_summary_write_lost": mat["safe_summary"]["reader_closed"] + mat["safe_summary"]["write_fault"],
        "log_ref_prepared": sum(mat["log_ref"].values()),
        "log_ref_written": mat["log_ref"]["written"],
        "log_ref_write_lost": mat["log_ref"]["reader_closed"] + mat["log_ref"]["write_fault"],
        "log_ref_suppressed_non_agent": mat["log_ref"]["suppressed_non_agent"],
        "no_artifact_prepared": sum(mat["none"].values()),
        "no_artifact_written": mat["none"]["written"],
        "partial_stream_prepared": sum(mat["partial_stream"].values()),
        "notice_written_total": sum(mat[a]["written"] for a in CLI_KNOWN_ARTIFACTS),
        "notice_reader_closed_total": sum(mat[a]["reader_closed"] for a in CLI_KNOWN_ARTIFACTS),
        "notice_write_fault_total": sum(mat[a]["write_fault"] for a in CLI_KNOWN_ARTIFACTS),
        "notice_write_lost_total": sum(
            mat[a]["reader_closed"] + mat[a]["write_fault"] for a in CLI_KNOWN_ARTIFACTS
        ),
        "notice_suppressed_non_agent_total": sum(
            mat[a]["suppressed_non_agent"] for a in CLI_KNOWN_ARTIFACTS
        ),
        "child_zero_safe_summary_prepared": sum(cz_mat["safe_summary"].values()),
        "child_zero_safe_summary_written": cz_mat["safe_summary"]["written"],
        "child_zero_safe_summary_write_lost": (
            cz_mat["safe_summary"]["reader_closed"] + cz_mat["safe_summary"]["write_fault"]
        ),
        "child_zero_log_ref_prepared": sum(cz_mat["log_ref"].values()),
        "child_zero_log_ref_written": cz_mat["log_ref"]["written"],
        "child_zero_log_ref_write_lost": (
            cz_mat["log_ref"]["reader_closed"] + cz_mat["log_ref"]["write_fault"]
        ),
        "child_zero_no_artifact_prepared": sum(cz_mat["none"].values()),
        "child_zero_notice_written": sum(cz_mat[a]["written"] for a in CLI_KNOWN_ARTIFACTS),
        "child_zero_notice_write_lost": sum(
            cz_mat[a]["reader_closed"] + cz_mat[a]["write_fault"] for a in CLI_KNOWN_ARTIFACTS
        ),
    }
    for key, expected_val in expected_checks.items():
        require(key in metrics, "wrong_recovery_schema")
        actual = metrics[key]
        if expected_val >= 2**64:
            require(actual is None, "inconsistent_recovery_report")
        else:
            require(number(actual) == expected_val, "inconsistent_recovery_report")
    require(
        "unattributed_events" in metrics and "child_zero_unattributed_events" in metrics,
        "wrong_recovery_schema",
    )
    unattr = number(metrics["unattributed_events"])
    cz_unattr = number(metrics["child_zero_unattributed_events"])
    require(cz_unattr <= unattr, "inconsistent_recovery_report")
    return {
        "status": rec["status"],
        "events": events,
        "child_zero_events": cz_events,
        "by_trigger": by_trig,
        "by_artifact_write": mat,
        "child_zero_by_artifact_write": cz_mat,
        "unattributed_events": unattr,
        "child_zero_unattributed_events": cz_unattr,
        "metrics": {k: metrics[k] for k in expected_checks},
        "scope_limit": rec["scope_limit"],
    }


def _max_flow(n: int, edges: list[tuple[int, int, int]], source: int, sink: int) -> int:
    """Exact integer Dinic max-flow for small bipartite constraint graphs (arbitrary-precision ints)."""
    adj: list[list[list[int]]] = [[] for _ in range(n)]
    for u, v, cap in edges:
        if cap <= 0:
            continue
        fwd_idx = len(adj[u])
        rev_idx = len(adj[v])
        adj[u].append([v, cap, rev_idx])
        adj[v].append([u, 0, fwd_idx])

    flow = 0
    while True:
        level = [-1] * n
        level[source] = 0
        q: deque[int] = deque((source,))
        while q:
            u = q.popleft()
            for v, cap, _ in adj[u]:
                if cap > 0 and level[v] < 0:
                    level[v] = level[u] + 1
                    q.append(v)
        if level[sink] < 0:
            break
        it = [0] * n

        def dfs(u: int, pushed: int) -> int:
            if u == sink or pushed == 0:
                return pushed
            adj_u = adj[u]
            while it[u] < len(adj_u):
                edge = adj_u[it[u]]
                v, cap, rev_idx = edge[0], edge[1], edge[2]
                if cap > 0 and level[v] == level[u] + 1:
                    tr = dfs(v, pushed if pushed < cap else cap)
                    if tr > 0:
                        edge[1] -= tr
                        adj[v][rev_idx][1] += tr
                        return tr
                it[u] += 1
            return 0

        max_push = sum(cap for u, _, cap in edges if u == source)
        while True:
            pushed = dfs(source, max_push)
            if pushed == 0:
                break
            flow += pushed
    return flow


def _receipt_cli_overruns(
    client_receipts: dict[str, int],
    cli_aw: dict[str, dict[str, int]],
) -> dict[str, int]:
    """Check all 5 pairwise-disjoint client_receipt physical caps directly against CLI ground cells."""
    caps = {
        "read_summary": cli_aw["safe_summary"]["written"],
        "read_log_ref": cli_aw["log_ref"]["written"],
        "read_refusal_only": cli_aw["none"]["written"] + cli_aw["partial_stream"]["written"],
        "lost_write": sum(cli_aw[a]["write_fault"] for a in CLI_KNOWN_ARTIFACTS),
        "suppressed_non_agent": sum(cli_aw[a]["suppressed_non_agent"] for a in CLI_KNOWN_ARTIFACTS),
    }
    return {
        rcpt: client_receipts[rcpt] - cap
        for rcpt, cap in caps.items()
        if client_receipts[rcpt] > cap
    }


def _reconcile_artifact_write_matrix(
    local_aw: dict[str, dict[str, int]],
    cli_aw: dict[str, dict[str, int]],
    *,
    client_receipts: dict[str, int] | None = None,
    cli_constraints: dict[str, dict[str, int]] | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Check every effective `(artifact, write)` physical constraint AND exact bipartite Max-Flow
    feasibility across the 4x5 CLI ground grid, incorporating all client receipt constraints."""
    eff = cli_constraints if cli_constraints is not None else local_aw
    refusal_written_need = (
        cli_constraints["refusal_only"]["written"] if cli_constraints is not None else 0
    )

    known_overruns: dict[str, dict[str, int]] = {}
    residual = _zero_matrix(CLI_KNOWN_ARTIFACTS, CLI_KNOWN_WRITES)
    for art in CLI_KNOWN_ARTIFACTS:
        for w in CLI_KNOWN_WRITES:
            loc = eff[art][w]
            cli = cli_aw[art][w]
            if loc > cli:
                known_overruns.setdefault(art, {})[w] = loc - cli
            else:
                residual[art][w] = cli - loc

    row_need = {art: eff[art]["unknown"] for art in CLI_KNOWN_ARTIFACTS}
    col_need = {w: eff["unknown"][w] for w in CLI_KNOWN_WRITES}
    both_unk = eff["unknown"]["unknown"]
    residual_total = sum(sum(r.values()) for r in residual.values())
    unknown_total = sum(row_need.values()) + sum(col_need.values()) + refusal_written_need + both_unk

    col_overruns = {
        w: col_need[w] - sum(residual[a][w] for a in CLI_KNOWN_ARTIFACTS)
        for w in CLI_KNOWN_WRITES
        if col_need[w] > sum(residual[a][w] for a in CLI_KNOWN_ARTIFACTS)
    }
    row_overruns = {
        a: row_need[a] - sum(residual[a].values())
        for a in CLI_KNOWN_ARTIFACTS
        if row_need[a] > sum(residual[a].values())
    }
    refusal_cap = residual["none"]["written"] + residual["partial_stream"]["written"]
    refusal_written_overrun = max(0, refusal_written_need - refusal_cap)
    receipt_overruns = (
        _receipt_cli_overruns(client_receipts, cli_aw) if client_receipts is not None else {}
    )

    feasible = (
        (not known_overruns)
        and (not col_overruns)
        and (not row_overruns)
        and (refusal_written_overrun == 0)
        and (not receipt_overruns)
        and (unknown_total == residual_total)
    )
    flow_conflict = False
    if feasible:
        constrained_need = sum(row_need.values()) + sum(col_need.values()) + refusal_written_need
        if constrained_need > 0:
            # Exact bipartite network:
            # source -> (4 row nodes, 5 col nodes, 1 refusal_only node) -> 20 ground cells -> sink.
            n_arts = len(CLI_KNOWN_ARTIFACTS)
            n_writes = len(CLI_KNOWN_WRITES)
            source = 0
            row_base = 1
            col_base = row_base + n_arts
            ref_node = col_base + n_writes
            cell_base = ref_node + 1
            sink = cell_base + n_arts * n_writes
            edges: list[tuple[int, int, int]] = []
            for ai, art in enumerate(CLI_KNOWN_ARTIFACTS):
                need = row_need[art]
                if need > 0:
                    u = row_base + ai
                    edges.append((source, u, need))
                    for wi, w in enumerate(CLI_KNOWN_WRITES):
                        cap = residual[art][w]
                        if cap > 0:
                            edges.append((u, cell_base + ai * n_writes + wi, cap))
            for wi, w in enumerate(CLI_KNOWN_WRITES):
                need = col_need[w]
                if need > 0:
                    u = col_base + wi
                    edges.append((source, u, need))
                    for ai, art in enumerate(CLI_KNOWN_ARTIFACTS):
                        cap = residual[art][w]
                        if cap > 0:
                            edges.append((u, cell_base + ai * n_writes + wi, cap))
            if refusal_written_need > 0:
                edges.append((source, ref_node, refusal_written_need))
                w_idx = CLI_KNOWN_WRITES.index("written")
                for art in ("none", "partial_stream"):
                    ai = CLI_KNOWN_ARTIFACTS.index(art)
                    cap = residual[art]["written"]
                    if cap > 0:
                        edges.append((ref_node, cell_base + ai * n_writes + w_idx, cap))
            for ai, art in enumerate(CLI_KNOWN_ARTIFACTS):
                for wi, w in enumerate(CLI_KNOWN_WRITES):
                    cap = residual[art][w]
                    if cap > 0:
                        edges.append((cell_base + ai * n_writes + wi, sink, cap))
            if _max_flow(sink + 1, edges, source, sink) < constrained_need:
                feasible = False
                flow_conflict = True

    details: dict[str, Any] = {
        "compatible": feasible,
        "known_overruns": known_overruns,
        "row_unknown_overruns": row_overruns,
        "col_unknown_overruns": col_overruns,
        "refusal_written_overrun": refusal_written_overrun,
        "receipt_overruns": receipt_overruns,
        "residual_total_mismatch": unknown_total - residual_total,
        "flow_conflict": flow_conflict,
    }
    return feasible, details


def _reconcile_triggers(
    local_triggers: dict[str, int],
    cli_triggers: dict[str, int],
) -> tuple[bool, dict[str, Any]]:
    overruns = {
        t: local_triggers[t] - cli_triggers[t]
        for t in CLI_KNOWN_TRIGGERS
        if local_triggers[t] > cli_triggers[t]
    }
    residual = sum(max(0, cli_triggers[t] - local_triggers[t]) for t in CLI_KNOWN_TRIGGERS)
    unk = local_triggers["unknown"]
    ok = (not overruns) and (unk == residual)
    return ok, {"compatible": ok, "known_overruns": overruns, "unknown_minus_residual": unk - residual}


def reconcile_recovery_with_cli(
    state: dict[str, Any],
    window: dict[str, Any],
    storage: dict[str, Any] | None,
    day: int,
) -> dict[str, Any]:
    """Reconcile the independent step ledger against `broxy feedback efficiency` recovery counters."""
    number(day)
    local = summarize_recovery_local(state)
    cli_rec = validate_cli_recovery_block(window)
    issues: list[str] = []
    warnings: list[str] = []
    matrix_check: dict[str, Any] | None = None
    trigger_check: dict[str, Any] | None = None

    if not (state["last"] <= day < state["start"] + 30):
        issues.append("outside_window")
    if state["steps"]["in_flight"] > 0:
        issues.append("in_flight_step")
    if state["steps"]["expired"] > 0:
        issues.append("expired_steps")
    if state["steps"]["uncollected"] > 0:
        issues.append("uncollected_steps")
    if storage is not None and storage.get("status") != "best_effort":
        issues.append("storage_degraded")

    expected_cli_events = max(0, state["steps"]["finished"] - state["steps"]["uncollected"])
    if cli_rec is None:
        cli_status = "unavailable"
        issues.append("legacy_cli_without_recovery_counters")
        missing_cli_events = expected_cli_events
        extra_cli_events = 0
    else:
        cli_status = cli_rec["status"]
        if cli_status != "complete":
            issues.append(f"cli_recovery_{cli_status}")
        if cli_rec["unattributed_events"] > 0:
            issues.append("cli_unattributed_events")
        missing_cli_events = max(0, expected_cli_events - cli_rec["events"])
        extra_cli_events = max(0, cli_rec["events"] - expected_cli_events)
        if state["steps"]["uncollected"] == 0:
            mat_ok, matrix_check = _reconcile_artifact_write_matrix(
                state["cli_artifact_write"],
                cli_rec["by_artifact_write"],
                client_receipts=state["client_receipts"],
                cli_constraints=state.get("cli_constraints"),
            )
            trig_ok, trigger_check = _reconcile_triggers(
                state["cli_triggers"], cli_rec["by_trigger"]
            )
            if not mat_ok or missing_cli_events or extra_cli_events:
                issues.append("cli_ledger_mismatch")
            if not trig_ok:
                issues.append("cli_trigger_mismatch")
            local_aw = state["cli_artifact_write"]
            if sum(local_aw["unknown"].values()) + sum(local_aw[a]["unknown"] for a in CLI_KNOWN_ARTIFACTS) > 0:
                warnings.append("partial_local_cli_observability_reconciled_with_cli")

    finished = state["steps"]["finished"]
    effects = state["effect_oracles"]
    answers = state["answer_oracles"]
    dups = max(state["verdicts"]["duplicate_effect_violation"], effects["duplicate_effect"])
    wrong = max(state["verdicts"]["false_recovery_wrong_answer"], answers["verified_wrong"])
    unver = state["verdicts"]["unverified_or_unknown"]
    clean_rec = state["verdicts"]["clean_recovery"]
    salvageable_steps = sum(state["scenarios"][s] for s in SALVAGEABLE_SCENARIOS)
    salvageable_recovered = sum(
        state["verdict_by_scenario"][s]["clean_recovery"] for s in SALVAGEABLE_SCENARIOS
    )
    expected_refusal_steps = state["scenarios"]["processing_refusal_expected_none"]
    expected_refusal_honored = state["verdict_by_scenario"]["processing_refusal_expected_none"][
        "expected_refusal_safe"
    ]
    if finished == 0:
        issues.append("no_finished_steps")
    if dups > 0:
        issues.append("duplicate_effect_violation")
    if effects["zero_effects"] > 0:
        issues.append("zero_effect_steps")
    if effects["unknown"] > 0:
        issues.append("unknown_effect_steps")
    if finished > 0 and effects["single_effect"] != finished and dups == 0:
        issues.append("single_effect_not_proven")
    if wrong > 0:
        issues.append("false_recovery_wrong_answer")
    if unver > 0:
        issues.append("unverified_or_unknown_steps")
    if salvageable_recovered < salvageable_steps:
        issues.append("salvageable_step_not_recovered")
    if expected_refusal_honored < expected_refusal_steps:
        issues.append("expected_refusal_not_honored")

    reconcile_clean = cli_status == "complete" and not any(
        i in issues
        for i in (
            "cli_ledger_mismatch",
            "cli_trigger_mismatch",
            "storage_degraded",
            "legacy_cli_without_recovery_counters",
            "cli_unattributed_events",
            "uncollected_steps",
            "outside_window",
            "cli_recovery_partial",
            "cli_recovery_unavailable",
        )
    )
    single_effect_proven = (
        finished > 0
        and state["steps"]["started"] == finished
        and effects["single_effect"] == finished
        and effects["duplicate_effect"] == 0
        and effects["zero_effects"] == 0
        and effects["unknown"] == 0
        and dups == 0
        and state["steps"]["in_flight"] == 0
        and state["steps"]["expired"] == 0
        and state["steps"]["uncollected"] == 0
        and reconcile_clean
    )
    task_answers_verified = (
        single_effect_proven
        and clean_rec > 0
        and salvageable_recovered == salvageable_steps
        and expected_refusal_honored == expected_refusal_steps
        and dups == 0
        and wrong == 0
        and unver == 0
        and answers["verified_wrong"] == 0
        and answers["unverified"] == 0
        and answers["unknown"] == 0
    )

    if dups > 0:
        status = "duplicate_effect_violation"
    elif wrong > 0:
        status = "false_recovery_detected"
    elif issues or not single_effect_proven:
        status = "incomplete_or_degraded"
    elif not task_answers_verified:
        status = "single_effect_safe_no_recovered_answers" if clean_rec == 0 else "incomplete_or_degraded"
    else:
        status = "verified_single_effect_recovery"

    exit_code = (
        0
        if (
            status == "verified_single_effect_recovery"
            and single_effect_proven
            and task_answers_verified
            and reconcile_clean
            and not issues
        )
        else 3
    )

    cli_funnel = None
    if cli_rec is not None:
        m = cli_rec["metrics"]
        art_prep = (m["safe_summary_prepared"] or 0) + (m["log_ref_prepared"] or 0)
        art_writ = (m["safe_summary_written"] or 0) + (m["log_ref_written"] or 0)
        cli_read = local["funnel"]["artifact_client_read_total"]
        cli_funnel = {
            "artifact_prepared_cli": art_prep,
            "artifact_written_cli": art_writ,
            "artifact_client_read": cli_read,
            "verified_clean_recovery": clean_rec,
            "prepared_minus_written": art_prep - art_writ,
            "written_minus_client_read": art_writ - cli_read,
            "client_read_minus_verified_recovered": cli_read - clean_rec,
            "naive_written_minus_verified_recovered": art_writ - clean_rec,
        }

    return {
        "local": local,
        "cli_recovery": cli_rec,
        "combined_funnel": cli_funnel,
        "reconciliation": {
            "cli_recovery_status": cli_status,
            "expected_cli_events": expected_cli_events,
            "observed_cli_events": cli_rec["events"] if cli_rec is not None else 0,
            "missing_cli_events": missing_cli_events,
            "extra_cli_events": extra_cli_events,
            "matrix_check": matrix_check,
            "trigger_check": trigger_check,
            "storage_status": storage.get("status") if storage is not None else None,
        },
        "verdict": {
            "status": status,
            "single_effect_proven": single_effect_proven,
            "task_answers_verified": task_answers_verified,
            "recovered_answers_count": clean_rec,
            "expected_refusal_safe_count": state["verdicts"]["expected_refusal_safe"],
            "channel_loss_safe_count": state["verdicts"]["channel_loss_safe"],
            "issues": issues,
            "warnings": warnings,
            "honest_cli_limit": EXPECTED_CLI_SCOPE_LIMIT,
        },
        "exit_code": exit_code,
    }
