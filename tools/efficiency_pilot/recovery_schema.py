"""Pure Sans-I/O schema, physical consistency invariants, and funnel reconciliation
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

CLI_TRIGGERS = ("processing_refusal", "delivery_loss", "both", "unknown")
CLI_ARTIFACTS = ("none", "safe_summary", "log_ref", "partial_stream", "unknown")
CLI_WRITES = (
    "not_attempted",
    "suppressed_non_agent",
    "written",
    "reader_closed",
    "write_fault",
    "unknown",
)
CLI_KNOWN_ARTIFACTS = ("none", "safe_summary", "log_ref", "partial_stream")
CLI_KNOWN_WRITES = ("not_attempted", "suppressed_non_agent", "written", "reader_closed", "write_fault")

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

TOP_KEYS = frozenset((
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
    "verdict_by_scenario",
    "active_step",
))

STEP_KEYS = frozenset(("started", "finished", "in_flight", "expired", "uncollected"))
ACTIVE_KEYS = frozenset(("step_seq", "scenario", "collected"))

Refusal = _pilot.Refusal
Busy = _pilot.Busy
require = _pilot.require
number = _pilot.number


def _zero_matrix(rows: tuple[str, ...], cols: tuple[str, ...]) -> dict[str, dict[str, int]]:
    return {r: dict.fromkeys(cols, 0) for r in rows}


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
        "client_receipts": dict.fromkeys(CLIENT_RECEIPTS, 0),
        "effect_oracles": dict.fromkeys(EFFECT_ORACLES, 0),
        "answer_oracles": dict.fromkeys(ANSWER_ORACLES, 0),
        "verdicts": dict.fromkeys(STEP_VERDICTS, 0),
        "verdict_by_scenario": _zero_matrix(SCENARIO_CLASSES, STEP_VERDICTS),
        "active_step": None,
    }


def classify_step_verdict(
    *,
    cli_artifact: str,
    cli_write: str,
    client_receipt: str,
    effect_oracle: str,
    answer_oracle: str,
) -> str:
    """Enforce physical consistency and derive a tamper-proof step verdict purely from facts."""
    require(cli_artifact in CLI_ARTIFACTS, "invalid_recovery_fields")
    require(cli_write in CLI_WRITES, "invalid_recovery_fields")
    require(client_receipt in CLIENT_RECEIPTS, "invalid_recovery_fields")
    require(effect_oracle in EFFECT_ORACLES, "invalid_recovery_fields")
    require(answer_oracle in ANSWER_ORACLES, "invalid_recovery_fields")

    # Physical impossibility: a client cannot read a notice the OS never accepted.
    if client_receipt in READ_RECEIPTS:
        require(cli_write in ("written", "unknown"), "impossible_client_read")
    if client_receipt == "read_summary":
        require(cli_artifact in ("safe_summary", "unknown"), "artifact_receipt_mismatch")
    if client_receipt == "read_log_ref":
        require(cli_artifact in ("log_ref", "unknown"), "artifact_receipt_mismatch")
    if client_receipt == "read_refusal_only":
        require(cli_artifact in ("none", "partial_stream", "unknown"), "artifact_receipt_mismatch")
    if client_receipt == "lost_write":
        require(cli_write in ("write_fault", "unknown"), "write_receipt_mismatch")
    if client_receipt == "suppressed_non_agent":
        require(cli_write in ("suppressed_non_agent", "unknown"), "write_receipt_mismatch")

    # Duplicate side effects are always a hard safety violation, even when the answer matched.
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


def validate_recovery_state(state: Any, sample: str) -> None:
    require(type(state) is dict and state.keys() == TOP_KEYS, "invalid_data")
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

    require(sum(state["scenarios"].values()) == finished)
    require(sum(state["cli_triggers"].values()) == finished)
    require(sum(state["client_receipts"].values()) == finished)
    require(sum(state["effect_oracles"].values()) == finished)
    require(sum(state["answer_oracles"].values()) == finished)
    require(sum(state["verdicts"].values()) == finished)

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

    # Aggregate physical conservation: reads cannot exceed written + unknown writes.
    written_or_unk = sum(aw[a]["written"] + aw[a]["unknown"] for a in CLI_ARTIFACTS)
    total_reads = sum(state["client_receipts"][r] for r in READ_RECEIPTS)
    require(total_reads <= written_or_unk)
    summary_written_or_unk = (
        aw["safe_summary"]["written"]
        + aw["safe_summary"]["unknown"]
        + aw["unknown"]["written"]
        + aw["unknown"]["unknown"]
    )
    log_written_or_unk = (
        aw["log_ref"]["written"]
        + aw["log_ref"]["unknown"]
        + aw["unknown"]["written"]
        + aw["unknown"]["unknown"]
    )
    require(state["client_receipts"]["read_summary"] <= summary_written_or_unk)
    require(state["client_receipts"]["read_log_ref"] <= log_written_or_unk)
    require(
        state["verdicts"]["clean_recovery"]
        <= min(
            state["client_receipts"]["read_summary"] + state["client_receipts"]["read_log_ref"],
            state["effect_oracles"]["single_effect"],
            state["answer_oracles"]["verified_recovered"],
        )
    )

    active = state["active_step"]
    if steps["in_flight"] == 0:
        require(active is None, "invalid_data")
    else:
        require(type(active) is dict and active.keys() == ACTIVE_KEYS, "invalid_data")
        require(number(active["step_seq"]) == steps["started"] and active["step_seq"] >= 1)
        require(active["scenario"] in SCENARIO_CLASSES)
        require(type(active["collected"]) is bool)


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
    verdict = classify_step_verdict(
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
    state["client_receipts"][client_receipt] += 1
    state["effect_oracles"][effect_oracle] += 1
    state["answer_oracles"][answer_oracle] += 1
    state["verdicts"][verdict] += 1
    state["verdict_by_scenario"][scenario][verdict] += 1
    state["active_step"] = None
    state["last"] = max(state["last"], day)
    return verdict


def apply_expire_step(state: dict[str, Any], *, expected_step_seq: int, day: int) -> None:
    require(day >= state["last"], "outside_window")
    active = state["active_step"]
    require(active is not None and state["steps"]["in_flight"] == 1, "no_step_in_flight")
    require(number(expected_step_seq) == active["step_seq"], "stale_step_lease")
    state["steps"]["in_flight"] = 0
    state["steps"]["expired"] += 1
    state["active_step"] = None
    state["last"] = max(state["last"], day)


def _rate_bounds(guaranteed: int, uncertain: int, total_lo: int, total_hi: int) -> dict[str, float | None]:
    if total_lo <= 0 or total_hi <= 0:
        return {"lower": None, "upper": None}
    lo = max(0, min(guaranteed, total_hi)) / total_hi
    hi = max(0, min(guaranteed + uncertain, total_lo)) / total_lo
    return {"lower": lo, "upper": max(lo, hi)}


def summarize_recovery_local(state: dict[str, Any]) -> dict[str, Any]:
    """Compute exact 5-stage epistemic funnel counts, gaps, and Manski bounds."""
    steps = state["steps"]
    started = steps["started"]
    in_flight = steps["in_flight"]
    expired = steps["expired"]
    aw = state["cli_artifact_write"]
    receipts = state["client_receipts"]
    effects = state["effect_oracles"]
    answers = state["answer_oracles"]
    verdicts = state["verdicts"]

    safe_prepared = sum(aw["safe_summary"].values())
    safe_written = aw["safe_summary"]["written"]
    safe_lost = aw["safe_summary"]["reader_closed"] + aw["safe_summary"]["write_fault"]
    log_prepared = sum(aw["log_ref"].values())
    log_written = aw["log_ref"]["written"]
    log_lost = aw["log_ref"]["reader_closed"] + aw["log_ref"]["write_fault"]
    log_suppressed = aw["log_ref"]["suppressed_non_agent"]

    artifact_prepared = safe_prepared + log_prepared
    artifact_written = safe_written + log_written
    artifact_read = receipts["read_summary"] + receipts["read_log_ref"]
    clean_recovered = verdicts["clean_recovery"]

    uncertain_steps = in_flight + expired
    effect_uncertain = effects["unknown"] + uncertain_steps
    effect_denom = started - effects["zero_effects"]
    recovery_uncertain = (
        answers["unverified"]
        + answers["unknown"]
        + receipts["unobserved"]
        + receipts["unknown"]
        + uncertain_steps
    )
    # Cap uncertain mass so bounds stay sharp while remaining strictly conservative.
    non_clean_uncertain = min(
        started - clean_recovered - verdicts["duplicate_effect_violation"] - verdicts["false_recovery_wrong_answer"],
        recovery_uncertain,
    )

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
            "prepared_minus_written": artifact_prepared - artifact_written,
            "written_minus_client_read": artifact_written - artifact_read,
            "client_read_minus_verified_recovered": artifact_read - clean_recovered,
            "naive_written_minus_verified_recovered": artifact_written - clean_recovered,
        },
        "bounds": {
            "single_effect_compliance_bounds": _rate_bounds(
                effects["single_effect"], effect_uncertain, effect_denom, effect_denom
            ),
            "verified_recovery_rate_bounds": _rate_bounds(
                clean_recovered, max(0, non_clean_uncertain), started, started
            ),
            "expected_refusal_safe_bounds": _rate_bounds(
                verdicts["expected_refusal_safe"], uncertain_steps, started, started
            ),
            "channel_loss_share_bounds": _rate_bounds(
                sum(receipts[k] for k in CHANNEL_LOSS_RECEIPTS),
                receipts["unobserved"] + receipts["unknown"] + uncertain_steps,
                started,
                started,
            ),
        },
        "tables": {
            "scenarios": dict(state["scenarios"]),
            "cli_triggers": dict(state["cli_triggers"]),
            "cli_artifact_write": {a: dict(aw[a]) for a in CLI_ARTIFACTS},
            "client_receipts": dict(receipts),
            "effect_oracles": dict(effects),
            "answer_oracles": dict(answers),
            "verdicts": dict(verdicts),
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

    by_trig = counts["by_trigger"]
    require(type(by_trig) is dict and by_trig.keys() <= set(CLI_TRIGGERS[:-1]), "wrong_recovery_schema")
    trig_sum = sum(number(v) for v in by_trig.values())
    require(trig_sum == events, "inconsistent_recovery_report")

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
    unattributed = number(metrics["unattributed_events"])
    cz_unattributed = number(metrics["child_zero_unattributed_events"])
    return {
        "status": rec["status"],
        "events": events,
        "child_zero_events": cz_events,
        "by_artifact_write": mat,
        "child_zero_by_artifact_write": cz_mat,
        "unattributed_events": unattributed,
        "child_zero_unattributed_events": cz_unattributed,
        "scope_limit": rec["scope_limit"],
    }


def reconcile_recovery_with_cli(
    state: dict[str, Any],
    window: dict[str, Any],
    storage: dict[str, Any] | None,
    day: int,
) -> dict[str, Any]:
    """Reconcile the independent step ledger against `broxy feedback efficiency` recovery counters."""
    local = summarize_recovery_local(state)
    cli_rec = validate_cli_recovery_block(window)
    issues: list[str] = []
    warnings: list[str] = []
    cell_diffs: dict[str, dict[str, int]] = {}

    if not (state["last"] <= day < state["start"] + 30):
        issues.append("outside_window")
    if state["steps"]["in_flight"] > 0:
        issues.append("in_flight_step")
    if state["steps"]["expired"] > 0:
        issues.append("expired_steps")
    if state["steps"]["uncollected"] > 0:
        issues.append("uncollected_steps")
    if storage is not None and storage.get("status") == "degraded":
        issues.append("storage_degraded")

    expected_cli_events = state["steps"]["finished"] - state["steps"]["uncollected"]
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
            local_aw = state["cli_artifact_write"]
            unknown_local = sum(local_aw["unknown"].values()) + sum(
                local_aw[a]["unknown"] for a in CLI_KNOWN_ARTIFACTS
            )
            if unknown_local > 0:
                warnings.append("unknown_local_cli_signal")
            else:
                for art in CLI_KNOWN_ARTIFACTS:
                    diffs = {}
                    for w in CLI_KNOWN_WRITES:
                        delta = local_aw[art][w] - cli_rec["by_artifact_write"][art][w]
                        if delta != 0:
                            diffs[w] = delta
                    if diffs:
                        cell_diffs[art] = diffs
            if cell_diffs or missing_cli_events or extra_cli_events:
                issues.append("cli_ledger_mismatch")

    dups = state["verdicts"]["duplicate_effect_violation"]
    wrong = state["verdicts"]["false_recovery_wrong_answer"]
    unver = state["verdicts"]["unverified_or_unknown"]
    if dups > 0:
        issues.append("duplicate_effect_violation")
    if wrong > 0:
        issues.append("false_recovery_wrong_answer")
    if unver > 0:
        issues.append("unverified_or_unknown_steps")

    if dups > 0:
        status = "duplicate_effect_violation"
    elif wrong > 0:
        status = "false_recovery_detected"
    elif issues:
        status = "incomplete_or_degraded"
    else:
        status = "verified_single_effect_recovery"

    return {
        "local": local,
        "cli_recovery": cli_rec,
        "reconciliation": {
            "cli_recovery_status": cli_status,
            "expected_cli_events": expected_cli_events,
            "observed_cli_events": cli_rec["events"] if cli_rec is not None else 0,
            "missing_cli_events": missing_cli_events,
            "extra_cli_events": extra_cli_events,
            "artifact_write_diffs": cell_diffs,
            "storage_status": storage.get("status") if storage is not None else None,
        },
        "verdict": {
            "status": status,
            "single_effect_proven": dups == 0 and state["effect_oracles"]["unknown"] == 0 and not issues,
            "issues": issues,
            "warnings": warnings,
            "honest_cli_limit": EXPECTED_CLI_SCOPE_LIMIT,
        },
        "exit_code": 0 if status == "verified_single_effect_recovery" else 3,
    }
