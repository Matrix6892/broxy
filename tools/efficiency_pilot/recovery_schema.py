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
    "possible_verdicts",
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
        "possible_verdicts": dict.fromkeys(BOUNDED_VERDICTS, 0),
        "verdict_by_scenario": _zero_matrix(SCENARIO_CLASSES, STEP_VERDICTS),
        "active_step": None,
    }


def _validate_step_facts(
    *,
    cli_artifact: str,
    cli_write: str,
    client_receipt: str,
    effect_oracle: str,
    answer_oracle: str,
) -> None:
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
    effect_denom = started - effects["zero_effects"]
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
                effect_denom,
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
    return {
        "status": rec["status"],
        "events": events,
        "child_zero_events": cz_events,
        "by_trigger": by_trig,
        "by_artifact_write": mat,
        "child_zero_by_artifact_write": cz_mat,
        "unattributed_events": number(metrics["unattributed_events"]),
        "child_zero_unattributed_events": number(metrics["child_zero_unattributed_events"]),
        "metrics": {k: metrics[k] for k in expected_checks},
        "scope_limit": rec["scope_limit"],
    }


def _reconcile_artifact_write_matrix(
    local_aw: dict[str, dict[str, int]],
    cli_aw: dict[str, dict[str, int]],
) -> tuple[bool, dict[str, Any]]:
    """Check every known (artifact, write) cell AND exact bipartite residual compatibility
    for any local `unknown` observations (via Max-Flow Min-Cut across the 4x5 grid)."""
    known_overruns: dict[str, dict[str, int]] = {}
    residual = _zero_matrix(CLI_KNOWN_ARTIFACTS, CLI_KNOWN_WRITES)
    for art in CLI_KNOWN_ARTIFACTS:
        for w in CLI_KNOWN_WRITES:
            loc = local_aw[art][w]
            cli = cli_aw[art][w]
            if loc > cli:
                known_overruns.setdefault(art, {})[w] = loc - cli
            else:
                residual[art][w] = cli - loc

    row_need = {art: local_aw[art]["unknown"] for art in CLI_KNOWN_ARTIFACTS}
    col_need = {w: local_aw["unknown"][w] for w in CLI_KNOWN_WRITES}
    both_unk = local_aw["unknown"]["unknown"]
    residual_total = sum(sum(r.values()) for r in residual.values())
    unknown_total = sum(row_need.values()) + sum(col_need.values()) + both_unk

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

    feasible = (not known_overruns) and (not col_overruns) and (not row_overruns) and (unknown_total == residual_total)
    flow_conflict = False
    if feasible:
        col_cap = {w: sum(residual[a][w] for a in CLI_KNOWN_ARTIFACTS) - col_need[w] for w in CLI_KNOWN_WRITES}
        # Necessary and sufficient Max-Flow Min-Cut condition over all 2^4 subsets of artifacts.
        n_arts = len(CLI_KNOWN_ARTIFACTS)
        for mask in range(1, 1 << n_arts):
            subset = [CLI_KNOWN_ARTIFACTS[i] for i in range(n_arts) if mask & (1 << i)]
            demand = sum(row_need[a] for a in subset)
            supply = sum(min(col_cap[w], sum(residual[a][w] for a in subset)) for w in CLI_KNOWN_WRITES)
            if demand > supply:
                feasible = False
                flow_conflict = True
                break

    details: dict[str, Any] = {
        "compatible": feasible,
        "known_overruns": known_overruns,
        "row_unknown_overruns": row_overruns,
        "col_unknown_overruns": col_overruns,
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
            mat_ok, matrix_check = _reconcile_artifact_write_matrix(
                state["cli_artifact_write"], cli_rec["by_artifact_write"]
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

    dups = state["verdicts"]["duplicate_effect_violation"]
    wrong = state["verdicts"]["false_recovery_wrong_answer"]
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
    if dups > 0:
        issues.append("duplicate_effect_violation")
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
        state["steps"]["finished"] > 0
        and state["effect_oracles"]["single_effect"] == state["steps"]["finished"]
        and state["steps"]["in_flight"] == 0
        and state["steps"]["expired"] == 0
        and reconcile_clean
    )
    task_answers_verified = (
        clean_rec > 0
        and salvageable_recovered == salvageable_steps
        and expected_refusal_honored == expected_refusal_steps
        and dups == 0
        and wrong == 0
        and unver == 0
        and state["steps"]["in_flight"] == 0
        and state["steps"]["expired"] == 0
        and reconcile_clean
    )

    if dups > 0:
        status = "duplicate_effect_violation"
    elif wrong > 0:
        status = "false_recovery_detected"
    elif issues:
        status = "incomplete_or_degraded"
    elif clean_rec == 0:
        status = "single_effect_safe_no_recovered_answers"
    else:
        status = "verified_single_effect_recovery"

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
        "exit_code": 0 if status == "verified_single_effect_recovery" else 3,
    }
