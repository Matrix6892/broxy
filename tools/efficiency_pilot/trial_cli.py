"""CLI subcommand dispatcher for `pilot.py lab|live trial ...` whole-step A/B trials."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Sequence

if __package__:
    from . import pilot as _pilot
    from .step_compare import compare_arms, reconcile_arm, summarize_arm_local
    from .step_ledger import TrialStore, is_consent_enabled
    from .step_schema import (
        ALL_CALL_GROUPS,
        ARMS,
        BYPASS_MODES,
        OUTCOMES,
        PURPOSE,
        RECOVERED_CAUSES,
        STEP_ACKS,
        STEPS,
        TOKEN_MODES,
        VERIFICATIONS,
        Refusal,
        number,
        require,
    )
else:
    import pilot as _pilot  # type: ignore[no-redef]
    from step_compare import compare_arms, reconcile_arm, summarize_arm_local  # type: ignore[no-redef]
    from step_ledger import TrialStore, is_consent_enabled  # type: ignore[no-redef]
    from step_schema import (  # type: ignore[no-redef]
        ALL_CALL_GROUPS,
        ARMS,
        BYPASS_MODES,
        OUTCOMES,
        PURPOSE,
        RECOVERED_CAUSES,
        STEP_ACKS,
        STEPS,
        TOKEN_MODES,
        VERIFICATIONS,
        Refusal,
        number,
        require,
    )


def _parse_nonneg_or_unmeasured(raw: str) -> int | None:
    if raw == "unmeasured":
        return None
    require(raw.isdigit(), "invalid_number")
    val = int(raw)
    number(val)
    return val


def _required_step(opts: dict[str, str]) -> int:
    require("--step" in opts, "missing_step_seq")
    raw = opts["--step"]
    require(raw.isascii() and raw.isdigit(), "invalid_number")
    val = int(raw)
    require(number(val) >= 1, "invalid_number")
    return val


def _parse_tokens_opt(raw: str) -> tuple[int, int, int] | None:
    if raw == "unmeasured":
        return None
    parts = raw.split(",")
    require(len(parts) == 3 and all(p.isdigit() for p in parts), "invalid_tokens")
    vals = tuple(int(p) for p in parts)
    for v in vals:
        number(v)
    return (vals[0], vals[1], vals[2])


def _parse_options(
    tokens: Sequence[str],
    *,
    value_flags: frozenset[str] = frozenset(),
    bool_flags: frozenset[str] = frozenset(),
) -> tuple[dict[str, str], set[str]]:
    values: dict[str, str] = {}
    flags: set[str] = set()
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in bool_flags:
            require(tok not in flags, "usage")
            flags.add(tok)
            idx += 1
        elif tok in value_flags:
            require(tok not in values and idx + 1 < len(tokens), "usage")
            values[tok] = tokens[idx + 1]
            idx += 2
        else:
            raise Refusal("usage")
    return values, flags


def _arm_progress(state: dict[str, Any]) -> dict[str, Any]:
    steps = state["steps"]
    active = state["active_step"]
    return {
        "sample": state["sample"],
        "arm": state["arm"],
        "started": steps["started"],
        "finished": steps["finished"],
        "in_flight": steps["in_flight"],
        "expired": steps["expired"],
        "zero_read": steps["zero_read"],
        "zero_broxy_call": steps["zero_broxy_call"],
        "active_step_seq": active["step_seq"] if active is not None else None,
    }


def execute_trial(
    sample: str,
    rest: Sequence[str],
    env: Mapping[str, str],
    day: int,
) -> dict[str, Any]:
    require(sample in ("lab", "live") and len(rest) >= 1, "usage")
    subcmd = rest[0]
    tail = rest[1:]
    root = Path(env.get("XDG_STATE_HOME", ""))
    require(bool(str(root)), "unsafe_root")

    if subcmd == "init":
        opts, _ = _parse_options(tail, value_flags=frozenset(("--bypass", "--tokens")))
        bypass = opts.get("--bypass", "unobserved")
        tokens = opts.get("--tokens", "unmeasured")
        require(bypass in BYPASS_MODES and tokens in TOKEN_MODES, "invalid_config")
        store = TrialStore.init(
            root,
            sample=sample,
            env=env,
            bypass_observability=bypass,
            token_truth=tokens,
            day=day,
        )
        return {
            "sample": sample,
            "arms": list(ARMS),
            "bypass_observability": bypass,
            "token_truth": tokens,
            "start_day": store.load_meta()["start_day"],
        }

    store = TrialStore(root, sample=sample, env=env, day_provider=lambda: day)

    if subcmd == "begin":
        require(len(tail) == 1 and tail[0] in ARMS, "usage")
        require(is_consent_enabled(env), "flags_off")
        arm = store.arm(tail[0])
        state = arm._record_begin_step(day=day, env=env)
        return _arm_progress(state)

    if subcmd == "call-before":
        require(len(tail) >= 2 and tail[0] in ARMS and tail[1] in ALL_CALL_GROUPS, "usage")
        opts, _ = _parse_options(tail[2:], value_flags=frozenset(("--step",)))
        require(is_consent_enabled(env), "flags_off")
        step_seq = _required_step(opts)
        arm = store.arm(tail[0])
        group = tail[1]
        if group == "other":
            purpose, reason, switch = "unknown", "unknown", "unknown"
        else:
            purpose, reason, switch = _pilot.reservation_labels(env)
        state = arm.record_call_before(
            group=group,
            purpose=purpose,
            reason=reason,
            switch=switch,
            collected=True,
            expected_step_seq=step_seq,
            day=day,
            env=env,
        )
        return _arm_progress(state)

    if subcmd == "call-after":
        require(
            len(tail) >= 3
            and tail[0] in ARMS
            and tail[1] in ALL_CALL_GROUPS
            and tail[2] in OUTCOMES,
            "usage",
        )
        opts, _ = _parse_options(
            tail[3:], value_flags=frozenset(("--purpose", "--bytes", "--ms", "--step"))
        )
        require(is_consent_enabled(env), "flags_off")
        step_seq = _required_step(opts)
        arm = store.arm(tail[0])
        group, outcome = tail[1], tail[2]
        obs_bytes = _parse_nonneg_or_unmeasured(opts["--bytes"]) if "--bytes" in opts else None
        obs_ms = _parse_nonneg_or_unmeasured(opts["--ms"]) if "--ms" in opts else None
        purpose_opt = opts.get("--purpose")
        if purpose_opt is None and group != "other" and obs_bytes is not None and obs_bytes > 0:
            purpose_opt = _pilot.reservation_labels(env)[0]
        if purpose_opt is not None:
            require(purpose_opt in PURPOSE, "invalid_labels")
        state = arm.record_call_after(
            group=group,
            outcome=outcome,
            purpose=purpose_opt,
            output_bytes=obs_bytes,
            duration_ms=obs_ms,
            expected_step_seq=step_seq,
            day=day,
            env=env,
        )
        return _arm_progress(state)

    if subcmd == "external-before":
        require(len(tail) >= 1 and tail[0] in ARMS, "usage")
        opts, _ = _parse_options(tail[1:], value_flags=frozenset(("--step",)))
        require(is_consent_enabled(env), "flags_off")
        step_seq = _required_step(opts)
        arm = store.arm(tail[0])
        state = arm.record_external_call_before(
            expected_step_seq=step_seq,
            day=day,
            env=env,
        )
        return _arm_progress(state)

    if subcmd == "external-after":
        require(len(tail) >= 1 and tail[0] in ARMS, "usage")
        opts, _ = _parse_options(tail[1:], value_flags=frozenset(("--bytes", "--ms", "--step")))
        require(is_consent_enabled(env), "flags_off")
        step_seq = _required_step(opts)
        arm = store.arm(tail[0])
        obs_bytes = _parse_nonneg_or_unmeasured(opts["--bytes"]) if "--bytes" in opts else None
        obs_ms = _parse_nonneg_or_unmeasured(opts["--ms"]) if "--ms" in opts else None
        state = arm.record_external_call_after(
            output_bytes=obs_bytes,
            duration_ms=obs_ms,
            expected_step_seq=step_seq,
            day=day,
            env=env,
        )
        return _arm_progress(state)

    if subcmd == "external-call":
        require(len(tail) >= 1 and tail[0] in ARMS, "usage")
        opts, _ = _parse_options(tail[1:], value_flags=frozenset(("--bytes", "--ms", "--step")))
        require(is_consent_enabled(env), "flags_off")
        step_seq = _required_step(opts)
        arm = store.arm(tail[0])
        obs_bytes = _parse_nonneg_or_unmeasured(opts["--bytes"]) if "--bytes" in opts else None
        obs_ms = _parse_nonneg_or_unmeasured(opts["--ms"]) if "--ms" in opts else None
        state = arm.record_external_call(
            output_bytes=obs_bytes,
            duration_ms=obs_ms,
            expected_step_seq=step_seq,
            day=day,
            env=env,
        )
        return _arm_progress(state)

    if subcmd == "finish":
        require(
            len(tail) >= 4
            and tail[0] in ARMS
            and tail[1] in STEPS
            and tail[2] in VERIFICATIONS
            and tail[3] in STEP_ACKS,
            "usage",
        )
        opts, flags = _parse_options(
            tail[4:],
            value_flags=frozenset(("--cause", "--ms", "--tokens", "--step")),
            bool_flags=frozenset(("--zero-read", "--zero-broxy-call", "--raw-fallback", "--external-calls")),
        )
        require(is_consent_enabled(env), "flags_off")
        step_seq = _required_step(opts)
        arm = store.arm(tail[0])
        outcome, verification, ack = tail[1], tail[2], tail[3]
        cause = opts.get("--cause", "none")
        require(cause == "none" or cause in RECOVERED_CAUSES, "invalid_recovered_cause")
        wall_ms = _parse_nonneg_or_unmeasured(opts["--ms"]) if "--ms" in opts else None
        toks = _parse_tokens_opt(opts["--tokens"]) if "--tokens" in opts else None
        # Omitted flags pass None so `apply_finish_step` derives truth from durable
        # `active_step` counters; explicitly supplied flags act as strict assertions.
        zero_broxy_assert = True if "--zero-broxy-call" in flags else None
        zero_read_assert = True if ("--zero-read" in flags or "--zero-broxy-call" in flags) else None
        raw_fallback_assert = True if "--raw-fallback" in flags else None
        external_calls_assert = True if "--external-calls" in flags else None
        state = arm.record_finish_step(
            outcome=outcome,
            verification=verification,
            ack=ack,
            recovered_cause=cause,
            zero_read=zero_read_assert,
            zero_broxy_call=zero_broxy_assert,
            had_raw_fallback=raw_fallback_assert,
            had_external_calls=external_calls_assert,
            wall_duration_ms=wall_ms,
            tokens=toks,
            expected_step_seq=step_seq,
            day=day,
            env=env,
        )
        return _arm_progress(state)

    if subcmd == "expire":
        require(len(tail) >= 1 and tail[0] in ARMS, "usage")
        opts, _ = _parse_options(tail[1:], value_flags=frozenset(("--step",)))
        step_seq = _required_step(opts)
        arm = store.arm(tail[0])
        state = arm.record_expire_step(expected_step_seq=step_seq, day=day)
        return _arm_progress(state)

    if subcmd == "status":
        require(len(tail) <= 1, "usage")
        meta = store.load_meta()
        if len(tail) == 1:
            require(tail[0] in ARMS, "usage")
            return summarize_arm_local(store.arm(tail[0]).load())
        return {
            "sample": sample,
            "start_day": meta["start_day"],
            "bypass_observability": meta["bypass_observability"],
            "token_truth": meta["token_truth"],
            "arms": {name: summarize_arm_local(store.arm(name).load()) for name in ARMS},
        }

    if subcmd == "compare":
        opts, _ = _parse_options(tail, value_flags=frozenset(("--expected-steps",)))
        expected = opts.get("--expected-steps")
        if expected is not None:
            require(expected.isascii() and expected.isdigit() and 0 < len(expected) <= 20,
                    "invalid_expected_steps")
            require(number(int(expected)) > 0, "invalid_expected_steps")
        meta = store.load_meta()
        reconciled: dict[str, Any] = {}
        for name in ARMS:
            arm_ledger = store.arm(name)
            state = arm_ledger.load()
            report = _pilot.efficiency(arm_ledger.root, env, day)
            reconciled[name] = reconcile_arm(state, report, day)
        comparison = compare_arms(
            reconciled["control"], reconciled["variant"],
            expected_steps=int(expected) if expected is not None else None,
        )
        verdict = comparison["verdict"]
        issues: list[str] = []
        for name in ARMS:
            for item in reconciled[name]["issues"]:
                tag = f"{name}:{item}"
                if tag not in issues:
                    issues.append(tag)
        if day < meta["last_day"]:
            issues.append("clock_rollback")
        if comparison["step_coverage"]["status"] == "mismatch":
            issues.append("step_count_mismatch")
        if verdict["status"] == "regression_hidden_as_log_win":
            issues.append("false_win_detected")
        elif verdict["status"] == "regression":
            issues.append("variant_regression")
        elif verdict["status"] == "invalid_or_incomplete":
            issues.append("trial_incomplete")
        elif "unverified_optimism" in verdict["false_win_flags"]:
            issues.append("unverified_optimism")
        return {
            "sample": sample,
            "start_day": meta["start_day"],
            "bypass_observability": meta["bypass_observability"],
            "token_truth": meta["token_truth"],
            "arms": reconciled,
            **comparison,
            "issues": issues,
        }

    raise Refusal("usage")
