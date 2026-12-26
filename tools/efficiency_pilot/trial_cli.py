"""CLI subcommand dispatcher for `pilot.py lab|live trial ...` whole-step A/B trials."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Sequence

if __package__:
    from . import pilot as _pilot
    from .step_compare import build_trial_compare_report, reconcile_arm, summarize_arm_local
    from .step_ledger import TrialStore, is_consent_enabled
    from .step_schema import (
        ALL_CALL_GROUPS,
        ARMS,
        BYPASS_MODES,
        LOSS_CLASSES,
        OUTCOMES,
        PURPOSE,
        RECOVERED_CAUSES,
        SIDE_EFFECT_MODES,
        STEP_ACKS,
        STEP_DIFFICULTIES,
        STEPS,
        TASK_KINDS,
        TOKEN_MODES,
        VERIFICATIONS,
        Refusal,
        TrialPlan,
        is_legacy_trial_meta,
        number,
        require,
    )
else:
    import pilot as _pilot  # type: ignore[no-redef]
    from step_compare import build_trial_compare_report, reconcile_arm, summarize_arm_local  # type: ignore[no-redef]
    from step_ledger import TrialStore, is_consent_enabled  # type: ignore[no-redef]
    from step_schema import (  # type: ignore[no-redef]
        ALL_CALL_GROUPS,
        ARMS,
        BYPASS_MODES,
        LOSS_CLASSES,
        OUTCOMES,
        PURPOSE,
        RECOVERED_CAUSES,
        SIDE_EFFECT_MODES,
        STEP_ACKS,
        STEP_DIFFICULTIES,
        STEPS,
        TASK_KINDS,
        TOKEN_MODES,
        VERIFICATIONS,
        Refusal,
        TrialPlan,
        is_legacy_trial_meta,
        number,
        require,
    )


def _parse_pos_int(raw: str, message: str = "invalid_number") -> int:
    require(raw.isascii() and raw.isdigit() and 0 < len(raw) <= 20, message)
    val = int(raw)
    require(number(val) > 0, message)
    return val


def _parse_nonneg_int(raw: str, message: str = "invalid_number") -> int:
    require(raw.isascii() and raw.isdigit() and 0 < len(raw) <= 20, message)
    val = int(raw)
    number(val)
    return val


def _parse_strata_spec(raw: str) -> dict[str, int]:
    require(isinstance(raw, str) and 0 < len(raw) <= 128, "invalid_plan")
    counts = dict.fromkeys(STEP_DIFFICULTIES, 0)
    seen: set[str] = set()
    for part in raw.split(","):
        key, sep, val = part.partition(":")
        require(sep == ":" and key in STEP_DIFFICULTIES and key not in seen, "invalid_plan")
        seen.add(key)
        counts[key] = _parse_nonneg_int(val, "invalid_plan")
    require(sum(counts.values()) > 0, "invalid_plan")
    return counts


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


def _required_call(opts: dict[str, str]) -> int:
    require("--call" in opts, "missing_call_seq")
    raw = opts["--call"]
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
        opts, flags = _parse_options(
            tail,
            value_flags=frozenset(("--bypass", "--tokens", "--side-effects")),
            bool_flags=frozenset(("--extended",)),
        )
        bypass = opts.get("--bypass", "unobserved")
        tokens = opts.get("--tokens", "unmeasured")
        side_effects = opts.get("--side-effects", "unobserved")
        extended_opt: bool | None = True if "--extended" in flags else None
        require(
            bypass in BYPASS_MODES
            and tokens in TOKEN_MODES
            and side_effects in SIDE_EFFECT_MODES,
            "invalid_config",
        )
        store = TrialStore.init(
            root,
            sample=sample,
            env=env,
            bypass_observability=bypass,
            token_truth=tokens,
            side_effect_observability=side_effects,
            extended=extended_opt,
            day=day,
        )
        meta = store.load_meta()
        return {
            "version": meta["version"],
            "sample": sample,
            "arms": list(ARMS),
            "bypass_observability": bypass,
            "side_effect_observability": side_effects,
            "token_truth": tokens,
            "start_day": meta["start_day"],
        }

    store = TrialStore(root, sample=sample, env=env, day_provider=lambda: day)

    if subcmd == "begin":
        require(len(tail) >= 1 and tail[0] in ARMS, "usage")
        opts, _ = _parse_options(
            tail[1:],
            value_flags=frozenset(
                ("--difficulty", "--work-units", "--files", "--input-bytes", "--task-kind")
            ),
        )
        require(not ("--work-units" in opts and "--files" in opts), "usage")
        require(is_consent_enabled(env), "flags_off")
        difficulty = opts.get("--difficulty")
        if difficulty is not None:
            require(difficulty in STEP_DIFFICULTIES, "invalid_difficulty")
        task_kind = opts.get("--task-kind")
        if task_kind is not None:
            require(task_kind in TASK_KINDS, "invalid_task_kind")
        wu_raw = opts.get("--work-units", opts.get("--files"))
        work_units = _parse_nonneg_int(wu_raw) if wu_raw is not None else None
        input_bytes = (
            _parse_nonneg_int(opts["--input-bytes"]) if "--input-bytes" in opts else None
        )
        arm = store.arm(tail[0])
        state = arm.record_begin_manual_step(
            difficulty=difficulty,
            work_units=work_units,
            input_scope_bytes=input_bytes,
            task_kind=task_kind,
            day=day,
            env=env,
        )
        return _arm_progress(state)

    if subcmd == "side-effect-repeat":
        require(len(tail) >= 1 and tail[0] in ARMS, "usage")
        opts, _ = _parse_options(tail[1:], value_flags=frozenset(("--step", "--count")))
        require(is_consent_enabled(env), "flags_off")
        step_seq = _required_step(opts)
        count = _parse_pos_int(opts["--count"]) if "--count" in opts else 1
        arm = store.arm(tail[0])
        state = arm.record_side_effect_repeat(
            count=count,
            expected_step_seq=step_seq,
            day=day,
            env=env,
        )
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
        return {**_arm_progress(state), "active_call_seq": state["active_step"]["call_seq"]}

    if subcmd == "call-after":
        require(
            len(tail) >= 3
            and tail[0] in ARMS
            and tail[1] in ALL_CALL_GROUPS
            and tail[2] in OUTCOMES,
            "usage",
        )
        opts, _ = _parse_options(
            tail[3:], value_flags=frozenset(("--purpose", "--bytes", "--ms", "--step", "--call"))
        )
        require(is_consent_enabled(env), "flags_off")
        step_seq = _required_step(opts)
        call_seq = _required_call(opts)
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
            expected_call_seq=call_seq,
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
        return {**_arm_progress(state), "active_call_seq": state["active_step"]["call_seq"]}

    if subcmd == "external-after":
        require(len(tail) >= 1 and tail[0] in ARMS, "usage")
        opts, _ = _parse_options(tail[1:], value_flags=frozenset(("--bytes", "--ms", "--step", "--call")))
        require(is_consent_enabled(env), "flags_off")
        step_seq = _required_step(opts)
        call_seq = _required_call(opts)
        arm = store.arm(tail[0])
        obs_bytes = _parse_nonneg_or_unmeasured(opts["--bytes"]) if "--bytes" in opts else None
        obs_ms = _parse_nonneg_or_unmeasured(opts["--ms"]) if "--ms" in opts else None
        state = arm.record_external_call_after(
            output_bytes=obs_bytes,
            duration_ms=obs_ms,
            expected_step_seq=step_seq,
            expected_call_seq=call_seq,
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
            value_flags=frozenset(
                ("--cause", "--ms", "--tokens", "--step", "--side-effect", "--repeat-count")
            ),
            bool_flags=frozenset(("--zero-read", "--zero-broxy-call", "--raw-fallback", "--external-calls")),
        )
        require(is_consent_enabled(env), "flags_off")
        step_seq = _required_step(opts)
        arm = store.arm(tail[0])
        outcome, verification, ack = tail[1], tail[2], tail[3]
        cause = opts.get("--cause", "none")
        require(cause == "none" or cause in RECOVERED_CAUSES, "invalid_recovered_cause")
        side_effect = opts.get("--side-effect")
        rep_count = _parse_nonneg_int(opts["--repeat-count"]) if "--repeat-count" in opts else 0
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
            side_effect=side_effect,
            repeated_effect_count=rep_count,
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
        meta_se = "unobserved" if is_legacy_trial_meta(meta) else meta["side_effect_observability"]
        return {
            "sample": sample,
            "start_day": meta["start_day"],
            "bypass_observability": meta["bypass_observability"],
            "side_effect_observability": meta_se,
            "token_truth": meta["token_truth"],
            "arms": {name: summarize_arm_local(store.arm(name).load()) for name in ARMS},
        }

    if subcmd == "compare":
        opts, _ = _parse_options(
            tail,
            value_flags=frozenset((
                "--expected-steps",
                "--expected-hard",
                "--expected-strata",
                "--expected-work-units",
                "--expected-input-bytes",
                "--loss-class",
            )),
        )
        expected = opts.get("--expected-steps")
        expected_steps_int = (
            _parse_pos_int(expected, "invalid_expected_steps") if expected is not None else None
        )
        expected_strata = (
            _parse_strata_spec(opts["--expected-strata"])
            if "--expected-strata" in opts
            else None
        )
        expected_hard = (
            _parse_nonneg_int(opts["--expected-hard"], "invalid_plan")
            if "--expected-hard" in opts
            else None
        )
        expected_work_units = (
            _parse_nonneg_int(opts["--expected-work-units"], "invalid_plan")
            if "--expected-work-units" in opts
            else None
        )
        expected_input_bytes = (
            _parse_nonneg_int(opts["--expected-input-bytes"], "invalid_plan")
            if "--expected-input-bytes" in opts
            else None
        )
        target_loss_class = opts.get("--loss-class")
        if target_loss_class is not None:
            require(target_loss_class in LOSS_CLASSES, "invalid_loss_class")

        plan: TrialPlan | None = None
        if any(
            x is not None
            for x in (expected_strata, expected_hard, expected_work_units, expected_input_bytes)
        ):
            if expected_steps_int is None:
                require(expected_strata is not None, "invalid_plan")
                assert expected_strata is not None
                expected_steps_int = sum(expected_strata.values())
            plan = TrialPlan(
                expected_steps=expected_steps_int,
                expected_by_difficulty=expected_strata,
                expected_hard_steps=expected_hard,
                expected_work_units_sum=expected_work_units,
                expected_input_bytes_sum=expected_input_bytes,
            )

        meta = store.load_meta()
        reconciled: dict[str, Any] = {}
        for name in ARMS:
            arm_ledger = store.arm(name)
            state = arm_ledger.load()
            report = _pilot.efficiency(arm_ledger.root, env, day)
            reconciled[name] = reconcile_arm(state, report, day)
        return build_trial_compare_report(
            sample,
            meta,
            reconciled,
            day=day,
            expected_steps=expected_steps_int,
            plan=plan,
            target_loss_class=target_loss_class,
        )

    raise Refusal("usage")
