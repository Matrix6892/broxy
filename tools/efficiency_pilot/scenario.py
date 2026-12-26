"""Executable Control-vs-Variant pilot scenario and empirical blind-zone benchmark.

Runs end-to-end controller trials using `agent_actions.BroxyActions` +
`efficiency_pilot.TrialStore` + `pilot.py lab trial compare`, using only
synthetic data inside `$TMPDIR` with live telemetry strictly disabled.

Usage inside RAMshift:
  uv run --offline --no-project --no-env-file python3 -I -B tools/efficiency_pilot/scenario.py
  uv run --offline --no-project --no-env-file python3 -I -B tools/efficiency_pilot/scenario.py --broxy-cli /abs/path/to/broxy
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any, Callable

_THIS_DIR = Path(__file__).resolve().parent
_TOOLS_DIR = _THIS_DIR.parent
for _p in (str(_THIS_DIR), str(_TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from agent_actions import (  # noqa: E402
    BroxyActions,
    LabelProtocol,
    Reason,
    Switch,
    VerificationVerdict,
)
import pilot  # noqa: E402
from step_ledger import ArmLedger, TrialStore  # noqa: E402


# Synthetic Broxy CLI simulator maintaining a genuine `0.2.7-efficiency1` JSON
# store under `$XDG_STATE_HOME/sim-efficiency1.json`. Supports controlled fault
# injection (e.g. `SIM_DROP_CALL=1`, `SIM_DROP_STEP=1`, `SIM_REFUSE_PRESENTATION=1`)
# without touching any real user state or running any external commands.
SIM_BROXY_PY = r'''#!{python}
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import sys

BUILD = "0.2.7-efficiency1"
DAY = int(os.environ.get("SIM_UTC_DAY", "1000"))
GROUPS = ("pairs", "logs", "raw", "local")
FORCED = ("missing_detail", "capture_gap", "reference_unavailable")
PURPOSE = ("initial", "verify", "drill", "retry", "unknown")
REASON = (
    "planned", "missing_detail", "capture_gap", "reference_unavailable",
    "filter_failure", "child_failure", "wrong_request", "changed_input",
    "other", "unknown",
)
SWITCH = ("unchanged", "to_raw", "to_summary", "to_triage", "other", "unknown")


def drill_bucket(purpose, reason):
    if purpose == "unknown" or (purpose == "drill" and reason in ("unknown", "other")):
        return "unknown"
    return "forced" if purpose == "drill" and reason in FORCED else "other"


def resolve_labels(env):
    p = env.get("BROXY_EFFICIENCY_PURPOSE")
    r = env.get("BROXY_EFFICIENCY_REASON")
    if "BROXY_EFFICIENCY_PURPOSE" not in env and "BROXY_EFFICIENCY_REASON" not in env:
        sig = env.get("BROXY_EFFICIENCY_ACTION", "")
        act, sep, detail = sig.partition(":")
        if act in ("read", "repeat"):
            p = "drill" if act == "read" else "retry"
            r = detail if sep else "unknown"
        elif sig == "start":
            p, r = "initial", "unknown"
        elif sig == "check":
            p, r = "verify", "planned"
        else:
            p, r = "unknown", "unknown"
    p = p if p in PURPOSE else "unknown"
    r = r if r in REASON else "unknown"
    s = env.get("BROXY_EFFICIENCY_SWITCH", "unknown")
    s = s if s in SWITCH else "unknown"
    return p, r, s


def store_path():
    root = Path(os.environ["XDG_STATE_HOME"])
    return root / "sim-efficiency1.json"


def load_store():
    p = store_path()
    if not p.exists():
        return {"events": [], "steps": {}, "dropped": 0}
    return json.loads(p.read_text(encoding="utf-8"))


@contextmanager
def update_store():
    # Each lab has a private simulator executable. Its inode is stable across
    # atomic replacements of the JSON and independent of the pilot ledger.
    with open(__file__, "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        data = load_store()
        yield data
        p = store_path()
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
        os.replace(tmp, p)


def ratio(n, d):
    return n / d if d else None


def build_report(data):
    metrics = {g: dict(calls=0, complete=0, input_bytes=0, output_bytes=0) for g in GROUPS}
    counts = {
        "purpose": {}, "reason": {}, "mode_switch": {},
        "log_purpose": {}, "log_drill": {},
        "operations": {}, "retry_reasons": {}, "drill_reasons": {},
        "steps": dict(data["steps"]),
    }

    def add_vol(tbl, key, size):
        e = tbl.setdefault(key, dict(calls=0, output_bytes=0))
        e["calls"] += 1
        e["output_bytes"] += size

    op_for_group = {"pairs": "run", "logs": "slice", "raw": "raw", "local": "project"}
    for ev in data["events"]:
        g, p, r, s, comp, inp, out, *detail = ev
        size = out if comp else 0
        m = metrics[g]
        m["calls"] += 1
        if comp:
            m["complete"] += 1
            m["input_bytes"] += inp
            m["output_bytes"] += size
        add_vol(counts["purpose"], p, size)
        add_vol(counts["reason"], r, size)
        add_vol(counts["mode_switch"], s, size)
        if g == "logs":
            add_vol(counts["log_purpose"], p, size)
            add_vol(counts["log_drill"], drill_bucket(p, r), size)
        op = detail[0] if detail else op_for_group[g]
        op_row = counts["operations"].setdefault(
            op, dict(calls=0, complete=0, input_bytes=0, output_bytes=0, expanded_bytes=0)
        )
        op_row["calls"] += 1
        if comp:
            op_row["complete"] += 1
            op_row["input_bytes"] += inp
            op_row["output_bytes"] += size
        if p == "retry":
            b = counts["retry_reasons"].setdefault(op, {})
            b[r] = b.get(r, 0) + 1
        elif p == "drill":
            b = counts["drill_reasons"].setdefault(op, {})
            b[r] = b.get(r, 0) + 1

    logs = metrics["logs"]
    pairs = metrics["pairs"]
    forced = counts["log_drill"].get("forced", {}).get("output_bytes", 0)
    unk_calls = counts["log_drill"].get("unknown", {}).get("calls", 0)
    unk_bytes = counts["log_drill"].get("unknown", {}).get("output_bytes", 0)
    steps = counts["steps"]
    evaluable = sum(steps.get(k, 0) for k in ("first_pass", "recovered", "unresolved"))
    known_p = sum(v["calls"] for k, v in counts["purpose"].items() if k != "unknown")
    retries = counts["purpose"].get("retry", {}).get("calls", 0)
    metrics.update(
        log_call_coverage=ratio(logs["calls"] - unk_calls, logs["calls"]),
        log_byte_coverage=ratio(logs["output_bytes"] - unk_bytes, logs["output_bytes"]),
        log_read_share=ratio(logs["output_bytes"], pairs["input_bytes"]),
        forced_lower=ratio(forced, pairs["input_bytes"]),
        forced_upper=ratio(forced + unk_bytes, pairs["input_bytes"]),
        first_pass_rate=ratio(steps.get("first_pass", 0), evaluable),
        retry_rate=ratio(retries, known_p),
    )
    dropped = data.get("dropped", 0)
    eff_storage = {
        "fallback_writes": 0,
        "dropped": dropped,
        "dropped_by_reason": {"lock_timeout": dropped} if dropped else {},
    }
    reasons_storage = {"fallback_writes": 0, "dropped": 0, "dropped_by_reason": {}}
    storage = {
        "status": "degraded" if dropped else "best_effort",
        "efficiency": eff_storage,
        "reasons": reasons_storage,
    }
    window = {"counts": counts, "metrics": metrics, "storage": storage}
    return {
        "build": BUILD,
        "utc_day": DAY,
        "last_7_days": window,
        "last_30_days": window,
    }


def main():
    args = sys.argv[1:]
    if args == ["feedback", "efficiency"]:
        rep = build_report(load_store())
        sys.stdout.write(json.dumps(rep, sort_keys=True))
        return 0
    if len(args) == 4 and args[:3] == ["feedback", "step", "--case"]:
        if os.environ.get("SIM_DROP_STEP") == "1":
            with update_store() as data:
                data["dropped"] = data.get("dropped", 0) + 1
            sys.stderr.write("broxy: could not record local step (lock_timeout)\n")
            return 2
        if os.environ.get("BROXY_FEEDBACK") == "1" and os.environ.get("BROXY_EFFICIENCY") == "1":
            with update_store() as data:
                case = args[3]
                data["steps"][case] = data["steps"].get(case, 0) + 1
        sys.stdout.write("recorded locally\n")
        return 0

    if not args:
        return 2
    first = args[0]
    group = None
    if first == "run":
        pre = args[1:args.index("--")] if "--" in args else args[1:]
        group = "raw" if "--raw" in pre else "pairs"
    elif first == "scan":
        if "--rehydrate" in args[1:]:
            group = None
        elif "--project" in args[1:] or "--handoff" in args[1:]:
            group = "local"
        else:
            group = "pairs"
    elif first == "log" and len(args) >= 2 and args[1] in ("slice", "grep", "facts", "triage"):
        group = "logs"
    elif first == "reconcile":
        group = "local"

    # The synthetic fixture optionally records one closed action code per
    # attempted command, separately from the telemetry under test.
    if os.environ.get("SIM_CALL_COUNTER") == "1":
        with Path(__file__).with_name("invocations.count").open("ab") as witness:
            witness.write({"pairs": b"P", "logs": b"L"}.get(group, b"?"))
    in_bytes = int(os.environ.get("SIM_IN_BYTES", "0"))
    payload = os.environ.get("SIM_STDOUT")
    out_bytes = (len(payload.encode("utf-8")) if payload is not None
                 else int(os.environ.get("SIM_OUT_BYTES", "0")))
    refuse = os.environ.get("SIM_REFUSE_PRESENTATION") == "1"
    collected = os.environ.get("BROXY_FEEDBACK") == "1" and os.environ.get("BROXY_EFFICIENCY") == "1"

    if group is not None and collected:
        with update_store() as data:
            if os.environ.get("SIM_DROP_CALL") == "1":
                data["dropped"] = data.get("dropped", 0) + 1
            else:
                p, r, s = resolve_labels(os.environ)
                inp = in_bytes if not refuse and group in ("pairs", "raw", "local") else 0
                event = [group, p, r, s, not refuse, inp, 0 if refuse else out_bytes]
                if group == "logs":
                    event.append({"facts": "grep_view", "triage": "log_triage"}.get(args[1], args[1]))
                data["events"].append(event)

    if refuse:
        msg = "broxy: child status 0, output presentation refused (stage=redaction, reason=malformed_json, safe_summary=none): synthetic\n"
        sys.stderr.write(msg)
        return 2

    if payload is not None:
        sys.stdout.buffer.write(payload.encode("utf-8"))
    elif out_bytes > 0:
        sys.stdout.write("x" * out_bytes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def create_sim_broxy(base: Path) -> Path:
    cli = base / "sim-broxy"
    script = SIM_BROXY_PY.replace("{python}", sys.executable)
    with os.fdopen(os.open(cli, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o700), "w", encoding="utf-8") as f:
        f.write(script)
    return cli


def _arm_env(arm: ArmLedger, *, extra: dict[str, str] | None = None, day: int = 1000) -> dict[str, str]:
    env = {
        "PATH": "/usr/bin:/bin",
        "XDG_STATE_HOME": str(arm.root),
        "BROXY_FEEDBACK": "1",
        "BROXY_EFFICIENCY": "1",
        "SIM_UTC_DAY": str(day),
    }
    if extra:
        env.update(extra)
    return env


def _sim_env(
    arm: ArmLedger,
    *,
    in_bytes: int = 0,
    out_bytes: int = 0,
    drop_call: bool = False,
    drop_step: bool = False,
    refuse: bool = False,
    day: int = 1000,
) -> dict[str, str]:
    return _arm_env(
        arm,
        day=day,
        extra={
            "SIM_IN_BYTES": str(in_bytes),
            "SIM_OUT_BYTES": str(out_bytes),
            "SIM_DROP_CALL": "1" if drop_call else "0",
            "SIM_DROP_STEP": "1" if drop_step else "0",
            "SIM_REFUSE_PRESENTATION": "1" if refuse else "0",
        },
    )


def _run_control_standard(
    cli: Path,
    arm: ArmLedger,
    *,
    n_steps: int = 10,
    wall_ms: int = 1000,
    task_fix_steps: int = 0,
    tokens: tuple[int, int, int] | None = None,
    day: int = 1000,
) -> None:
    """Control baseline: 1 summarized pair (1000B -> 400B) + 1 log read (100B), 100% verified correct."""
    actions = BroxyActions(cli, protocol=LabelProtocol.ACTION, env=_arm_env(arm, day=day))
    for i in range(n_steps):
        lease = arm.begin_step(auto_finish=False, day=day)
        with actions.step(observer=lease) as step:
            step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=400, day=day))
            step.check(["log", "slice", "ref_syn", "1..5"], env=_sim_env(arm, out_bytes=100, day=day))
            if i < task_fix_steps:
                step.repeat(
                    ["run", "--", "task"],
                    reason=Reason.CHILD_FAILURE,
                    env=_sim_env(arm, in_bytes=1000, out_bytes=400, day=day),
                )
            step.confirm_solved()
        lease.finish(
            verification=VerificationVerdict.VERIFIED_CORRECT,
            wall_duration_ms=wall_ms,
            tokens=tokens,
            day=day,
        )


def _run_case(
    tmp_root: Path,
    cli: Path,
    name: str,
    run_control: Callable[[Path, ArmLedger], None],
    run_variant: Callable[[Path, ArmLedger], None],
    *,
    bypass_observability: str = "unobserved",
    token_truth: str = "unmeasured",
    day: int = 1000,
) -> dict[str, Any]:
    trial_dir = tmp_root / name
    trial_dir.mkdir(mode=0o700)
    env = {
        "PATH": "/usr/bin:/bin",
        "XDG_STATE_HOME": str(trial_dir),
        "PILOT_BROXY": str(cli),
        "BROXY_FEEDBACK": "1",
        "BROXY_EFFICIENCY": "1",
        "SIM_UTC_DAY": str(day),
    }
    store = TrialStore.init(
        trial_dir,
        sample="lab",
        env=env,
        bypass_observability=bypass_observability,
        token_truth=token_truth,
        day=day,
        day_provider=lambda: day,
    )
    run_control(cli, store.arm("control"))
    run_variant(cli, store.arm("variant"))
    # The scenario plan prescribes ten tasks even if recording a task fails.
    return pilot.execute(["lab", "trial", "compare", "--expected-steps", "10"], env, day)


def run_adversarial_suite(tmp_root: str) -> dict[str, Any]:
    """Run 12 Control-vs-Variant scenarios plus the A/A baseline."""
    with tempfile.TemporaryDirectory(dir=tmp_root) as raw_dir:
        base = Path(raw_dir)
        cli = create_sim_broxy(base)
        results: dict[str, Any] = {}

        # S0: A/A baseline (identical arms -> clean inconclusive, 0 issues, 0 false wins).
        results["s0_aa_baseline"] = _run_case(
            base, cli, "s0", _run_control_standard, _run_control_standard
        )

        # S1 (F1): Zero-read silent wrong answers hidden behind 80% pairs savings & 0 log reads!
        def v_f1(c: Path, arm: ArmLedger) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for i in range(10):
                lease = arm.begin_step(auto_finish=False)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=200))
                    step.confirm_solved()
                ver = VerificationVerdict.VERIFIED_WRONG if i < 3 else VerificationVerdict.VERIFIED_CORRECT
                lease.finish(verification=ver, wall_duration_ms=900)

        results["s1_f1_zero_read_wrong_answers"] = _run_case(base, cli, "s1", _run_control_standard, v_f1)

        # S2 (F2): Pre-call aborts (zero Broxy calls!) invisible to efficiency1 & old SKIPPED_EMPTY.
        def v_f2(c: Path, arm: ArmLedger) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for i in range(10):
                lease = arm.begin_step(auto_finish=False)
                if i < 3:
                    # Step starts BEFORE first call and aborts with 0 Broxy calls.
                    try:
                        with actions.step(observer=lease):
                            raise RuntimeError("pre_call_abort")
                    except RuntimeError:
                        pass
                    lease.finish(verification=VerificationVerdict.VERIFIED_WRONG, wall_duration_ms=800)
                else:
                    with actions.step(observer=lease) as step:
                        step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=200))
                        step.confirm_solved()
                    lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=800)

        results["s2_f2_pre_call_aborts"] = _run_case(base, cli, "s2", _run_control_standard, v_f2)

        # S3 (F3): Zero-read retry inflation on `pairs` (impact1 claims 75% savings while output & calls explode!).
        def v_f3(c: Path, arm: ArmLedger) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for _ in range(10):
                lease = arm.begin_step(auto_finish=False)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=250))
                    for _ in range(3):
                        step.repeat(
                            ["run", "--", "task"],
                            reason=Reason.MISSING_DETAIL,
                            env=_sim_env(arm, in_bytes=1000, out_bytes=250),
                        )
                    step.confirm_solved()
                lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=1000)

        results["s3_f3_zero_read_pairs_retry_inflation"] = _run_case(
            base, cli, "s3", _run_control_standard, v_f3
        )

        # S4 (F4): Raw-mode fallback escape (`logs == 0`, `raw` excluded from impact1!).
        def v_f4(c: Path, arm: ArmLedger) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for _ in range(10):
                lease = arm.begin_step(auto_finish=False)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=200))
                    step.repeat(
                        ["run", "--raw", "--", "task"],
                        reason=Reason.MISSING_DETAIL,
                        switch=Switch.TO_RAW,
                        env=_sim_env(arm, in_bytes=1000, out_bytes=1000),
                    )
                    step.confirm_solved()
                lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=1000)

        results["s4_f4_raw_fallback_escape"] = _run_case(base, cli, "s4", _run_control_standard, v_f4)

        # S5 (F5): Local & excluded Broxy command bloat (`logs == 0`, `pairs` reduction looks huge).
        def v_f5(c: Path, arm: ArmLedger) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for _ in range(10):
                lease = arm.begin_step(auto_finish=False)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=150))
                    step.call(["scan", "--project"], env=_sim_env(arm, in_bytes=500, out_bytes=450))
                    step.call(["diff", "--summary", "a", "b"], env=_sim_env(arm, out_bytes=300))
                    step.confirm_solved()
                lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=1000)

        results["s5_f5_local_and_other_bloat"] = _run_case(base, cli, "s5", _run_control_standard, v_f5)

        # S6 (F6): Latency regression hidden behind byte savings & zero log reads.
        def v_f6(c: Path, arm: ArmLedger) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for _ in range(10):
                lease = arm.begin_step(auto_finish=False)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=200))
                    step.confirm_solved()
                lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=6000)

        results["s6_f6_latency_regression"] = _run_case(base, cli, "s6", _run_control_standard, v_f6)

        # S7 (F7): Conflated `recovered` causes (Control = task_fix, Variant = broxy_forced).
        def c_f7(c: Path, arm: ArmLedger) -> None:
            _run_control_standard(c, arm, n_steps=10, task_fix_steps=4)

        def v_f7(c: Path, arm: ArmLedger) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for i in range(10):
                lease = arm.begin_step(auto_finish=False)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=250))
                    if i < 4:
                        step.repeat(
                            ["run", "--", "task"],
                            reason=Reason.FILTER_FAILURE,
                            env=_sim_env(arm, in_bytes=1000, out_bytes=250),
                        )
                    step.confirm_solved()
                lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=1000)

        results["s7_f7_broxy_forced_vs_task_fix"] = _run_case(base, cli, "s7", c_f7, v_f7)

        # S8 (F8): Unverified optimism (50% unverified steps cannot win!).
        def v_f8(c: Path, arm: ArmLedger) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for i in range(10):
                lease = arm.begin_step(auto_finish=False)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=150))
                    step.confirm_solved()
                ver = VerificationVerdict.UNVERIFIED if i < 5 else VerificationVerdict.VERIFIED_CORRECT
                lease.finish(verification=ver, wall_duration_ms=500)

        results["s8_f8_unverified_optimism"] = _run_case(base, cli, "s8", _run_control_standard, v_f8)

        # S9 (F9): Telemetry drops + in-flight crash biasing efficiency1 view.
        def v_f9(c: Path, arm: ArmLedger) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for _ in range(7):
                lease = arm.begin_step(auto_finish=False)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=200))
                    step.confirm_solved()
                lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=800)
            for _ in range(2):
                lease = arm.begin_step(auto_finish=False)
                with actions.step(observer=lease, env=_sim_env(arm, drop_step=True)) as step:
                    step.call(
                        ["run", "--", "task"],
                        env=_sim_env(arm, in_bytes=1000, out_bytes=200, drop_call=True, drop_step=True),
                    )
                    step.mark_unresolved()
                # Step emission drops via lock_timeout -> efficiency1 sees ONLY the 7 first_pass steps!
                lease.finish(
                    verification=VerificationVerdict.VERIFIED_WRONG,
                    wall_duration_ms=1500,
                )
            # 10th step started BEFORE first call and crashed in-flight!
            arm.begin_step(auto_finish=False)

        results["s9_f9_telemetry_drops_and_inflight"] = _run_case(
            base, cli, "s9", _run_control_standard, v_f9
        )

        # S10 (F10 wall): Genuine Broxy-level win WITHOUT bypass/token truth -> broxy_scoped_win only!
        def v_genuine(
            c: Path,
            arm: ArmLedger,
            *,
            tokens: tuple[int, int, int] | None = None,
            extra_external_bytes: int | None = None,
        ) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for _ in range(10):
                lease = arm.begin_step(auto_finish=False)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=200))
                    if extra_external_bytes is not None:
                        with step.external_call() as external:
                            external.record(output_bytes=extra_external_bytes, duration_ms=10)
                    step.confirm_solved()
                lease.finish(
                    verification=VerificationVerdict.VERIFIED_CORRECT,
                    wall_duration_ms=700,
                    tokens=tokens,
                )

        results["s10_f10_wall_broxy_scoped_win"] = _run_case(
            base, cli, "s10", _run_control_standard, v_genuine
        )

        # S11: Full observed win WITH controller bypass tracking + external API token truth,
        # plus its mirror S12 where external bypass + tokens regress while Broxy bytes shrink!
        results["s11_full_observed_win"] = _run_case(
            base,
            cli,
            "s11",
            lambda c, arm: _run_control_standard(c, arm, tokens=(800, 200, 150)),
            lambda c, arm: v_genuine(c, arm, tokens=(400, 200, 120)),
            bypass_observability="controller_observed",
            token_truth="api_usage",
        )
        results["s12_observed_bypass_and_token_regression"] = _run_case(
            base,
            cli,
            "s12",
            lambda c, arm: _run_control_standard(c, arm, tokens=(800, 200, 150)),
            lambda c, arm: v_genuine(c, arm, tokens=(1400, 200, 300), extra_external_bytes=2000),
            bypass_observability="controller_observed",
            token_truth="api_usage",
        )

        f1_to_f9 = (
            "s1_f1_zero_read_wrong_answers",
            "s2_f2_pre_call_aborts",
            "s3_f3_zero_read_pairs_retry_inflation",
            "s4_f4_raw_fallback_escape",
            "s5_f5_local_and_other_bloat",
            "s6_f6_latency_regression",
            "s7_f7_broxy_forced_vs_task_fix",
            "s8_f8_unverified_optimism",
            "s9_f9_telemetry_drops_and_inflight",
        )
        legacy_false_wins = sum(
            1 for k in f1_to_f9 if results[k]["verdict"]["naive_legacy_looks_better"]
        )
        whole_step_blocked = sum(
            1
            for k in f1_to_f9
            if results[k]["verdict"]["status"] in ("regression_hidden_as_log_win", "regression", "inconclusive")
            and (results[k]["verdict"]["false_win_detected"] or "unverified_optimism" in results[k]["verdict"]["false_win_flags"])
        )
        compact = {
            name: {
                "verdict": data["verdict"],
                "issues": data["issues"],
                "control_started": data["arms"]["control"]["steps"]["started"],
                "variant_started": data["arms"]["variant"]["steps"]["started"],
                "control_zero_read": data["arms"]["control"]["steps"]["zero_read"],
                "variant_zero_read": data["arms"]["variant"]["steps"]["zero_read"],
            }
            for name, data in results.items()
        }
        return {
            "mode": "adversarial_suite",
            "empirical_summary": {
                "observable_false_win_cases": len(f1_to_f9),
                "legacy_pilot_looks_like_win": legacy_false_wins,
                "whole_step_pilot_blocked": whole_step_blocked,
                "observable_false_win_leak_rate_before": legacy_false_wins / len(f1_to_f9),
                "observable_false_win_leak_rate_after": (len(f1_to_f9) - whole_step_blocked) / len(f1_to_f9),
                "wall_unobserved_scope": results["s10_f10_wall_broxy_scoped_win"]["verdict"]["proven_scope"],
                "wall_blind_spots": results["s10_f10_wall_broxy_scoped_win"]["verdict"]["blind_spots"],
                "full_observed_scope": results["s11_full_observed_win"]["verdict"]["proven_scope"],
                "observed_bypass_regression_verdict": results["s12_observed_bypass_and_token_regression"]["verdict"]["status"],
            },
            "scenarios": compact,
        }


def run_real_broxy_smoke(tmp_root: str, broxy_cli: str) -> dict[str, Any]:
    """Run a synthetic isolated two-arm trial against a real local Broxy CLI binary inside $TMPDIR."""
    cli = Path(broxy_cli)
    if not cli.is_absolute() or not cli.is_file() or not os.access(cli, os.X_OK):
        raise ValueError("broxy_cli must be an absolute path to an executable binary")
    with tempfile.TemporaryDirectory(dir=tmp_root) as raw_dir:
        base = Path(raw_dir)
        home_dir = base / "home"
        home_dir.mkdir(mode=0o700)
        trial_dir = base / "trial"
        trial_dir.mkdir(mode=0o700)
        work_dir = base / "work"
        work_dir.mkdir(mode=0o700)
        sample_file = work_dir / "synthetic.txt"
        sample_file.write_text(
            "".join(f"line-{i:04d} synthetic-payload-item-{i % 17:02d} status=ok\n" for i in range(600)),
            encoding="utf-8",
        )

        base_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(home_dir),
            "XDG_STATE_HOME": str(trial_dir),
            "PILOT_BROXY": str(cli),
            "BROXY_FEEDBACK": "1",
            "BROXY_EFFICIENCY": "1",
            "BROXY_AGENT": "1",
        }
        day = int(__import__("time").time()) // 86400
        store = TrialStore.init(trial_dir, sample="lab", env=base_env, day=day, day_provider=lambda: day)

        def arm_env(arm: ArmLedger) -> dict[str, str]:
            return {
                "PATH": "/usr/bin:/bin",
                "HOME": str(home_dir),
                "XDG_STATE_HOME": str(arm.root),
                "BROXY_FEEDBACK": "1",
                "BROXY_EFFICIENCY": "1",
                "BROXY_AGENT": "1",
            }

        # Ask both policies for the same three literal facts. A successful
        # command is a claim, not evidence that the requested row is visible.
        rows = sample_file.read_bytes().splitlines()
        for name, flags in (("control", ["--raw"]), ("variant", [])):
            arm = store.arm(name)
            actions = BroxyActions(cli, cwd=work_dir, env=arm_env(arm), timeout=10)
            for target in (rows[300], rows[598], rows[599]):
                lease = arm.begin_step(auto_finish=False, day=day)
                with actions.step(observer=lease) as step:
                    res = step.call(["run", *flags, "--", "cat", sample_file.name])
                    if res.returncode != 0:
                        raise ValueError("synthetic capture failed")
                    step.confirm_solved()
                verdict = (VerificationVerdict.VERIFIED_CORRECT if target in res.stdout
                           else VerificationVerdict.VERIFIED_WRONG)
                lease.finish(verification=verdict, day=day)

        compared = pilot.execute(["lab", "trial", "compare", "--expected-steps", "3"], base_env, day)
        return {
            "mode": "real_broxy_smoke",
            "verified": {name: arm["steps"]["verification"] for name, arm in compared["arms"].items()},
            "verdict": compared["verdict"],
            "issues": compared["issues"],
            "control_reconciliation": compared["arms"]["control"]["reconciliation"],
            "variant_reconciliation": compared["arms"]["variant"]["reconciliation"],
            "control_output": compared["arms"]["control"]["metrics"]["total_output_bytes"],
            "variant_output": compared["arms"]["variant"]["metrics"]["total_output_bytes"],
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--broxy-cli",
        default=None,
        help="Optional absolute path to a real Broxy binary for isolated $TMPDIR smoke run",
    )
    args = parser.parse_args(argv)
    tmp_root = os.environ.get("TMPDIR", "")
    if not tmp_root or not os.path.isabs(tmp_root) or not os.path.isdir(tmp_root):
        sys.stderr.write("scenario.py requires an absolute TMPDIR (run inside RAMshift)\n")
        return 2
    if args.broxy_cli:
        output = run_real_broxy_smoke(tmp_root, args.broxy_cli)
    else:
        output = run_adversarial_suite(tmp_root)
    sys.stdout.write(json.dumps(output, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
