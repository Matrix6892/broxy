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
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any, Callable, Iterator
from unittest.mock import patch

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
from step_controller import LocalTrialController, PairedTask, StepAssessment  # noqa: E402
from step_ledger import ArmLedger, TrialStore  # noqa: E402
from step_schema import TaskProfile, TrialPlan  # noqa: E402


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

    effect_file = os.environ.get("SIM_EFFECT_FILE")
    if effect_file and first == "run" and "--" in args:
        child_cmd = args[args.index("--") + 1:]
        if child_cmd and child_cmd[0] == "mutate":
            ep = Path(effect_file)
            cur = int(ep.read_text(encoding="ascii").strip()) if ep.exists() else 0
            ep.write_text(str(cur + 1), encoding="ascii")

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


DEFAULT_PROFILE = TaskProfile(
    difficulty="standard",
    work_units=10,
    input_scope_bytes=1000,
    task_kind="diagnose",
)


def _run_control_standard(
    cli: Path,
    arm: ArmLedger,
    *,
    n_steps: int = 10,
    wall_ms: int = 1000,
    task_fix_steps: int = 0,
    tokens: tuple[int, int, int] | None = None,
    profile: TaskProfile = DEFAULT_PROFILE,
    side_effect: str | None = None,
    day: int = 1000,
) -> None:
    """Control baseline: 1 summarized pair (1000B -> 400B) + 1 log read (100B), 100% verified correct."""
    actions = BroxyActions(cli, protocol=LabelProtocol.ACTION, env=_arm_env(arm, day=day))
    for i in range(n_steps):
        lease = arm.begin_step(auto_finish=False, profile=profile, day=day)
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
            side_effect=side_effect,
            wall_duration_ms=wall_ms,
            tokens=tokens,
            day=day,
        )


class _FakeClock:
    """Deterministic monotonic nanosecond clock for synthetic wall-time scenarios."""

    def __init__(self, start_ns: int = 1_000_000_000) -> None:
        self.now_ns = start_ns

    def __call__(self) -> int:
        return self.now_ns

    def advance_ms(self, ms: int) -> None:
        self.now_ns += ms * 1_000_000

    def advance_ns(self, ns: int) -> None:
        self.now_ns += ns


@contextmanager
def _fake_monotonic_clock() -> Iterator[_FakeClock]:
    clk = _FakeClock()
    with patch("step_ledger.time.monotonic_ns", side_effect=clk), patch(
        "agent_actions.adapter.time.monotonic_ns", side_effect=clk
    ):
        yield clk


def _run_case(
    tmp_root: Path,
    cli: Path,
    name: str,
    run_control: Callable[[Path, ArmLedger], None],
    run_variant: Callable[[Path, ArmLedger], None],
    *,
    bypass_observability: str = "unobserved",
    side_effect_observability: str = "unobserved",
    token_truth: str = "unmeasured",
    compare_args: list[str] | None = None,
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
        side_effect_observability=side_effect_observability,
        token_truth=token_truth,
        extended=True,
        day=day,
        day_provider=lambda: day,
    )
    run_control(cli, store.arm("control"))
    run_variant(cli, store.arm("variant"))
    extra = ["--expected-steps", "10"] if compare_args is None else compare_args
    return pilot.execute(["lab", "trial", "compare", *extra], env, day)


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
                lease = arm.begin_step(auto_finish=False, profile=DEFAULT_PROFILE)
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
                lease = arm.begin_step(auto_finish=False, profile=DEFAULT_PROFILE)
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
                lease = arm.begin_step(auto_finish=False, profile=DEFAULT_PROFILE)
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
                lease = arm.begin_step(auto_finish=False, profile=DEFAULT_PROFILE)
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
                lease = arm.begin_step(auto_finish=False, profile=DEFAULT_PROFILE)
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
                lease = arm.begin_step(auto_finish=False, profile=DEFAULT_PROFILE)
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
                lease = arm.begin_step(auto_finish=False, profile=DEFAULT_PROFILE)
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
                lease = arm.begin_step(auto_finish=False, profile=DEFAULT_PROFILE)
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
                lease = arm.begin_step(auto_finish=False, profile=DEFAULT_PROFILE)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=200))
                    step.confirm_solved()
                lease.finish(verification=VerificationVerdict.VERIFIED_CORRECT, wall_duration_ms=800)
            for _ in range(2):
                lease = arm.begin_step(auto_finish=False, profile=DEFAULT_PROFILE)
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
            arm.begin_step(auto_finish=False, profile=DEFAULT_PROFILE)

        results["s9_f9_telemetry_drops_and_inflight"] = _run_case(
            base, cli, "s9", _run_control_standard, v_f9
        )

        # S10 (F10 wall): Genuine paired Broxy-level win WITHOUT bypass/side-effect/token truth
        # -> verified paired protocol yields `broxy_scoped_win` only, never `full_observed_win` or 10x!
        s10_dir = base / "s10"
        s10_dir.mkdir(mode=0o700)
        s10_env = {
            "PATH": "/usr/bin:/bin",
            "XDG_STATE_HOME": str(s10_dir),
            "PILOT_BROXY": str(cli),
            "BROXY_FEEDBACK": "1",
            "BROXY_EFFICIENCY": "1",
            "SIM_UTC_DAY": "1000",
        }
        ctrl10 = LocalTrialController.init(
            s10_dir,
            sample="lab",
            env=s10_env,
            broxy_cli=cli,
            bypass_observability="unobserved",
            side_effect_observability="unobserved",
            token_truth="unmeasured",
            day=1000,
            day_provider=lambda: 1000,
        )
        paired_tasks_10 = tuple(
            PairedTask.from_immutable(
                DEFAULT_PROFILE,
                {"idx": idx, "files": 10},
                oracle_reference={"idx": idx, "min_stdout_bytes": 200},
            )
            for idx in range(10)
        )

        with _fake_monotonic_clock() as clk10:
            def s10_ctrl_exec(task_in: Any, step: Any, lease: Any) -> dict[str, Any]:
                arm_l = ctrl10.arm("control")
                r1 = step.call(["run", "--", "task"], env=_sim_env(arm_l, in_bytes=1000, out_bytes=400))
                r2 = step.check(["log", "slice", "ref_syn", "1..5"], env=_sim_env(arm_l, out_bytes=100))
                clk10.advance_ms(950)
                step.confirm_solved()
                return {"stdout_bytes": len(r1.stdout) + len(r2.stdout)}

            def s10_var_exec(task_in: Any, step: Any, lease: Any) -> dict[str, Any]:
                arm_l = ctrl10.arm("variant")
                r1 = step.call(["run", "--", "task"], env=_sim_env(arm_l, in_bytes=1000, out_bytes=200))
                clk10.advance_ms(650)
                step.confirm_solved()
                return {"stdout_bytes": len(r1.stdout)}

            def s10_verify(oracle_ref: Any, res: dict[str, Any]) -> StepAssessment:
                clk10.advance_ms(50)
                ok = res["stdout_bytes"] >= oracle_ref["min_stdout_bytes"]
                return StepAssessment(
                    verification=(
                        VerificationVerdict.VERIFIED_CORRECT if ok else VerificationVerdict.VERIFIED_WRONG
                    ),
                )

            results["s10_f10_wall_broxy_scoped_win"] = ctrl10.run_paired(
                paired_tasks_10,
                control_execute=s10_ctrl_exec,
                variant_execute=s10_var_exec,
                verify=s10_verify,
                strict_protocol=True,
                day=1000,
            )

        # Helper still used by aggregate-only adversarial cases S12-S13.
        def v_genuine(
            c: Path,
            arm: ArmLedger,
            *,
            tokens: tuple[int, int, int] | None = None,
            extra_external_bytes: int | None = None,
            profile: TaskProfile = DEFAULT_PROFILE,
            side_effect: str | None = None,
        ) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for _ in range(10):
                lease = arm.begin_step(auto_finish=False, profile=profile)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=200))
                    if extra_external_bytes is not None:
                        with step.external_call() as external:
                            external.record(output_bytes=extra_external_bytes, duration_ms=10)
                    step.confirm_solved()
                lease.finish(
                    verification=VerificationVerdict.VERIFIED_CORRECT,
                    side_effect=side_effect,
                    wall_duration_ms=700,
                    tokens=tokens,
                )

        # S11: Full observed win WITH verified paired protocol + controller bypass + side-effect
        # tracking + API token truth, plus its mirror S12 where external bypass + tokens regress!
        s11_dir = base / "s11"
        s11_dir.mkdir(mode=0o700)
        s11_env = {**s10_env, "XDG_STATE_HOME": str(s11_dir)}
        ctrl11 = LocalTrialController.init(
            s11_dir,
            sample="lab",
            env=s11_env,
            broxy_cli=cli,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            day=1000,
            day_provider=lambda: 1000,
        )

        with _fake_monotonic_clock() as clk11:
            def s11_ctrl_exec(task_in: Any, step: Any, lease: Any) -> dict[str, Any]:
                arm_l = ctrl11.arm("control")
                r1 = step.call(["run", "--", "task"], env=_sim_env(arm_l, in_bytes=1000, out_bytes=400))
                r2 = step.check(["log", "slice", "ref_syn", "1..5"], env=_sim_env(arm_l, out_bytes=100))
                clk11.advance_ms(950)
                step.confirm_solved()
                return {
                    "stdout_bytes": len(r1.stdout) + len(r2.stdout),
                    "mutations": 0,
                    "tokens": (800, 200, 150),
                }

            def s11_var_exec(task_in: Any, step: Any, lease: Any) -> dict[str, Any]:
                arm_l = ctrl11.arm("variant")
                r1 = step.call(["run", "--", "task"], env=_sim_env(arm_l, in_bytes=1000, out_bytes=200))
                clk11.advance_ms(650)
                step.confirm_solved()
                return {
                    "stdout_bytes": len(r1.stdout),
                    "mutations": 0,
                    "tokens": (400, 200, 120),
                }

            def s11_verify(oracle_ref: Any, res: dict[str, Any]) -> StepAssessment:
                clk11.advance_ms(50)
                ok = res["stdout_bytes"] >= oracle_ref["min_stdout_bytes"]
                return StepAssessment(
                    verification=(
                        VerificationVerdict.VERIFIED_CORRECT if ok else VerificationVerdict.VERIFIED_WRONG
                    ),
                    side_effect="clean" if res["mutations"] == 0 else "repeated",
                    repeated_effect_count=max(0, res["mutations"]),
                    tokens=res["tokens"],
                )

            results["s11_full_observed_win"] = ctrl11.run_paired(
                paired_tasks_10,
                control_execute=s11_ctrl_exec,
                variant_execute=s11_var_exec,
                verify=s11_verify,
                strict_protocol=True,
                day=1000,
            )
        results["s12_observed_bypass_and_token_regression"] = _run_case(
            base,
            cli,
            "s12",
            lambda c, arm: _run_control_standard(
                c, arm, tokens=(800, 200, 150), side_effect="clean"
            ),
            lambda c, arm: v_genuine(
                c,
                arm,
                tokens=(1400, 200, 300),
                extra_external_bytes=2000,
                side_effect="clean",
            ),
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
        )

        # S13 (F11): 2x files workload asymmetry (Control checks 20 files/step, Variant checks 10).
        heavy_profile = TaskProfile(
            difficulty="standard", work_units=20, input_scope_bytes=2000, task_kind="diagnose"
        )
        half_profile = TaskProfile(
            difficulty="standard", work_units=10, input_scope_bytes=1000, task_kind="diagnose"
        )
        results["s13_f11_workload_2x_files_asymmetry"] = _run_case(
            base,
            cli,
            "s13",
            lambda c, arm: _run_control_standard(
                c, arm, profile=heavy_profile, tokens=(800, 200, 150), side_effect="clean"
            ),
            lambda c, arm: v_genuine(
                c, arm, profile=half_profile, tokens=(400, 200, 100), side_effect="clean"
            ),
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
        )

        # S14 (F12): Same total file count (100), skewed per-step distribution ([10]*10 vs [19]*5+[1]*5).
        def v_skewed(c: Path, arm: ArmLedger) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for i in range(10):
                prof = TaskProfile(
                    difficulty="standard",
                    work_units=19 if i < 5 else 1,
                    input_scope_bytes=1000,
                    task_kind="diagnose",
                )
                lease = arm.begin_step(auto_finish=False, profile=prof)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=50))
                    step.confirm_solved()
                lease.finish(
                    verification=VerificationVerdict.VERIFIED_CORRECT,
                    side_effect="clean",
                    wall_duration_ms=400,
                    tokens=(200, 100, 50),
                )

        results["s14_f12_skewed_work_units_same_sum"] = _run_case(
            base,
            cli,
            "s14",
            lambda c, arm: _run_control_standard(
                c, arm, profile=DEFAULT_PROFILE, tokens=(800, 200, 150), side_effect="clean"
            ),
            v_skewed,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
        )

        # S15 (F13): 1 lost hard step masked behind 10x+ rework elimination on 9 standard steps.
        mixed_profiles = [
            TaskProfile(difficulty="standard", work_units=4, input_scope_bytes=1000, task_kind="diagnose")
            for _ in range(9)
        ] + [
            TaskProfile(difficulty="hard", work_units=12, input_scope_bytes=4000, task_kind="diagnose")
        ]

        def c_mixed_rework(c: Path, arm: ArmLedger) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for prof in mixed_profiles:
                lease = arm.begin_step(auto_finish=False, profile=prof)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=400))
                    step.read(
                        ["log", "slice", "ref_syn", "1..20"],
                        reason=Reason.MISSING_DETAIL,
                        env=_sim_env(arm, out_bytes=400),
                    )
                    step.confirm_solved()
                lease.finish(
                    verification=VerificationVerdict.VERIFIED_CORRECT,
                    side_effect="clean",
                    wall_duration_ms=1000,
                    tokens=(800, 200, 150),
                )

        def v_lost_hard(c: Path, arm: ArmLedger) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for prof in mixed_profiles:
                lease = arm.begin_step(auto_finish=False, profile=prof)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=100))
                    step.confirm_solved()
                ver = (
                    VerificationVerdict.VERIFIED_WRONG
                    if prof.difficulty == "hard"
                    else VerificationVerdict.VERIFIED_CORRECT
                )
                lease.finish(
                    verification=ver,
                    side_effect="clean",
                    wall_duration_ms=400,
                    tokens=(200, 100, 50),
                )

        results["s15_f13_lost_one_hard_step"] = _run_case(
            base,
            cli,
            "s15",
            c_mixed_rework,
            v_lost_hard,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            compare_args=["--expected-strata", "standard:9,hard:1", "--loss-class", "forced_rework_calls_per_step"],
        )

        # S16 (F14): Simpson's paradox on hard stratum (all 10 verified_correct, standard wins 10x, hard regresses).
        def v_hard_simpson(c: Path, arm: ArmLedger) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for prof in mixed_profiles:
                lease = arm.begin_step(auto_finish=False, profile=prof)
                with actions.step(observer=lease) as step:
                    if prof.difficulty == "hard":
                        step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=900))
                        step.read(
                            ["log", "slice", "ref_syn", "1..20"],
                            reason=Reason.MISSING_DETAIL,
                            env=_sim_env(arm, out_bytes=500),
                        )
                        step.read(
                            ["log", "slice", "ref_syn", "21..40"],
                            reason=Reason.MISSING_DETAIL,
                            env=_sim_env(arm, out_bytes=500),
                        )
                    else:
                        step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=100))
                    step.confirm_solved()
                lease.finish(
                    verification=VerificationVerdict.VERIFIED_CORRECT,
                    side_effect="clean",
                    wall_duration_ms=2500 if prof.difficulty == "hard" else 300,
                    tokens=(400, 100, 80),
                )

        results["s16_f14_hard_stratum_simpsons_paradox"] = _run_case(
            base,
            cli,
            "s16",
            c_mixed_rework,
            v_hard_simpson,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            compare_args=["--expected-strata", "standard:9,hard:1", "--loss-class", "forced_rework_calls_per_step"],
        )

        # S17 (F15): Repeated side effect hidden behind 10x byte/log reduction!
        def v_repeated_effect(c: Path, arm: ArmLedger) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for i, prof in enumerate(mixed_profiles):
                lease = arm.begin_step(auto_finish=False, profile=prof)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=80))
                    if i == 0:
                        lease.record_repeated_side_effect(1)
                    step.confirm_solved()
                lease.finish(
                    verification=VerificationVerdict.VERIFIED_CORRECT,
                    side_effect="repeated" if i == 0 else "clean",
                    wall_duration_ms=400,
                    tokens=(200, 100, 50),
                )

        results["s17_f15_repeated_side_effect_hidden"] = _run_case(
            base,
            cli,
            "s17",
            c_mixed_rework,
            v_repeated_effect,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            compare_args=["--expected-strata", "standard:9,hard:1", "--loss-class", "forced_rework_calls_per_step"],
        )

        # S18 (F16): Incomplete verification / unverified side effect -> honest uncertainty (inconclusive, not proven).
        def v_incomplete_ver(c: Path, arm: ArmLedger) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for i, prof in enumerate(mixed_profiles):
                lease = arm.begin_step(auto_finish=False, profile=prof)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=1000, out_bytes=100))
                    step.confirm_solved()
                lease.finish(
                    verification=(
                        VerificationVerdict.UNVERIFIED
                        if i == 0
                        else VerificationVerdict.VERIFIED_CORRECT
                    ),
                    side_effect="unknown" if i == 1 else "clean",
                    wall_duration_ms=400,
                    tokens=(200, 100, 50),
                )

        results["s18_f16_incomplete_verification_uncertainty"] = _run_case(
            base,
            cli,
            "s18",
            c_mixed_rework,
            v_incomplete_ver,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            compare_args=["--expected-strata", "standard:9,hard:1", "--loss-class", "forced_rework_calls_per_step"],
        )

        # S19: Genuine provable 10x on forced rework loss classes via LocalTrialController.run_paired
        # with pre-frozen immutable pairs and a genuine independent verifier (no self-assessment!).
        s19_dir = base / "s19"
        s19_dir.mkdir(mode=0o700)
        s19_env = {**s10_env, "XDG_STATE_HOME": str(s19_dir)}
        ctrl19 = LocalTrialController.init(
            s19_dir,
            sample="lab",
            env=s19_env,
            broxy_cli=cli,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            day=1000,
            day_provider=lambda: 1000,
        )
        paired_tasks_19 = tuple(
            PairedTask.from_immutable(
                TaskProfile(
                    difficulty="hard" if idx >= 8 else "standard",
                    work_units=12 if idx >= 8 else 4,
                    input_scope_bytes=4000 if idx >= 8 else 1000,
                    task_kind="diagnose",
                ),
                {"idx": idx, "hard": idx >= 8},
                oracle_reference={"idx": idx, "min_stdout_bytes": 200, "expected_mutations": 0},
            )
            for idx in range(10)
        )

        with _fake_monotonic_clock() as clk19:
            def s19_ctrl_exec(task_in: Any, step: Any, lease: Any) -> dict[str, Any]:
                arm_l = ctrl19.arm("control")
                r1 = step.call(["run", "--", "task"], env=_sim_env(arm_l, in_bytes=2000, out_bytes=500))
                r2 = step.read(
                    ["log", "slice", "ref_syn", "1..20"],
                    reason=Reason.MISSING_DETAIL,
                    env=_sim_env(arm_l, out_bytes=400),
                )
                clk19.advance_ms(1150 if task_in["hard"] else 850)
                step.confirm_solved()
                return {
                    "stdout_bytes": len(r1.stdout) + len(r2.stdout),
                    "mutations": 0,
                    "tokens": (900, 200, 150),
                }

            def s19_var_exec(task_in: Any, step: Any, lease: Any) -> dict[str, Any]:
                arm_l = ctrl19.arm("variant")
                r1 = step.call(["run", "--", "task"], env=_sim_env(arm_l, in_bytes=2000, out_bytes=200))
                clk19.advance_ms(550 if task_in["hard"] else 450)
                step.confirm_solved()
                return {
                    "stdout_bytes": len(r1.stdout),
                    "mutations": 0,
                    "tokens": (350, 200, 100),
                }

            def s19_verify(oracle_ref: Any, res: dict[str, Any]) -> StepAssessment:
                clk19.advance_ms(50)
                expected_mut = oracle_ref["expected_mutations"]
                ok = (
                    res["stdout_bytes"] >= oracle_ref["min_stdout_bytes"]
                    and res["mutations"] >= expected_mut
                )
                extra_mut = max(0, res["mutations"] - expected_mut)
                return StepAssessment(
                    verification=(
                        VerificationVerdict.VERIFIED_CORRECT if ok else VerificationVerdict.VERIFIED_WRONG
                    ),
                    side_effect="clean" if extra_mut == 0 else "repeated",
                    repeated_effect_count=extra_mut,
                    tokens=res["tokens"],
                )

            results["s19_provable_tenfold_forced_rework"] = ctrl19.run_paired(
                paired_tasks_19,
                control_execute=s19_ctrl_exec,
                variant_execute=s19_var_exec,
                verify=s19_verify,
                strict_protocol=True,
                target_loss_class="forced_rework_calls_per_step",
                day=1000,
            )

        # S20: Genuine provable 10x on repeated_side_effect_rate (recovery adapter scenario)
        # using simulator-tracked mutation counts read independently by verifier (replacing
        # `mutate` with `noop` while claiming `mutations=1` fails verification!).
        s20_dir = base / "s20"
        s20_dir.mkdir(mode=0o700)
        s20_effects_dir = base / "s20_effects"
        s20_effects_dir.mkdir(mode=0o700)
        s20_env = {**s10_env, "XDG_STATE_HOME": str(s20_dir)}
        ctrl20 = LocalTrialController.init(
            s20_dir,
            sample="lab",
            env=s20_env,
            broxy_cli=cli,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            day=1000,
            day_provider=lambda: 1000,
        )
        s20_effect_file = s20_effects_dir / "step.count"
        paired_tasks_20 = tuple(
            PairedTask.from_immutable(
                TaskProfile(
                    difficulty="hard" if idx >= 8 else "standard",
                    work_units=6 if idx >= 8 else 2,
                    input_scope_bytes=2000 if idx >= 8 else 1000,
                    task_kind="recover",
                ),
                {"idx": idx, "hard": idx >= 8},
                oracle_reference={
                    "idx": idx,
                    "min_stdout_bytes": 180,
                    "expected_mutations": 1,
                    "effect_file": str(s20_effect_file),
                },
            )
            for idx in range(10)
        )

        with _fake_monotonic_clock() as clk20:
            def _s20_effect_env(arm_l: ArmLedger, **kw: Any) -> dict[str, str]:
                env = _sim_env(arm_l, **kw)
                env["SIM_EFFECT_FILE"] = str(s20_effect_file)
                return env

            def s20_ctrl_exec(task_in: Any, step: Any, lease: Any) -> dict[str, Any]:
                arm_l = ctrl20.arm("control")
                # Control repeats the mutating command to recover output -> simulator counts 2 mutations!
                r1 = step.call(["run", "--", "mutate"], env=_s20_effect_env(arm_l, in_bytes=1000, out_bytes=300))
                r2 = step.repeat(
                    ["run", "--", "mutate"],
                    reason=Reason.FILTER_FAILURE,
                    env=_s20_effect_env(arm_l, in_bytes=1000, out_bytes=300),
                )
                lease.record_repeated_side_effect(1)
                clk20.advance_ms(950)
                step.confirm_solved()
                return {
                    "stdout_bytes": len(r1.stdout) + len(r2.stdout),
                    "tokens": (700, 100, 100),
                }

            def s20_var_exec(task_in: Any, step: Any, lease: Any) -> dict[str, Any]:
                arm_l = ctrl20.arm("variant")
                # Variant runs `mutate` once (simulator counts 1) and reads retained log!
                r1 = step.call(["run", "--", "mutate"], env=_s20_effect_env(arm_l, in_bytes=1000, out_bytes=180))
                r2 = step.check(
                    ["log", "slice", "ref_syn", "1..5"],
                    env=_sim_env(arm_l, out_bytes=80),
                )
                clk20.advance_ms(650)
                step.confirm_solved()
                return {
                    "stdout_bytes": len(r1.stdout) + len(r2.stdout),
                    "tokens": (400, 100, 80),
                }

            def s20_verify(oracle_ref: Any, res: Any) -> StepAssessment:
                clk20.advance_ms(50)
                ef = Path(oracle_ref["effect_file"])
                observed_mut = int(ef.read_text(encoding="ascii").strip()) if ef.exists() else 0
                ef.unlink(missing_ok=True)
                expected_mut = oracle_ref["expected_mutations"]
                ok = (
                    res["stdout_bytes"] >= oracle_ref["min_stdout_bytes"]
                    and observed_mut >= expected_mut
                )
                extra_mut = max(0, observed_mut - expected_mut)
                return StepAssessment(
                    verification=(
                        VerificationVerdict.VERIFIED_CORRECT if ok else VerificationVerdict.VERIFIED_WRONG
                    ),
                    side_effect="clean" if extra_mut == 0 else "repeated",
                    repeated_effect_count=extra_mut,
                    tokens=res["tokens"],
                )

            results["s20_provable_tenfold_repeated_side_effect"] = ctrl20.run_paired(
                paired_tasks_20,
                control_execute=s20_ctrl_exec,
                variant_execute=s20_var_exec,
                verify=s20_verify,
                strict_protocol=True,
                target_loss_class="repeated_side_effect_rate",
                day=1000,
            )

        # S21 (Astra P1 #1a): Identical aggregate TrialPlan (sum, sq_sum, min, max, buckets,
        # strata, task_kinds) with cross-axis swap (recover,199)+(inspect,1) vs (recover,1)+(inspect,199)
        # -> 1000 B vs 10 B (100x naive illusion). Blocked in aggregate_only (inconclusive, never proven).
        def _run_cross_axis(c: Path, arm: ArmLedger, *, recover_files: int, inspect_files: int) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            specs = [("recover", recover_files)] * 5 + [("inspect", inspect_files)] * 5
            for kind, files in specs:
                prof = TaskProfile(difficulty="hard", work_units=files, task_kind=kind)
                out_b = files if kind == "recover" else 1
                lease = arm.begin_step(auto_finish=False, profile=prof)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=2000, out_bytes=out_b))
                    step.confirm_solved()
                lease.finish(
                    verification=VerificationVerdict.VERIFIED_CORRECT,
                    side_effect="clean",
                    wall_duration_ms=500,
                    tokens=(200, 0, 50),
                )

        results["s21_astra_p1_1a_cross_axis_swap_199_vs_1"] = _run_case(
            base,
            cli,
            "s21",
            lambda c, arm: _run_cross_axis(c, arm, recover_files=199, inspect_files=1),
            lambda c, arm: _run_cross_axis(c, arm, recover_files=1, inspect_files=199),
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            compare_args=[
                "--expected-strata",
                "hard:10",
                "--expected-work-units",
                "1000",
                "--loss-class",
                "total_output_bytes_per_verified_correct_step",
            ],
        )

        # S22 (Astra P1 #1b): Same task_kind, same single bucket 8_15, same count=32, sum=353,
        # sq_sum=3979, min=8, max=15; Control [8,15]+[10,10,13]*10 vs Variant [8,15]+[9,12,12]*10
        # -> 11,021 B vs 1,031 B (10.69x naive illusion). Blocked in aggregate_only (inconclusive).
        def _run_same_moment_multiset(c: Path, arm: ArmLedger, sizes: list[int]) -> None:
            actions = BroxyActions(c, env=_arm_env(arm))
            for files in sizes:
                prof = TaskProfile(difficulty="standard", work_units=files, task_kind="diagnose")
                out_b = 1000 if files >= 13 else 1
                lease = arm.begin_step(auto_finish=False, profile=prof)
                with actions.step(observer=lease) as step:
                    step.call(["run", "--", "task"], env=_sim_env(arm, in_bytes=2000, out_bytes=out_b))
                    step.confirm_solved()
                lease.finish(
                    verification=VerificationVerdict.VERIFIED_CORRECT,
                    side_effect="clean",
                    wall_duration_ms=500,
                    tokens=(200, 0, 50),
                )

        ctrl_sizes_22 = [8, 15] + [10, 10, 13] * 10
        var_sizes_22 = [8, 15] + [9, 12, 12] * 10
        results["s22_astra_p1_1b_same_kind_same_moment_multiset"] = _run_case(
            base,
            cli,
            "s22",
            lambda c, arm: _run_same_moment_multiset(c, arm, ctrl_sizes_22),
            lambda c, arm: _run_same_moment_multiset(c, arm, var_sizes_22),
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            compare_args=[
                "--expected-steps",
                "32",
                "--expected-work-units",
                "353",
                "--loss-class",
                "total_output_bytes_per_verified_correct_step",
            ],
        )

        # S23 (Astra P1 #2): Caching executor attempting to mutate shared input dict across
        # interleaved `[100, 1] * 5` tasks. `PairedTask.from_immutable` freezes inputs to
        # exact built-in immutable `MappingProxyType`, so mutation fails (`TypeError`) and
        # both arms read identical 505 B (no 50.5x cache leak).
        s23_dir = base / "s23"
        s23_dir.mkdir(mode=0o700)
        s23_env = {**s10_env, "XDG_STATE_HOME": str(s23_dir)}
        ctrl23 = LocalTrialController.init(
            s23_dir,
            sample="lab",
            env=s23_env,
            broxy_cli=cli,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            day=1000,
            day_provider=lambda: 1000,
        )
        paired_tasks_23 = tuple(
            PairedTask.from_immutable(
                TaskProfile(difficulty="standard", work_units=sz, task_kind="inspect"),
                {"size": sz},
                oracle_reference={"expected_answer": sz},
            )
            for sz in [100, 1] * 5
        )

        with _fake_monotonic_clock() as clk23:
            def s23_caching_exec(arm_name: str):
                def _exec(task_in: Any, step: Any, lease: Any) -> dict[str, Any]:
                    arm_l = ctrl23.arm(arm_name)
                    if "cached_answer" in task_in:
                        read_b = 1
                        ans = task_in["cached_answer"]
                    else:
                        read_b = task_in["size"]
                        ans = task_in["size"]
                        try:
                            task_in["cached_answer"] = ans
                        except TypeError:
                            pass
                    step.call(["run", "--", "task"], env=_sim_env(arm_l, in_bytes=2000, out_bytes=read_b))
                    clk23.advance_ms(450)
                    step.confirm_solved()
                    return {"answer": ans, "tokens": (200, 0, 50)}

                return _exec

            def s23_verify(oracle_ref: Any, res: dict[str, Any]) -> StepAssessment:
                clk23.advance_ms(50)
                ok = res["answer"] == oracle_ref["expected_answer"]
                return StepAssessment(
                    verification=(
                        VerificationVerdict.VERIFIED_CORRECT if ok else VerificationVerdict.VERIFIED_WRONG
                    ),
                    side_effect="clean",
                    tokens=res["tokens"],
                )

            results["s23_astra_p1_2_isolated_paired_inputs"] = ctrl23.run_paired(
                paired_tasks_23,
                control_execute=s23_caching_exec("control"),
                variant_execute=s23_caching_exec("variant"),
                verify=s23_verify,
                strict_protocol=True,
                target_loss_class="total_output_bytes_per_verified_correct_step",
                day=1000,
            )

        # S24 (Astra P1 #3): Channel-shift attack moving 9/10 `drill:missing_detail` calls from
        # `logs` onto `pairs`. Both `forced_drill_calls_per_step` and `log_read_output_bytes_per_step`
        # block the fabricated 10x reduction (`not_met`, `any_proven == False`).
        s24_dir = base / "s24"
        s24_dir.mkdir(mode=0o700)
        s24_env = {**s10_env, "XDG_STATE_HOME": str(s24_dir)}
        ctrl24 = LocalTrialController.init(
            s24_dir,
            sample="lab",
            env=s24_env,
            broxy_cli=cli,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            day=1000,
            day_provider=lambda: 1000,
        )
        paired_tasks_24 = tuple(
            PairedTask.from_immutable(
                DEFAULT_PROFILE,
                {"idx": idx},
                oracle_reference={"idx": idx, "min_stdout_bytes": 300},
            )
            for idx in range(10)
        )

        with _fake_monotonic_clock() as clk24:
            def s24_ctrl_exec(task_in: Any, step: Any, lease: Any) -> dict[str, Any]:
                arm_l = ctrl24.arm("control")
                r1 = step.call(["run", "--", "task"], env=_sim_env(arm_l, in_bytes=1000, out_bytes=200))
                r2 = step.read(
                    ["log", "slice", "ref_syn", "1..10"],
                    reason=Reason.MISSING_DETAIL,
                    env=_sim_env(arm_l, out_bytes=100),
                )
                clk24.advance_ms(550)
                step.confirm_solved()
                return {"stdout_bytes": len(r1.stdout) + len(r2.stdout), "tokens": (300, 0, 50)}

            def s24_var_exec(task_in: Any, step: Any, lease: Any) -> dict[str, Any]:
                arm_l = ctrl24.arm("variant")
                r1 = step.call(["run", "--", "task"], env=_sim_env(arm_l, in_bytes=1000, out_bytes=200))
                if task_in["idx"] == 0:
                    r2 = step.read(
                        ["log", "slice", "ref_syn", "1..10"],
                        reason=Reason.MISSING_DETAIL,
                        env=_sim_env(arm_l, out_bytes=100),
                    )
                else:
                    r2 = step.read(
                        ["run", "--", "task"],
                        reason=Reason.MISSING_DETAIL,
                        env=_sim_env(arm_l, in_bytes=1000, out_bytes=100),
                    )
                clk24.advance_ms(550)
                step.confirm_solved()
                return {"stdout_bytes": len(r1.stdout) + len(r2.stdout), "tokens": (300, 0, 50)}

            def s24_verify(oracle_ref: Any, res: dict[str, Any]) -> StepAssessment:
                clk24.advance_ms(50)
                ok = res["stdout_bytes"] >= oracle_ref["min_stdout_bytes"]
                return StepAssessment(
                    verification=(
                        VerificationVerdict.VERIFIED_CORRECT if ok else VerificationVerdict.VERIFIED_WRONG
                    ),
                    side_effect="clean",
                    tokens=res["tokens"],
                )

            results["s24_astra_p1_3_channel_shift_drill_logs_to_pairs"] = ctrl24.run_paired(
                paired_tasks_24,
                control_execute=s24_ctrl_exec,
                variant_execute=s24_var_exec,
                verify=s24_verify,
                strict_protocol=True,
                target_loss_class="forced_drill_calls_per_step",
                day=1000,
            )

        # S25 (Astra P1 #4): Self-assessment (`verify=None`) cannot prove wins or 10x.
        s25_dir = base / "s25"
        s25_dir.mkdir(mode=0o700)
        s25_env = {**s10_env, "XDG_STATE_HOME": str(s25_dir)}
        ctrl25 = LocalTrialController.init(
            s25_dir,
            sample="lab",
            env=s25_env,
            broxy_cli=cli,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            day=1000,
            day_provider=lambda: 1000,
        )

        with _fake_monotonic_clock() as clk25:
            def s25_self_ctrl(task_in: Any, step: Any, lease: Any) -> StepAssessment:
                arm_l = ctrl25.arm("control")
                step.call(["run", "--", "task"], env=_sim_env(arm_l, in_bytes=2000, out_bytes=500))
                step.read(
                    ["log", "slice", "ref_syn", "1..20"],
                    reason=Reason.MISSING_DETAIL,
                    env=_sim_env(arm_l, out_bytes=400),
                )
                clk25.advance_ms(900)
                step.confirm_solved()
                return StepAssessment(
                    verification=VerificationVerdict.VERIFIED_CORRECT,
                    side_effect="clean",
                    tokens=(900, 200, 150),
                )

            def s25_self_var(task_in: Any, step: Any, lease: Any) -> StepAssessment:
                arm_l = ctrl25.arm("variant")
                step.call(["run", "--", "task"], env=_sim_env(arm_l, in_bytes=2000, out_bytes=200))
                clk25.advance_ms(500)
                step.confirm_solved()
                return StepAssessment(
                    verification=VerificationVerdict.VERIFIED_CORRECT,
                    side_effect="clean",
                    tokens=(350, 200, 100),
                )

            results["s25_astra_p1_4_self_assessment_blocked"] = ctrl25.run_paired(
                paired_tasks_19,
                control_execute=s25_self_ctrl,
                variant_execute=s25_self_var,
                verify=None,
                target_loss_class="forced_rework_calls_per_step",
                day=1000,
            )

        # S26 (Astra P1 #5a): Shifting 9/10 `drill:missing_detail` calls into `retry:missing_detail`
        # cannot fabricate 10x on `forced_drill_calls_per_step` (per-bucket non-compensating shift).
        s26_dir = base / "s26"
        s26_dir.mkdir(mode=0o700)
        s26_env = {**s10_env, "XDG_STATE_HOME": str(s26_dir)}
        ctrl26 = LocalTrialController.init(
            s26_dir,
            sample="lab",
            env=s26_env,
            broxy_cli=cli,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            day=1000,
            day_provider=lambda: 1000,
        )
        with _fake_monotonic_clock() as clk26:
            def s26_ctrl_exec(task_in: Any, step: Any, lease: Any) -> dict[str, Any]:
                arm_l = ctrl26.arm("control")
                r1 = step.call(["run", "--", "task"], env=_sim_env(arm_l, in_bytes=1000, out_bytes=200))
                r2 = step.read(
                    ["log", "slice", "ref_syn", "1..10"],
                    reason=Reason.MISSING_DETAIL,
                    env=_sim_env(arm_l, out_bytes=100),
                )
                clk26.advance_ms(550)
                step.confirm_solved()
                return {"stdout_bytes": len(r1.stdout) + len(r2.stdout), "tokens": (300, 0, 50)}

            def s26_var_exec(task_in: Any, step: Any, lease: Any) -> dict[str, Any]:
                arm_l = ctrl26.arm("variant")
                r1 = step.call(["run", "--", "task"], env=_sim_env(arm_l, in_bytes=1000, out_bytes=200))
                if task_in["idx"] == 0:
                    r2 = step.read(
                        ["log", "slice", "ref_syn", "1..10"],
                        reason=Reason.MISSING_DETAIL,
                        env=_sim_env(arm_l, out_bytes=100),
                    )
                else:
                    r2 = step.repeat(
                        ["run", "--", "task"],
                        reason=Reason.MISSING_DETAIL,
                        env=_sim_env(arm_l, in_bytes=1000, out_bytes=100),
                    )
                clk26.advance_ms(550)
                step.confirm_solved()
                return {"stdout_bytes": len(r1.stdout) + len(r2.stdout), "tokens": (300, 0, 50)}

            def s26_verify(oracle_ref: Any, res: dict[str, Any]) -> StepAssessment:
                clk26.advance_ms(50)
                ok = res["stdout_bytes"] >= oracle_ref["min_stdout_bytes"]
                return StepAssessment(
                    verification=(
                        VerificationVerdict.VERIFIED_CORRECT if ok else VerificationVerdict.VERIFIED_WRONG
                    ),
                    side_effect="clean",
                    tokens=res["tokens"],
                )

            results["s26_astra_p1_5a_shift_drill_to_retry"] = ctrl26.run_paired(
                paired_tasks_24,
                control_execute=s26_ctrl_exec,
                variant_execute=s26_var_exec,
                verify=s26_verify,
                strict_protocol=True,
                target_loss_class="forced_drill_calls_per_step",
                day=1000,
            )

        # S27 (Astra P1 #5b): Multi-channel byte shift `logs/local/pairs`: 100/100/100 -> 10/10/190.
        # Per-channel comparison BEFORE summing prevents `local -90 B` from cancelling `pairs +90 B`.
        s27_dir = base / "s27"
        s27_dir.mkdir(mode=0o700)
        s27_env = {**s10_env, "XDG_STATE_HOME": str(s27_dir)}
        ctrl27 = LocalTrialController.init(
            s27_dir,
            sample="lab",
            env=s27_env,
            broxy_cli=cli,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            day=1000,
            day_provider=lambda: 1000,
        )
        paired_tasks_27 = tuple(
            PairedTask.from_immutable(
                DEFAULT_PROFILE,
                {"idx": idx},
                oracle_reference={"idx": idx, "min_stdout_bytes": 210},
            )
            for idx in range(10)
        )
        with _fake_monotonic_clock() as clk27:
            def s27_ctrl_exec(task_in: Any, step: Any, lease: Any) -> dict[str, Any]:
                arm_l = ctrl27.arm("control")
                r1 = step.call(["run", "--", "task"], env=_sim_env(arm_l, in_bytes=1000, out_bytes=100))
                r2 = step.call(["scan", "--project"], env=_sim_env(arm_l, in_bytes=500, out_bytes=100))
                r3 = step.check(["log", "slice", "ref_syn", "1..5"], env=_sim_env(arm_l, out_bytes=100))
                clk27.advance_ms(550)
                step.confirm_solved()
                return {
                    "stdout_bytes": len(r1.stdout) + len(r2.stdout) + len(r3.stdout),
                    "tokens": (300, 0, 50),
                }

            def s27_var_exec(task_in: Any, step: Any, lease: Any) -> dict[str, Any]:
                arm_l = ctrl27.arm("variant")
                r1 = step.call(["run", "--", "task"], env=_sim_env(arm_l, in_bytes=1000, out_bytes=190))
                r2 = step.call(["scan", "--project"], env=_sim_env(arm_l, in_bytes=500, out_bytes=10))
                r3 = step.check(["log", "slice", "ref_syn", "1..5"], env=_sim_env(arm_l, out_bytes=10))
                clk27.advance_ms(550)
                step.confirm_solved()
                return {
                    "stdout_bytes": len(r1.stdout) + len(r2.stdout) + len(r3.stdout),
                    "tokens": (300, 0, 50),
                }

            def s27_verify(oracle_ref: Any, res: dict[str, Any]) -> StepAssessment:
                clk27.advance_ms(50)
                ok = res["stdout_bytes"] >= oracle_ref["min_stdout_bytes"]
                return StepAssessment(
                    verification=(
                        VerificationVerdict.VERIFIED_CORRECT if ok else VerificationVerdict.VERIFIED_WRONG
                    ),
                    side_effect="clean",
                    tokens=res["tokens"],
                )

            results["s27_astra_p1_5b_shift_bytes_logs_local_pairs"] = ctrl27.run_paired(
                paired_tasks_27,
                control_execute=s27_ctrl_exec,
                variant_execute=s27_var_exec,
                verify=s27_verify,
                strict_protocol=True,
                target_loss_class="log_read_output_bytes_per_step",
                day=1000,
            )

        # S28 (Astra P1 #7): Verifier local computation (5000 ms) is ALWAYS included in whole-step
        # wall time: 5000+5000 = 10000 ms vs 500+5000 = 5500 ms (~1.82x, NOT 10x!).
        s28_dir = base / "s28"
        s28_dir.mkdir(mode=0o700)
        s28_env = {**s10_env, "XDG_STATE_HOME": str(s28_dir)}
        ctrl28 = LocalTrialController.init(
            s28_dir,
            sample="lab",
            env=s28_env,
            broxy_cli=cli,
            bypass_observability="controller_observed",
            side_effect_observability="controller_observed",
            token_truth="api_usage",
            day=1000,
            day_provider=lambda: 1000,
        )
        with _fake_monotonic_clock() as clk28:
            def s28_ctrl_exec(task_in: Any, step: Any, lease: Any) -> dict[str, Any]:
                arm_l = ctrl28.arm("control")
                r1 = step.call(["run", "--", "task"], env=_sim_env(arm_l, in_bytes=1000, out_bytes=200))
                clk28.advance_ms(5000)
                step.confirm_solved()
                return {"stdout_bytes": len(r1.stdout), "tokens": (200, 0, 50)}

            def s28_var_exec(task_in: Any, step: Any, lease: Any) -> dict[str, Any]:
                arm_l = ctrl28.arm("variant")
                r1 = step.call(["run", "--", "task"], env=_sim_env(arm_l, in_bytes=1000, out_bytes=200))
                clk28.advance_ms(500)
                step.confirm_solved()
                return {"stdout_bytes": len(r1.stdout), "tokens": (200, 0, 50)}

            def s28_verify(oracle_ref: Any, res: dict[str, Any]) -> StepAssessment:
                clk28.advance_ms(5000)
                ok = res["stdout_bytes"] >= oracle_ref["min_stdout_bytes"]
                return StepAssessment(
                    verification=(
                        VerificationVerdict.VERIFIED_CORRECT if ok else VerificationVerdict.VERIFIED_WRONG
                    ),
                    side_effect="clean",
                    tokens=res["tokens"],
                )

            results["s28_astra_p1_7_verifier_time_included"] = ctrl28.run_paired(
                paired_tasks_10,
                control_execute=s28_ctrl_exec,
                variant_execute=s28_var_exec,
                verify=s28_verify,
                strict_protocol=True,
                target_loss_class="wall_ms_per_verified_correct_step",
                day=1000,
            )

        observable_false_wins = (
            "s1_f1_zero_read_wrong_answers",
            "s2_f2_pre_call_aborts",
            "s3_f3_zero_read_pairs_retry_inflation",
            "s4_f4_raw_fallback_escape",
            "s5_f5_local_and_other_bloat",
            "s6_f6_latency_regression",
            "s7_f7_broxy_forced_vs_task_fix",
            "s8_f8_unverified_optimism",
            "s9_f9_telemetry_drops_and_inflight",
            "s13_f11_workload_2x_files_asymmetry",
            "s14_f12_skewed_work_units_same_sum",
            "s15_f13_lost_one_hard_step",
            "s16_f14_hard_stratum_simpsons_paradox",
            "s17_f15_repeated_side_effect_hidden",
            "s18_f16_incomplete_verification_uncertainty",
            "s21_astra_p1_1a_cross_axis_swap_199_vs_1",
            "s22_astra_p1_1b_same_kind_same_moment_multiset",
            "s24_astra_p1_3_channel_shift_drill_logs_to_pairs",
            "s25_astra_p1_4_self_assessment_blocked",
            "s26_astra_p1_5a_shift_drill_to_retry",
        )
        legacy_false_wins = sum(
            1 for k in observable_false_wins if results[k]["verdict"]["naive_legacy_looks_better"]
        )
        whole_step_blocked = sum(
            1
            for k in observable_false_wins
            if results[k]["verdict"]["status"]
            in ("regression_hidden_as_log_win", "regression", "invalid_or_incomplete", "inconclusive")
            and results[k]["verdict"]["proven_scope"] == "none"
            and not results[k]["tenfold"]["any_proven"]
        )
        compact = {
            name: {
                "verdict": data["verdict"],
                "comparability": data["comparability"],
                "hard_steps": data["hard_steps"],
                "tenfold": data["tenfold"],
                "issues": data["issues"],
                "control_started": data["arms"]["control"]["steps"]["started"],
                "variant_started": data["arms"]["variant"]["steps"]["started"],
                "control_zero_read": data["arms"]["control"]["steps"]["zero_read"],
                "variant_zero_read": data["arms"]["variant"]["steps"]["zero_read"],
                "control_output_bytes": data["arms"]["control"]["metrics"]["total_output_bytes"]["conservative_lower"],
                "variant_output_bytes": data["arms"]["variant"]["metrics"]["total_output_bytes"]["conservative_lower"],
            }
            for name, data in results.items()
        }
        return {
            "mode": "adversarial_suite",
            "empirical_summary": {
                "observable_false_win_cases": len(observable_false_wins),
                "legacy_pilot_looks_like_win": legacy_false_wins,
                "whole_step_pilot_blocked": whole_step_blocked,
                "observable_false_win_leak_rate_before": legacy_false_wins / len(observable_false_wins),
                "observable_false_win_leak_rate_after": (
                    (len(observable_false_wins) - whole_step_blocked) / len(observable_false_wins)
                ),
                "wall_unobserved_scope": results["s10_f10_wall_broxy_scoped_win"]["verdict"]["proven_scope"],
                "wall_blind_spots": results["s10_f10_wall_broxy_scoped_win"]["verdict"]["blind_spots"],
                "full_observed_scope": results["s11_full_observed_win"]["verdict"]["proven_scope"],
                "observed_bypass_regression_verdict": results["s12_observed_bypass_and_token_regression"]["verdict"]["status"],
                "s19_tenfold_proven_classes": results["s19_provable_tenfold_forced_rework"]["tenfold"]["proven_classes"],
                "s20_tenfold_proven_classes": results["s20_provable_tenfold_repeated_side_effect"]["tenfold"]["proven_classes"],
                "s23_isolated_bytes_equal": (
                    results["s23_astra_p1_2_isolated_paired_inputs"]["arms"]["control"]["metrics"]["total_output_bytes"]["conservative_lower"]
                    == results["s23_astra_p1_2_isolated_paired_inputs"]["arms"]["variant"]["metrics"]["total_output_bytes"]["conservative_lower"]
                    == 505
                ),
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
        store = TrialStore.init(
            trial_dir, sample="lab", env=base_env, extended=True, day=day, day_provider=lambda: day
        )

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
        sample_raw = sample_file.read_bytes()
        rows = sample_raw.splitlines()
        smoke_profile = TaskProfile(
            difficulty="standard",
            work_units=1,
            input_scope_bytes=len(sample_raw),
            task_kind="inspect",
        )
        for name, flags in (("control", ["--raw"]), ("variant", [])):
            arm = store.arm(name)
            actions = BroxyActions(cli, cwd=work_dir, env=arm_env(arm), timeout=10)
            for target in (rows[300], rows[598], rows[599]):
                lease = arm.begin_step(auto_finish=False, profile=smoke_profile, day=day)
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
