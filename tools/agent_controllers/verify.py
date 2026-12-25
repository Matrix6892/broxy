#!/usr/bin/env python3
"""End-to-end verification for Broxy agent controller telemetry on Vint.

Stdlib-only script (integrating sibling `tools/agent_actions`) that drives a
real `broxy-vint` launcher binary without rebuilding Rust crates. Every run
uses a fresh synthetic HOME, XDG_STATE_HOME, XDG_CONFIG_HOME, XDG_RUNTIME_DIR,
and cwd strictly inside `$TMPDIR` with `BROXY_SESSION_MODE=manual`, so live
user state and repositories are never touched.

Invocation (inside RAMshift):
    uv run --offline --no-project --no-env-file python3 -I -B \
        tools/agent_controllers/verify.py /absolute/path/to/broxy-vint

Stdout emits one JSON object containing only safe summary counts and closed
status names. Exit code is 0 iff every check passes, 1 on any mismatch, and
2 on invalid CLI arguments or missing `$TMPDIR`.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import json
import math
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Iterator, Mapping, Sequence


# Support `python3 -I` (isolated mode strips the script directory from sys.path).
_TOOLS_DIR = Path(__file__).resolve().parent.parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from agent_actions import (  # noqa: E402
    BroxyActions,
    ENV_ACTION,
    ENV_EFFICIENCY,
    ENV_FEEDBACK,
    ENV_PURPOSE,
    ENV_REASON,
    ENV_SWITCH,
    LabelProtocol,
    Reason,
    StepDelivery,
    StepOutcome,
    Switch,
)


SCHEMA_VERSION = "agent_controller_verify.v1"
DEFAULT_TIMEOUT = 15.0
PROXY_READY_TIMEOUT = 10.0
SAFE_PATH = "/usr/bin:/bin"
LOG_REF_RE = re.compile(r"\{\{ref:log_[A-Za-z0-9_-]+\}\}")
FORBIDDEN_CHILD_PREFIXES = (
    "BROXY_EFFICIENCY",
    "BROXY_SESSION_",
    "BROXY_CHECK_",
    "BROXY_REF_",
    "BROXY_DEBUG",
)
FORBIDDEN_CHILD_KEYS = frozenset(
    {
        "BROXY_FEEDBACK",
        "BROXY_AGENT",
        "BROXY_CHAT_ID",
        "CODEX_THREAD_ID",
    }
)
ALL_REASONS: tuple[str, ...] = tuple(reason.value for reason in Reason)
ALL_STEP_OUTCOMES: tuple[str, ...] = tuple(outcome.value for outcome in StepOutcome)
INVALID_ACT_EVENTS: tuple[str, ...] = (
    "",
    "bogus",
    "START",
    "Check",
    "start:unknown",
    "start:planned",
    "check:planned",
    "check:unknown",
    "read:",
    "repeat:",
    ":planned",
    "read:bogus",
    "repeat:bogus",
    "read:missing-detail",
    "read:planned:extra",
    " start",
    "start ",
    "initial",
    "verify",
    "drill",
    "retry",
    "unknown",
    "act",
    "canary_bad_event_epsilon",
)


def _same_value(actual: Any, expected: Any) -> bool:
    """JSON counters have exact types. Python normally equates True and 1."""
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(
            _same_value(actual[key], value) for key, value in expected.items()
        )
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _same_value(item, value) for item, value in zip(actual, expected)
        )
    return actual == expected


@dataclass
class CheckRecorder:
    """Tracks pass/fail counts and strictly safe (non-leaking) mismatch records."""

    passed: int = 0
    failed: int = 0
    failures: list[dict[str, Any]] = field(default_factory=list)

    @staticmethod
    def _safe_scalar(value: Any) -> int | float | bool | str | None:
        if value is None or isinstance(value, (bool, int)):
            return value
        if isinstance(value, float):
            return value if math.isfinite(value) else "non_finite"
        # Even short strings from a failed command may contain private data.
        return f"<{type(value).__name__}>"

    def expect(
        self,
        name: str,
        condition: bool,
        *,
        reason: str = "assertion_failed",
        expected: Any = None,
        actual: Any = None,
    ) -> bool:
        if condition:
            self.passed += 1
            return True
        self.failed += 1
        entry: dict[str, Any] = {"check": name, "reason": reason}
        if expected is not None or actual is not None:
            entry["expected"] = self._safe_scalar(expected)
            entry["actual"] = self._safe_scalar(actual)
        self.failures.append(entry)
        return False

    def expect_eq(self, name: str, actual: Any, expected: Any) -> bool:
        return self.expect(
            name,
            _same_value(actual, expected),
            reason="mismatch",
            expected=expected,
            actual=actual,
        )

    def expect_approx(
        self,
        name: str,
        actual: Any,
        expected: float,
        *,
        tol: float = 1e-12,
    ) -> bool:
        ok = isinstance(actual, (int, float)) and not isinstance(actual, bool) and abs(float(actual) - expected) <= tol
        return self.expect(
            name,
            ok,
            reason="float_mismatch",
            expected=round(expected, 12),
            actual=actual if isinstance(actual, (int, float)) else None,
        )


@dataclass(frozen=True)
class Sandbox:
    """Isolated synthetic environment rooted strictly inside `$TMPDIR`."""

    root: Path
    home: Path
    state: Path
    config: Path
    runtime: Path
    work: Path
    chat_id: str

    @classmethod
    def create(cls, parent: Path, slug: str, *, chat_id: str = "verify-synthetic") -> Sandbox:
        root = parent / slug
        root.mkdir(mode=0o700)
        home = root / "h"
        state = root / "s"
        config = root / "c"
        runtime = root / "r"
        work = root / "w"
        for directory in (home, state, config, runtime, work):
            directory.mkdir(mode=0o700)
        return cls(
            root=root,
            home=home,
            state=state,
            config=config,
            runtime=runtime,
            work=work,
            chat_id=chat_id,
        )

    def env(
        self,
        *,
        feedback: str | None = None,
        efficiency: str | None = None,
        extra: Mapping[str, str] | None = None,
    ) -> dict[str, str]:
        """Return a fresh minimal environment with zero inherited live vars."""
        built: dict[str, str] = {
            "PATH": SAFE_PATH,
            "HOME": str(self.home),
            "TMPDIR": str(self.runtime),
            "XDG_STATE_HOME": str(self.state),
            "XDG_CONFIG_HOME": str(self.config),
            "XDG_RUNTIME_DIR": str(self.runtime),
            "BROXY_SESSION_MODE": "manual",
            "BROXY_CHAT_ID": self.chat_id,
        }
        if feedback is not None:
            built[ENV_FEEDBACK] = feedback
        if efficiency is not None:
            built[ENV_EFFICIENCY] = efficiency
        if extra:
            built.update(extra)
        return built

    @property
    def feedback_dir(self) -> Path:
        return self.state / "broxy" / "feedback"

    def write_minimal_config(self) -> Path:
        cfg = self.config / "minimal.toml"
        cfg.write_text('profile = "minimal"\n', encoding="utf-8")
        os.chmod(cfg, 0o600)
        return cfg

    def write_work_file(self, rel_name: str, content: str | bytes) -> Path:
        target = self.work / rel_name
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")
        return target


def run_launcher(
    launcher: str,
    args: Sequence[str],
    *,
    sandbox: Sandbox,
    env: Mapping[str, str] | None = None,
    input_bytes: bytes | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> subprocess.CompletedProcess[bytes]:
    """Execute the launcher in its own process group without invoking a shell."""
    call_env = dict(sandbox.env() if env is None else env)
    argv = [launcher, *args]
    with subprocess.Popen(
        argv,
        cwd=str(sandbox.work),
        env=call_env,
        start_new_session=True,
        stdin=subprocess.DEVNULL if input_bytes is None else subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        try:
            stdout, stderr = proc.communicate(input_bytes, timeout=timeout)
        except BaseException:
            if proc.returncode is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            raise
        return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)


def _shutdown_unix_socket(sock_path: Path) -> None:
    raw = str(sock_path)
    if len(raw.encode("utf-8")) >= 100 or not sock_path.exists():
        return
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(2.0)
            conn.connect(raw)
            conn.sendall(b'{"op":"shutdown"}\n')
            conn.recv(256)
    except OSError:
        pass


@contextmanager
def manual_proxy_session(launcher: str, sandbox: Sandbox, socket_name: str = "live") -> Iterator[str]:
    """Start an isolated `broxy proxy` IPC daemon inside sandbox.work and shut it down cleanly."""
    cfg = sandbox.write_minimal_config()
    env = sandbox.env(feedback="0", efficiency="0")
    argv = [
        launcher,
        "proxy",
        "--config",
        str(cfg),
        "--listen",
        "127.0.0.1:0",
        "--upstream",
        "http://127.0.0.1:1",
        "--socket",
        socket_name,
    ]
    proc = subprocess.Popen(
        argv,
        cwd=str(sandbox.work),
        env=env,
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        if proc.stdout is None:
            raise RuntimeError("proxy_missing_stdout")
        deadline = time.monotonic() + PROXY_READY_TIMEOUT
        banner = b""
        while time.monotonic() < deadline:
            remaining = max(0.05, deadline - time.monotonic())
            ready, _, _ = select.select([proc.stdout], [], [], remaining)
            if ready:
                chunk = os.read(proc.stdout.fileno(), 4096)
                if not chunk:
                    break
                banner += chunk
                if b"\n" in banner or len(banner) >= 4096:
                    break
            if proc.poll() is not None:
                break
        if not banner.startswith(b"broxy proxy listening="):
            raise RuntimeError("proxy_start_failed")
        yield socket_name
    finally:
        sock_path = sandbox.work / socket_name
        _shutdown_unix_socket(sock_path)
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=2.0)
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()


def read_efficiency(launcher: str, sandbox: Sandbox, rec: CheckRecorder, label: str) -> dict[str, Any] | None:
    """Read real `broxy-vint feedback efficiency` JSON without enabling collection."""
    proc = run_launcher(
        launcher,
        ["feedback", "efficiency"],
        sandbox=sandbox,
        env=sandbox.env(feedback="0", efficiency="0"),
    )
    if not rec.expect_eq(f"{label}.eff_exit", proc.returncode, 0):
        return None
    try:
        doc = json.loads(proc.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        rec.expect(f"{label}.eff_json", False, reason="invalid_json")
        return None
    if not rec.expect(
        f"{label}.eff_root_keys",
        isinstance(doc, dict) and set(doc.keys()) == {"build", "utc_day", "last_7_days", "last_30_days"},
        reason="unexpected_root_keys",
    ):
        return None
    for win in ("last_7_days", "last_30_days"):
        storage = doc[win].get("storage", {})
        rec.expect_eq(f"{label}.{win}.storage_status", storage.get("status"), "best_effort")
        eff_drop = storage.get("efficiency", {}).get("dropped")
        rsn_drop = storage.get("reasons", {}).get("dropped")
        rec.expect_eq(f"{label}.{win}.eff_dropped", eff_drop, 0)
        rec.expect_eq(f"{label}.{win}.rsn_dropped", rsn_drop, 0)
    return doc


def read_report(launcher: str, sandbox: Sandbox, rec: CheckRecorder, label: str) -> dict[str, Any] | None:
    """Read real `broxy-vint feedback report` JSON without enabling collection."""
    proc = run_launcher(
        launcher,
        ["feedback", "report"],
        sandbox=sandbox,
        env=sandbox.env(feedback="0", efficiency="0"),
    )
    if not rec.expect_eq(f"{label}.rep_exit", proc.returncode, 0):
        return None
    try:
        doc = json.loads(proc.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        rec.expect(f"{label}.rep_json", False, reason="invalid_json")
        return None
    required = {"build", "days", "utc_day", "last_7_days", "estimate_7d", "storage"}
    if not rec.expect(
        f"{label}.rep_root_keys",
        isinstance(doc, dict) and required.issubset(doc.keys()),
        reason="unexpected_root_keys",
    ):
        return None
    rec.expect_eq(f"{label}.rep_storage_status", doc["storage"].get("status"), "best_effort")
    for win in ("last_7_days", "last_30_days"):
        rec.expect_eq(
            f"{label}.rep_storage_{win}_dropped",
            doc["storage"].get(win, {}).get("dropped"),
            0,
        )
    return doc


def extract_log_handle(stdout: bytes) -> str | None:
    match = LOG_REF_RE.search(stdout.decode("utf-8", errors="replace"))
    return match.group(0) if match else None


def get_calls(mapping: Mapping[str, Any], key: str) -> int:
    entry = mapping.get(key)
    if isinstance(entry, dict):
        value = entry.get("calls", 0)
        return value if type(value) is int else -1
    return 0


def windows_equal(doc: dict[str, Any]) -> bool:
    return all(
        _same_value(doc["last_7_days"].get(key), doc["last_30_days"].get(key))
        for key in ("counts", "reasons", "metrics")
    )


def _check_both_windows(
    doc: dict[str, Any],
    rec: CheckRecorder,
    check_fn: Any,
) -> None:
    rec.expect("windows_identical", windows_equal(doc), reason="window_divergence")
    for win in ("last_7_days", "last_30_days"):
        check_fn(win, doc[win])


def _scenario_act_all_events_and_command_forms(
    launcher: str,
    root: Path,
) -> tuple[CheckRecorder, dict[str, Any]]:
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s01")
    sb.write_work_file("big.log", "alpha-line\nbeta-line\n" * 4000)
    sb.write_work_file("before.json", '[{"id":"1","val":"a"}]\n')
    sb.write_work_file("after_same.json", '[{"id":"1","val":"a"}]\n')
    sb.write_work_file("after_diff.json", '[{"id":"1","val":"b"}]\n')
    handoff_bytes = b'{"host":"node1","status":"ok"}\n'

    # Empty state: reading both reports is read-only and creates zero files.
    empty_eff = read_efficiency(launcher, sb, rec, "empty")
    empty_rep = read_report(launcher, sb, rec, "empty")
    rec.expect("empty_no_state_dir", not sb.feedback_dir.exists(), reason="state_created_on_read")
    if empty_eff is not None:
        for win in ("last_7_days", "last_30_days"):
            rec.expect_eq(
                f"empty.{win}.total_calls",
                empty_eff[win]["metrics"]["actions"]["total_calls"],
                0,
            )
    if empty_rep is not None:
        rec.expect_eq("empty.rep.pairs", empty_rep["last_7_days"]["impact"]["pairs"], 0)

    with manual_proxy_session(launcher, sb) as sock:
        # 1. `act start run --socket live -- cat big.log` (default launcher opt-in).
        p1 = run_launcher(
            launcher,
            ["act", "start", "run", "--socket", sock, "--", "cat", "big.log"],
            sandbox=sb,
            env=sb.env(extra={ENV_SWITCH: Switch.UNCHANGED.value}),
        )
        rec.expect_eq("act_start_run_exit", p1.returncode, 0)
        handle = extract_log_handle(p1.stdout)
        rec.expect("act_start_log_handle", handle is not None, reason="missing_log_handle")

        # 2..5. Bare `start`, `check`, `read`, `repeat` via `--` shorthand + explicit switches.
        for label, event, switch_val, payload in (
            ("act_start_dash", "start", None, b"s_start"),
            ("act_check_dash", "check", Switch.TO_SUMMARY.value, b"s_check"),
            ("act_read_dash", "read", Switch.TO_TRIAGE.value, b"s_read"),
            ("act_repeat_dash", "repeat", Switch.OTHER.value, b"s_repeat"),
        ):
            extra = {ENV_SWITCH: switch_val} if switch_val is not None else None
            proc = run_launcher(
                launcher,
                ["act", event, "--", "printf", "%s", payload.decode("ascii")],
                sandbox=sb,
                env=sb.env(extra=extra),
            )
            rec.expect_eq(f"{label}.exit", proc.returncode, 0)
            rec.expect_eq(f"{label}.stdout_len", len(proc.stdout), len(payload))
            rec.expect(f"{label}.stdout_match", proc.stdout == payload, reason="stdout_mismatch")

        # 6..15. All 10 `read:<REASON>` on `log slice`.
        if handle is not None:
            for reason in ALL_REASONS:
                proc = run_launcher(
                    launcher,
                    ["act", f"read:{reason}", "log", "slice", "--socket", sock, handle, "1..2"],
                    sandbox=sb,
                )
                rec.expect_eq(f"act_read_{reason}.exit", proc.returncode, 0)
                rec.expect(
                    f"act_read_{reason}.line1",
                    b"1: alpha-line" in proc.stdout,
                    reason="missing_slice_line",
                )

            # 16. `act check log grep`
            p_grep = run_launcher(
                launcher,
                ["act", "check", "log", "grep", "--socket", sock, handle, "alpha-line"],
                sandbox=sb,
            )
            rec.expect_eq("act_check_log_grep.exit", p_grep.returncode, 0)
            rec.expect(
                "act_check_log_grep.hit",
                b"alpha-line" in p_grep.stdout,
                reason="missing_grep_hit",
            )

            # 17. `act read:capture_gap log triage`
            p_triage = run_launcher(
                launcher,
                ["act", "read:capture_gap", "log", "triage", "--socket", sock, handle],
                sandbox=sb,
            )
            rec.expect_eq("act_read_log_triage.exit", p_triage.returncode, 0)

        # 18..27. All 10 `repeat:<REASON>` across `run --raw`, `reconcile`, `log slice`, and `--`.
        for reason in ALL_REASONS:
            if reason == "filter_failure":
                proc = run_launcher(
                    launcher,
                    ["act", "repeat:filter_failure", "run", "--raw", "--", "printf", "raw_ok"],
                    sandbox=sb,
                    env=sb.env(extra={ENV_SWITCH: Switch.TO_RAW.value}),
                )
                rec.expect_eq("act_repeat_filter_failure.exit", proc.returncode, 0)
                rec.expect("act_repeat_filter_failure.stdout", proc.stdout == b"raw_ok")
            elif reason == "changed_input":
                proc = run_launcher(
                    launcher,
                    ["act", "repeat:changed_input", "reconcile", "--key", "id", "before.json", "after_diff.json"],
                    sandbox=sb,
                )
                rec.expect_eq("act_repeat_changed_input_reconcile.exit", proc.returncode, 1)
            elif reason == "reference_unavailable":
                if handle is not None:
                    proc = run_launcher(
                        launcher,
                        ["act", "repeat:reference_unavailable", "log", "slice", "--socket", sock, handle, "1..2"],
                        sandbox=sb,
                    )
                    rec.expect_eq("act_repeat_ref_unavail_slice.exit", proc.returncode, 0)
            else:
                proc = run_launcher(
                    launcher,
                    ["act", f"repeat:{reason}", "--", "printf", "ok"],
                    sandbox=sb,
                )
                rec.expect_eq(f"act_repeat_{reason}.exit", proc.returncode, 0)

        # 28. `act start -` (stdin scan shorthand)
        p_dash_scan = run_launcher(
            launcher,
            ["act", "start", "-"],
            sandbox=sb,
            input_bytes=b"stdin scan payload\n",
        )
        rec.expect_eq("act_start_stdin_scan.exit", p_dash_scan.returncode, 0)
        rec.expect("act_start_stdin_scan.stdout", p_dash_scan.stdout == b"stdin scan payload\n")

        # 29. `act check scan` (explicit scan)
        p_scan = run_launcher(
            launcher,
            ["act", "check", "scan"],
            sandbox=sb,
            input_bytes=b"explicit scan payload\n",
        )
        rec.expect_eq("act_check_scan.exit", p_scan.returncode, 0)
        rec.expect("act_check_scan.stdout", p_scan.stdout == b"explicit scan payload\n")

        # 30. `act start scan --handoff` (local_compute)
        p_handoff = run_launcher(
            launcher,
            ["act", "start", "scan", "--handoff"],
            sandbox=sb,
            input_bytes=handoff_bytes,
        )
        rec.expect_eq("act_start_handoff.exit", p_handoff.returncode, 0)

        # 31. `act check reconcile` (equal -> exit 0)
        p_rec_eq = run_launcher(
            launcher,
            ["act", "check", "reconcile", "--key", "id", "before.json", "after_same.json"],
            sandbox=sb,
        )
        rec.expect_eq("act_check_reconcile.exit", p_rec_eq.returncode, 0)

    eff = read_efficiency(launcher, sb, rec, "final")
    rep = read_report(launcher, sb, rec, "final")
    totals: dict[str, Any] = {}
    if eff is not None:
        expected_ops = {
            "run": 12,
            "raw": 1,
            "slice": 11,
            "grep": 1,
            "log_triage": 1,
            "scan": 2,
            "handoff": 1,
            "reconcile": 2,
        }
        expected_purpose = {"initial": 4, "verify": 4, "drill": 12, "retry": 11}
        expected_reasons = {
            "unknown": 8,
            "planned": 6,
            "capture_gap": 3,
            "missing_detail": 2,
            "reference_unavailable": 2,
            "filter_failure": 2,
            "child_failure": 2,
            "wrong_request": 2,
            "changed_input": 2,
            "other": 2,
        }
        expected_switches = {
            "unchanged": 1,
            "to_summary": 1,
            "to_triage": 1,
            "other": 1,
            "to_raw": 1,
            "unknown": 26,
        }

        def verify_window(win: str, data: dict[str, Any]) -> None:
            counts = data["counts"]
            metrics = data["metrics"]
            for op, exp in expected_ops.items():
                rec.expect_eq(f"{win}.op.{op}", get_calls(counts["operations"], op), exp)
            for p_key, exp in expected_purpose.items():
                rec.expect_eq(f"{win}.purpose.{p_key}", get_calls(counts["purpose"], p_key), exp)
            rec.expect_eq(f"{win}.purpose.unknown", get_calls(counts["purpose"], "unknown"), 0)
            for r_key, exp in expected_reasons.items():
                rec.expect_eq(f"{win}.reason.{r_key}", get_calls(counts["reason"], r_key), exp)
            for s_key, exp in expected_switches.items():
                rec.expect_eq(f"{win}.switch.{s_key}", get_calls(counts["mode_switch"], s_key), exp)
            rec.expect_eq(f"{win}.log_purpose.verify", get_calls(counts["log_purpose"], "verify"), 1)
            rec.expect_eq(f"{win}.log_purpose.drill", get_calls(counts["log_purpose"], "drill"), 11)
            rec.expect_eq(f"{win}.log_purpose.retry", get_calls(counts["log_purpose"], "retry"), 1)
            rec.expect_eq(f"{win}.log_purpose.unknown", get_calls(counts["log_purpose"], "unknown"), 0)
            rec.expect_eq(f"{win}.log_drill.forced", get_calls(counts["log_drill"], "forced"), 4)
            rec.expect_eq(f"{win}.log_drill.unknown", get_calls(counts["log_drill"], "unknown"), 2)
            rec.expect_eq(f"{win}.log_drill.other", get_calls(counts["log_drill"], "other"), 7)
            rec.expect_eq(f"{win}.drill_reasons.run", counts["drill_reasons"].get("run"), {"unknown": 1})
            rec.expect_eq(
                f"{win}.drill_reasons.slice",
                counts["drill_reasons"].get("slice"),
                {r: 1 for r in ALL_REASONS},
            )
            rec.expect_eq(
                f"{win}.drill_reasons.log_triage",
                counts["drill_reasons"].get("log_triage"),
                {"capture_gap": 1},
            )
            rec.expect_eq(
                f"{win}.retry_reasons.run",
                counts["retry_reasons"].get("run"),
                {
                    "unknown": 2,
                    "planned": 1,
                    "missing_detail": 1,
                    "capture_gap": 1,
                    "child_failure": 1,
                    "wrong_request": 1,
                    "other": 1,
                },
            )
            rec.expect_eq(f"{win}.retry_reasons.raw", counts["retry_reasons"].get("raw"), {"filter_failure": 1})
            rec.expect_eq(
                f"{win}.retry_reasons.reconcile",
                counts["retry_reasons"].get("reconcile"),
                {"changed_input": 1},
            )
            rec.expect_eq(
                f"{win}.retry_reasons.slice",
                counts["retry_reasons"].get("slice"),
                {"reference_unavailable": 1},
            )
            rec.expect_eq(f"{win}.steps_empty", counts["steps"], {})
            rec.expect_eq(f"{win}.metrics.steps.total", metrics["steps"]["total"], 0)
            rec.expect_approx(f"{win}.call_coverage", metrics["call_coverage"], 1.0)

            attr = metrics["attribution"]
            rec.expect_eq(f"{win}.attr.status", attr["status"], "complete")
            rec.expect_eq(f"{win}.attr.all.total", attr["all"]["total_calls"], 31)
            rec.expect_eq(f"{win}.attr.all.initial", attr["all"]["initial_calls"], 4)
            rec.expect_eq(f"{win}.attr.all.verify", attr["all"]["verify_calls"], 4)
            rec.expect_eq(f"{win}.attr.all.unknown_purpose", attr["all"]["unknown_purpose_calls"], 0)
            rec.expect_eq(f"{win}.attr.all.forced_rework", attr["all"]["forced_rework_calls"], 9)
            rec.expect_eq(f"{win}.attr.all.planned_check", attr["all"]["planned_check_calls"], 6)
            rec.expect_eq(f"{win}.attr.all.task_fix", attr["all"]["task_fix_calls"], 6)
            rec.expect_eq(f"{win}.attr.all.unknown_rework", attr["all"]["unknown_rework_calls"], 6)
            rec.expect_eq(f"{win}.attr.logs.total", attr["logs"]["total_calls"], 13)
            rec.expect_eq(f"{win}.attr.logs.forced_rework", attr["logs"]["forced_rework_calls"], 6)
            rec.expect_eq(f"{win}.attr.logs.planned_check", attr["logs"]["planned_check_calls"], 2)
            rec.expect_eq(f"{win}.attr.logs.task_fix", attr["logs"]["task_fix_calls"], 3)
            rec.expect_eq(f"{win}.attr.logs.unknown_rework", attr["logs"]["unknown_rework_calls"], 2)

            act = metrics["actions"]
            rec.expect_eq(f"{win}.actions.total", act["total_calls"], 31)
            rec.expect_eq(f"{win}.actions.command_run", act["command_run"]["calls"], 13)
            rec.expect_eq(f"{win}.actions.log_read", act["log_read"]["calls"], 13)
            rec.expect_eq(f"{win}.actions.scan", act["scan"]["calls"], 2)
            rec.expect_eq(f"{win}.actions.local_compute", act["local_compute"]["calls"], 3)
            mp = act["missing_purpose"]
            rec.expect_eq(f"{win}.mp.status", mp["status"], "complete")
            rec.expect_eq(f"{win}.mp.all.missing", mp["all"]["missing_calls"], 0)
            rec.expect_eq(f"{win}.mp.logs.missing", mp["logs"]["missing_calls"], 0)
            rec.expect_eq(f"{win}.mp.non_logs.missing", mp["non_logs"]["missing_calls"], 0)

        _check_both_windows(eff, rec, verify_window)
        totals.update(
            {
                "calls_7d": eff["last_7_days"]["metrics"]["actions"]["total_calls"],
                "calls_30d": eff["last_30_days"]["metrics"]["actions"]["total_calls"],
                "missing_purpose_7d": eff["last_7_days"]["metrics"]["actions"]["missing_purpose"]["all"]["missing_calls"],
                "missing_purpose_30d": eff["last_30_days"]["metrics"]["actions"]["missing_purpose"]["all"]["missing_calls"],
                "steps_7d": eff["last_7_days"]["metrics"]["steps"]["total"],
                "steps_30d": eff["last_30_days"]["metrics"]["steps"]["total"],
                "windows_equal": windows_equal(eff),
            }
        )

    if rep is not None:
        wk = rep["last_7_days"]
        rec.expect_eq("rep.usage.run", get_calls(wk["usage"], "run"), 12)
        rec.expect_eq("rep.usage.raw", get_calls(wk["usage"], "raw"), 1)
        rec.expect_eq("rep.usage.scan", get_calls(wk["usage"], "scan"), 2)
        rec.expect_eq("rep.usage.log", get_calls(wk["usage"], "log"), 13)
        rec.expect_eq("rep.impact.pairs", wk["impact"]["pairs"], 14)
        rec.expect("rep.impact.log_read_bytes", wk["impact"]["log_read_bytes"] > 0)
        totals["report_pairs_7d"] = wk["impact"]["pairs"]

    return rec, totals


def _scenario_act_scrubs_stale_env_and_preserves_switch(
    launcher: str,
    root: Path,
) -> tuple[CheckRecorder, dict[str, Any]]:
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s02")

    cases = (
        (
            "nonempty_stale",
            "start",
            {
                ENV_PURPOSE: "retry",
                ENV_REASON: "child_failure",
                ENV_ACTION: "repeat:other",
                ENV_SWITCH: Switch.TO_RAW.value,
            },
        ),
        (
            "empty_stale_override_trap",
            "check",
            {
                ENV_PURPOSE: "",
                ENV_REASON: "",
                ENV_SWITCH: Switch.TO_SUMMARY.value,
            },
        ),
        (
            "stale_without_switch",
            "read:missing_detail",
            {
                ENV_PURPOSE: "initial",
                ENV_REASON: "planned",
            },
        ),
        (
            "partial_stale_purpose_only",
            "repeat:wrong_request",
            {
                ENV_PURPOSE: "verify",
                ENV_SWITCH: Switch.UNCHANGED.value,
            },
        ),
    )
    for label, event, extra_env in cases:
        proc = run_launcher(
            launcher,
            ["act", event, "--", "printf", "ok"],
            sandbox=sb,
            env=sb.env(extra=extra_env),
        )
        rec.expect_eq(f"{label}.exit", proc.returncode, 0)
        rec.expect(f"{label}.stdout", proc.stdout == b"ok")

    eff = read_efficiency(launcher, sb, rec, "scrub")
    totals: dict[str, Any] = {}
    if eff is not None:
        def verify_window(win: str, data: dict[str, Any]) -> None:
            c = data["counts"]
            rec.expect_eq(f"{win}.purpose.initial", get_calls(c["purpose"], "initial"), 1)
            rec.expect_eq(f"{win}.purpose.verify", get_calls(c["purpose"], "verify"), 1)
            rec.expect_eq(f"{win}.purpose.drill", get_calls(c["purpose"], "drill"), 1)
            rec.expect_eq(f"{win}.purpose.retry", get_calls(c["purpose"], "retry"), 1)
            rec.expect_eq(f"{win}.purpose.unknown", get_calls(c["purpose"], "unknown"), 0)
            rec.expect_eq(f"{win}.reason.unknown", get_calls(c["reason"], "unknown"), 1)
            rec.expect_eq(f"{win}.reason.planned", get_calls(c["reason"], "planned"), 1)
            rec.expect_eq(f"{win}.reason.missing_detail", get_calls(c["reason"], "missing_detail"), 1)
            rec.expect_eq(f"{win}.reason.wrong_request", get_calls(c["reason"], "wrong_request"), 1)
            rec.expect_eq(f"{win}.switch.to_raw", get_calls(c["mode_switch"], "to_raw"), 1)
            rec.expect_eq(f"{win}.switch.to_summary", get_calls(c["mode_switch"], "to_summary"), 1)
            rec.expect_eq(f"{win}.switch.unchanged", get_calls(c["mode_switch"], "unchanged"), 1)
            rec.expect_eq(f"{win}.switch.unknown", get_calls(c["mode_switch"], "unknown"), 1)
            rec.expect_eq(f"{win}.drill_reasons", c["drill_reasons"], {"run": {"missing_detail": 1}})
            rec.expect_eq(f"{win}.retry_reasons", c["retry_reasons"], {"run": {"wrong_request": 1}})

        _check_both_windows(eff, rec, verify_window)
        totals["calls_7d"] = eff["last_7_days"]["metrics"]["actions"]["total_calls"]
        totals["windows_equal"] = windows_equal(eff)
    return rec, totals


def _scenario_act_rejections_before_effect(
    launcher: str,
    root: Path,
) -> tuple[CheckRecorder, dict[str, Any]]:
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s03")
    sb.write_work_file("a.json", '[{"id":"1"}]\n')
    sentinel = sb.work / "sentinel.txt"

    # Missing event or missing command.
    for idx, args in enumerate((["act"], ["act", "start"], ["act", "read:missing_detail"])):
        proc = run_launcher(launcher, args, sandbox=sb)
        rec.expect(f"missing_args_{idx}.nonzero", proc.returncode != 0, expected="nonzero", actual=proc.returncode)

    # All invalid EVENT tokens rejected before command execution.
    for idx, bad in enumerate(INVALID_ACT_EVENTS):
        proc = run_launcher(
            launcher,
            ["act", bad, "--", "sh", "-c", "printf hit > sentinel.txt"],
            sandbox=sb,
        )
        rec.expect(f"invalid_event_{idx}.nonzero", proc.returncode != 0, expected="nonzero", actual=proc.returncode)
        rec.expect(f"invalid_event_{idx}.no_effect", not sentinel.exists(), reason="side_effect_executed")

    # Invalid EVENT across `run`, `-`, and `reconcile`.
    for label, args, stdin_data in (
        ("invalid_run", ["act", "bogus", "run", "--", "sh", "-c", "printf hit > sentinel.txt"], None),
        ("invalid_stdin_scan", ["act", "bogus", "-"], b"blocked\n"),
        ("invalid_reconcile", ["act", "bogus", "reconcile", "--key", "id", "a.json", "a.json"], None),
    ):
        proc = run_launcher(launcher, args, sandbox=sb, input_bytes=stdin_data)
        rec.expect(f"{label}.nonzero", proc.returncode != 0, expected="nonzero", actual=proc.returncode)
        rec.expect(f"{label}.no_effect", not sentinel.exists(), reason="side_effect_executed")

    # `act` with `feedback` rejected before effect (bare/step/report/efficiency/bug/suggestion).
    feedback_cases = (
        ("act_fb_bare", ["act", "start", "feedback"]),
        ("act_fb_step_fp", ["act", "start", "feedback", "step", "--case", "first_pass"]),
        ("act_fb_step_rec", ["act", "check", "feedback", "step", "--case", "recovered"]),
        ("act_fb_report", ["act", "read:missing_detail", "feedback", "report"]),
        ("act_fb_eff", ["act", "repeat:child_failure", "feedback", "efficiency"]),
        ("act_fb_bug", ["act", "start", "feedback", "bug", "--case", "pipeline"]),
        ("act_fb_suggestion", ["act", "check", "feedback", "suggestion", "--case", "pipeline"]),
    )
    for label, args in feedback_cases:
        proc = run_launcher(launcher, args, sandbox=sb)
        rec.expect(f"{label}.nonzero", proc.returncode != 0, expected="nonzero", actual=proc.returncode)

    rec.expect("no_sentinel_created", not sentinel.exists(), reason="side_effect_executed")
    rec.expect("no_state_written", not sb.feedback_dir.exists(), reason="state_written_on_rejection")

    eff = read_efficiency(launcher, sb, rec, "rejected")
    rep = read_report(launcher, sb, rec, "rejected")
    totals: dict[str, Any] = {
        "rejected_cases_tested": 3 + len(INVALID_ACT_EVENTS) + 3 + len(feedback_cases),
    }
    if eff is not None:
        def verify_window(win: str, data: dict[str, Any]) -> None:
            rec.expect_eq(f"{win}.total_calls", data["metrics"]["actions"]["total_calls"], 0)
            rec.expect_eq(f"{win}.steps_total", data["metrics"]["steps"]["total"], 0)

        _check_both_windows(eff, rec, verify_window)
        totals["calls_7d"] = eff["last_7_days"]["metrics"]["actions"]["total_calls"]
        totals["steps_7d"] = eff["last_7_days"]["metrics"]["steps"]["total"]
    if rep is not None:
        rec.expect_eq("rep.bugs_empty", rep["last_7_days"]["bugs"], {})
        rec.expect_eq("rep.suggestions_empty", rep["last_7_days"]["suggestions"], {})
        rec.expect_eq("rep.usage_empty", rep["last_7_days"]["usage"], {})
    return rec, totals


def _scenario_legacy_path_unchanged(
    launcher: str,
    root: Path,
) -> tuple[CheckRecorder, dict[str, Any]]:
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s04")
    sb.write_work_file("big.log", "line-one\nline-two\n" * 4000)
    sb.write_work_file("a.json", '[{"id":"1","v":"x"}]\n')

    with manual_proxy_session(launcher, sb) as sock:
        # 1. `--` unlabeled
        p1 = run_launcher(launcher, ["--", "printf", "legacy_ok"], sandbox=sb)
        rec.expect_eq("legacy_dash.exit", p1.returncode, 0)
        rec.expect("legacy_dash.stdout", p1.stdout == b"legacy_ok")

        # 2. `-` stdin scan unlabeled
        p2 = run_launcher(launcher, ["-"], sandbox=sb, input_bytes=b"legacy scan\n")
        rec.expect_eq("legacy_stdin_scan.exit", p2.returncode, 0)
        rec.expect("legacy_stdin_scan.stdout", p2.stdout == b"legacy scan\n")

        # 3. `run` with BROXY_EFFICIENCY_ACTION env
        p3 = run_launcher(
            launcher,
            ["run", "--socket", sock, "--", "cat", "big.log"],
            sandbox=sb,
            env=sb.env(extra={ENV_ACTION: "start"}),
        )
        rec.expect_eq("legacy_run_action_env.exit", p3.returncode, 0)
        handle = extract_log_handle(p3.stdout)
        rec.expect("legacy_log_handle", handle is not None, reason="missing_log_handle")

        # 4. `log slice` with legacy PURPOSE/REASON/SWITCH pair
        if handle is not None:
            p4 = run_launcher(
                launcher,
                ["log", "slice", "--socket", sock, handle, "1..2"],
                sandbox=sb,
                env=sb.env(
                    extra={
                        ENV_PURPOSE: "drill",
                        ENV_REASON: "missing_detail",
                        ENV_SWITCH: Switch.TO_SUMMARY.value,
                    }
                ),
            )
            rec.expect_eq("legacy_log_slice_pair.exit", p4.returncode, 0)
            rec.expect("legacy_log_slice_pair.line1", b"1: line-one" in p4.stdout)

        # 5. `scan` with BROXY_EFFICIENCY_ACTION=check
        p5 = run_launcher(
            launcher,
            ["scan"],
            sandbox=sb,
            env=sb.env(extra={ENV_ACTION: "check"}),
            input_bytes=b"scan two\n",
        )
        rec.expect_eq("legacy_scan_action.exit", p5.returncode, 0)

        # 6. `reconcile` unlabeled
        p6 = run_launcher(
            launcher,
            ["reconcile", "--key", "id", "a.json", "a.json"],
            sandbox=sb,
        )
        rec.expect_eq("legacy_reconcile.exit", p6.returncode, 0)

    eff = read_efficiency(launcher, sb, rec, "legacy")
    rep = read_report(launcher, sb, rec, "legacy")
    totals: dict[str, Any] = {}
    if eff is not None:
        def verify_window(win: str, data: dict[str, Any]) -> None:
            c = data["counts"]
            act = data["metrics"]["actions"]
            rec.expect_eq(f"{win}.total_calls", act["total_calls"], 6)
            rec.expect_eq(f"{win}.purpose.initial", get_calls(c["purpose"], "initial"), 1)
            rec.expect_eq(f"{win}.purpose.verify", get_calls(c["purpose"], "verify"), 1)
            rec.expect_eq(f"{win}.purpose.drill", get_calls(c["purpose"], "drill"), 1)
            rec.expect_eq(f"{win}.purpose.unknown", get_calls(c["purpose"], "unknown"), 3)
            rec.expect_eq(f"{win}.switch.to_summary", get_calls(c["mode_switch"], "to_summary"), 1)
            rec.expect_eq(f"{win}.switch.unknown", get_calls(c["mode_switch"], "unknown"), 5)
            rec.expect_eq(f"{win}.mp.logs.missing", act["missing_purpose"]["logs"]["missing_calls"], 0)
            rec.expect_eq(f"{win}.mp.non_logs.missing", act["missing_purpose"]["non_logs"]["missing_calls"], 3)

        _check_both_windows(eff, rec, verify_window)
        totals["calls_7d"] = eff["last_7_days"]["metrics"]["actions"]["total_calls"]
        totals["windows_equal"] = windows_equal(eff)
    if rep is not None:
        rec.expect_eq("rep.pairs", rep["last_7_days"]["impact"]["pairs"], 4)
        rec.expect_eq("rep.usage.log", get_calls(rep["last_7_days"]["usage"], "log"), 1)
        totals["report_pairs_7d"] = rep["last_7_days"]["impact"]["pairs"]
    return rec, totals


def _scenario_same_command_different_purposes_and_unlabeled(
    launcher: str,
    root: Path,
) -> tuple[CheckRecorder, dict[str, Any]]:
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s05")
    sb.write_work_file("big.log", "row-a\nrow-b\n" * 4000)
    run_counter = sb.work / "run_count.txt"
    same_run = ["--", "sh", "-c", "printf x >> run_count.txt; printf same_payload"]

    with manual_proxy_session(launcher, sb) as sock:
        seed = run_launcher(
            launcher,
            ["act", "start", "run", "--socket", sock, "--", "cat", "big.log"],
            sandbox=sb,
        )
        rec.expect_eq("seed.exit", seed.returncode, 0)
        handle = extract_log_handle(seed.stdout)
        rec.expect("seed.handle", handle is not None, reason="missing_log_handle")

        # Same exact command executed for 4 distinct purposes + 1 unlabeled.
        run_outputs: list[bytes] = []
        run_plans: tuple[tuple[str, list[str]], ...] = (
            ("same_start", ["act", "start", *same_run]),
            ("same_check", ["act", "check", *same_run]),
            ("same_read", ["act", "read:missing_detail", *same_run]),
            ("same_repeat", ["act", "repeat:wrong_request", *same_run]),
            ("same_unlabeled", [*same_run]),
        )
        for label, argv in run_plans:
            proc = run_launcher(launcher, argv, sandbox=sb)
            rec.expect_eq(f"{label}.exit", proc.returncode, 0)
            rec.expect(f"{label}.stderr_empty", proc.stderr == b"")
            run_outputs.append(proc.stdout)

        rec.expect(
            "same_run_identical_stdout",
            all(out == b"same_payload" for out in run_outputs),
            reason="stdout_diverged",
        )
        actual_execs = len(run_counter.read_bytes()) if run_counter.exists() else 0
        rec.expect_eq("same_run_executed_once_each", actual_execs, 5)

        # Same exact `log slice` command for 3 distinct purposes + 1 unlabeled.
        if handle is not None:
            base_slice = ["log", "slice", "--socket", sock, handle, "1..2"]
            slice_outputs: list[bytes] = []
            slice_plans: tuple[tuple[str, list[str]], ...] = (
                ("slice_check", ["act", "check", *base_slice]),
                ("slice_read", ["act", "read:missing_detail", *base_slice]),
                ("slice_repeat", ["act", "repeat:capture_gap", *base_slice]),
                ("slice_unlabeled", [*base_slice]),
            )
            for label, argv in slice_plans:
                proc = run_launcher(launcher, argv, sandbox=sb)
                rec.expect_eq(f"{label}.exit", proc.returncode, 0)
                slice_outputs.append(proc.stdout)
            rec.expect(
                "same_slice_identical_stdout",
                len(slice_outputs) == 4 and len(set(slice_outputs)) == 1 and b"1: row-a" in slice_outputs[0],
                reason="slice_stdout_diverged",
            )

    eff = read_efficiency(launcher, sb, rec, "same_cmd")
    totals: dict[str, Any] = {"child_executions": actual_execs}
    if eff is not None:
        def verify_window(win: str, data: dict[str, Any]) -> None:
            c = data["counts"]
            m = data["metrics"]
            rec.expect_eq(f"{win}.total_calls", m["actions"]["total_calls"], 10)
            rec.expect_eq(f"{win}.purpose.initial", get_calls(c["purpose"], "initial"), 2)
            rec.expect_eq(f"{win}.purpose.verify", get_calls(c["purpose"], "verify"), 2)
            rec.expect_eq(f"{win}.purpose.drill", get_calls(c["purpose"], "drill"), 2)
            rec.expect_eq(f"{win}.purpose.retry", get_calls(c["purpose"], "retry"), 2)
            rec.expect_eq(f"{win}.purpose.unknown", get_calls(c["purpose"], "unknown"), 2)
            rec.expect_eq(f"{win}.log_purpose.verify", get_calls(c["log_purpose"], "verify"), 1)
            rec.expect_eq(f"{win}.log_purpose.drill", get_calls(c["log_purpose"], "drill"), 1)
            rec.expect_eq(f"{win}.log_purpose.retry", get_calls(c["log_purpose"], "retry"), 1)
            rec.expect_eq(f"{win}.log_purpose.unknown", get_calls(c["log_purpose"], "unknown"), 1)
            rec.expect_approx(f"{win}.call_coverage", m["call_coverage"], 0.8)
            mp = m["actions"]["missing_purpose"]
            rec.expect_eq(f"{win}.mp.all.missing", mp["all"]["missing_calls"], 2)
            rec.expect_eq(f"{win}.mp.logs.missing", mp["logs"]["missing_calls"], 1)
            rec.expect_eq(f"{win}.mp.non_logs.missing", mp["non_logs"]["missing_calls"], 1)
            rec.expect_eq(f"{win}.steps_empty", c["steps"], {})

        _check_both_windows(eff, rec, verify_window)
        totals["calls_7d"] = eff["last_7_days"]["metrics"]["actions"]["total_calls"]
        totals["missing_purpose_7d"] = eff["last_7_days"]["metrics"]["actions"]["missing_purpose"]["all"]["missing_calls"]
        totals["windows_equal"] = windows_equal(eff)
    return rec, totals


def _parse_env_keys(raw: bytes) -> set[str]:
    keys: set[str] = set()
    for line in raw.decode("utf-8", errors="replace").splitlines():
        if "=" in line:
            keys.add(line.split("=", 1)[0])
    return keys


def _has_leaked_broxy_env(keys: set[str]) -> bool:
    for key in keys:
        if key in FORBIDDEN_CHILD_KEYS:
            return True
        if any(key.startswith(prefix) for prefix in FORBIDDEN_CHILD_PREFIXES):
            return True
    return False


def _scenario_signal_not_inherited(
    launcher: str,
    root: Path,
) -> tuple[CheckRecorder, dict[str, Any]]:
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s06")

    # 1. Opt-in ON, exec mode (`run --raw --exec -- env`) with switch + stale vars.
    p1 = run_launcher(
        launcher,
        ["act", "start", "run", "--raw", "--exec", "--", "env"],
        sandbox=sb,
        env=sb.env(
            extra={
                ENV_PURPOSE: "retry",
                ENV_REASON: "other",
                ENV_SWITCH: Switch.TO_RAW.value,
            }
        ),
    )
    rec.expect_eq("child_env_on.exit", p1.returncode, 0)
    rec.expect("child_env_on.clean", not _has_leaked_broxy_env(_parse_env_keys(p1.stdout)), reason="env_inherited")

    # 2. Opt-in OFF (`0`/`0`), exec mode (`run --raw --exec -- env`).
    p2 = run_launcher(
        launcher,
        ["act", "repeat:filter_failure", "run", "--raw", "--exec", "--", "env"],
        sandbox=sb,
        env=sb.env(feedback="0", efficiency="0", extra={ENV_SWITCH: Switch.TO_RAW.value}),
    )
    rec.expect_eq("child_env_off.exit", p2.returncode, 0)
    rec.expect("child_env_off.clean", not _has_leaked_broxy_env(_parse_env_keys(p2.stdout)), reason="env_inherited")

    # 3. Shell mode (`-- sh -c env`).
    p3 = run_launcher(
        launcher,
        ["act", "check", "--", "sh", "-c", "env"],
        sandbox=sb,
    )
    rec.expect_eq("child_env_shell.exit", p3.returncode, 0)
    rec.expect("child_env_shell.clean", not _has_leaked_broxy_env(_parse_env_keys(p3.stdout)), reason="env_inherited")

    # 4. Nested broxy-vint inside labeled outer broxy-vint: outer signal must NOT inherit into inner.
    p4 = run_launcher(
        launcher,
        [
            "act",
            "start",
            "--",
            "env",
            "BROXY_FEEDBACK=1",
            "BROXY_EFFICIENCY=1",
            "BROXY_SESSION_MODE=manual",
            launcher,
            "--",
            "printf",
            "nested_ok",
        ],
        sandbox=sb,
        env=sb.env(extra={ENV_SWITCH: Switch.TO_RAW.value}),
    )
    rec.expect_eq("nested_cli.exit", p4.returncode, 0)
    rec.expect("nested_cli.stdout", p4.stdout == b"nested_ok")

    eff = read_efficiency(launcher, sb, rec, "no_inherit")
    totals: dict[str, Any] = {}
    if eff is not None:
        def verify_window(win: str, data: dict[str, Any]) -> None:
            c = data["counts"]
            rec.expect_eq(f"{win}.total_calls", data["metrics"]["actions"]["total_calls"], 4)
            rec.expect_eq(f"{win}.op.raw", get_calls(c["operations"], "raw"), 1)
            rec.expect_eq(f"{win}.op.run", get_calls(c["operations"], "run"), 3)
            rec.expect_eq(f"{win}.purpose.initial", get_calls(c["purpose"], "initial"), 2)
            rec.expect_eq(f"{win}.purpose.verify", get_calls(c["purpose"], "verify"), 1)
            rec.expect_eq(f"{win}.purpose.unknown", get_calls(c["purpose"], "unknown"), 1)
            rec.expect_eq(f"{win}.switch.to_raw", get_calls(c["mode_switch"], "to_raw"), 2)
            rec.expect_eq(f"{win}.switch.unknown", get_calls(c["mode_switch"], "unknown"), 2)

        _check_both_windows(eff, rec, verify_window)
        totals["calls_7d"] = eff["last_7_days"]["metrics"]["actions"]["total_calls"]
        totals["nested_unknown_calls_7d"] = get_calls(eff["last_7_days"]["counts"]["purpose"], "unknown")
        totals["windows_equal"] = windows_equal(eff)
    return rec, totals


def _scenario_opt_out_flags_zero(
    launcher: str,
    root: Path,
) -> tuple[CheckRecorder, dict[str, Any]]:
    rec = CheckRecorder()
    subcases = (
        ("fb0_eff0", "0", "0", 0, False),
        ("fb0_eff1", "0", "1", 0, False),
        ("fb1_eff0", "1", "0", 3, True),
    )
    for label, fb, eff_flag, expected_pairs, expect_dir in subcases:
        sb = Sandbox.create(root, f"s07_{label}")
        env = sb.env(feedback=fb, efficiency=eff_flag)

        p1 = run_launcher(launcher, ["act", "start", "--", "printf", "off_run"], sandbox=sb, env=env)
        rec.expect_eq(f"{label}.act_run.exit", p1.returncode, 0)
        rec.expect(f"{label}.act_run.stdout", p1.stdout == b"off_run")

        p2 = run_launcher(launcher, ["act", "check", "-"], sandbox=sb, env=env, input_bytes=b"off_scan\n")
        rec.expect_eq(f"{label}.act_scan.exit", p2.returncode, 0)
        rec.expect(f"{label}.act_scan.stdout", p2.stdout == b"off_scan\n")

        p3 = run_launcher(launcher, ["--", "printf", "off_plain"], sandbox=sb, env=env)
        rec.expect_eq(f"{label}.plain_run.exit", p3.returncode, 0)
        rec.expect(f"{label}.plain_run.stdout", p3.stdout == b"off_plain")

        p_step = run_launcher(
            launcher,
            ["feedback", "step", "--case", "first_pass"],
            sandbox=sb,
            env=env,
        )
        rec.expect(f"{label}.step_rejected", p_step.returncode != 0, expected="nonzero", actual=p_step.returncode)

        if not expect_dir:
            rec.expect(f"{label}.no_state_dir", not sb.feedback_dir.exists(), reason="state_created_when_off")
        else:
            eff_files = list(sb.feedback_dir.glob("*efficiency*")) if sb.feedback_dir.exists() else []
            rec.expect_eq(f"{label}.no_efficiency_files", len(eff_files), 0)

        eff = read_efficiency(launcher, sb, rec, label)
        rep = read_report(launcher, sb, rec, label)
        if eff is not None:
            for win in ("last_7_days", "last_30_days"):
                rec.expect_eq(f"{label}.{win}.calls", eff[win]["metrics"]["actions"]["total_calls"], 0)
                rec.expect_eq(f"{label}.{win}.steps", eff[win]["metrics"]["steps"]["total"], 0)
        if rep is not None:
            rec.expect_eq(f"{label}.rep.pairs", rep["last_7_days"]["impact"]["pairs"], expected_pairs)

    return rec, {"opt_out_combinations_tested": len(subcases)}


def _scenario_failures_and_exit_nonzero_no_auto_purpose(
    launcher: str,
    root: Path,
) -> tuple[CheckRecorder, dict[str, Any]]:
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s08")
    sb.write_work_file("bad.json", '{"token":NaN}\n')
    fail_cnt = sb.work / "fail_count.txt"
    check_cnt = sb.work / "check_fail.txt"
    refuse_cnt = sb.work / "refuse_count.txt"

    # 1. Unlabeled child exit nonzero (must NOT auto-assign purpose or repeat command).
    p1 = run_launcher(
        launcher,
        ["--", "sh", "-c", "printf x >> fail_count.txt; printf err_out >&2; exit 17"],
        sandbox=sb,
    )
    rec.expect_eq("unlabeled_nonzero.exit", p1.returncode, 17)
    rec.expect_eq("unlabeled_nonzero.execs", len(fail_cnt.read_bytes()) if fail_cnt.exists() else 0, 1)

    # 2. Unlabeled command right after failure (must NOT infer `retry` / `child_failure`).
    p2 = run_launcher(launcher, ["--", "printf", "after_fail"], sandbox=sb)
    rec.expect_eq("after_fail.exit", p2.returncode, 0)
    rec.expect("after_fail.stdout", p2.stdout == b"after_fail")

    # 3. Explicitly labeled `act check` with child exit nonzero (exit code must NOT change label).
    p3 = run_launcher(
        launcher,
        ["act", "check", "--", "sh", "-c", "printf x >> check_fail.txt; exit 23"],
        sandbox=sb,
    )
    rec.expect_eq("labeled_nonzero.exit", p3.returncode, 23)
    rec.expect_eq("labeled_nonzero.execs", len(check_cnt.read_bytes()) if check_cnt.exists() else 0, 1)

    # 4. Unlabeled Broxy refusal after child exit 0 (`malformed_json`, no repeat, no auto-purpose).
    p4 = run_launcher(
        launcher,
        ["--", "sh", "-c", "printf x >> refuse_count.txt; cat bad.json"],
        sandbox=sb,
    )
    rec.expect_eq("child_zero_refusal.exit", p4.returncode, 2)
    rec.expect("child_zero_refusal.stdout_empty", p4.stdout == b"")
    rec.expect("child_zero_refusal.notice", b"child status 0" in p4.stderr)
    rec.expect_eq("child_zero_refusal.execs", len(refuse_cnt.read_bytes()) if refuse_cnt.exists() else 0, 1)

    # 5. Unlabeled `scan` invalid UTF-8 refusal.
    p5 = run_launcher(launcher, ["-"], sandbox=sb, input_bytes=b"\xff\xfe")
    rec.expect_eq("scan_invalid_utf8.exit", p5.returncode, 2)
    rec.expect("scan_invalid_utf8.stdout_empty", p5.stdout == b"")

    # 6. Unlabeled `log slice` IPC failure (nonexistent socket).
    p6 = run_launcher(
        launcher,
        ["log", "slice", "--socket", "missing_sock", "log_0123456789abcdef", "1..2"],
        sandbox=sb,
    )
    rec.expect_eq("log_ipc_refusal.exit", p6.returncode, 2)
    rec.expect("log_ipc_refusal.stdout_empty", p6.stdout == b"")

    # 7. Unlabeled `reconcile` missing input failure.
    p7 = run_launcher(
        launcher,
        ["reconcile", "--key", "id", "missing_a.json", "missing_b.json"],
        sandbox=sb,
    )
    rec.expect_eq("reconcile_missing.exit", p7.returncode, 2)
    rec.expect("reconcile_missing.stdout_empty", p7.stdout == b"")

    eff = read_efficiency(launcher, sb, rec, "failures")
    totals: dict[str, Any] = {}
    if eff is not None:
        def verify_window(win: str, data: dict[str, Any]) -> None:
            c = data["counts"]
            r = data["reasons"]
            m = data["metrics"]
            rec.expect_eq(f"{win}.total_calls", m["actions"]["total_calls"], 7)
            rec.expect_eq(f"{win}.purpose.verify", get_calls(c["purpose"], "verify"), 1)
            rec.expect_eq(f"{win}.purpose.unknown", get_calls(c["purpose"], "unknown"), 6)
            rec.expect_eq(f"{win}.purpose.initial", get_calls(c["purpose"], "initial"), 0)
            rec.expect_eq(f"{win}.purpose.retry", get_calls(c["purpose"], "retry"), 0)
            rec.expect_eq(f"{win}.purpose.drill", get_calls(c["purpose"], "drill"), 0)
            rec.expect_eq(f"{win}.reason.planned", get_calls(c["reason"], "planned"), 1)
            rec.expect_eq(f"{win}.reason.unknown", get_calls(c["reason"], "unknown"), 6)
            rec.expect_eq(f"{win}.retry_reasons_empty", c["retry_reasons"], {})
            rec.expect_eq(f"{win}.drill_reasons_empty", c["drill_reasons"], {})
            rec.expect_eq(f"{win}.child.exit_zero", c["child"].get("exit_zero", 0), 2)
            rec.expect_eq(f"{win}.child.exit_nonzero", c["child"].get("exit_nonzero", 0), 2)
            rec.expect_eq(f"{win}.child.not_applicable", c["child"].get("not_applicable", 0), 3)
            rec.expect_eq(f"{win}.child_zero_and_output_failed", c["child_zero_and_output_failed"], 1)
            rec.expect_eq(
                f"{win}.reasons.child_zero_malformed_json",
                r["child_zero_failure_reasons"].get("malformed_json", 0),
                1,
            )
            rec.expect_eq(
                f"{win}.reasons.invalid_utf8",
                r["failure_reasons"].get("invalid_utf8", 0),
                1,
            )
            mp = m["actions"]["missing_purpose"]
            rec.expect_eq(f"{win}.mp.all.missing", mp["all"]["missing_calls"], 6)
            rec.expect_eq(f"{win}.mp.logs.missing", mp["logs"]["missing_calls"], 1)
            rec.expect_eq(f"{win}.mp.non_logs.missing", mp["non_logs"]["missing_calls"], 5)
            rec.expect_eq(f"{win}.steps_empty", c["steps"], {})

        _check_both_windows(eff, rec, verify_window)
        totals["calls_7d"] = eff["last_7_days"]["metrics"]["actions"]["total_calls"]
        totals["child_zero_refusals_7d"] = eff["last_7_days"]["counts"]["child_zero_and_output_failed"]
        totals["windows_equal"] = windows_equal(eff)
    return rec, totals


def _scenario_owner_step_submission_and_singularity(
    launcher: str,
    root: Path,
) -> tuple[CheckRecorder, dict[str, Any]]:
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s09")

    # Multiple labeled calls never auto-create a step.
    for event in ("start", "read:missing_detail", "check"):
        p = run_launcher(launcher, ["act", event, "--", "printf", "step_work"], sandbox=sb)
        rec.expect_eq(f"work_{event}.exit", p.returncode, 0)

    mid = read_efficiency(launcher, sb, rec, "before_step")
    if mid is not None:
        for win in ("last_7_days", "last_30_days"):
            rec.expect_eq(f"before_step.{win}.steps_empty", mid[win]["counts"]["steps"], {})
            rec.expect_eq(f"before_step.{win}.steps_total", mid[win]["metrics"]["steps"]["total"], 0)

    # `act` for `feedback step` and invalid step case both rejected without changing steps.
    bad_act_step = run_launcher(
        launcher,
        ["act", "start", "feedback", "step", "--case", "first_pass"],
        sandbox=sb,
    )
    rec.expect("act_feedback_step.nonzero", bad_act_step.returncode != 0)

    bad_case = run_launcher(
        launcher,
        ["feedback", "step", "--case", "not_a_valid_step_case"],
        sandbox=sb,
    )
    rec.expect("invalid_step_case.nonzero", bad_case.returncode != 0)

    # Real owner submits outcomes via ordinary `feedback step --case <OUTCOME>`.
    submissions = ("first_pass", "first_pass", "recovered", "unresolved", "abandoned", "unknown")
    for idx, outcome in enumerate(submissions):
        p = run_launcher(launcher, ["feedback", "step", "--case", outcome], sandbox=sb)
        rec.expect_eq(f"submit_{idx}_{outcome}.exit", p.returncode, 0)
        rec.expect(
            f"submit_{idx}_{outcome}.ack",
            p.stdout.strip() == b"recorded locally",
            reason="missing_ack",
        )

    eff = read_efficiency(launcher, sb, rec, "after_steps")
    totals: dict[str, Any] = {}
    if eff is not None:
        expected_steps = {
            "first_pass": 2,
            "recovered": 1,
            "unresolved": 1,
            "abandoned": 1,
            "unknown": 1,
        }

        def verify_window(win: str, data: dict[str, Any]) -> None:
            c = data["counts"]
            m = data["metrics"]
            s = m["steps"]
            rec.expect_eq(f"{win}.calls_unchanged", m["actions"]["total_calls"], 3)
            rec.expect_eq(f"{win}.counts.steps", c["steps"], expected_steps)
            rec.expect_eq(f"{win}.steps.total", s["total"], 6)
            rec.expect_eq(f"{win}.steps.evaluable", s["evaluable"], 4)
            rec.expect_eq(f"{win}.steps.solved", s["solved"], 3)
            rec.expect_approx(f"{win}.first_pass_rate", m["first_pass_rate"], 0.5)
            rec.expect_approx(f"{win}.steps.coverage", s["coverage"], 4.0 / 6.0)
            rec.expect_approx(f"{win}.steps.abandoned_share", s["abandoned_share"], 1.0 / 6.0)
            rec.expect_approx(f"{win}.steps.unknown_share", s["unknown_share"], 1.0 / 6.0)
            rec.expect_approx(f"{win}.steps.fp_lower", s["first_pass_bounds"]["lower"], 2.0 / 6.0)
            rec.expect_approx(f"{win}.steps.fp_upper", s["first_pass_bounds"]["upper"], 4.0 / 6.0)

        _check_both_windows(eff, rec, verify_window)
        totals["calls_7d"] = eff["last_7_days"]["metrics"]["actions"]["total_calls"]
        totals["steps_7d"] = eff["last_7_days"]["metrics"]["steps"]["total"]
        totals["steps_30d"] = eff["last_30_days"]["metrics"]["steps"]["total"]
        totals["windows_equal"] = windows_equal(eff)
    return rec, totals


class _SyntheticControllerAbort(RuntimeError):
    """Test-only exception to trigger Step abandoned outcome."""


def _scenario_agent_actions_integration(
    launcher: str,
    root: Path,
) -> tuple[CheckRecorder, dict[str, Any]]:
    rec = CheckRecorder()
    sb = Sandbox.create(root, "s10")
    sb.write_work_file("big.log", "aa-alpha\naa-beta\n" * 4000)
    fail_cnt = sb.work / "aa_fail.txt"

    enabled_env = sb.env(
        feedback="1",
        efficiency="1",
        extra={
            ENV_PURPOSE: "retry",
            ENV_REASON: "other",
            ENV_SWITCH: Switch.TO_RAW.value,
        },
    )
    actions = BroxyActions(
        launcher,
        protocol=LabelProtocol.ACTION,
        cwd=sb.work,
        env=enabled_env,
        timeout=DEFAULT_TIMEOUT,
    )

    with manual_proxy_session(launcher, sb) as sock:
        # 1. First-pass step + idempotent second close().
        with actions.step() as fp_step:
            r1 = fp_step.call(["--", "printf", "aa_init"])
            r2 = fp_step.check(["--", "printf", "aa_verify"])
            rec.expect_eq("aa_fp.call1_exit", r1.returncode, 0)
            rec.expect_eq("aa_fp.call2_exit", r2.returncode, 0)
            fp_step.confirm_solved()
        second_receipt = fp_step.close()
        rec.expect("aa_fp.idempotent_receipt", second_receipt == fp_step.receipt)
        rec.expect_eq("aa_fp.outcome", fp_step.receipt.outcome if fp_step.receipt else None, StepOutcome.FIRST_PASS)
        rec.expect_eq("aa_fp.delivery", fp_step.receipt.delivery if fp_step.receipt else None, StepDelivery.CONFIRMED)
        rec.expect_eq("aa_fp.calls", fp_step.receipt.calls if fp_step.receipt else -1, 2)

        # 2. Recovered step with real log slice + retry_attempt + TO_RAW switch.
        with actions.step() as rec_step:
            r_big = rec_step.call(["run", "--socket", sock, "--", "cat", "big.log"])
            rec.expect_eq("aa_rec.big_exit", r_big.returncode, 0)
            handle = extract_log_handle(r_big.stdout)
            rec.expect("aa_rec.handle", handle is not None, reason="missing_log_handle")
            if handle is not None:
                r_sl = rec_step.read(
                    ["log", "slice", "--socket", sock, handle, "1..2"],
                    reason=Reason.MISSING_DETAIL,
                )
                rec.expect_eq("aa_rec.slice_exit", r_sl.returncode, 0)
            with rec_step.retry_attempt(reason=Reason.WRONG_REQUEST):
                r_rep = rec_step.call(
                    ["run", "--raw", "--", "printf", "aa_fixed"],
                    switch=Switch.TO_RAW,
                )
                rec.expect_eq("aa_rec.retry_exit", r_rep.returncode, 0)
            rec_step.confirm_solved()
        rec.expect_eq("aa_rec.outcome", rec_step.receipt.outcome if rec_step.receipt else None, StepOutcome.RECOVERED)
        rec.expect_eq("aa_rec.delivery", rec_step.receipt.delivery if rec_step.receipt else None, StepDelivery.CONFIRMED)

        # 3. Unresolved step with failing command (no auto-retry).
        with actions.step() as unres_step:
            r_fail = unres_step.call(["--", "sh", "-c", "printf x >> aa_fail.txt; exit 9"])
            rec.expect_eq("aa_unres.exit", r_fail.returncode, 9)
            rec.expect_eq("aa_unres.execs", len(fail_cnt.read_bytes()) if fail_cnt.exists() else 0, 1)
            unres_step.mark_unresolved()
        rec.expect_eq("aa_unres.outcome", unres_step.receipt.outcome if unres_step.receipt else None, StepOutcome.UNRESOLVED)
        rec.expect_eq("aa_unres.delivery", unres_step.receipt.delivery if unres_step.receipt else None, StepDelivery.CONFIRMED)

        # 4. Abandoned step via exception.
        ab_step = actions.step()
        try:
            with ab_step:
                ab_step.call(["--", "printf", "aa_abort"])
                raise _SyntheticControllerAbort("abort")
        except _SyntheticControllerAbort:
            pass
        rec.expect_eq("aa_ab.outcome", ab_step.receipt.outcome if ab_step.receipt else None, StepOutcome.ABANDONED)
        rec.expect_eq("aa_ab.delivery", ab_step.receipt.delivery if ab_step.receipt else None, StepDelivery.CONFIRMED)

        # 5. Incomplete lifecycle step -> call unlabeled, solved degrades to `unknown`.
        with actions.step(complete_lifecycle=False) as unk_step:
            r_part = unk_step.call(["--", "printf", "aa_partial"])
            rec.expect_eq("aa_unk.exit", r_part.returncode, 0)
            unk_step.confirm_solved()
        rec.expect_eq("aa_unk.outcome", unk_step.receipt.outcome if unk_step.receipt else None, StepOutcome.UNKNOWN)
        rec.expect_eq("aa_unk.delivery", unk_step.receipt.delivery if unk_step.receipt else None, StepDelivery.CONFIRMED)

        # 6. Empty step -> skipped, zero `feedback step` sent.
        with actions.step() as empty_step:
            pass
        rec.expect("aa_empty.outcome_none", empty_step.receipt is not None and empty_step.receipt.outcome is None)
        rec.expect_eq("aa_empty.delivery", empty_step.receipt.delivery if empty_step.receipt else None, StepDelivery.SKIPPED_EMPTY)

    # 7. Opt-out via BroxyActions: omitted flags must override broxy-vint's default 1!
    for sublabel, fb_opt, eff_opt in (("absent", None, None), ("zero", "0", "0")):
        sb_off = Sandbox.create(root, f"s10_off_{sublabel}")
        off_actions = BroxyActions(
            launcher,
            protocol=LabelProtocol.ACTION,
            cwd=sb_off.work,
            env=sb_off.env(feedback=fb_opt, efficiency=eff_opt),
            timeout=DEFAULT_TIMEOUT,
        )
        with off_actions.step() as off_step:
            r_off = off_step.call(["--", "printf", "aa_off"])
            rec.expect_eq(f"aa_off_{sublabel}.exit", r_off.returncode, 0)
            rec.expect(f"aa_off_{sublabel}.stdout", r_off.stdout == b"aa_off")
            off_step.confirm_solved()
        rec.expect_eq(
            f"aa_off_{sublabel}.delivery",
            off_step.receipt.delivery if off_step.receipt else None,
            StepDelivery.SKIPPED_DISABLED,
        )
        rec.expect(f"aa_off_{sublabel}.no_state_dir", not sb_off.feedback_dir.exists(), reason="state_written_when_off")

    eff = read_efficiency(launcher, sb, rec, "aa")
    totals: dict[str, Any] = {}
    if eff is not None:
        expected_steps = {
            "first_pass": 1,
            "recovered": 1,
            "unresolved": 1,
            "abandoned": 1,
            "unknown": 1,
        }

        def verify_window(win: str, data: dict[str, Any]) -> None:
            c = data["counts"]
            m = data["metrics"]
            rec.expect_eq(f"{win}.total_calls", m["actions"]["total_calls"], 8)
            rec.expect_eq(f"{win}.op.run", get_calls(c["operations"], "run"), 6)
            rec.expect_eq(f"{win}.op.raw", get_calls(c["operations"], "raw"), 1)
            rec.expect_eq(f"{win}.op.slice", get_calls(c["operations"], "slice"), 1)
            rec.expect_eq(f"{win}.purpose.initial", get_calls(c["purpose"], "initial"), 4)
            rec.expect_eq(f"{win}.purpose.verify", get_calls(c["purpose"], "verify"), 1)
            rec.expect_eq(f"{win}.purpose.drill", get_calls(c["purpose"], "drill"), 1)
            rec.expect_eq(f"{win}.purpose.retry", get_calls(c["purpose"], "retry"), 1)
            rec.expect_eq(f"{win}.purpose.unknown", get_calls(c["purpose"], "unknown"), 1)
            rec.expect_eq(f"{win}.switch.to_raw", get_calls(c["mode_switch"], "to_raw"), 1)
            rec.expect_eq(f"{win}.switch.unknown", get_calls(c["mode_switch"], "unknown"), 7)
            rec.expect_eq(f"{win}.counts.steps", c["steps"], expected_steps)
            rec.expect_eq(f"{win}.steps.total", m["steps"]["total"], 5)
            rec.expect_approx(f"{win}.first_pass_rate", m["first_pass_rate"], 1.0 / 3.0)

        _check_both_windows(eff, rec, verify_window)
        totals["calls_7d"] = eff["last_7_days"]["metrics"]["actions"]["total_calls"]
        totals["steps_7d"] = eff["last_7_days"]["metrics"]["steps"]["total"]
        totals["windows_equal"] = windows_equal(eff)
    return rec, totals


def _scenario_privacy_zero_leak_and_permissions(
    launcher: str,
    root: Path,
) -> tuple[CheckRecorder, dict[str, Any], tuple[str, ...]]:
    rec = CheckRecorder()
    canaries = (
        "canary_cmd_alpha_7193",
        "canary_arg_beta_8204",
        "canary_out_gamma_9315",
        "canary_scan_delta_4426",
        "canary_file_epsilon_5537.json",
        "canary_chat_zeta_6648",
        "canary_event_eta_7759",
    )
    sb = Sandbox.create(root, "s11", chat_id="canary_chat_zeta_6648")
    sb.write_work_file("canary_file_epsilon_5537.json", '[{"id":"1","note":"canary_arg_beta_8204"}]\n')

    # Labeled, unlabeled, scan, reconcile, failing, rejected, and step calls with canary strings.
    p_run = run_launcher(
        launcher,
        ["act", "start", "--", "printf", "%s %s", "canary_cmd_alpha_7193", "canary_out_gamma_9315"],
        sandbox=sb,
    )
    rec.expect_eq("privacy_act_run.exit", p_run.returncode, 0)
    p_scan = run_launcher(
        launcher,
        ["act", "check", "-"],
        sandbox=sb,
        input_bytes=b"canary_scan_delta_4426\n",
    )
    rec.expect_eq("privacy_act_scan.exit", p_scan.returncode, 0)
    p_rec = run_launcher(
        launcher,
        [
            "act",
            "repeat:changed_input",
            "reconcile",
            "--key",
            "id",
            "canary_file_epsilon_5537.json",
            "canary_file_epsilon_5537.json",
        ],
        sandbox=sb,
    )
    rec.expect_eq("privacy_act_reconcile.exit", p_rec.returncode, 0)
    p_fail = run_launcher(
        launcher,
        ["--", "sh", "-c", "printf canary_arg_beta_8204 >&2; exit 11"],
        sandbox=sb,
    )
    rec.expect_eq("privacy_fail.exit", p_fail.returncode, 11)
    p_bad = run_launcher(
        launcher,
        ["act", "canary_event_eta_7759", "--", "printf", "never"],
        sandbox=sb,
    )
    rec.expect("privacy_bad_event.nonzero", p_bad.returncode != 0)
    rec.expect("privacy_bad_event.no_echo", b"canary_event_eta_7759" not in p_bad.stdout + p_bad.stderr)
    p_step = run_launcher(launcher, ["feedback", "step", "--case", "recovered"], sandbox=sb)
    rec.expect_eq("privacy_step.exit", p_step.returncode, 0)

    # Check state directory and file permissions + zero leakage across persisted files and reports.
    fb_dir = sb.feedback_dir
    rec.expect("state_dir_exists", fb_dir.is_dir(), reason="missing_state_dir")
    files_checked = 0
    leaks = 0
    forbidden_tokens = [
        *canaries,
        str(sb.root),
        sb.root.name,
        str(root),
        str(_TOOLS_DIR),
    ]
    real_home = os.environ.get("HOME", "")
    if real_home and len(real_home) > 1:
        forbidden_tokens.append(real_home)

    if fb_dir.is_dir():
        dir_mode = os.stat(fb_dir).st_mode & 0o777
        rec.expect_eq("state_dir_mode", dir_mode, 0o700)
        for item in sorted(fb_dir.iterdir()):
            if not item.is_file():
                continue
            files_checked += 1
            file_mode = os.stat(item).st_mode & 0o077
            rec.expect_eq(f"file_private_{files_checked}", file_mode, 0)
            body = item.read_bytes().decode("utf-8", errors="replace")
            for token in forbidden_tokens:
                if token and token in body:
                    leaks += 1

    eff_proc = run_launcher(
        launcher,
        ["feedback", "efficiency"],
        sandbox=sb,
        env=sb.env(feedback="0", efficiency="0"),
    )
    rep_proc = run_launcher(
        launcher,
        ["feedback", "report"],
        sandbox=sb,
        env=sb.env(feedback="0", efficiency="0"),
    )
    rec.expect_eq("privacy_eff.exit", eff_proc.returncode, 0)
    rec.expect_eq("privacy_rep.exit", rep_proc.returncode, 0)

    for stream_bytes in (eff_proc.stdout, rep_proc.stdout):
        text = stream_bytes.decode("utf-8", errors="replace")
        for token in forbidden_tokens:
            if token and token in text:
                leaks += 1

    rec.expect("state_files_checked_nonzero", files_checked > 0, reason="no_state_files")
    rec.expect_eq("zero_canary_leaks", leaks, 0)

    totals = {
        "state_files_checked": files_checked,
        "canaries_checked": len(canaries),
        "leaks_detected": leaks,
    }
    return rec, totals, canaries


def _validate_inputs(argv: Sequence[str]) -> tuple[str | None, str | None, str | None]:
    if len(argv) != 2 or argv[1].startswith("-"):
        return None, None, "usage_error"
    launcher = argv[1]
    if "\x00" in launcher or not os.path.isabs(launcher):
        return None, None, "launcher_must_be_absolute"
    launcher_path = Path(launcher)
    if not launcher_path.is_file() or not os.access(launcher, os.X_OK):
        return None, None, "launcher_not_executable"
    tmp_root = os.environ.get("TMPDIR", "")
    if not tmp_root or "\x00" in tmp_root or not os.path.isabs(tmp_root) or not os.path.isdir(tmp_root):
        return None, None, "tmpdir_must_be_absolute_dir"
    return launcher, tmp_root, None


def _scenario_result(rec: CheckRecorder, totals: dict[str, Any]) -> dict[str, Any]:
    """Keep only typed aggregates, even when a broken CLI returns arbitrary JSON."""
    for field_name, value in totals.items():
        # Field names are constants chosen by each scenario, never supplied by the CLI.
        if field_name == "windows_equal":
            valid = type(value) is bool
        else:
            valid = type(value) is int and 0 <= value < 2**64
        if not valid:
            rec.expect("invalid_scenario_total", False, reason="unexpected_type_or_range")
            totals = {}
            break
    return {
        "ok": rec.failed == 0 and rec.passed > 0,
        "checks_passed": rec.passed,
        "checks_failed": rec.failed,
        "totals": totals,
        "failures": rec.failures[:20],
        "failures_truncated": max(0, len(rec.failures) - 20),
    }


def run_suite(launcher: str, tmp_root: str) -> tuple[int, dict[str, Any]]:
    scenarios_out: dict[str, Any] = {}
    canaries_used: tuple[str, ...] = ()

    with tempfile.TemporaryDirectory(prefix="bxv", dir=tmp_root) as raw_root:
        root = Path(raw_root)
        os.chmod(root, 0o700)

        ordered: list[tuple[str, Any]] = [
            ("act_all_events_and_command_forms", _scenario_act_all_events_and_command_forms),
            ("act_scrubs_stale_env_and_preserves_switch", _scenario_act_scrubs_stale_env_and_preserves_switch),
            ("act_rejections_before_effect", _scenario_act_rejections_before_effect),
            ("legacy_path_unchanged", _scenario_legacy_path_unchanged),
            ("same_command_different_purposes_and_unlabeled", _scenario_same_command_different_purposes_and_unlabeled),
            ("signal_not_inherited_by_child_or_nested", _scenario_signal_not_inherited),
            ("opt_out_flags_zero", _scenario_opt_out_flags_zero),
            ("failures_and_exit_nonzero_no_auto_purpose", _scenario_failures_and_exit_nonzero_no_auto_purpose),
            ("owner_step_submission_and_singularity", _scenario_owner_step_submission_and_singularity),
            ("agent_actions_integration", _scenario_agent_actions_integration),
        ]

        for name, fn in ordered:
            try:
                rec, totals = fn(launcher, root)
            except Exception as exc:
                rec = CheckRecorder()
                rec.expect("scenario_runtime", False, reason=type(exc).__name__)
                totals = {}
            scenarios_out[name] = _scenario_result(rec, totals)

        try:
            priv_rec, priv_totals, canaries_used = _scenario_privacy_zero_leak_and_permissions(launcher, root)
        except Exception as exc:
            priv_rec = CheckRecorder()
            priv_rec.expect("scenario_runtime", False, reason=type(exc).__name__)
            priv_totals = {"state_files_checked": 0, "canaries_checked": 0, "leaks_detected": 0}
        scenarios_out["privacy_zero_leak_and_permissions"] = _scenario_result(priv_rec, priv_totals)

        total_scenarios = len(scenarios_out)
        passed_scenarios = sum(1 for item in scenarios_out.values() if item["ok"])
        failed_scenarios = total_scenarios - passed_scenarios
        checks_passed = sum(int(item["checks_passed"]) for item in scenarios_out.values())
        checks_failed = sum(int(item["checks_failed"]) for item in scenarios_out.values())
        all_ok = failed_scenarios == 0 and checks_failed == 0 and checks_passed > 0

        report: dict[str, Any] = {
            "ok": all_ok,
            "schema": SCHEMA_VERSION,
            "agent_actions_integrated": True,
            "summary": {
                "scenarios_total": total_scenarios,
                "scenarios_passed": passed_scenarios,
                "scenarios_failed": failed_scenarios,
                "checks_total": checks_passed + checks_failed,
                "checks_passed": checks_passed,
                "checks_failed": checks_failed,
            },
            "scenarios": scenarios_out,
            "privacy_self_check": {
                "canaries_checked": len(canaries_used),
                "leaks_detected": 0,
            },
        }

        # Self-audit serialized output so paths or canaries can never escape in JSON.
        serialized = json.dumps(report, sort_keys=True)
        sensitive_out = [
            *canaries_used,
            launcher,
            tmp_root,
            raw_root,
            str(_TOOLS_DIR),
        ]
        real_home = os.environ.get("HOME", "")
        if real_home and len(real_home) > 1:
            sensitive_out.append(real_home)
        output_leaks = sum(1 for token in sensitive_out if token and token in serialized)
        if output_leaks > 0:
            return 1, {
                "ok": False,
                "schema": SCHEMA_VERSION,
                "error": "output_privacy_self_check_failed",
                "leaks_detected": output_leaks,
            }

        return (0 if all_ok else 1), report


def main(argv: Sequence[str] | None = None) -> int:
    args = sys.argv if argv is None else argv
    launcher, tmp_root, err = _validate_inputs(args)
    if err is not None or launcher is None or tmp_root is None:
        payload = {
            "ok": False,
            "schema": SCHEMA_VERSION,
            "error": err or "invalid_arguments",
        }
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        return 2

    try:
        code, payload = run_suite(launcher, tmp_root)
    except OSError:
        # A failing temporary directory must not expose its path via a traceback.
        code, payload = 1, {"ok": False, "schema": SCHEMA_VERSION, "error": "sandbox_io_error"}
    sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
