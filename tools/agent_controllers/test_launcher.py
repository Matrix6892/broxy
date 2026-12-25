"""Isolated stdlib tests for the POSIX sh broxy-vint launcher template."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest


THIS_DIR = Path(__file__).resolve().parent
TEMPLATE_PATH = THIS_DIR / "broxy-vint.in"
TEST_REVISION = "rev0123456789ab"

ALL_REASONS: tuple[str, ...] = (
    "planned",
    "missing_detail",
    "capture_gap",
    "reference_unavailable",
    "filter_failure",
    "child_failure",
    "wrong_request",
    "changed_input",
    "other",
    "unknown",
)

VALID_ACT_EVENTS: tuple[str, ...] = (
    "start",
    "check",
    "read",
    "repeat",
    *(f"read:{reason}" for reason in ALL_REASONS),
    *(f"repeat:{reason}" for reason in ALL_REASONS),
)

TRACKED_ENV_KEYS: tuple[str, ...] = (
    "BROXY_AGENT",
    "BROXY_FEEDBACK",
    "BROXY_EFFICIENCY",
    "BROXY_CHAT_ID",
    "CODEX_THREAD_ID",
    "T3_THREAD_ID",
    "CLAUDE_SESSION_ID",
    "BROXY_EFFICIENCY_ACTION",
    "BROXY_EFFICIENCY_PURPOSE",
    "BROXY_EFFICIENCY_REASON",
    "BROXY_EFFICIENCY_SWITCH",
    "USER_CUSTOM_SETTING",
    "event",
    "cmd",
    "action",
    "dir",
)


def _build_fake_stub_script() -> str:
    lines = [
        "#!/bin/sh",
        "set -eu",
        "seq=0",
        "while :; do",
        '    rec="$FAKE_LOG_DIR/$seq.rec"',
        '    if (set -C; : > "$rec") 2>/dev/null; then',
        "        break",
        "    fi",
        "    seq=$((seq + 1))",
        "done",
        "{",
        '    printf \'%s\\0\' "$$"',
    ]
    for key in TRACKED_ENV_KEYS:
        lines.append(
            f'    if [ "${{{key}+x}}" = x ]; then printf \'+%s\\0\' "${{{key}}}"; '
            "else printf '%s\\0' '-'; fi"
        )
    lines.extend(
        [
            "    printf '%s\\0' '--argv--'",
            '    for arg in "$@"; do',
            "        printf '%s\\0' \"$arg\"",
            "    done",
            '} > "$rec"',
            'if [ "${FAKE_ECHO_STDIN:-0}" = "1" ]; then',
            "    cat",
            "fi",
            'if [ -n "${FAKE_STDOUT_FILE:-}" ]; then',
            '    cat "$FAKE_STDOUT_FILE"',
            "fi",
            'if [ -n "${FAKE_STDERR_FILE:-}" ]; then',
            '    cat "$FAKE_STDERR_FILE" >&2',
            "fi",
            'if [ -n "${FAKE_SIGNAL:-}" ]; then',
            '    kill -s "$FAKE_SIGNAL" "$$"',
            "fi",
            'exit "${FAKE_RC:-0}"',
            "",
        ]
    )
    return "\n".join(lines)


FAKE_STUB_SCRIPT = _build_fake_stub_script()


def _require_tmpdir() -> str:
    tmp = os.environ.get("TMPDIR", "")
    if not tmp or not os.path.isabs(tmp) or not os.path.isdir(tmp):
        raise AssertionError("tests require an absolute TMPDIR (run inside RAMshift)")
    return tmp


def _decode_env_entry(raw: bytes) -> str | None:
    if raw == b"-":
        return None
    if not raw.startswith(b"+"):
        raise AssertionError(f"malformed env marker: {raw!r}")
    return raw[1:].decode("utf-8", errors="surrogateescape")


def _read_records(log_dir: Path) -> list[dict[str, object]]:
    files = sorted(log_dir.glob("*.rec"), key=lambda path: int(path.stem))
    records: list[dict[str, object]] = []
    for path in files:
        parts = path.read_bytes().split(b"\x00")
        if not parts or parts[-1] != b"":
            raise AssertionError(f"truncated record file: {path}")
        parts = parts[:-1]
        pid = int(parts[0].decode("ascii"))
        env_end = 1 + len(TRACKED_ENV_KEYS)
        env = {
            key: _decode_env_entry(parts[1 + idx])
            for idx, key in enumerate(TRACKED_ENV_KEYS)
        }
        if parts[env_end] != b"--argv--":
            raise AssertionError(f"missing argv sentinel in {path}: {parts[env_end]!r}")
        argv = [
            item.decode("utf-8", errors="surrogateescape")
            for item in parts[env_end + 1 :]
        ]
        records.append({"pid": pid, "env": env, "argv": argv})
    return records


def _available_shells() -> list[tuple[str, list[str]]]:
    shells: list[tuple[str, list[str]]] = [("sh", ["/bin/sh"])]
    busybox = shutil.which("busybox")
    if busybox:
        probe = subprocess.run(
            [busybox, "sh", "-c", ":"],
            capture_output=True,
            check=False,
        )
        if probe.returncode == 0:
            shells.append(("busybox-sh", [busybox, "sh"]))
    return shells


class TemplateContractTests(unittest.TestCase):
    """Static contract and POSIX syntax checks on tools/agent_controllers/broxy-vint.in."""

    def test_template_placeholders_and_no_forbidden_constructs(self) -> None:
        source = TEMPLATE_PATH.read_text(encoding="utf-8")
        lines = source.splitlines()
        self.assertGreaterEqual(len(lines), 10)
        self.assertEqual(lines[0], "#!/bin/sh")
        self.assertEqual(
            lines[1],
            "# Broxy Vint, source @REVISION@. Never repeat a command on failure.",
        )
        self.assertEqual(
            lines[-1],
            'exec "${0%/*}/broxy-vint-@REVISION@" "$@"',
        )
        self.assertEqual(source.count("@REVISION@"), 2)
        self.assertNotIn("e912e5401be7", source)

        # Single exec and zero shell-eval / subshell / external-command helpers.
        exec_lines = [line.strip() for line in lines if line.strip().startswith("exec ")]
        self.assertEqual(len(exec_lines), 1)
        for forbidden in (
            "eval ",
            "`",
            "$(",
            "[[",
            "function ",
            "local ",
            "dirname",
            "grep",
            "sed",
            "awk",
            "python",
            "bash",
        ):
            self.assertNotIn(forbidden, source, f"forbidden construct: {forbidden!r}")

        # Must not assign any non-BROXY_* shell variable that could clobber caller env.
        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = re.match(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=", stripped)
            if match:
                self.assertTrue(
                    match.group(1).startswith("BROXY_"),
                    f"unexpected shell variable assignment: {stripped!r}",
                )

    def test_rendered_script_passes_posix_syntax_check(self) -> None:
        rendered = TEMPLATE_PATH.read_text(encoding="utf-8").replace(
            "@REVISION@", TEST_REVISION
        )
        self.assertNotIn("@REVISION@", rendered)
        with tempfile.TemporaryDirectory(dir=_require_tmpdir()) as tmp:
            script = Path(tmp) / "broxy-vint"
            script.write_text(rendered, encoding="utf-8")
            for label, shell_cmd in _available_shells():
                with self.subTest(shell=label):
                    proc = subprocess.run(
                        [*shell_cmd, "-n", str(script)],
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(
                        proc.returncode,
                        0,
                        f"{label} -n failed: {proc.stderr.decode('utf-8', errors='replace')}",
                    )

    def test_event_table_matches_agent_actions_model(self) -> None:
        self.assertEqual(len(VALID_ACT_EVENTS), 24)
        self.assertEqual(len(set(VALID_ACT_EVENTS)), 24)
        for event in VALID_ACT_EVENTS:
            self.assertTrue(event.isascii())
            self.assertLessEqual(len(event.encode("ascii")), 32)

        tools_dir = THIS_DIR.parent
        model_file = tools_dir / "agent_actions" / "model.py"
        self.assertTrue(model_file.is_file())
        if str(tools_dir) not in sys.path:
            sys.path.insert(0, str(tools_dir))
        from agent_actions.model import ActionSpec, MAX_LABEL_BYTES, Reason

        self.assertEqual(tuple(reason.value for reason in Reason), ALL_REASONS)
        for event in VALID_ACT_EVENTS:
            spec = ActionSpec.parse(event)
            self.assertLessEqual(len(event.encode("utf-8")), MAX_LABEL_BYTES)
            expected_wire = (
                event.split(":", 1)[0]
                if event in ("read:unknown", "repeat:unknown")
                else event
            )
            self.assertEqual(spec.to_action_value(), expected_wire)


class LauncherBehaviorTests(unittest.TestCase):
    """End-to-end isolated launcher tests against a fake sibling binary in $TMPDIR."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(dir=_require_tmpdir())
        self.root = Path(self._tmp.name)
        self.bin_dir = self.root / "bin"
        self.log_dir = self.root / "logs"
        self.home_dir = self.root / "home"
        self.state_dir = self.root / "state"
        self.bin_dir.mkdir(mode=0o700)
        self.log_dir.mkdir(mode=0o700)
        self.home_dir.mkdir(mode=0o700)
        self.state_dir.mkdir(mode=0o700)

        self.launcher = self.bin_dir / "broxy-vint"
        self.stub = self.bin_dir / f"broxy-vint-{TEST_REVISION}"
        rendered = TEMPLATE_PATH.read_text(encoding="utf-8").replace(
            "@REVISION@", TEST_REVISION
        )
        self.launcher.write_text(rendered, encoding="utf-8")
        self.launcher.chmod(0o700)
        self.stub.write_text(FAKE_STUB_SCRIPT, encoding="utf-8")
        self.stub.chmod(0o700)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _base_env(self, **extra: str) -> dict[str, str]:
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.home_dir),
            "XDG_STATE_HOME": str(self.state_dir),
            "FAKE_LOG_DIR": str(self.log_dir),
        }
        env.update(extra)
        return env

    def _clear_logs(self) -> None:
        for path in self.log_dir.glob("*.rec"):
            path.unlink()

    def _run(
        self,
        args: list[str | bytes],
        *,
        env: dict[str, str] | None = None,
        input_bytes: bytes | None = None,
        shell_cmd: list[str] | None = None,
        launcher_path: Path | None = None,
    ) -> tuple[subprocess.CompletedProcess[bytes], list[dict[str, object]]]:
        self._clear_logs()
        target = self.launcher if launcher_path is None else launcher_path
        cmd: list[str | bytes] = (
            [str(target), *args] if shell_cmd is None else [*shell_cmd, str(target), *args]
        )
        proc = subprocess.run(
            cmd,
            env=self._base_env() if env is None else env,
            input=input_bytes,
            capture_output=True,
            check=False,
        )
        return proc, _read_records(self.log_dir)

    def test_all_24_valid_act_events_table(self) -> None:
        stale_env = self._base_env(
            BROXY_EFFICIENCY_PURPOSE="retry",
            BROXY_EFFICIENCY_REASON="wrong_request",
            BROXY_EFFICIENCY_ACTION="check",
            BROXY_EFFICIENCY_SWITCH="to_raw",
            USER_CUSTOM_SETTING="keep-me",
            event="caller-event",
            cmd="caller-cmd",
            action="caller-action",
            dir="caller-dir",
        )
        for event in VALID_ACT_EVENTS:
            with self.subTest(event=event):
                proc, records = self._run(
                    ["act", event, "--", "printf", "ok"],
                    env=stale_env,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout, b"")
                self.assertEqual(proc.stderr, b"")
                self.assertEqual(len(records), 1)
                rec = records[0]
                env = rec["env"]
                assert isinstance(env, dict)
                self.assertEqual(env["BROXY_AGENT"], "1")
                self.assertEqual(env["BROXY_FEEDBACK"], "1")
                self.assertEqual(env["BROXY_EFFICIENCY"], "1")
                self.assertEqual(env["BROXY_EFFICIENCY_ACTION"], event)
                self.assertIsNone(env["BROXY_EFFICIENCY_PURPOSE"])
                self.assertIsNone(env["BROXY_EFFICIENCY_REASON"])
                self.assertEqual(env["BROXY_EFFICIENCY_SWITCH"], "to_raw")
                self.assertEqual(env["USER_CUSTOM_SETTING"], "keep-me")
                self.assertEqual(env["event"], "caller-event")
                self.assertEqual(env["cmd"], "caller-cmd")
                self.assertEqual(env["action"], "caller-action")
                self.assertEqual(env["dir"], "caller-dir")
                self.assertEqual(rec["argv"], ["run", "--", "printf", "ok"])

    def test_act_supports_all_previous_command_forms(self) -> None:
        cases: list[tuple[list[str], list[str], str]] = [
            (["act", "start", "--", "git", "status", "--short"], ["run", "--", "git", "status", "--short"], "start"),
            (["act", "start", "-"], ["scan"], "start"),
            (["act", "check", "-", "--project", "--records"], ["scan", "--project", "--records"], "check"),
            (["act", "repeat:filter_failure", "run", "--raw", "--", "cat", "a"], ["run", "--raw", "--", "cat", "a"], "repeat:filter_failure"),
            (["act", "read:missing_detail", "log", "slice", "{{ref:log_1}}", "1..5"], ["log", "slice", "{{ref:log_1}}", "1..5"], "read:missing_detail"),
            (["act", "read:capture_gap", "log", "grep", "{{ref:log_1}}", "err", "-C", "2"], ["log", "grep", "{{ref:log_1}}", "err", "-C", "2"], "read:capture_gap"),
            (["act", "read", "log", "triage", "{{ref:log_1}}"], ["log", "triage", "{{ref:log_1}}"], "read"),
            (["act", "start", "scan", "--handoff"], ["scan", "--handoff"], "start"),
            (["act", "check", "reconcile", "--key", "id", "a.json", "b.json"], ["reconcile", "--key", "id", "a.json", "b.json"], "check"),
            (["act", "start", "--", "act", "arg"], ["run", "--", "act", "arg"], "start"),
            (["act", "start", "--", "feedback", "step", "--case", "first_pass"], ["run", "--", "feedback", "step", "--case", "first_pass"], "start"),
            (["act", "start", "--", "-"], ["run", "--", "-"], "start"),
            (["act", "start", "--", "-n"], ["run", "--", "-n"], "start"),
            (["act", "start", "--", "-z"], ["run", "--", "-z"], "start"),
            (["act", "start", "--", "!"], ["run", "--", "!"], "start"),
            (["act", "start", "--", "="], ["run", "--", "="], "start"),
        ]
        for args, expected_argv, expected_event in cases:
            with self.subTest(args=args):
                proc, records = self._run(args)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(len(records), 1)
                self.assertEqual(records[0]["argv"], expected_argv)
                env = records[0]["env"]
                assert isinstance(env, dict)
                self.assertEqual(env["BROXY_EFFICIENCY_ACTION"], expected_event)
                self.assertIsNone(env["BROXY_EFFICIENCY_PURPOSE"])
                self.assertIsNone(env["BROXY_EFFICIENCY_REASON"])
                self.assertIsNone(env["BROXY_EFFICIENCY_SWITCH"])

    def test_legacy_compatibility_without_act(self) -> None:
        command_cases: list[tuple[list[str], list[str]]] = [
            ([], []),
            (["--", "echo", "hi"], ["run", "--", "echo", "hi"]),
            (["--"], ["run", "--"]),
            (["-"], ["scan"]),
            (["-", "--project"], ["scan", "--project"]),
            (["--", "act", "start"], ["run", "--", "act", "start"]),
            (["run", "--", "echo", "hi"], ["run", "--", "echo", "hi"]),
            (["log", "slice", "{{ref:log_1}}", "1..5"], ["log", "slice", "{{ref:log_1}}", "1..5"]),
            (["scan", "--handoff"], ["scan", "--handoff"]),
            (["reconcile", "--key", "id", "a.json", "b.json"], ["reconcile", "--key", "id", "a.json", "b.json"]),
            (["feedback", "step", "--case", "first_pass"], ["feedback", "step", "--case", "first_pass"]),
            (["feedback", "efficiency"], ["feedback", "efficiency"]),
        ]
        for args, expected_argv in command_cases:
            with self.subTest(args=args):
                proc, records = self._run(args)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(len(records), 1)
                self.assertEqual(records[0]["argv"], expected_argv)

        # Without act, legacy PURPOSE/REASON/ACTION/SWITCH rules remain completely untouched.
        legacy_env = self._base_env(
            BROXY_EFFICIENCY_PURPOSE="retry",
            BROXY_EFFICIENCY_REASON="",
            BROXY_EFFICIENCY_ACTION="check",
            BROXY_EFFICIENCY_SWITCH="to_triage",
        )
        proc, records = self._run(["--", "echo", "legacy"], env=legacy_env)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(len(records), 1)
        env = records[0]["env"]
        assert isinstance(env, dict)
        self.assertEqual(env["BROXY_EFFICIENCY_PURPOSE"], "retry")
        self.assertEqual(env["BROXY_EFFICIENCY_REASON"], "")
        self.assertEqual(env["BROXY_EFFICIENCY_ACTION"], "check")
        self.assertEqual(env["BROXY_EFFICIENCY_SWITCH"], "to_triage")

        # Chat ID resolution preserves existing priority and user values.
        chat_cases: list[tuple[dict[str, str], str | None]] = [
            ({"BROXY_CHAT_ID": "mine", "T3_THREAD_ID": "t3", "CLAUDE_SESSION_ID": "cl"}, "mine"),
            ({"BROXY_CHAT_ID": "!", "T3_THREAD_ID": "t3"}, "!"),
            ({"BROXY_CHAT_ID": "-n", "T3_THREAD_ID": "t3"}, "-n"),
            ({"CODEX_THREAD_ID": "codex-1", "T3_THREAD_ID": "t3", "CLAUDE_SESSION_ID": "cl"}, None),
            ({"T3_THREAD_ID": "t3-1", "CLAUDE_SESSION_ID": "cl-1"}, "t3-1"),
            ({"CLAUDE_SESSION_ID": "cl-only"}, "cl-only"),
            ({}, ""),
        ]
        for extra, expected_chat in chat_cases:
            with self.subTest(chat_env=extra):
                proc, records = self._run(["run", "--", "true"], env=self._base_env(**extra))
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(len(records), 1)
                env = records[0]["env"]
                assert isinstance(env, dict)
                self.assertEqual(env["BROXY_CHAT_ID"], expected_chat)

    def test_refusal_flags_and_user_settings_preserved(self) -> None:
        disabled_cases: list[tuple[dict[str, str], str, str]] = [
            ({"BROXY_FEEDBACK": "0"}, "0", "1"),
            ({"BROXY_EFFICIENCY": "0"}, "1", "0"),
            ({"BROXY_FEEDBACK": "0", "BROXY_EFFICIENCY": "0"}, "0", "0"),
            ({"BROXY_EFFICIENCY": ""}, "1", ""),
            ({"BROXY_FEEDBACK": "off", "BROXY_EFFICIENCY": "no"}, "off", "no"),
            ({"BROXY_FEEDBACK": "!", "BROXY_EFFICIENCY": "-a"}, "!", "-a"),
        ]
        stale = {
            "BROXY_EFFICIENCY_PURPOSE": "retry",
            "BROXY_EFFICIENCY_REASON": "planned",
            "BROXY_EFFICIENCY_ACTION": "check",
            "BROXY_EFFICIENCY_SWITCH": "to_summary",
            "BROXY_CHAT_ID": "user-chat",
        }
        for flags, exp_fb, exp_eff in disabled_cases:
            with self.subTest(mode="act", flags=flags):
                proc, records = self._run(
                    ["act", "start", "--", "echo", "optout"],
                    env=self._base_env(**stale, **flags),
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(len(records), 1)
                env = records[0]["env"]
                assert isinstance(env, dict)
                self.assertEqual(env["BROXY_FEEDBACK"], exp_fb)
                self.assertEqual(env["BROXY_EFFICIENCY"], exp_eff)
                self.assertIsNone(env["BROXY_EFFICIENCY_PURPOSE"])
                self.assertIsNone(env["BROXY_EFFICIENCY_REASON"])
                self.assertIsNone(env["BROXY_EFFICIENCY_ACTION"])
                self.assertEqual(env["BROXY_EFFICIENCY_SWITCH"], "to_summary")
                self.assertEqual(env["BROXY_CHAT_ID"], "user-chat")
                self.assertEqual(records[0]["argv"], ["run", "--", "echo", "optout"])

            with self.subTest(mode="legacy", flags=flags):
                proc, records = self._run(
                    ["--", "echo", "optout"],
                    env=self._base_env(**stale, **flags),
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(len(records), 1)
                env = records[0]["env"]
                assert isinstance(env, dict)
                self.assertEqual(env["BROXY_FEEDBACK"], exp_fb)
                self.assertEqual(env["BROXY_EFFICIENCY"], exp_eff)
                self.assertEqual(env["BROXY_EFFICIENCY_PURPOSE"], "retry")
                self.assertEqual(env["BROXY_EFFICIENCY_REASON"], "planned")
                self.assertEqual(env["BROXY_EFFICIENCY_ACTION"], "check")
                self.assertEqual(env["BROXY_EFFICIENCY_SWITCH"], "to_summary")

        # Empty or non-UTF-8 inherited PURPOSE/REASON/ACTION must be unset under act.
        non_utf8 = os.fsdecode(b"stale\xffbytes")
        for stale_vals in (
            {
                "BROXY_EFFICIENCY_PURPOSE": "",
                "BROXY_EFFICIENCY_REASON": "",
                "BROXY_EFFICIENCY_ACTION": "",
            },
            {
                "BROXY_EFFICIENCY_PURPOSE": non_utf8,
                "BROXY_EFFICIENCY_REASON": non_utf8,
                "BROXY_EFFICIENCY_ACTION": non_utf8,
            },
        ):
            with self.subTest(stale_vals=stale_vals):
                proc, records = self._run(
                    ["act", "check", "--", "echo", "ok"],
                    env=self._base_env(**stale_vals),
                )
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(len(records), 1)
                env = records[0]["env"]
                assert isinstance(env, dict)
                self.assertIsNone(env["BROXY_EFFICIENCY_PURPOSE"])
                self.assertIsNone(env["BROXY_EFFICIENCY_REASON"])
                self.assertEqual(env["BROXY_EFFICIENCY_ACTION"], "check")

    def test_invalid_act_and_feedback_fail_closed_before_exec_without_data_leak(self) -> None:
        canary = "PRIVATE_CANARY_TOKEN_771"
        invalid_events: list[str | bytes] = [
            "",
            " ",
            " start",
            "start ",
            "start\n",
            "\tcheck",
            "START",
            "Start",
            "Check",
            "Read",
            "Repeat",
            "read:PLANNED",
            "Read:planned",
            "start:planned",
            "start:unknown",
            "start:",
            "check:planned",
            "check:unknown",
            "check:",
            "read:",
            "repeat:",
            ":planned",
            "read:bogus",
            "repeat:bogus",
            "read: planned",
            "read :planned",
            "read:planned ",
            "read:planned\n",
            "read:missing-detail",
            "read:planned:extra",
            "read:planned:",
            "read::planned",
            "initial",
            "verify",
            "drill",
            "retry",
            "unknown",
            "drill:missing_detail",
            "retry:filter_failure",
            "st\u0430rt",
            "read\uff1aplanned",
            "\ufeffstart",
            "repeat:reference_unavailable_extra",
            "*",
            "?",
            "[s]tart",
            "start;echo pwn",
            "$(echo start)",
            "`echo start`",
            f"read:{canary}",
            b"start\xff" + canary.encode("ascii"),
        ]
        for bad_event in invalid_events:
            with self.subTest(bad_event=bad_event):
                proc, records = self._run(["act", bad_event, "--", "echo", canary])
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(proc.stdout, b"")
                self.assertNotEqual(proc.stderr, b"")
                self.assertNotIn(canary.encode("ascii"), proc.stderr)
                self.assertEqual(len(records), 0)

        invalid_invocations: list[list[str]] = [
            ["act"],
            ["act", "start"],
            ["act", "--help"],
            ["act", "-h"],
            ["act", "--", "echo", canary],
            ["act", "start", ""],
            ["act", "start", "act", "check", "--", "echo", canary],
            ["act", "start", "--"],
            ["act", "start", "--", ""],
            ["act", "start", "feedback", "step", "--case", "first_pass"],
            ["act", "check", "feedback", "step", "--case", "recovered"],
            ["act", "read", "feedback", "report"],
            ["act", "repeat:other", "feedback", "efficiency"],
            ["act", "start", "feedback"],
        ]
        for args in invalid_invocations:
            with self.subTest(invalid_args=args):
                proc, records = self._run(args)
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(proc.stdout, b"")
                self.assertNotEqual(proc.stderr, b"")
                self.assertNotIn(canary.encode("ascii"), proc.stderr)
                self.assertEqual(len(records), 0)

        # Forbidden feedback under act is still rejected even when telemetry flags are 0.
        proc, records = self._run(
            ["act", "start", "feedback", "step", "--case", "first_pass"],
            env=self._base_env(BROXY_FEEDBACK="0", BROXY_EFFICIENCY="0"),
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")
        self.assertEqual(len(records), 0)

        # Broken stderr pipe or closed stderr still fails closed before exec.
        self._clear_logs()
        r_fd, w_fd = os.pipe()
        os.close(r_fd)
        try:
            proc_epipe = subprocess.run(
                [str(self.launcher), "act", "bad_event", "--", "echo", "nope"],
                env=self._base_env(),
                stdout=subprocess.PIPE,
                stderr=w_fd,
                check=False,
            )
        finally:
            os.close(w_fd)
        self.assertIn(proc_epipe.returncode, (2, -signal.SIGPIPE))
        self.assertEqual(proc_epipe.stdout, b"")
        self.assertEqual(len(_read_records(self.log_dir)), 0)

        self._clear_logs()
        proc_closed_err = subprocess.run(
            ["/bin/sh", "-c", '"$1" act bad_event -- echo nope 2>&-', "_", str(self.launcher)],
            env=self._base_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(proc_closed_err.returncode, 2)
        self.assertEqual(proc_closed_err.stdout, b"")
        self.assertEqual(len(_read_records(self.log_dir)), 0)

    def test_argv_fidelity_streams_codes_signals_and_single_exec_no_retry(self) -> None:
        tricky_args = [
            "-n",
            "-e",
            "--",
            "-",
            "",
            " leading and trailing ",
            "line1\nline2\ttab",
            "*",
            "?",
            "[a-z]",
            "'single'",
            '"double"',
            "back\\slash",
            "$HOME",
            "$(uname)",
            "`id`",
            "a;b|c&d",
            "кириллица",
        ]
        for ifs_value in (" \t\n", ":", "a"):
            with self.subTest(ifs=ifs_value):
                proc, records = self._run(
                    ["act", "read:missing_detail", "--", "prog", *tricky_args],
                    env=self._base_env(IFS=ifs_value),
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(len(records), 1)
                self.assertEqual(records[0]["argv"], ["run", "--", "prog", *tricky_args])

        # Stdin, stdout, and stderr streams pass through without buffering corruption or mixing.
        stdout_file = self.root / "out.bin"
        stderr_file = self.root / "err.bin"
        stdin_payload = b"stdin-\x80\xff-\nsecond line\n"
        stdout_payload = b"stdout-\xfe\x01-tail\n"
        stderr_payload = b"stderr-\xfd\x02-warn\n"
        stdout_file.write_bytes(stdout_payload)
        stderr_file.write_bytes(stderr_payload)
        proc, records = self._run(
            ["act", "start", "-"],
            env=self._base_env(
                FAKE_ECHO_STDIN="1",
                FAKE_STDOUT_FILE=str(stdout_file),
                FAKE_STDERR_FILE=str(stderr_file),
            ),
            input_bytes=stdin_payload,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["argv"], ["scan"])
        self.assertEqual(proc.stdout, stdin_payload + stdout_payload)
        self.assertEqual(proc.stderr, stderr_payload)

        # Exit codes propagate verbatim with zero retries.
        for code in (0, 1, 2, 42, 126, 127, 130, 255):
            for mode_args in (["act", "repeat:child_failure", "--", "cmd"], ["--", "cmd"]):
                with self.subTest(code=code, mode_args=mode_args):
                    proc, records = self._run(
                        mode_args,
                        env=self._base_env(FAKE_RC=str(code)),
                    )
                    self.assertEqual(proc.returncode, code)
                    self.assertEqual(len(records), 1)

        # Direct exec replaces the shell: target SIGTERM terminates the launcher with -SIGTERM
        # and executes the target exactly once.
        proc, records = self._run(
            ["act", "start", "--", "cmd"],
            env=self._base_env(FAKE_SIGNAL="TERM"),
        )
        self.assertEqual(proc.returncode, -signal.SIGTERM)
        self.assertEqual(len(records), 1)

        # Launcher needs zero external binaries before exec (empty PATH succeeds).
        proc, records = self._run(
            ["act", "check", "--", "echo", "no-path"],
            env=self._base_env(PATH=""),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["argv"], ["run", "--", "echo", "no-path"])

        # Missing sibling binary fails immediately with 127 and empty stdout.
        missing_dir = self.root / "missing-sibling"
        missing_dir.mkdir(mode=0o700)
        orphan_launcher = missing_dir / "broxy-vint"
        shutil.copy2(self.launcher, orphan_launcher)
        proc_missing = subprocess.run(
            [str(orphan_launcher), "act", "start", "--", "echo", "hi"],
            env=self._base_env(),
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc_missing.returncode, 127)
        self.assertEqual(proc_missing.stdout, b"")

    def test_spaced_install_dir_path_lookup_and_posix_shells(self) -> None:
        # Install directory containing spaces and glob characters.
        spaced_dir = self.root / "dir [1] space"
        spaced_dir.mkdir(mode=0o700)
        spaced_launcher = spaced_dir / "broxy-vint"
        spaced_stub = spaced_dir / f"broxy-vint-{TEST_REVISION}"
        shutil.copy2(self.launcher, spaced_launcher)
        shutil.copy2(self.stub, spaced_stub)

        proc, records = self._run(
            ["act", "start", "--", "echo", "spaced"],
            launcher_path=spaced_launcher,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["argv"], ["run", "--", "echo", "spaced"])

        # Bare PATH lookup (`broxy-vint`) resolves $0 to the launcher path and finds sibling binary.
        self._clear_logs()
        proc_path = subprocess.run(
            ["broxy-vint", "act", "read:planned", "log", "slice", "h", "1..2"],
            env=self._base_env(PATH=f"{self.bin_dir}:/usr/bin:/bin"),
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc_path.returncode, 0, proc_path.stderr)
        records = _read_records(self.log_dir)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["argv"], ["log", "slice", "h", "1..2"])
        env = records[0]["env"]
        assert isinstance(env, dict)
        self.assertEqual(env["BROXY_EFFICIENCY_ACTION"], "read:planned")

        # Strict POSIX verification across every available POSIX shell (including busybox ash).
        for label, shell_cmd in _available_shells():
            with self.subTest(shell=label):
                proc_ok, recs_ok = self._run(
                    ["act", "repeat:reference_unavailable", "--", "prog", "*"],
                    env=self._base_env(
                        BROXY_EFFICIENCY_PURPOSE="initial",
                        BROXY_EFFICIENCY_REASON="planned",
                        BROXY_EFFICIENCY_SWITCH="to_raw",
                    ),
                    shell_cmd=shell_cmd,
                )
                self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
                self.assertEqual(len(recs_ok), 1)
                self.assertEqual(recs_ok[0]["argv"], ["run", "--", "prog", "*"])
                env_ok = recs_ok[0]["env"]
                assert isinstance(env_ok, dict)
                self.assertEqual(env_ok["BROXY_EFFICIENCY_ACTION"], "repeat:reference_unavailable")
                self.assertIsNone(env_ok["BROXY_EFFICIENCY_PURPOSE"])
                self.assertIsNone(env_ok["BROXY_EFFICIENCY_REASON"])
                self.assertEqual(env_ok["BROXY_EFFICIENCY_SWITCH"], "to_raw")

                proc_bad, recs_bad = self._run(
                    ["act", "start\n", "--", "prog"],
                    shell_cmd=shell_cmd,
                )
                self.assertEqual(proc_bad.returncode, 2)
                self.assertEqual(proc_bad.stdout, b"")
                self.assertEqual(len(recs_bad), 0)

                proc_empty, recs_empty = self._run([], shell_cmd=shell_cmd)
                self.assertEqual(proc_empty.returncode, 0, proc_empty.stderr)
                self.assertEqual(len(recs_empty), 1)
                self.assertEqual(recs_empty[0]["argv"], [])


if __name__ == "__main__":
    unittest.main()
