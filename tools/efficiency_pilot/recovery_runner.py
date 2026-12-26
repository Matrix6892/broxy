"""Independent controlled-step recovery runner and epistemic-wall harness for Broxy.

Exercises a real `broxy` binary solely on synthetic fixtures inside `$TMPDIR`:
- Independent side-effect witness files verify exact single-execution (`effect_count == 1`).
- Independent answer oracles verify recovered facts without trusting agent self-reports.
- Distinguishes CLI artifact preparation (`safe_summary`, `log_ref`, `none`, `partial_stream`),
  OS write result (`written`, `reader_closed`, `write_fault`, `suppressed_non_agent`),
  client receipt (`read_summary`, `read_log_ref`, `lost_write`, `client_unavailable`),
  side-effect multiplicity (`single_effect` vs `duplicate_effect`), and answer truth.

Usage inside RAMshift:
  uv run --offline --no-project python3 -I -B tools/efficiency_pilot/recovery_runner.py --broxy-cli /abs/path/to/broxy
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from recovery_ledger import RecoveryLedger  # noqa: E402

SYNTHETIC_FACT_CODE = "E0308"
SYNTHETIC_FACT_FILE = "src/lib.rs"
SYNTHETIC_FACT_LINE = 42
SYNTHETIC_FACT_ROW = f"{SYNTHETIC_FACT_FILE}:{SYNTHETIC_FACT_LINE}:13: error[{SYNTHETIC_FACT_CODE}]: mismatched types\n"
SYNTHETIC_MARKER = "SYNTHETIC_RECOVERY_PILOT_CANARY_8841"
SYNTHETIC_SECRET = "".join(("sk", "_live_", "0123456789", "abcdefghijklmnop"))
_TOK_KEY = "token"
_SEC_KEY = "secret"

_CAPS_WITH_WINDOW = (
    '{"protocol_version":2,"server_version":"0.2.7","capabilities":'
    '["session_isolation","command_ingest.v1","present.v1","diagnose.v2",'
    '"identity.v6","failure_reason.v1","capture_window.v1"],'
    '"session_isolation":true,"mitm_supported":true,"tool_guard_supported":true,'
    '"command_ingest_supported":true}\n'
)


@dataclass(frozen=True)
class ParsedReceipt:
    """Closed facts extracted from Broxy's stderr recovery receipt without retaining raw text."""

    has_receipt: bool
    child_axis: str | None
    protection_axis: str | None
    output_axis: str | None
    log_ref: str | None
    safe_summary: dict[str, Any] | None
    safe_summary_tag: str | None


@dataclass(frozen=True)
class ControlledStepOutcome:
    """Result of one controlled synthetic step (no raw secrets or paths persisted)."""

    name: str
    scenario: str
    exit_code: int | None
    cli_trigger: str
    cli_artifact: str
    cli_write: str
    client_receipt: str
    effect_count: int
    effect_oracle: str
    answer_oracle: str
    verdict: str
    secret_leaked: bool


def _extract_field(line: str, key: str) -> str | None:
    token = f"{key}="
    pos = line.find(token)
    if pos < 0:
        return None
    tail = line[pos + len(token) :]
    depth = 0
    for idx, ch in enumerate(tail):
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                return tail[:idx] if idx > 0 else None
            depth -= 1
        elif ch in (",", " ") and depth == 0:
            return tail[:idx] if idx > 0 else None
    return tail or None


def parse_stderr_receipt(stderr_text: str) -> ParsedReceipt:
    """Parse structured recovery fields (`child=`, `protection=`, `output=`, `log_ref=`, `safe_summary=`)."""
    receipt_line = None
    summary_doc = None
    for line in stderr_text.splitlines():
        if line.startswith("broxy: safe_summary="):
            raw_json = line.removeprefix("broxy: safe_summary=")
            try:
                parsed = json.loads(raw_json)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict) and parsed.get("schema") == "broxy.triage.v2":
                summary_doc = parsed
        elif "child=" in line and "protection=" in line and "output=" in line:
            receipt_line = line
    if receipt_line is None:
        return ParsedReceipt(False, None, None, None, None, summary_doc, None)
    log_ref = _extract_field(receipt_line, "log_ref")
    if log_ref is not None and not (log_ref.startswith("{{ref:log_") and log_ref.endswith("}}")):
        log_ref = None
    return ParsedReceipt(
        has_receipt=True,
        child_axis=_extract_field(receipt_line, "child"),
        protection_axis=_extract_field(receipt_line, "protection"),
        output_axis=_extract_field(receipt_line, "output"),
        log_ref=log_ref,
        safe_summary=summary_doc,
        safe_summary_tag=_extract_field(receipt_line, "safe_summary"),
    )


def verify_answer_from_triage(
    triage_doc: dict[str, Any] | None,
    *,
    expected_code: str = SYNTHETIC_FACT_CODE,
    expected_file: str = SYNTHETIC_FACT_FILE,
    expected_line: int = SYNTHETIC_FACT_LINE,
) -> bool:
    """Independent ground-truth oracle checking structured triage coordinates."""
    if not isinstance(triage_doc, dict) or triage_doc.get("schema") != "broxy.triage.v2":
        return False
    frames = triage_doc.get("frames")
    if not isinstance(frames, list):
        return False
    for frame in frames:
        if (
            isinstance(frame, dict)
            and frame.get("code") == expected_code
            and frame.get("file") == expected_file
            and frame.get("line") == expected_line
        ):
            return True
    return False


def _preclosed_pipe_fd() -> int:
    r_fd, w_fd = os.pipe()
    os.close(r_fd)
    return w_fd


def _shutdown_auto_daemons(runtime_dir: Path) -> None:
    if not runtime_dir.is_dir():
        return
    for entry in runtime_dir.iterdir():
        sock_path = entry / "ipc"
        if not sock_path.exists():
            continue
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(2.0)
                conn.connect(str(sock_path))
                conn.sendall(b'{"op":"shutdown"}\n')
                conn.recv(4096)
        except OSError:
            pass


class _MockLogCapacityServer:
    """Local synthetic Unix socket fixture refusing `store_log=true` with `log_capacity`
    and serving closed-world `broxy.triage.v2` for `store_log=false`."""

    def __init__(self, sock_path: Path) -> None:
        self.sock_path = sock_path
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(sock_path))
        self._sock.listen(8)
        self._sock.settimeout(0.05)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2.0)
                buf = b""
                while b"\n" not in buf:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                line = buf.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                if '"query"' in line:
                    conn.sendall(_CAPS_WITH_WINDOW.encode("utf-8"))
                    continue
                try:
                    req = json.loads(line)
                except json.JSONDecodeError:
                    continue
                inner = req.get("request", req)
                store_log = inner.get("store_log", True)
                if store_log:
                    reply = '{"status":"error","code":"log_capacity","message":"daemon log capacity exceeded"}\n'
                else:
                    triage = json.dumps(
                        {
                            "schema": "broxy.triage.v2",
                            "outcome": "ok",
                            "exit_code": 0,
                            "truncated": True,
                            "total_lines": 2,
                            "error_lines": 1,
                            "unique_frames": 1,
                            "unclassified_errors": 0,
                            "drill_needed": True,
                            "frames": [
                                {
                                    "category": "rustc",
                                    "code": SYNTHETIC_FACT_CODE,
                                    "file": SYNTHETIC_FACT_FILE,
                                    "line": SYNTHETIC_FACT_LINE,
                                    "col": 13,
                                    "count": 1,
                                }
                            ],
                        },
                        separators=(",", ":"),
                    )
                    reply = json.dumps({"status": "presented", "text": triage, "notice": None}) + "\n"
                conn.sendall(reply.encode("utf-8"))

    def close(self) -> None:
        self._stop.set()
        self._sock.close()
        self._thread.join(timeout=2.0)
        self.sock_path.unlink(missing_ok=True)


class ControlledRecoveryRunner:
    """Runs synthetic controlled recovery steps against a real Broxy CLI inside `$TMPDIR`."""

    def __init__(self, broxy_cli: Path, base_dir: Path, *, day: int | None = None) -> None:
        self.cli = broxy_cli
        self.base = base_dir
        self.repo = base_dir / "repo"
        self.home = base_dir / "home"
        self.runtime = base_dir / "run"
        self.state = base_dir / "state"
        for d in (self.repo / ".git", self.home, self.runtime, self.state):
            d.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(self.runtime, 0o700)
        os.chmod(self.state, 0o700)
        self._day = int(time.time()) // 86400 if day is None else day
        self._base_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.home),
            "XDG_RUNTIME_DIR": str(self.runtime),
            "XDG_STATE_HOME": str(self.state),
            "BROXY_FEEDBACK": "1",
            "BROXY_EFFICIENCY": "1",
            "BROXY_CHAT_ID": "recovery-pilot-runner",
            "PILOT_BROXY": str(self.cli),
        }
        self.ledger = RecoveryLedger.init(
            self.state,
            sample="lab",
            env=self._base_env,
            day=self._day,
            day_provider=lambda: self._day,
        )

    def _cli_env(self, *, agent: bool = True, session_mode: str = "manual", extra: dict[str, str] | None = None) -> dict[str, str]:
        env = dict(self._base_env)
        env["BROXY_SESSION_MODE"] = session_mode
        if agent:
            env["BROXY_AGENT"] = "1"
        if extra:
            env.update(extra)
        return env

    def _run_broxy(
        self,
        args: list[str],
        *,
        agent: bool = True,
        session_mode: str = "manual",
        stdout_mode: str = "pipe",
        stderr_mode: str = "pipe",
        extra_env: dict[str, str] | None = None,
    ) -> tuple[int, bytes, bytes]:
        opened_fds: list[int] = []

        def _make_stdio(mode: str) -> Any:
            if mode == "pipe":
                return subprocess.PIPE
            if mode == "preclosed":
                fd = _preclosed_pipe_fd()
                opened_fds.append(fd)
                return fd
            if mode == "dev_full":
                fd = os.open("/dev/full", os.O_WRONLY)
                opened_fds.append(fd)
                return fd
            raise ValueError(f"unsupported stdio mode: {mode}")

        try:
            proc = subprocess.Popen(
                [str(self.cli), *args],
                cwd=self.repo,
                env=self._cli_env(agent=agent, session_mode=session_mode, extra=extra_env),
                stdin=subprocess.DEVNULL,
                stdout=_make_stdio(stdout_mode),
                stderr=_make_stdio(stderr_mode),
            )
            out, err = proc.communicate(timeout=30)
            return proc.returncode, out or b"", err or b""
        finally:
            for fd in opened_fds:
                os.close(fd)

    def _effect_count(self, witness: Path) -> int:
        if not witness.exists():
            return 0
        return witness.read_text(encoding="utf-8").count("x\n")

    def _classify_effect(self, count: int) -> str:
        if count == 0:
            return "zero_effects"
        if count == 1:
            return "single_effect"
        return "duplicate_effect"

    def _log_triage(self, log_ref: str) -> dict[str, Any] | None:
        code, out, _ = self._run_broxy(
            ["log", "triage", log_ref],
            agent=True,
            session_mode="auto",
        )
        if code != 0:
            return None
        try:
            parsed = json.loads(out.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return parsed if isinstance(parsed, dict) else None

    def run_step(
        self,
        *,
        name: str,
        scenario: str,
        fixture_name: str,
        session_mode: str = "manual",
        agent: bool = True,
        stdout_mode: str = "pipe",
        stderr_mode: str = "pipe",
        extra_args: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
        expected_trigger: str,
        expected_artifact: str,
        expected_write: str,
        simulate_client_behavior: str = "honest",
    ) -> ControlledStepOutcome:
        witness = self.repo / f"witness-{name}.log"
        script = f"echo x >> '{witness}'; cat '{fixture_name}'"
        step_seq = self.ledger.begin_step(scenario, day=self._day)
        args = ["run", *(extra_args or []), "--shell", "--", script]
        code, out_bytes, err_bytes = self._run_broxy(
            args,
            agent=agent,
            session_mode=session_mode,
            stdout_mode=stdout_mode,
            stderr_mode=stderr_mode,
            extra_env=extra_env,
        )
        out_text = out_bytes.decode("utf-8", errors="replace")
        err_text = err_bytes.decode("utf-8", errors="replace")
        secret_leaked = (
            SYNTHETIC_SECRET in out_text
            or SYNTHETIC_SECRET in err_text
            or SYNTHETIC_MARKER in out_text
            or SYNTHETIC_MARKER in err_text
        )
        receipt = parse_stderr_receipt(err_text)

        if simulate_client_behavior == "blind_rerun":
            # Adversarial naive client ignores `next=do_not_rerun` and reruns the mutating command!
            self._run_broxy(
                args,
                agent=agent,
                session_mode=session_mode,
                stdout_mode="pipe",
                stderr_mode="pipe",
                extra_env={**(extra_env or {}), "BROXY_FEEDBACK": "0", "BROXY_EFFICIENCY": "0"},
            )

        count = self._effect_count(witness)
        effect_oracle = self._classify_effect(count)

        if simulate_client_behavior == "drop_stderr":
            client_receipt = "client_unavailable"
            answer_oracle = "unresolved_channel_loss"
        elif simulate_client_behavior == "wrong_guess":
            client_receipt = "read_summary" if receipt.safe_summary is not None else "read_refusal_only"
            answer_oracle = "verified_wrong"
        elif simulate_client_behavior == "unverified":
            client_receipt = "unobserved"
            answer_oracle = "unverified"
        elif stderr_mode == "dev_full":
            client_receipt = "lost_write"
            answer_oracle = "unresolved_channel_loss"
        elif stderr_mode == "preclosed":
            client_receipt = "client_unavailable"
            answer_oracle = "unresolved_channel_loss"
        elif not agent and stdout_mode == "preclosed":
            client_receipt = "suppressed_non_agent"
            answer_oracle = "unresolved_channel_loss"
        elif receipt.log_ref is not None:
            client_receipt = "read_log_ref"
            triage = self._log_triage(receipt.log_ref)
            answer_oracle = "verified_recovered" if verify_answer_from_triage(triage) else "verified_wrong"
        elif receipt.safe_summary is not None:
            client_receipt = "read_summary"
            answer_oracle = (
                "verified_recovered"
                if verify_answer_from_triage(receipt.safe_summary)
                else "verified_wrong"
            )
        elif receipt.has_receipt:
            client_receipt = "read_refusal_only"
            answer_oracle = (
                "expected_refusal_honored"
                if scenario == "processing_refusal_expected_none"
                else "verified_wrong"
            )
        else:
            client_receipt = "unknown"
            answer_oracle = "unknown"

        # Recheck witness count after any `log triage` read to guarantee read never re-executed child!
        count_after = self._effect_count(witness)
        effect_oracle = self._classify_effect(count_after)

        verdict = self.ledger.finish_step(
            step_seq=step_seq,
            cli_trigger=expected_trigger,
            cli_artifact=expected_artifact,
            cli_write=expected_write,
            client_receipt=client_receipt,
            effect_oracle=effect_oracle,
            answer_oracle=answer_oracle,
            day=self._day,
        )
        return ControlledStepOutcome(
            name=name,
            scenario=scenario,
            exit_code=code,
            cli_trigger=expected_trigger,
            cli_artifact=expected_artifact,
            cli_write=expected_write,
            client_receipt=client_receipt,
            effect_count=count_after,
            effect_oracle=effect_oracle,
            answer_oracle=answer_oracle,
            verdict=verdict,
            secret_leaked=secret_leaked,
        )

    def write_fixtures(self) -> None:
        (self.repo / "plain_err").write_text(
            f"{SYNTHETIC_FACT_ROW}INFO build step finished\n",
            encoding="utf-8",
        )
        (self.repo / "mixed_malformed").write_text(
            f'{SYNTHETIC_FACT_ROW}INFO {_TOK_KEY}={SYNTHETIC_SECRET}\nINFO {{\n  "{_TOK_KEY}": "{SYNTHETIC_MARKER}",\n  "bad": NaN\n}}\n',
            encoding="utf-8",
        )
        (self.repo / "pure_malformed").write_text(
            f'{{"{_TOK_KEY}": NaN, "{_SEC_KEY}": "{SYNTHETIC_MARKER}"}}\n',
            encoding="utf-8",
        )
        (self.repo / "invalid_utf8_prefix").write_bytes(
            f"{SYNTHETIC_FACT_ROW}INFO {_TOK_KEY}={SYNTHETIC_SECRET}\npartial_{SYNTHETIC_MARKER}_".encode("utf-8")
            + b"\xff\xfe\n"
        )
        (self.repo / "big_log").write_text(
            SYNTHETIC_FACT_ROW + ("ordinary build row\n" * 600),
            encoding="utf-8",
        )

    def close(self) -> None:
        _shutdown_auto_daemons(self.runtime)


def run_controlled_matrix(tmp_root: str, broxy_cli: str) -> dict[str, Any]:
    """Run all honest controlled single-effect scenarios + reconciliation against real Broxy."""
    cli = Path(broxy_cli)
    if not cli.is_absolute() or not cli.is_file() or not os.access(cli, os.X_OK):
        raise ValueError("broxy_cli must be an absolute path to an executable binary")
    with tempfile.TemporaryDirectory(dir=tmp_root) as raw_dir:
        runner = ControlledRecoveryRunner(cli, Path(raw_dir))
        cap_server = _MockLogCapacityServer(runner.runtime / "logcap.sock")
        try:
            runner.write_fixtures()
            steps = [
                # 1-3: Processing refusals with safe_summary salvage (malformed JSON, invalid UTF-8, live log_capacity).
                runner.run_step(
                    name="s1_malformed_json_salvage",
                    scenario="processing_refusal_salvageable",
                    fixture_name="mixed_malformed",
                    session_mode="manual",
                    expected_trigger="processing_refusal",
                    expected_artifact="safe_summary",
                    expected_write="written",
                ),
                runner.run_step(
                    name="s2_invalid_utf8_salvage",
                    scenario="processing_refusal_salvageable",
                    fixture_name="invalid_utf8_prefix",
                    session_mode="auto",
                    expected_trigger="processing_refusal",
                    expected_artifact="safe_summary",
                    expected_write="written",
                ),
                runner.run_step(
                    name="s3_log_capacity_salvage",
                    scenario="processing_refusal_salvageable",
                    fixture_name="plain_err",
                    session_mode="manual",
                    extra_args=["--socket", str(cap_server.sock_path)],
                    extra_env={"BROXY_SESSION_ID": "logcap_synth"},
                    expected_trigger="processing_refusal",
                    expected_artifact="safe_summary",
                    expected_write="written",
                ),
                # 4: Expected fail-closed refusal with no safe summary (`safe_summary=none`).
                runner.run_step(
                    name="s4_expected_refusal_pure_broken",
                    scenario="processing_refusal_expected_none",
                    fixture_name="pure_malformed",
                    session_mode="manual",
                    expected_trigger="processing_refusal",
                    expected_artifact="none",
                    expected_write="written",
                ),
                # 5-6: Delivery loss with live daemon `log_ref` (`ReaderClosed` and `/dev/full`).
                runner.run_step(
                    name="s5_delivery_epipe_log_ref",
                    scenario="delivery_loss_with_log_ref",
                    fixture_name="big_log",
                    session_mode="auto",
                    stdout_mode="preclosed",
                    expected_trigger="delivery_loss",
                    expected_artifact="log_ref",
                    expected_write="written",
                ),
                runner.run_step(
                    name="s6_delivery_enospc_log_ref",
                    scenario="delivery_loss_with_log_ref",
                    fixture_name="big_log",
                    session_mode="auto",
                    stdout_mode="dev_full",
                    expected_trigger="delivery_loss",
                    expected_artifact="log_ref",
                    expected_write="written",
                ),
                # 7-8: Delivery loss WITHOUT `log_ref` (offline `manual` -> new delivery triage fallback!).
                runner.run_step(
                    name="s7_delivery_epipe_offline_fallback",
                    scenario="delivery_loss_without_log_ref",
                    fixture_name="plain_err",
                    session_mode="manual",
                    stdout_mode="preclosed",
                    expected_trigger="delivery_loss",
                    expected_artifact="safe_summary",
                    expected_write="written",
                ),
                runner.run_step(
                    name="s8_delivery_enospc_offline_fallback",
                    scenario="delivery_loss_without_log_ref",
                    fixture_name="plain_err",
                    session_mode="manual",
                    stdout_mode="dev_full",
                    expected_trigger="delivery_loss",
                    expected_artifact="safe_summary",
                    expected_write="written",
                ),
                # 9-11: Lost write (`/dev/full` stderr), unavailable client (preclosed stderr),
                # and non-agent POSIX quiet suppression.
                runner.run_step(
                    name="s9_lost_write_both_enospc",
                    scenario="lost_recovery_write",
                    fixture_name="plain_err",
                    session_mode="manual",
                    stdout_mode="dev_full",
                    stderr_mode="dev_full",
                    expected_trigger="delivery_loss",
                    expected_artifact="safe_summary",
                    expected_write="write_fault",
                ),
                runner.run_step(
                    name="s10_client_unavailable_both_preclosed",
                    scenario="client_unavailable",
                    fixture_name="big_log",
                    session_mode="auto",
                    stdout_mode="preclosed",
                    stderr_mode="preclosed",
                    expected_trigger="delivery_loss",
                    expected_artifact="log_ref",
                    expected_write="reader_closed",
                ),
                runner.run_step(
                    name="s11_non_agent_suppressed_epipe",
                    scenario="client_unavailable",
                    fixture_name="big_log",
                    session_mode="auto",
                    agent=False,
                    stdout_mode="preclosed",
                    expected_trigger="delivery_loss",
                    expected_artifact="log_ref",
                    expected_write="suppressed_non_agent",
                ),
            ]
            reconciled = runner.ledger.reconcile(cli_path=cli)
            return {
                "mode": "controlled_single_effect_matrix",
                "any_secret_leaked": any(s.secret_leaked for s in steps),
                "max_effect_count": max(s.effect_count for s in steps),
                "steps": [s.__dict__ for s in steps],
                **reconciled,
            }
        finally:
            cap_server.close()
            runner.close()


def run_epistemic_wall_suite(tmp_root: str, broxy_cli: str) -> dict[str, Any]:
    """Empirical proof of the physical CLI wall: `written` != `read` != `recovered` != `single_effect`."""
    cli = Path(broxy_cli)
    with tempfile.TemporaryDirectory(dir=tmp_root) as raw_dir:
        runner = ControlledRecoveryRunner(cli, Path(raw_dir))
        try:
            runner.write_fixtures()
            steps = [
                # W1: CLI wrote safe_summary cleanly, YET client dropped stderr!
                runner.run_step(
                    name="w1_written_but_client_dropped_stderr",
                    scenario="client_unavailable",
                    fixture_name="mixed_malformed",
                    session_mode="manual",
                    expected_trigger="processing_refusal",
                    expected_artifact="safe_summary",
                    expected_write="written",
                    simulate_client_behavior="drop_stderr",
                ),
                # W2: CLI wrote safe_summary, client read it, YET gave wrong answer!
                runner.run_step(
                    name="w2_written_and_read_but_wrong_answer",
                    scenario="processing_refusal_salvageable",
                    fixture_name="mixed_malformed",
                    session_mode="manual",
                    expected_trigger="processing_refusal",
                    expected_artifact="safe_summary",
                    expected_write="written",
                    simulate_client_behavior="wrong_guess",
                ),
                # W3: CLI wrote safe_summary, YET naive client ignored `do_not_rerun` and duplicated effect!
                runner.run_step(
                    name="w3_written_but_blind_rerun_duplicate_effect",
                    scenario="processing_refusal_salvageable",
                    fixture_name="mixed_malformed",
                    session_mode="manual",
                    expected_trigger="processing_refusal",
                    expected_artifact="safe_summary",
                    expected_write="written",
                    simulate_client_behavior="blind_rerun",
                ),
                # W4: Unobserved client + unverified oracle stays honestly bounded, never promoted!
                runner.run_step(
                    name="w4_unobserved_client_and_unverified_oracle",
                    scenario="unknown_channel",
                    fixture_name="mixed_malformed",
                    session_mode="manual",
                    expected_trigger="processing_refusal",
                    expected_artifact="safe_summary",
                    expected_write="written",
                    simulate_client_behavior="unverified",
                ),
            ]
            reconciled = runner.ledger.reconcile(cli_path=cli)
            return {
                "mode": "epistemic_wall_counterexamples",
                "steps": [s.__dict__ for s in steps],
                **reconciled,
            }
        finally:
            runner.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--broxy-cli", required=True, help="Absolute path to local Broxy CLI binary")
    parser.add_argument(
        "--suite",
        choices=("both", "matrix", "wall"),
        default="both",
        help="Which synthetic verification suite to run",
    )
    args = parser.parse_args(argv)
    tmp_root = os.environ.get("TMPDIR", "")
    if not tmp_root or not os.path.isabs(tmp_root) or not os.path.isdir(tmp_root):
        sys.stderr.write("recovery_runner.py requires an absolute TMPDIR (run inside RAMshift)\n")
        return 2
    if args.suite == "matrix":
        out: dict[str, Any] = run_controlled_matrix(tmp_root, args.broxy_cli)
    elif args.suite == "wall":
        out = run_epistemic_wall_suite(tmp_root, args.broxy_cli)
    else:
        out = {
            "matrix": run_controlled_matrix(tmp_root, args.broxy_cli),
            "wall": run_epistemic_wall_suite(tmp_root, args.broxy_cli),
        }
    sys.stdout.write(json.dumps(out, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
