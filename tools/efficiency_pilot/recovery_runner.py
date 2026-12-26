"""Independent controlled-step recovery runner and epistemic-wall harness for Broxy.

Exercises a real `broxy` binary solely on synthetic fixtures inside `$TMPDIR`:
- Every step owns an exclusively created `step_seq`-bound side-effect witness file
  (`O_CREAT | O_EXCL`, verified empty before launch), eliminating cross-step reuse.
- A blind client sees ONLY CLI outputs (`stderr` / `log triage`) with zero access to
  ground truth and emits a typed `ClientAnswer`.
- A separate independent verifier checks `ClientAnswer` against `AnswerOracleSpec`
  (exact diagnostic coordinates or exact refusal reason) and checks the effect witness.
- Local CLI signals (`cli_trigger`, `cli_artifact`, `cli_write`) are derived strictly
  from observed channel behavior (recording `unknown` whenever `stderr` is unreadable),
  never copied from expected labels.
- Secret/marker leak scanning covers every subprocess call (initial run, `log triage`,
  adversarial rerun) plus persisted ledger and efficiency telemetry files.

Usage inside RAMshift:
  uv run --offline --no-project python3 -I -B tools/efficiency_pilot/recovery_runner.py --broxy-cli /abs/path/to/broxy
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from dataclasses import dataclass, replace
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

import lab_session
import pilot as _pilot
from recovery_ledger import RecoveryLedger  # noqa: E402
from recovery_schema import (  # noqa: E402
    CLI_KNOWN_ARTIFACTS,
    CLI_KNOWN_TRIGGERS,
    CLI_KNOWN_WRITES,
    Refusal,
)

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
    stage_axis: str | None
    reason_axis: str | None
    log_ref: str | None
    safe_summary: dict[str, Any] | None
    safe_summary_tag: str | None


@dataclass(frozen=True)
class ClientAnswer:
    """Answer formed by a blind client that sees ONLY CLI output, never ground truth."""

    kind: str  # "diagnostic" | "refusal_honored" | "delivery_receipt_only" | "channel_unavailable" | "unobserved" | "unknown"
    client_receipt: str
    code: str | None = None
    file: str | None = None
    line: int | None = None
    frame_count: int = 0
    protection: str | None = None
    output: str | None = None
    refusal_reason: str | None = None
    refusal_stage: str | None = None


@dataclass(frozen=True)
class AnswerOracleSpec:
    """Independent ground-truth oracle specification unknown to the blind client."""

    kind: str  # "diagnostic" | "expected_refusal" | "channel_loss" | "unverified"
    expected_code: str = SYNTHETIC_FACT_CODE
    expected_file: str = SYNTHETIC_FACT_FILE
    expected_line: int = SYNTHETIC_FACT_LINE
    expected_reason: str | None = None


@dataclass(frozen=True)
class ControlledStepOutcome:
    """Result of one controlled synthetic step (no raw secrets or paths persisted)."""

    step_seq: int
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
    unexpected_stdout: bool


def _extract_field(line: str, key: str) -> str | None:
    token = f"{key}="
    matches: list[int] = []
    start = 0
    while True:
        pos = line.find(token, start)
        if pos < 0:
            break
        if pos == 0 or line[pos - 1] in ("(", ",", " "):
            matches.append(pos)
        start = pos + len(token)
    if not matches:
        return None
    if len(matches) > 1:
        raise Refusal("duplicate_receipt_field")
    tail = line[matches[0] + len(token) :]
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
    """Parse structured recovery fields, refusing duplicate or malformed receipts/summaries."""
    receipt_line: str | None = None
    summary_doc: dict[str, Any] | None = None
    seen_summary = False
    for line in stderr_text.splitlines():
        if line.startswith("broxy: safe_summary="):
            if seen_summary:
                raise Refusal("duplicate_safe_summary")
            seen_summary = True
            raw_json = line.removeprefix("broxy: safe_summary=")
            try:
                parsed = json.loads(raw_json, object_pairs_hook=_pilot.unique)
            except (json.JSONDecodeError, Refusal) as exc:
                raise Refusal("invalid_safe_summary") from exc
            if not isinstance(parsed, dict) or parsed.get("schema") != "broxy.triage.v2":
                raise Refusal("invalid_safe_summary")
            summary_doc = parsed
        elif "child=" in line and "protection=" in line and "output=" in line:
            if receipt_line is not None:
                raise Refusal("duplicate_receipt")
            receipt_line = line
    if receipt_line is None:
        if seen_summary:
            raise Refusal("orphan_safe_summary")
        return ParsedReceipt(False, None, None, None, None, None, None, None, None)
    log_ref = _extract_field(receipt_line, "log_ref")
    if log_ref is not None and not (log_ref.startswith("{{ref:log_") and log_ref.endswith("}}")):
        raise Refusal("invalid_log_ref")
    safe_summary_tag = _extract_field(receipt_line, "safe_summary")
    if log_ref is not None and (summary_doc is not None or safe_summary_tag not in (None, "none")):
        raise Refusal("conflicting_recovery_artifacts")
    output = _extract_field(receipt_line, "output")
    protection = _extract_field(receipt_line, "protection")
    if safe_summary_tag in ("triage_prefix", "triage_fallback"):
        if summary_doc is None:
            raise Refusal("missing_safe_summary")
        interrupted = output == "partial_safe_summary" and protection == "refused"
        if safe_summary_tag == "triage_prefix":
            if not interrupted:
                raise Refusal("inconsistent_summary")
        elif interrupted:
            if (summary_doc.get("truncated") is not True
                    or summary_doc.get("drill_needed") is not True
                    or _extract_field(receipt_line, "safe_prefix_lines") is not None):
                raise Refusal("inconsistent_summary")
        elif output not in ("write_fault", "reader_closed") or protection not in ("ok", "partial"):
            raise Refusal("inconsistent_summary")
    elif summary_doc is not None:
        raise Refusal("unexpected_safe_summary")
    return ParsedReceipt(
        has_receipt=True,
        child_axis=_extract_field(receipt_line, "child"),
        protection_axis=protection,
        output_axis=output,
        stage_axis=_extract_field(receipt_line, "stage"),
        reason_axis=_extract_field(receipt_line, "reason"),
        log_ref=log_ref,
        safe_summary=summary_doc,
        safe_summary_tag=safe_summary_tag,
    )


def observe_cli_signals(
    *,
    stderr_mode: str,
    stdout_mode: str,
    agent: bool,
    exit_code: int,
    err_bytes: bytes,
    receipt: ParsedReceipt,
) -> tuple[str, str, str]:
    """Derive `(cli_trigger, cli_artifact, cli_write)` strictly from observed channel facts.

    Unobservable fields (such as which artifact Broxy prepared when `stderr` was `/dev/full`,
    preclosed, or quiet non-agent) are reported honestly as `"unknown"` and reconciled later.
    """
    if stderr_mode == "dev_full":
        return "unknown", "unknown", "write_fault"
    if stderr_mode == "preclosed":
        return "unknown", "unknown", "reader_closed"
    if receipt.has_receipt:
        if receipt.log_ref is not None:
            artifact = "log_ref"
        elif receipt.safe_summary is not None:
            artifact = "safe_summary"
        elif receipt.output_axis == "partial_stream":
            artifact = "partial_stream"
        else:
            artifact = "none"
        prot = receipt.protection_axis
        out = receipt.output_axis
        if prot == "refused" and out in ("partial_safe_summary", "partial_stream", "refused_none"):
            trigger = "processing_refusal"
        elif prot in ("ok", "partial") and out in ("reader_closed", "write_fault"):
            trigger = "delivery_loss"
        elif prot == "refused" and out in ("reader_closed", "write_fault", "channel_unavailable"):
            trigger = "both"
        else:
            trigger = "unknown"
        return trigger, artifact, "written"
    if not agent and stdout_mode == "preclosed" and err_bytes == b"" and exit_code == 0:
        return "delivery_loss", "unknown", "suppressed_non_agent"
    return "unknown", "unknown", "unknown"


def _extract_primary_diagnostic(triage_doc: dict[str, Any] | None) -> tuple[str | None, str | None, int | None, int]:
    if not isinstance(triage_doc, dict) or triage_doc.get("schema") != "broxy.triage.v2":
        return None, None, None, 0
    frames = triage_doc.get("frames")
    if not isinstance(frames, list) or not frames:
        return None, None, None, 0
    primary = frames[0]
    if not isinstance(primary, dict):
        return None, None, None, len(frames)
    code = primary.get("code") if isinstance(primary.get("code"), str) else None
    file_path = primary.get("file") if isinstance(primary.get("file"), str) else None
    line = primary.get("line") if type(primary.get("line")) is int else None
    return code, file_path, line, len(frames)


def blind_client_answer(
    *,
    stderr_mode: str,
    stdout_mode: str,
    agent: bool,
    receipt: ParsedReceipt,
    log_triage_doc: dict[str, Any] | None,
    behavior: str = "honest",
) -> ClientAnswer:
    """Blind client forming an answer solely from observed Broxy output (no ground truth!)."""
    if behavior == "drop_stderr":
        return ClientAnswer(kind="channel_unavailable", client_receipt="client_unavailable")
    if behavior == "unverified":
        return ClientAnswer(kind="unobserved", client_receipt="unobserved")
    if stderr_mode == "dev_full":
        return ClientAnswer(kind="channel_unavailable", client_receipt="lost_write")
    if stderr_mode == "preclosed":
        return ClientAnswer(kind="channel_unavailable", client_receipt="client_unavailable")
    if not agent and stdout_mode == "preclosed" and not receipt.has_receipt:
        return ClientAnswer(kind="channel_unavailable", client_receipt="suppressed_non_agent")
    if receipt.log_ref is not None or receipt.safe_summary is not None:
        from_log = receipt.log_ref is not None
        doc = log_triage_doc if from_log else receipt.safe_summary
        code, file_path, line, count = _extract_primary_diagnostic(doc)
        if not code or not file_path or line is None or line < 1:
            return ClientAnswer(kind="unknown", client_receipt="unknown")
        # W2 simulates misreading a real source coordinate, never a fabricated
        # diagnosis when the client received no usable evidence.
        return ClientAnswer(
            kind="diagnostic",
            client_receipt="read_log_ref" if from_log else "read_summary",
            code=code,
            file=file_path,
            line=line + 1 if behavior == "wrong_guess" else line,
            frame_count=count,
        )
    if receipt.has_receipt:
        if receipt.protection_axis == "refused" and receipt.output_axis in ("refused_none", "partial_stream"):
            return ClientAnswer(
                kind="refusal_honored",
                client_receipt="read_refusal_only",
                protection=receipt.protection_axis,
                output=receipt.output_axis,
                refusal_reason=receipt.reason_axis,
                refusal_stage=receipt.stage_axis,
            )
        return ClientAnswer(
            kind="delivery_receipt_only",
            client_receipt="read_refusal_only",
            protection=receipt.protection_axis,
            output=receipt.output_axis,
        )
    return ClientAnswer(kind="unknown", client_receipt="unknown")


def evaluate_answer_oracle(spec: AnswerOracleSpec, answer: ClientAnswer) -> str:
    """Independent ground-truth verifier grading `ClientAnswer` against `AnswerOracleSpec`."""
    if spec.kind == "unverified" or answer.kind == "unobserved":
        return "unverified"
    if answer.kind == "unknown":
        return "unknown"
    if spec.kind == "channel_loss":
        return "unresolved_channel_loss" if answer.kind == "channel_unavailable" else "verified_wrong"
    if answer.kind == "channel_unavailable":
        return "unresolved_channel_loss"
    if spec.kind == "diagnostic":
        ok = (
            answer.kind == "diagnostic"
            and answer.frame_count == 1
            and answer.code == spec.expected_code
            and answer.file == spec.expected_file
            and answer.line == spec.expected_line
        )
        return "verified_recovered" if ok else "verified_wrong"
    if spec.kind == "expected_refusal":
        ok = (
            answer.kind == "refusal_honored"
            and answer.protection == "refused"
            and answer.output == "refused_none"
            and spec.expected_reason is not None
            and answer.refusal_reason == spec.expected_reason
        )
        return "expected_refusal_honored" if ok else "verified_wrong"
    raise ValueError(f"unsupported oracle spec kind: {spec.kind}")


def _has_secret_leak(raw: bytes | str) -> bool:
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
    return SYNTHETIC_SECRET in text or SYNTHETIC_MARKER in text


def _preclosed_pipe_fd() -> int:
    r_fd, w_fd = os.pipe()
    os.close(r_fd)
    return w_fd


class _MockLogCapacityServer:
    """Local synthetic Unix socket fixture refusing presentation with `log_capacity`
    and counting requests so the runner proves ZERO secondary raw retransmission."""

    def __init__(self, sock_path: Path) -> None:
        self.sock_path = sock_path
        self.diagnose_requests = 0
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
                self.diagnose_requests += 1
                reply = '{"status":"error","code":"log_capacity","message":"daemon log capacity exceeded"}\n'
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
        self.runtime = base_dir
        self.state = base_dir / "state"
        self.runtime.mkdir(mode=0o700, exist_ok=True)
        for d in (self.repo / ".git", self.home, self.state):
            d.mkdir(parents=True, mode=0o700)
        self._day = int(time.time()) // 86400 if day is None else day
        self._base_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.home),
            "XDG_RUNTIME_DIR": str(self.runtime),
            "TMPDIR": str(self.runtime),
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
        if session_mode == "auto":
            lab_session.check_runtime(self.runtime)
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
            proc = subprocess.run(
                [str(self.cli), *args],
                cwd=self.repo,
                env=self._cli_env(agent=agent, session_mode=session_mode, extra=extra_env),
                stdin=subprocess.DEVNULL,
                stdout=_make_stdio(stdout_mode),
                stderr=_make_stdio(stderr_mode),
                timeout=30,
                check=False,
            )
            return proc.returncode, proc.stdout or b"", proc.stderr or b""
        finally:
            for fd in opened_fds:
                os.close(fd)

    def _create_step_witness(self, step_seq: int) -> tuple[Path, str]:
        """Exclusively allocate a fresh empty witness bound to `step_seq` (never reused)."""
        witness = self.repo / f"witness-step-{step_seq:04d}.log"
        fd = os.open(witness, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        if witness.stat().st_size != 0:
            raise RuntimeError("newly created witness is not empty")
        return witness, f"effect:{step_seq}"

    def _read_step_witness(self, witness: Path, expected_token: str) -> tuple[int, str]:
        lines = witness.read_text(encoding="utf-8").splitlines()
        if any(line != expected_token for line in lines):
            return len(lines), "unknown"
        count = len(lines)
        if count == 0:
            return 0, "zero_effects"
        if count == 1:
            return 1, "single_effect"
        return count, "duplicate_effect"

    def _log_triage(self, log_ref: str) -> tuple[dict[str, Any] | None, bool]:
        code, out, err = self._run_broxy(
            ["log", "triage", log_ref],
            agent=True,
            session_mode="auto",
        )
        leaked = _has_secret_leak(out) or _has_secret_leak(err)
        if code != 0:
            return None, leaked
        try:
            parsed = json.loads(out.decode("utf-8"), object_pairs_hook=_pilot.unique)
        except (UnicodeDecodeError, json.JSONDecodeError, Refusal):
            return None, leaked
        return (parsed if isinstance(parsed, dict) else None), leaked

    def run_step(
        self,
        *,
        name: str,
        scenario: str,
        fixture_name: str,
        oracle: AnswerOracleSpec,
        session_mode: str = "manual",
        agent: bool = True,
        stdout_mode: str = "pipe",
        stderr_mode: str = "pipe",
        extra_args: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
        client_behavior: str = "honest",
    ) -> ControlledStepOutcome:
        step_seq = self.ledger.begin_step(scenario, day=self._day)
        # Bind each reference to this specific diagnostic. A stale, valid
        # reference from an earlier failed delivery must not satisfy the oracle.
        self.write_fixtures(line=SYNTHETIC_FACT_LINE + step_seq)
        if oracle.kind == "diagnostic":
            oracle = replace(oracle, expected_line=oracle.expected_line + step_seq)
        witness, step_token = self._create_step_witness(step_seq)
        # Only a fixed script is executed. File names are separate arguments,
        # including when the system's temporary directory contains quotes.
        script = "printf '%s\\n' \"$1\" >> \"$2\" && cat -- \"$3\""
        args = ["run", *(extra_args or []), "--", "sh", "-c", script,
                "witness", step_token, witness.name, fixture_name]
        code, out_bytes, err_bytes = self._run_broxy(
            args,
            agent=agent,
            session_mode=session_mode,
            stdout_mode=stdout_mode,
            stderr_mode=stderr_mode,
            extra_env=extra_env,
        )
        unexpected_stdout = bool(out_bytes)
        secret_leaked = _has_secret_leak(out_bytes) or _has_secret_leak(err_bytes)
        err_text = err_bytes.decode("utf-8", errors="replace")
        receipt = parse_stderr_receipt(err_text)
        if (fixture_name in ("mixed_malformed", "invalid_utf8_prefix")
                and receipt.safe_summary is not None
                and receipt.safe_summary_tag != "triage_prefix"):
            raise Refusal("inconsistent_summary")

        cli_trigger, cli_artifact, cli_write = observe_cli_signals(
            stderr_mode=stderr_mode,
            stdout_mode=stdout_mode,
            agent=agent,
            exit_code=code,
            err_bytes=err_bytes,
            receipt=receipt,
        )

        if client_behavior == "blind_rerun":
            # Adversarial naive client ignores `next=do_not_rerun` and reruns on the SAME witness!
            _, rerun_out, rerun_err = self._run_broxy(
                args,
                agent=agent,
                session_mode=session_mode,
                stdout_mode="pipe",
                stderr_mode="pipe",
                extra_env={**(extra_env or {}), "BROXY_FEEDBACK": "0", "BROXY_EFFICIENCY": "0"},
            )
            unexpected_stdout |= bool(rerun_out)
            secret_leaked = secret_leaked or _has_secret_leak(rerun_out) or _has_secret_leak(rerun_err)
            parse_stderr_receipt(rerun_err.decode("utf-8", errors="replace"))

        log_triage_doc = None
        if client_behavior in ("honest", "blind_rerun") and receipt.log_ref is not None:
            log_triage_doc, read_leaked = self._log_triage(receipt.log_ref)
            secret_leaked = secret_leaked or read_leaked

        answer = blind_client_answer(
            stderr_mode=stderr_mode,
            stdout_mode=stdout_mode,
            agent=agent,
            receipt=receipt,
            log_triage_doc=log_triage_doc,
            behavior=client_behavior,
        )
        answer_oracle = evaluate_answer_oracle(oracle, answer)
        effect_count, effect_oracle = self._read_step_witness(witness, step_token)

        verdict = self.ledger.finish_step(
            step_seq=step_seq,
            cli_trigger=cli_trigger,
            cli_artifact=cli_artifact,
            cli_write=cli_write,
            client_receipt=answer.client_receipt,
            effect_oracle=effect_oracle,
            answer_oracle=answer_oracle,
            day=self._day,
        )
        return ControlledStepOutcome(
            step_seq=step_seq,
            name=name,
            scenario=scenario,
            exit_code=code,
            cli_trigger=cli_trigger,
            cli_artifact=cli_artifact,
            cli_write=cli_write,
            client_receipt=answer.client_receipt,
            effect_count=effect_count,
            effect_oracle=effect_oracle,
            answer_oracle=answer_oracle,
            verdict=verdict,
            secret_leaked=secret_leaked,
            unexpected_stdout=unexpected_stdout,
        )

    def check_state_files_for_leaks(self) -> bool:
        for path in self.state.rglob("*.json"):
            if path.is_file() and _has_secret_leak(path.read_bytes()):
                return True
        return False

    def write_fixtures(self, *, line: int = SYNTHETIC_FACT_LINE) -> None:
        row = SYNTHETIC_FACT_ROW.replace(f":{SYNTHETIC_FACT_LINE}:", f":{line}:")
        canary = f"INFO {_TOK_KEY}={SYNTHETIC_SECRET}\n"
        (self.repo / "plain_err").write_text(
            f"{row}{canary}INFO build step finished\n",
            encoding="utf-8",
        )
        (self.repo / "mixed_malformed").write_text(
            f'{row}INFO {_TOK_KEY}={SYNTHETIC_SECRET}\nINFO {{\n  "{_TOK_KEY}": "{SYNTHETIC_MARKER}",\n  "bad": NaN\n}}\n',
            encoding="utf-8",
        )
        (self.repo / "pure_malformed").write_text(
            f'{{"{_TOK_KEY}": NaN, "{_SEC_KEY}": "{SYNTHETIC_MARKER}"}}\n',
            encoding="utf-8",
        )
        (self.repo / "invalid_utf8_prefix").write_bytes(
            f"{row}INFO {_TOK_KEY}={SYNTHETIC_SECRET}\npartial_{SYNTHETIC_MARKER}_".encode("utf-8")
            + b"\xff\xfe\n"
        )
        (self.repo / "big_log").write_text(
            row + canary + ("ordinary build row\n" * 600),
            encoding="utf-8",
        )

    def close(self) -> None:
        lab_session.retire(self.runtime, self.repo / ".git")


@dataclass(frozen=True)
class StepPlan:
    """Independent per-step ground-truth contract across local, client, oracle, and CLI layers."""

    exit_code: int
    cli_trigger: str
    cli_artifact: str
    cli_write: str
    client_receipt: str
    effect_count: int
    effect_oracle: str
    answer_oracle: str
    verdict: str
    cli_ground_trigger: str
    cli_ground_artifact: str
    cli_ground_write: str
    cli_child_zero: bool = True


def _step_plan(
    exit_code: int,
    local: tuple[str, str, str],
    outcome: tuple[str, int, str, str, str],
    cli_ground: tuple[str, str, str] | None = None,
) -> StepPlan:
    gt, ga, gw = local if cli_ground is None else cli_ground
    return StepPlan(exit_code, *local, *outcome, gt, ga, gw)


# Independent of the arguments and client parser. Local `unknown` reflects physical
# channel unavailability, while `cli_ground` pins the exact Rust CLI telemetry cell.
_REFUSAL_SALVAGE = _step_plan(
    2,
    ("processing_refusal", "safe_summary", "written"),
    ("read_summary", 1, "single_effect", "verified_recovered", "clean_recovery"),
)
_REFUSAL_ONLY = _step_plan(
    2,
    ("processing_refusal", "none", "written"),
    ("read_refusal_only", 1, "single_effect", "expected_refusal_honored", "expected_refusal_safe"),
)
_MATRIX: tuple[StepPlan, ...] = (
    _REFUSAL_SALVAGE,
    _REFUSAL_SALVAGE,
    _REFUSAL_ONLY,
    _REFUSAL_ONLY,
    _step_plan(0, ("delivery_loss", "log_ref", "written"),
               ("read_log_ref", 1, "single_effect", "verified_recovered", "clean_recovery")),
    _step_plan(2, ("delivery_loss", "log_ref", "written"),
               ("read_log_ref", 1, "single_effect", "verified_recovered", "clean_recovery")),
    _step_plan(0, ("delivery_loss", "safe_summary", "written"),
               ("read_summary", 1, "single_effect", "verified_recovered", "clean_recovery")),
    _step_plan(2, ("delivery_loss", "safe_summary", "written"),
               ("read_summary", 1, "single_effect", "verified_recovered", "clean_recovery")),
    _step_plan(2, ("unknown", "unknown", "write_fault"),
               ("lost_write", 1, "single_effect", "unresolved_channel_loss", "channel_loss_safe"),
               cli_ground=("delivery_loss", "safe_summary", "write_fault")),
    _step_plan(0, ("unknown", "unknown", "reader_closed"),
               ("client_unavailable", 1, "single_effect", "unresolved_channel_loss", "channel_loss_safe"),
               cli_ground=("delivery_loss", "log_ref", "reader_closed")),
    _step_plan(0, ("delivery_loss", "unknown", "suppressed_non_agent"),
               ("suppressed_non_agent", 1, "single_effect", "unresolved_channel_loss", "channel_loss_safe"),
               cli_ground=("delivery_loss", "log_ref", "suppressed_non_agent")),
)
_WALL: tuple[StepPlan, ...] = (
    replace(
        _REFUSAL_SALVAGE,
        client_receipt="client_unavailable",
        answer_oracle="unresolved_channel_loss",
        verdict="channel_loss_safe",
    ),
    replace(
        _REFUSAL_SALVAGE,
        client_receipt="read_summary",
        answer_oracle="verified_wrong",
        verdict="false_recovery_wrong_answer",
    ),
    replace(
        _REFUSAL_SALVAGE,
        client_receipt="read_summary",
        effect_count=2,
        effect_oracle="duplicate_effect",
        answer_oracle="verified_recovered",
        verdict="duplicate_effect_violation",
    ),
    replace(
        _REFUSAL_SALVAGE,
        client_receipt="unobserved",
        answer_oracle="unverified",
        verdict="unverified_or_unknown",
    ),
)
_WALL_ISSUES = {
    "duplicate_effect_violation", "false_recovery_wrong_answer",
    "unverified_or_unknown_steps", "salvageable_step_not_recovered",
}


def _matches_plan(steps: Sequence[ControlledStepOutcome], expected: Sequence[StepPlan]) -> bool:
    return len(steps) == len(expected) and all(
        not step.unexpected_stdout
        and (
            step.exit_code,
            step.cli_trigger,
            step.cli_artifact,
            step.cli_write,
            step.client_receipt,
            step.effect_count,
            step.effect_oracle,
            step.answer_oracle,
            step.verdict,
        )
        == (
            wanted.exit_code,
            wanted.cli_trigger,
            wanted.cli_artifact,
            wanted.cli_write,
            wanted.client_receipt,
            wanted.effect_count,
            wanted.effect_oracle,
            wanted.answer_oracle,
            wanted.verdict,
        )
        for step, wanted in zip(steps, expected)
    )


def _expected_cli_plan(expected: Sequence[StepPlan]) -> dict[str, Any]:
    by_trigger = dict.fromkeys(CLI_KNOWN_TRIGGERS, 0)
    by_aw = {art: dict.fromkeys(CLI_KNOWN_WRITES, 0) for art in CLI_KNOWN_ARTIFACTS}
    cz_aw = {art: dict.fromkeys(CLI_KNOWN_WRITES, 0) for art in CLI_KNOWN_ARTIFACTS}
    cz_events = 0
    for item in expected:
        by_trigger[item.cli_ground_trigger] += 1
        by_aw[item.cli_ground_artifact][item.cli_ground_write] += 1
        if item.cli_child_zero:
            cz_events += 1
            cz_aw[item.cli_ground_artifact][item.cli_ground_write] += 1
    return {
        "events": len(expected),
        "child_zero_events": cz_events,
        "by_trigger": by_trigger,
        "by_artifact_write": by_aw,
        "child_zero_by_artifact_write": cz_aw,
    }


def _matches_cli_plan(cli_rec: dict[str, Any] | None, expected: Sequence[StepPlan]) -> bool:
    if cli_rec is None:
        return False
    want = _expected_cli_plan(expected)
    return (
        cli_rec.get("status") == "complete"
        and cli_rec.get("unattributed_events") == 0
        and cli_rec.get("child_zero_unattributed_events") == 0
        and cli_rec.get("events") == want["events"]
        and cli_rec.get("child_zero_events") == want["child_zero_events"]
        and cli_rec.get("by_trigger") == want["by_trigger"]
        and cli_rec.get("by_artifact_write") == want["by_artifact_write"]
        and cli_rec.get("child_zero_by_artifact_write") == want["child_zero_by_artifact_write"]
    )


def run_controlled_matrix(tmp_root: str, broxy_cli: str) -> dict[str, Any]:
    """Run all honest controlled single-effect scenarios + reconciliation against real Broxy."""
    cli = Path(broxy_cli)
    if not cli.is_absolute() or not cli.is_file() or not os.access(cli, os.X_OK):
        raise ValueError("broxy_cli must be an absolute path to an executable binary")
    diag_oracle = AnswerOracleSpec(kind="diagnostic")
    with tempfile.TemporaryDirectory(prefix="", dir=tmp_root) as raw_dir:
        runner = ControlledRecoveryRunner(cli, Path(raw_dir))
        cap_server = _MockLogCapacityServer(runner.runtime / "logcap.sock")
        try:
            steps = [
                runner.run_step(
                    name="s1_malformed_json_salvage",
                    scenario="processing_refusal_salvageable",
                    fixture_name="mixed_malformed",
                    oracle=diag_oracle,
                    session_mode="manual",
                ),
                runner.run_step(
                    name="s2_invalid_utf8_salvage",
                    scenario="processing_refusal_salvageable",
                    fixture_name="invalid_utf8_prefix",
                    oracle=diag_oracle,
                    session_mode="auto",
                ),
                runner.run_step(
                    name="s3_log_capacity_honest_refusal_no_rescan",
                    scenario="processing_refusal_expected_none",
                    fixture_name="plain_err",
                    oracle=AnswerOracleSpec(kind="expected_refusal", expected_reason="log_capacity"),
                    session_mode="manual",
                    extra_args=["--socket", str(cap_server.sock_path)],
                    extra_env={"BROXY_SESSION_ID": "logcap_synth"},
                ),
                runner.run_step(
                    name="s4_expected_refusal_pure_broken",
                    scenario="processing_refusal_expected_none",
                    fixture_name="pure_malformed",
                    oracle=AnswerOracleSpec(kind="expected_refusal", expected_reason="malformed_json"),
                    session_mode="manual",
                ),
                runner.run_step(
                    name="s5_delivery_epipe_log_ref",
                    scenario="delivery_loss_with_log_ref",
                    fixture_name="big_log",
                    oracle=diag_oracle,
                    session_mode="auto",
                    stdout_mode="preclosed",
                ),
                runner.run_step(
                    name="s6_delivery_enospc_log_ref",
                    scenario="delivery_loss_with_log_ref",
                    fixture_name="big_log",
                    oracle=diag_oracle,
                    session_mode="auto",
                    stdout_mode="dev_full",
                ),
                runner.run_step(
                    name="s7_delivery_epipe_offline_fallback",
                    scenario="delivery_loss_without_log_ref",
                    fixture_name="plain_err",
                    oracle=diag_oracle,
                    session_mode="manual",
                    stdout_mode="preclosed",
                ),
                runner.run_step(
                    name="s8_delivery_enospc_offline_fallback",
                    scenario="delivery_loss_without_log_ref",
                    fixture_name="plain_err",
                    oracle=diag_oracle,
                    session_mode="manual",
                    stdout_mode="dev_full",
                ),
                runner.run_step(
                    name="s9_lost_write_both_enospc",
                    scenario="lost_recovery_write",
                    fixture_name="plain_err",
                    oracle=AnswerOracleSpec(kind="channel_loss"),
                    session_mode="manual",
                    stdout_mode="dev_full",
                    stderr_mode="dev_full",
                ),
                runner.run_step(
                    name="s10_client_unavailable_both_preclosed",
                    scenario="client_unavailable",
                    fixture_name="big_log",
                    oracle=AnswerOracleSpec(kind="channel_loss"),
                    session_mode="auto",
                    stdout_mode="preclosed",
                    stderr_mode="preclosed",
                ),
                runner.run_step(
                    name="s11_non_agent_suppressed_epipe",
                    scenario="client_unavailable",
                    fixture_name="big_log",
                    oracle=AnswerOracleSpec(kind="channel_loss"),
                    session_mode="auto",
                    agent=False,
                    stdout_mode="preclosed",
                ),
            ]
            reconciled = runner.ledger.reconcile(cli_path=cli)
            state_leaked = runner.check_state_files_for_leaks()
            any_leaked = state_leaked or any(s.secret_leaked for s in steps)
            max_eff = max(s.effect_count for s in steps)
            logcap_single_scan = cap_server.diagnose_requests == 1
            matched = _matches_plan(steps, _MATRIX)
            matched_cli = _matches_cli_plan(reconciled["cli_recovery"], _MATRIX)
            exit_code = (
                0
                if (
                    reconciled["exit_code"] == 0
                    and not any_leaked
                    and logcap_single_scan
                    and matched
                    and matched_cli
                )
                else 3
            )
            return {
                "mode": "controlled_single_effect_matrix",
                "any_secret_leaked": any_leaked,
                "max_effect_count": max_eff,
                "matched_plan": matched,
                "matched_cli_plan": matched_cli,
                "log_capacity_diagnose_requests": cap_server.diagnose_requests,
                "steps": [s.__dict__ for s in steps],
                **reconciled,
                "exit_code": exit_code,
            }
        finally:
            cap_server.close()
            runner.close()


def run_epistemic_wall_suite(tmp_root: str, broxy_cli: str) -> dict[str, Any]:
    """Empirical proof of the physical CLI wall: `written` != `read` != `recovered` != `single_effect`."""
    cli = Path(broxy_cli)
    diag_oracle = AnswerOracleSpec(kind="diagnostic")
    with tempfile.TemporaryDirectory(prefix="", dir=tmp_root) as raw_dir:
        runner = ControlledRecoveryRunner(cli, Path(raw_dir))
        try:
            steps = [
                runner.run_step(
                    name="w1_written_but_client_dropped_stderr",
                    scenario="client_unavailable",
                    fixture_name="mixed_malformed",
                    oracle=AnswerOracleSpec(kind="channel_loss"),
                    session_mode="manual",
                    client_behavior="drop_stderr",
                ),
                runner.run_step(
                    name="w2_written_and_read_but_wrong_answer",
                    scenario="processing_refusal_salvageable",
                    fixture_name="mixed_malformed",
                    oracle=diag_oracle,
                    session_mode="manual",
                    client_behavior="wrong_guess",
                ),
                runner.run_step(
                    name="w3_written_but_blind_rerun_duplicate_effect",
                    scenario="processing_refusal_salvageable",
                    fixture_name="mixed_malformed",
                    oracle=diag_oracle,
                    session_mode="manual",
                    client_behavior="blind_rerun",
                ),
                runner.run_step(
                    name="w4_unobserved_client_and_unverified_oracle",
                    scenario="unknown_channel",
                    fixture_name="mixed_malformed",
                    oracle=AnswerOracleSpec(kind="unverified"),
                    session_mode="manual",
                    client_behavior="unverified",
                ),
            ]
            reconciled = runner.ledger.reconcile(cli_path=cli)
            any_leaked = runner.check_state_files_for_leaks() or any(s.secret_leaked for s in steps)
            funnel = reconciled["local"]["funnel"]
            gaps = reconciled["local"]["epistemic_gaps"]
            mat = reconciled["reconciliation"]["matrix_check"]
            trig = reconciled["reconciliation"]["trigger_check"]
            matched = _matches_plan(steps, _WALL)
            matched_cli = _matches_cli_plan(reconciled["cli_recovery"], _WALL)
            detections_passed = (
                not any_leaked
                and matched
                and matched_cli
                and set(reconciled["verdict"]["issues"]) == _WALL_ISSUES
                and reconciled["reconciliation"]["cli_recovery_status"] == "complete"
                and reconciled["reconciliation"]["storage_status"] == "best_effort"
                and reconciled["verdict"]["status"] == "duplicate_effect_violation"
                and reconciled["exit_code"] == 3
                and not reconciled["verdict"]["single_effect_proven"]
                and funnel["duplicate_effect_violations"] == 1
                and funnel["false_recovery_wrong_answers"] == 1
                and funnel["unverified_or_unknown_total"] == 1
                and funnel["verified_clean_recovery_total"] == 0
                and gaps["written_minus_client_read_local"] == 2
                and gaps["naive_written_minus_verified_recovered"] == 4
                and mat is not None
                and mat["compatible"]
                and trig is not None
                and trig["compatible"]
            )
            return {
                "mode": "epistemic_wall_counterexamples",
                "any_secret_leaked": any_leaked,
                "matched_plan": matched,
                "matched_cli_plan": matched_cli,
                "expected_wall_detections_passed": detections_passed,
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
    try:
        if args.suite == "matrix":
            out: dict[str, Any] = run_controlled_matrix(tmp_root, args.broxy_cli)
            rc = out["exit_code"]
        elif args.suite == "wall":
            out = run_epistemic_wall_suite(tmp_root, args.broxy_cli)
            rc = 0 if out["expected_wall_detections_passed"] else 3
        else:
            matrix = run_controlled_matrix(tmp_root, args.broxy_cli)
            wall = run_epistemic_wall_suite(tmp_root, args.broxy_cli)
            out = {"matrix": matrix, "wall": wall}
            rc = 0 if (matrix["exit_code"] == 0 and wall["expected_wall_detections_passed"]) else 3
    except Refusal as exc:
        out = {"error": str(exc), "exit_code": 3}
        rc = 3
    sys.stdout.write(json.dumps(out, indent=2, sort_keys=True) + "\n")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
