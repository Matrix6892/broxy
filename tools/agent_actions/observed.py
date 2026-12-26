"""Collect bounded CLI replies only with an observed, in-time child status."""

from __future__ import annotations

import os
import selectors
import signal
import subprocess
import time
from typing import Any, Callable, Mapping


def kill_process_group(proc: subprocess.Popen[Any]) -> None:
    if proc.returncode is not None:
        return
    try:
        # A signal may have interrupted waitpid after it reaped this child.
        # Never target a group whose leader is no longer ours.
        if hasattr(os, "waitid") and hasattr(os, "WNOWAIT"):
            os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        elif proc.poll() is not None:
            return
        os.killpg(proc.pid, signal.SIGKILL)
    except (ChildProcessError, ProcessLookupError):
        pass


def _read_reply(
    proc: subprocess.Popen[bytes], remaining: Callable[[], float], limit: int,
) -> tuple[bytes, bytes]:
    # Retain one byte beyond the bound so a truncated prefix cannot pass.
    stdout, stderr = bytearray(), bytearray()
    with selectors.DefaultSelector() as pipes:
        for stream, data in ((proc.stdout, stdout), (proc.stderr, stderr)):
            if stream is None:
                raise OSError("missing receipt pipe")
            pipes.register(stream, selectors.EVENT_READ, data)
        while pipes.get_map():
            for key, _ in pipes.select(remaining()):
                chunk = os.read(key.fd, 8192)
                if not chunk:
                    pipes.unregister(key.fd)
                else:
                    key.data.extend(chunk[:limit + 1 - len(key.data)])
    return bytes(stdout), bytes(stderr)


def run_observed(
    argv: list[str], *, env: Mapping[str, str], timeout: float,
    cwd: str | None, started: Callable[[], None] | None = None, limit: int = 256,
) -> subprocess.CompletedProcess[bytes]:
    """Observe both streams and waitpid under a single deadline, without retry."""
    deadline = time.monotonic() + timeout

    def remaining() -> float:
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise subprocess.TimeoutExpired(argv, timeout)
        return seconds

    proc = None
    try:
        proc = subprocess.Popen(
            argv, cwd=cwd, env=env, start_new_session=True,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if started is not None:
            started()
        stdout, stderr = _read_reply(proc, remaining, limit)
        # Popen.wait and communicate may synthesize exit 0 on ECHILD.
        while True:
            pid, status = os.waitpid(proc.pid, os.WNOHANG)
            if pid == proc.pid:
                proc.returncode = os.waitstatus_to_exitcode(status)
                remaining()
                return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)
            time.sleep(min(0.001, remaining()))
    except BaseException:
        if proc is not None:
            kill_process_group(proc)
        raise
    finally:
        if proc is not None:
            # Close both pipes and reap even if interrupted before reading.
            with proc:
                pass
