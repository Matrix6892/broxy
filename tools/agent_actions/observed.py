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


def release_process(
    proc: subprocess.Popen[Any], stop: Callable[[subprocess.Popen[Any]], None],
) -> None:
    """Stop a command or receipt process before waiting for a bounded time."""
    if proc.returncode is None:
        stop(proc)
        proc.wait(timeout=0.5)
    for stream in (proc.stdout, proc.stderr, proc.stdin):
        if stream is not None and not stream.closed:
            try:
                stream.close()
            except BrokenPipeError:
                # The stopped reader can no longer accept buffered stdin.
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

    def collect(proc: subprocess.Popen[bytes]) -> subprocess.CompletedProcess[bytes]:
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

    proc = None
    released = False
    try:
        try:
            proc = subprocess.Popen(
                argv, cwd=cwd, env=env, start_new_session=True,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            return collect(proc)
        finally:
            if proc is not None:
                release_process(proc, kill_process_group)
                released = True
    except BaseException:
        # An interrupt during timeout cleanup must still stop and reap the
        # original child. No part of this recovery can reissue the command.
        if proc is not None and not released:
            release_process(proc, kill_process_group)
        raise
