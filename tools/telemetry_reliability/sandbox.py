"""Isolated RAMshift sandbox, POSIX flock controller, shard inspector, and hygiene auditor."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import time
from typing import Any, Iterator, Mapping, Sequence

from .model import (
    LockMode,
    STEP_CODE_SET,
    STEP_CODES,
    parse_json_unique,
    zero_steps,
)


SAFE_PATH = "/usr/bin:/bin"
DEFAULT_CMD_TIMEOUT = 12.0
# Seven active/archive pairs, two locks and a single bounded losses file.
MAX_BOUNDED_STATE_FILES = 17
PRIVACY_CANARY_MARKER = "bx_synthetic_marker_never_persist"


@dataclass(frozen=True)
class ExecResult:
    returncode: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool
    t_start_ns: int
    t_end_ns: int


@dataclass(frozen=True)
class Sandbox:
    """Fresh synthetic HOME + XDG hierarchy strictly inside `$TMPDIR`."""

    root: Path
    home: Path
    state: Path
    config: Path
    runtime: Path
    work: Path

    @classmethod
    def create(cls, parent: Path, slug: str) -> Sandbox:
        root = parent / slug
        root.mkdir(mode=0o700)
        os.chmod(root, 0o700)
        home = root / "h"
        state = root / "s"
        config = root / "c"
        runtime = root / "r"
        work = root / "w"
        for directory in (home, state, config, runtime, work):
            directory.mkdir(mode=0o700)
            os.chmod(directory, 0o700)
        return cls(
            root=root,
            home=home,
            state=state,
            config=config,
            runtime=runtime,
            work=work,
        )

    @property
    def feedback_dir(self) -> Path:
        return self.state / "broxy" / "feedback"

    def env(
        self,
        *,
        feedback: str,
        efficiency: str,
        extra: Mapping[str, str] | None = None,
    ) -> dict[str, str]:
        """Minimal environment with zero inherited live user/agent identifiers."""
        built: dict[str, str] = {
            "PATH": SAFE_PATH,
            "HOME": str(self.home),
            "TMPDIR": str(self.runtime),
            "XDG_STATE_HOME": str(self.state),
            "XDG_CONFIG_HOME": str(self.config),
            "XDG_RUNTIME_DIR": str(self.runtime),
            "BROXY_AGENT": "1",
            "BROXY_FEEDBACK": feedback,
            "BROXY_EFFICIENCY": efficiency,
            "BROXY_SESSION_MODE": "manual",
        }
        if extra:
            built.update(extra)
        return built


def has_git_ancestor(path: Path) -> bool:
    resolved = path.resolve()
    for candidate in (resolved, *resolved.parents):
        if (candidate / ".git").exists():
            return True
    return False


def run_cli(
    cli_path: str,
    args: Sequence[str],
    *,
    sandbox: Sandbox,
    feedback: str,
    efficiency: str,
    extra_env: Mapping[str, str] | None = None,
    timeout: float = DEFAULT_CMD_TIMEOUT,
) -> ExecResult:
    """Run the real CLI binary or launcher in an isolated process group without shell."""
    env = sandbox.env(feedback=feedback, efficiency=efficiency, extra=extra_env)
    argv = [cli_path, *args]
    t_start = time.monotonic_ns()
    with subprocess.Popen(
        argv,
        cwd=str(sandbox.work),
        env=env,
        close_fds=True,
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
            t_end = time.monotonic_ns()
            return ExecResult(
                returncode=proc.returncode,
                stdout=stdout,
                stderr=stderr,
                timed_out=False,
                t_start_ns=t_start,
                t_end_ns=t_end,
            )
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = proc.communicate()
            t_end = time.monotonic_ns()
            return ExecResult(
                returncode=None,
                stdout=stdout,
                stderr=stderr,
                timed_out=True,
                t_start_ns=t_start,
                t_end_ns=t_end,
            )


def _flock_op(mode: LockMode) -> int:
    if mode == LockMode.SHARED:
        return fcntl.LOCK_SH
    if mode == LockMode.EXCLUSIVE:
        return fcntl.LOCK_EX
    raise ValueError("cannot flock FREE mode")


def _open_primary_dir(feedback_dir: Path) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    return os.open(str(feedback_dir), flags)


def _open_fallback_lock(feedback_dir: Path, build_version: str) -> int:
    lock_path = feedback_dir / f"{build_version}-storage1.lock"
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(str(lock_path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except BaseException:
        os.close(fd)
        raise
    return fd


class LockController:
    """Explicit owner of Level-1 (directory inode) and Level-2 (`storage1.lock`) flocks.

    Always acquires in canonical order (primary then fallback) and releases in reverse
    so the test harness itself can never AB-BA deadlock.
    """

    def __init__(self, feedback_dir: Path, build_version: str) -> None:
        self._dir = feedback_dir
        self._version = build_version
        self._primary_fd: int | None = None
        self._fallback_fd: int | None = None

    def release_all(self) -> None:
        if self._fallback_fd is not None:
            fd = self._fallback_fd
            self._fallback_fd = None
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
        if self._primary_fd is not None:
            fd = self._primary_fd
            self._primary_fd = None
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def set_state(
        self,
        primary: LockMode,
        fallback: LockMode,
        *,
        nonblocking: bool = False,
    ) -> None:
        self.release_all()
        extra = fcntl.LOCK_NB if nonblocking else 0
        try:
            if primary != LockMode.FREE:
                fd = _open_primary_dir(self._dir)
                self._primary_fd = fd
                fcntl.flock(fd, _flock_op(primary) | extra)
            if fallback != LockMode.FREE:
                fd = _open_fallback_lock(self._dir, self._version)
                self._fallback_fd = fd
                fcntl.flock(fd, _flock_op(fallback) | extra)
        except BaseException:
            self.release_all()
            raise


@contextmanager
def hold_locks(
    feedback_dir: Path,
    build_version: str,
    primary: LockMode,
    fallback: LockMode,
) -> Iterator[None]:
    ctrl = LockController(feedback_dir, build_version)
    try:
        ctrl.set_state(primary, fallback)
        yield
    finally:
        ctrl.release_all()


def file_sha256(path: Path) -> str | None:
    """Return hex SHA-256 of a file, or None if absent."""
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return None
    return hashlib.sha256(data).hexdigest()


def write_private_json(path: Path, payload: Any) -> None:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(str(path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _read_shard_days(feedback_dir: Path, prefix: str) -> dict[int, dict[str, int]]:
    """Read active + archive pair for one shard (active supersedes archive on same day)."""
    days: dict[int, dict[str, int]] = {}
    for suffix in (".archive.json", ".json"):
        path = feedback_dir / f"{prefix}{suffix}"
        if not path.exists():
            continue
        doc = parse_json_unique(path.read_bytes())
        if not isinstance(doc, dict):
            raise ValueError("shard_not_dict")
        for day_str, day_obj in doc.items():
            day_int = int(day_str)
            if not isinstance(day_obj, dict):
                raise ValueError("day_not_dict")
            raw_steps = day_obj.get("steps", {})
            if not isinstance(raw_steps, dict):
                raise ValueError("steps_not_dict")
            parsed = zero_steps()
            for code, count in raw_steps.items():
                if code not in STEP_CODE_SET or type(count) is not int or count < 0:
                    raise ValueError("invalid_step_entry")
                parsed[code] = count
            days[day_int] = parsed
    return days


def read_shard_step_totals(
    feedback_dir: Path,
    build_version: str,
    utc_day: int,
    window_days: int,
) -> tuple[dict[str, int], dict[str, int]]:
    """Sum primary and overflow shards independently across `[utc_day-(w-1), utc_day]`."""
    start = max(0, utc_day - (window_days - 1))

    def _window_sum(days: Mapping[int, Mapping[str, int]]) -> dict[str, int]:
        out = zero_steps()
        for day, counts in days.items():
            if start <= day <= utc_day:
                for code in STEP_CODES:
                    out[code] += counts.get(code, 0)
        return out

    primary_days = _read_shard_days(feedback_dir, f"{build_version}-efficiency1")
    overflow_days = _read_shard_days(feedback_dir, f"{build_version}-efficiency1-overflow")
    return _window_sum(primary_days), _window_sum(overflow_days)


@dataclass(frozen=True)
class DiskHygieneAudit:
    ok: bool
    files_checked: int
    dir_mode_ok: bool
    permissions_violations: int
    symlink_or_nlink_violations: int
    stray_tmp_or_delta_files: int
    file_count_within_bound: bool
    json_parse_violations: int
    privacy_leaks: int


def audit_feedback_dir_hygiene(
    sandbox: Sandbox,
    *,
    forbidden_tokens: Sequence[str],
    require_exists: bool = True,
) -> DiskHygieneAudit:
    """Verify 0700/0600 permissions, bounded O(1) files, valid unique JSON, and zero leaks."""
    fb_dir = sandbox.feedback_dir
    if not fb_dir.exists():
        return DiskHygieneAudit(
            ok=not require_exists,
            files_checked=0,
            dir_mode_ok=not require_exists,
            permissions_violations=0,
            symlink_or_nlink_violations=0,
            stray_tmp_or_delta_files=0,
            file_count_within_bound=True,
            json_parse_violations=0,
            privacy_leaks=0,
        )

    dir_st = os.lstat(fb_dir)
    dir_mode_ok = stat.S_ISDIR(dir_st.st_mode) and (stat.S_IMODE(dir_st.st_mode) == 0o700)
    files_checked = 0
    perm_violations = 0
    link_violations = 0
    stray_files = 0
    json_violations = 0
    leaks = 0

    entries = sorted(fb_dir.iterdir(), key=lambda p: p.name)
    for item in entries:
        files_checked += 1
        st = os.lstat(item)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            link_violations += 1
            continue
        if stat.S_IMODE(st.st_mode) & 0o077 != 0:
            perm_violations += 1
        name = item.name
        if "tmp" in name.lower() or "delta" in name.lower() or name.startswith("."):
            stray_files += 1
        raw = item.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        for token in forbidden_tokens:
            if token and len(token) > 1 and token in text:
                leaks += 1
        if name.endswith(".json"):
            try:
                parse_json_unique(raw)
            except (UnicodeDecodeError, ValueError):
                json_violations += 1

    bounded = files_checked <= MAX_BOUNDED_STATE_FILES
    ok = (
        dir_mode_ok
        and perm_violations == 0
        and link_violations == 0
        and stray_files == 0
        and bounded
        and json_violations == 0
        and leaks == 0
    )
    return DiskHygieneAudit(
        ok=ok,
        files_checked=files_checked,
        dir_mode_ok=dir_mode_ok,
        permissions_violations=perm_violations,
        symlink_or_nlink_violations=link_violations,
        stray_tmp_or_delta_files=stray_files,
        file_count_within_bound=bounded,
        json_parse_violations=json_violations,
        privacy_leaks=leaks,
    )
