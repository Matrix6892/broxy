"""Durable private aggregate ledger and CLI reconciliation for controlled recovery steps.

Persists only closed-category integer counters and whole UTC day numbers inside a
private 0700 directory outside Git (`pilot-recovery-v1.json`, mode 0600, <= 32 KiB).
Never writes commands, paths, handles, stderr text, or exact timestamps.
"""

from __future__ import annotations

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import stat
import tempfile
import time
from typing import Any, Callable, Iterator, Mapping

if __package__:
    from . import pilot as _pilot
    from .recovery_schema import (
        MAX_LEDGER_BYTES,
        RECOVERY_LEDGER_FILE,
        Busy,
        Refusal,
        apply_begin_step,
        apply_expire_step,
        apply_finish_step,
        fresh_recovery_state,
        reconcile_recovery_with_cli,
        require,
        summarize_recovery_local,
        validate_recovery_state,
    )
else:
    import pilot as _pilot  # type: ignore[no-redef]
    from recovery_schema import (  # type: ignore[no-redef]
        MAX_LEDGER_BYTES,
        RECOVERY_LEDGER_FILE,
        Busy,
        Refusal,
        apply_begin_step,
        apply_expire_step,
        apply_finish_step,
        fresh_recovery_state,
        reconcile_recovery_with_cli,
        require,
        summarize_recovery_local,
        validate_recovery_state,
    )


def _utc_day() -> int:
    return int(time.time()) // 86400


def _consent_enabled(env: Mapping[str, str]) -> bool:
    return env.get("BROXY_FEEDBACK") == "1" and env.get("BROXY_EFFICIENCY") == "1"


def _validate_private_dir(root: Path) -> int:
    require(
        root.is_absolute()
        and root.resolve(strict=True) == root
        and not any((p / ".git").exists() for p in (root, *root.parents)),
        "unsafe_root",
    )
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, "unsafe_root")
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def _locked_dir(root: Path) -> Iterator[int]:
    fd = _validate_private_dir(root)
    locked = False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Busy from exc
        locked = True
        yield fd
    finally:
        if locked:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def _read_private_json(path: Path) -> dict[str, Any]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as src:
        info = os.fstat(fd)
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_nlink == 1
            and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600,
            "unsafe_ledger",
        )
        require(info.st_size <= MAX_LEDGER_BYTES, "invalid_data")
        raw = src.read(MAX_LEDGER_BYTES + 1)
        require(len(raw) <= MAX_LEDGER_BYTES, "invalid_data")
        return json.loads(raw, object_pairs_hook=_pilot.unique)


def _write_private_json(root: Path, dir_fd: int, data: dict[str, Any]) -> None:
    payload = json.dumps(data, sort_keys=True).encode("ascii")
    require(len(payload) <= MAX_LEDGER_BYTES, "invalid_data")
    with tempfile.NamedTemporaryFile(dir=root, prefix=".pilot-recovery-", delete=False) as tmp:
        try:
            os.fchmod(tmp.fileno(), 0o600)
            tmp.write(payload)
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(tmp.name, root / RECOVERY_LEDGER_FILE)
            os.fsync(dir_fd)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


class RecoveryLedger:
    """Private fenced ledger for controlled recovery verification against one XDG_STATE_HOME."""

    def __init__(
        self,
        root: Path,
        *,
        sample: str = "lab",
        env: Mapping[str, str] | None = None,
        day_provider: Callable[[], int] | None = None,
    ) -> None:
        self._root = Path(root)
        self._sample = sample
        self._env = dict(os.environ if env is None else env)
        self._day_provider = _utc_day if day_provider is None else day_provider

    @property
    def root(self) -> Path:
        return self._root

    @property
    def ledger_path(self) -> Path:
        return self._root / RECOVERY_LEDGER_FILE

    @classmethod
    def init(
        cls,
        root: Path,
        *,
        sample: str = "lab",
        env: Mapping[str, str] | None = None,
        day: int | None = None,
        day_provider: Callable[[], int] | None = None,
    ) -> RecoveryLedger:
        ledger = cls(root, sample=sample, env=env, day_provider=day_provider)
        require(_consent_enabled(ledger._env), "flags_off")
        today = ledger._day_provider() if day is None else day
        with _locked_dir(ledger._root) as dir_fd:
            require(not ledger.ledger_path.exists(), "already_initialized")
            state = fresh_recovery_state(sample, today)
            validate_recovery_state(state, sample)
            _write_private_json(ledger._root, dir_fd, state)
        return ledger

    def _load(self) -> dict[str, Any]:
        require(self.ledger_path.exists(), "not_initialized")
        state = _read_private_json(self.ledger_path)
        validate_recovery_state(state, self._sample)
        return state

    def begin_step(
        self,
        scenario: str,
        *,
        collected: bool | None = None,
        day: int | None = None,
    ) -> int:
        require(_consent_enabled(self._env), "flags_off")
        today = self._day_provider() if day is None else day
        is_collected = True if collected is None else collected
        with _locked_dir(self._root) as dir_fd:
            state = self._load()
            seq = apply_begin_step(state, scenario, today, collected=is_collected)
            validate_recovery_state(state, self._sample)
            _write_private_json(self._root, dir_fd, state)
            return seq

    def finish_step(
        self,
        *,
        step_seq: int,
        cli_trigger: str,
        cli_artifact: str,
        cli_write: str,
        client_receipt: str,
        effect_oracle: str,
        answer_oracle: str,
        day: int | None = None,
    ) -> str:
        require(_consent_enabled(self._env), "flags_off")
        today = self._day_provider() if day is None else day
        with _locked_dir(self._root) as dir_fd:
            state = self._load()
            verdict = apply_finish_step(
                state,
                expected_step_seq=step_seq,
                cli_trigger=cli_trigger,
                cli_artifact=cli_artifact,
                cli_write=cli_write,
                client_receipt=client_receipt,
                effect_oracle=effect_oracle,
                answer_oracle=answer_oracle,
                day=today,
            )
            validate_recovery_state(state, self._sample)
            _write_private_json(self._root, dir_fd, state)
            return verdict

    def expire_step(self, *, step_seq: int, day: int | None = None) -> None:
        today = self._day_provider() if day is None else day
        with _locked_dir(self._root) as dir_fd:
            state = self._load()
            apply_expire_step(state, expected_step_seq=step_seq, day=today)
            validate_recovery_state(state, self._sample)
            _write_private_json(self._root, dir_fd, state)

    def status(self) -> dict[str, Any]:
        with _locked_dir(self._root):
            state = self._load()
            return summarize_recovery_local(state)

    def reconcile(
        self,
        *,
        cli_path: str | Path | None = None,
        day: int | None = None,
    ) -> dict[str, Any]:
        today = self._day_provider() if day is None else day
        env = dict(self._env)
        if cli_path is not None:
            env["PILOT_BROXY"] = str(cli_path)
        with _locked_dir(self._root):
            state = self._load()
            window, storage = _pilot.efficiency(self._root, env, today)
            return reconcile_recovery_with_cli(state, window, storage, today)
