#!/usr/bin/env python3
"""Reproducible CLI verification suite for Broxy telemetry lock reliability.

Stdlib-only harness targeting a real absolute path to a Broxy launcher or binary
without rebuilding Rust crates. Runs strictly inside `$TMPDIR` (RAMshift) with
synthetic isolated HOME and XDG directories, zero live mutations, zero retries,
and aggregate-only JSON output.

Usage (inside RAMshift):
    vint-ramshift --quick --disposable -- uv run --offline --no-project --no-env-file \
        python3 -I -B tools/telemetry_reliability/verify.py /abs/path/to/broxy-vint

    vint-ramshift --quick --disposable -- uv run --offline --no-project --no-env-file \
        python3 -I -B tools/telemetry_reliability/verify.py --compare \
        /abs/path/to/old-broxy /abs/path/to/new-broxy
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any, Sequence


# Support `python3 -I` isolated mode where script directory is omitted from sys.path.
_TOOLS_DIR = Path(__file__).resolve().parent.parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from telemetry_reliability.model import (  # noqa: E402
    SCHEMA_VERSION,
    audit_no_leaks,
    compare_reports,
)
from telemetry_reliability.sandbox import (  # noqa: E402
    PRIVACY_CANARY_MARKER,
    has_git_ancestor,
)
from telemetry_reliability.scenarios import (  # noqa: E402
    PROFILES,
    run_all_scenarios,
)


DEFAULT_PROFILE = "standard"
DEFAULT_SEED = 20261225


def _validate_executable(path_str: str) -> str | None:
    if not path_str or "\x00" in path_str or not os.path.isabs(path_str):
        return "cli_path_must_be_absolute"
    path = Path(path_str)
    if not path.is_file() or not os.access(path_str, os.X_OK):
        return "cli_path_not_executable"
    return None


def _validate_tmpdir() -> tuple[str | None, str | None]:
    tmp_root = os.environ.get("TMPDIR", "")
    if not tmp_root or "\x00" in tmp_root or not os.path.isabs(tmp_root) or not os.path.isdir(tmp_root):
        return None, "tmpdir_must_be_absolute_dir"
    st = os.stat(tmp_root)
    if st.st_uid != os.geteuid():
        return None, "tmpdir_must_be_owned_by_euid"
    if has_git_ancestor(Path(tmp_root)):
        return None, "tmpdir_inside_git_worktree"
    return tmp_root, None


def _parse_args(argv: Sequence[str]) -> tuple[dict[str, Any] | None, str | None]:
    compare = False
    profile = DEFAULT_PROFILE
    seed = DEFAULT_SEED
    positional: list[str] = []

    idx = 1
    while idx < len(argv):
        arg = argv[idx]
        if arg == "--compare":
            compare = True
            idx += 1
        elif arg == "--profile":
            if idx + 1 >= len(argv):
                return None, "missing_profile_value"
            profile = argv[idx + 1]
            idx += 2
        elif arg == "--seed":
            if idx + 1 >= len(argv):
                return None, "missing_seed_value"
            try:
                seed = int(argv[idx + 1])
            except ValueError:
                return None, "invalid_seed"
            if seed < 0 or seed >= 2**63:
                return None, "seed_out_of_range"
            idx += 2
        elif arg.startswith("-"):
            return None, "unknown_option"
        else:
            positional.append(arg)
            idx += 1

    if profile not in PROFILES:
        return None, "invalid_profile"

    expected_targets = 2 if compare else 1
    if len(positional) != expected_targets:
        return None, "usage_error"

    for target in positional:
        err = _validate_executable(target)
        if err is not None:
            return None, err

    tmp_root, tmp_err = _validate_tmpdir()
    if tmp_err is not None or tmp_root is None:
        return None, tmp_err or "invalid_tmpdir"

    return {
        "compare": compare,
        "profile": profile,
        "seed": seed,
        "targets": positional,
        "tmp_root": tmp_root,
    }, None


def run_single_trial(
    cli_path: str,
    tmp_root: str,
    *,
    profile: str = DEFAULT_PROFILE,
    seed: int = DEFAULT_SEED,
) -> tuple[int, dict[str, Any]]:
    with tempfile.TemporaryDirectory(prefix="bxtel_", dir=tmp_root) as raw_root:
        root = Path(raw_root)
        os.chmod(root, 0o700)

        scenarios = run_all_scenarios(
            cli_path,
            root,
            tmp_root,
            profile_name=profile,
            seed=seed,
        )

        scenarios_total = len(scenarios)
        scenarios_passed = sum(1 for item in scenarios.values() if item["ok"])
        scenarios_failed = scenarios_total - scenarios_passed
        checks_passed = sum(int(item["checks_passed"]) for item in scenarios.values())
        checks_failed = sum(int(item["checks_failed"]) for item in scenarios.values())
        all_ok = scenarios_failed == 0 and checks_failed == 0 and checks_passed > 0

        report: dict[str, Any] = {
            "ok": all_ok,
            "schema": SCHEMA_VERSION,
            "profile": profile,
            "seed": seed,
            "summary": {
                "scenarios_total": scenarios_total,
                "scenarios_passed": scenarios_passed,
                "scenarios_failed": scenarios_failed,
                "checks_total": checks_passed + checks_failed,
                "checks_passed": checks_passed,
                "checks_failed": checks_failed,
            },
            "scenarios": scenarios,
            "privacy_self_check": {
                "leaks_detected": 0,
            },
        }

        serialized = json.dumps(report, sort_keys=True)
        forbidden = [
            PRIVACY_CANARY_MARKER,
            cli_path,
            tmp_root,
            raw_root,
            str(_TOOLS_DIR),
        ]
        real_home = os.environ.get("HOME", "")
        if real_home and len(real_home) > 1:
            forbidden.append(real_home)
        leaks = audit_no_leaks(serialized, forbidden)
        if leaks > 0:
            return 1, {
                "ok": False,
                "schema": SCHEMA_VERSION,
                "error": "output_privacy_self_check_failed",
                "leaks_detected": leaks,
            }

        return (0 if all_ok else 1), report


def run_compare_trial(
    baseline_cli: str,
    candidate_cli: str,
    tmp_root: str,
    *,
    profile: str = DEFAULT_PROFILE,
    seed: int = DEFAULT_SEED,
) -> tuple[int, dict[str, Any]]:
    _, baseline = run_single_trial(baseline_cli, tmp_root, profile=profile, seed=seed)
    _, candidate = run_single_trial(candidate_cli, tmp_root, profile=profile, seed=seed)
    diff = compare_reports(baseline, candidate)

    serialized = json.dumps(diff, sort_keys=True)
    forbidden = [
        PRIVACY_CANARY_MARKER,
        baseline_cli,
        candidate_cli,
        tmp_root,
        str(_TOOLS_DIR),
    ]
    real_home = os.environ.get("HOME", "")
    if real_home and len(real_home) > 1:
        forbidden.append(real_home)
    leaks = audit_no_leaks(serialized, forbidden)
    if leaks > 0:
        return 1, {
            "ok": False,
            "schema": diff["schema"],
            "error": "output_privacy_self_check_failed",
            "leaks_detected": leaks,
        }

    return (0 if diff["ok"] else 1), diff


def main(argv: Sequence[str] | None = None) -> int:
    args = sys.argv if argv is None else argv
    parsed, err = _parse_args(args)
    if err is not None or parsed is None:
        payload = {
            "ok": False,
            "schema": SCHEMA_VERSION,
            "error": err or "invalid_arguments",
        }
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        return 2

    try:
        if parsed["compare"]:
            code, payload = run_compare_trial(
                parsed["targets"][0],
                parsed["targets"][1],
                parsed["tmp_root"],
                profile=parsed["profile"],
                seed=parsed["seed"],
            )
        else:
            code, payload = run_single_trial(
                parsed["targets"][0],
                parsed["tmp_root"],
                profile=parsed["profile"],
                seed=parsed["seed"],
            )
    except OSError:
        code, payload = 1, {
            "ok": False,
            "schema": SCHEMA_VERSION,
            "error": "sandbox_io_error",
        }

    sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
