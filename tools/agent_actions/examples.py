"""Self-contained runnable examples using an isolated fake Broxy CLI inside $TMPDIR.

Run inside RAMshift:
    ~/.local/bin/vint-ramshift --quick --disposable -- bash -ceu '
        uv run --offline --no-project --no-env-file python3 -B tools/agent_actions/examples.py
    '
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile

if __package__:
    from . import BroxyActions, LabelProtocol, Reason, Switch
else:
    _TOOLS_DIR = str(Path(__file__).resolve().parent.parent)
    if _TOOLS_DIR not in sys.path:
        sys.path.insert(0, _TOOLS_DIR)
    from agent_actions import BroxyActions, LabelProtocol, Reason, Switch


FAKE_CLI_SCRIPT = r"""#!/bin/sh
set -eu
printf '{"argv0":"%s","argv1":"%s","action":"%s","purpose":"%s","reason":"%s","switch":"%s","fb":"%s","eff":"%s"}\n' \
    "${1:-}" "${2:-}" \
    "${BROXY_EFFICIENCY_ACTION:-}" \
    "${BROXY_EFFICIENCY_PURPOSE:-}" \
    "${BROXY_EFFICIENCY_REASON:-}" \
    "${BROXY_EFFICIENCY_SWITCH:-}" \
    "${BROXY_FEEDBACK:-}" \
    "${BROXY_EFFICIENCY:-}" >> "$FAKE_CLI_LOG"
if [ "${1:-}" = "feedback" ] && [ "${2:-}" = "step" ]; then
    printf 'recorded locally\n'
fi
"""


def _create_fake_cli(base: Path) -> tuple[Path, Path]:
    cli = base / "fake-broxy"
    log = base / "calls.jsonl"
    with os.fdopen(os.open(cli, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o700), "w", encoding="utf-8") as handle:
        handle.write(FAKE_CLI_SCRIPT)
    return cli, log


def run_examples(tmp_root: str) -> dict[str, object]:
    """Execute core lifecycle scenarios against a local fake CLI and return a summary."""
    with tempfile.TemporaryDirectory(dir=tmp_root) as raw_dir:
        base = Path(raw_dir)
        cli, log = _create_fake_cli(base)
        enabled_env = {
            "PATH": "/usr/bin:/bin",
            "BROXY_FEEDBACK": "1",
            "BROXY_EFFICIENCY": "1",
            "FAKE_CLI_LOG": str(log),
            # Stale legacy vars prove the adapter scrubs parent labels before each call.
            "BROXY_EFFICIENCY_PURPOSE": "retry",
            "BROXY_EFFICIENCY_REASON": "other",
            "BROXY_EFFICIENCY_SWITCH": "to_raw",
        }
        actions = BroxyActions(cli, protocol=LabelProtocol.ACTION, env=enabled_env)

        # 1. First-pass step: two independent initial calls + planned verification check.
        with actions.step() as first_pass_step:
            first_pass_step.call(["run", "--", "pytest", "unit"])
            first_pass_step.call(["run", "--", "pytest", "smoke"])
            first_pass_step.check(["run", "--", "git", "status", "-s"])
            first_pass_step.confirm_solved()

        # 2. Recovered step: initial call -> drill detail -> explicit retry attempt with switch.
        with actions.step() as recovered_step:
            recovered_step.call(["run", "--", "build"])
            recovered_step.read(["log", "slice", "ref_demo", "1..20"], reason=Reason.MISSING_DETAIL)
            with recovered_step.retry_attempt(reason=Reason.WRONG_REQUEST):
                recovered_step.call(["run", "--raw", "--", "build"], switch=Switch.TO_RAW)
                recovered_step.check(["run", "--", "verify"])
            recovered_step.confirm_solved()

        # 3. Incomplete lifecycle: owner confirms solved, but adapter degrades safely to unknown.
        legacy = BroxyActions(cli, protocol=LabelProtocol.LEGACY_PAIR, env=enabled_env)
        with legacy.step(complete_lifecycle=False) as partial_step:
            partial_step.call(["run", "--", "check"])
            partial_step.confirm_solved()

        # 4. Double opt-in off: runs command transparently without labels or feedback step.
        disabled_env = {
            "PATH": "/usr/bin:/bin",
            "BROXY_FEEDBACK": "1",
            "BROXY_EFFICIENCY": "0",
            "FAKE_CLI_LOG": str(log),
        }
        disabled = BroxyActions(cli, env=disabled_env)
        with disabled.step() as disabled_step:
            disabled_step.call(["run", "--", "echo", "ok"])
            disabled_step.confirm_solved()

        recorded = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        return {
            "first_pass": {
                "outcome": first_pass_step.receipt.outcome.value if first_pass_step.receipt and first_pass_step.receipt.outcome else None,
                "delivery": first_pass_step.receipt.delivery.value if first_pass_step.receipt else None,
            },
            "recovered": {
                "outcome": recovered_step.receipt.outcome.value if recovered_step.receipt and recovered_step.receipt.outcome else None,
                "delivery": recovered_step.receipt.delivery.value if recovered_step.receipt else None,
            },
            "incomplete_lifecycle_legacy": {
                "outcome": partial_step.receipt.outcome.value if partial_step.receipt and partial_step.receipt.outcome else None,
                "delivery": partial_step.receipt.delivery.value if partial_step.receipt else None,
            },
            "disabled_opt_in": {
                "outcome": disabled_step.receipt.outcome.value if disabled_step.receipt and disabled_step.receipt.outcome else None,
                "delivery": disabled_step.receipt.delivery.value if disabled_step.receipt else None,
            },
            "recorded_invocations": len(recorded),
        }


def main() -> int:
    tmp_root = os.environ.get("TMPDIR", "")
    if not tmp_root or not os.path.isabs(tmp_root) or not os.path.isdir(tmp_root):
        sys.stderr.write("examples.py requires an absolute TMPDIR (run inside RAMshift)\n")
        return 2
    summary = run_examples(tmp_root)
    sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
