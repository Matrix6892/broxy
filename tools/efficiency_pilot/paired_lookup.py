"""Compare a wide slice with field lookup, including the first answer.

The controller runs only fixed read-only queries on synthetic files. Each arm
gets the same bytes, question, independent answer check and fallback budget.
The full trial never leaves the private temporary directory.
"""

from pathlib import Path
import re
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]

import pilot
import lab_session
from agent_actions import BroxyActions, Reason, VerificationVerdict as Verdict
from step_ledger import TrialStore


def fixture(width, distance):
    rows = [f"sample {n} " + "noise " * (width // 6) for n in range(600)]
    rows[300] = "event k070 status=wrong"
    rows[301] = "proof k070 value=other"
    rows[312] = "event k07 status=ready"
    rows[312 - distance] = "proof k07 value=cobalt"
    return ("\n".join(rows) + "\n").encode("ascii")


def answer(data):
    """Accept only an unambiguous pair, in original or projected form."""
    def records(label):
        # Keep the whole matching row, including malformed or contradictory
        # duplicates. Filtering for just the expected shape hides conflicts.
        pattern = (rb"^(?:[0-9]+: )?(?:" + label + rb" k07|\[" + label
                   + rb" k07\])(?=[ \t]|$)(.*)$")
        return re.findall(pattern, data, re.MULTILINE)
    return records(b"event") == [b" status=ready"] and records(b"proof") == [b" value=cobalt"]


def resolve(step, first, project):
    if first.returncode or first.stderr:
        return False
    if answer(first.stdout):
        return True
    match = re.search(rb"\{\{ref:log_[a-zA-Z0-9_]+\}\}", first.stdout)
    if not match:
        return False
    handle = match[0].decode("ascii")
    if project:
        page = step.read(["log", "facts", "--field", "status", "--field", "value",
                          handle, "k07"], reason=Reason.MISSING_DETAIL)
        if not page.returncode and not page.stderr and answer(page.stdout):
            return True
    page = step.read(["log", "slice", handle, "298..316"], reason=Reason.MISSING_DETAIL)
    return not page.returncode and not page.stderr and answer(page.stdout)


def run_pair(cli, store, env, work, case, order):
    data = fixture(*case)
    if not answer(data):
        raise ValueError("invalid_fixture")
    path = work / "lookup.txt"
    path.write_bytes(data)
    for name in order:
        arm = store.arm(name)
        actions = BroxyActions(cli, env=dict(env, XDG_STATE_HOME=str(arm.root)),
                               cwd=work, timeout=15)
        lease = arm.begin_step(auto_finish=False)
        with actions.step(observer=lease) as step:
            first = step.call(["run", "--", "cat", path.name])
            solved = resolve(step, first, name == "variant")
            if solved:
                step.confirm_solved()
            else:
                step.mark_unresolved()
        if path.read_bytes() != data:
            raise ValueError("changed_fixture")
        verification = (Verdict.VERIFIED_CORRECT if solved
                        else Verdict.VERIFIED_WRONG)
        lease.finish(verification=verification)


def measure(cli, root, work, env):
    trial = root / "trial"
    trial.mkdir(mode=0o700)
    env = dict(env, XDG_STATE_HOME=str(trial), PILOT_BROXY=str(cli))
    day = int(time.time()) // 86400
    store = TrialStore.init(trial, sample="lab", day=day, env=env,
                            bypass_observability="controller_observed")
    arms = ("control", "variant")
    cases = [(width, distance) for width in (48, 192, 512) for distance in (1, 8)]
    for index, case in enumerate(cases):
        run_pair(cli, store, env, work, case, arms[::-1] if index % 2 else arms)
    report = pilot.execute(["lab", "trial", "compare", "--expected-steps", str(len(cases))], env, day)
    result = {}
    for name in arms:
        arm = report["arms"][name]
        calls = arm["calls"]
        if (arm["reconciliation"]["gaps_detected"] or arm["steps"]["started"] != len(cases)
                or arm["steps"]["verification"]["verified_correct"] != len(cases)
                or arm["timing"]["step_measured"] != len(cases)):
            raise ValueError("incomplete_pair")
        result[name] = dict(verified=len(cases), calls=calls["all_broxy_calls"],
                            first_bytes=calls["pairs_output_bytes"],
                            read_bytes=calls["log_output_bytes"],
                            all_bytes=calls["broxy_observed_output_bytes"],
                            wall_ms=arm["timing"]["step_wall_ms_sum"])
    return result


if __name__ == "__main__":
    lab_session.main(measure)
