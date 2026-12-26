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
from fact_ledger import FactTrialAdapter
from fact_predicates import FactCondition
from step_ledger import TrialStore


def fixture(width, distance, target):
    rows = [f"sample {n} " + "noise " * (width // 6) for n in range(600)]
    rows[300] = "event k070 status=wrong"
    rows[301] = "proof k070 value=other"
    rows[312] = "event k07 status=" + target[0].decode("ascii")
    rows[312 - distance] = "proof k07 value=" + target[1].decode("ascii")
    return ("\n".join(rows) + "\n").encode("ascii")


def answer(data):
    """Accept only an unambiguous pair, in original or projected form."""
    def records(label):
        # Keep the whole matching row, including malformed or contradictory
        # duplicates. Filtering for just the expected shape hides conflicts.
        pattern = (rb"^(?:[0-9]+: )?(?:" + label + rb" k07|\[" + label
                   + rb" k07\])(?=[ \t]|$)(.*)$")
        return re.findall(pattern, data, re.MULTILINE)
    def value(label, field):
        rows = records(label)
        if len(rows) == 1:
            match = re.fullmatch(rb" " + field + rb"=([a-z]+)", rows[0])
            if match:
                return match[1]
        return None

    status = value(b"event", b"status")
    proof = value(b"proof", b"value")
    return (status, proof) if status and proof else None


def resolve(step, first, project):
    if first.returncode or first.stderr:
        return None
    if observed := answer(first.stdout):
        return observed
    match = re.search(rb"\{\{ref:log_[a-zA-Z0-9_]+\}\}", first.stdout)
    if not match:
        return None
    handle = match[0].decode("ascii")
    if project:
        page = step.read(["log", "facts", "--field", "status", "--field", "value",
                          handle, "k07"], reason=Reason.MISSING_DETAIL)
        if not page.returncode and not page.stderr and (observed := answer(page.stdout)):
            return observed
    page = step.read(["log", "slice", handle, "298..316"], reason=Reason.MISSING_DETAIL)
    return answer(page.stdout) if not page.returncode and not page.stderr else None


def run_pair(cli, facts, env, work, case, order):
    data = fixture(*case)
    target = case[2]
    # Bind the question before the first command. The passive observer
    # checks it on each surface, but never chooses the next action.
    def record(label, field, value):
        row = fr"(?:{label} k07|\[{label} k07\]) {field}={re.escape(value.decode('ascii'))}"
        return FactCondition.regex(fr"(?m)^(?:[0-9]+: )?{row}$")

    condition = FactCondition.for_stages(
        evidence=FactCondition.all_of(record("event", "status", target[0]),
                                      record("proof", "value", target[1])),
        answer=FactCondition.regex(r"\A" + re.escape(b" ".join(target).decode("ascii")) + r"\Z"),
    )
    path = work / "lookup.txt"
    path.write_bytes(data)
    for name in order:
        arm = facts.arm(name)
        actions = BroxyActions(cli, env=dict(env, XDG_STATE_HOME=str(arm.root), BROXY_CHAT_ID=name),
                               cwd=work, timeout=15)
        with arm.step(actions, conditions=[condition], broxy_stream="stdout") as step:
            step.observe_source(data)
            first = step.call(["run", "--", "cat", path.name])
            # This local controller consumes unmodified stdout. Other clients
            # must supply their own post-truncation view or leave it unknown.
            step.observe_client_visible(first.stdout)
            observed = resolve(step, first, name == "variant")
            if observed is not None:
                step.confirm_solved()
            else:
                step.mark_unresolved()
        if path.read_bytes() != data:
            raise ValueError("changed_fixture")
        # Only the independent check sees the fixture's expected values. A
        # complete, stale answer must be allowed to become a false positive.
        verification = (Verdict.VERIFIED_CORRECT if observed == target
                        else Verdict.VERIFIED_WRONG)
        step.observe_final_answer(b" ".join(observed) if observed else b"")
        step.lease.finish(verification=verification)


def summary(report):
    verdict = report["verdict"]
    accepted = (not report["issues"] and not verdict["regressions"]
                and report["step_coverage"]["status"] == "matched"
                and verdict["status"] in ("full_observed_win", "broxy_scoped_win"))
    return dict(accepted=accepted, verdict=verdict, issues=report["issues"],
                step_coverage=report["step_coverage"])


def measure(cli, root, work, env):
    trial = root / "trial"
    trial.mkdir(mode=0o700)
    env = dict(env, XDG_STATE_HOME=str(trial), PILOT_BROXY=str(cli))
    day = int(time.time()) // 86400
    store = TrialStore.init(trial, sample="lab", day=day, env=env,
                            bypass_observability="controller_observed")
    arms = ("control", "variant")
    facts = FactTrialAdapter(store)
    cases = [(width, distance, (status, proof))
             for width, proof in ((48, b"cobalt"), (192, b"indigo"), (512, b"bronze"))
             for distance, status in ((1, b"ready"), (8, b"pause"))]
    for index, case in enumerate(cases):
        run_pair(cli, facts, env, work, case, arms[::-1] if index % 2 else arms)
    report = pilot.execute(["lab", "trial", "compare", "--expected-steps", str(len(cases))], env, day)
    if len(list(root.glob("bx-*/ipc"))) != 2:
        raise ValueError("expected_isolated_sessions")
    result = summary(report)
    observations = facts.status(day=day)["arms"]
    for name in arms:
        arm = report["arms"][name]
        calls = arm["calls"]
        evidence = observations[name]
        missing = evidence["trial_reconciliation"]["unobserved_trial_steps"]
        diagnostics = evidence["filter_loss_diagnostics"]
        if (arm["reconciliation"]["gaps_detected"] or arm["steps"]["started"] != len(cases)
                or evidence["issues"] or missing or evidence["outcomes"]["unknown"]
                or diagnostics["recovered_in_answer"] + evidence["outcomes"]["success"] != len(cases)
                or arm["steps"]["verification"]["verified_correct"] != len(cases)
                or arm["timing"]["step_measured"] != len(cases)):
            result["accepted"] = False
        result[name] = dict(verified=arm["steps"]["verification"]["verified_correct"],
                            measured=arm["timing"]["step_measured"],
                            gaps=arm["reconciliation"]["gaps_detected"],
                            missing_from_first=diagnostics["total"],
                            recovered_in_answer=diagnostics["recovered_in_answer"],
                            calls=calls["all_broxy_calls"],
                            first_bytes=calls["pairs_output_bytes"],
                            read_bytes=calls["log_output_bytes"],
                            all_bytes=calls["broxy_observed_output_bytes"],
                            wall_ms=arm["timing"]["step_wall_ms_sum"])
    return result


if __name__ == "__main__":
    lab_session.main(measure)
