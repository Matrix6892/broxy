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

import lab_session
from agent_actions import BroxyActions, Reason, VerificationVerdict as Verdict
from fact_ledger import FactTrialAdapter
from fact_predicates import FactCondition
from step_ledger import TrialStore
from step_controller import LocalTrialController
from step_schema import PairedProtocolProof, TaskProfile, TrialPlan


def fixture(width, distance, target):
    rows = [f"sample {n} " + "noise " * (width // 6) for n in range(600)]
    rows[300] = "event k070 status=wrong"
    rows[301] = "proof k070 value=other"
    rows[312] = "event k07 status=" + target[0].decode("ascii")
    rows[312 - distance] = "proof k07 value=" + target[1].decode("ascii")
    return ("\n".join(rows) + "\n").encode("ascii")


def row_selector(label):
    # Keep malformed and contradictory records in the uniqueness check.
    return fr"^(?:[0-9]+: )?(?:{label} k07|\[{label} k07\])(?=[ \t]|$)(.*)$"


def answer(data):
    """Accept only an unambiguous pair, in original or projected form."""
    def value(label, field):
        rows = re.findall(row_selector(label).encode("ascii"), data, re.MULTILINE)
        if len(rows) == 1:
            match = re.fullmatch(rb" " + field + rb"=([a-z]+)", rows[0])
            if match:
                return match[1]
        return None

    status = value("event", b"status")
    proof = value("proof", b"value")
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


def question(target):
    # Bind the question before the first command. The passive observer
    # checks it on each surface, but never chooses the next action.
    def record(label, field, value):
        return FactCondition.unique_record(row_selector(label), f" {field}={value.decode('ascii')}")

    return FactCondition.for_stages(
        evidence=FactCondition.all_of(record("event", "status", target[0]),
                                      record("proof", "value", target[1])),
        answer=FactCondition.regex(r"\A" + re.escape(b" ".join(target).decode("ascii")) + r"\Z"),
    )


def profile_for(data):
    return TaskProfile(task_kind="inspect", work_units=1, input_scope_bytes=len(data))


def run_pair(cli, facts, env, work, data, target, order, profiles):
    condition = question(target)
    paths = {name: work / name / "lookup.txt" for name in order}
    for path in paths.values():
        path.write_bytes(data)
    if paths["control"].samefile(paths["variant"]):
        raise ValueError("shared_fixture")
    for name in order:
        path = paths[name]
        source = path.read_bytes()
        if source != data:
            raise ValueError("changed_fixture")
        profile = profile_for(source)
        profiles[name].append(profile)
        arm = facts.arm(name)
        actions = BroxyActions(cli, env=dict(env, XDG_STATE_HOME=str(arm.root), BROXY_CHAT_ID=name),
                               cwd=path.parent, timeout=15)
        with arm.step(actions, profile=profile, conditions=[condition], broxy_stream="stdout") as step:
            step.observe_source(source)
            first = step.call(["run", "--", "cat", path.name])
            # This local controller consumes unmodified stdout. Other clients
            # must supply their own post-truncation view or leave it unknown.
            step.observe_client_visible(first.stdout)
            observed = resolve(step, first, name == "variant")
            if observed is not None:
                step.confirm_solved()
            else:
                step.mark_unresolved()
        if any(item.read_bytes() != data for item in paths.values()):
            raise ValueError("changed_fixture")
        # Only the independent check sees the fixture's expected values. A
        # complete, stale answer must be allowed to become a false positive.
        verification = (Verdict.VERIFIED_CORRECT if observed == target
                        else Verdict.VERIFIED_WRONG)
        step.observe_final_answer(b" ".join(observed) if observed else b"")
        step.lease.finish(verification=verification, side_effect="clean")
        if step.lease.trial_lease.verification_conflict:
            raise ValueError("conflicting_verification")


def summary(report):
    verdict = report["verdict"]
    accepted = (not report["issues"] and not verdict["regressions"]
                and report["step_coverage"]["status"] == "matched"
                and report["comparability"]["status"] == "verified_paired_sequence"
                and verdict["status"] in ("full_observed_win", "broxy_scoped_win"))
    return dict(accepted=accepted, verdict=verdict, issues=report["issues"],
                comparability=report["comparability"], tenfold=report["tenfold"],
                step_coverage=report["step_coverage"])


def measure(cli, root, work, env):
    trial = root / "trial"
    trial.mkdir(mode=0o700)
    env = dict(env, XDG_STATE_HOME=str(trial), PILOT_BROXY=str(cli))
    day = int(time.time()) // 86400
    store = TrialStore.init(trial, sample="lab", day=day, env=env,
                            side_effect_observability="controller_observed",
                            bypass_observability="controller_observed")
    arms = ("control", "variant")
    for name in arms:
        (work / name).mkdir(mode=0o700)
    facts = FactTrialAdapter(store)
    cases = [(width, distance, (status, proof))
             for width, proof in ((48, b"cobalt"), (192, b"indigo"), (512, b"bronze"))
             for distance, status in ((1, b"ready"), (8, b"pause"))]
    tasks = tuple((fixture(*case), case[2]) for case in cases)
    planned = tuple(profile_for(data) for data, _ in tasks)
    plan = TrialPlan.from_profiles(planned)
    profiles = {name: [] for name in arms}
    for index, (data, target) in enumerate(tasks):
        order = arms[::-1] if index % 2 else arms
        run_pair(cli, facts, env, work, data, target, order, profiles)
    if len(list(root.glob("bx-*/ipc"))) != 2:
        raise ValueError("expected_isolated_sessions")
    # The observer owns the lease so that it can bind conditions before
    # the first command and settle both ledgers after independent grading.
    proof = PairedProtocolProof(
        plan, planned, tuple(profiles["control"]), tuple(profiles["variant"]),
        inputs_isolated=True, independent_verifier=True, interleaved=True,
    )
    report = LocalTrialController(store, broxy_cli=cli, env=env).compare(
        plan=plan, protocol_proof=proof, day=day,
    )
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
