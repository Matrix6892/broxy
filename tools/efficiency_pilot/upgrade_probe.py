"""Exercise old and new Broxy on the same synthetic history and live reference.

Run in a disposable RAMshift slot with two absolute CLI paths (old first).
No existing session, command input or state directory is used.
"""

from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pilot
import lab_session


def require(ok, condition):
    if not ok:
        raise ValueError(condition)


def reference(data):
    match = re.search(rb"\{\{ref:log_[a-zA-Z0-9_]+\}\}", data)
    require(match is not None, "no_reference")
    return match[0].decode("ascii")


def verify_lookup(op, data):
    expected = {
        "facts": (b"313: [event marker01] status=ok\n"
                  b"314: [proof marker01] value=cobalt\n"),
        "grep": (b"312: line 311 filler for the lookup checkpoint\n"
                 b"313: event marker01 status=ok\n"
                 b"314: proof marker01 value=cobalt\n"),
    }
    require(data == expected[op], "incomplete_or_wrong_lookup")


def verify_recovered_line(page):
    require(page.stdout == b"1: result_192\n" and page.stderr == b"", "lost_result")


@contextmanager
def primary_lock(directory, held):
    if not held:
        yield
        return
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def verify_views(views, index, sizes):
    # Each writer performs the same two queries. Legacy writes have no
    # provenance even when this independent client knows the original query.
    observed = index // 2
    require(views["status"] == ("partial" if observed else "unavailable"), "wrong_coverage")
    combined = sum(sizes.values())
    expected = {
        "total_views": (2 * index, index * combined),
        "unattributed": (2 * (index - observed), (index - observed) * combined),
        "log_facts": (observed, observed * sizes["facts"]),
        "log_facts_projected": (observed, observed * sizes["facts"]),
        "log_facts_key_only": (0, 0),
        "grep_view": (observed, observed * sizes["grep"]),
    }
    for name, (calls, size) in expected.items():
        row = views[name]
        require(row["calls"] == row["complete"] == calls and row["output_bytes"] == size,
                "wrong_lookup_attribution")
        if name not in ("total_views", "unattributed"):
            require(row["forced_rework_calls"] == calls, "wrong_lookup_purpose")


def verify_notices(report, *, both_closed, prior_loss=False):
    """Prove the successful and failed attempts separately, before taking sums."""
    recovery = report["recovery"]
    require(recovery["status"] == ("partial" if prior_loss else "complete"), "notice_coverage")
    counts = recovery["counts"]
    require(counts["events"] == counts["child_zero_events"] == 1 + int(both_closed),
            "recovery_count")
    metrics = recovery["metrics"]
    require(metrics["unattributed_events"] == metrics["child_zero_unattributed_events"]
            == int(prior_loss), "legacy_notice_guess")
    require(metrics["child_zero_notice_written"] == 1, "notice_written")
    require(metrics["child_zero_notice_write_lost"] == int(both_closed),
            "notice_lost")
    require(metrics["notice_reader_closed_total"] == int(both_closed),
            "wrong_delivery_failure")


def exercise(old, new, root, work, env):
    # Use actual CLI executables, not two launchers pointing at one binary.
    require(hashlib.sha256(old.read_bytes()).digest() != hashlib.sha256(new.read_bytes()).digest(),
            "identical_programs")

    def run(cli, *args, action="start", stdout=subprocess.PIPE, stderr=subprocess.PIPE):
        return subprocess.run([cli, *args], cwd=work, timeout=12, check=True,
                              env=dict(env, BROXY_EFFICIENCY_ACTION=action),
                              stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr)

    def windows(cli):
        periods, storage = pilot.efficiency_windows(
            root, {"PILOT_BROXY": str(cli)}, int(time.time()) // 86400
        )
        require(storage["status"] == "best_effort", "storage_loss")
        for period in ("last_7_days", "last_30_days"):
            report = periods[period]
            rows, volumes = pilot.read_counts(report)
            pilot.measured(report, rows, volumes, pilot.read_rework(report, rows))
            yield report

    def window(cli):
        week, month = windows(cli)
        require(week == month, "window_disagreement")
        return month

    rows = [f"line {i} filler for the lookup checkpoint\n" for i in range(600)]
    rows[312:314] = ["event marker01 status=ok\n", "proof marker01 value=cobalt\n"]
    (work / "fixture").write_text("".join(rows), encoding="utf-8")
    first = run(old, "run", "--", "cat", "fixture")
    handle = reference(first.stdout)
    byte_count = 0
    sizes = {}
    directory = root / "broxy" / "feedback"
    for index, cli in enumerate((old, new, old, new) * 2, 1):
        with primary_lock(directory, index > 4):
            for query in (("facts", "--field", "status", "--field", "value", handle, "marker01"),
                          ("grep", "-C", "1", handle, "event marker01")):
                read = run(cli, "log", *query, action="read:missing_detail")
                require(not read.stderr, "lookup_notice")
                verify_lookup(query[0], read.stdout)
                byte_count += len(read.stdout)
                sizes[query[0]] = len(read.stdout)
        # The older observer must still be able to read the latest history.
        for reader in (old, new):
            report = window(reader)
            spills = report["storage"]["efficiency"]["fallback_writes"]
            require(spills == 2 * max(index - 4, 0), "wrong_fallback_count")
            metrics = report["metrics"]
            if reader == new:
                verify_views(metrics["log_views"], index, sizes)
            group = metrics["logs"]
            require(group["calls"] == group["complete"] == 2 * index, "log_total")
            require(group["output_bytes"] == byte_count, "log_volume")

    # Break only stdout, then both channels. A notice that could not be
    # written must never be treated as a recovered result. Never replay.
    # Roll back for one final failure. Old writers record the failure only.
    # Neither the notification nor its delivery can be reconstructed from it.
    for channel in ("stdout", "both", "legacy"):
        read_fd, closed = os.pipe()
        os.close(read_fd)
        try:
            failed = run(old if channel == "legacy" else new, "run", "--", "sh", "-c",
                         f"printf x >> {channel}; echo result_192",
                         stdout=closed, stderr=closed if channel == "both" else subprocess.PIPE)
        finally:
            os.close(closed)
        if channel == "stdout":
            page = run(new, "log", "slice", reference(failed.stderr), "1..1",
                       action="read:missing_detail")
            verify_recovered_line(page)
        require((work / channel).read_bytes() == b"x", "effect_count")
        verify_notices(window(new), both_closed=channel != "stdout", prior_loss=channel == "legacy")

    for reader in (old, new):
        report = window(reader)
        require(report["counts"]["child_zero_and_output_failed"] == 3, "failure_total")
        require(report["metrics"]["logs"]["calls"] == 17, "recovery_total")
        require(report["metrics"]["pairs"]["calls"] == 4, "execution_total")
    for channel in ("stdout", "both", "legacy"):
        require((work / channel).read_bytes() == b"x", "late_effect")
    for path in directory.glob("*.json"):
        require(all(value not in path.read_bytes() for value in
                    (b"marker01", b"cobalt", b"result_192", handle.encode())), "private_value")
    return {"alternating_writers": 8, "lookup_bytes": byte_count, "lookup_calls": 16,
            "observed_grep": 4, "observed_facts": 4, "unattributed_views": 8,
            "overflow_reads": 8,
            "independent_effects": 3, "recovered_by_reference": 1, "both_closed": 1,
            "legacy_unattributed": 1,
            "notices_written": 1, "notices_lost": 1}


if __name__ == "__main__":
    lab_session.main(exercise)
