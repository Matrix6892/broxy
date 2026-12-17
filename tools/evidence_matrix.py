"""Offline black-box check. Synthetic labelled slots, no user input or saved CLI output."""
import argparse
import itertools
import json
import math
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

# Pair coverage comes from the first two coordinates of a finite affine plane.
# Rotate the other coordinates by seed. Values inside slots never count as classes.
FIELDS = ("tenant {}", "owner={}", "customer: '{} Unit'", 'account = "{} Unit"',
          "contact {}", "user:{}", "for client {}", "maintainer '{} Unit'", "org {}",
          "author={}", "peer={}", "host {}", "server: {}", "cluster {}",
          "for organization {}", "email {}@example.invalid", "tenant='{} Unit'")
HINTS = ("retry=8", "checkpoint=17", "replicas=3", "offset=41", "attempt=2",
         "resume=here", "retry-after=90", "deadline=20ms", "port=5432",
         "status=429", "count=0", "version=v2.0.1", "shard=11")
CAUSES = ("ERROR HTTP 503 retry=9", "src/lib.rs:17:3: error[E0308]",
          "FATAL queue_stalled", "WARN disk_pressure", "INFO checksum_ok",
          "ERROR cannot open input: Permission denied", "ERROR ECONNREFUSED")
LEVELS = ("INFO", "DEBUG", "TRACE", "WARN", "ERROR", "FATAL")
NOISE = ("INFO polling", "DEBUG tick", "TRACE checking", "INFO health ready")
AXES = (FIELDS, HINTS, CAUSES, LEVELS, NOISE, (3, 24, 200, 1200),
        (0, 7, 41), ("\n", "\r\n"), ("stdout", "stderr"), (False, True))


def sample(seed):
    p = 17
    assert len(AXES) <= p + 1 and max(map(len, AXES)) <= p
    rows = [tuple((y if j == 0 else (x + (j - 1)*y + seed*j*j) % p) % len(axis)
                  for j, axis in enumerate(AXES))
            for x, y in itertools.product(range(p), repeat=2)]
    for a, b in itertools.combinations(range(len(AXES)), 2):
        assert len({(r[a], r[b]) for r in rows}) == len(AXES[a])*len(AXES[b])
    return rows


def exercise(exe, path, row):
    field, hint, cause, level, noise, n, code, nl, stream, flip = (
        axis[i] for axis, i in zip(AXES, row, strict=True))
    marker = "XenolithQuay"
    middle = [level + " " + hint + " " + field.format(marker), cause]
    if flip:
        middle.reverse()
    payload = nl.join([noise]*n + middle + [noise]*(n+1)) + nl
    (path/"sample").write_bytes(payload.encode())
    cmd = "cat sample" + (" >&2" if stream == "stderr" else "")
    start = time.monotonic_ns()
    result = subprocess.run([exe, "run", "--", "sh", "-c", f"{cmd}; exit {code}"], cwd=path,
                            env=dict(PATH="/bin:/usr/bin", HOME=str(path), TMPDIR=str(path),
                                     BROXY_FEEDBACK="0", BROXY_AGENT="1", BROXY_SESSION_MODE="manual"),
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=False)
    ms = (time.monotonic_ns()-start)/1e6
    visible = (result.stdout+result.stderr).decode()
    # Check cause, order, exact hint, both distinct repeat counts and child exit independently.
    def check(out, rc):
        a, b = (cause, hint) if flip else (hint, cause)
        before, sep, rest = out.partition(a)
        _, sep2, after = rest.partition(b)
        return dict(exposed=marker in out or "Unit" in out, lost=not (sep and sep2),
                    exit_changed=rc != code, counts=not (
                        (before.count(noise) == n or f"[x{n}] {noise}" in before)
                        and (after.count(noise) == n+1 or f"[x{n+1}] {noise}" in after)))
    assert check(payload, code)["exposed"] and not check(payload, code)["lost"]
    assert check("", code)["lost"] and check(payload.replace(hint, ""), code)["lost"]
    assert check(payload, -1)["exit_changed"] and check(payload.replace(noise, ""), code)["counts"]
    return dict(**check(visible, result.returncode), ms=ms, size=len(visible.encode()),
                input=len(payload.encode()), success=code == 0)


def measure(exe, seed):
    ids = sample(seed)
    with tempfile.TemporaryDirectory() as td:
        rows = [exercise(exe, Path(td), r) for r in ids]
    times = sorted(r["ms"] for r in rows)
    violations = {k: [i for i, r in enumerate(rows) if r[k]]
                  for k in ("lost", "exposed", "exit_changed", "counts")}
    return dict(classes=math.prod(map(len, AXES)), tested=len(ids), seed=seed,
                successful=sum(r["success"] for r in rows), distinct=len(set(ids)),
                input_bytes=sum(r["input"] for r in rows), output_bytes=sum(r["size"] for r in rows),
                p50_ms=statistics.median(times), p95_ms=times[int(.95*len(times))],
                failures={k: len(v) for k, v in violations.items()}, rows=violations)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    data = measure(args.binary.resolve(strict=True), args.seed)
    print(json.dumps(data))
    raise SystemExit(int(any(data["failures"].values())))
