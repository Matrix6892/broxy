"""A short-lived Broxy session with disposable state for synthetic CLI probes."""

import json
import os
from pathlib import Path
import sys
import tempfile
import time


def check_runtime(root):
    # Mirror Workspace::discover. A longer socket path would silently switch
    # to /tmp, outside the sandbox inspected during retirement.
    if len(os.fsencode(root / f"bx-{os.getuid()}-{'0'*24}")) >= 96:
        raise ValueError("shorter_private_tmpdir_required")


def retire(runtime, marker):
    """Remove this lab's marker, then verify its helpers have retired."""
    marker.rmdir()
    deadline = time.monotonic() + 9
    while any(runtime.glob("bx-*/ipc")):
        if time.monotonic() >= deadline:
            raise TimeoutError("session_retirement")
        time.sleep(0.05)


def run_probe(probe, *programs):
    if not all(p.is_absolute() and p.is_file() for p in programs):
        raise ValueError("absolute_cli")
    with tempfile.TemporaryDirectory(prefix="", dir=os.environ["TMPDIR"]) as tmp:
        root = Path(tmp).resolve()
        check_runtime(root)
        work = root / "work"
        marker = work / ".git"
        marker.mkdir(mode=0o700, parents=True)
        env = dict(PATH="/usr/bin:/bin", LC_ALL="C", HOME=str(root), TMPDIR=str(root),
                   XDG_RUNTIME_DIR=str(root), XDG_STATE_HOME=str(root),
                   BROXY_SESSION_MODE="auto", BROXY_FEEDBACK="1", BROXY_EFFICIENCY="1",
                   BROXY_AGENT="1")
        try:
            return probe(*programs, root, work, env)
        finally:
            retire(root, marker)


def main(probe):
    try:
        result = run_probe(probe, *(Path(arg) for arg in sys.argv[1:]))
    except Exception as error:
        # The message may include arguments, paths or handles.
        print(json.dumps({"failed": type(error).__name__}), file=sys.stderr)
        raise SystemExit(1) from None
    print(json.dumps(result, sort_keys=True))
    if result.get("accepted") is False:
        raise SystemExit(3)
