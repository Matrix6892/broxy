"""Gate 2 readiness uses the same harmless text as broxy doctor."""
import json
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
import tempfile
import time
import uuid

from pack import GATE, require

PROTOCOL = "broxy.gate2.v1"


class SocketModePending(OSError):
    """Transient bind()-to-chmod(0600) startup window on an owner-only 0700 socket."""


def challenge(sock, expected_pid=None):
    meta = sock.lstat()
    require(stat.S_ISSOCK(meta.st_mode) and meta.st_uid == os.getuid(), "unsafe probe socket")
    mode = stat.S_IMODE(meta.st_mode)
    if mode == 0o700:
        raise SocketModePending("probe socket awaiting chmod 0600")
    require(mode == 0o600, "unsafe probe socket")
    request = dict(protocol=PROTOCOL, request_id=uuid.uuid4().hex,
                   text="OK 2026-01-01 60.01 22%", max_output_tokens=256)
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(2)
        conn.connect(str(sock))
        pid, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if expected_pid is None:
            require(uid == os.getuid() and pid > 0, "wrong peer")
        else:
            require(uid == os.getuid() and pid == expected_pid, "wrong peer")
        conn.sendall(json.dumps(request).encode() + b"\n")
        conn.shutdown(socket.SHUT_WR)
        with conn.makefile("rb") as reply:
            data = reply.read(65537)
    require(len(data) <= 65536, "oversized reply")
    answer = json.loads(data)
    expected = dict(protocol=PROTOCOL, request_id=request["request_id"], verdict="safe")
    require(answer in (expected, dict(expected, spans=[])), "invalid Gate 2 challenge")
    if expected_pid is None:
        print(f"{PROTOCOL} safe, request_id and peer UID verified")
    else:
        print(f"{PROTOCOL} safe, request_id and peer PID verified")


def wait_ready(sock, pid, process=None):
    until = time.monotonic() + 25
    while True:
        if process is not None:
            require(process.poll() is None, "probe exited before readiness")
        try:
            challenge(sock, pid)
            return
        except (FileNotFoundError, ConnectionRefusedError, SocketModePending):
            require(time.monotonic() < until, "socket readiness timeout")
            time.sleep(0.1)


def probe(root, runtime_dir):
    exe, policy = root / GATE, root / "policy.json"
    subprocess.run([exe, "check-policy", policy], timeout=30, check=True)
    print("broxy-gate2d check-policy OK")
    with tempfile.TemporaryDirectory(dir=runtime_dir, prefix="probe-") as temp:
        sock = Path(temp) / "g.sock"
        proc = subprocess.Popen([exe, "serve-policy", policy, sock])
        try:
            wait_ready(sock, proc.pid, proc)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
