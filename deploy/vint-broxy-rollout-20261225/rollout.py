"""Run only via rollout.sh, which serializes all operations on the home directory."""
import argparse
import errno
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid

KIT = Path(__file__).resolve().parent
sys.path.insert(0, str(KIT))
from config import PROFILES, render
from pack import GATE, build, digest, payload, require, sums, verify_pack
from probe import probe, wait_ready

HOME = Path(os.environ["HOME"])
RUN = Path(os.environ["XDG_RUNTIME_DIR"])
CFG = Path(os.environ.get("XDG_CONFIG_HOME") or HOME / ".config")
BASE = HOME / ".local/share/broxy"
RELEASES = BASE / "releases"
LINK = BASE / "current"
STATE = BASE / "rollout.json"
SOCK = RUN / GATE / "gate2.sock"
UNIT = GATE + ".service"
PROXY = "broxy-proxy.service"
DROP = "broxy-proxy.service.d/20-gate2d.conf"
TARGETS = {"broxy.toml": CFG / "broxy/broxy.toml",
           UNIT: CFG / "systemd/user" / UNIT, DROP: CFG / "systemd/user" / DROP}


def sync_dir(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        try:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
            os.replace(out.name, path)
            sync_dir(path.parent)
        finally:
            Path(out.name).unlink(missing_ok=True)


def store(path, data):
    write(path, (json.dumps(data, sort_keys=True) + "\n").encode())


def read(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError("unexpected state symlink") from error
        raise
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), "expected regular file")
        with os.fdopen(fd, "rb") as source:
            fd = -1
            return source.read()
    finally:
        if fd >= 0:
            os.close(fd)


def switch(target):
    require(not LINK.exists() or LINK.is_symlink(), "current is not a link")
    if target is None:
        LINK.unlink(missing_ok=True)
    else:
        with tempfile.TemporaryDirectory(dir=BASE) as tmp:
            link = Path(tmp) / "current"
            link.symlink_to(target)
            os.replace(link, LINK)
    sync_dir(BASE)


def version(name):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", name), "invalid version")
    return name


def seal(name):
    return BASE / "seals" / (version(name) + ".json")


def stage(args):
    final = RELEASES / args.version
    pin = seal(args.version)
    require(not final.exists() and not final.is_symlink() and read(pin) is None,
            "release already exists, use a new version")
    RELEASES.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(dir=RELEASES, prefix=".stage-"))
    try:
        pins = dict(source=args.source_sha, binary=args.binary_sha, runtime=args.runtime_sha)
        record = build(tmp, final, args.source, args.binary, args.runtime, pins)
        for p in tmp.rglob("*"):
            if p.is_file():
                p.chmod(0o500 if p.name == GATE else 0o400)
        tmp.rename(final)
        sync_dir(RELEASES)
        store(pin, record)
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)
    print(f"staged {args.version} release SHA-256 {record['release']}")


def verify(name):
    root = RELEASES / version(name)
    verify_pack(root, json.loads(read(seal(name)) or b"{}"))
    probe(root, RUN)


def ctl(*args):
    return subprocess.run(["systemctl", "--user", *args], check=True, text=True,
                          stdout=subprocess.PIPE, timeout=45).stdout.strip()


def prop(unit, key):
    return ctl("show", unit, "-p", key, "--value")


def active(unit):
    state = prop(unit, "ActiveState")
    require(state in ("active", "inactive"), f"{unit} is {state}")
    return state == "active"


def ready():
    require(active(UNIT), "gate not active")
    pid = int(prop(UNIT, "MainPID"))
    require(pid > 0 and Path(f"/proc/{pid}/exe").samefile(LINK / GATE), "wrong service binary")
    wait_ready(SOCK, pid)


def snapshot(previous, files):
    require(prop(UNIT, "FragmentPath") in ("", str(TARGETS[UNIT]))
            and not prop(UNIT, "DropInPaths"), "external Gate unit or overrides")
    require(prop(PROXY, "FragmentPath"), "proxy unit missing")
    gate = active(UNIT)
    link = os.readlink(LINK) if LINK.is_symlink() else None
    require(not LINK.exists() or link, "invalid current link")
    require(not gate or (files[UNIT] and link), "unmanaged active gate")
    if link:
        require(LINK.resolve(strict=True).parent == RELEASES.resolve(), "foreign release path")
        verify(LINK.resolve().name)
    name = uuid.uuid4().hex
    backup = BASE / "backups" / name
    meta = dict(previous=previous, link=link, gate=gate, proxy=active(PROXY),
                present=sorted(k for k, v in files.items() if v is not None))
    marker = b"present\n" if files["broxy.toml"] is not None else b"absent\n"
    with tempfile.TemporaryDirectory(dir=BASE) as tmp:
        folder = Path(tmp) / "snapshot"
        folder.mkdir()
        for key in meta["present"]:
            write(folder / key, files[key])
        write(folder / "backup-state", marker)
        store(folder / "meta.json", meta)
        write(folder / "SHA256SUMS", sums(folder, payload(folder)).encode())
        backup.parent.mkdir(exist_ok=True)
        folder.rename(backup)
        sync_dir(backup.parent)
    print(f"backup-state={marker.decode().strip()} snapshot={name}")
    return dict(backup=name, sha256=digest(backup / "SHA256SUMS"))


def checked_backup(state):
    require(re.fullmatch("[0-9a-f]{32}", state["backup"]), "invalid backup ID")
    folder = BASE / "backups" / state["backup"]
    require(not folder.is_symlink() and digest(folder / "SHA256SUMS") == state["sha256"],
            "backup manifest damaged")
    require(sums(folder, payload(folder)).encode() == read(folder / "SHA256SUMS"),
            "backup missing or corrupt")
    meta = json.loads(read(folder / "meta.json"))
    require(set(meta["present"]) <= TARGETS.keys(), "invalid backup target")
    files = {k: read(folder / k) for k in TARGETS}
    require(sorted(k for k, v in files.items() if v is not None) == meta["present"],
            "backup file set mismatch")
    marker = b"present\n" if files["broxy.toml"] is not None else b"absent\n"
    require(read(folder / "backup-state") == marker, "backup-state mismatch")
    return meta, files


def restore(state):
    # Every input, including the previous executable, is checked before stopping anything.
    meta, files = checked_backup(state)
    target = meta["link"]
    if target:
        old = (BASE / target).resolve(strict=True)
        require(old.parent == RELEASES.resolve(), "invalid backup link")
        verify(old.name)
    store(STATE, dict(state, phase="restoring"))
    if prop(PROXY, "LoadState") != "not-found":
        ctl("stop", PROXY)
    if prop(UNIT, "LoadState") != "not-found":
        ctl("stop", UNIT)
    switch(target)
    for key, path in TARGETS.items():
        if files[key] is None:
            path.unlink(missing_ok=True)
        else:
            write(path, files[key])
        require(read(path) == files[key], f"restore failed: {key}")
    require((os.readlink(LINK) if LINK.is_symlink() else None) == target, "link restore failed")
    ctl("daemon-reload")
    if meta["gate"]:
        ctl("start", UNIT)
        ready()
    if meta["proxy"]:
        ctl("start", PROXY)
    require(active(PROXY) == meta["proxy"] and active(UNIT) == meta["gate"],
            "service state restore failed")
    if meta["previous"]:
        store(STATE, meta["previous"])
    else:
        STATE.unlink()
        sync_dir(BASE)
    print("rollback OK: link, exact bytes and service states restored")


def apply(args, previous):
    if previous:
        checked_backup(previous)
        require(previous["phase"] == "active", "unfinished transition: rollback first")
        require(LINK.resolve() == RELEASES.resolve() / version(previous["version"]), "release drift")
        require(previous["version"] != args.version, "already applied")
    verify(args.version)
    files = {k: read(p) for k, p in TARGETS.items()}
    config = render(KIT, files["broxy.toml"], SOCK, args.profile)
    state = dict(snapshot(previous, files), schema=1, version=args.version, phase="applying")
    checked_backup(state)
    require(files == {k: read(p) for k, p in TARGETS.items()}, "concurrent config change")
    store(STATE, state)
    try:
        switch(RELEASES / args.version)
        for key, path in TARGETS.items():
            write(path, config if key == "broxy.toml" else (KIT / key).read_bytes())
        ctl("daemon-reload")
        ctl("restart", UNIT)
        ready()
        ctl("restart", PROXY)
        require(active(PROXY), "proxy not active")
        ready()
        store(STATE, dict(state, phase="active"))
    except (Exception, KeyboardInterrupt):
        print("apply failed, restoring verified snapshot", file=sys.stderr)
        restore(state)
        raise
    print(f"apply {args.version} OK")


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="action", required=True)
    stage_cmd = sub.add_parser("stage")
    apply_cmd = sub.add_parser("apply")
    for cmd in (stage_cmd, sub.add_parser("verify"), apply_cmd):
        cmd.add_argument("version", type=version)
    apply_cmd.add_argument("profile", nargs="?", choices=PROFILES)
    for key in ("source", "binary", "runtime"):
        stage_cmd.add_argument(key, type=Path)
    for key in ("source_sha", "binary_sha", "runtime_sha"):
        stage_cmd.add_argument(key)
    sub.add_parser("rollback")
    sub.add_parser("status")
    args = parser.parse_args()
    run_meta = RUN.lstat() if RUN.is_absolute() else None
    require(os.getuid() != 0 and all(p.is_absolute() for p in (HOME, CFG, RUN))
            and run_meta is not None and stat.S_ISDIR(run_meta.st_mode)
            and run_meta.st_uid == os.getuid() and run_meta.st_mode & 0o077 == 0
            and HOME.stat().st_uid == os.getuid(),
            "expected private XDG_RUNTIME_DIR and non-root user")
    require(len(os.fsencode(SOCK)) < 108, "socket path too long")
    if args.action == "stage":
        return stage(args)
    if args.action == "verify":
        return verify(args.version)
    raw = read(STATE)
    state = None
    if raw is not None:
        state = json.loads(raw)
        require(isinstance(state, dict) and state.get("schema") == 1
                and state.get("phase") in ("applying", "active", "restoring"),
                "invalid transaction record")
    if args.action == "apply":
        return apply(args, state)
    if args.action == "rollback":
        require(state, "no pending rollback")
        return restore(state)
    if state:
        checked_backup(state)
        print(f"{state['version']} {state['phase']} backup={state['backup']} integrity OK")
    else:
        print("no pending rollback")
    print(f"gate={prop(UNIT, 'ActiveState')} proxy={prop(PROXY, 'ActiveState')}")
    if state and state["phase"] == "active":
        require(LINK.resolve() == RELEASES.resolve() / version(state["version"]) and active(PROXY),
                "release drift or proxy inactive")
        ready()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        sys.exit(f"rollout failed: {error}")
