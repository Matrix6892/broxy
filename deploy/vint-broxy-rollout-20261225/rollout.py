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
from config import PROFILES, configured_gate2_socket, render
from pack import GATE, build, digest, payload, require, sums, verify_pack
from probe import challenge, probe, wait_ready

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
_EXTERNAL_UNIT_ERROR = "external Gate unit or overrides"
MAX_QOS_DROPIN_BYTES = 65536
ALLOWED_QOS_DROPIN_KEYS = frozenset({
    "AllowedCPUs",
    "CPUWeight",
    "CPUQuota",
    "IOWeight",
    "MemoryHigh",
    "MemoryMax",
    "MemorySwapMax",
    "Nice",
    "IOSchedulingClass",
    "IOSchedulingPriority",
    "OOMScoreAdjust",
    "TasksMax",
})


def _parse_qos_dropin_bytes(raw):
    require(len(raw) <= MAX_QOS_DROPIN_BYTES, _EXTERNAL_UNIT_ERROR)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(_EXTERNAL_UNIT_ERROR) from error
    require(
        "\x00" not in text
        and "\r" not in text
        and "\ufeff" not in text
        and "\x85" not in text
        and "\u2028" not in text
        and "\u2029" not in text,
        _EXTERNAL_UNIT_ERROR,
    )
    seen_service = False
    seen_keys = set()
    for raw_line in text.split("\n"):
        require(
            all((ord(ch) >= 0x20 and not (0x7F <= ord(ch) <= 0x9F)) or ch == "\t"
                for ch in raw_line),
            _EXTERNAL_UNIT_ERROR,
        )
        require(not raw_line.rstrip(" \t").endswith("\\"), _EXTERNAL_UNIT_ERROR)
        stripped = raw_line.strip(" \t")
        if not stripped or stripped.startswith(("#", ";")):
            continue
        require("\\" not in raw_line, _EXTERNAL_UNIT_ERROR)
        if stripped.startswith("[") or stripped.endswith("]"):
            require(stripped == "[Service]" and not seen_service, _EXTERNAL_UNIT_ERROR)
            seen_service = True
            continue
        require(seen_service, _EXTERNAL_UNIT_ERROR)
        raw_key, sep, raw_val = stripped.partition("=")
        require(sep == "=", _EXTERNAL_UNIT_ERROR)
        key = raw_key.strip(" \t")
        val = raw_val.strip(" \t")
        require(key in ALLOWED_QOS_DROPIN_KEYS and key not in seen_keys, _EXTERNAL_UNIT_ERROR)
        require(
            bool(val)
            and "#" not in val
            and ";" not in val
            and all(0x20 <= ord(ch) <= 0x7E for ch in val),
            _EXTERNAL_UNIT_ERROR,
        )
        seen_keys.add(key)
    require(seen_service and bool(seen_keys), _EXTERNAL_UNIT_ERROR)


def _validate_safe_qos_dropins(dropins_raw, unit_target_path):
    """Fail-closed validator allowing only private QoS-only [Service] drop-ins for UNIT."""
    require(isinstance(dropins_raw, str), _EXTERNAL_UNIT_ERROR)
    unit_path = Path(unit_target_path)
    require(
        unit_path.is_absolute() and ".." not in unit_path.parts and bool(unit_path.name),
        _EXTERNAL_UNIT_ERROR,
    )
    dropin_dir = unit_path.parent / f"{unit_path.name}.d"
    dropin_dir_str = str(dropin_dir)

    reported_names = []
    seen_reported = set()
    if dropins_raw != "":
        require(
            all(
                ord(ch) >= 0x20
                and not (0x7F <= ord(ch) <= 0x9F)
                and (not ch.isspace() or ch == " ")
                for ch in dropins_raw
            ),
            _EXTERNAL_UNIT_ERROR,
        )
        for token in dropins_raw.split(" "):
            require(
                bool(token)
                and token.startswith("/")
                and not token.endswith("/")
                and "//" not in token,
                _EXTERNAL_UNIT_ERROR,
            )
            segments = token.split("/")
            require("." not in segments and ".." not in segments, _EXTERNAL_UNIT_ERROR)
            p = Path(token)
            require(
                p.is_absolute()
                and p.parent == dropin_dir
                and p.name.endswith(".conf")
                and not p.name.startswith(".")
                and token == f"{dropin_dir_str}/{p.name}"
                and p.name not in seen_reported,
                _EXTERNAL_UNIT_ERROR,
            )
            seen_reported.add(p.name)
            reported_names.append(p.name)

    try:
        dir_lstat = os.lstat(dropin_dir)
    except FileNotFoundError:
        require(not reported_names, _EXTERNAL_UNIT_ERROR)
        return True
    except OSError as error:
        raise ValueError(_EXTERNAL_UNIT_ERROR) from error

    euid = os.geteuid()
    require(not unit_path.parent.is_symlink(), _EXTERNAL_UNIT_ERROR)
    require(
        stat.S_ISDIR(dir_lstat.st_mode)
        and dir_lstat.st_uid == euid
        and (dir_lstat.st_mode & 0o022) == 0,
        _EXTERNAL_UNIT_ERROR,
    )

    try:
        dir_fd = os.open(dropin_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as error:
        raise ValueError(_EXTERNAL_UNIT_ERROR) from error

    try:
        dir_st = os.fstat(dir_fd)
        require(
            os.path.samestat(dir_lstat, dir_st)
            and stat.S_ISDIR(dir_st.st_mode)
            and dir_st.st_uid == euid
            and (dir_st.st_mode & 0o022) == 0,
            _EXTERNAL_UNIT_ERROR,
        )
        # Validate both systemd-reported DropInPaths and any on-disk *.conf files
        # not yet loaded via daemon-reload so unsafe drop-ins fail closed early.
        disk_names = sorted(name for name in os.listdir(dir_fd) if name.endswith(".conf"))
        all_names = list(reported_names)
        for name in disk_names:
            if name not in seen_reported:
                all_names.append(name)

        for name in all_names:
            require(
                bool(name)
                and "/" not in name
                and name.endswith(".conf")
                and not name.startswith(".")
                and not any(
                    ch.isspace() or ord(ch) < 0x20 or (0x7F <= ord(ch) <= 0x9F)
                    for ch in name
                ),
                _EXTERNAL_UNIT_ERROR,
            )
            try:
                entry_lstat = os.lstat(name, dir_fd=dir_fd)
            except OSError as error:
                raise ValueError(_EXTERNAL_UNIT_ERROR) from error
            require(
                stat.S_ISREG(entry_lstat.st_mode)
                and entry_lstat.st_uid == euid
                and (entry_lstat.st_mode & 0o022) == 0
                and entry_lstat.st_size <= MAX_QOS_DROPIN_BYTES,
                _EXTERNAL_UNIT_ERROR,
            )
            fd = -1
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
                st = os.fstat(fd)
                require(
                    os.path.samestat(entry_lstat, st)
                    and stat.S_ISREG(st.st_mode)
                    and st.st_uid == euid
                    and (st.st_mode & 0o022) == 0
                    and st.st_size <= MAX_QOS_DROPIN_BYTES,
                    _EXTERNAL_UNIT_ERROR,
                )
                with os.fdopen(fd, "rb") as source:
                    fd = -1
                    raw = source.read(MAX_QOS_DROPIN_BYTES + 1)
            except OSError as error:
                raise ValueError(_EXTERNAL_UNIT_ERROR) from error
            finally:
                if fd >= 0:
                    os.close(fd)
            _parse_qos_dropin_bytes(raw)
    finally:
        os.close(dir_fd)
    return True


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
    return pid


def verify_restored_gate2(sock_path, managed_pid=None):
    require(sock_path.is_absolute(), f"restored gate2_socket must be absolute: {sock_path}")
    require(len(os.fsencode(sock_path)) < 108, f"restored gate2_socket path too long: {sock_path}")
    expected_pid = None
    try:
        sock_meta = sock_path.lstat()
        require(stat.S_ISSOCK(sock_meta.st_mode) and sock_meta.st_uid == os.getuid(),
                "unsafe probe socket")
        if managed_pid is not None:
            try:
                managed_meta = SOCK.lstat()
            except OSError:
                managed_meta = None
            if managed_meta is not None and os.path.samestat(sock_meta, managed_meta):
                expected_pid = managed_pid
        challenge(sock_path, expected_pid)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise ValueError(
            f"restored Gate 2 endpoint readiness failed ({sock_path}): {error} "
            "(transaction state preserved for retry; use 'rollback --force-offline' "
            "only if intentionally rolling back without a live Gate 2 endpoint)"
        ) from error


def snapshot(previous, files):
    require(prop(UNIT, "FragmentPath") in ("", str(TARGETS[UNIT])),
            _EXTERNAL_UNIT_ERROR)
    _validate_safe_qos_dropins(prop(UNIT, "DropInPaths"), TARGETS[UNIT])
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


def checked_backup_folder(folder, expected_sha=None):
    require(not folder.is_symlink() and folder.is_dir(), "unsafe or missing backup folder")
    if expected_sha is not None:
        require(digest(folder / "SHA256SUMS") == expected_sha, "backup manifest damaged")
    else:
        require(read(folder / "SHA256SUMS") is not None, "backup manifest missing")
    require(sums(folder, payload(folder)).encode() == read(folder / "SHA256SUMS"),
            "backup missing or corrupt")
    meta_raw = read(folder / "meta.json")
    require(meta_raw is not None, "backup metadata missing")
    meta = json.loads(meta_raw)
    require(isinstance(meta, dict), "invalid backup metadata")
    present = meta.get("present")
    require(isinstance(present, list) and all(isinstance(k, str) for k in present)
            and set(present) <= TARGETS.keys(), "invalid backup target")
    require(isinstance(meta.get("gate"), bool) and isinstance(meta.get("proxy"), bool),
            "invalid backup service state")
    link = meta.get("link")
    require(link is None or isinstance(link, str), "invalid backup link")
    prev = meta.get("previous")
    require(prev is None or isinstance(prev, dict), "invalid backup previous")
    files = {k: read(folder / k) for k in TARGETS}
    require(sorted(k for k, v in files.items() if v is not None) == present,
            "backup file set mismatch")
    marker = b"present\n" if files["broxy.toml"] is not None else b"absent\n"
    require(read(folder / "backup-state") == marker, "backup-state mismatch")
    return meta, files


def checked_backup(state):
    require(isinstance(state, dict) and isinstance(state.get("backup"), str)
            and re.fullmatch("[0-9a-f]{32}", state["backup"]), "invalid backup ID")
    require(isinstance(state.get("sha256"), str), "invalid backup digest")
    folder = BASE / "backups" / state["backup"]
    return checked_backup_folder(folder, expected_sha=state["sha256"])


def restore(state, *, force_offline=False):
    # Every input, including the previous executable, is checked before stopping anything.
    meta, files = checked_backup(state)
    restored_sock = configured_gate2_socket(files["broxy.toml"])
    target = meta["link"]
    if target:
        old = (BASE / target).resolve(strict=True)
        require(old.parent == RELEASES.resolve(), "invalid backup link")
        verify(old.name)
    if state.get("phase") == "active" and meta["gate"]:
        require(prop(UNIT, "FragmentPath") in ("", str(TARGETS[UNIT])),
                _EXTERNAL_UNIT_ERROR)
        _validate_safe_qos_dropins(prop(UNIT, "DropInPaths"), TARGETS[UNIT])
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
    managed_pid = None
    if meta["gate"]:
        require(prop(UNIT, "FragmentPath") == str(TARGETS[UNIT]),
                _EXTERNAL_UNIT_ERROR)
        _validate_safe_qos_dropins(prop(UNIT, "DropInPaths"), TARGETS[UNIT])
        ctl("start", UNIT)
        managed_pid = ready()
    if restored_sock is not None:
        if force_offline:
            print(
                f"WARNING: --force-offline bypassed restored Gate 2 endpoint readiness probe ({restored_sock})",
                file=sys.stderr,
            )
        else:
            verify_restored_gate2(restored_sock, managed_pid)
    if meta["proxy"]:
        ctl("start", PROXY)
    try:
        require(active(PROXY) == meta["proxy"] and active(UNIT) == meta["gate"],
                "service state restore failed")
        if restored_sock is not None and not force_offline:
            verify_restored_gate2(restored_sock, managed_pid)
    except (Exception, KeyboardInterrupt):
        if meta["proxy"] and prop(PROXY, "LoadState") != "not-found":
            try:
                ctl("stop", PROXY)
            except (OSError, subprocess.SubprocessError) as stop_err:
                print(
                    f"WARNING: failed to stop {PROXY} after post-start rollback verification failure: {stop_err}",
                    file=sys.stderr,
                )
        raise
    if meta["previous"]:
        store(STATE, meta["previous"])
    else:
        STATE.unlink()
        sync_dir(BASE)
    if restored_sock is not None and force_offline:
        print("rollback OK (--force-offline: link, exact bytes and service states restored; Gate 2 endpoint unverified)")
    else:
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
        require(prop(UNIT, "FragmentPath") == str(TARGETS[UNIT]),
                _EXTERNAL_UNIT_ERROR)
        _validate_safe_qos_dropins(prop(UNIT, "DropInPaths"), TARGETS[UNIT])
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


def positive_int(raw):
    if not isinstance(raw, str) or not re.fullmatch(r"[1-9][0-9]*", raw):
        raise argparse.ArgumentTypeError("keep must be a positive integer >= 1")
    return int(raw)


class KeepAction(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, "_keep_seen", False):
            parser.error("duplicate --keep option")
        setattr(namespace, "_keep_seen", True)
        setattr(namespace, self.dest, values)


def add_protected(protected, name, reason):
    protected.setdefault(version(name), set()).add(reason)


def resolve_release_link(raw_link, releases_real, label):
    require(isinstance(raw_link, str) and bool(raw_link) and not raw_link.endswith("/"),
            f"invalid {label}")
    path_obj = Path(raw_link)
    require(".." not in path_obj.parts, f"traversal in {label}")
    candidate = path_obj if path_obj.is_absolute() else (BASE / path_obj)
    require(not candidate.parent.is_symlink(), f"unsafe {label} parent")
    try:
        st = candidate.lstat()
    except OSError as error:
        raise ValueError(f"missing or unsafe {label}") from error
    require(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode), f"unsafe {label} target")
    resolved = candidate.resolve(strict=True)
    require(resolved.parent == releases_real and resolved.name == candidate.name,
            f"foreign {label} path")
    return version(resolved.name)


def scan_releases(releases_real):
    """Validate full sealed payload integrity of every release before GC ranking.

    Newest-release ranking for `--keep N` sorts valid releases descending by
    `(release_dir_mtime_ns, seal_file_mtime_ns, release_name)`. Clock jumps or
    manual `touch` on release/seal timestamps affect recency ordering.
    """
    entries = []
    with os.scandir(RELEASES) as listing:
        for entry in listing:
            st = entry.stat(follow_symlinks=False)
            require(not stat.S_ISLNK(st.st_mode), f"unsafe symlink in releases: {entry.name}")
            require(stat.S_ISDIR(st.st_mode), f"unexpected non-directory in releases: {entry.name}")
            name = version(entry.name)
            path = RELEASES / name
            require(path.resolve(strict=True) == releases_real / name,
                    f"unsafe release path: {name}")
            for child in path.rglob("*"):
                require(not child.is_symlink(), f"unsafe symlink inside release: {name}")
            seal_path = seal(name)
            seal_raw = read(seal_path)
            require(seal_raw is not None, f"unsealed release directory: {name}")
            seal_doc = json.loads(seal_raw)
            require(isinstance(seal_doc, dict)
                    and all(isinstance(seal_doc.get(k), str)
                            for k in ("source", "binary", "runtime", "release")),
                    f"invalid release seal: {name}")
            # Full sealed payload & provenance integrity check (matching `verify`).
            verify_pack(path, seal_doc, quiet=True)
            seal_st = seal_path.lstat()
            entries.append((st.st_mtime_ns, seal_st.st_mtime_ns, name))
    entries.sort(reverse=True)
    return entries


def protect_state_chain(cur, releases_real, protected,
                        root_ver_reason, root_link_reason, chain_reason):
    depth = 0
    seen_backups = set()
    while cur is not None:
        require(isinstance(cur, dict) and cur.get("schema") == 1
                and cur.get("phase") == "active", "invalid rollback chain record")
        require(isinstance(cur.get("version"), str), "invalid rollback chain version")
        add_protected(protected, cur["version"],
                      root_ver_reason if depth == 0 else chain_reason)
        for extra_key in ("active_release", "previous_release"):
            extra_val = cur.get(extra_key)
            if extra_val is not None:
                require(isinstance(extra_val, str), f"invalid {extra_key}")
                add_protected(protected, extra_val, extra_key)
        backup_id = cur.get("backup")
        require(isinstance(backup_id, str) and backup_id not in seen_backups,
                "invalid or cyclic rollback chain")
        seen_backups.add(backup_id)
        meta, _ = checked_backup(cur)
        if meta["link"] is not None:
            require(releases_real is not None, "missing releases directory for backup link")
            prev_ver = resolve_release_link(meta["link"], releases_real, "backup link")
            add_protected(protected, prev_ver,
                          root_link_reason if depth == 0 else chain_reason)
        cur = meta["previous"]
        depth += 1


def scan_all_backups(releases_real, protected):
    """Validate every snapshot under backups/ (including detached ones) and pin its releases."""
    backups_dir = BASE / "backups"
    require(not backups_dir.is_symlink(), "unsafe backups path")
    if not backups_dir.exists():
        return
    require(backups_dir.is_dir(), "unsafe backups path")
    backups_real = backups_dir.resolve(strict=True)
    require(backups_real == BASE.resolve(strict=True) / "backups", "unsafe backups path")
    with os.scandir(backups_dir) as listing:
        for entry in listing:
            st = entry.stat(follow_symlinks=False)
            require(not stat.S_ISLNK(st.st_mode), f"unsafe symlink in backups: {entry.name}")
            require(stat.S_ISDIR(st.st_mode), f"unexpected non-directory in backups: {entry.name}")
            require(re.fullmatch("[0-9a-f]{32}", entry.name),
                    f"invalid backup snapshot ID: {entry.name}")
            folder = backups_dir / entry.name
            require(folder.resolve(strict=True) == backups_real / entry.name,
                    f"unsafe backup snapshot path: {entry.name}")
            meta, _ = checked_backup_folder(folder)
            if meta["link"] is not None:
                require(releases_real is not None,
                        "missing releases directory for backup snapshot link")
                ver = resolve_release_link(meta["link"], releases_real, "backup snapshot link")
                add_protected(protected, ver, "backup_snapshot")
            if meta["previous"] is not None:
                require(releases_real is not None,
                        "missing releases directory for backup snapshot chain")
                protect_state_chain(
                    meta["previous"],
                    releases_real,
                    protected,
                    root_ver_reason="backup_snapshot",
                    root_link_reason="backup_snapshot",
                    chain_reason="backup_snapshot",
                )


def gc_releases(args, state):
    """Prune old unpinned releases under releases/ after full integrity verification.

    Retains: (1) `current` target, (2) every release referenced by `rollout.json`,
    its rollback chain, or ANY snapshot under `backups/`, and (3) the `--keep N`
    most recent valid releases ranked descending by `(dir_mtime_ns, seal_mtime_ns, name)`.
    """
    require(type(args.keep) is int and args.keep >= 1, "keep must be a positive integer >= 1")
    require(type(args.dry_run) is bool, "invalid dry_run flag")
    require(not BASE.is_symlink(), "unsafe base path")
    require(not (BASE / "seals").is_symlink(), "unsafe seals path")
    require(not RELEASES.is_symlink(), "unsafe releases path")
    protected = {}
    if not RELEASES.exists():
        require(state is None, "missing releases directory for rollout state")
        require(not LINK.is_symlink() and not LINK.exists(),
                "missing releases directory for current link")
        scan_all_backups(None, protected)
        require(not protected, "missing releases directory for protected backup release")
        report = dict(action="gc", dry_run=args.dry_run, keep=args.keep, kept=[],
                      protected={}, prune_candidates=[], deleted=[], deleted_count=0)
        print(json.dumps(report, sort_keys=True))
        return
    require(RELEASES.is_dir(), "unsafe releases path")
    releases_real = RELEASES.resolve(strict=True)
    require(releases_real == BASE.resolve(strict=True) / "releases", "unsafe releases path")
    current_ver = None
    if LINK.is_symlink():
        current_ver = resolve_release_link(os.readlink(LINK), releases_real, "current link")
        add_protected(protected, current_ver, "current")
    else:
        require(not LINK.exists(), "current is not a link")
    if state is not None:
        require(state["phase"] == "active", "unfinished transition: rollback first")
        active_ver = version(state["version"])
        require(current_ver == active_ver, "release drift")
        protect_state_chain(
            state,
            releases_real,
            protected,
            root_ver_reason="rollout_active",
            root_link_reason="previous_release",
            chain_reason="rollback_chain",
        )
    scan_all_backups(releases_real, protected)
    entries = scan_releases(releases_real)
    valid_names = {name for _, _, name in entries}
    require(set(protected) <= valid_names, "protected release missing from releases")
    for _, _, name in entries[:args.keep]:
        add_protected(protected, name, "recent")
    kept = sorted(protected)
    prune_candidates = sorted(name for _, _, name in entries if name not in protected)
    deleted = []
    if not args.dry_run:
        for name in prune_candidates:
            target = RELEASES / version(name)
            st = target.lstat()
            require(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode),
                    f"unsafe prune target: {name}")
            require(target.resolve(strict=True) == releases_real / name,
                    f"prune target escaped releases: {name}")
            shutil.rmtree(target)
            deleted.append(name)
        if deleted:
            sync_dir(RELEASES)
    report = {
        "action": "gc",
        "dry_run": args.dry_run,
        "keep": args.keep,
        "kept": kept,
        "protected": {name: sorted(protected[name]) for name in kept},
        "prune_candidates": prune_candidates,
        "deleted": deleted,
        "deleted_count": len(deleted),
    }
    print(json.dumps(report, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    sub = parser.add_subparsers(dest="action", required=True)
    stage_cmd = sub.add_parser("stage", allow_abbrev=False)
    apply_cmd = sub.add_parser("apply", allow_abbrev=False)
    for cmd in (stage_cmd, sub.add_parser("verify", allow_abbrev=False), apply_cmd):
        cmd.add_argument("version", type=version)
    apply_cmd.add_argument("profile", nargs="?", choices=PROFILES)
    for key in ("source", "binary", "runtime"):
        stage_cmd.add_argument(key, type=Path)
    for key in ("source_sha", "binary_sha", "runtime_sha"):
        stage_cmd.add_argument(key)
    rollback_cmd = sub.add_parser("rollback", allow_abbrev=False)
    rollback_cmd.add_argument("--force-offline", action="store_true")
    sub.add_parser("status", allow_abbrev=False)
    gc_cmd = sub.add_parser("gc", allow_abbrev=False)
    gc_cmd.add_argument("--keep", default=2, type=positive_int, action=KeepAction)
    gc_cmd.add_argument("--dry-run", action="store_true")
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
        return restore(state, force_offline=args.force_offline)
    if args.action == "gc":
        return gc_releases(args, state)
    if state:
        checked_backup(state)
        print(f"{state['version']} {state['phase']} backup={state['backup']} integrity OK")
    else:
        print("no pending rollback")
    print(f"gate={prop(UNIT, 'ActiveState')} proxy={prop(PROXY, 'ActiveState')}")
    if state and state["phase"] == "active":
        require(LINK.resolve() == RELEASES.resolve() / version(state["version"]) and active(PROXY),
                "release drift or proxy inactive")
        require(prop(UNIT, "FragmentPath") == str(TARGETS[UNIT]),
                _EXTERNAL_UNIT_ERROR)
        _validate_safe_qos_dropins(prop(UNIT, "DropInPaths"), TARGETS[UNIT])
        ready()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        sys.exit(f"rollout failed: {error}")
