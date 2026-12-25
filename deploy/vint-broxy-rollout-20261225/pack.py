"""Immutable R4 release and provenance checks. Inputs have independent operator pins."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat

ROLES = ("student", "teacher")
DYNAMIC = {"model.onnx", "tokenizer.json", "policy.json", "parity4.json"}
STATIC = {"static/model.onnx", "static/tokenizer.json", "static/policy.json"}
GATE = "broxy-gate2d"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def open_regular(path, label):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise ValueError(f"missing or unsafe {label}: {path.name}") from error
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), f"missing or unsafe {label}: {path.name}")
        return os.fdopen(fd, "rb")
    except Exception:
        os.close(fd)
        raise


def digest(path):
    with open_regular(path, "file") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def manifest(path):
    result = {}
    for line in path.read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_.+/-]+)", line)
        require(match, f"invalid digest entry in {path.name}")
        sha, name = match.groups()
        require(name not in result and not name.startswith("/") and ".." not in name.split("/"),
                f"invalid or duplicate name in {path.name}")
        result[name] = sha
    require(result, "empty manifest")
    return result


def sums(folder, names):
    return "".join(f"{digest(folder / name)}  {name}\n" for name in sorted(names))


def payload(root):
    files = set()
    for p in root.rglob("*"):
        require(not p.is_symlink(), "symlink inside immutable data")
        if not p.is_dir():
            require(p.is_file(), "unexpected non-file")
            files.add(p.relative_to(root).as_posix())
    return files - {"SHA256SUMS"}


def copy_pinned(src, dst, sha):
    with open_regular(src, "source") as source, dst.open("wb") as target:
        shutil.copyfileobj(source, target)
    require(digest(dst) == sha, f"digest mismatch: {src.name}")


def relocated_policy(src, final):
    policy = json.loads(src.read_bytes())
    policy["runtime"] = str(final / "libonnxruntime.so")
    for role, model in zip(ROLES, policy["models"], strict=True):
        require(Path(model["folder"]).name == role, "unexpected role order")
        model["folder"] = str(final / "models" / role)
    return json.dumps(policy, indent=2) + "\n"


def build(tmp, final, source, binary, runtime, pins):
    proof = tmp / "provenance"
    proof.mkdir()
    copy_pinned(source / "SHA256SUMS", proof / "source.sha256", pins["source"])
    original = manifest(proof / "source.sha256")
    copy_pinned(binary, tmp / GATE, pins["binary"])
    (tmp / GATE).chmod(0o500)
    copy_pinned(runtime, tmp / "libonnxruntime.so", pins["runtime"])
    copy_pinned(source / "policy.json", proof / "policy.json", original["policy.json"])
    for role in ROLES:
        rel = f"models/{role}"
        dst = tmp / rel
        dst.mkdir(parents=True)
        export = proof / f"{role}.export.sha256"
        copy_pinned(source / rel / "outputs.sha256", export, original[f"{rel}/outputs.sha256"])
        full = manifest(export)
        require(set(full) in (DYNAMIC, DYNAMIC | STATIC), "unexpected export set")
        for name in DYNAMIC:
            copy_pinned(source / rel / name, dst / name, full[name])
            require(full[name] == original[f"{rel}/{name}"], "source/export mismatch")
        (dst / "outputs.sha256").write_text(sums(dst, DYNAMIC))
    (tmp / "policy.json").write_text(relocated_policy(proof / "policy.json", final))
    (tmp / "SHA256SUMS").write_text(sums(tmp, payload(tmp)))
    return dict(pins, release=digest(tmp / "SHA256SUMS"))


def verify_pack(root, seal, quiet=False):
    require(root.is_dir() and not root.is_symlink(), "unsafe or missing release")
    require(digest(root / "SHA256SUMS") == seal["release"], "release manifest changed")
    files = manifest(root / "SHA256SUMS")
    require(set(files) == payload(root), "incomplete release or unexpected files")
    for name, sha in files.items():
        require(digest(root / name) == sha, f"release mismatch: {name}")
    proof = root / "provenance"
    require(files[GATE] == seal["binary"] and files["libonnxruntime.so"] == seal["runtime"]
            and files["provenance/source.sha256"] == seal["source"], "pin mismatch")
    original = manifest(proof / "source.sha256")
    require(files["provenance/policy.json"] == original["policy.json"]
            and (root / "policy.json").read_text() == relocated_policy(proof / "policy.json", root),
            "policy provenance mismatch")
    for role in ROLES:
        rel = f"models/{role}"
        export = proof / f"{role}.export.sha256"
        require(digest(export) == original[f"{rel}/outputs.sha256"], "export digest mismatch")
        full = manifest(export)
        dynamic = manifest(root / rel / "outputs.sha256")
        require(set(dynamic) == DYNAMIC, "invalid dynamic set")
        for name, sha in dynamic.items():
            key = f"{rel}/{name}"
            require(sha == full[name] == original[key] == files[key], f"broken link: {key}")
    if not quiet:
        print("dynamic 2 x 4 SHA-256 + source exports + policy + binary + runtime OK")
