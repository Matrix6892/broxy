"""Expand only aggregate Broxy counters into synthetic, local black-box checks.

Pipe "broxy feedback report" on stdin. Positional arguments are trusted CLI
executables to compare, in order. Only the last build must pass. No shell,
customer paths, commands, log text, secrets or project names come from the report.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import tempfile
import time


def profile():
    source = sys.stdin.buffer.read(65537)
    if len(source) > 65536:
        raise ValueError("report exceeds 64 KiB")
    report = json.loads(source)
    week = report["last_7_days"]
    usage, impact = week["usage"], week["impact"]
    def count(d, field):
        n = d.get(field, 0)
        if type(n) is not int or not 0 <= n <= 2**64 - 1:
            raise ValueError("expected an unsigned counter")
        return n
    calls = {k: count(usage.get(k, {}), "calls")
             for k in ("scan", "raw", "run", "log", "precision", "snapshot")}
    sizes = {128, 256, 257, 8192}
    for day in list(report["days"].values())[-30:]:
        row = day.get("impact", {})
        pairs = count(row, "pairs")
        if pairs:
            sizes.add(min(8192, max(32, count(row, "input_bytes") // pairs)))
    # Keep rare failures in the sample even on a low-volume day.
    return dict(sizes=sorted(sizes), dominant=max(calls, key=calls.get),
                repeat=min(256, max(8, count(impact, "log_read_bytes") // max(1, calls["log"]) // 32)),
                privacy=bool(count(impact, "privacy_marks") or count(week["bugs"], "privacy-miss")),
                precision=bool(count(impact, "identifier_marks") or calls["precision"]),
                expansion=bool(count(impact, "expanded")),
                snapshot=bool(calls["snapshot"]),
                errors=[k for k in calls if count(usage.get(k, {}), "errors")])


def run(exe, profile):
    failures, sizes, checks, exposures = {}, {}, {}, {}
    def canary(label, marker, output):
        if marker in output:
            exposures[label] = exposures.get(label, 0) + 1
            return False
        return True
    def check(label, passed, out=b""):
        checks[label] = checks.get(label, 0) + 1
        if not passed:
            failures.setdefault(label, []).append(checks[label])
        sizes[label] = sizes.get(label, 0) + len(out)

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        repo = base/"work"
        repo.mkdir()
        marker = repo/".git"
        marker.mkdir()  # Same disposable workspace marker as tests/auto_session.rs
        env = dict(PATH="/bin:/usr/bin", HOME=tmp, XDG_RUNTIME_DIR=tmp, TMPDIR=tmp,
                   BROXY_AGENT="1", BROXY_FEEDBACK="1", BROXY_CHAT_ID="synthetic")
        def call(*args, data=b"", local=False):
            p = subprocess.run([exe, *args], input=data, capture_output=True,
                               env=env, cwd=base if local else repo, timeout=12)
            return p.returncode, p.stdout, p.stderr
        try:
            raw = ("run", "--raw", "--stdin", "--exec", "--", "cat")
            for n in profile["sizes"]:
                prefix = b"." * n + b" "
                if profile["privacy"]:
                    for tail, marker_bytes in [
                        (b"host=PrivateBox:443", b"PrivateBox"),
                        (b"/home/PrivateLogin/src.rs:8", b"PrivateLogin"),
                        (b"X-API-\x1b[31mKey: z91\x1b[0m", b"z91"),
                        (b"[2001:db8::1234]:443", b"2001:db8")]:
                        for label, args in (("scan", ("scan",)), ("raw", raw)):
                            code, out, err = call(*args, data=prefix+tail+b" HTTP 502\n")
                            hidden = canary(label, marker_bytes, out+err)
                            check(label, not code and hidden and
                                  out.startswith(prefix) and out.endswith(b" HTTP 502\n"), out)
                if profile["expansion"]:
                    src = b"INFO cache hit\n" * n + b"ERROR v2.0.1.4 localhost:8080\n"
                    code, out, err = call("scan", data=src)
                    check("repeats", not code and out == f"[x{n}] ".encode()+b"INFO cache hit\nERROR v2.0.1.4 localhost:8080\n", out)
                    code, out, err = call(*raw, data=src)
                    check("exact", not code and out==src, out)
            if profile["privacy"]:
                for key in ("token", "clientSecret", "owner", "displayName", "username"):
                    for depth in range(3):
                        doc = {key:"z91","status":503,"note":"keep"}
                        for _ in range(depth):
                            doc = {"content":json.dumps(doc)}
                        data = (json.dumps(doc,indent=2)+"\n").encode()
                        (repo/"fixture").write_bytes(data)
                        for route,args in (("offline",("scan",)), ("online",("scan",)),
                                           ("run",("run","--","cat","fixture")), ("raw-json",raw)):
                            code,out,err = call(*args,data=data,local=route=="offline")
                            try:
                                obj=json.loads(out)
                                for _ in range(depth):
                                    obj=json.loads(obj["content"])
                                ok = obj[key].startswith("{{ref:sec_") and obj["status"]==503 and obj["note"]=="keep"
                            except (ValueError,KeyError,TypeError,AttributeError):
                                ok=False
                            hidden = canary(route, b"z91", out+err)
                            check(route, ok and not code and hidden and out.count(b"\n")==data.count(b"\n"),out)
                # Exercise the old read boundary and the hard agent document limit.
                template = json.dumps({"message":"","content":json.dumps({"clientSecret":"z91"})})
                for size in (16383, 16384, 16385, 65536, 1048576, 1048577):
                    data = template.replace('""', '"' + "."*(size-len(template)) + '"', 1).encode()
                    code, out, err = call(*raw, data=data)
                    hidden = canary("raw-bound", b"z91", out+err)
                    if size <= 1048576:
                        ok = not code and b"{{ref:sec_" in out and out.startswith(b'{"message": "...')
                    else:
                        ok = code == 2 and not out and b"JSON" in err
                    check("raw-bound", hidden and ok, out)
            # The same digest is safe to compare in one role and private in another.
            if profile["privacy"] and profile["precision"]:
                digest = hashlib.sha256(b"abc").hexdigest()
                for role in ("password", "client_secret", "apiKey", "access_token"):
                    body = json.dumps({role: digest, "checksum": digest, "label": "build"}).encode()
                    code, out, err = call("scan", data=body)
                    hidden = canary("roles", digest.encode(), out+err)
                    try:
                        parsed = json.loads(out)
                        ok = (parsed[role].startswith("{{ref:sec_") and
                              parsed["checksum"].startswith("{{ref:sha_") and parsed["label"] == "build")
                    except (ValueError, KeyError, TypeError, AttributeError):
                        ok = False
                    check("roles", hidden and not code and ok, out)
            if profile["precision"]:
                (repo/"hash").write_bytes(b"abc")
                sha=hashlib.sha256(b"abc").hexdigest()
                code, ref, err=call("scan",data=sha.encode())
                check("digest",not code and ref.startswith(b"{{ref:sha_") and b"|" not in ref,ref)
                if ref.startswith(b"{{ref:sha_"):
                    for args in [("eq",ref,sha),("verify-file","hash",ref)]:
                        code,out,err=call(*args)
                        check("lookup",not code and sha.encode() not in out+err,out)
                code, out, err = call("eq", ref, "0" * 64)
                check("different", code == 1 and sha.encode() not in out+err, out)
            if profile["snapshot"]:
                target = repo / "state"
                target.write_bytes(b"synthetic original")
                code, out, err = call("snapshot", "state", "--tx-dir", "tx")
                target.write_bytes(b"replacement")
                back, audit, msg = call("rollback", "--tx-dir", "tx")
                check("snapshot", code == back == 0 and target.read_bytes() == b"synthetic original"
                      and b"synthetic original" not in out+err+audit+msg, out+audit)
            for feature in profile["errors"]:
                probes={"raw":(*raw,), "scan":("scan",), "precision":("verify-file","missing","xyz"),
                        "run":("run","--exec","--","/no/such/program")}
                if feature in probes:
                    code,out,err=call(*probes[feature],data=b"\xff")
                    check("reject-"+feature,code!=0 and b"\xff" not in out+err)
            n=profile["repeat"]
            line=b"WARN 503 retry in one second\n"
            (repo/"log").write_bytes(line*n+b"ERROR no route\n"+b"ok\n"*1000)
            code,out,err=call("run","--","cat","log")
            handle=re.search(rb"\{\{ref:log_[a-f0-9]+\}\}",out)
            check("digest-log",not code and bool(handle) and b"ERROR no route" in out,out)
            if handle:
                for exact in [False,True]:
                    code,out,err=call("log","grep",handle[0],"WARN","--limit",str(n),*(["--raw"] if exact else []))
                    want=line*n if exact else f"1..{n}: ".encode()+line
                    check("grep-raw" if exact else "grep",not code and out==want,out)
                code,out,err=call("log","slice",handle[0],f"{n}..{n+1}","--raw")
                check("slice",not code and out==line+b"ERROR no route\n",out)
            gap = b"WARN one\nnot a match\nWARN one\nWARN two\nWARN one\n"
            (repo/"log").write_bytes(gap+b"ok\n"*1000)
            code, out, err = call("run", "--", "cat", "log")
            key = re.search(rb"\{\{ref:log_[a-f0-9]+\}\}", out)
            check("separate-log", not code and bool(key))
            if key:
                code, out, err = call("log", "grep", key[0], "WARN")
                check("separate", not code and out == b"1: WARN one\n3: WARN one\n4: WARN two\n5: WARN one\n", out)
            timings={}
            for local in [True,False]:
                samples=[]
                for i in range(51):
                    data=(b"."*profile["sizes"][i%len(profile["sizes"])])+b" HTTP 503\n"
                    start=time.perf_counter_ns()
                    code,out,err=call("scan",data=data,local=local)
                    samples.append((time.perf_counter_ns()-start)//1000)
                    if code or out != data:
                        raise RuntimeError("timing probe changed harmless input")
                timings["offline" if local else "session"]=dict(median_us=statistics.median(samples),p95_us=sorted(samples)[48])
        finally:
            marker.rmdir()
            for _ in range(100):
                if not any(base.glob("bx-*/ipc")):
                    break
                time.sleep(.05)
            else:
                raise RuntimeError("temporary session did not stop")
    return dict(checks=checks,failed=failures,canary_exposures=exposures,bytes=sizes,timing=timings)


if __name__=="__main__":
    try:
        p = profile()
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        sys.exit("Invalid feedback report")
    results=[run(Path(binary).resolve(strict=True),p) for binary in sys.argv[1:]]
    print(json.dumps(dict(profile=p,results=results),indent=2))
    sys.exit(int(not results or bool(results[-1]["failed"])))
