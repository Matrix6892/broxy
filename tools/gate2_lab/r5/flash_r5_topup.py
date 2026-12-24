#!/usr/bin/env python3
"""Top-up batch for the 75 patient/commercial_secret/employee jobs that hit max_tokens=3072.

Uses max_tokens=6144 and distinct IDs (r5top-*) into .broxy/gate2-round5/flash_topup/.
Zero-PII templates via tools/gate2_lab/flash4/transport.sh (never prints API key).
"""
import concurrent.futures
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import flash_r5

TOP_ROOT = Path(".broxy/gate2-round5/flash_topup")


def build_topup_jobs():
    all_jobs = flash_r5.build_catalog()
    picked = []
    # Select the exact jobs whose first-pass response hit finish_reason == "length"
    for job in all_jobs:
        if job["group"] not in ("patient", "commercial_secret", "employee"):
            continue
        first_json = flash_r5.ROOT / f"{job['id']:04d}.json"
        if first_json.is_file():
            raw = json.loads(first_json.read_bytes())
            if raw["choices"][0].get("finish_reason") == "stop":
                continue
        j = dict(job)
        j["top_id"] = len(picked)
        j["user"] = job["user"] + " Пиши кратко и ёмко, строго три пары в JSON."
        picked.append(j)
    return picked


def make_payload(job: dict, prompt_pairs: str) -> bytes:
    body = {
        "model": "deepseek-flash",
        "messages": [
            {"role": "system", "content": prompt_pairs.strip()},
            {"role": "user", "content": job["user"]},
        ],
        "response_format": {"type": "json_object"},
        "max_tokens": 6144,
        "thinking": {"type": "enabled"},
        "reasoning_effort": "high",
        "stream": False,
    }
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def submit_one(job: dict, prompt_pairs: str):
    tid = job["top_id"]
    payload = make_payload(job, prompt_pairs)
    digest = hashlib.sha256(payload).hexdigest()
    sent = TOP_ROOT / f"{tid:04d}.sent"
    out = TOP_ROOT / f"{tid:04d}.json"
    if out.is_file() and sent.is_file() and sent.read_text().strip() == digest:
        return tid, "cached"
    if sent.exists():
        return tid, "already_marked"
    with open(sent, "xb") as f:
        f.write(digest.encode("ascii"))
        f.flush()
        os.fsync(f.fileno())
    transport_script = flash_r5.TRANSPORT.read_text(encoding="utf-8")
    env = dict(os.environ)
    env.pop("BASH_ENV", None)
    proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", transport_script],
        input=payload,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        return tid, f"http_err_{proc.returncode}"
    parsed = json.loads(proc.stdout)
    if not isinstance(parsed.get("choices"), list):
        return tid, "missing_choices"
    with open(out, "xb") as f:
        f.write(proc.stdout)
        f.flush()
        os.fsync(f.fileno())
    return tid, "ok"


def main():
    TOP_ROOT.mkdir(parents=True, exist_ok=True)
    prompt_pairs = (flash_r5.LAB / "prompt_pairs.txt").read_text(encoding="utf-8")
    jobs = build_topup_jobs()
    print(json.dumps({"topup_jobs": len(jobs)}), flush=True)
    counts = {}
    if "--decode-only" not in sys.argv:
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            for _, st in (f.result() for f in [ex.submit(submit_one, j, prompt_pairs) for j in jobs]):
                counts[st] = counts.get(st, 0) + 1
    stats = {"counts": counts, "pairs_by_group": {}, "stop": 0, "skipped": 0}
    with (TOP_ROOT / "pairs.jsonl").open("w", encoding="utf-8") as fp:
        for job in jobs:
            path = TOP_ROOT / f"{job['top_id']:04d}.json"
            if not path.is_file():
                continue
            raw = json.loads(path.read_bytes())
            ch0 = raw["choices"][0]
            if ch0.get("finish_reason") != "stop":
                continue
            stats["stop"] += 1
            try:
                body = json.loads(ch0["message"]["content"])
            except Exception:
                continue
            for idx, p in enumerate((body.get("pairs") or [])[:3]):
                if not isinstance(p, dict):
                    stats["skipped"] += 1
                    continue
                rendered = flash_r5.render_pair(job, idx + 100, p.get("private", ""), p.get("public", ""))
                if rendered is None:
                    stats["skipped"] += 1
                    continue
                priv_row, pub_row = rendered
                priv_row["id"] = f"r5pair-t{job['top_id']}-{idx}-private"
                pub_row["id"] = f"r5pair-t{job['top_id']}-{idx}-public"
                fp.write(json.dumps(priv_row, ensure_ascii=False) + "\n")
                fp.write(json.dumps(pub_row, ensure_ascii=False) + "\n")
                g = job["group"]
                stats["pairs_by_group"][g] = stats["pairs_by_group"].get(g, 0) + 1
    (TOP_ROOT / "decode.json").write_text(json.dumps(stats, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps(stats, ensure_ascii=False))


if __name__ == "__main__":
    main()
