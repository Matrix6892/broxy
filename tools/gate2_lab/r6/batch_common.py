"""Durable one-shot submission and offline replay of the R6 pair batches."""
import hashlib
import json
import os
import subprocess
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


def make_payload(job: dict, system_prompt: str, count: int = 3) -> bytes:
    if count == 2:
        system_prompt = system_prompt.replace("из ровно ТРЁХ объектов", "из ровно ДВУХ объектов")
    body = {
        "model": "deepseek-flash",
        "messages": [
            {"role": "system", "content": system_prompt.strip()},
            {"role": "user", "content": job["user"]},
        ],
        "response_format": {"type": "json_object"},
        "max_tokens": 8192,
        "thinking": {"type": "enabled"},
        "reasoning_effort": "high",
        "stream": False,
    }
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def publish(directory: Path, files: dict[str, bytes]):
    # Finish writing every file before replacing any previously decoded output.
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        for name, data in files.items():
            with (Path(tmp) / name).open("xb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        for name in files:
            os.replace(Path(tmp) / name, directory / name)


def parse_response(data: bytes, digest: str):
    raw = json.loads(data)
    choices = raw.get("choices") if isinstance(raw, dict) else None
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise ValueError("empty or invalid choices")
    # Historical raw replies have only the numbered .sent marker. Bind new replies
    # to the request as well, so moving an answer between valid markers fails.
    if raw.get("_request_sha256", digest) != digest:
        raise ValueError("response digest mismatch")
    if not isinstance(choices[0].get("finish_reason"), str):
        raise ValueError("missing finish_reason")
    return raw


@dataclass(frozen=True)
class Batch:
    directory: Path
    prompt: str
    id_key: str
    prefix: str
    render: Callable
    count: int = 3

    def task(self, job):
        stem = self.directory / f"{job[self.id_key]:04d}"
        payload = make_payload(job, self.prompt, job.get("pairs_per_job", self.count))
        return stem.with_suffix(".sent"), stem.with_suffix(".json"), payload, hashlib.sha256(payload).hexdigest()

    def submit_one(self, job, transport: Path):
        sent, out, payload, digest = self.task(job)
        if out.exists():
            if sent.is_file() and sent.read_bytes().strip() == digest.encode("ascii"):
                return "cached"
            return "unmatched_response"
        try:
            with sent.open("xb") as f:
                f.write(digest.encode("ascii"))
                f.flush()
                os.fsync(f.fileno())
        except FileExistsError:
            return "already_marked"
        # Persist the directory entry before crossing the external boundary.
        fd = os.open(self.directory, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        env = dict(os.environ)
        env.pop("BASH_ENV", None)
        proc = subprocess.run(
            ["bash", "--noprofile", "--norc", "-c", transport.read_text(encoding="utf-8")],
            input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, check=False,
        )
        if proc.returncode:
            return f"http_err_{proc.returncode}"
        try:
            raw = parse_response(proc.stdout, digest)
        except ValueError:
            return "bad_response"
        raw["_request_sha256"] = digest
        publish(self.directory, {out.name: json.dumps(raw, ensure_ascii=False).encode()})
        return "ok"

    def submit(self, jobs, transport, workers):
        self.directory.mkdir(parents=True, exist_ok=True)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return Counter(pool.map(lambda job: self.submit_one(job, transport), jobs))

    def decode(self, jobs, counts=None, summarize=None):
        ids = {f"{job[self.id_key]:04d}" for job in jobs}
        if not ids or len(ids) != len(jobs):
            raise SystemExit("empty or duplicate task IDs")
        for path in self.directory.glob("[0-9]*.json"):
            if path.stem not in ids:
                raise SystemExit(f"unexpected response {path.name}")
        stats = {"jobs": len(jobs), "stop": 0, "accepted_pairs": 0, "reject_reasons": Counter()}
        if counts is not None:
            stats["counts"] = counts
        else:
            stats["received"] = len(jobs)
        accepted, usage = [], Counter()
        for job in jobs:
            sent, path, _, digest = self.task(job)
            if not sent.is_file() or sent.read_bytes().strip() != digest.encode("ascii"):
                raise SystemExit(f"catalog mismatch at {sent.name}")
            count = job.get("pairs_per_job", self.count)
            try:
                raw = parse_response(path.read_bytes(), digest)
                tokens = raw.get("usage", {})
                if not isinstance(tokens, dict):
                    raise ValueError("invalid usage")
                for key in ("prompt_cache_hit_tokens", "prompt_cache_miss_tokens", "completion_tokens"):
                    usage[key] += int(tokens.get(key, 0))
                choice = raw["choices"][0]
                if choice["finish_reason"] != "stop":
                    stats["reject_reasons"][f"finish_{choice['finish_reason']}"] += count
                    continue
                stats["stop"] += 1
                pairs = json.loads(choice["message"]["content"])["pairs"]
                if not isinstance(pairs, list) or len(pairs) != count:
                    raise ValueError(f"expected {count} pairs")
                for idx, pair in enumerate(pairs):
                    if not all(isinstance(pair[key], str) for key in ("private", "public")):
                        raise ValueError("invalid pair")
                    priv, pub, reason = self.render(job, idx, pair["private"], pair["public"])
                    if reason != "ok" or priv is None or pub is None:
                        stats["reject_reasons"][reason.split("(")[0]] += 1
                        continue
                    base = f"pair-r6-{self.prefix}{path.stem}-{idx}"
                    priv["id"], pub["id"] = base + "-private", base + "-public"
                    accepted.append((job, priv, pub))
            except (OSError, ValueError, KeyError, TypeError) as exc:
                raise SystemExit(f"invalid response {path.name}: {exc}") from exc

        stats["accepted_pairs"] = len(accepted)
        if summarize:
            stats.update(summarize(accepted, usage))
        rows = "".join(json.dumps(row, ensure_ascii=False) + "\n" for _, a, b in accepted for row in (a, b))
        report = json.dumps(stats, indent=2, ensure_ascii=False) + "\n"
        publish(self.directory, {"pairs.jsonl": rows.encode(), "decode.json": report.encode()})
        print(report, end="")


def run_batch(batch, jobs, transport, decode_only, workers=12, summarize=None):
    counts = {} if decode_only else batch.submit(jobs, transport, workers)
    batch.decode(jobs, counts, summarize)
