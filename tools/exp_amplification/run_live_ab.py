#!/usr/bin/env python3
"""Live & dry-run 5-arm prompt-cache and reasoning-token harness for Broxy Wave 2B.

Stdlib-only Python 3. Reads exact multi-turn transcripts and grading oracles exported
from `crates/broxy-wire-opt` (`tools/exp_amplification/workloads.json`).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


def detect_tokenizers() -> dict[str, bool]:
    """Report honestly whether native BPE tokenizer libraries are available."""
    return {
        "tiktoken": importlib.util.find_spec("tiktoken") is not None,
        "tokenizers": importlib.util.find_spec("tokenizers") is not None,
    }


def _is_cyrillic(ch: str) -> bool:
    return "\u0400" <= ch <= "\u04ff"


def _is_hex_shatter_run(run: str) -> bool:
    if len(run) < 8 or not all(c in "0123456789abcdefABCDEF" for c in run):
        return False
    has_digit = any(c.isdigit() for c in run)
    has_hex_letter = any(c in "abcdefABCDEF" for c in run)
    return (has_digit and has_hex_letter) or len(run) >= 24


def _next_token_len(text: str, idx: int, cyr_chunk: int, asc_chunk: int) -> int:
    ch = text[idx]
    if ch in "\n\r\t":
        return 1
    if text.startswith("{{", idx) or text.startswith("}}", idx):
        return 2
    if ch.isascii() and ch.isalnum():
        end = idx
        while end < len(text) and text[end].isascii() and text[end].isalnum():
            end += 1
        run = text[idx:end]
        if _is_hex_shatter_run(run):
            return min(len(run), 2)
        if ch.isdigit():
            dend = idx
            while dend < len(text) and text[dend].isascii() and text[dend].isdigit():
                dend += 1
            return min(dend - idx, 3)
        aend = idx
        while aend < len(text) and text[aend].isascii() and text[aend].isalpha():
            aend += 1
        return min(aend - idx, asc_chunk)
    if _is_cyrillic(ch):
        cend = idx
        limit = min(len(text), idx + cyr_chunk)
        while cend < limit and _is_cyrillic(text[cend]):
            cend += 1
        return cend - idx
    return 1


def tokenize_calibrated(text: str, profile: str = "o200k") -> list[str]:
    """Calibrated offline BPE estimator matching `crates/broxy-wire-opt/src/domain/tokenizer.rs`."""
    cyr_chunk = 3 if profile == "o200k" else 2
    asc_chunk = 8 if profile == "o200k" else 5
    tokens: list[str] = []
    idx = 0
    n = len(text)
    while idx < n:
        if text[idx] == " ":
            end = idx
            while end < n and text[end] == " ":
                end += 1
            if end - idx == 1 and end < n:
                step = _next_token_len(text, end, cyr_chunk, asc_chunk)
                tokens.append(text[idx : end + step])
                idx = end + step
                continue
            tokens.append(text[idx:end])
            idx = end
            continue
        step = _next_token_len(text, idx, cyr_chunk, asc_chunk)
        tokens.append(text[idx : idx + step])
        idx += step
    return tokens


def grade_reply(
    reply: str,
    expected_substrings: list[str],
    entity_equivalences: list[dict[str, Any]] | None = None,
) -> tuple[bool, list[str]]:
    """Deterministic grading oracle: all expected substrings (case-insensitive) must appear."""
    low = reply.lower()
    compact_num = low.replace(" ", "").replace("\u00a0", "").replace(",", "").replace("_", "")
    missing: list[str] = []
    eq_map: dict[str, list[str]] = {}
    for entry in entity_equivalences or []:
        forms = [f.lower() for f in entry.get("accepted_forms", [])]
        for form in forms:
            eq_map[form] = forms
    for needle in expected_substrings:
        candidates = eq_map.get(needle.lower(), [needle.lower()])
        matched = any(
            (c in low) or (c.isdigit() and len(c) >= 4 and c in compact_num)
            for c in candidates
        )
        if not matched:
            missing.append(needle)
    return (len(missing) == 0, missing)


def load_bundle(path: Path | None) -> dict[str, Any]:
    if path is not None and path.exists():
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
    else:
        repo_root = Path(__file__).resolve().parents[2]
        proc = subprocess.run(
            ["cargo", "run", "--offline", "-q", "-p", "broxy-wire-opt", "--example", "export_arms"],
            cwd=repo_root,
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        data = json.loads(proc.stdout)
    if "reports" not in data or "cache_trap" not in data:
        raise ValueError(f"unexpected workloads bundle format in {path or 'export_arms stdout'}")
    return data


def _filter_reports(
    reports: list[dict[str, Any]],
    workloads: set[str] | None,
    arms: set[str] | None,
) -> list[dict[str, Any]]:
    selected = []
    for rep in reports:
        w = rep["workload"]
        # Serde serializes enum variants in PascalCase; normalize to slug.
        slug_map = {
            "HashUuid": "hash_uuid",
            "Odata1c": "odata_1c",
            "MisClinical": "mis_clinical",
        }
        w_slug = slug_map.get(w, str(w).lower())
        if workloads and w_slug not in workloads:
            continue
        if arms and rep["arm"] not in arms:
            continue
        selected.append(rep)
    return selected


def run_dry_run(
    bundle: dict[str, Any],
    workloads: set[str] | None,
    arms: set[str] | None,
    export_prompts: Path | None,
) -> int:
    toks = detect_tokenizers()
    print(f"Tokenizer availability: tiktoken={toks['tiktoken']} tokenizers={toks['tokenizers']}")
    if not toks["tiktoken"] and not toks["tokenizers"]:
        print("Using calibrated offline BPE estimator (o200k / cl100k pre-tokenization rules).")
    else:
        print("Note: live mode uses provider-reported usage tokens; dry-run prints Rust-calibrated metrics.")

    trap = bundle["cache_trap"]
    nm = trap["naive_renumbering"]
    am = trap["append_only"]
    print("\n=== PROMPT-CACHING TRAP (Naive Re-Numbering vs Append-Only) ===")
    print(
        f"Naive Re-Numbering : hit2..5={nm['followup_cache_hit_bps']/100:6.2f}% "
        f"overall={nm['overall_cache_hit_bps']/100:6.2f}% cost={nm['total_billable_cost_tenths']/10:8.1f} "
        f"byte_lcp_T2..5={trap['naive_dict_only_prefix_bytes'][1:]}"
    )
    print(
        f"Append-Only Stable : hit2..5={am['followup_cache_hit_bps']/100:6.2f}% "
        f"overall={am['overall_cache_hit_bps']/100:6.2f}% cost={am['total_billable_cost_tenths']/10:8.1f} "
        f"byte_lcp_T2..5={trap['append_only_prefix_bytes'][1:]}"
    )

    eq_by_workload = {w["id"]: w.get("entity_equivalences", []) for w in bundle.get("workloads", [])}
    reports = _filter_reports(bundle["reports"], workloads, arms)
    print("\n=== 5-ARM DRY-RUN VERIFICATION (Rust metrics + Python BPE cross-check) ===")
    print(
        f"{'Workload':<13} {'Arm':<3} {'UniqB':>7} {'Uncach':>7} {'Cached':>7} "
        f"{'Hit2..5':>8} {'CostIdx':>8} {'RawShat':>8} {'HdlHex':>7} {'PyTokT1':>8} {'Oracle':>6}"
    )
    oracle_failures = 0
    for rep in reports:
        m = rep["metrics"]
        o = m["o200k"]
        t1_py = len(tokenize_calibrated(rep["turns"][0]["cumulative_prompt"], "o200k"))
        t1_rs = o["per_turn"][0]["total_tokens"]
        if t1_py != t1_rs:
            print(
                f"WARNING: tokenizer mismatch {rep['workload']}/{rep['arm']} py={t1_py} rs={t1_rs}",
                file=sys.stderr,
            )
            oracle_failures += 1
        ok_turns = 0
        eqs = eq_by_workload.get(rep["workload"], [])
        for turn in rep["turns"]:
            passed, missing = grade_reply(
                turn["simulated_assistant_reply"], turn["expected_substrings"], eqs
            )
            if passed:
                ok_turns += 1
            else:
                oracle_failures += 1
                print(
                    f"ORACLE FAIL {rep['workload']}/{rep['arm']} T{turn['turn']}: missing={missing}",
                    file=sys.stderr,
                )
        print(
            f"{rep['workload']:<13} {rep['arm']:<3} {m['unique_wire_bytes']:>7} "
            f"{o['total_uncached_tokens']:>7} {o['total_cached_tokens']:>7} "
            f"{o['followup_cache_hit_bps']/100:>7.2f}% {m['cost_index_vs_raw_bps']/100:>7.2f}% "
            f"{m['entropy_cumulative']['shattered_tokens']:>8} "
            f"{m['entropy_cumulative']['handle_hex_tokens']:>7} "
            f"{t1_py:>8} {ok_turns}/{len(rep['turns'])}"
        )

    if export_prompts is not None:
        exported = [
            {
                "workload": rep["workload"],
                "arm": rep["arm"],
                "system_prompt": rep["system_prompt"],
                "turns": [
                    {
                        "turn": t["turn"],
                        "user_message": t["user_message"],
                        "expected_substrings": t["expected_substrings"],
                        "exact_answer_summary": t["exact_answer_summary"],
                    }
                    for t in rep["turns"]
                ],
            }
            for rep in reports
        ]
        export_prompts.write_text(json.dumps(exported, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nExported {len(exported)} multi-turn prompt suites to {export_prompts}")

    if oracle_failures:
        print(f"\nDRY-RUN FAILED with {oracle_failures} mismatch(es).", file=sys.stderr)
        return 1
    print("\nDRY-RUN OK: Python/Rust tokenizer parity exact and all oracle self-checks passed.")
    return 0


def _http_post_json(url: str, headers: dict[str, str], body: dict[str, Any], timeout: int) -> dict[str, Any]:
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=raw, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        snippet = err.read().decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"HTTP {err.code} from {url}: {snippet}") from err


def _call_openai(
    base_url: str,
    api_key: str,
    model: str,
    messages: list[dict[str, str]],
    timeout: int,
) -> dict[str, Any]:
    url = base_url.rstrip("/") + "/chat/completions"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload: dict[str, Any] = {"model": model, "messages": messages}
    t0 = time.monotonic()
    data = _http_post_json(url, headers, payload, timeout)
    latency_ms = int((time.monotonic() - t0) * 1000)
    choice = data["choices"][0]["message"]
    content = choice.get("content") or ""
    usage = data.get("usage") or {}
    p_details = usage.get("prompt_tokens_details") or {}
    c_details = usage.get("completion_tokens_details") or {}
    return {
        "reply": content,
        "prompt_tokens": int(usage.get("prompt_tokens", 0)),
        "cached_tokens": int(p_details.get("cached_tokens", 0)),
        "completion_tokens": int(usage.get("completion_tokens", 0)),
        "reasoning_tokens": int(c_details.get("reasoning_tokens", 0)),
        "latency_ms": latency_ms,
    }


def _call_anthropic(
    base_url: str,
    api_key: str,
    model: str,
    system_prompt: str,
    history: list[dict[str, str]],
    timeout: int,
) -> dict[str, Any]:
    url = base_url.rstrip("/") + "/messages"
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "Content-Type": "application/json",
    }
    system_blocks = [{"type": "text", "text": system_prompt, "cache_control": {"type": "ephemeral"}}]
    anth_messages: list[dict[str, Any]] = []
    for idx, msg in enumerate(history):
        if len(history) >= 2 and idx == len(history) - 2:
            anth_messages.append(
                {
                    "role": msg["role"],
                    "content": [
                        {"type": "text", "text": msg["content"], "cache_control": {"type": "ephemeral"}}
                    ],
                }
            )
        else:
            anth_messages.append(dict(msg))
    payload: dict[str, Any] = {
        "model": model,
        "max_tokens": 2048,
        "system": system_blocks,
        "messages": anth_messages,
    }
    t0 = time.monotonic()
    data = _http_post_json(url, headers, payload, timeout)
    latency_ms = int((time.monotonic() - t0) * 1000)
    text_parts = [b.get("text", "") for b in data.get("content", []) if b.get("type") == "text"]
    usage = data.get("usage") or {}
    cache_read = int(usage.get("cache_read_input_tokens", 0))
    cache_create = int(usage.get("cache_creation_input_tokens", 0))
    uncached_in = int(usage.get("input_tokens", 0))
    return {
        "reply": "\n".join(text_parts),
        "prompt_tokens": uncached_in + cache_read + cache_create,
        "cached_tokens": cache_read,
        "completion_tokens": int(usage.get("output_tokens", 0)),
        "reasoning_tokens": int(usage.get("thinking_tokens", 0)),
        "latency_ms": latency_ms,
    }


def run_live(
    bundle: dict[str, Any],
    base_url: str,
    model: str,
    provider: str,
    workloads: set[str] | None,
    arms: set[str] | None,
    timeout: int,
    out_path: Path | None,
) -> int:
    api_key = os.environ.get("OPENAI_API_KEY") or os.environ.get("LLM_API_KEY")
    if not api_key:
        print(
            "ERROR: set OPENAI_API_KEY or LLM_API_KEY in environment before running --mode live.",
            file=sys.stderr,
        )
        return 2
    eq_by_workload = {w["id"]: w.get("entity_equivalences", []) for w in bundle.get("workloads", [])}
    reports = _filter_reports(bundle["reports"], workloads, arms)
    results: list[dict[str, Any]] = []
    print(f"Running live A/B benchmark: provider={provider} model={model} suites={len(reports)}")
    for rep in reports:
        history_openai: list[dict[str, str]] = [{"role": "system", "content": rep["system_prompt"]}]
        history_anth: list[dict[str, str]] = []
        turn_logs: list[dict[str, Any]] = []
        eqs = eq_by_workload.get(rep["workload"], [])
        for turn in rep["turns"]:
            history_openai.append({"role": "user", "content": turn["user_message"]})
            history_anth.append({"role": "user", "content": turn["user_message"]})
            if provider == "anthropic":
                call = _call_anthropic(base_url, api_key, model, rep["system_prompt"], history_anth, timeout)
            else:
                call = _call_openai(base_url, api_key, model, history_openai, timeout)
            passed, missing = grade_reply(call["reply"], turn["expected_substrings"], eqs)
            history_openai.append({"role": "assistant", "content": call["reply"]})
            history_anth.append({"role": "assistant", "content": call["reply"]})
            turn_logs.append(
                {
                    "turn": turn["turn"],
                    "prompt_tokens": call["prompt_tokens"],
                    "cached_tokens": call["cached_tokens"],
                    "completion_tokens": call["completion_tokens"],
                    "reasoning_tokens": call["reasoning_tokens"],
                    "latency_ms": call["latency_ms"],
                    "passed": passed,
                    "missing": missing,
                    "reply_preview": call["reply"][:300],
                }
            )
        p_tot = sum(t["prompt_tokens"] for t in turn_logs)
        c_tot = sum(t["cached_tokens"] for t in turn_logs)
        r_tot = sum(t["reasoning_tokens"] for t in turn_logs)
        o_tot = sum(t["completion_tokens"] for t in turn_logs)
        acc = sum(1 for t in turn_logs if t["passed"])
        lat = sum(t["latency_ms"] for t in turn_logs)
        bill_in = (p_tot - c_tot) + 0.1 * c_tot
        print(
            f"{rep['workload']:<13} {rep['arm']:<3} prompt={p_tot:>6} cached={c_tot:>6} "
            f"reason={r_tot:>5} out={o_tot:>5} bill_in={bill_in:>8.1f} "
            f"acc={acc}/{len(turn_logs)} lat={lat}ms"
        )
        results.append(
            {
                "workload": rep["workload"],
                "arm": rep["arm"],
                "prompt_tokens": p_tot,
                "cached_tokens": c_tot,
                "reasoning_tokens": r_tot,
                "completion_tokens": o_tot,
                "billable_input_equiv": bill_in,
                "accuracy_passed": acc,
                "accuracy_total": len(turn_logs),
                "total_latency_ms": lat,
                "turns": turn_logs,
            }
        )
    if out_path is not None:
        out_path.write_text(
            json.dumps({"model": model, "provider": provider, "results": results}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(f"Saved live results to {out_path}")
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Broxy Wave 2B live/dry-run 5-arm benchmark harness.")
    parser.add_argument("--mode", choices=["dry-run", "live"], default="dry-run")
    parser.add_argument(
        "--workloads-file",
        type=Path,
        default=None,
        help="Optional pre-exported JSON; defaults to running broxy-wire-opt export_arms offline.",
    )
    parser.add_argument("--workloads", default="", help="Comma-separated slugs: hash_uuid,odata_1c,mis_clinical")
    parser.add_argument("--arms", default="", help="Comma-separated arms: A,B,C1,C2,D")
    parser.add_argument("--base-url", default="https://api.openai.com/v1")
    parser.add_argument("--provider", choices=["openai", "anthropic"], default="openai")
    parser.add_argument("--model", default="")
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--export-prompts", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    bundle = load_bundle(args.workloads_file)
    w_filter = {x.strip().lower() for x in args.workloads.split(",") if x.strip()} or None
    a_filter = {x.strip().upper() for x in args.arms.split(",") if x.strip()} or None
    if args.mode == "dry-run":
        return run_dry_run(bundle, w_filter, a_filter, args.export_prompts)
    if not args.model:
        print("ERROR: --model is required in --mode live.", file=sys.stderr)
        return 2
    return run_live(bundle, args.base_url, args.model, args.provider, w_filter, a_filter, args.timeout, args.out)


if __name__ == "__main__":
    raise SystemExit(main())
