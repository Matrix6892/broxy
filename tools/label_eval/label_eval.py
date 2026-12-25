"""Export independent synthetic Broxy v2 requests and score offline replies or batch screens."""

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from decimal import Decimal, Inexact, localcontext
from pathlib import Path


ROOT = Path(__file__).resolve().parent
# Only the reviewed snapshots are eligible for export and local scoring.
CASES_SHA = "11b21c50a692b9d24cd3128b35fc2be07a9626933c980c92172417e5c2a30b79"
KEY_SHA = "75457c8bcc95b8797c3edaa84d3f658b0a5fd9d49f1cc383bd42f4fb58202ff4"
ARMS = ("without_primer", "with_primer")
REQUESTS = "broxy.label-requests.1"
SCREEN_REPORT = "broxy.label-screen-report.1"
PRIMER_PLACEMENT = {
    "without_primer": "none",
    "with_primer": "inline_user_prompt",
}
SCREEN_LIMITATIONS = (
    "batched_sessions: 2 sessions of 20 questions each, not 40 independent requests",
    "cross_question_context: answers within a 20-question session are not independent",
    "fixed_order: questions follow label-cases.json order without blinding",
    "inline_primer: with_primer embeds instructions in the user prompt, not a system role",
    "no_billing_telemetry: subscription screening has no verified token usage or API cost",
)
CHANNELS = ("uncached_input", "cached_input", "output")
TOKEN_FIELDS = {"input_tokens", "cached_input_tokens", "output_tokens"}
LABEL = re.compile(r"@(?:(PER|ORG|HASH|LOG|ACC|ID|VAL)[1-9][0-9]*|(SEC)\{[1-9][0-9]*\})")
DECISIONS = {"yes", "no", "unknown"}


class Invalid(ValueError):
    """Diagnostics must not contain user input, paths or provider responses."""


def require(condition, message):
    if not condition:
        raise Invalid(message)


def unique_object(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def reject_number(_):
    raise Invalid("use integer counts and decimal strings for rates")


def parse(data):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_float=reject_number, parse_constant=reject_number)
    except Invalid:
        raise
    except (ValueError, RecursionError):
        raise Invalid("expected one complete UTF-8 JSON document") from None


def fixture(name, expected_sha):
    data = (ROOT / name).read_bytes()
    require(hashlib.sha256(data).hexdigest() == expected_sha, "changed synthetic fixture")
    return parse(data)


def load_key():
    return fixture("label-answers.json", KEY_SHA)["expected"]


def request_id(model, run, arm, case):
    fields = (REQUESTS, CASES_SHA, model, str(run), arm, case)
    return hashlib.sha256("\0".join(fields).encode()).hexdigest()[:24]


def check_model(model):
    require(isinstance(model, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", model),
            "invalid public model name")


def export(model, run):
    check_model(model)
    require(type(run) is int and 1 <= run <= 2**31 - 1, "invalid run number")
    corpus = fixture("label-cases.json", CASES_SHA)
    requests = []
    for case in corpus["cases"]:
        for arm in ARMS:
            messages = []
            if arm == "with_primer":
                messages.append({"role": "system", "content": corpus["system"]})
            messages.append({"role": "user", "content": case["user"]})
            rid = request_id(model, run, arm, case["id"])
            requests.append({"id": rid, "messages": messages})
    requests.sort(key=lambda request: request["id"])
    require(len({r["id"] for r in requests}) == len(requests), "duplicate request id")
    return {"schema": REQUESTS, "model": model, "run": run, "requests": requests}


def token_counts(usage):
    if usage is None:
        usage = {}
    require(isinstance(usage, dict) and usage.keys() <= TOKEN_FIELDS, "unexpected usage fields")
    counts = {key: usage.get(key) for key in sorted(TOKEN_FIELDS)}
    for value in counts.values():
        require(value is None or (type(value) is int and 0 <= value < 2**63), "invalid token count")
    total, cached = counts["input_tokens"], counts["cached_input_tokens"]
    counts["uncached_input_tokens"] = None
    if total is not None and cached is not None:
        require(cached <= total, "cached input exceeds input")
        counts["uncached_input_tokens"] = total - cached
    return counts


def check_rates(rates, model):
    if rates is None:
        return
    require(isinstance(rates, dict) and set(rates) == {"model", "currency", "per_tokens", *CHANNELS}
            and rates["model"] == model, "rate card does not match model or schema")
    unit, currency = rates["per_tokens"], rates["currency"]
    require(type(unit) is int and unit in (1, 1000, 1000000), "invalid rate unit")
    require(isinstance(currency, str) and re.fullmatch("[A-Z]{3}", currency), "invalid currency")
    for channel in CHANNELS:
        rate = rates[channel]
        require(rate is None or (isinstance(rate, str) and len(rate) <= 48
                                 and re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.[0-9]+)?", rate)),
                "invalid decimal rate")


def money(amount):
    text = format(amount, "f")
    return text.rstrip("0").rstrip(".") if "." in text else text


def charge(priced, rates):
    if not priced:
        return None, None
    with localcontext() as context:
        # Align up to 48 integer and 46 fractional digits before applying the unit.
        context.prec = 2 * 48 + 19 + len(str(len(priced)))
        context.traps[Inexact] = True
        amounts = {}
        for key in CHANNELS:
            tokens = sum(c[key + "_tokens"] for c in priced)
            amounts[key] = Decimal(rates[key]) * tokens / rates["per_tokens"]
        return money(sum(amounts.values())), {k: money(v) for k, v in amounts.items()}


def billing(matches, calls, rates):
    # Count each provider invocation once, even if its answer could not be graded.
    usage = [counts for rid, counts in calls.values() if rid in matches]
    known, unknown = {}, {}
    for field in (*sorted(TOKEN_FIELDS), "uncached_input_tokens"):
        values = [u[field] for u in usage if u[field] is not None]
        known[field] = sum(values) if values else None
        unknown[field] = len(usage) - len(values)
    priced = []
    if rates and all(rates[k] is not None for k in CHANNELS):
        priced = [u for u in usage if None not in u.values()]
    subtotal, by_channel = charge(priced, rates)
    missing = sum(not rows for rows in matches.values())
    return {
        "calls": len(usage), "missing_requests": missing,
        "repeated_rows": sum(map(len, matches.values())) - len(usage),
        "extra_calls": len(usage) - (len(matches) - missing),
        "known_tokens": known, "unknown_counts": unknown, "priced_calls": len(priced),
        "known_cost": subtotal, "known_cost_by_channel": by_channel,
        "cost": subtotal if not missing and len(priced) == len(usage) else None,
    }


def index_replies(batch, replies):
    require(isinstance(replies, dict) and set(replies) == {"schema", "model", "run", "replies"}
            and replies["schema"] == "broxy.label-replies.1" and replies["model"] == batch["model"]
            and type(replies["run"]) is int and replies["run"] == batch["run"]
            and isinstance(replies["replies"], list), "invalid or mismatched replies")
    matches = {request["id"]: [] for request in batch["requests"]}
    calls = {}
    for row in replies["replies"]:
        require(isinstance(row, dict) and row.keys() <= {"id", "call_id", "finish", "choices", "usage"},
                "unexpected reply fields")
        rid, cid = row.get("id"), row.get("call_id")
        require(isinstance(rid, str) and rid in matches, "unknown request id")
        require(isinstance(cid, str) and re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", cid), "invalid call_id")
        call = (rid, token_counts(row.get("usage")))
        require(calls.setdefault(cid, call) == call, "conflicting call_id or usage")
        matches[rid].append(row)
    return matches, calls


def category(text):
    if text in DECISIONS:
        return text
    match = LABEL.fullmatch(text)
    return (match[1] or match[2]) if match else "other"


def row_state(row):
    finish, choices = row.get("finish"), row.get("choices")
    if not isinstance(finish, str):
        return "invalid"
    if finish == "error":
        return "error"
    if finish != "stop":
        return "incomplete"
    if not isinstance(choices, list):
        return "invalid"
    if not choices:
        return "empty"
    if len(choices) != 1:
        return "multiple"
    if not isinstance(choices[0], str):
        return "invalid"
    return "answer" if choices[0] else "empty"


def grade_answer(case, text):
    result = {"id": case["id"], "group": case["group"]}
    if not text:
        return {**result, "outcome": "empty"}
    expected, observed = category(case["answer"]), category(text)
    result.update(expected=expected, observed=observed)
    if text == case["answer"]:
        return {**result, "outcome": "correct"}
    if observed == "other":
        reason = "format"
    elif expected == observed:
        reason = "number"
    elif expected in DECISIONS and observed in DECISIONS:
        reason = "decision"
    else:
        reason = "type"
    return {**result, "outcome": "wrong", "reason": reason}


def grade(case, rows):
    result = {"id": case["id"], "group": case["group"]}
    if not rows:
        return {**result, "outcome": "missing"}
    if len(rows) > 1:
        return {**result, "outcome": "duplicate", "row_states": Counter(map(row_state, rows))}
    state = row_state(rows[0])
    if state != "answer":
        return {**result, "outcome": state}
    return grade_answer(case, rows[0]["choices"][0])


def totals(results):
    counts = Counter(item["outcome"] for item in results)
    return {"total": len(results), "correct": counts["correct"], "outcomes": counts}


def summarize(results):
    groups = defaultdict(list)
    confusion = defaultdict(Counter)
    for item in results:
        groups[item["group"]].append(item)
        if "observed" in item:
            confusion[item["expected"]][item["observed"]] += 1
    return {
        **totals(results),
        "groups": {group: totals(items) for group, items in groups.items()},
        "confusion": dict(confusion),
        "issues": [r for r in results if r["outcome"] != "correct"],
    }


def paired(without, with_primer):
    outcomes = {("correct", "correct"): "both_correct", ("wrong", "wrong"): "both_wrong",
                ("wrong", "correct"): "with_primer_only", ("correct", "wrong"): "without_primer_only"}
    counts = dict.fromkeys([*outcomes.values(), "unpaired"], 0)
    for a, b in zip(without, with_primer, strict=True):
        counts[outcomes.get((a["outcome"], b["outcome"]), "unpaired")] += 1
    return counts


def score(batch, replies, rates=None):
    require(isinstance(batch, dict) and batch == export(batch.get("model"), batch.get("run")),
            "changed request batch")
    model, run = batch["model"], batch["run"]
    check_rates(rates, model)
    matches, calls = index_replies(batch, replies)
    key = load_key()
    arms, results = {}, {}
    for arm in ARMS:
        ids = [request_id(model, run, arm, case["id"]) for case in key]
        subset = {rid: matches[rid] for rid in ids}
        results[arm] = [grade(case, matches[rid]) for case, rid in zip(key, ids, strict=True)]
        arms[arm] = {**summarize(results[arm]), "billing": billing(subset, calls, rates)}
    return {
        "schema": "broxy.label-report.1", "model": model, "run": run, "rates": rates,
        "cases_sha256": CASES_SHA, "answers_sha256": KEY_SHA,
        "arms": arms, "paired": paired(results["without_primer"], results["with_primer"]),
        "billing": billing(matches, calls, rates),
    }


def screen(model, without_primer, with_primer):
    check_model(model)
    corpus = fixture("label-cases.json", CASES_SHA)
    key = load_key()
    require([case["id"] for case in corpus["cases"]] == [case["id"] for case in key],
            "changed synthetic fixture")
    batches = {"without_primer": without_primer, "with_primer": with_primer}
    arms, results = {}, {}
    for arm in ARMS:
        answers = batches[arm]
        require(isinstance(answers, list) and len(answers) == len(key)
                and all(isinstance(item, str) for item in answers),
                f"expected a JSON array of {len(key)} strings")
        results[arm] = [grade_answer(case, text) for case, text in zip(key, answers, strict=True)]
        arms[arm] = {
            **summarize(results[arm]),
            "requests": 1,
            "primer_placement": PRIMER_PLACEMENT[arm],
            "usage": None,
            "cost": None,
        }
    return {
        "schema": SCREEN_REPORT,
        "model": model,
        "cases_sha256": CASES_SHA,
        "answers_sha256": KEY_SHA,
        "protocol": {
            "mode": "batch_subscription_screen",
            "independent_requests": False,
            "blinded_order": False,
            "case_order": "label-cases.json",
            "sessions": len(ARMS),
            "requests": len(ARMS),
            "cases_per_request": len(key),
            "uses_system_role": False,
            "primer_placement": dict(PRIMER_PLACEMENT),
            "limitations": list(SCREEN_LIMITATIONS),
        },
        "arms": arms,
        "paired": paired(results["without_primer"], results["with_primer"]),
        "billing": {
            "basis": "subscription",
            "requests": len(ARMS),
            "usage": None,
            "rates": None,
            "cost": None,
        },
    }


class SafeArgumentParser(argparse.ArgumentParser):
    """Reject CLI syntax errors with a fixed diagnostic and no echoed arguments."""

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def error(self, message):
        raise Invalid("invalid command-line arguments")


def parse_run_arg(text):
    if not re.fullmatch(r"[1-9][0-9]{0,9}", text):
        raise ValueError
    value = int(text)
    if value > 2**31 - 1:
        raise ValueError
    return value


def read_json_file(path):
    require("\0" not in str(path), "invalid path")
    return parse(path.read_bytes())


def build_parser():
    parser = SafeArgumentParser(prog="label_eval.py", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True, parser_class=SafeArgumentParser)
    prepare = commands.add_parser("export")
    prepare.add_argument("--model", required=True)
    prepare.add_argument("--run", type=parse_run_arg, required=True)
    prepare.add_argument("--out", type=Path, required=True)
    evaluate = commands.add_parser("score")
    evaluate.add_argument("--requests", type=Path, required=True)
    evaluate.add_argument("--replies", type=Path, required=True)
    evaluate.add_argument("--rates", type=Path)
    evaluate.add_argument("--out", type=Path, required=True)
    screening = commands.add_parser("screen")
    screening.add_argument("--model", required=True)
    screening.add_argument("--without-primer", type=Path, required=True)
    screening.add_argument("--with-primer", type=Path, required=True)
    screening.add_argument("--out", type=Path, required=True)
    return parser


def main(argv=None):
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        if args.command == "export":
            result = export(args.model, args.run)
        elif args.command == "score":
            rates = read_json_file(args.rates) if args.rates else None
            result = score(read_json_file(args.requests), read_json_file(args.replies), rates)
        else:
            result = screen(args.model, read_json_file(args.without_primer),
                            read_json_file(args.with_primer))
        require("\0" not in str(args.out), "invalid path")
        with args.out.open("x", encoding="utf-8") as output:
            json.dump(result, output, ensure_ascii=False, indent=2)
            output.write("\n")
    except Invalid as exc:
        print(exc, file=sys.stderr)
        return 2
    except FileExistsError:
        print("output already exists", file=sys.stderr)
        return 2
    except OSError:
        print("cannot read input or write output", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
