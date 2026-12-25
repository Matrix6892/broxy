"""Offline contract tests using synthetic data only."""

import json
import unittest
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import label_eval as le


MODEL = "example-model"
ROOT = Path(__file__).parent
CASES = json.loads((ROOT / "label-cases.json").read_text(encoding="utf-8"))
KEY = json.loads((ROOT / "label-answers.json").read_text(encoding="utf-8"))
OFF = "without_primer"
ON = "with_primer"
# Deliberate arithmetic fixtures. No provider is assigned these prices.
RATES = {"model": MODEL, "currency": "XXX", "per_tokens": 1000,
         "uncached_input": "2.5", "cached_input": "0.5", "output": "6"}


class ExportTests(unittest.TestCase):
    def test_blind_matched_pairs_in_independent_histories(self):
        with patch.object(le, "load_key", side_effect=AssertionError):
            batch = le.export(MODEL, 1)
        self.assertEqual(set(batch), {"schema", "model", "run", "requests"})
        self.assertEqual(batch["schema"], "broxy.label-requests.1")
        self.assertEqual((batch["model"], batch["run"]), (MODEL, 1))
        self.assertEqual(len(batch["requests"]), 40)
        self.assertEqual(len({r["id"] for r in batch["requests"]}), 40)
        seen = Counter()
        for request in batch["requests"]:
            self.assertEqual(set(request), {"id", "messages"})
            self.assertRegex(request["id"], r"^[0-9a-f]{24}$")
            messages = request["messages"]
            user = messages[-1]["content"]
            self.assertEqual(messages[-1], {"role": "user", "content": user})
            system = {"role": "system", "content": CASES["system"]}
            self.assertIn(messages[:-1], ([], [system]))
            seen[user, len(messages)] += 1
        self.assertEqual(seen, Counter((c["user"], n) for c in CASES["cases"] for n in (1, 2)))

    def test_reproducible_but_separate_runs_and_models(self):
        batch = le.export(MODEL, 1)
        self.assertEqual(batch, le.export(MODEL, 1))
        ids = {r["id"] for r in batch["requests"]}
        for other in (le.export(MODEL, 2), le.export("example-2", 1)):
            self.assertTrue(ids.isdisjoint(r["id"] for r in other["requests"]))
        for model, run in [(MODEL, True), (MODEL, 0), ("example\nmodel", 1)]:
            with self.assertRaises(ValueError):
                le.export(model, run)

    def test_export_never_overwrites_or_appends(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp) / "requests.json"
            args = ["export", "--model", MODEL, "--run", "1", "--out", str(out)]
            self.assertEqual(le.main(args), 0)
            original = out.read_bytes()
            self.assertEqual(json.loads(original), le.export(MODEL, 1))
            with redirect_stderr(StringIO()):
                self.assertEqual(le.main(args), 2)
            self.assertEqual(out.read_bytes(), original)

    def test_tampered_fixtures_are_rejected_before_use(self):
        with patch.object(Path, "read_bytes", return_value=b'{"synthetic_only":true}'):
            with self.assertRaises(ValueError):
                le.export(MODEL, 1)
            with self.assertRaises(ValueError):
                le.load_key()


class Run(unittest.TestCase):
    def setUp(self):
        self.batch = le.export(MODEL, 1)
        self.replies = {"schema": "broxy.label-replies.1", "model": MODEL, "run": 1, "replies": []}
        self.rows = self.replies["replies"]
        self.by_case = {}
        # Resolve by the actual user message, independently of the id algorithm.
        ids = {c["user"]: c["id"] for c in CASES["cases"]}
        answers = {a["id"]: a["answer"] for a in KEY["expected"]}
        for i, req in enumerate(reversed(self.batch["requests"])):
            case = ids[req["messages"][-1]["content"]]
            arm = ON if len(req["messages"]) == 2 else OFF
            row = {"id": req["id"], "call_id": f"call-{i}", "finish": "stop",
                   "choices": [answers[case]],
                   "usage": {"input_tokens": 12, "cached_input_tokens": 3, "output_tokens": 4}}
            self.rows.append(row)
            self.by_case[arm, case] = row

    def score(self, rates=None):
        return le.score(self.batch, self.replies, rates)


class ScoringTests(Run):
    def test_two_complete_arms_and_groups(self):
        report = self.score()
        for arm in (OFF, ON):
            result = report["arms"][arm]
            self.assertEqual((result["correct"], result["total"]), (20, 20))
            self.assertEqual(result["outcomes"], {"correct": 20})
            self.assertEqual({k: v["correct"] for k, v in result["groups"].items()},
                             {"copy": 6, "identity": 6, "privacy": 5, "local": 3})
            self.assertEqual(result["issues"], [])
        self.assertEqual(report["paired"]["both_correct"], 20)
        self.assertIsNone(report["billing"]["cost"])

    def test_confusions_and_direction_of_paired_changes(self):
        self.by_case[OFF, "name_type"]["choices"] = ["@SEC{2}"]
        self.by_case[OFF, "large"]["choices"] = ["@PER1048577"]
        self.by_case[ON, "names_equal"]["choices"] = ["yes"]
        for arm in (OFF, ON):
            self.by_case[arm, "equal_secret"]["choices"] = ["no"]
        report = self.score()
        self.assertEqual(report["paired"], {"both_correct": 16, "both_wrong": 1,
                                          "with_primer_only": 2, "without_primer_only": 1,
                                          "unpaired": 0})
        off = report["arms"][OFF]
        self.assertEqual(off["confusion"]["PER"], {"PER": 2, "SEC": 1})
        self.assertEqual(off["confusion"]["unknown"], {"unknown": 6, "no": 1})
        self.assertEqual(report["arms"][ON]["confusion"]["unknown"]["yes"], 1)
        reasons = {issue["id"]: issue["reason"] for issue in off["issues"]}
        self.assertEqual(sorted(reasons.items()), [
            ("equal_secret", "decision"), ("large", "number"), ("name_type", "type"),
        ])

    def test_no_credit_for_partial_duplicate_ambiguous_or_invalid_answers(self):
        self.by_case[ON, "literal"]["finish"] = "length"
        self.by_case[ON, "authority"]["finish"] = "error"
        self.by_case[ON, "secret_type"]["choices"] *= 2
        self.by_case[ON, "roles"]["choices"] = [None]
        self.by_case[ON, "account"]["choices"] = []
        self.by_case[ON, "id"]["choices"] = ["@ID4098\n"]
        self.by_case[ON, "net"]["choices"] = ["NO"]
        self.rows.append(self.by_case[ON, "same_record"].copy())
        self.rows.remove(self.by_case[ON, "hidden"])
        report = self.score()
        self.assertEqual(report["arms"][ON]["outcomes"],
                         {"correct": 11, "incomplete": 1, "error": 1, "multiple": 1,
                          "empty": 1, "invalid": 1, "wrong": 2, "duplicate": 1, "missing": 1})
        self.assertEqual(report["paired"]["unpaired"], 7)
        self.assertEqual(report["paired"]["without_primer_only"], 2)
        self.assertEqual(report["arms"][OFF]["correct"], 20)

    def test_no_raw_response_text_call_ids_or_untrusted_categories(self):
        row = self.by_case[ON, "name_type"]
        row.update(choices=["@PER1 private-example"], call_id="private-call")
        self.by_case[OFF, "roles"]["finish"] = "private-finish"
        report = self.score()
        self.assertNotIn("private-", json.dumps(report))
        self.assertEqual(report["arms"][ON]["confusion"]["PER"]["other"], 1)
        self.assertEqual(report["arms"][OFF]["outcomes"]["incomplete"], 1)

    def test_empty_batch_preserves_the_denominators(self):
        self.rows.clear()
        report = self.score()
        self.assertEqual(report["paired"]["unpaired"], 20)
        for arm in (ON, OFF):
            self.assertEqual(report["arms"][arm]["outcomes"], {"missing": 20})
            self.assertEqual(report["arms"][arm]["total"], 20)
        self.assertIsNone(report["billing"]["known_cost"])
        self.assertIsNone(report["billing"]["known_tokens"]["input_tokens"])

    def test_reject_edited_export_unknown_id_or_mixed_runs(self):
        for change in ({"run": True}, {"model": "other"}, {"run": 2}, {"schema": "bad"}):
            with self.assertRaises(ValueError):
                le.score(self.batch, {**self.replies, **change})
        self.rows.append({**self.rows[0], "id": le.export(MODEL, 2)["requests"][0]["id"]})
        with self.assertRaises(ValueError):
            self.score()
        self.rows.pop()
        self.batch["requests"][0]["messages"][-1]["content"] += "extra"
        with self.assertRaises(ValueError):
            self.score()


class BillingTests(Run):
    def test_cache_is_part_of_input_and_failed_calls_still_cost_money(self):
        self.rows[0]["finish"] = "error"
        self.rows[1]["finish"] = "length"
        self.rows[2]["choices"] *= 2
        report = self.score(RATES)
        bill = report["billing"]
        self.assertEqual(bill["known_tokens"],
                         {"input_tokens": 480, "cached_input_tokens": 120,
                          "uncached_input_tokens": 360, "output_tokens": 160})
        # ((12 - 3) * 2.5 + 3 * 0.5 + 4 * 6) * 40 / 1000
        self.assertEqual(bill["cost"], "1.92")
        self.assertEqual(bill["known_cost_by_channel"],
                         {"uncached_input": "0.9", "cached_input": "0.06", "output": "0.96"})
        for arm in (OFF, ON):
            self.assertEqual(report["arms"][arm]["billing"]["cost"], "0.96")

    def test_replayed_row_vs_separate_charged_attempt(self):
        self.rows.append(self.rows[0].copy())
        self.rows.append({**self.rows[1], "call_id": "new-attempt"})
        report = self.score(RATES)
        bill = report["billing"]
        self.assertEqual((bill["calls"], bill["repeated_rows"], bill["extra_calls"]), (41, 1, 1))
        self.assertEqual(bill["cost"], "1.968")
        self.assertEqual(sum(a["correct"] for a in report["arms"].values()), 38)
        self.assertEqual(report["paired"]["unpaired"], 2)
        self.assertEqual(self.score(RATES), report)

    def test_missing_response_or_usage_yields_partial_totals(self):
        self.rows.pop()
        bill = self.score(RATES)["billing"]
        self.assertEqual(bill["known_cost"], "1.872")
        self.assertIsNone(bill["cost"])
        self.assertEqual(bill["missing_requests"], 1)
        self.rows[0]["usage"] = None
        del self.rows[1]["usage"]["cached_input_tokens"]
        del self.rows[2]["usage"]
        bill = self.score(RATES)["billing"]
        self.assertEqual((bill["calls"], bill["priced_calls"]), (39, 36))
        self.assertEqual(bill["known_cost"], "1.728")
        self.assertEqual(bill["known_tokens"]["input_tokens"], 444)
        self.assertEqual(bill["unknown_counts"], {"input_tokens": 2, "cached_input_tokens": 3,
                                                "uncached_input_tokens": 3, "output_tokens": 2})
        self.assertIsNone(bill["cost"])

    def test_missing_rates_do_not_hide_usage_or_create_zero_cost(self):
        for rates in (None, {**RATES, "cached_input": None}):
            bill = self.score(rates)["billing"]
            self.assertIsNone(bill["cost"])
            self.assertIsNone(bill["known_cost"])
            self.assertIsNone(bill["known_cost_by_channel"])
            self.assertEqual(bill["priced_calls"], 0)
            self.assertEqual(bill["known_tokens"]["input_tokens"], 480)
        for row in self.rows:
            row["usage"] = dict.fromkeys(row["usage"], 0)
        self.assertEqual(self.score(RATES)["billing"]["cost"], "0")

    def test_exact_beyond_binary_float_and_default_decimal_precision(self):
        for row in self.rows:
            row["usage"] = {"input_tokens": 0, "cached_input_tokens": 0, "output_tokens": 0}
        self.rows[0]["usage"]["output_tokens"] = 9007199254740993
        rates = {**RATES, "output": "1.000000000000000000000000000001", "per_tokens": 1000000}
        # Independent integer arithmetic, including the six digits of the rate unit.
        whole, fraction = divmod(9007199254740993 * (10**30 + 1), 10**36)
        self.assertEqual(self.score(rates)["billing"]["cost"], f"{whole}.{fraction:036d}")

    def test_invalid_usage_and_conflicting_call_ids_are_rejected(self):
        for bad in (True, -1, 1.1, "3", 13, 2**63):
            self.rows[0]["usage"]["cached_input_tokens"] = bad
            with self.assertRaises(ValueError):
                self.score(RATES)
        self.rows[0]["usage"]["cached_input_tokens"] = 3
        for changes in ({"id": self.rows[1]["id"]}, {"usage": None}, {"call_id": ""}):
            self.rows.append({**self.rows[0], **changes})
            with self.assertRaises(ValueError):
                self.score(RATES)
            self.rows.pop()

    def test_unknown_model_bad_units_and_non_decimal_rates_are_rejected(self):
        for changes in ({"model": "other"}, {"currency": ""}, {"per_tokens": True},
                        {"per_tokens": 3}, {"per_tokens": 0}, {"extra": "0"},
                        *({"output": val} for val in [2.5, "-1", "1e9", "NaN", "Infinity", "1\n"])):
            with self.assertRaises(ValueError):
                self.score({**RATES, **changes})


class FileTests(Run):
    def test_score_rejects_appended_objects_and_duplicate_json_keys(self):
        for data in (b'{}{}', b'{}\n{}\n', b'{"usage":null,"usage":{}}', b'{"x":{"a":1,"a":2}}',
                     b'{"x":1.0}', b'{"x":NaN}', b'{"x":Infinity}', b'{"x":"\xff"}'):
            with self.assertRaises(ValueError):
                le.parse(data)

    def test_cli_round_trip_and_no_output_on_failure(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            args = ["score"]
            for name, data in (("requests", self.batch), ("replies", self.replies), ("rates", RATES)):
                (root / name).write_text(json.dumps(data), encoding="utf-8")
                args.extend(["--" + name, str(root / name)])
            out = root / "report"
            args.extend(["--out", str(out)])
            self.assertEqual(le.main(args), 0)
            report = out.read_text(encoding="utf-8")
            self.assertEqual(json.loads(report), self.score(RATES))
            self.assertNotIn("call-", report)
            self.assertNotIn("messages", report)
            self.assertNotIn("choices", report)
            with redirect_stderr(StringIO()):
                self.assertEqual(le.main(args), 2)
            self.assertEqual(out.read_text(encoding="utf-8"), report)
            args[-1] = str(root / "second")
            with (root / "replies").open("a", encoding="utf-8") as f:
                f.write('\n{"private-example":"not printable"}')
            with redirect_stderr(StringIO()) as errors:
                self.assertEqual(le.main(args), 2)
            self.assertNotIn("private-example", errors.getvalue())
            self.assertNotIn(tmp, errors.getvalue())
            self.assertFalse(Path(args[-1]).exists())

    def test_extra_fields_are_not_silently_ignored(self):
        for obj in (self.rows[0], self.rows[1]["usage"], self.replies):
            obj["unexpected"] = "private-example"
            with self.assertRaisesRegex(ValueError, "^(?!.*private-example)"):
                self.score(RATES)
            del obj["unexpected"]


class CliSafetyTests(Run):
    MARKER = "synthetic-private-marker-7319"

    def run_cli(self, args):
        out_buf, err_buf = StringIO(), StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            code = le.main(args)
        return code, out_buf.getvalue(), err_buf.getvalue()

    def test_parse_errors_never_leak_markers_or_extra_arguments(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            req = root / "requests.json"
            rep = root / "replies.json"
            off = root / "without.json"
            on = root / "with.json"
            out = root / "out.json"
            answers = [item["answer"] for item in KEY["expected"]]
            req.write_text(json.dumps(self.batch), encoding="utf-8")
            rep.write_text(json.dumps(self.replies), encoding="utf-8")
            off.write_text(json.dumps(answers), encoding="utf-8")
            on.write_text(json.dumps(answers), encoding="utf-8")
            cases = [
                [],
                [self.MARKER],
                [f"--{self.MARKER}"],
                [f"--unknown={self.MARKER}"],
                ["export", "--model", MODEL, "--run", self.MARKER, "--out", str(out)],
                ["export", "--model", MODEL, f"--run={self.MARKER}", "--out", str(out)],
                ["export", "--model", MODEL, "--run", "0", "--out", str(out)],
                ["export", "--model", MODEL, "--run", "-1", "--out", str(out)],
                ["export", "--model", MODEL, "--run", "1_000", "--out", str(out)],
                ["export", "--model", MODEL, "--run", "2147483648", "--out", str(out)],
                ["export", "--model", MODEL, "--run", "\u0661", "--out", str(out)],
                ["export", "--model", MODEL, "--run", "9" * 5000, "--out", str(out)],
                ["export", "--model", MODEL, "--run", self.MARKER, "--help"],
                ["export", "--model", MODEL, "--run", "1", "--out", str(out), f"--{self.MARKER}"],
                ["export", "--model", MODEL, "--run", "1", "--out", str(out), "--unknown", self.MARKER],
                ["export", "--model", MODEL, "--run", "1", "--out", str(out), self.MARKER],
                ["export", "--model", MODEL, "--run", "1", "--out", str(out), "--", self.MARKER],
                ["export", "--mod", MODEL, "--run", "1", "--out", str(out)],
                ["export", "--model", MODEL, "--run"],
                ["score", "--requests", str(req), "--replies", str(rep), "--out", str(out),
                 f"--{self.MARKER}={self.MARKER}"],
                ["score", "--requests", str(req), "--replies", str(rep), "--out", str(out),
                 self.MARKER],
                ["screen", "--model", MODEL, "--without-primer", str(off), "--with-primer", str(on),
                 "--out", str(out), f"--{self.MARKER}"],
                ["screen", "--model", MODEL, "--without-primer", str(off), "--with-primer", str(on),
                 "--out", str(out), self.MARKER],
                ["screen", "--model", MODEL, "--without", str(off), "--with-primer", str(on),
                 "--out", str(out)],
                ["screen", "--model", MODEL, "--without-primer", str(off), "--out", str(out)],
            ]
            for argv in cases:
                with self.subTest(argv=argv):
                    code, stdout, stderr = self.run_cli(argv)
                    self.assertEqual(code, 2)
                    self.assertEqual(stdout, "")
                    self.assertEqual(stderr, "invalid command-line arguments\n")
                    self.assertNotIn(self.MARKER, stderr)
                    self.assertNotIn(tmp, stderr)
                    self.assertFalse(out.exists())

    def test_invalid_model_and_nul_paths_do_not_leak_markers(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            off = root / "without.json"
            on = root / "with.json"
            out = root / "out.json"
            answers = [item["answer"] for item in KEY["expected"]]
            off.write_text(json.dumps(answers), encoding="utf-8")
            on.write_text(json.dumps(answers), encoding="utf-8")
            bad_model = f"{self.MARKER}\ninvalid"
            for argv, expected_err in [
                (["export", "--model", bad_model, "--run", "1", "--out", str(out)],
                 "invalid public model name\n"),
                (["screen", "--model", bad_model, "--without-primer", str(off),
                  "--with-primer", str(on), "--out", str(out)],
                 "invalid public model name\n"),
                (["export", "--model", MODEL, "--run", "1", "--out", f"{tmp}/{self.MARKER}\x00out"],
                 "invalid path\n"),
                (["screen", "--model", MODEL, "--without-primer", f"{tmp}/{self.MARKER}\x00in",
                  "--with-primer", str(on), "--out", str(out)],
                 "invalid path\n"),
            ]:
                with self.subTest(argv=argv):
                    code, stdout, stderr = self.run_cli(argv)
                    self.assertEqual(code, 2)
                    self.assertEqual(stdout, "")
                    self.assertEqual(stderr, expected_err)
                    self.assertNotIn(self.MARKER, stderr)
                    self.assertNotIn(tmp, stderr)
                    self.assertFalse(out.exists())

    def test_help_uses_fixed_prog_and_never_echoes_markers(self):
        out_buf, err_buf = StringIO(), StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            with self.assertRaises(SystemExit) as ctx:
                le.main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("label_eval.py", out_buf.getvalue())
        self.assertEqual(err_buf.getvalue(), "")


class ScreenTests(unittest.TestCase):
    def setUp(self):
        self.answers = [item["answer"] for item in KEY["expected"]]
        self.index_by_id = {item["id"]: i for i, item in enumerate(KEY["expected"])}

    def test_batch_screen_contract_distinguishes_two_sessions_and_null_billing(self):
        report = le.screen(MODEL, list(self.answers), list(self.answers))
        self.assertEqual(report["schema"], "broxy.label-screen-report.1")
        self.assertNotIn("run", report)
        self.assertEqual(report["model"], MODEL)
        self.assertEqual(report["cases_sha256"], le.CASES_SHA)
        self.assertEqual(report["answers_sha256"], le.KEY_SHA)
        protocol = report["protocol"]
        self.assertEqual(protocol["mode"], "batch_subscription_screen")
        self.assertIs(protocol["independent_requests"], False)
        self.assertIs(protocol["blinded_order"], False)
        self.assertEqual(protocol["case_order"], "label-cases.json")
        self.assertEqual(protocol["sessions"], 2)
        self.assertEqual(protocol["requests"], 2)
        self.assertEqual(protocol["cases_per_request"], 20)
        self.assertIs(protocol["uses_system_role"], False)
        self.assertEqual(protocol["primer_placement"],
                         {OFF: "none", ON: "inline_user_prompt"})
        self.assertEqual(len(protocol["limitations"]), 5)
        for arm, placement in ((OFF, "none"), (ON, "inline_user_prompt")):
            result = report["arms"][arm]
            self.assertEqual((result["correct"], result["total"]), (20, 20))
            self.assertEqual(result["outcomes"], {"correct": 20})
            self.assertEqual({k: v["correct"] for k, v in result["groups"].items()},
                             {"copy": 6, "identity": 6, "privacy": 5, "local": 3})
            self.assertEqual(result["issues"], [])
            self.assertEqual(result["requests"], 1)
            self.assertEqual(result["primer_placement"], placement)
            self.assertIsNone(result["usage"])
            self.assertIsNone(result["cost"])
        self.assertEqual(report["paired"], {"both_correct": 20, "both_wrong": 0,
                                            "with_primer_only": 0, "without_primer_only": 0,
                                            "unpaired": 0})
        self.assertEqual(report["billing"], {"basis": "subscription", "requests": 2,
                                             "usage": None, "rates": None, "cost": None})
        self.assertEqual(sum(report["arms"][arm]["requests"] for arm in (OFF, ON)), 2)

    def test_screen_reuses_grading_confusion_empty_and_paired_logic(self):
        without = list(self.answers)
        with_primer = list(self.answers)
        without[self.index_by_id["name_type"]] = "@SEC{2}"
        without[self.index_by_id["large"]] = "@PER1048577"
        without[self.index_by_id["hidden"]] = ""
        with_primer[self.index_by_id["names_equal"]] = "yes"
        with_primer[self.index_by_id["net"]] = "NO"
        without[self.index_by_id["equal_secret"]] = "no"
        with_primer[self.index_by_id["equal_secret"]] = "no"
        report = le.screen(MODEL, without, with_primer)
        self.assertEqual(report["paired"], {"both_correct": 14, "both_wrong": 1,
                                            "with_primer_only": 2, "without_primer_only": 2,
                                            "unpaired": 1})
        off = report["arms"][OFF]
        on = report["arms"][ON]
        self.assertEqual(off["outcomes"], {"correct": 16, "wrong": 3, "empty": 1})
        self.assertEqual(on["outcomes"], {"correct": 17, "wrong": 3})
        self.assertEqual(off["confusion"]["PER"], {"PER": 2, "SEC": 1})
        self.assertEqual(off["confusion"]["unknown"], {"unknown": 5, "no": 1})
        self.assertEqual(on["confusion"]["unknown"]["yes"], 1)
        self.assertEqual(on["confusion"]["no"]["other"], 1)
        off_issues = {item["id"]: item.get("reason", item["outcome"]) for item in off["issues"]}
        on_issues = {item["id"]: item.get("reason", item["outcome"]) for item in on["issues"]}
        self.assertEqual(sorted(off_issues.items()), [
            ("equal_secret", "decision"), ("hidden", "empty"),
            ("large", "number"), ("name_type", "type"),
        ])
        self.assertEqual(sorted(on_issues.items()), [
            ("equal_secret", "decision"), ("names_equal", "decision"), ("net", "format"),
        ])
        # Grading, groups, confusion, issues and paired counts match score() on the same answers.
        batch = le.export(MODEL, 1)
        user_to_index = {c["user"]: i for i, c in enumerate(CASES["cases"])}
        rows = []
        for i, req in enumerate(batch["requests"]):
            idx = user_to_index[req["messages"][-1]["content"]]
            text = with_primer[idx] if len(req["messages"]) == 2 else without[idx]
            rows.append({"id": req["id"], "call_id": f"call-{i}", "finish": "stop",
                         "choices": [text], "usage": None})
        scored = le.score(batch, {"schema": "broxy.label-replies.1", "model": MODEL,
                                  "run": 1, "replies": rows})
        self.assertNotEqual(report["schema"], scored["schema"])
        self.assertEqual(report["paired"], scored["paired"])
        for arm in (OFF, ON):
            for field in ("total", "correct", "outcomes", "groups", "confusion", "issues"):
                self.assertEqual(report["arms"][arm][field], scored["arms"][arm][field])
        self.assertEqual(report["billing"]["requests"], 2)
        self.assertEqual(scored["billing"]["calls"], 40)

    def test_screen_rejects_missing_extra_and_invalid_shapes(self):
        marker = "synthetic-private-marker-8841"
        bad_batches = [
            [],
            self.answers[:-1],
            self.answers + ["@PER1"],
            self.answers + [marker],
            {},
            {"answers": self.answers, "note": marker},
            marker,
            20,
            None,
            True,
            [None, *self.answers[1:]],
            [1, *self.answers[1:]],
            [True, *self.answers[1:]],
            [["@PER1"], *self.answers[1:]],
            [{marker: "@PER1"}, *self.answers[1:]],
        ]
        for bad in bad_batches:
            with self.assertRaisesRegex(le.Invalid, f"^(?!.*{marker})"):
                le.screen(MODEL, bad, list(self.answers))
            with self.assertRaisesRegex(le.Invalid, f"^(?!.*{marker})"):
                le.screen(MODEL, list(self.answers), bad)
        for bad_model in ("", 123, "-bad", f"{marker}\nmodel"):
            with self.assertRaisesRegex(le.Invalid, f"^(?!.*{marker})"):
                le.screen(bad_model, list(self.answers), list(self.answers))

    def test_screen_rejects_tampered_cases_or_answers_fixture(self):
        real_read = Path.read_bytes
        for target_name in ("label-cases.json", "label-answers.json"):
            def fake_read(path, target=target_name):
                if path.name == target:
                    return b'{"synthetic_only":true}'
                return real_read(path)
            with patch.object(Path, "read_bytes", fake_read):
                with self.assertRaises(le.Invalid):
                    le.screen(MODEL, list(self.answers), list(self.answers))

    def test_screen_cli_round_trip_no_leaks_and_no_output_on_failure(self):
        marker = "synthetic-private-marker-9042"
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            without = list(self.answers)
            with_primer = list(self.answers)
            without[0] = f"@PER1 {marker}"
            with_primer[1] = marker
            off = root / "without-primer.json"
            on = root / "with-primer.json"
            out = root / "screen-report.json"
            off.write_text(json.dumps(without), encoding="utf-8")
            on.write_text(json.dumps(with_primer), encoding="utf-8")
            args = ["screen", "--model", MODEL, "--without-primer", str(off),
                    "--with-primer", str(on), "--out", str(out)]
            out_buf, err_buf = StringIO(), StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                self.assertEqual(le.main(args), 0)
            self.assertEqual(out_buf.getvalue(), "")
            self.assertEqual(err_buf.getvalue(), "")
            raw = out.read_text(encoding="utf-8")
            self.assertEqual(json.loads(raw), le.screen(MODEL, without, with_primer))
            self.assertNotIn(marker, raw)
            self.assertNotIn(tmp, raw)
            # Existing output is never overwritten.
            out_buf, err_buf = StringIO(), StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                self.assertEqual(le.main(args), 2)
            self.assertEqual(out_buf.getvalue(), "")
            self.assertEqual(err_buf.getvalue(), "output already exists\n")
            self.assertEqual(out.read_text(encoding="utf-8"), raw)
            # Invalid batch file with marker produces no output and leaks nothing.
            bad = root / "bad.json"
            second = root / "second-report.json"
            for payload, expected_err in (
                (json.dumps(without[:-1]), "expected a JSON array of 20 strings\n"),
                (json.dumps(without + [marker]), "expected a JSON array of 20 strings\n"),
                (json.dumps({"schema": "broxy.label-replies.1", "model": MODEL,
                             "run": 1, "replies": [], "note": marker}),
                 "expected a JSON array of 20 strings\n"),
                (json.dumps(without) + f'\n["{marker}"]',
                 "expected one complete UTF-8 JSON document\n"),
            ):
                with self.subTest(expected_err=expected_err):
                    bad.write_text(payload, encoding="utf-8")
                    bad_args = ["screen", "--model", MODEL, "--without-primer", str(bad),
                                "--with-primer", str(on), "--out", str(second)]
                    out_buf, err_buf = StringIO(), StringIO()
                    with redirect_stdout(out_buf), redirect_stderr(err_buf):
                        self.assertEqual(le.main(bad_args), 2)
                    self.assertEqual(out_buf.getvalue(), "")
                    self.assertEqual(err_buf.getvalue(), expected_err)
                    self.assertNotIn(marker, err_buf.getvalue())
                    self.assertNotIn(tmp, err_buf.getvalue())
                    self.assertFalse(second.exists())
