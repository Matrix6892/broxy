"""100% offline unit tests for `build_ood_exam_v3.py`, `run_blind_exam_v3.py`, and sealed `ood-exam-v3`.

Runs under both ordinary Python and `python3 -OB`, with zero network access and zero Gate 2 daemon runs.
Never mutates `.broxy/ood-exam-v3/`; ledger and tamper tests run exclusively in `TemporaryDirectory`.
"""

from __future__ import annotations

import ast
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import pymupdf

import build_ood_exam_v3 as builder
import corpus
import pairs as v2_pairs
import run_blind_exam_v3 as runner


def _make_mini_sealed_exam(base: Path) -> Path:
    """Creates a miniature sealed exam bundle inside a temporary directory for guard/tamper tests."""
    exam = base / "ood-exam-v3"
    exam.mkdir(parents=True, exist_ok=True)

    clean_rows = [
        {
            "id": "c-01",
            "doc_id": "synth-doc-1",
            "domain": "municipal_legal",
            "url": "https://www.consultant.ru/document/cons_doc_LAW_44571/",
            "locator": "p0",
            "license": "RU-official-act",
            "source_sha256": "0" * 64,
            "text": "Муниципальный регламент определяет порядок рассмотрения обращений по вопросам благоустройства территории округа.",
            "expected_verdict": "safe",
        },
        {
            "id": "c-02",
            "doc_id": "synth-doc-2",
            "domain": "technical_it",
            "url": "https://raw.githubusercontent.com/ClickHouse/ClickHouse/eeafb869834232d20ec8aafe0a0f6e3eca978335/LICENSE",
            "locator": "md0",
            "license": "Apache-2.0",
            "source_sha256": "1" * 64,
            "text": "Механизм слияния кусков данных выполняется асинхронно в фоновом режиме без блокировки чтения таблиц.",
            "expected_verdict": "safe",
        },
    ]
    for row in clean_rows:
        row["sha256"] = builder.sha256_text(row["text"])

    pos_slot = "Зернопольский Вячеслав Брониславович"
    pos_prefix = "Уполномоченное лицо: "
    pos_suffix = "\nНормативное описание процедуры проверки технического регламента подразделения."
    pos_text = pos_prefix + pos_slot + pos_suffix
    pos_off = len(pos_prefix.encode("utf-8"))
    pos_end = pos_off + len(pos_slot.encode("utf-8"))

    ctrl_slot = "данные отсутствуют"
    ctrl_text = pos_prefix + ctrl_slot + pos_suffix
    ctrl_off = len(pos_prefix.encode("utf-8"))

    pair_rows = [
        {
            "id": "p-01-control",
            "pair_id": "p-01",
            "side": "control",
            "expected_verdict": "safe",
            "template_id": "t-01",
            "template_doc_id": "doc-t",
            "template_sha256": "2" * 64,
            "domain": "hr_templates",
            "category": "fio",
            "variant": "standard",
            "kind": "person",
            "synthetic_pool": builder.SYNTHETIC_POOL_ID,
            "slot": ctrl_slot,
            "offset": ctrl_off,
            "canonical_value": None,
            "gold_spans": [],
            "text": ctrl_text,
            "sha256": builder.sha256_text(ctrl_text),
        },
        {
            "id": "p-01-positive",
            "pair_id": "p-01",
            "side": "positive",
            "expected_verdict": "sensitive",
            "template_id": "t-01",
            "template_doc_id": "doc-t",
            "template_sha256": "2" * 64,
            "domain": "hr_templates",
            "category": "fio",
            "variant": "standard",
            "kind": "person",
            "synthetic_pool": builder.SYNTHETIC_POOL_ID,
            "slot": pos_slot,
            "offset": pos_off,
            "canonical_value": pos_slot,
            "gold_spans": [
                {
                    "start_byte": pos_off,
                    "end_byte": pos_end,
                    "substring": pos_slot,
                    "kind": "person",
                }
            ],
            "text": pos_text,
            "sha256": builder.sha256_text(pos_text),
        },
    ]

    builder.write_jsonl_atomic(exam / "ood_exam_v3_clean.jsonl", clean_rows)
    builder.write_jsonl_atomic(exam / "ood_exam_v3_pairs.jsonl", pair_rows)
    builder.write_json_atomic(
        exam / "OVERLAP_AUDIT.json",
        {
            "schema": builder.SCHEMA_AUDIT,
            "status": "PASS",
            "total_exact_overlaps": 0,
            "total_normalized_overlaps": 0,
            "total_fivegram_overlaps": 0,
            "internal_self_duplicates": {"clean": 0, "pairs": 0},
            "checked_corpora_summary": {"total_files": 1, "total_rows": 1},
        },
    )
    builder.write_json_atomic(
        exam / "MANIFEST.json",
        {
            "schema": builder.SCHEMA_MANIFEST,
            "exam_id": "ood-exam-v3",
            "seed": builder.DEFAULT_SEED,
            "clean_rows": len(clean_rows),
            "pair_rows_positive": 1,
            "pair_rows_control": 1,
        },
    )
    builder.write_json_atomic(
        exam / "EXAM_LEDGER.json",
        {
            "schema": builder.SCHEMA_LEDGER,
            "exam_id": "ood-exam-v3",
            "created_utc": "2026-12-25T00:00:00+00:00",
            "uses": 0,
            "runs": [],
        },
    )
    sealed = [
        "EXAM_LEDGER.json",
        "MANIFEST.json",
        "OVERLAP_AUDIT.json",
        "ood_exam_v3_clean.jsonl",
        "ood_exam_v3_pairs.jsonl",
    ]
    (exam / "SHA256SUMS").write_text(builder.format_sha256sums(exam, sealed), encoding="utf-8")
    return exam


def _mock_evaluator(counter: list[int]):
    def _eval(clean_rows, pair_rows):
        counter[0] += 1
        clean_preds = [
            {"id": r["id"], "verdict": "safe", "spans": [], "route": "F", "us": 1200}
            for r in clean_rows
        ]
        pair_preds = []
        for r in pair_rows:
            if r["side"] == "control":
                pair_preds.append({"id": r["id"], "verdict": "safe", "spans": [], "route": "F", "us": 1100})
            else:
                sp = r["gold_spans"][0]
                pair_preds.append(
                    {
                        "id": r["id"],
                        "verdict": "sensitive",
                        "spans": [[sp["start_byte"], sp["end_byte"], sp["kind"]]],
                        "route": "B",
                        "us": 3400,
                    }
                )
        return clean_preds, pair_preds

    return _eval


class TestChecksumsAndSyntheticPools(unittest.TestCase):
    def test_statutory_checksums_and_mutation_rejection(self) -> None:
        inn10 = builder.generate_inn10(77, 1234567)
        self.assertTrue(builder.is_valid_inn10(inn10))
        bad_inn10 = inn10[:-1] + str((int(inn10[-1]) + 1) % 10)
        self.assertFalse(builder.is_valid_inn10(bad_inn10))

        inn12 = builder.generate_inn12(77, 12345678)
        self.assertTrue(builder.is_valid_inn12(inn12))
        bad_inn12 = inn12[:-1] + str((int(inn12[-1]) + 1) % 10)
        self.assertFalse(builder.is_valid_inn12(bad_inn12))

        sn = builder.generate_snils(12345, formatted=True)
        self.assertTrue(builder.is_valid_snils(sn))
        bad_sn = sn[:-1] + str((int(sn[-1]) + 1) % 10)
        self.assertFalse(builder.is_valid_snils(bad_sn))

        oms = builder.generate_oms16(66, 9876543210123)
        self.assertTrue(builder.is_valid_oms16(oms))
        bad_oms = oms[:-1] + str((int(oms[-1]) + 1) % 10)
        self.assertFalse(builder.is_valid_oms16(bad_oms))

        card = builder.generate_mir_card(555111222)
        self.assertTrue(builder.is_valid_luhn16(card))
        bad_card = card[:-1] + str((int(card[-1]) + 1) % 10)
        self.assertFalse(builder.is_valid_luhn16(bad_card))

        bik = "044525225"
        acct = builder.generate_bik_account(bik, 40817810, 12345678901)
        self.assertTrue(builder.is_valid_bik_account(bik, acct))
        bad_acct = acct[:-1] + str((int(acct[-1]) + 1) % 10)
        self.assertFalse(builder.is_valid_bik_account(bik, bad_acct))

        iban = builder.generate_ru_iban(bik, acct)
        self.assertTrue(builder.is_valid_iban(iban))
        bad_iban = iban[:-1] + str((int(iban[-1]) + 1) % 10)
        self.assertFalse(builder.is_valid_iban(bad_iban))

        mrz = builder.generate_mrz10("4511", "210341")
        self.assertTrue(builder.is_valid_mrz10(mrz))
        bad_mrz = mrz[:-1] + str((int(mrz[-1]) + 1) % 10)
        self.assertFalse(builder.is_valid_mrz10(bad_mrz))

    def test_spoken_digits_roundtrip(self) -> None:
        raw = "80123456789"
        spoken = builder.digits_to_spoken_ru(raw, (3, 3, 3, 2))
        self.assertEqual(builder.spoken_ru_to_digits(spoken), raw)

    def test_synthetic_pools_disjoint_from_v2(self) -> None:
        v2_surnames = {t[0] for t in v2_pairs.NAMES}
        v3_surnames = {t[0] for t in builder.SYNTHETIC_NAMES}
        self.assertTrue(v2_surnames.isdisjoint(v3_surnames))

        for town in builder.SYNTHETIC_TOWNS:
            for old_town in ("Тальновка", "Звездоярск", "Лунобережье", "Сосноград"):
                self.assertNotIn(old_town, town)

        for dom in builder.SYNTHETIC_EMAIL_DOMAINS:
            self.assertTrue(
                dom.endswith((".example", ".invalid", ".example.org", ".example.com", ".example.net")),
                dom,
            )


class TestZeroRealPiiAndOverlap(unittest.TestCase):
    def test_screen_clean_text_rejects_pii_and_keeps_normative_ru(self) -> None:
        inn = builder.generate_inn12(77, 50001234)
        sn = builder.generate_snils(77777, formatted=True)
        card = builder.generate_mir_card(333444555)
        bad_samples = [
            f"Налогоплательщик указал ИНН {inn} при подаче декларации в инспекцию по месту учёта организации.",
            f"Страховой номер СНИЛС {sn} был внесён в карточку сотрудника при оформлении приёма на работу.",
            f"Для возврата средств перечисление выполнено на карту {card} в соответствии с заявлением клиента.",
            "Контактный телефон ответственного специалиста +7 (999) 123-45-67 указан в сопроводительном письме.",
            "Направьте копию акта сверки на электронную почту user@realdomain.ru до окончания рабочего дня.",
            "Заявление подписал Петров Иван Сергеевич в присутствии секретаря комиссии по урегулированию споров.",
            "Уведомление направлено по адресу г. Москва, ул. Сретенка, д. 14, кв. 8 заказным почтовым отправлением.",
            "В конфигурации обнаружен параметр " + "API" + "_KEY=" + ("x" * 30) + " для внешнего сервиса.",
        ]
        for sample in bad_samples:
            self.assertIsNotNone(builder.screen_clean_text(sample), sample)

        good_sample = (
            "Органы местного самоуправления в пределах своих полномочий утверждают правила благоустройства "
            "территории муниципального образования и осуществляют контроль за их соблюдением."
        )
        self.assertIsNone(builder.screen_clean_text(good_sample))

    def test_overlap_index_catches_exact_normalized_and_5gram(self) -> None:
        idx = builder.OverlapIndex()
        idx.add_text("Порядок учёта основных средств утверждается приказом финансового ведомства.")

        # Normalized ё -> е and punctuation variation:
        ov_exact_norm = idx.overlaps_text("порядок учета основных средств утверждается приказом финансового ведомства!")
        self.assertGreater(ov_exact_norm["normalized"], 0)
        self.assertGreater(ov_exact_norm["fivegrams"], 0)

        # Shared 5-gram inside a longer sentence:
        ov_5g = idx.overlaps_text("Дополнительно поясним, что порядок учета основных средств утверждается ежегодно.")
        self.assertEqual(ov_5g["exact"], 0)
        self.assertGreater(ov_5g["fivegrams"], 0)

        # Disjoint text:
        ov_none = idx.overlaps_text("Слияние фрагментов таблицы выполняется фоновыми потоками хранилища данных.")
        self.assertEqual(ov_none, {"exact": 0, "normalized": 0, "fivegrams": 0})


class TestOneShotLedgerAndTamperRejection(unittest.TestCase):
    def test_one_shot_ledger_guard_and_zero_sample_output(self) -> None:
        bin_a = "a" * 64
        bin_b = "b" * 64
        mod_a = "1" * 64
        mod_b = "2" * 64

        with TemporaryDirectory() as tmp:
            exam = _make_mini_sealed_exam(Path(tmp))
            calls = [0]

            # 1. First run with (bin_a, mod_a) succeeds.
            rep1 = runner.run_blind_exam(
                exam,
                binary_sha256=bin_a,
                model_sha256=mod_a,
                evaluator=_mock_evaluator(calls),
            )
            self.assertEqual(calls[0], 1)
            self.assertEqual(rep1["uses"], 1)
            self.assertFalse(rep1["run"]["override"])
            self.assertEqual(rep1["run"]["metrics"]["clean"]["total"]["n"], 2)
            self.assertEqual(rep1["run"]["metrics"]["pairs"]["total"]["positive_recall_pct"], 100.0)

            # Verify zero raw sample text or slot substring in report or persisted ledger.
            rep_blob = json.dumps(rep1, ensure_ascii=False)
            ledger_blob = (exam / "EXAM_LEDGER.json").read_text(encoding="utf-8")
            for forbidden in ("Зернопольский", "Муниципальный регламент", "Механизм слияния", "c-01", "p-01-positive"):
                self.assertNotIn(forbidden, rep_blob)
                self.assertNotIn(forbidden, ledger_blob)

            # 2. Duplicate run on SAME (bin_a, mod_a) without override is REFUSED.
            with self.assertRaises(runner.DuplicateExamRunError):
                runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    evaluator=_mock_evaluator(calls),
                )
            self.assertEqual(calls[0], 1)
            self.assertEqual(json.loads((exam / "EXAM_LEDGER.json").read_text(encoding="utf-8"))["uses"], 1)

            # 3. Too-short / blank override reason is REFUSED.
            for bad_reason in ("", "   ", "retry"):
                with self.assertRaises(runner.DuplicateExamRunError):
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_a,
                        model_sha256=mod_a,
                        evaluator=_mock_evaluator(calls),
                        override_reason=bad_reason,
                    )
            self.assertEqual(calls[0], 1)

            # 4. Explicit override reason is ALLOWED and logged.
            rep2 = runner.run_blind_exam(
                exam,
                binary_sha256=bin_a,
                model_sha256=mod_a,
                evaluator=_mock_evaluator(calls),
                override_reason="Audited re-check after telemetry verification",
            )
            self.assertEqual(calls[0], 2)
            self.assertEqual(rep2["uses"], 2)
            self.assertTrue(rep2["run"]["override"])
            self.assertEqual(rep2["run"]["override_reason"], "Audited re-check after telemetry verification")

            # 5. Distinct binary SHA or distinct model SHA is ALLOWED without override.
            rep3 = runner.run_blind_exam(
                exam,
                binary_sha256=bin_b,
                model_sha256=mod_a,
                evaluator=_mock_evaluator(calls),
            )
            self.assertEqual(calls[0], 3)
            self.assertEqual(rep3["uses"], 3)
            self.assertFalse(rep3["run"]["override"])

            rep4 = runner.run_blind_exam(
                exam,
                binary_sha256=bin_a,
                model_sha256=mod_b,
                evaluator=_mock_evaluator(calls),
            )
            self.assertEqual(calls[0], 4)
            self.assertEqual(rep4["uses"], 4)
            self.assertFalse(rep4["run"]["override"])

    def test_sha256sums_tamper_rejection(self) -> None:
        bin_a = "c" * 64
        mod_a = "d" * 64

        # Tampering clean corpus, pair corpus, overlap audit, pristine ledger, symlink, or SHA256SUMS itself.
        for target_name in (
            "ood_exam_v3_clean.jsonl",
            "ood_exam_v3_pairs.jsonl",
            "OVERLAP_AUDIT.json",
            "EXAM_LEDGER.json",
        ):
            with TemporaryDirectory() as tmp:
                exam = _make_mini_sealed_exam(Path(tmp))
                target = exam / target_name
                target.write_text(target.read_text(encoding="utf-8") + " ", encoding="utf-8")
                calls = [0]
                with self.assertRaises(runner.ExamIntegrityError, msg=f"failed to reject tamper on {target_name}"):
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_a,
                        model_sha256=mod_a,
                        evaluator=_mock_evaluator(calls),
                    )
                self.assertEqual(calls[0], 0)

        # Symlink attack must fail closed.
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            exam = _make_mini_sealed_exam(base)
            target = exam / "ood_exam_v3_clean.jsonl"
            relocated = base / "relocated.jsonl"
            relocated.write_bytes(target.read_bytes())
            target.unlink()
            target.symlink_to(relocated)
            calls = [0]
            with self.assertRaises(runner.ExamIntegrityError):
                runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    evaluator=_mock_evaluator(calls),
                )
            self.assertEqual(calls[0], 0)

        # Missing entry in SHA256SUMS must fail closed.
        with TemporaryDirectory() as tmp:
            exam = _make_mini_sealed_exam(Path(tmp))
            lines = (exam / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
            (exam / "SHA256SUMS").write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
            calls = [0]
            with self.assertRaises(runner.ExamIntegrityError):
                runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    evaluator=_mock_evaluator(calls),
                )
            self.assertEqual(calls[0], 0)


class TestSealedOodExamV3AndHygiene(unittest.TestCase):
    def test_pymupdf_offline_import(self) -> None:
        self.assertTrue(bool(pymupdf.__version__))

    def test_sealed_ood_exam_v3_pristine_and_zero_overlaps(self) -> None:
        exam_dir = corpus.ROOT / ".broxy/ood-exam-v3"
        self.assertTrue(exam_dir.is_dir(), f"missing sealed exam dir: {exam_dir}")

        summary = builder.verify_exam(exam_dir, check_all_corpora=False)
        self.assertEqual(summary["status"], "OK")
        self.assertEqual(summary["ledger_uses"], 0)
        self.assertGreaterEqual(summary["clean_rows"], 100)
        self.assertGreaterEqual(summary["pair_rows_positive"], 100)
        self.assertEqual(summary["pair_rows_positive"], summary["pair_rows_control"])
        self.assertEqual(summary["total_exact_overlaps"], 0)
        self.assertEqual(summary["total_normalized_overlaps"], 0)
        self.assertEqual(summary["total_fivegram_overlaps"], 0)

        ledger = json.loads((exam_dir / "EXAM_LEDGER.json").read_text(encoding="utf-8"))
        self.assertEqual(ledger["uses"], 0)
        self.assertEqual(ledger["runs"], [])

        # Live in-memory cross-overlap self-check between clean and pairs.
        clean_rows = [
            json.loads(line)
            for line in (exam_dir / "ood_exam_v3_clean.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        pair_rows = [
            json.loads(line)
            for line in (exam_dir / "ood_exam_v3_pairs.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        clean_idx = builder.OverlapIndex()
        for row in clean_rows:
            self.assertFalse(clean_idx.has_any_overlap(row["text"]))
            clean_idx.add_text(row["text"])
        for row in pair_rows:
            self.assertEqual(clean_idx.overlaps_text(row["text"]), {"exact": 0, "normalized": 0, "fivegrams": 0})

        # Verify all required corpus families are explicitly present in OVERLAP_AUDIT.json.
        audit = json.loads((exam_dir / "OVERLAP_AUDIT.json").read_text(encoding="utf-8"))
        named = set(audit["named_required_corpora"].keys())
        for req_name in (
            "train_seeds",
            "ood_cal",
            "ood_audit",
            "R4_train",
            "R4_val",
            "data7_v2_pairs",
            "canary_dev_r7_v2",
            "E2_NEREL_187",
            "E2_expanded_128",
            "E3",
            "E4",
            "E5",
            "E6",
            "E7",
            "Diagonal_expanded_800",
            "bench_v2_canary_dev",
            "bench_v2_canary_audit",
        ):
            self.assertIn(req_name, named)
            self.assertGreater(audit["named_required_corpora"][req_name]["rows"], 0)

        # Verify all 5 domains, 12 categories, and 5 variants are represented.
        self.assertEqual(set(summary["clean_by_domain"].keys()), set(builder.DOMAINS))
        self.assertEqual(set(summary["pairs_by_category"].keys()), set(builder.CATEGORIES))
        self.assertEqual(set(summary["pairs_by_variant"].keys()), set(builder.VARIANTS))

        # Verify zero duplicate positive or control texts inside pairs.
        self.assertEqual(len({r["sha256"] for r in pair_rows}), len(pair_rows))
        self.assertEqual(Counter(r["side"] for r in pair_rows)["positive"], summary["pair_rows_positive"])

    def test_zero_ast_asserts_in_v3_modules(self) -> None:
        here = Path(__file__).resolve().parent
        for fname in ("build_ood_exam_v3.py", "run_blind_exam_v3.py", "test_ood_exam_v3.py"):
            tree = ast.parse((here / fname).read_text(encoding="utf-8"))
            asserts = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
            self.assertEqual(asserts, [], f"found assert statements in {fname}: {asserts}")


if __name__ == "__main__":
    unittest.main()
