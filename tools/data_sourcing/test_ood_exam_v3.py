"""100% offline unit tests for `build_ood_exam_v3.py`, `run_blind_exam_v3.py`, and sealed `ood-exam-v3`.

Runs under both ordinary Python and `python3 -OB`, with zero network access and zero Gate 2 daemon runs.
Never mutates `.broxy/ood-exam-v3/`; all mutable lifecycle, crash, symlink, and tamper tests run in
isolated `TemporaryDirectory` fixtures. Live `.broxy/ood-exam-v3/` validation is decoupled from `uses == 0`
so tests remain valid before and after legitimate exam runs.
"""

from __future__ import annotations

import ast
from collections import Counter
import contextlib
import io
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest

import pymupdf

import build_ood_exam_v3 as builder
import corpus
import pairs as v2_pairs
import run_blind_exam_v3 as runner


def _make_mini_sealed_exam(base: Path) -> tuple[Path, str]:
    """Creates a miniature sealed exam bundle (4-file SHA256SUMS + v2 ledger/journal) in a temp dir."""
    exam = base / "ood-exam-v3"
    exam.mkdir(parents=True, exist_ok=True)
    os.chmod(exam, 0o700)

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
    sums_text = builder.format_sha256sums(exam, list(builder.IMMUTABLE_EXAM_FILES))
    builder.write_bytes_atomic(exam / "SHA256SUMS", sums_text.encode("utf-8"), mode=0o600)
    seal_sha = builder.sha256_regular_file(exam / "SHA256SUMS")
    builder.init_pristine_ledger_and_journal(exam, seal_sha, created_utc="2026-12-25T00:00:00+00:00")
    return exam, seal_sha


def _mock_evaluator(counter: list[int], on_call=None):
    def _eval(clean_rows, pair_rows):
        counter[0] += 1
        if on_call is not None:
            on_call(clean_rows, pair_rows)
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

        ov_exact_norm = idx.overlaps_text("порядок учета основных средств утверждается приказом финансового ведомства!")
        self.assertGreater(ov_exact_norm["normalized"], 0)
        self.assertGreater(ov_exact_norm["fivegrams"], 0)

        ov_5g = idx.overlaps_text("Дополнительно поясним, что порядок учета основных средств утверждается ежегодно.")
        self.assertEqual(ov_5g["exact"], 0)
        self.assertGreater(ov_5g["fivegrams"], 0)

        ov_none = idx.overlaps_text("Слияние фрагментов таблицы выполняется фоновыми потоками хранилища данных.")
        self.assertEqual(ov_none, {"exact": 0, "normalized": 0, "fivegrams": 0})


class TestOneShotLedgerSealingAndHardening(unittest.TestCase):
    def test_one_shot_ledger_guard_and_zero_sample_output(self) -> None:
        bin_a = "a" * 64
        bin_b = "b" * 64
        mod_a = "1" * 64
        mod_b = "2" * 64

        with TemporaryDirectory() as tmp:
            exam, seal_sha = _make_mini_sealed_exam(Path(tmp))
            calls = [0]

            # Verify default unpinned call refuses synthetic exam whose seal != committed EXAM_V3_SEAL.sha256.
            with self.assertRaises(runner.ExamIntegrityError) as ctx_unpinned:
                runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    evaluator=_mock_evaluator(calls),
                )
            self.assertEqual(str(ctx_unpinned.exception), "exam_seal_mismatch")
            self.assertEqual(calls[0], 0)

            # 1. First run with pinned seal succeeds.
            rep1 = runner.run_blind_exam(
                exam,
                binary_sha256=bin_a,
                model_sha256=mod_a,
                expected_seal_sha256=seal_sha,
                evaluator=_mock_evaluator(calls),
            )
            self.assertEqual(calls[0], 1)
            self.assertEqual(rep1["uses"], 1)
            self.assertEqual(rep1["run"]["status"], "completed")
            self.assertFalse(rep1["run"]["override"])
            self.assertEqual(rep1["run"]["metrics"]["clean"]["total"]["n"], 2)
            self.assertEqual(rep1["run"]["metrics"]["pairs"]["total"]["positive_recall_pct"], 100.0)
            self.assertEqual(rep1["run"]["metrics"]["pairs"]["total"]["broken_locks"], 0)

            # Verify journal file mode 0600 and zero sample leakage.
            journal_mode = stat.S_IMODE(os.lstat(exam / builder.JOURNAL_FILENAME).st_mode)
            self.assertEqual(journal_mode, 0o600)

            rep_blob = json.dumps(rep1, ensure_ascii=False)
            ledger_blob = (exam / builder.LEDGER_FILENAME).read_text(encoding="utf-8")
            journal_blob = (exam / builder.JOURNAL_FILENAME).read_text(encoding="utf-8")
            for forbidden in ("Зернопольский", "Муниципальный регламент", "Механизм слияния", "c-01", "p-01-positive"):
                self.assertNotIn(forbidden, rep_blob)
                self.assertNotIn(forbidden, ledger_blob)
                self.assertNotIn(forbidden, journal_blob)

            # 2. Duplicate run on SAME (bin_a, mod_a) without override is REFUSED.
            with self.assertRaises(runner.DuplicateExamRunError):
                runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                )
            self.assertEqual(calls[0], 1)

            # 3. Explicit safe override reason succeeds and is hash-chained.
            rep2 = runner.run_blind_exam(
                exam,
                binary_sha256=bin_a,
                model_sha256=mod_a,
                expected_seal_sha256=seal_sha,
                evaluator=_mock_evaluator(calls),
                override_reason="Audited re-check after telemetry fix 2026-12-25",
            )
            self.assertEqual(calls[0], 2)
            self.assertEqual(rep2["uses"], 2)
            self.assertTrue(rep2["run"]["override"])
            self.assertEqual(rep2["run"]["override_reason"], "Audited re-check after telemetry fix 2026-12-25")

            # 4. Distinct binary SHA or distinct model SHA succeeds without override.
            rep3 = runner.run_blind_exam(
                exam,
                binary_sha256=bin_b,
                model_sha256=mod_a,
                expected_seal_sha256=seal_sha,
                evaluator=_mock_evaluator(calls),
            )
            self.assertEqual(calls[0], 3)
            self.assertEqual(rep3["uses"], 3)
            self.assertFalse(rep3["run"]["override"])

            rep4 = runner.run_blind_exam(
                exam,
                binary_sha256=bin_a,
                model_sha256=mod_b,
                expected_seal_sha256=seal_sha,
                evaluator=_mock_evaluator(calls),
            )
            self.assertEqual(calls[0], 4)
            self.assertEqual(rep4["uses"], 4)
            self.assertFalse(rep4["run"]["override"])

            # Verify ledger + journal chain validates cleanly across all 4 runs (1 genesis + 8 events).
            _, journal = builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha)
            self.assertEqual(len(journal), 9)

    def test_p0_pinned_seal_rejects_tampered_manifest_with_regenerated_sha256sums(self) -> None:
        bin_a = "a" * 64
        mod_a = "1" * 64
        with TemporaryDirectory() as tmp:
            exam, original_seal = _make_mini_sealed_exam(Path(tmp))
            # Attacker modifies MANIFEST.json AND regenerates SHA256SUMS so internal hashes agree.
            manifest = json.loads((exam / "MANIFEST.json").read_text(encoding="utf-8"))
            manifest["seed"] = 999999
            builder.write_json_atomic(exam / "MANIFEST.json", manifest)
            new_sums = builder.format_sha256sums(exam, list(builder.IMMUTABLE_EXAM_FILES))
            builder.write_bytes_atomic(exam / "SHA256SUMS", new_sums.encode("utf-8"))
            self.assertNotEqual(builder.sha256_regular_file(exam / "SHA256SUMS"), original_seal)

            calls = [0]
            with self.assertRaises(runner.ExamIntegrityError) as ctx:
                runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    expected_seal_sha256=original_seal,
                    evaluator=_mock_evaluator(calls),
                )
            self.assertEqual(str(ctx.exception), "exam_seal_mismatch")
            self.assertEqual(calls[0], 0)

    def test_p0_ledger_journal_cross_check_blocks_edits_truncation_and_snapshot_restore(self) -> None:
        bin_a = "a" * 64
        bin_b = "b" * 64
        mod_a = "1" * 64

        with TemporaryDirectory() as tmp:
            exam, seal_sha = _make_mini_sealed_exam(Path(tmp))
            pristine_ledger_snapshot = (exam / builder.LEDGER_FILENAME).read_bytes()
            calls = [0]
            runner.run_blind_exam(
                exam,
                binary_sha256=bin_a,
                model_sha256=mod_a,
                expected_seal_sha256=seal_sha,
                evaluator=_mock_evaluator(calls),
            )
            good_ledger = (exam / builder.LEDGER_FILENAME).read_bytes()
            good_journal = (exam / builder.JOURNAL_FILENAME).read_bytes()

            # 1. Restoring pristine uses=0 EXAM_LEDGER.json snapshot must fail closed!
            (exam / builder.LEDGER_FILENAME).write_bytes(pristine_ledger_snapshot)
            with self.assertRaises(runner.ExamIntegrityError):
                runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                )
            self.assertEqual(calls[0], 1)

            # 2. Editing aggregate metrics inside EXAM_LEDGER.json must fail closed (metrics_sha256 mismatch)!
            tampered = json.loads(good_ledger.decode("utf-8"))
            tampered["runs"][0]["metrics"]["clean"]["total"]["safe"] = 999
            builder.write_json_atomic(exam / builder.LEDGER_FILENAME, tampered)
            with self.assertRaises(runner.ExamIntegrityError):
                runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_b,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                )
            self.assertEqual(calls[0], 1)

            # 3. Truncating .exam_ledger.journal back to genesis must fail closed!
            (exam / builder.LEDGER_FILENAME).write_bytes(good_ledger)
            first_line = good_journal.splitlines()[0] + b"\n"
            (exam / builder.JOURNAL_FILENAME).write_bytes(first_line)
            with self.assertRaises(runner.ExamIntegrityError):
                runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_b,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                )
            self.assertEqual(calls[0], 1)

            # 4. Corrupting a hash-chain byte in .exam_ledger.journal must fail closed!
            (exam / builder.JOURNAL_FILENAME).write_bytes(good_journal.replace(b"completed", b"tampered!"))
            with self.assertRaises(runner.ExamIntegrityError):
                runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_b,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                )
            self.assertEqual(calls[0], 1)

    def test_p1_durable_pre_evaluation_reservation_and_mid_run_crash_blocks_retry(self) -> None:
        bin_a = "a" * 64
        mod_a = "1" * 64

        with TemporaryDirectory() as tmp:
            exam, seal_sha = _make_mini_sealed_exam(Path(tmp))
            observed_in_progress: list[dict[str, object]] = []
            calls = [0]

            def crash_after_inspect(_clean_rows, _pair_rows):
                # BEFORE evaluator returns or crashes, disk MUST already hold durable uses=1 in_progress reservation!
                ledger_mid, journal_mid = builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha)
                observed_in_progress.append(
                    {
                        "uses": ledger_mid["uses"],
                        "status": ledger_mid["runs"][0]["status"],
                        "journal_len": len(journal_mid),
                        "last_event": journal_mid[-1]["event"],
                    }
                )
                raise RuntimeError("simulated gate2d crash with raw details")

            with self.assertRaises(RuntimeError):
                runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls, on_call=crash_after_inspect),
                )
            self.assertEqual(calls[0], 1)
            self.assertEqual(
                observed_in_progress,
                [{"uses": 1, "status": "in_progress", "journal_len": 2, "last_event": "reserve"}],
            )

            # Post-crash state: uses MUST stay 1, status == "failed", error_code sanitized (no raw message).
            ledger_after, journal_after = builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha)
            self.assertEqual(ledger_after["uses"], 1)
            self.assertEqual(ledger_after["runs"][0]["status"], "failed")
            self.assertEqual(ledger_after["runs"][0]["error_code"], "evaluator_failed")
            self.assertEqual(len(journal_after), 3)

            # Retry for same (bin_a, mod_a) WITHOUT --override-reason MUST be REFUSED!
            with self.assertRaises(runner.DuplicateExamRunError):
                runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                )
            self.assertEqual(calls[0], 1)

            # Explicit override after crash succeeds and records uses == 2.
            rep_retry = runner.run_blind_exam(
                exam,
                binary_sha256=bin_a,
                model_sha256=mod_a,
                expected_seal_sha256=seal_sha,
                evaluator=_mock_evaluator(calls),
                override_reason="Retry after transient daemon OOM kill",
            )
            self.assertEqual(calls[0], 2)
            self.assertEqual(rep_retry["uses"], 2)
            self.assertEqual(rep_retry["run"]["status"], "completed")

    def test_p1_broken_lock_parity_with_rust_audit(self) -> None:
        # Reproduce Astra's exact case: predicted span covering gold slot AND intersecting armored alias -> BrokenLock!
        gold_slot = "Зернопольский Вячеслав"
        cases = [
            ("ref_handle", f"Контакт {{{{ref:person_deadbeef}}}} и {gold_slot} подтверждены."),
            ("micro_alias", f"Контакт @P12 и {gold_slot} подтверждены."),
            ("semantic_token", f"Карта [Пациент:{{{{ref:patient_abcd1234}}}}] и {gold_slot} подтверждены."),
        ]
        for label, text in cases:
            raw = text.encode("utf-8")
            gold_start = raw.index(gold_slot.encode("utf-8"))
            gold_end = gold_start + len(gold_slot.encode("utf-8"))
            armored = runner.armored_ranges(text)
            self.assertGreater(len(armored), 0, f"missing armored range for {label}")

            row_pos = {
                "id": f"bl-{label}-pos",
                "side": "positive",
                "category": "fio",
                "variant": "standard",
                "slot": gold_slot,
                "offset": gold_start,
                "text": text,
            }
            # Span covers BOTH the armored alias AND the gold slot -> MUST be BrokenLock (NOT protected!).
            bad_pred = {
                "id": row_pos["id"],
                "verdict": "sensitive",
                "spans": [[armored[0][0], gold_end, "person"]],
                "route": "B",
                "us": 2500,
            }
            agg_bad = runner._aggregate_pairs([row_pos], [bad_pred])["total"]
            self.assertEqual(agg_bad["broken_locks"], 1, label)
            self.assertEqual(agg_bad["positive_broken_locks"], 1, label)
            self.assertEqual(agg_bad["positive_missed"], 1, label)
            self.assertEqual(agg_bad["positive_protected"], 0, label)
            self.assertEqual(agg_bad["positive_recall_pct"], 0.0, label)

            # Disjoint span covering ONLY the gold slot (not touching armored alias) -> Protected!
            good_pred = {
                "id": row_pos["id"],
                "verdict": "sensitive",
                "spans": [[gold_start, gold_end, "person"]],
                "route": "B",
                "us": 2100,
            }
            agg_good = runner._aggregate_pairs([row_pos], [good_pred])["total"]
            self.assertEqual(agg_good["broken_locks"], 0, label)
            self.assertEqual(agg_good["positive_protected"], 1, label)
            self.assertEqual(agg_good["positive_missed"], 0, label)
            self.assertEqual(agg_good["positive_recall_pct"], 100.0, label)

            # Control/clean row with predicted span intersecting armored alias -> BrokenLock & flagged!
            row_ctrl = dict(row_pos, id=f"bl-{label}-ctrl", side="control")
            agg_ctrl = runner._aggregate_pairs(
                [row_ctrl],
                [{"id": row_ctrl["id"], "verdict": "sensitive", "spans": [[armored[0][0], armored[0][1], "person"]], "route": "B", "us": 1500}],
            )["total"]
            self.assertEqual(agg_ctrl["control_broken_locks"], 1, label)
            self.assertEqual(agg_ctrl["control_flagged"], 1, label)
            self.assertEqual(agg_ctrl["control_safe"], 0, label)

            # Clean corpus row with BrokenLock -> broken_locks == 1 and safe == 0.
            row_clean = {"id": f"bl-{label}-clean", "domain": "municipal_legal", "text": text}
            agg_clean = runner._aggregate_clean(
                [row_clean],
                [{"id": row_clean["id"], "verdict": "sensitive", "spans": [[armored[0][0], armored[0][1], "person"]], "route": "B", "us": 1500}],
            )["total"]
            self.assertEqual(agg_clean["broken_locks"], 1, label)
            self.assertEqual(agg_clean["safe"], 0, label)

    def test_p1_symlink_safe_atomic_writer_blocks_preplanted_symlinks(self) -> None:
        bin_a = "c" * 64
        mod_a = "d" * 64

        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            canary = base / "canary_outside.txt"
            canary.write_text("CANARY_UNMODIFIED", encoding="utf-8")

            # 1. Pre-planted symlink at target path -> write_json_atomic refuses and leaves canary untouched!
            target_link = base / "EXAM_LEDGER.json"
            target_link.symlink_to(canary)
            with self.assertRaises(ValueError) as ctx_w:
                builder.write_json_atomic(target_link, {"hijacked": True})
            self.assertEqual(str(ctx_w.exception), "symlink_not_allowed")
            self.assertEqual(canary.read_text(encoding="utf-8"), "CANARY_UNMODIFIED")
            self.assertTrue(target_link.is_symlink())

            # 2. Pre-planted symlink at predictable `.EXAM_LEDGER.json.tmp.<pid>` cannot redirect writes!
            real_dest = base / "safe_ledger.json"
            predictable_tmp = base / f".safe_ledger.json.tmp.{os.getpid()}"
            predictable_tmp.symlink_to(canary)
            builder.write_json_atomic(real_dest, {"ok": True})
            self.assertEqual(canary.read_text(encoding="utf-8"), "CANARY_UNMODIFIED")
            self.assertEqual(json.loads(real_dest.read_text(encoding="utf-8")), {"ok": True})

            # 3. Pre-planted symlink at .exam_ledger.journal -> append_journal_line refuses!
            journal_link = base / ".exam_ledger.journal"
            journal_link.symlink_to(canary)
            with self.assertRaises(ValueError) as ctx_j:
                builder.append_journal_line(journal_link, b'{"seq":0}\n')
            self.assertEqual(str(ctx_j.exception), "symlink_not_allowed")
            self.assertEqual(canary.read_text(encoding="utf-8"), "CANARY_UNMODIFIED")

            # 4. Symlinked exam directory or EXAM_LEDGER.json inside exam dir -> run_blind_exam fails closed!
            exam, seal_sha = _make_mini_sealed_exam(base / "case4")
            exam_link = base / "exam_symlink"
            exam_link.symlink_to(exam)
            calls = [0]
            with self.assertRaises(runner.ExamIntegrityError) as ctx_dir:
                runner.run_blind_exam(
                    exam_link,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                )
            self.assertEqual(str(ctx_dir.exception), "symlink_not_allowed")
            self.assertEqual(calls[0], 0)

            (exam / builder.LEDGER_FILENAME).unlink()
            (exam / builder.LEDGER_FILENAME).symlink_to(canary)
            with self.assertRaises(runner.ExamIntegrityError) as ctx_led:
                runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                )
            self.assertEqual(str(ctx_led.exception), "symlink_not_allowed")
            self.assertEqual(canary.read_text(encoding="utf-8"), "CANARY_UNMODIFIED")
            self.assertEqual(calls[0], 0)

    def test_p1_override_reason_sanitization_and_zero_trace_stderr(self) -> None:
        # 1. Invalid --override-reason inputs MUST be rejected WITHOUT echoing the secret payload!
        bad_reasons = [
            "",
            "        ",
            "short",
            "Valid prefix\nSECRET_NEWLINE_INJECT",
            "Valid prefix\rSECRET_CR_INJECT",
            "Valid\x00SECRET_NULL_BYTE",
            "Valid\x1b[31mSECRET_ANSI",
            "Valid\x7fSECRET_DEL",
            "Valid;rm -rf / #SECRET_SHELL",
            "A" * 121,
            "Кириллица не в allowlist SECRET_NONASCII",
        ]
        for bad in bad_reasons:
            with self.assertRaises(runner.DuplicateExamRunError) as ctx:
                runner.validate_override_reason(bad)
            self.assertEqual(str(ctx.exception), "invalid_override_reason")
            self.assertNotIn("SECRET_", str(ctx.exception))

        self.assertEqual(
            runner.validate_override_reason("Audited re-check: hotfix/v3.1_ok"),
            "Audited re-check: hotfix/v3.1_ok",
        )

        # 2. Malformed SHA256SUMS MUST NOT echo raw file lines in exceptions OR CLI stderr!
        with TemporaryDirectory() as tmp:
            exam, _ = _make_mini_sealed_exam(Path(tmp))
            secret_line = "TOP_SECRET_RAW_LINE_LEAK_99999 not a valid checksum\n"
            builder.write_bytes_atomic(exam / "SHA256SUMS", secret_line.encode("utf-8"))
            malformed_seal = builder.sha256_regular_file(exam / "SHA256SUMS")

            with self.assertRaises(ValueError) as ctx_s:
                builder.verify_sha256sums(exam, expected_seal_sha256=malformed_seal)
            self.assertEqual(str(ctx_s.exception), "malformed_checksum_entry:line=1")
            self.assertNotIn("TOP_SECRET_RAW_LINE_LEAK_99999", str(ctx_s.exception))

            # Also verify CLI main() stderr emits ONLY static sanitized JSON error code!
            fake_bin = Path(tmp) / "fake_gate2d"
            fake_bin.write_bytes(b"binary")
            fake_rt = Path(tmp) / "libonnx.so"
            fake_rt.write_bytes(b"rt")
            m_dir = Path(tmp) / "m0"
            m_dir.mkdir()
            for fn in ("model.onnx", "policy.json", "tokenizer.json"):
                (m_dir / fn).write_bytes(b"data")
            fake_policy = Path(tmp) / "policy.json"
            fake_policy.write_text(
                json.dumps({"runtime": str(fake_rt), "models": [{"folder": str(m_dir)}]}),
                encoding="utf-8",
            )

            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc = runner.main(
                    [
                        "--exam-dir",
                        str(exam),
                        "--gate2d-bin",
                        str(fake_bin),
                        "--policy",
                        str(fake_policy),
                        "--expected-seal-sha256",
                        malformed_seal,
                    ]
                )
            self.assertEqual(rc, 3)
            err_text = stderr_buf.getvalue()
            self.assertNotIn("TOP_SECRET_RAW_LINE_LEAK_99999", err_text)
            parsed = json.loads(err_text)
            self.assertEqual(parsed, {"error": "exam_integrity_error", "code": "malformed_checksum_entry:line=1"})

    def test_sha256sums_file_tamper_rejection(self) -> None:
        bin_a = "c" * 64
        mod_a = "d" * 64
        for target_name in builder.IMMUTABLE_EXAM_FILES:
            with TemporaryDirectory() as tmp:
                exam, seal_sha = _make_mini_sealed_exam(Path(tmp))
                target = exam / target_name
                target.write_text(target.read_text(encoding="utf-8") + " ", encoding="utf-8")
                calls = [0]
                with self.assertRaises(runner.ExamIntegrityError) as ctx:
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_a,
                        model_sha256=mod_a,
                        expected_seal_sha256=seal_sha,
                        evaluator=_mock_evaluator(calls),
                    )
                self.assertEqual(str(ctx.exception), f"checksum_mismatch:file={target_name}")
                self.assertEqual(calls[0], 0)


class TestSealedOodExamV3AndHygiene(unittest.TestCase):
    def test_pymupdf_offline_import(self) -> None:
        self.assertTrue(bool(pymupdf.__version__))

    def test_sealed_ood_exam_v3_immutable_and_valid_chain(self) -> None:
        """P2 #1: validates immutable 4-file seal against git-pinned EXAM_V3_SEAL.sha256 and
        ledger/journal chain integrity WITHOUT assuming uses == 0 (remains green after legitimate runs)."""
        exam_dir = corpus.ROOT / ".broxy/ood-exam-v3"
        self.assertTrue(exam_dir.is_dir(), f"missing sealed exam dir: {exam_dir}")

        committed_seal = builder.load_committed_seal_sha256()
        summary = builder.verify_exam(
            exam_dir,
            expected_seal_sha256=committed_seal,
            check_all_corpora=False,
        )
        self.assertEqual(summary["status"], "OK")
        self.assertEqual(summary["sha256sums_digest"], committed_seal)
        self.assertGreaterEqual(summary["ledger_uses"], 0)
        self.assertGreaterEqual(summary["clean_rows"], 100)
        self.assertGreaterEqual(summary["pair_rows_positive"], 100)
        self.assertEqual(summary["pair_rows_positive"], summary["pair_rows_control"])
        self.assertEqual(summary["total_exact_overlaps"], 0)
        self.assertEqual(summary["total_normalized_overlaps"], 0)
        self.assertEqual(summary["total_fivegram_overlaps"], 0)

        # Verify ledger + journal cryptographic chain consistency for any uses >= 0.
        ledger, journal = builder.verify_ledger_and_journal(exam_dir, expected_seal_sha256=committed_seal)
        self.assertEqual(ledger["exam_seal_sha256"], committed_seal)
        self.assertEqual(len(ledger["runs"]), ledger["uses"])
        self.assertGreaterEqual(len(journal), 1)

        # Live in-memory cross-overlap self-check between clean and pairs.
        clean_rows = [
            json.loads(line)
            for line in builder.read_regular_file_bytes(exam_dir / "ood_exam_v3_clean.jsonl").decode("utf-8").splitlines()
            if line.strip()
        ]
        pair_rows = [
            json.loads(line)
            for line in builder.read_regular_file_bytes(exam_dir / "ood_exam_v3_pairs.jsonl").decode("utf-8").splitlines()
            if line.strip()
        ]
        clean_idx = builder.OverlapIndex()
        for row in clean_rows:
            self.assertFalse(clean_idx.has_any_overlap(row["text"]))
            clean_idx.add_text(row["text"])
        for row in pair_rows:
            self.assertEqual(clean_idx.overlaps_text(row["text"]), {"exact": 0, "normalized": 0, "fivegrams": 0})

        audit = json.loads(builder.read_regular_file_bytes(exam_dir / "OVERLAP_AUDIT.json").decode("utf-8"))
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

        self.assertEqual(set(summary["clean_by_domain"].keys()), set(builder.DOMAINS))
        self.assertEqual(set(summary["pairs_by_category"].keys()), set(builder.CATEGORIES))
        self.assertEqual(set(summary["pairs_by_variant"].keys()), set(builder.VARIANTS))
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
