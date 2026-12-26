"""100% offline unit tests for `build_ood_exam_v3.py`, `run_blind_exam_v3.py`, and sealed `ood-exam-v3`.

Runs under both ordinary Python and `python3 -OB`, with zero network access and zero Gate 2 daemon runs.
Never mutates `.broxy/ood-exam-v3/` and isolates `BROXY_EXAM_STATE_DIR` inside `TemporaryDirectory`
so tests never pollute `$HOME/.local/state/broxy/`. Live `.broxy/ood-exam-v3/` validation is decoupled
from `uses == 0` so tests remain valid before and after legitimate exam runs.
"""

from __future__ import annotations

import ast
from collections import Counter
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

import pymupdf

import build_ood_exam_v3 as builder
import corpus
import pairs as v2_pairs
import run_blind_exam_v3 as runner


@contextlib.contextmanager
def _isolated_state_dir(base: Path):
    state_dir = base / "exam-state"
    with mock.patch.dict(os.environ, {"BROXY_EXAM_STATE_DIR": str(state_dir)}):
        yield state_dir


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
            base = Path(tmp)
            with _isolated_state_dir(base) as state_dir:
                exam, seal_sha = _make_mini_sealed_exam(base)
                calls = [0]

                # Pristine uses == 0 must NOT have an external checkpoint file yet.
                self.assertFalse(builder.resolve_checkpoint_path(seal_sha).exists())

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

                # 1. First run with pinned seal succeeds and creates 0600 external checkpoint.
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

                ckpt_path = state_dir / f"{seal_sha}.checkpoint.json"
                self.assertTrue(ckpt_path.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(ckpt_path).st_mode), 0o600)
                ckpt = json.loads(ckpt_path.read_text(encoding="utf-8"))
                self.assertEqual(ckpt["min_uses"], 1)
                self.assertEqual(ckpt["journal_lines"], 3)
                self.assertEqual(ckpt["chain_head_sha256"], rep1["chain_head_sha256"])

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

                # 3. Closed enum override reason succeeds and is hash-chained.
                rep2 = runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                    override_reason="post_fix_reverify",
                )
                self.assertEqual(calls[0], 2)
                self.assertEqual(rep2["uses"], 2)
                self.assertTrue(rep2["run"]["override"])
                self.assertEqual(rep2["run"]["override_reason"], "post_fix_reverify")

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

                _, journal = builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha)
                self.assertEqual(len(journal), 9)

    def test_p0_external_checkpoint_catches_joint_ledger_and_journal_rollback(self) -> None:
        bin_a = "a" * 64
        mod_a = "1" * 64

        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            with _isolated_state_dir(base):
                exam, seal_sha = _make_mini_sealed_exam(base)
                pristine_ledger = (exam / builder.LEDGER_FILENAME).read_bytes()
                pristine_journal = (exam / builder.JOURNAL_FILENAME).read_bytes()
                calls = [0]

                runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                )
                self.assertEqual(calls[0], 1)

                # Attacker restores BOTH EXAM_LEDGER.json AND .exam_ledger.journal to pristine uses=0!
                (exam / builder.LEDGER_FILENAME).write_bytes(pristine_ledger)
                (exam / builder.JOURNAL_FILENAME).write_bytes(pristine_journal)

                with self.assertRaises(ValueError) as ctx_v:
                    builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha)
                self.assertEqual(str(ctx_v.exception), "ledger_rollback_detected")

                with self.assertRaises(runner.ExamIntegrityError) as ctx_r:
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_a,
                        model_sha256=mod_a,
                        expected_seal_sha256=seal_sha,
                        evaluator=_mock_evaluator(calls),
                    )
                self.assertEqual(str(ctx_r.exception), "ledger_rollback_detected")
                self.assertEqual(calls[0], 1)

    def test_p0_pinned_seal_rejects_tampered_manifest_with_regenerated_sha256sums(self) -> None:
        bin_a = "a" * 64
        mod_a = "1" * 64
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            with _isolated_state_dir(base):
                exam, original_seal = _make_mini_sealed_exam(base)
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
            base = Path(tmp)
            with _isolated_state_dir(base):
                exam, seal_sha = _make_mini_sealed_exam(base)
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

                # 1. Restoring pristine uses=0 EXAM_LEDGER.json snapshot after completed run (lag=2) must fail closed!
                (exam / builder.LEDGER_FILENAME).write_bytes(pristine_ledger_snapshot)
                with self.assertRaises(runner.ExamIntegrityError) as ctx_snap:
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_a,
                        model_sha256=mod_a,
                        expected_seal_sha256=seal_sha,
                        evaluator=_mock_evaluator(calls),
                    )
                self.assertEqual(str(ctx_snap.exception), "ledger_journal_desync")
                self.assertEqual(calls[0], 1)

                # 2. Editing aggregate metrics inside EXAM_LEDGER.json must fail closed!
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
                with self.assertRaises(runner.ExamIntegrityError) as ctx_trunc:
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_b,
                        model_sha256=mod_a,
                        expected_seal_sha256=seal_sha,
                        evaluator=_mock_evaluator(calls),
                    )
                self.assertEqual(str(ctx_trunc.exception), "ledger_rollback_detected")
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

    def test_p1_r3_exact_canonical_ledger_equality_and_strict_json_parsing(self) -> None:
        """Astra R3 P1: extra unjournaled fields (sync & lagging), missing nullable fields,
        boolean uses=true, and duplicate JSON keys MUST all fail closed."""
        bin_a = "a" * 64
        bin_b = "b" * 64
        mod_a = "1" * 64

        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            with _isolated_state_dir(base):
                exam, seal_sha = _make_mini_sealed_exam(base)
                calls = [0]
                runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                )
                good_ledger = json.loads((exam / builder.LEDGER_FILENAME).read_text(encoding="utf-8"))

                # 1a. Extra unjournaled top-level field in synchronized EXAM_LEDGER.json -> FAIL CLOSED.
                extra_top = dict(good_ledger, unjournaled_note="injected")
                builder.write_json_atomic(exam / builder.LEDGER_FILENAME, extra_top)
                with self.assertRaises(runner.ExamIntegrityError) as ctx1a:
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_b,
                        model_sha256=mod_a,
                        expected_seal_sha256=seal_sha,
                        evaluator=_mock_evaluator(calls),
                    )
                self.assertEqual(str(ctx1a.exception), "ledger_journal_desync")

                # 1b. Extra unjournaled field inside runs[0] -> FAIL CLOSED.
                extra_run = json.loads(json.dumps(good_ledger))
                extra_run["runs"][0]["extra_field"] = 123
                builder.write_json_atomic(exam / builder.LEDGER_FILENAME, extra_run)
                with self.assertRaises(runner.ExamIntegrityError) as ctx1b:
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_b,
                        model_sha256=mod_a,
                        expected_seal_sha256=seal_sha,
                        evaluator=_mock_evaluator(calls),
                    )
                self.assertEqual(str(ctx1b.exception), "ledger_journal_desync")

                # 2. Missing nullable field (override_reason / error_code omitted) -> FAIL CLOSED.
                missing_null = json.loads(json.dumps(good_ledger))
                del missing_null["runs"][0]["override_reason"]
                builder.write_json_atomic(exam / builder.LEDGER_FILENAME, missing_null)
                with self.assertRaises(runner.ExamIntegrityError) as ctx2:
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_b,
                        model_sha256=mod_a,
                        expected_seal_sha256=seal_sha,
                        evaluator=_mock_evaluator(calls),
                    )
                self.assertEqual(str(ctx2.exception), "ledger_journal_desync")

                # 3. Boolean uses=true (Python True == 1 trap!) -> FAIL CLOSED.
                bool_uses = json.loads(json.dumps(good_ledger))
                bool_uses["uses"] = True
                builder.write_json_atomic(exam / builder.LEDGER_FILENAME, bool_uses)
                with self.assertRaises(runner.ExamIntegrityError) as ctx3:
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_b,
                        model_sha256=mod_a,
                        expected_seal_sha256=seal_sha,
                        evaluator=_mock_evaluator(calls),
                    )
                self.assertEqual(str(ctx3.exception), "ledger_journal_desync")

                # 4. Duplicate JSON keys in EXAM_LEDGER.json -> FAIL CLOSED (corrupt_ledger_json).
                raw_good = json.dumps(good_ledger, ensure_ascii=False, sort_keys=True)
                dup_raw = '{"uses": 0, ' + raw_good[1:] + "\n"
                builder.write_bytes_atomic(exam / builder.LEDGER_FILENAME, dup_raw.encode("utf-8"))
                with self.assertRaises(runner.ExamIntegrityError) as ctx4:
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_b,
                        model_sha256=mod_a,
                        expected_seal_sha256=seal_sha,
                        evaluator=_mock_evaluator(calls),
                    )
                self.assertEqual(str(ctx4.exception), "corrupt_ledger_json")
                self.assertEqual(calls[0], 1)

        # 1c. Extra unjournaled field in a 1-event lagging EXAM_LEDGER.json during crash recovery -> FAIL CLOSED!
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            with _isolated_state_dir(base):
                exam, seal_sha = _make_mini_sealed_exam(base)
                calls = [0]
                real_replace = os.replace
                ledger_target = str((exam / builder.LEDGER_FILENAME).resolve())

                def fail_ledger_replace(src, dst):
                    if str(Path(dst).resolve()) == ledger_target:
                        raise OSError("simulated replace fail")
                    return real_replace(src, dst)

                with mock.patch("os.replace", side_effect=fail_ledger_replace):
                    with self.assertRaises(runner.ExamIntegrityError):
                        runner.run_blind_exam(
                            exam,
                            binary_sha256=bin_a,
                            model_sha256=mod_a,
                            expected_seal_sha256=seal_sha,
                            evaluator=_mock_evaluator(calls),
                        )

                # Tamper the lagging (uses=0) EXAM_LEDGER.json with an extra field -> resync MUST fail closed!
                lagging = json.loads((exam / builder.LEDGER_FILENAME).read_text(encoding="utf-8"))
                lagging["rogue_field"] = "tampered"
                builder.write_json_atomic(exam / builder.LEDGER_FILENAME, lagging)
                with self.assertRaises(runner.ExamIntegrityError) as ctx_lag:
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_b,
                        model_sha256=mod_a,
                        expected_seal_sha256=seal_sha,
                        evaluator=_mock_evaluator(calls),
                    )
                self.assertEqual(str(ctx_lag.exception), "ledger_journal_desync")
                self.assertEqual(calls[0], 0)

    def test_p1_missing_trailing_newline_in_journal_rejected_before_append(self) -> None:
        bin_a = "a" * 64
        mod_a = "1" * 64

        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            with _isolated_state_dir(base):
                exam, seal_sha = _make_mini_sealed_exam(base)
                jpath = exam / builder.JOURNAL_FILENAME
                raw = jpath.read_bytes()
                self.assertTrue(raw.endswith(b"\n"))
                truncated = raw[:-1]
                jpath.write_bytes(truncated)

                with self.assertRaises(ValueError) as ctx_v:
                    builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha)
                self.assertEqual(str(ctx_v.exception), "corrupt_journal_missing_newline")

                calls = [0]
                with self.assertRaises(runner.ExamIntegrityError) as ctx_r:
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_a,
                        model_sha256=mod_a,
                        expected_seal_sha256=seal_sha,
                        evaluator=_mock_evaluator(calls),
                    )
                self.assertEqual(str(ctx_r.exception), "corrupt_journal_missing_newline")
                self.assertEqual(calls[0], 0)
                # Journal MUST NOT have been appended to!
                self.assertEqual(jpath.read_bytes(), truncated)

    def test_p1_monotonic_crash_recovery_after_atomic_replace_failure(self) -> None:
        """Simulates os.replace failing right after journal fsync on reserve (and on finalize):
        recovery must resync EXAM_LEDGER.json monotonically without deadlocking, preserve uses=1,
        refuse silent retry, and allow explicit closed-enum override."""
        bin_a = "a" * 64
        mod_a = "1" * 64
        bin_b = "b" * 64

        # Case 1: os.replace crashes on EXAM_LEDGER.json right after reserve journal fsync.
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            with _isolated_state_dir(base):
                exam, seal_sha = _make_mini_sealed_exam(base)
                calls = [0]
                real_replace = os.replace
                ledger_target = str((exam / builder.LEDGER_FILENAME).resolve())

                def fail_ledger_replace(src, dst):
                    if str(Path(dst).resolve()) == ledger_target:
                        raise OSError("simulated atomic replace failure")
                    return real_replace(src, dst)

                with mock.patch("os.replace", side_effect=fail_ledger_replace):
                    with self.assertRaises(runner.ExamIntegrityError) as ctx_fail:
                        runner.run_blind_exam(
                            exam,
                            binary_sha256=bin_a,
                            model_sha256=mod_a,
                            expected_seal_sha256=seal_sha,
                            evaluator=_mock_evaluator(calls),
                        )
                self.assertEqual(str(ctx_fail.exception), "reservation_write_failed")
                self.assertEqual(calls[0], 0)
                # EXAM_LEDGER.json still lags at uses=0 while authoritative journal holds reserve (uses=1).
                self.assertEqual(json.loads((exam / builder.LEDGER_FILENAME).read_text(encoding="utf-8"))["uses"], 0)
                self.assertEqual(len((exam / builder.JOURNAL_FILENAME).read_text(encoding="utf-8").splitlines()), 2)

                # Next run WITHOUT override: resyncs EXAM_LEDGER.json -> uses=1 (in_progress), then REFUSES silent retry!
                with self.assertRaises(runner.DuplicateExamRunError) as ctx_dup:
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_a,
                        model_sha256=mod_a,
                        expected_seal_sha256=seal_sha,
                        evaluator=_mock_evaluator(calls),
                    )
                self.assertEqual(str(ctx_dup.exception), "duplicate_exam_run_override_required")
                self.assertEqual(calls[0], 0)
                recovered_ledger = json.loads((exam / builder.LEDGER_FILENAME).read_text(encoding="utf-8"))
                self.assertEqual(recovered_ledger["uses"], 1)
                self.assertEqual(recovered_ledger["runs"][0]["status"], "in_progress")

                # Explicit closed-enum override recovers cleanly without deadlock -> uses=2 (completed)!
                rep_ov = runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                    override_reason="post_fix_reverify",
                )
                self.assertEqual(calls[0], 1)
                self.assertEqual(rep_ov["uses"], 2)
                self.assertEqual(rep_ov["run"]["status"], "completed")
                self.assertEqual(rep_ov["run"]["override_reason"], "post_fix_reverify")

        # Case 2: os.replace crashes on EXAM_LEDGER.json right after finalize(completed) journal fsync.
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            with _isolated_state_dir(base):
                exam, seal_sha = _make_mini_sealed_exam(base)
                calls = [0]
                real_replace = os.replace
                ledger_target = str((exam / builder.LEDGER_FILENAME).resolve())
                replace_hits = [0]

                def fail_second_ledger_replace(src, dst):
                    if str(Path(dst).resolve()) == ledger_target:
                        replace_hits[0] += 1
                        if replace_hits[0] == 2:
                            raise OSError("simulated finalize replace failure")
                    return real_replace(src, dst)

                with mock.patch("os.replace", side_effect=fail_second_ledger_replace):
                    with self.assertRaises(OSError):
                        runner.run_blind_exam(
                            exam,
                            binary_sha256=bin_a,
                            model_sha256=mod_a,
                            expected_seal_sha256=seal_sha,
                            evaluator=_mock_evaluator(calls),
                        )
                self.assertEqual(calls[0], 1)
                # EXAM_LEDGER.json lags at in_progress (seq=1), while journal has completed (seq=2) with full metrics.
                self.assertEqual(
                    json.loads((exam / builder.LEDGER_FILENAME).read_text(encoding="utf-8"))["runs"][0]["status"],
                    "in_progress",
                )
                # Distinct release (bin_b, mod_a) resyncs run 1 to completed with full metrics, then runs run 2!
                rep_b = runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_b,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                )
                self.assertEqual(calls[0], 2)
                self.assertEqual(rep_b["uses"], 2)
                ledger_now, _ = builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha)
                self.assertEqual(ledger_now["runs"][0]["status"], "completed")
                self.assertIsNotNone(ledger_now["runs"][0]["metrics"])
                self.assertEqual(ledger_now["runs"][1]["status"], "completed")

    def test_p1_durable_pre_evaluation_reservation_and_mid_run_crash_blocks_retry(self) -> None:
        bin_a = "a" * 64
        mod_a = "1" * 64

        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            with _isolated_state_dir(base):
                exam, seal_sha = _make_mini_sealed_exam(base)
                observed_in_progress: list[dict[str, object]] = []
                calls = [0]

                def crash_after_inspect(_clean_rows, _pair_rows):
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

                ledger_after, journal_after = builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha)
                self.assertEqual(ledger_after["uses"], 1)
                self.assertEqual(ledger_after["runs"][0]["status"], "failed")
                self.assertEqual(ledger_after["runs"][0]["error_code"], "evaluator_failed")
                self.assertEqual(len(journal_after), 3)

                # Retry without override MUST be refused!
                with self.assertRaises(runner.DuplicateExamRunError):
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_a,
                        model_sha256=mod_a,
                        expected_seal_sha256=seal_sha,
                        evaluator=_mock_evaluator(calls),
                    )
                self.assertEqual(calls[0], 1)

                # Closed-enum override after crash succeeds and records uses == 2.
                rep_retry = runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                    override_reason="manual_audit",
                )
                self.assertEqual(calls[0], 2)
                self.assertEqual(rep_retry["uses"], 2)
                self.assertEqual(rep_retry["run"]["status"], "completed")

    def test_p1_p2_broken_lock_exact_tokens_rs_tag_and_kind_parity(self) -> None:
        gold_slot = "Зернопольский Вячеслав"
        ref_open = "{{" + "ref:"
        ref_close = "}}"

        def mk_ref(body: str) -> str:
            return ref_open + body + ref_close

        # Valid armored tokens matching Rust gate2_proto.rs:114 + tokens.rs:62 + types.rs:91-190:
        valid_cases = [
            ("ref_handle", f"Контакт {mk_ref('pii_deadbeef')} и {gold_slot} подтверждены."),
            ("micro_alias", f"Контакт @P12 и {gold_slot} подтверждены."),
            ("semantic_patient", f"Карта [Пациент:{mk_ref('pat_abcd1234')}] и {gold_slot} подтверждены."),
            ("semantic_org", f"Счёт [ООО:{mk_ref('org_1234abcd')}] и {gold_slot} подтверждены."),
            ("semantic_acc", f"Карта [Карта-МИР:{mk_ref('acc_cafe0123')}] и {gold_slot} подтверждены."),
            ("semantic_pii", f"Лицо [ФизЛицо:{mk_ref('pii_9876fedc')}] и {gold_slot} подтверждены."),
        ]
        for label, text in valid_cases:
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
            # Span touching start of armored token (including `[Пациент:` for semantic tokens) -> BrokenLock!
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

            # Disjoint span covering ONLY gold slot -> Protected!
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

        # P2 negative parity cases (Rust tokens.rs:62): unknown tag, mismatched tag/kind, bad hex_id, or passport pipe!
        # Outer `[<Tag>:` MUST NOT be treated as an armored semantic token (only inner ref handle is armored).
        invalid_semantic_cases = [
            ("unknown_tag", f"[НеизвестныйТег:{mk_ref('pat_abcd1234')}]"),
            ("mismatched_org_vs_pat", f"[ООО:{mk_ref('pat_abcd1234')}]"),
            ("mismatched_patient_vs_pii", f"[Пациент:{mk_ref('pii_abcd1234')}]"),
            ("wrong_ref_tag_patient_word", f"[Пациент:{mk_ref('patient_abcd1234')}]"),
            ("short_hex_id", f"[Пациент:{mk_ref('pat_abc')}]"),
            ("uppercase_hex_id", f"[Пациент:{mk_ref('pat_ABCD1234')}]"),
            ("passport_pipe_on_scoped_pii", f"[Пациент:{mk_ref('pat_abcd1234|len=10')}]"),
        ]
        ref_open_bytes = ref_open.encode("utf-8")
        for label, tok in invalid_semantic_cases:
            text = f"Запись {tok} проверена."
            raw = text.encode("utf-8")
            bracket_start = raw.index(b"[")
            ref_start = raw.index(ref_open_bytes)
            armored = runner.armored_ranges(text)
            # Only the inner handle range is armored; outer `[Tag:` prefix MUST NOT intersect any armored range!
            self.assertFalse(
                runner.has_broken_lock(text, [[bracket_start, ref_start, "person"]]),
                f"invalid semantic token outer prefix falsely armored for {label}: {armored}",
            )

        # Contrast: valid semantic token DOES armor its outer `[Пациент:` prefix!
        valid_text = f"Запись [Пациент:{mk_ref('pat_abcd1234')}] проверена."
        vraw = valid_text.encode("utf-8")
        self.assertTrue(
            runner.has_broken_lock(valid_text, [[vraw.index(b"["), vraw.index(ref_open_bytes), "patient"]]),
            "valid semantic token outer prefix must be armored",
        )

    def test_p1_symlink_safe_atomic_writer_blocks_preplanted_symlinks(self) -> None:
        bin_a = "c" * 64
        mod_a = "d" * 64

        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            with _isolated_state_dir(base):
                canary = base / "canary_outside.txt"
                canary.write_text("CANARY_UNMODIFIED", encoding="utf-8")

                target_link = base / "EXAM_LEDGER.json"
                target_link.symlink_to(canary)
                with self.assertRaises(ValueError) as ctx_w:
                    builder.write_json_atomic(target_link, {"hijacked": True})
                self.assertEqual(str(ctx_w.exception), "symlink_not_allowed")
                self.assertEqual(canary.read_text(encoding="utf-8"), "CANARY_UNMODIFIED")
                self.assertTrue(target_link.is_symlink())

                real_dest = base / "safe_ledger.json"
                predictable_tmp = base / f".safe_ledger.json.tmp.{os.getpid()}"
                predictable_tmp.symlink_to(canary)
                builder.write_json_atomic(real_dest, {"ok": True})
                self.assertEqual(canary.read_text(encoding="utf-8"), "CANARY_UNMODIFIED")
                self.assertEqual(json.loads(real_dest.read_text(encoding="utf-8")), {"ok": True})

                journal_link = base / ".exam_ledger.journal"
                journal_link.symlink_to(canary)
                with self.assertRaises(ValueError) as ctx_j:
                    builder.append_journal_line(journal_link, b'{"seq":0}\n')
                self.assertEqual(str(ctx_j.exception), "symlink_not_allowed")
                self.assertEqual(canary.read_text(encoding="utf-8"), "CANARY_UNMODIFIED")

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

    def test_p1_closed_override_reason_enum_and_zero_trace_stderr(self) -> None:
        # All 4 closed enum values accepted:
        for valid in runner.OVERRIDE_REASONS:
            self.assertEqual(runner.validate_override_reason(valid), valid)

        # Any free-form ASCII or control-char string MUST be rejected with ZERO echo!
        bad_reasons = [
            "",
            "        ",
            "short",
            "Audited re-check after hotfix SECRET_FREEFORM_LEAK",
            "post_fix_reverify ",
            " post_fix_reverify",
            "POST_FIX_REVERIFY",
            "regression_check\nSECRET_NEWLINE_INJECT",
            "manual_audit\x00SECRET_NULL",
            "calibration_audit;SECRET_SEMI",
            "Кириллица SECRET_NONASCII",
        ]
        for bad in bad_reasons:
            with self.assertRaises(runner.DuplicateExamRunError) as ctx:
                runner.validate_override_reason(bad)
            self.assertEqual(str(ctx.exception), "invalid_override_reason")
            self.assertNotIn("SECRET_", str(ctx.exception))

        # Verify CLI main() rejects free-form --override-reason AND malformed SHA256SUMS with ZERO echo on stderr!
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            with _isolated_state_dir(base):
                exam, seal_sha = _make_mini_sealed_exam(base)
                fake_bin = base / "fake_gate2d"
                fake_bin.write_bytes(b"binary")
                fake_rt = base / "libonnx.so"
                fake_rt.write_bytes(b"rt")
                m_dir = base / "m0"
                m_dir.mkdir()
                for fn in ("model.onnx", "policy.json", "tokenizer.json"):
                    (m_dir / fn).write_bytes(b"data")
                fake_policy = base / "policy.json"
                fake_policy.write_text(
                    json.dumps({"runtime": str(fake_rt), "models": [{"folder": str(m_dir)}]}),
                    encoding="utf-8",
                )

                # Invalid free-form --override-reason on CLI -> rc=2, zero echo, ledger untouched (uses=0)!
                stderr_ov = io.StringIO()
                with contextlib.redirect_stderr(stderr_ov):
                    rc_ov = runner.main(
                        [
                            "--exam-dir",
                            str(exam),
                            "--gate2d-bin",
                            str(fake_bin),
                            "--policy",
                            str(fake_policy),
                            "--expected-seal-sha256",
                            seal_sha,
                            "--override-reason",
                            "FREEFORM_CORPUS_ECHO_SECRET_777",
                        ]
                    )
                self.assertEqual(rc_ov, 2)
                self.assertNotIn("FREEFORM_CORPUS_ECHO_SECRET_777", stderr_ov.getvalue())
                self.assertEqual(
                    json.loads(stderr_ov.getvalue()),
                    {"error": "duplicate_exam_run", "code": "invalid_override_reason"},
                )
                self.assertEqual(json.loads((exam / builder.LEDGER_FILENAME).read_text(encoding="utf-8"))["uses"], 0)

                # Malformed SHA256SUMS -> rc=3, static line number, zero echo!
                secret_line = "TOP_SECRET_RAW_LINE_LEAK_99999 not a valid checksum\n"
                builder.write_bytes_atomic(exam / "SHA256SUMS", secret_line.encode("utf-8"))
                malformed_seal = builder.sha256_regular_file(exam / "SHA256SUMS")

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
                self.assertEqual(
                    json.loads(err_text),
                    {"error": "exam_integrity_error", "code": "malformed_checksum_entry:line=1"},
                )

    def test_sha256sums_file_tamper_rejection(self) -> None:
        bin_a = "c" * 64
        mod_a = "d" * 64
        for target_name in builder.IMMUTABLE_EXAM_FILES:
            with TemporaryDirectory() as tmp:
                base = Path(tmp)
                with _isolated_state_dir(base):
                    exam, seal_sha = _make_mini_sealed_exam(base)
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

    def test_p0_concurrent_copied_exam_dirs_seal_lock_allows_only_one_of_ten_trials(self) -> None:
        """Wave 5 P0: 2 concurrent processes on identical copied exam dirs with the same seal
        MUST serialize on <state_dir>/<exam_seal_sha256>.lock so ONLY 1 succeeds (0/10 duplicates)."""
        tools_dir = str(Path(__file__).resolve().parent)
        worker_code = """
import json, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import run_blind_exam_v3 as runner

exam_dir = Path(sys.argv[2])
seal_sha = sys.argv[3]
bin_sha = sys.argv[4]
mod_sha = sys.argv[5]
eval_calls = [0]

def slow_eval(clean_rows, pair_rows):
    eval_calls[0] += 1
    time.sleep(0.025)
    clean_preds = [{"id": r["id"], "verdict": "safe", "spans": [], "route": "F", "us": 1000} for r in clean_rows]
    pair_preds = []
    for r in pair_rows:
        if r["side"] == "control":
            pair_preds.append({"id": r["id"], "verdict": "safe", "spans": [], "route": "F", "us": 1000})
        else:
            sp = r["gold_spans"][0]
            pair_preds.append(
                {"id": r["id"], "verdict": "sensitive", "spans": [[sp["start_byte"], sp["end_byte"], sp["kind"]]], "route": "B", "us": 2000}
            )
    return clean_preds, pair_preds

# Signal readiness to parent barrier, then block until parent releases both workers simultaneously.
sys.stdout.write("READY\\n")
sys.stdout.flush()
sys.stdin.readline()

try:
    rep = runner.run_blind_exam(
        exam_dir,
        binary_sha256=bin_sha,
        model_sha256=mod_sha,
        expected_seal_sha256=seal_sha,
        evaluator=slow_eval,
    )
    print(json.dumps({"status": "ok", "uses": rep["uses"], "head": rep["chain_head_sha256"], "eval_calls": eval_calls[0]}))
except runner.ExamIntegrityError as exc:
    print(json.dumps({"status": "integrity_error", "code": str(exc), "eval_calls": eval_calls[0]}))
except runner.DuplicateExamRunError as exc:
    print(json.dumps({"status": "duplicate_error", "code": str(exc), "eval_calls": eval_calls[0]}))
"""
        bin_a = "a" * 64
        mod_a = "1" * 64
        duplicate_success_trials = 0

        for trial in range(10):
            with TemporaryDirectory() as tmp:
                base = Path(tmp)
                state_dir = base / "exam-state"
                exam_a, seal_sha = _make_mini_sealed_exam(base / "copy-a")
                exam_b = base / "copy-b" / "ood-exam-v3"
                shutil.copytree(exam_a, exam_b)
                os.chmod(exam_b, 0o700)

                child_env = dict(os.environ, BROXY_EXAM_STATE_DIR=str(state_dir))
                procs = [
                    subprocess.Popen(
                        [sys.executable, "-OB", "-c", worker_code, tools_dir, str(d), seal_sha, bin_a, mod_a],
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        env=child_env,
                    )
                    for d in (exam_a, exam_b)
                ]
                try:
                    for p in procs:
                        ready = p.stdout.readline().strip()
                        self.assertEqual(ready, "READY", f"trial {trial} worker failed before barrier")
                    for p in procs:
                        p.stdin.write("GO\n")
                        p.stdin.flush()
                        p.stdin.close()

                    results = []
                    for p in procs:
                        out = p.stdout.read().strip()
                        err = p.stderr.read().strip()
                        rc = p.wait(timeout=15)
                        self.assertEqual(rc, 0, f"trial {trial} worker rc={rc} stderr={err}")
                        results.append(json.loads(out))
                finally:
                    for p in procs:
                        if p.poll() is None:
                            p.kill()
                            p.wait()
                        if p.stdin and not p.stdin.closed:
                            p.stdin.close()
                        if p.stdout:
                            p.stdout.close()
                        if p.stderr:
                            p.stderr.close()

                ok_runs = [r for r in results if r["status"] == "ok"]
                refused_runs = [r for r in results if r["status"] == "integrity_error"]
                if len(ok_runs) != 1:
                    duplicate_success_trials += 1
                self.assertEqual(len(ok_runs), 1, f"trial {trial} results={results}")
                self.assertEqual(len(refused_runs), 1, f"trial {trial} results={results}")
                self.assertEqual(ok_runs[0]["uses"], 1)
                self.assertEqual(ok_runs[0]["eval_calls"], 1)
                self.assertEqual(refused_runs[0]["code"], "ledger_rollback_detected")
                self.assertEqual(refused_runs[0]["eval_calls"], 0)

                seal_lock = state_dir / f"{seal_sha}.lock"
                self.assertTrue(seal_lock.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(seal_lock).st_mode), 0o600)

                ckpt = json.loads((state_dir / f"{seal_sha}.checkpoint.json").read_text(encoding="utf-8"))
                self.assertEqual(ckpt["min_uses"], 1)
                self.assertEqual(ckpt["journal_lines"], 3)
                self.assertEqual(ckpt["chain_head_sha256"], ok_runs[0]["head"])

        self.assertEqual(duplicate_success_trials, 0)

        # Pre-planted symlink at <state_dir>/<exam_seal_sha256>.lock MUST fail closed (O_NOFOLLOW).
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            with _isolated_state_dir(base) as state_dir:
                exam, seal_sha = _make_mini_sealed_exam(base)
                state_dir.mkdir(mode=0o700, parents=True)
                canary = base / "lock_canary.txt"
                canary.write_text("LOCK_CANARY_INTACT", encoding="utf-8")
                (state_dir / f"{seal_sha}.lock").symlink_to(canary)
                calls = [0]
                with self.assertRaises(runner.ExamIntegrityError) as ctx_lnk:
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_a,
                        model_sha256=mod_a,
                        expected_seal_sha256=seal_sha,
                        evaluator=_mock_evaluator(calls),
                    )
                self.assertEqual(str(ctx_lnk.exception), "symlink_not_allowed")
                self.assertEqual(calls[0], 0)
                self.assertEqual(canary.read_text(encoding="utf-8"), "LOCK_CANARY_INTACT")

    def test_p1_evaluator_exceptions_closed_enum_zero_sample_echo(self) -> None:
        """Wave 5 P1 #1: Raw evaluator exception text (including snake_case & ASCII tokens)
        MUST NEVER enter stderr, EXAM_LEDGER.json, or .exam_ledger.journal."""
        cases = [
            (TimeoutError("synthetic_sample_token_timeout_111"), "synthetic_sample_token_timeout_111", "evaluator_timeout"),
            (
                subprocess.TimeoutExpired(["gate2d"], 3, output=b"SYNTHETIC_SUBPROC_TOKEN_222"),
                "SYNTHETIC_SUBPROC_TOKEN_222",
                "evaluator_timeout",
            ),
            (OSError("synthetic_sample_token_oserr_333"), "synthetic_sample_token_oserr_333", "evaluator_os_error"),
            (ValueError("synthetic_sample_token_value_444"), "synthetic_sample_token_value_444", "evaluator_protocol_error"),
            (
                json.JSONDecodeError("synthetic_sample_token_json_555", "doc", 0),
                "synthetic_sample_token_json_555",
                "evaluator_protocol_error",
            ),
            (KeyError("synthetic_sample_token_key_666"), "synthetic_sample_token_key_666", "evaluator_protocol_error"),
            (RuntimeError("SYNTHETIC_SAMPLE_TOKEN_GENERIC_777"), "SYNTHETIC_SAMPLE_TOKEN_GENERIC_777", "evaluator_failed"),
        ]

        for idx, (exc_obj, secret_token, expected_code) in enumerate(cases):
            with TemporaryDirectory() as tmp:
                base = Path(tmp)
                with _isolated_state_dir(base):
                    exam, seal_sha = _make_mini_sealed_exam(base)
                    fake_bin = base / "fake_gate2d"
                    fake_bin.write_bytes(f"bin-{idx}".encode("utf-8"))
                    fake_rt = base / "libonnx.so"
                    fake_rt.write_bytes(b"rt")
                    m_dir = base / "m0"
                    m_dir.mkdir()
                    for fn in ("model.onnx", "policy.json", "tokenizer.json"):
                        (m_dir / fn).write_bytes(b"data")
                    fake_policy = base / "policy.json"
                    fake_policy.write_text(
                        json.dumps({"runtime": str(fake_rt), "models": [{"folder": str(m_dir)}]}),
                        encoding="utf-8",
                    )

                    def _make_failing_eval(_policy, _bin, err=exc_obj):
                        def _run(_clean, _pair):
                            raise err

                        return _run

                    stderr_buf = io.StringIO()
                    with (
                        mock.patch.object(runner, "_default_gate2_evaluator", side_effect=_make_failing_eval),
                        contextlib.redirect_stderr(stderr_buf),
                    ):
                        rc = runner.main(
                            [
                                "--exam-dir",
                                str(exam),
                                "--gate2d-bin",
                                str(fake_bin),
                                "--policy",
                                str(fake_policy),
                                "--expected-seal-sha256",
                                seal_sha,
                            ]
                        )

                    self.assertEqual(rc, 4, f"case {idx} expected rc=4")
                    stderr_text = stderr_buf.getvalue()
                    ledger_text = (exam / builder.LEDGER_FILENAME).read_text(encoding="utf-8")
                    journal_text = (exam / builder.JOURNAL_FILENAME).read_text(encoding="utf-8")

                    self.assertEqual(stderr_text.count(secret_token), 0, f"leaked in stderr: {stderr_text}")
                    self.assertEqual(ledger_text.count(secret_token), 0, f"leaked in ledger: {ledger_text}")
                    self.assertEqual(journal_text.count(secret_token), 0, f"leaked in journal: {journal_text}")

                    self.assertEqual(
                        json.loads(stderr_text),
                        {"error": "exam_run_failed", "code": expected_code},
                    )
                    ledger_obj = json.loads(ledger_text)
                    self.assertEqual(ledger_obj["uses"], 1)
                    self.assertEqual(ledger_obj["runs"][0]["status"], "failed")
                    self.assertEqual(ledger_obj["runs"][0]["error_code"], expected_code)
                    self.assertIn(expected_code, runner.EVALUATOR_ERROR_CODES)

                    journal_lines = [json.loads(ln) for ln in journal_text.splitlines() if ln.strip()]
                    self.assertEqual(len(journal_lines), 3)
                    self.assertEqual(journal_lines[2]["error_code"], expected_code)

    def test_p1_missing_and_lagging_external_checkpoint_fail_closed_and_resync(self) -> None:
        """Wave 5 P1 #2: Synchronized ledger with uses >= 1 MUST fail closed on read-only verification
        when checkpoint is missing or lagging (2 vs 3 events), and resync monotonically when allow_resync=True."""
        bin_a = "a" * 64
        bin_b = "b" * 64
        mod_a = "1" * 64

        # Case 1: Missing external checkpoint with synchronized uses=1 ledger & 3-event journal.
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            with _isolated_state_dir(base) as state_dir:
                exam, seal_sha = _make_mini_sealed_exam(base)
                calls = [0]
                rep1 = runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                )
                ckpt_path = state_dir / f"{seal_sha}.checkpoint.json"
                self.assertTrue(ckpt_path.is_file())
                ckpt_path.unlink()

                # Read-only verification MUST fail closed and MUST NOT create checkpoint.
                with self.assertRaises(ValueError) as ctx_ro:
                    builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha, allow_resync=False)
                self.assertEqual(str(ctx_ro.exception), "external_checkpoint_missing")
                self.assertFalse(ckpt_path.exists())

                with self.assertRaises(ValueError) as ctx_ve:
                    builder.verify_exam(exam, expected_seal_sha256=seal_sha, check_all_corpora=False)
                self.assertEqual(str(ctx_ve.exception), "external_checkpoint_missing")

                # Recovery (allow_resync=True) monotonically resyncs external checkpoint (0600 + fsync).
                ledger_rec, journal_rec = builder.verify_ledger_and_journal(
                    exam,
                    expected_seal_sha256=seal_sha,
                    allow_resync=True,
                )
                self.assertEqual(ledger_rec["uses"], 1)
                self.assertEqual(len(journal_rec), 3)
                self.assertTrue(ckpt_path.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(ckpt_path).st_mode), 0o600)
                ckpt_now = json.loads(ckpt_path.read_text(encoding="utf-8"))
                self.assertEqual(ckpt_now["min_uses"], 1)
                self.assertEqual(ckpt_now["journal_lines"], 3)
                self.assertEqual(ckpt_now["chain_head_sha256"], rep1["chain_head_sha256"])

                # Subsequent read-only verification PASSES.
                builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha, allow_resync=False)

                # Missing checkpoint during run_blind_exam on duplicate (bin_a, mod_a):
                # MUST resync checkpoint under seal lock AND still refuse duplicate!
                ckpt_path.unlink()
                with self.assertRaises(runner.DuplicateExamRunError):
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_a,
                        model_sha256=mod_a,
                        expected_seal_sha256=seal_sha,
                        evaluator=_mock_evaluator(calls),
                    )
                self.assertEqual(calls[0], 1)
                self.assertTrue(ckpt_path.is_file())
                builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha, allow_resync=False)

        # Case 2: Lagging 2-vs-3 journal-event checkpoint with synchronized uses=1 ledger.
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            with _isolated_state_dir(base) as state_dir:
                exam, seal_sha = _make_mini_sealed_exam(base)
                calls = [0]
                rep1 = runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                )
                journal_events = [
                    json.loads(ln)
                    for ln in (exam / builder.JOURNAL_FILENAME).read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                self.assertEqual(len(journal_events), 3)
                ckpt_path = state_dir / f"{seal_sha}.checkpoint.json"
                # Rewrite checkpoint back to valid 2-event reserve ancestor (simulating finalize checkpoint lag).
                builder.write_json_atomic(
                    ckpt_path,
                    {
                        "schema": builder.SCHEMA_CHECKPOINT,
                        "exam_seal_sha256": seal_sha,
                        "min_uses": 1,
                        "journal_lines": 2,
                        "chain_head_sha256": journal_events[1]["entry_sha256"],
                    },
                    mode=0o600,
                )

                # Read-only MUST fail closed!
                with self.assertRaises(ValueError) as ctx_lag:
                    builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha, allow_resync=False)
                self.assertEqual(str(ctx_lag.exception), "external_checkpoint_lagging")
                self.assertEqual(json.loads(ckpt_path.read_text(encoding="utf-8"))["journal_lines"], 2)

                with self.assertRaises(ValueError) as ctx_ve_lag:
                    builder.verify_exam(exam, expected_seal_sha256=seal_sha, check_all_corpora=False)
                self.assertEqual(str(ctx_ve_lag.exception), "external_checkpoint_lagging")

                # Recovery (allow_resync=True) advances checkpoint from 2 -> 3 events monotonically.
                builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha, allow_resync=True)
                ckpt_synced = json.loads(ckpt_path.read_text(encoding="utf-8"))
                self.assertEqual(ckpt_synced["min_uses"], 1)
                self.assertEqual(ckpt_synced["journal_lines"], 3)
                self.assertEqual(ckpt_synced["chain_head_sha256"], rep1["chain_head_sha256"])

                # Subsequent read-only verification PASSES.
                builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha, allow_resync=False)

                # Forked 2-event checkpoint (wrong ancestor hash) MUST fail closed even with allow_resync=True!
                builder.write_json_atomic(
                    ckpt_path,
                    {
                        "schema": builder.SCHEMA_CHECKPOINT,
                        "exam_seal_sha256": seal_sha,
                        "min_uses": 1,
                        "journal_lines": 2,
                        "chain_head_sha256": "f" * 64,
                    },
                    mode=0o600,
                )
                with self.assertRaises(ValueError) as ctx_fork:
                    builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha, allow_resync=True)
                self.assertEqual(str(ctx_fork.exception), "ledger_rollback_detected")

        # Case 3: Real simulated checkpoint-write failure during finalize in run_blind_exam, then clean recovery.
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            with _isolated_state_dir(base) as state_dir:
                exam, seal_sha = _make_mini_sealed_exam(base)
                calls = [0]
                real_write_ckpt = builder.write_external_checkpoint
                ckpt_hits = [0]

                def fail_second_ckpt(*args, **kwargs):
                    ckpt_hits[0] += 1
                    if ckpt_hits[0] == 2:
                        raise OSError("simulated finalize checkpoint write failure")
                    return real_write_ckpt(*args, **kwargs)

                with mock.patch.object(runner, "write_external_checkpoint", side_effect=fail_second_ckpt):
                    with self.assertRaises(OSError):
                        runner.run_blind_exam(
                            exam,
                            binary_sha256=bin_a,
                            model_sha256=mod_a,
                            expected_seal_sha256=seal_sha,
                            evaluator=_mock_evaluator(calls),
                        )
                self.assertEqual(calls[0], 1)
                # Journal has 3 events while checkpoint & ledger still lag at 2 events.
                with self.assertRaises(ValueError) as ctx_ro_fail:
                    builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha, allow_resync=False)
                self.assertEqual(str(ctx_ro_fail.exception), "external_checkpoint_lagging")

                # Next run under seal lock recovers both checkpoint & ledger to 3 events, then runs run 2 -> 5 events.
                rep2 = runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_b,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                )
                self.assertEqual(calls[0], 2)
                self.assertEqual(rep2["uses"], 2)
                ckpt_after = json.loads((state_dir / f"{seal_sha}.checkpoint.json").read_text(encoding="utf-8"))
                self.assertEqual(ckpt_after["min_uses"], 2)
                self.assertEqual(ckpt_after["journal_lines"], 5)
                builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha, allow_resync=False)

        # Case 4: Symlinked state_dir hiding checkpoint MUST fail closed with symlink_not_allowed.
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            real_state = base / "real-state"
            empty_target = base / "empty-target"
            empty_target.mkdir(mode=0o700)
            with mock.patch.dict(os.environ, {"BROXY_EXAM_STATE_DIR": str(real_state)}):
                exam, seal_sha = _make_mini_sealed_exam(base)
                calls = [0]
                runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                )
            symlink_state = base / "symlink-state"
            symlink_state.symlink_to(empty_target)
            with mock.patch.dict(os.environ, {"BROXY_EXAM_STATE_DIR": str(symlink_state)}):
                with self.assertRaises(ValueError) as ctx_slink:
                    builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha, allow_resync=False)
                self.assertEqual(str(ctx_slink.exception), "symlink_not_allowed")

    def test_p2_cli_argparse_unexpected_args_zero_trace_error(self) -> None:
        """Wave 5 P2 #1: Unexpected CLI flags/positional args MUST print static invalid_cli_args
        and exit 2 without echoing any raw argv tokens."""
        bad_argvs = [
            (["--unknown-secret-flag", "SECRET_ARG_VALUE_901"], ("--unknown-secret-flag", "SECRET_ARG_VALUE_901")),
            (["SECRET_POSITIONAL_PII_902"], ("SECRET_POSITIONAL_PII_902",)),
            (["--override-reason"], ("override-reason",)),
        ]
        for argv, forbidden_tokens in bad_argvs:
            stderr_buf = io.StringIO()
            stdout_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf), contextlib.redirect_stdout(stdout_buf):
                with self.assertRaises(SystemExit) as ctx:
                    runner.main(argv)
            self.assertEqual(ctx.exception.code, 2)
            self.assertEqual(stdout_buf.getvalue(), "")
            err_text = stderr_buf.getvalue()
            self.assertEqual(
                json.loads(err_text),
                {"error": "invalid_cli_args", "code": "invalid_cli_args"},
            )
            for tok in forbidden_tokens:
                self.assertNotIn(tok, err_text)

        # Subprocess end-to-end verification of exit code 2 and zero raw argv echo.
        script = Path(__file__).resolve().with_name("run_blind_exam_v3.py")
        proc = subprocess.run(
            [sys.executable, "-OB", str(script), "--rogue-flag=SECRET_SUBPROC_CLI_903", "SECRET_POS_904"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertNotIn("SECRET_SUBPROC_CLI_903", proc.stderr)
        self.assertNotIn("SECRET_POS_904", proc.stderr)
        self.assertEqual(
            json.loads(proc.stderr),
            {"error": "invalid_cli_args", "code": "invalid_cli_args"},
        )

    def test_p2_run_sh_uv_offline_normalization_and_fallback_cache(self) -> None:
        """Wave 5 P2 #2: tools/data_sourcing/run.sh MUST normalize UV_OFFLINE (1|true|TRUE|yes|YES)
        consistently across both offline flags and $HOME/.cache/uv fallback cache."""
        run_sh = Path(__file__).resolve().with_name("run.sh")
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            fake_home = base / "home"
            fake_bin = base / "bin"
            fake_state = base / "state"
            cold_cache = base / "cold-uv-cache"
            fallback_cache = fake_home / ".cache" / "uv"
            log_file = base / "uv.log"

            (fake_home / ".local" / "bin").mkdir(parents=True)
            fallback_cache.mkdir(parents=True)
            fake_bin.mkdir(parents=True)
            (fake_state / ".broxy").mkdir(parents=True)
            cold_cache.mkdir(parents=True)

            # Stub vint-ramshift: strip wrapper args up to `--` and exec the payload command.
            ramshift_stub = fake_home / ".local" / "bin" / "vint-ramshift"
            ramshift_stub.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "while [[ $# -gt 0 ]]; do\n"
                "  if [[ \"$1\" == \"--\" ]]; then shift; break; fi\n"
                "  shift\n"
                "done\n"
                "exec \"$@\"\n",
                encoding="utf-8",
            )
            os.chmod(ramshift_stub, 0o700)

            # Stub uv: fail offline sync on cold cache, succeed on fallback cache, log every invocation.
            uv_stub = fake_bin / "uv"
            uv_stub.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "printf '%s|%s|%s\\n' \"${UV_OFFLINE:-}\" \"${UV_CACHE_DIR:-}\" \"$*\" >> \"$TEST_UV_LOG\"\n"
                "if [[ \"$1\" == \"sync\" && \"$*\" == *\"--offline\"* && \"${UV_CACHE_DIR:-}\" != \"$HOME/.cache/uv\" ]]; then\n"
                "  exit 1\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            os.chmod(uv_stub, 0o700)

            def _invoke(offline_val: str | None) -> tuple[int, str, list[str]]:
                log_file.write_text("", encoding="utf-8")
                env = {
                    "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                    "HOME": str(fake_home),
                    "BROXY_STATE_ROOT": str(fake_state),
                    "UV_CACHE_DIR": str(cold_cache),
                    "TEST_UV_LOG": str(log_file),
                }
                if offline_val is not None:
                    env["UV_OFFLINE"] = offline_val
                proc = subprocess.run(
                    ["bash", str(run_sh), "-c", "pass"],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=15,
                    check=False,
                )
                lines = [ln for ln in log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
                return proc.returncode, proc.stderr, lines

            # All truthy UV_OFFLINE spellings (and unset/empty) MUST normalize to 1, hit fallback cache, and pass --offline.
            for val in (None, "", "1", "true", "TRUE", "yes", "YES"):
                rc, stderr, lines = _invoke(val)
                self.assertEqual(rc, 0, f"UV_OFFLINE={val!r} failed rc={rc} stderr={stderr}")
                self.assertEqual(len(lines), 3, f"UV_OFFLINE={val!r} expected cold sync + fallback sync + run: {lines}")
                self.assertEqual(lines[0], f"1|{cold_cache}|sync --frozen --offline --quiet")
                self.assertEqual(lines[1], f"1|{fallback_cache}|sync --frozen --offline --quiet")
                self.assertEqual(lines[2], f"1|{fallback_cache}|run --frozen --offline python3 -c pass")

            # All falsy UV_OFFLINE spellings MUST normalize to 0 and skip --offline / offline fallback.
            for val in ("0", "false", "FALSE", "no", "NO"):
                rc, stderr, lines = _invoke(val)
                self.assertEqual(rc, 0, f"UV_OFFLINE={val!r} failed rc={rc} stderr={stderr}")
                self.assertEqual(len(lines), 2, f"UV_OFFLINE={val!r} expected online sync + run: {lines}")
                self.assertEqual(lines[0], f"0|{cold_cache}|sync --frozen --quiet")
                self.assertEqual(lines[1], f"0|{cold_cache}|run --frozen python3 -c pass")

            # Invalid UV_OFFLINE spelling MUST fail closed (exit 2) without echoing raw value.
            rc_bad, stderr_bad, lines_bad = _invoke("BOGUS_OFFLINE_SECRET_905")
            self.assertEqual(rc_bad, 2)
            self.assertEqual(lines_bad, [])
            self.assertNotIn("BOGUS_OFFLINE_SECRET_905", stderr_bad)
            self.assertEqual(stderr_bad.strip(), "invalid_uv_offline_value")

    def test_p1_evaluator_run_error_subclass_mutated_code_clamped_to_closed_enum(self) -> None:
        """Astra P1: A custom EvaluatorRunError subclass mutating self.code MUST NOT leak into
        stderr, EXAM_LEDGER.json, or .exam_ledger.journal; falls back to evaluator_failed."""

        class MutatingEvaluatorRunError(runner.EvaluatorRunError):
            def __init__(self) -> None:
                super().__init__("evaluator_timeout")
                self.code = "synthetic_sample_marker"

        class SkippedInitEvaluatorRunError(runner.EvaluatorRunError):
            def __init__(self) -> None:
                self.code = "synthetic_sample_marker_skip_init"

        class SpoofStr(str):
            def __eq__(self, other: object) -> bool:
                return other == "evaluator_timeout"

            def __hash__(self) -> int:
                return hash("evaluator_timeout")

        class SpoofCodeEvaluatorRunError(runner.EvaluatorRunError):
            def __init__(self) -> None:
                super().__init__("evaluator_failed")
                self.code = SpoofStr("synthetic_sample_marker_spoof")

        subclass_cases = [
            (MutatingEvaluatorRunError(), "synthetic_sample_marker"),
            (SkippedInitEvaluatorRunError(), "synthetic_sample_marker_skip_init"),
            (SpoofCodeEvaluatorRunError(), "synthetic_sample_marker_spoof"),
        ]
        for err_obj, marker in subclass_cases:
            self.assertEqual(runner.classify_evaluator_error(err_obj), "evaluator_failed")
            self.assertEqual(runner.sanitize_error_code(err_obj, "evaluator_failed"), "evaluator_failed")

            with TemporaryDirectory() as tmp:
                base = Path(tmp)
                with _isolated_state_dir(base):
                    exam, seal_sha = _make_mini_sealed_exam(base)
                    fake_bin = base / "fake_gate2d"
                    fake_bin.write_bytes(b"bin-sub")
                    fake_rt = base / "libonnx.so"
                    fake_rt.write_bytes(b"rt")
                    m_dir = base / "m0"
                    m_dir.mkdir()
                    for fn in ("model.onnx", "policy.json", "tokenizer.json"):
                        (m_dir / fn).write_bytes(b"data")
                    fake_policy = base / "policy.json"
                    fake_policy.write_text(
                        json.dumps({"runtime": str(fake_rt), "models": [{"folder": str(m_dir)}]}),
                        encoding="utf-8",
                    )

                    def _make_eval(_policy, _bin, err=err_obj):
                        def _run(_clean, _pair):
                            raise err

                        return _run

                    stderr_buf = io.StringIO()
                    with (
                        mock.patch.object(runner, "_default_gate2_evaluator", side_effect=_make_eval),
                        contextlib.redirect_stderr(stderr_buf),
                    ):
                        rc = runner.main(
                            [
                                "--exam-dir",
                                str(exam),
                                "--gate2d-bin",
                                str(fake_bin),
                                "--policy",
                                str(fake_policy),
                                "--expected-seal-sha256",
                                seal_sha,
                            ]
                        )

                    self.assertEqual(rc, 4)
                    stderr_text = stderr_buf.getvalue()
                    ledger_text = (exam / builder.LEDGER_FILENAME).read_text(encoding="utf-8")
                    journal_text = (exam / builder.JOURNAL_FILENAME).read_text(encoding="utf-8")

                    self.assertEqual(stderr_text.count(marker), 0)
                    self.assertEqual(ledger_text.count(marker), 0)
                    self.assertEqual(journal_text.count(marker), 0)
                    self.assertEqual(json.loads(stderr_text), {"error": "exam_run_failed", "code": "evaluator_failed"})
                    self.assertEqual(json.loads(ledger_text)["runs"][0]["error_code"], "evaluator_failed")
                    journal_lines = [json.loads(ln) for ln in journal_text.splitlines() if ln.strip()]
                    self.assertEqual(journal_lines[2]["error_code"], "evaluator_failed")

    def test_p2_checkpoint_strict_five_field_schema_rejects_extra_keys(self) -> None:
        """Astra P2 #1: External checkpoints MUST match the exact 5-field schema in both
        read-only verification and recovery/resync paths (extra or missing keys fail closed)."""
        bin_a = "a" * 64
        bin_b = "b" * 64
        mod_a = "1" * 64

        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            with _isolated_state_dir(base) as state_dir:
                exam, seal_sha = _make_mini_sealed_exam(base)
                calls = [0]
                rep1 = runner.run_blind_exam(
                    exam,
                    binary_sha256=bin_a,
                    model_sha256=mod_a,
                    expected_seal_sha256=seal_sha,
                    evaluator=_mock_evaluator(calls),
                )
                ckpt_path = state_dir / f"{seal_sha}.checkpoint.json"
                valid_ckpt = json.loads(ckpt_path.read_text(encoding="utf-8"))
                self.assertEqual(set(valid_ckpt.keys()), builder.EXPECTED_CHECKPOINT_KEYS)

                # Inject unknown extra field `"extra": "x"` into synced checkpoint.
                tampered_ckpt = dict(valid_ckpt, extra="x")
                builder.write_json_atomic(ckpt_path, tampered_ckpt, mode=0o600)

                # Read-only verification MUST fail closed.
                with self.assertRaises(ValueError) as ctx_ro:
                    builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha, allow_resync=False)
                self.assertEqual(str(ctx_ro.exception), "corrupt_external_checkpoint")

                # Recovery/resync path (allow_resync=True) MUST also fail closed.
                with self.assertRaises(ValueError) as ctx_resync:
                    builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha, allow_resync=True)
                self.assertEqual(str(ctx_resync.exception), "corrupt_external_checkpoint")

                # Direct write_external_checkpoint over tampered checkpoint MUST fail closed.
                with self.assertRaises(ValueError) as ctx_write:
                    builder.write_external_checkpoint(
                        seal_sha,
                        min_uses=2,
                        chain_head_sha256="e" * 64,
                        journal_lines=4,
                    )
                self.assertEqual(str(ctx_write.exception), "corrupt_external_checkpoint")

                # Runner MUST refuse execution fail-closed.
                with self.assertRaises(runner.ExamIntegrityError) as ctx_run:
                    runner.run_blind_exam(
                        exam,
                        binary_sha256=bin_b,
                        model_sha256=mod_a,
                        expected_seal_sha256=seal_sha,
                        evaluator=_mock_evaluator(calls),
                    )
                self.assertEqual(str(ctx_run.exception), "corrupt_external_checkpoint")
                self.assertEqual(calls[0], 1)

                # Extra key on a lagging 2-event checkpoint MUST ALSO fail closed in both read-only and resync!
                journal_events = [
                    json.loads(ln)
                    for ln in (exam / builder.JOURNAL_FILENAME).read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                lagging_extra = {
                    "schema": builder.SCHEMA_CHECKPOINT,
                    "exam_seal_sha256": seal_sha,
                    "min_uses": 1,
                    "journal_lines": 2,
                    "chain_head_sha256": journal_events[1]["entry_sha256"],
                    "extra": "x",
                }
                builder.write_json_atomic(ckpt_path, lagging_extra, mode=0o600)
                for allow_resync in (False, True):
                    with self.assertRaises(ValueError) as ctx_lag_extra:
                        builder.verify_ledger_and_journal(
                            exam,
                            expected_seal_sha256=seal_sha,
                            allow_resync=allow_resync,
                        )
                    self.assertEqual(str(ctx_lag_extra.exception), "corrupt_external_checkpoint")

                # Restore valid 5-field checkpoint -> verification passes again.
                builder.write_json_atomic(ckpt_path, valid_ckpt, mode=0o600)
                ledger_ok, _ = builder.verify_ledger_and_journal(exam, expected_seal_sha256=seal_sha)
                self.assertEqual(ledger_ok["chain_head_sha256"], rep1["chain_head_sha256"])

    def test_p2_builder_cli_argparse_zero_trace_error(self) -> None:
        """Astra P2 #2: build_ood_exam_v3.py CLI MUST use Zero-Trace ArgumentParser
        (allow_abbrev=False, static invalid_cli_args, exit 2, zero raw argv echo)."""
        bad_argvs = [
            (["--verify", "--synthetic_sample_marker"], ("synthetic_sample_marker",)),
            (["--ver"], ("--ver",)),
            (["--verify", "SYNTHETIC_BUILDER_POS_906"], ("SYNTHETIC_BUILDER_POS_906",)),
        ]
        for argv, forbidden in bad_argvs:
            stderr_buf = io.StringIO()
            stdout_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf), contextlib.redirect_stdout(stdout_buf):
                with self.assertRaises(SystemExit) as ctx:
                    builder.main(argv)
            self.assertEqual(ctx.exception.code, 2)
            self.assertEqual(stdout_buf.getvalue(), "")
            err_text = stderr_buf.getvalue()
            self.assertEqual(
                json.loads(err_text),
                {"error": "invalid_cli_args", "code": "invalid_cli_args"},
            )
            for tok in forbidden:
                self.assertNotIn(tok, err_text)

        # Subprocess end-to-end check for exact command `build_ood_exam_v3.py --verify --synthetic_sample_marker`.
        script = Path(__file__).resolve().with_name("build_ood_exam_v3.py")
        proc = subprocess.run(
            [sys.executable, "-OB", str(script), "--verify", "--synthetic_sample_marker"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertEqual(proc.stderr.count("synthetic_sample_marker"), 0)
        self.assertEqual(
            json.loads(proc.stderr),
            {"error": "invalid_cli_args", "code": "invalid_cli_args"},
        )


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

        ledger, journal = builder.verify_ledger_and_journal(exam_dir, expected_seal_sha256=committed_seal)
        self.assertEqual(ledger["exam_seal_sha256"], committed_seal)
        self.assertEqual(len(ledger["runs"]), ledger["uses"])
        self.assertGreaterEqual(len(journal), 1)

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
