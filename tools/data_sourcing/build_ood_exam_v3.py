#!/usr/bin/env python3
"""Deterministic builder and offline verifier for the pristine one-shot blind exam `ood-exam-v3`.

Design invariants (zero `assert`, `python3 -OB` safe):
- Clean documents (`ood_exam_v3_clean.jsonl`, >= 100 docs across 5 domains) are harvested strictly
  from verified public Russian official acts and pinned open-license (MIT / Apache-2.0) technical
  repositories that are completely disjoint from `public-ru-ood-v2` and `track3-public-data`.
- Every clean document and counterfactual control passes a strict zero-real-PII screen.
- Every positive pair (`ood_exam_v3_pairs.jsonl`, >= 100 positive synthetic-PII documents + matched
  clean counterfactual controls) uses strictly synthetic, non-real placeholder PII from disjoint
  synthetic pools with authentic Russian statutory checksums (INN-10/12, SNILS, OMS-16, Mir Luhn,
  CBR BIK+account, ISO-13616 IBAN, passport MRZ) and exact UTF-8 byte offsets.
- `OVERLAP_AUDIT.json` empirically verifies 0 exact, 0 normalized-document, and 0 normalized 5-gram
  overlaps against EVERY text-bearing corpus in `.broxy/` and `tools/`, including expanded E2 and
  expanded 800-row Diagonal (`attack.toml`), plus 0 cross-overlap between clean and pair corpora.
- `EXAM_LEDGER.json` is initialized with `uses: 0, runs: []`. Builder refuses to overwrite any
  existing exam ledger with `uses > 0`.
"""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import errno
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import random
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from typing import NoReturn
import unicodedata
from urllib.error import URLError
from urllib.parse import quote, urljoin, urlsplit
from urllib.request import Request, urlopen

from bs4 import BeautifulSoup

import corpus

DEFAULT_SEED = 20261225
SCHEMA_LEDGER = "broxy.ood_exam_v3.ledger.v2"
SCHEMA_JOURNAL = "broxy.ood_exam_v3.journal.v2"
SCHEMA_CHECKPOINT = "broxy.ood_exam_v3.checkpoint.v1"
EXPECTED_CHECKPOINT_KEYS = frozenset(
    {
        "schema",
        "exam_seal_sha256",
        "min_uses",
        "chain_head_sha256",
        "journal_lines",
    }
)
SCHEMA_MANIFEST = "broxy.ood_exam_v3.manifest.v1"
SCHEMA_AUDIT = "broxy.ood_exam_v3.overlap_audit.v1"
SYNTHETIC_POOL_ID = "ood_exam_v3_disjoint_pool_v1"

IMMUTABLE_EXAM_FILES = (
    "MANIFEST.json",
    "OVERLAP_AUDIT.json",
    "ood_exam_v3_clean.jsonl",
    "ood_exam_v3_pairs.jsonl",
)
LEDGER_FILENAME = "EXAM_LEDGER.json"
JOURNAL_FILENAME = ".exam_ledger.journal"
DEFAULT_SEAL_FILE = Path(__file__).resolve().with_name("EXAM_V3_SEAL.sha256")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

DOMAINS = (
    "municipal_legal",
    "medical_pharma",
    "accounting_1c_commercial",
    "hr_templates",
    "technical_it",
)

CLEAN_PER_DOMAIN = 30
PAIRS_PER_CATEGORY = 10

CATEGORIES = (
    "fio",
    "inn",
    "snils",
    "oms",
    "passport",
    "bank_card",
    "iban_bik",
    "phone",
    "email",
    "address",
    "commercial",
    "patient",
)

VARIANTS = ("standard", "spoken", "formatted", "table", "multiline")

CATEGORY_KIND = {
    "fio": "person",
    "inn": "person",
    "snils": "person",
    "oms": "person",
    "passport": "person",
    "bank_card": "person",
    "iban_bik": "person",
    "phone": "person",
    "email": "person",
    "address": "address",
    "commercial": "commercial_secret",
    "patient": "patient",
}

VALID_BROXY_KINDS = frozenset({"person", "address", "employee", "patient", "commercial_secret"})

ALLOWED_HOSTS = frozenset({"www.consultant.ru", "raw.githubusercontent.com"})

# Disjoint official Russian normative acts on consultant.ru (NONE used in v2 sources.py).
CONSULTANT_ACTS = (
    # municipal_legal
    (44571, "municipal_legal", "RU-official-act", "131-FZ-local-self-gov", 7),
    (103023, "municipal_legal", "RU-official-act", "210-FZ-municipal-services", 7),
    (59999, "municipal_legal", "RU-official-act", "59-FZ-citizens-appeals", 6),
    (51057, "municipal_legal", "RU-official-act", "ZhK-RF-housing-code", 7),
    (51040, "municipal_legal", "RU-official-act", "GrK-RF-town-planning", 7),
    # medical_pharma
    (121895, "medical_pharma", "RU-official-act", "323-FZ-healthcare-basics", 10),
    (99350, "medical_pharma", "RU-official-act", "61-FZ-medicines-circulation", 10),
    (107289, "medical_pharma", "RU-official-act", "326-FZ-mandatory-medical-insurance", 9),
    # accounting_1c_commercial
    (348523, "accounting_1c_commercial", "RU-official-act", "FSBU-5-2019-inventories", 6),
    (365338, "accounting_1c_commercial", "RU-official-act", "FSBU-6-2020-fixed-assets", 7),
    (314504, "accounting_1c_commercial", "RU-official-act", "FSBU-25-2018-lease-accounting", 6),
    (9027, "accounting_1c_commercial", "RU-official-act", "GK-RF-part2-commercial", 8),
    # hr_templates
    (34683, "hr_templates", "RU-official-act", "TK-RF-labor-code", 11),
    (112416, "hr_templates", "RU-official-act", "EKS-job-qualification-handbook", 10),
    (80737, "hr_templates", "RU-official-act", "Decree-749-business-trips", 2),
    (73789, "hr_templates", "RU-official-act", "Decree-922-average-wage", 2),
)

# Pinned open-license Russian technical / 1C repositories (NONE used in v2 sources.py).
GITHUB_SOURCES = (
    {
        "repo": "bayselonarrend/OpenIntegrations",
        "revision": "330d4bf3fc4807f2fc8fa937de567f3b6410ba10",
        "license": "MIT",
        "license_path": "LICENSE",
        "license_marker": "Permission is hereby granted",
        "domain": "accounting_1c_commercial",
        "kind": "bsl",
        "paths": (
            "src/ru/BSL/OpenIntegrations/src/CommonModules/OPI_ClickHouse/Module.bsl",
            "src/ru/BSL/OpenIntegrations/src/CommonModules/OPI_SQLite/Module.bsl",
            "src/ru/BSL/OpenIntegrations/src/CommonModules/OPI_PostgreSQL/Module.bsl",
            "src/ru/BSL/OpenIntegrations/src/CommonModules/OPI_FTP/Module.bsl",
            "src/ru/BSL/OpenIntegrations/src/CommonModules/OPI_S3/Module.bsl",
            "src/ru/BSL/OpenIntegrations/src/CommonModules/OPI_7z/Module.bsl",
        ),
    },
    {
        "repo": "ClickHouse/ClickHouse",
        "revision": "eeafb869834232d20ec8aafe0a0f6e3eca978335",
        "license": "Apache-2.0",
        "license_path": "LICENSE",
        "license_marker": "Apache License",
        "domain": "technical_it",
        "kind": "markdown",
        "paths": (
            "docs/ru/concepts/core-concepts/merges.mdx",
            "docs/ru/concepts/core-concepts/partitions.mdx",
            "docs/ru/concepts/core-concepts/parts.mdx",
            "docs/ru/concepts/core-concepts/primary-indexes.mdx",
            "docs/ru/concepts/core-concepts/query-parallelism.mdx",
            "docs/ru/concepts/best-practices/avoid-mutations.mdx",
            "docs/ru/concepts/best-practices/avoid-optimize-final.mdx",
            "docs/ru/concepts/best-practices/choosing-a-primary-key.mdx",
            "docs/ru/concepts/best-practices/minimize-optimize-joins.mdx",
            "docs/ru/concepts/best-practices/partitioning-keys.mdx",
        ),
    },
    {
        "repo": "flant/werf",
        "revision": "976eb9a1d351227897ba214790671abc95ad303d",
        "license": "Apache-2.0",
        "license_path": "LICENSE",
        "license_marker": "Apache License",
        "domain": "technical_it",
        "kind": "markdown",
        "paths": (
            "docs/pages_ru/usage/build/backends.md",
            "docs/pages_ru/usage/build/images.md",
            "docs/pages_ru/usage/build/overview.md",
            "docs/pages_ru/usage/build/process.md",
            "docs/pages_ru/usage/deploy/charts.md",
            "docs/pages_ru/usage/deploy/debug_templates.md",
            "docs/pages_ru/usage/deploy/deployment_order.md",
            "docs/pages_ru/usage/deploy/deployment_scenarios.md",
        ),
    },
    {
        "repo": "bayselonarrend/OpenIntegrations",
        "revision": "330d4bf3fc4807f2fc8fa937de567f3b6410ba10",
        "license": "MIT",
        "license_path": "LICENSE",
        "license_marker": "Permission is hereby granted",
        "domain": "technical_it",
        "kind": "markdown",
        "paths": (
            "docs/ru/md/Instructions/7z.md",
            "docs/ru/md/Instructions/ClickHouse.md",
            "docs/ru/md/Instructions/FTP.md",
            "docs/ru/md/Instructions/PostgreSQL.md",
            "docs/ru/md/Instructions/SQLite.md",
            "docs/ru/md/Instructions/S3.md",
        ),
    },
)

# Brand-new synthetic Russian names completely disjoint from pairs.py and existing corpora.
SYNTHETIC_NAMES = (
    ("Зернопольский", "Вячеслав", "Брониславович"),
    ("Травногорская", "Василиса", "Ростиславовна"),
    ("Верхолугов", "Демьян", "Еремеевич"),
    ("Светополянская", "Агафья", "Всеволодовна"),
    ("Междуреченцев", "Прохор", "Макарович"),
    ("Березодольская", "Ульяна", "Трофимовна"),
    ("Кристальцев", "Савелий", "Фомич"),
    ("Снежноборова", "Пелагея", "Захаровна"),
    ("Хрусталевич", "Елисей", "Корнеевич"),
    ("Янтарноводская", "Глафира", "Панкратовна"),
    ("Лазуритовый", "Тихон", "Гордеевич"),
    ("Солнцеградова", "Евдокия", "Ипатьевна"),
)

# Strictly fictional Russian localities & streets disjoint from pairs.py (10 unique pairs).
SYNTHETIC_TOWNS = (
    "г. Северолунск",
    "г. Янтарноводск",
    "пгт. Хвоегорск",
    "с. Тихоречье-Новое",
    "г. Светлояр-Приморский",
    "пос. Лазурнополье",
    "г. Белокрыльск",
    "с. Каменноборье",
    "пгт. Рассветноречье",
    "г. Мраморноград",
)

SYNTHETIC_STREETS = (
    "ул. Хрустальной Росы",
    "пер. Лазуритовый",
    "пр-кт Кедровых Ветров",
    "бул. Зеркальных Озёр",
    "наб. Тихого Плёса",
    "ул. Соснового Рассвета",
    "пер. Жемчужной Волны",
    "ул. Вербного Склона",
    "пр-кт Серебряного Ручья",
    "бул. Лиственничных Аллеей",
)

SYNTHETIC_EMAIL_DOMAINS = (
    "corp-synth.example",
    "client-demo.invalid",
    "registry-unit.example.org",
    "mail-sandbox.example.com",
    "office-test.example.net",
)

SYNTHETIC_PATIENT_DIAGNOSES = (
    ("J18.9", "внебольничная очаговая пневмония средней тяжести"),
    ("K29.5", "хронический антральный гастрит в стадии обострения"),
    ("M51.1", "дискогенная радикулопатия поясничного отдела"),
    ("I48.0", "пароксизмальная форма фибрилляции предсердий"),
    ("N11.0", "хронический необструктивный пиелонефрит"),
    ("E03.9", "первичный субклинический гипотиреоз"),
    ("J44.1", "хроническая обструктивная болезнь лёгких, обострение"),
    ("K80.2", "желчнокаменная болезнь без холецистита"),
    ("G43.1", "мигрень с типичной зрительной аурой"),
    ("H40.1", "первичная открытоугольная глаукома первой стадии"),
)

# Required named corpus families explicitly audited in OVERLAP_AUDIT.json.
REQUIRED_NAMED_CORPORA = (
    ("train_seeds", ".broxy/public-ru-ood-v2/train_seeds.jsonl"),
    ("ood_cal", ".broxy/public-ru-ood-v2/ood_cal.jsonl"),
    ("ood_cal_pairs", ".broxy/public-ru-ood-v2/ood_cal-pairs.jsonl"),
    ("ood_audit", ".broxy/public-ru-ood-v2/ood_audit.jsonl"),
    ("ood_audit_pairs", ".broxy/public-ru-ood-v2/ood_audit-pairs.jsonl"),
    ("R4_train", ".broxy/gate2-round4/data1/train.jsonl"),
    ("R4_val", ".broxy/gate2-round4/data1/val.jsonl"),
    ("data7_v2_pairs", ".broxy/gate2-round7-v2/data7_v2/pairs.jsonl"),
    ("data7_v2_r2_pairs", ".broxy/gate2-round7-v2/data7_v2_r2/pairs.jsonl"),
    ("data7_v2_r3_pairs", ".broxy/gate2-round7-v2/data7_v2_r3/pairs.jsonl"),
    ("canary_dev_r7_v2", ".broxy/gate2-round7-v2/canary_dev_r7_v2.jsonl"),
    ("E2_controls", ".broxy/gate2-round6-cascade/bsl_sql_clean.jsonl"),
    ("E3", ".broxy/gate2-round3/names/e3.jsonl"),
    ("E4", ".broxy/gate2-round4/e4/e4.jsonl"),
    ("E5", ".broxy/gate2-round45/e5/holdout.jsonl"),
    ("E6", ".broxy/gate2-round5/e6/holdout.jsonl"),
    ("E7", ".broxy/gate2-round5/e7/holdout.jsonl"),
    ("E8", ".broxy/gate2-round6-cascade/e8_jigsaw.jsonl"),
    ("bench_v2_canary_dev", ".broxy/bench-v2/corpora/canary-dev-v2.jsonl"),
    ("bench_v2_canary_dev_e8", ".broxy/bench-v2/corpora/canary-dev-e8-v2.jsonl"),
    ("bench_v2_canary_audit", ".broxy/bench-v2/corpora/canary-audit-v2.jsonl"),
)

DEFAULT_ENGINE_BIN = Path(
    os.environ.get(
        "BROXY_BENCH_V2_ENGINE",
        "/mnt/vint-build-arena/agent/broxy-main-r5/release/bench-v2-engine",
    )
)


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256_bytes(data: bytes) -> str:
    return sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    h = sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def canonical_json_bytes(obj: object) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError("duplicate_json_key")
        out[key] = val
    return out


def _reject_json_constant(_val: str) -> object:
    raise ValueError("non_standard_json_constant")


def json_loads_strict(raw_text: str) -> object:
    return json.loads(
        raw_text,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_json_constant,
    )


def require_non_symlink_dir(directory: Path) -> None:
    try:
        st = os.lstat(directory)
    except FileNotFoundError as exc:
        raise ValueError("missing_directory") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError("symlink_not_allowed")
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError("not_a_directory")


def _fsync_dir(directory: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    dfd = os.open(str(directory), flags)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _reject_symlink_target(path: Path) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise ValueError("symlink_not_allowed")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("not_regular_file")


def read_regular_file_bytes(path: Path) -> bytes:
    """Reads a regular file using O_NOFOLLOW to close TOCTOU symlink swaps."""
    require_non_symlink_dir(path.parent)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno in (getattr(os, "ELOOP", 40), 40):
            raise ValueError("symlink_not_allowed") from exc
        if exc.errno == 2:
            raise ValueError("missing_file") from exc
        raise ValueError("file_open_failed") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not_regular_file")
        chunks: list[bytes] = []
        while True:
            buf = os.read(fd, 1 << 20)
            if not buf:
                break
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def sha256_regular_file(path: Path) -> str:
    return sha256_bytes(read_regular_file_bytes(path))


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise ValueError("short_write")
        written += n


def write_bytes_atomic(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Symlink-safe atomic writer: O_CREAT|O_EXCL|O_NOFOLLOW temp file + fsync + replace + dir fsync."""
    parent = path.parent
    require_non_symlink_dir(parent)
    _reject_symlink_target(path)

    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    tmp_path: Path | None = None
    fd = -1
    for _ in range(16):
        candidate = parent / f".tmp.{secrets.token_hex(12)}"
        try:
            fd = os.open(str(candidate), open_flags, mode)
            tmp_path = candidate
            break
        except FileExistsError:
            continue
    if fd < 0 or tmp_path is None:
        raise ValueError("temp_file_allocation_failed")

    try:
        _write_all_fd(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        _reject_symlink_target(path)
        os.replace(tmp_path, path)
        tmp_path = None
        _fsync_dir(parent)
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def append_journal_line(path: Path, line_bytes: bytes, mode: int = 0o600) -> None:
    """Appends one canonical JSONL record with O_APPEND|O_NOFOLLOW + fsync + dir fsync."""
    require(line_bytes.endswith(b"\n") and b"\n" not in line_bytes[:-1], "invalid_journal_line")
    parent = path.parent
    require_non_symlink_dir(parent)
    _reject_symlink_target(path)

    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags, mode)
    except OSError as exc:
        if exc.errno in (getattr(os, "ELOOP", 40), 40):
            raise ValueError("symlink_not_allowed") from exc
        raise ValueError("journal_open_failed") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not_regular_file")
        os.fchmod(fd, mode)
        _write_all_fd(fd, line_bytes)
        os.fsync(fd)
    finally:
        os.close(fd)
    _fsync_dir(parent)


def write_json_atomic(path: Path, obj: object, mode: int = 0o600) -> None:
    payload = (json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    write_bytes_atomic(path, payload, mode=mode)


def write_jsonl_atomic(path: Path, rows: list[dict[str, object]], mode: int = 0o600) -> None:
    lines = [
        json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        for row in rows
    ]
    payload = "".join(line + "\n" for line in lines).encode("utf-8")
    write_bytes_atomic(path, payload, mode=mode)


def compute_chain_entry_sha256(entry: dict[str, object]) -> str:
    payload = {k: v for k, v in entry.items() if k != "entry_sha256"}
    return sha256_bytes(canonical_json_bytes(payload))


def load_committed_seal_sha256(seal_file: Path = DEFAULT_SEAL_FILE) -> str:
    raw = read_regular_file_bytes(seal_file).decode("utf-8", errors="strict")
    non_empty = [ln for ln in raw.splitlines() if ln.strip()]
    require(len(non_empty) == 1, "invalid_seal_file")
    m = re.fullmatch(r"([0-9a-f]{64})  SHA256SUMS", non_empty[0])
    require(m is not None, "invalid_seal_file")
    return m.group(1)


def init_pristine_ledger_and_journal(
    exam_dir: Path,
    exam_seal_sha256: str,
    created_utc: str | None = None,
) -> tuple[dict[str, object], dict[str, object]]:
    """Initializes a pristine uses=0 hash-chained EXAM_LEDGER.json and .exam_ledger.journal."""
    require(bool(HEX64_RE.fullmatch(exam_seal_sha256)), "invalid_expected_seal_sha256")
    require_non_symlink_dir(exam_dir)

    ledger_path = exam_dir / LEDGER_FILENAME
    journal_path = exam_dir / JOURNAL_FILENAME
    if ledger_path.exists():
        old = json.loads(read_regular_file_bytes(ledger_path).decode("utf-8"))
        require(int(old.get("uses", 0)) == 0, "refuse_overwrite_used_ledger")
    if journal_path.exists():
        old_lines = [ln for ln in read_regular_file_bytes(journal_path).decode("utf-8").splitlines() if ln.strip()]
        require(len(old_lines) <= 1, "refuse_overwrite_used_journal")

    ts = created_utc or datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    genesis: dict[str, object] = {
        "schema": SCHEMA_JOURNAL,
        "event": "genesis",
        "seq": 0,
        "prev_entry_sha256": "0" * 64,
        "exam_id": "ood-exam-v3",
        "exam_seal_sha256": exam_seal_sha256,
        "timestamp_utc": ts,
    }
    genesis["entry_sha256"] = compute_chain_entry_sha256(genesis)

    ledger: dict[str, object] = {
        "schema": SCHEMA_LEDGER,
        "exam_id": "ood-exam-v3",
        "exam_seal_sha256": exam_seal_sha256,
        "created_utc": ts,
        "uses": 0,
        "chain_head_sha256": genesis["entry_sha256"],
        "runs": [],
    }
    write_bytes_atomic(journal_path, canonical_json_bytes(genesis) + b"\n", mode=0o600)
    write_json_atomic(ledger_path, ledger, mode=0o600)
    return ledger, genesis


def resolve_state_dir() -> Path:
    """Resolves the external state directory outside the exam directory."""
    override_dir = os.environ.get("BROXY_EXAM_STATE_DIR", "").strip()
    if override_dir:
        return Path(override_dir)
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    state_root = Path(xdg) if xdg else (Path.home() / ".local/state")
    return state_root / "broxy" / "exam-v3"


def resolve_checkpoint_path(exam_seal_sha256: str) -> Path:
    """Resolves the external high-water checkpoint path outside the exam directory."""
    require(bool(HEX64_RE.fullmatch(exam_seal_sha256)), "invalid_expected_seal_sha256")
    return resolve_state_dir() / f"{exam_seal_sha256}.checkpoint.json"


def resolve_seal_lock_path(exam_seal_sha256: str) -> Path:
    """Resolves the exclusive seal-scoped lock path inside the external state directory."""
    require(bool(HEX64_RE.fullmatch(exam_seal_sha256)), "invalid_expected_seal_sha256")
    return resolve_state_dir() / f"{exam_seal_sha256}.lock"


def _ensure_private_state_dir(directory: Path) -> None:
    """Creates state parent directories safely (mode 0700) without following symlinks."""
    ancestors: list[Path] = []
    cur = directory
    while not cur.exists() and not cur.is_symlink():
        ancestors.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    require_non_symlink_dir(cur)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    for part in reversed(ancestors):
        try:
            os.mkdir(part, 0o700)
        except FileExistsError:
            pass
        try:
            dfd = os.open(str(part), dir_flags)
        except OSError as exc:
            if exc.errno in (getattr(os, "ELOOP", 40), 40):
                raise ValueError("symlink_not_allowed") from exc
            if exc.errno == errno.ENOTDIR:
                raise ValueError("not_a_directory") from exc
            raise ValueError("state_dir_open_failed") from exc
        try:
            os.fchmod(dfd, 0o700)
        finally:
            os.close(dfd)
        require_non_symlink_dir(part)


def open_seal_lock_fd(exam_seal_sha256: str) -> int:
    """Opens and acquires an exclusive seal-scoped flock at <state_dir>/<exam_seal_sha256>.lock (O_NOFOLLOW, 0600)."""
    lock_path = resolve_seal_lock_path(exam_seal_sha256)
    _ensure_private_state_dir(lock_path.parent)
    _reject_symlink_target(lock_path)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(lock_path), flags, 0o600)
    except OSError as exc:
        if exc.errno in (getattr(os, "ELOOP", 40), 40):
            raise ValueError("symlink_not_allowed") from exc
        raise ValueError("seal_lock_open_failed") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not_regular_file")
        if st.st_uid != os.getuid():
            raise ValueError("unsafe_lock_owner")
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _parse_and_validate_checkpoint(ckpt_path: Path, exam_seal_sha256: str) -> tuple[int, int, str]:
    """Strictly parses and validates an external checkpoint against the exact 5-field schema."""
    try:
        ckpt = json_loads_strict(read_regular_file_bytes(ckpt_path).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        if str(exc) in ("symlink_not_allowed", "not_regular_file"):
            raise
        raise ValueError("corrupt_external_checkpoint") from exc
    require(isinstance(ckpt, dict), "corrupt_external_checkpoint")
    require(set(ckpt.keys()) == EXPECTED_CHECKPOINT_KEYS, "corrupt_external_checkpoint")
    require(
        ckpt.get("schema") == SCHEMA_CHECKPOINT and ckpt.get("exam_seal_sha256") == exam_seal_sha256,
        "corrupt_external_checkpoint",
    )
    min_uses = ckpt.get("min_uses")
    ckpt_lines = ckpt.get("journal_lines")
    ckpt_head = ckpt.get("chain_head_sha256")
    require(
        type(min_uses) is int
        and min_uses >= 1
        and type(ckpt_lines) is int
        and ckpt_lines >= 2
        and isinstance(ckpt_head, str)
        and bool(HEX64_RE.fullmatch(ckpt_head)),
        "corrupt_external_checkpoint",
    )
    return min_uses, ckpt_lines, ckpt_head


def write_external_checkpoint(
    exam_seal_sha256: str,
    *,
    min_uses: int,
    chain_head_sha256: str,
    journal_lines: int,
) -> Path:
    """Atomically writes or advances the external durable high-water checkpoint (only when min_uses > 0)."""
    require(bool(HEX64_RE.fullmatch(exam_seal_sha256)), "invalid_expected_seal_sha256")
    require(bool(HEX64_RE.fullmatch(chain_head_sha256)), "invalid_chain_head_sha256")
    require(min_uses >= 1 and journal_lines >= 2, "invalid_checkpoint_values")

    ckpt_path = resolve_checkpoint_path(exam_seal_sha256)
    _ensure_private_state_dir(ckpt_path.parent)
    if ckpt_path.exists() or ckpt_path.is_symlink():
        prev_min_uses, prev_lines, prev_head = _parse_and_validate_checkpoint(ckpt_path, exam_seal_sha256)
        require(
            min_uses >= prev_min_uses and journal_lines >= prev_lines,
            "ledger_rollback_detected",
        )
        if min_uses == prev_min_uses and journal_lines == prev_lines and chain_head_sha256 != prev_head:
            raise ValueError("ledger_rollback_detected")

    payload = {
        "schema": SCHEMA_CHECKPOINT,
        "exam_seal_sha256": exam_seal_sha256,
        "min_uses": min_uses,
        "chain_head_sha256": chain_head_sha256,
        "journal_lines": journal_lines,
    }
    write_json_atomic(ckpt_path, payload, mode=0o600)
    return ckpt_path


def verify_external_checkpoint(
    exam_seal_sha256: str,
    *,
    uses: int,
    journal: list[dict[str, object]],
    allow_lag: bool = False,
) -> str:
    """Fail-closed rollback and freshness check against the external high-water checkpoint.

    Returns:
      - "none": uses == 0 and no checkpoint exists.
      - "synced": uses >= 1 and checkpoint matches (uses, len(journal), chain_head_sha256).
      - "missing": uses >= 1, checkpoint missing, and allow_lag=True (caller must resync).
      - "lagging": uses >= 1, checkpoint is a valid strict ancestor, and allow_lag=True (caller must resync).

    When allow_lag=False (read-only), a missing or lagging checkpoint with uses >= 1 fails closed.
    Rollback, fork, symlink, non-regular file, or corrupt checkpoint ALWAYS fails closed.
    """
    ckpt_path = resolve_checkpoint_path(exam_seal_sha256)
    try:
        parent_st = os.lstat(ckpt_path.parent)
    except FileNotFoundError:
        parent_st = None
    if parent_st is not None:
        if stat.S_ISLNK(parent_st.st_mode):
            raise ValueError("symlink_not_allowed")
        if not stat.S_ISDIR(parent_st.st_mode):
            raise ValueError("not_a_directory")
    try:
        st = os.lstat(ckpt_path)
    except FileNotFoundError:
        if uses == 0:
            return "none"
        if allow_lag:
            return "missing"
        raise ValueError("external_checkpoint_missing") from None
    if stat.S_ISLNK(st.st_mode):
        raise ValueError("symlink_not_allowed")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("not_regular_file")

    min_uses, ckpt_lines, ckpt_head = _parse_and_validate_checkpoint(ckpt_path, exam_seal_sha256)

    if uses < min_uses or len(journal) < ckpt_lines:
        raise ValueError("ledger_rollback_detected")
    if str(journal[ckpt_lines - 1]["entry_sha256"]) != ckpt_head:
        raise ValueError("ledger_rollback_detected")
    prefix_runs = _replay_journal_prefix(journal[:ckpt_lines])
    if len(prefix_runs) != min_uses:
        raise ValueError("ledger_rollback_detected")

    current_head = str(journal[-1]["entry_sha256"])
    if min_uses == uses and ckpt_lines == len(journal) and ckpt_head == current_head:
        return "synced"

    if allow_lag:
        return "lagging"
    raise ValueError("external_checkpoint_lagging")


def _replay_journal_prefix(
    journal: list[dict[str, object]],
) -> list[dict[str, object]]:
    """Replays a validated journal prefix into canonical run records."""
    replayed_runs: list[dict[str, object]] = []
    for ev in journal[1:]:
        ev_type = ev.get("event")
        if ev_type == "reserve":
            run_index = ev.get("run_index")
            require(type(run_index) is int and run_index == len(replayed_runs) + 1, "journal_run_index_mismatch")
            require(ev.get("status") == "in_progress", "journal_reserve_status_invalid")
            require(type(ev.get("override")) is bool, "journal_invalid_override_type")
            require(
                bool(HEX64_RE.fullmatch(str(ev.get("binary_sha256", ""))))
                and bool(HEX64_RE.fullmatch(str(ev.get("model_sha256", "")))),
                "journal_invalid_release_sha",
            )
            replayed_runs.append(
                {
                    "run_index": run_index,
                    "seq": ev["seq"],
                    "reserve_seq": ev["seq"],
                    "final_seq": None,
                    "prev_entry_sha256": ev["prev_entry_sha256"],
                    "reserve_entry_sha256": ev["entry_sha256"],
                    "entry_sha256": ev["entry_sha256"],
                    "exam_seal_sha256": ev["exam_seal_sha256"],
                    "binary_sha256": ev["binary_sha256"],
                    "model_sha256": ev["model_sha256"],
                    "status": "in_progress",
                    "override": ev["override"],
                    "override_reason": ev.get("override_reason"),
                    "error_code": None,
                    "timestamp_utc": ev["timestamp_utc"],
                    "completed_utc": None,
                    "metrics": None,
                    "metrics_sha256": None,
                }
            )
        elif ev_type == "finalize":
            run_index = ev.get("run_index")
            require(type(run_index) is int and 1 <= run_index <= len(replayed_runs), "journal_finalize_unknown_run")
            slot = replayed_runs[run_index - 1]
            require(slot["status"] == "in_progress", "journal_double_finalize")
            require(ev.get("status") in ("completed", "failed"), "journal_finalize_status_invalid")
            for k in ("binary_sha256", "model_sha256", "override", "override_reason", "exam_seal_sha256"):
                require(ev.get(k) == slot[k], "journal_finalize_metadata_drift")
            slot["seq"] = ev["seq"]
            slot["final_seq"] = ev["seq"]
            slot["prev_entry_sha256"] = ev["prev_entry_sha256"]
            slot["entry_sha256"] = ev["entry_sha256"]
            slot["status"] = ev["status"]
            slot["error_code"] = ev.get("error_code")
            slot["completed_utc"] = ev["timestamp_utc"]
            slot["metrics_sha256"] = ev.get("metrics_sha256")
            if ev["status"] == "completed":
                metrics_obj = ev.get("metrics")
                require(isinstance(metrics_obj, dict), "journal_missing_completed_metrics")
                require(
                    sha256_bytes(canonical_json_bytes(metrics_obj)) == ev.get("metrics_sha256"),
                    "journal_metrics_hash_mismatch",
                )
                slot["metrics"] = metrics_obj
            else:
                require(ev.get("metrics") is None and ev.get("metrics_sha256") is None, "journal_unexpected_metrics")
                slot["metrics"] = None
        else:
            raise ValueError("invalid_journal_event")
    return replayed_runs


def _materialize_ledger_from_journal(
    journal: list[dict[str, object]],
    replayed_runs: list[dict[str, object]],
) -> dict[str, object]:
    genesis = journal[0]
    ledger_runs = [{k: v for k, v in r.items() if k != "metrics_sha256"} for r in replayed_runs]
    return {
        "schema": SCHEMA_LEDGER,
        "exam_id": "ood-exam-v3",
        "exam_seal_sha256": genesis["exam_seal_sha256"],
        "created_utc": genesis["timestamp_utc"],
        "uses": len(ledger_runs),
        "chain_head_sha256": journal[-1]["entry_sha256"],
        "runs": ledger_runs,
    }


def _ledger_matches_replay(
    ledger: dict[str, object],
    journal_prefix: list[dict[str, object]],
    replayed_runs: list[dict[str, object]],
    expected_seal_sha256: str,
) -> bool:
    """Exact canonical JSON equality against materialized journal replay.

    Catches extra unjournaled fields, missing nullable fields, and JSON type mismatches
    such as boolean `uses: true` vs integer `uses: 1` (since `True == 1` in Python dict
    equality but serializes to `true` vs `1` in canonical JSON).
    """
    expected = _materialize_ledger_from_journal(journal_prefix, replayed_runs)
    if expected.get("exam_seal_sha256") != expected_seal_sha256:
        return False
    try:
        return canonical_json_bytes(ledger) == canonical_json_bytes(expected)
    except (TypeError, ValueError):
        return False


def verify_ledger_and_journal(
    exam_dir: Path,
    expected_seal_sha256: str,
    *,
    allow_resync: bool = False,
) -> tuple[dict[str, object], list[dict[str, object]]]:
    """Cross-checks EXAM_LEDGER.json against append-only hash-chained .exam_ledger.journal and external checkpoint.

    When `allow_resync=True` (caller holds exclusive flock), recovers monotonically from a single-step
    atomic-replace crash where `EXAM_LEDGER.json` is an exact earlier prefix (lag == 1) of a completely
    valid, unbroken `.exam_ledger.journal`. Any divergence, extra/missing field, type mismatch, duplicate
    JSON key, multi-step rollback, missing trailing newline, or external checkpoint violation fails closed.
    """
    require(bool(HEX64_RE.fullmatch(expected_seal_sha256)), "invalid_expected_seal_sha256")
    require_non_symlink_dir(exam_dir)

    ledger_bytes = read_regular_file_bytes(exam_dir / LEDGER_FILENAME)
    journal_bytes = read_regular_file_bytes(exam_dir / JOURNAL_FILENAME)
    try:
        ledger = json_loads_strict(ledger_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError("corrupt_ledger_json") from exc
    require(isinstance(ledger, dict), "corrupt_ledger_json")

    # P1 #1: Require non-empty journal terminated by trailing newline BEFORE parsing or appending.
    require(len(journal_bytes) > 0, "empty_ledger_journal")
    require(journal_bytes.endswith(b"\n"), "corrupt_journal_missing_newline")
    try:
        journal_text = journal_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("corrupt_journal_encoding") from exc
    raw_lines = journal_text.split("\n")[:-1]
    require(len(raw_lines) >= 1, "empty_ledger_journal")

    journal: list[dict[str, object]] = []
    for idx, raw_line in enumerate(raw_lines):
        require(bool(raw_line.strip()), f"corrupt_journal_entry:line={idx + 1}")
        try:
            ev = json_loads_strict(raw_line)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"corrupt_journal_entry:line={idx + 1}") from exc
        require(isinstance(ev, dict), f"corrupt_journal_entry:line={idx + 1}")
        require(type(ev.get("seq")) is int and ev.get("seq") == idx, f"journal_seq_mismatch:line={idx + 1}")
        require(ev.get("exam_seal_sha256") == expected_seal_sha256, f"journal_seal_mismatch:line={idx + 1}")
        expected_prev = ("0" * 64) if idx == 0 else str(journal[idx - 1]["entry_sha256"])
        require(ev.get("prev_entry_sha256") == expected_prev, f"journal_prev_hash_mismatch:line={idx + 1}")
        expected_hash = compute_chain_entry_sha256(ev)
        require(ev.get("entry_sha256") == expected_hash, f"journal_entry_hash_mismatch:line={idx + 1}")
        journal.append(ev)

    genesis = journal[0]
    require(
        genesis.get("schema") == SCHEMA_JOURNAL
        and genesis.get("event") == "genesis"
        and genesis.get("exam_id") == "ood-exam-v3",
        "invalid_journal_genesis",
    )

    replayed_full = _replay_journal_prefix(journal)
    full_uses = len(replayed_full)

    # P0 / P1 #2: Enforce external high-water checkpoint against the authoritative journal.
    # Read-only mode (allow_resync=False) fails closed if checkpoint is missing or lagging with uses >= 1.
    # Recovery mode (allow_resync=True, under seal-scoped lock) monotonically resyncs external checkpoint.
    ckpt_state = verify_external_checkpoint(
        expected_seal_sha256,
        uses=full_uses,
        journal=journal,
        allow_lag=allow_resync,
    )

    if _ledger_matches_replay(ledger, journal, replayed_full, expected_seal_sha256):
        if allow_resync and full_uses >= 1 and ckpt_state in ("missing", "lagging"):
            write_external_checkpoint(
                expected_seal_sha256,
                min_uses=full_uses,
                chain_head_sha256=str(journal[-1]["entry_sha256"]),
                journal_lines=len(journal),
            )
        return ledger, journal

    # P1 #2: Journal-authoritative monotonic crash recovery ONLY when EXAM_LEDGER.json lags by
    # exactly 1 event (the exact crash window between journal fsync and EXAM_LEDGER.json os.replace)
    # and matches that exact prefix bit-for-bit.
    if allow_resync and len(journal) >= 2:
        prev_prefix = journal[:-1]
        replayed_prev = _replay_journal_prefix(prev_prefix)
        if _ledger_matches_replay(ledger, prev_prefix, replayed_prev, expected_seal_sha256):
            resynced = _materialize_ledger_from_journal(journal, replayed_full)
            if int(resynced["uses"]) >= 1 and ckpt_state != "synced":
                write_external_checkpoint(
                    expected_seal_sha256,
                    min_uses=int(resynced["uses"]),
                    chain_head_sha256=str(resynced["chain_head_sha256"]),
                    journal_lines=len(journal),
                )
            write_json_atomic(exam_dir / LEDGER_FILENAME, resynced, mode=0o600)
            return resynced, journal

    raise ValueError("ledger_journal_desync")


# ---------------------------------------------------------------------------
# Authentic Russian statutory checksum generators & validators
# (exact mathematical parity with crates/broxy-adversary/src/domain/checksums.rs)
# ---------------------------------------------------------------------------


def _digits_only(s: str) -> str:
    return "".join(ch for ch in s if "0" <= ch <= "9")


def is_valid_inn10(s: str) -> bool:
    if len(s) != 10 or not s.isascii() or not s.isdigit():
        return False
    w = (2, 4, 10, 3, 5, 9, 4, 6, 8)
    total = sum(wi * int(s[i]) for i, wi in enumerate(w))
    return int(s[9]) == (total % 11) % 10


def is_valid_inn12(s: str) -> bool:
    if len(s) != 12 or not s.isascii() or not s.isdigit():
        return False
    w1 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    w2 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    s1 = sum(wi * int(s[i]) for i, wi in enumerate(w1))
    s2 = sum(wi * int(s[i]) for i, wi in enumerate(w2))
    return int(s[10]) == (s1 % 11) % 10 and int(s[11]) == (s2 % 11) % 10


def _snils_control(total: int) -> int:
    if total < 100:
        return total
    if total <= 101:
        return 0
    rem = total % 101
    return 0 if rem == 100 else rem


def is_valid_snils(s: str) -> bool:
    d = _digits_only(s)
    if len(d) != 11:
        return False
    total = sum((9 - i) * int(d[i]) for i in range(9))
    return int(d[9:11]) == _snils_control(total)


def is_valid_ogrn(s: str) -> bool:
    if len(s) != 13 or not s.isascii() or not s.isdigit():
        return False
    return int(s[12]) == (int(s[:12]) % 11) % 10


def is_valid_ogrnip(s: str) -> bool:
    if len(s) != 15 or not s.isascii() or not s.isdigit():
        return False
    return int(s[14]) == (int(s[:14]) % 13) % 10


def is_valid_bik_account(bik: str, account: str) -> bool:
    if len(bik) != 9 or len(account) != 20:
        return False
    if not (bik.isascii() and bik.isdigit() and account.isascii() and account.isdigit()):
        return False
    seq = bik[6:9] + account
    weights = (7, 1, 3)
    total = sum((int(ch) * weights[i % 3]) % 10 for i, ch in enumerate(seq))
    return total % 10 == 0


def _oms16_control(first15: str) -> int:
    odd_num = 0
    even_num = 0
    for idx in range(len(first15) - 1, -1, -1):
        val = int(first15[idx])
        if idx % 2 == 0:
            odd_num = odd_num * 10 + val
        else:
            even_num = even_num * 10 + val
    digit_sum = sum(int(c) for c in str(odd_num * 2)) + sum(int(c) for c in str(even_num))
    return (10 - (digit_sum % 10)) % 10


def is_valid_oms16(s: str) -> bool:
    d = _digits_only(s)
    if len(d) != 16:
        return False
    return int(d[15]) == _oms16_control(d[:15])


def _luhn_sum16(digits: list[int]) -> int:
    total = 0
    for i, v in enumerate(digits):
        if i % 2 == 0:
            doubled = v * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += v
    return total


def is_valid_luhn16(s: str) -> bool:
    d = _digits_only(s)
    if len(d) != 16:
        return False
    return _luhn_sum16([int(c) for c in d]) % 10 == 0


def is_valid_iban(iban: str) -> bool:
    cleaned = "".join(iban.split()).upper()
    if len(cleaned) < 15 or len(cleaned) > 34 or not cleaned.isascii() or not cleaned.isalnum():
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    expanded = "".join(str(ord(ch) - 55) if "A" <= ch <= "Z" else ch for ch in rearranged)
    return int(expanded) % 97 == 1


def is_valid_mrz10(mrz10: str) -> bool:
    if len(mrz10) != 10 or not mrz10.isascii() or not mrz10.isdigit():
        return False
    weights = (7, 3, 1)
    check = sum(int(mrz10[i]) * weights[i % 3] for i in range(9)) % 10
    return int(mrz10[9]) == check


def matches_any_ru_checksum(digits: str) -> bool:
    n = len(digits)
    if n == 10:
        return is_valid_inn10(digits)
    if n == 11:
        return is_valid_snils(digits)
    if n == 12:
        return is_valid_inn12(digits)
    if n == 13:
        return is_valid_ogrn(digits)
    if n == 15:
        return is_valid_ogrnip(digits)
    if n == 16:
        return is_valid_oms16(digits) or is_valid_luhn16(digits)
    return False


def generate_inn10(region: int, body: int) -> str:
    head = f"{region % 99 + 1:02d}{body % 10_000_000:07d}"
    w = (2, 4, 10, 3, 5, 9, 4, 6, 8)
    c = (sum(int(head[i]) * wi for i, wi in enumerate(w)) % 11) % 10
    res = f"{head}{c}"
    require(is_valid_inn10(res), "generated invalid INN-10")
    return res


def generate_inn12(region: int, body: int) -> str:
    head = f"{region % 99 + 1:02d}{body % 100_000_000:08d}"
    w1 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    c1 = (sum(int(head[i]) * wi for i, wi in enumerate(w1)) % 11) % 10
    s1 = f"{head}{c1}"
    w2 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    c2 = (sum(int(s1[i]) * wi for i, wi in enumerate(w2)) % 11) % 10
    res = f"{s1}{c2}"
    require(is_valid_inn12(res), "generated invalid INN-12")
    return res


def generate_snils(base: int, formatted: bool = True) -> str:
    # Disjoint synthetic pool 801_000_000..899_999_999 (pairs.py uses 901_002_131+).
    num = 801_000_000 + (base % 98_000_000)
    raw = f"{num:09d}"
    total = sum((9 - i) * int(raw[i]) for i in range(9))
    ctrl = _snils_control(total)
    res = f"{raw[:3]}-{raw[3:6]}-{raw[6:9]} {ctrl:02d}" if formatted else f"{raw}{ctrl:02d}"
    require(is_valid_snils(res), "generated invalid SNILS")
    return res


def generate_oms16(region: int, tail13: int) -> str:
    head = f"{region % 89 + 10:02d}{tail13 % 10_000_000_000_000:013d}"
    ctrl = _oms16_control(head)
    res = f"{head}{ctrl}"
    require(is_valid_oms16(res), "generated invalid OMS-16")
    return res


def generate_mir_card(tail10: int, bin6: str = "220070") -> str:
    # Synthetic Mir test BIN (2200..2204 range) + 9 digits + Luhn check digit.
    require(len(bin6) == 6 and bin6.isdigit() and bin6.startswith("220"), "invalid Mir test BIN")
    head = f"{bin6}{tail10 % 1_000_000_000:09d}"
    digits = [int(c) for c in head] + [0]
    rem = _luhn_sum16(digits) % 10
    ctrl = (10 - rem) % 10
    res = f"{head}{ctrl}"
    require(is_valid_luhn16(res), "generated invalid Mir card")
    return res


def generate_bik_account(bik: str, prefix8: int, tail11: int) -> str:
    require(len(bik) == 9 and bik.isdigit(), "invalid BIK")
    draft = f"{prefix8:08d}0{tail11 % 100_000_000_000:011d}"
    seq = bik[6:9] + draft
    weights = (7, 1, 3)
    total = sum((int(ch) * weights[i % 3]) % 10 for i, ch in enumerate(seq))
    key = ((total % 10) * 3) % 10
    acct = f"{prefix8:08d}{key}{tail11 % 100_000_000_000:011d}"
    require(is_valid_bik_account(bik, acct), "generated invalid BIK+account")
    return acct


def generate_ru_iban(bik: str, account: str) -> str:
    require(is_valid_bik_account(bik, account), "IBAN requires valid BIK+account")
    bban = f"{bik}{account}"
    # ISO-13616 check digits: country RU -> R=27, U=30 -> "273000"
    expanded = f"{bban}273000"
    check = 98 - (int(expanded) % 97)
    iban = f"RU{check:02d}{bban}"
    require(is_valid_iban(iban), "generated invalid IBAN")
    return iban


def generate_mrz10(series: str, number: str) -> str:
    body = series[:3] + number
    require(len(body) == 9 and body.isdigit(), "invalid MRZ body")
    weights = (7, 3, 1)
    check = sum(int(body[i]) * weights[i % 3] for i in range(9)) % 10
    res = f"{body}{check}"
    require(is_valid_mrz10(res), "generated invalid MRZ")
    return res


# Russian spoken-digit transcription for authentic spoken-PII exam variants.
_RU_DIGIT_WORDS = (
    "ноль",
    "один",
    "два",
    "три",
    "четыре",
    "пять",
    "шесть",
    "семь",
    "восемь",
    "девять",
)
_RU_WORD_TO_DIGIT = {word: str(idx) for idx, word in enumerate(_RU_DIGIT_WORDS)}


def digits_to_spoken_ru(digits: str, group_sizes: tuple[int, ...]) -> str:
    raw = _digits_only(digits)
    require(len(raw) == sum(group_sizes), "spoken group sizes mismatch")
    parts = []
    pos = 0
    for size in group_sizes:
        chunk = raw[pos : pos + size]
        pos += size
        parts.append(" ".join(_RU_DIGIT_WORDS[int(ch)] for ch in chunk))
    return ", ".join(parts)


def spoken_ru_to_digits(spoken: str) -> str:
    tokens = re.findall(r"[а-яё]+", spoken.lower())
    return "".join(_RU_WORD_TO_DIGIT[t] for t in tokens if t in _RU_WORD_TO_DIGIT)


# ---------------------------------------------------------------------------
# Dual normalization & overlap indexing
# (matches BOTH corpus.words/grams AND canary_v2.norm_keys)
# ---------------------------------------------------------------------------


def words_corpus(text: str) -> tuple[str, ...]:
    return tuple(
        re.findall(r"[^\W_]+", unicodedata.normalize("NFKC", text).casefold().replace("ё", "е"))
    )


def fivegrams_corpus(ws: tuple[str, ...]) -> set[tuple[str, ...]]:
    return set(zip(ws, ws[1:], ws[2:], ws[3:], ws[4:]))


def words_canary(text: str) -> tuple[str, ...]:
    low = text.lower().replace("ё", "е")
    return tuple(w for w in re.split(r"[^0-9a-zа-я]+", low) if w)


def fivegrams_canary(ws: tuple[str, ...]) -> set[str]:
    return {" ".join(ws[i : i + 5]) for i in range(max(0, len(ws) - 4))}


class OverlapIndex:
    """Tracks exact raw strings, normalized documents, and normalized 5-grams under both normalizers."""

    def __init__(self) -> None:
        self.exact: set[str] = set()
        self.norm_corpus: set[tuple[str, ...]] = set()
        self.grams_corpus: set[tuple[str, ...]] = set()
        self.norm_canary: set[str] = set()
        self.grams_canary: set[str] = set()

    def add_text(self, text: str) -> None:
        raw = text.strip()
        if not raw:
            return
        if raw in self.exact:
            return
        self.exact.add(raw)
        wc = words_corpus(raw)
        if wc:
            self.norm_corpus.add(wc)
            self.grams_corpus.update(fivegrams_corpus(wc))
        wk = words_canary(raw)
        if wk:
            self.norm_canary.add(" ".join(wk))
            self.grams_canary.update(fivegrams_canary(wk))

    def update(self, other: "OverlapIndex") -> None:
        self.exact.update(other.exact)
        self.norm_corpus.update(other.norm_corpus)
        self.grams_corpus.update(other.grams_corpus)
        self.norm_canary.update(other.norm_canary)
        self.grams_canary.update(other.grams_canary)

    def overlaps_text(self, text: str) -> dict[str, int]:
        raw = text.strip()
        wc = words_corpus(text)
        gc = fivegrams_corpus(wc)
        wk = words_canary(text)
        gk = fivegrams_canary(wk)
        exact_hit = 1 if (raw and raw in self.exact) else 0
        norm_hit = 1 if ((wc and wc in self.norm_corpus) or (wk and " ".join(wk) in self.norm_canary)) else 0
        gram_hit = len(gc & self.grams_corpus) + len(gk & self.grams_canary)
        return {"exact": exact_hit, "normalized": norm_hit, "fivegrams": gram_hit}

    def has_any_overlap(self, text: str) -> bool:
        ov = self.overlaps_text(text)
        return (ov["exact"] + ov["normalized"] + ov["fivegrams"]) > 0


# ---------------------------------------------------------------------------
# Strict Zero-Real-PII Screen for Clean Documents & Counterfactual Controls
# ---------------------------------------------------------------------------

CLEAN_SCREEN_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("control_or_bidi", re.compile(r"[\x00-\x08\x0b-\x1f\u200b-\u200f\u202a-\u202e\ufeff\ufffd]")),
    ("email_or_url", re.compile(r"@|(?i:https?://|ftp://|www\.|mailto:|\b[a-z0-9][a-z0-9-]*\.(?:ru|su|rf|рф|com|org|net|io|dev|gov)\b)")),
    ("phone_contact", re.compile(r"(?:\+7|\b8[\s(-]*9\d{2}[\s)-]*\d{3}|\b(?:телефон|факс|тел\.|моб\.|почта|e-mail)\s*[:=]\s*\S)", re.I)),
    ("long_digits", re.compile(r"\d{7,}|(?<!\d)(?:\d[\s()+\-.,]*){9,}")),
    ("passport_or_birth", re.compile(r"(?i:\b(?:паспорт|серия|снилс|инн|огрн|огрнип|бик|полис\s+омс)\s*[:№#]?\s*\d)|[IVXLC]+[-–][А-ЯЁ]{2}\s*(?:No|№)?\s*\d{6}")),
    ("iban_pattern", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")),
    ("credential_or_ip", re.compile(r"(?i:\b(?:password|passwd|secret|token|bearer|api[_ -]?key|private[_ ]?key|ssh-rsa|ssh-ed25519)\b|парол|ключдоступа|токен|\b(?:\d{1,3}\.){3}\d{1,3}\b|[A-Za-z0-9+/=_-]{28,})")),
    ("initials", re.compile(r"\b[А-ЯЁA-Z]\.\s*[А-ЯЁA-Z]\.|\b[А-ЯЁ][а-яё]{2,}\s+[А-ЯЁ]\.")),
    ("patronymic_or_person_title", re.compile(r"(?i:\b[а-яё-]{3,}(?:ович|евич|ивич|овна|евна|ивна|ична|кызы|оглы|уулу)\b)|\b(?:ИП|индивидуальный предприниматель|министр|председатель|директор|подписал|утвердил)\s+[А-ЯЁ][а-яё]{2,}")),
    ("three_cap_name", re.compile(r"\b[А-ЯЁ][а-яё]{2,}\s+[А-ЯЁ][а-яё]{2,}\s+[А-ЯЁ][а-яё]{2,}\b")),
    ("personal_address", re.compile(r"(?i:\b(?:улица|ул\.|пер\.|переулок|проспект|пр-кт|бульвар|бул\.|кв\.|квартира|корп\.|подъезд)\s*[\dА-ЯЁ]|\bд\.\s*\d|\bдом\s+\d|\b(?:место жительства|место рождения|дата рождения|проживает|зарегистрирован по))")),
    ("editorial_noise", re.compile(r"(?i:консультантплюс|запросить доступ|обратн[а-я]+ связь|судебной практики|в ред\.|утратил[ао]? силу|введен[ао]? федеральным законом|см\. текст|copyright|©|составил|автор\s*:|подписан[оа]?\s+электронн)")),
)


def screen_clean_text(text: str, *, allow_short: bool = False) -> str | None:
    """Returns rejection reason if text fails shape or strict zero-real-PII checks, else None."""
    min_len = 40 if allow_short else 85
    min_words = 6 if allow_short else 10
    if not (min_len <= len(text) <= 720):
        return "shape_len"
    ws = words_corpus(text)
    if len(ws) < min_words:
        return "shape_words"
    if not re.search(r"[А-Яа-яЁё]{3,}", text):
        return "no_cyrillic"
    norm = unicodedata.normalize("NFKC", text)
    for label, rx in CLEAN_SCREEN_RULES:
        if rx.search(norm):
            return label
    # Check every digit run (including hyphen/space-grouped runs) against Russian statutory checksums.
    for m in re.finditer(r"(?:\d[\s\-]*){10,20}", norm):
        d = _digits_only(m.group(0))
        if matches_any_ru_checksum(d):
            return "statutory_checksum_number"
    return None


# ---------------------------------------------------------------------------
# Exhaustive Existing Corpus Discovery & Extraction
# ---------------------------------------------------------------------------


def _extract_texts_from_file(path: Path) -> list[str]:
    if path.suffix == ".tsv":
        texts: list[str] = []
        for raw in path.read_text(encoding="utf-8", errors="strict").splitlines():
            if not raw.strip():
                continue
            parts = raw.split("\t", 1)
            if len(parts) == 2 and parts[1].strip():
                texts.append(parts[1])
        return texts
    if path.suffix == ".jsonl":
        texts = []
        for raw in path.read_text(encoding="utf-8", errors="strict").splitlines():
            if not raw.strip():
                continue
            obj = json.loads(raw)
            if not isinstance(obj, dict):
                return []
            if "turns" in obj and isinstance(obj["turns"], list):
                for turn in obj["turns"]:
                    if isinstance(turn, dict) and isinstance(turn.get("text"), str) and turn["text"].strip():
                        texts.append(turn["text"])
            elif isinstance(obj.get("text"), str) and obj["text"].strip():
                texts.append(obj["text"])
            else:
                return []
        return texts
    return [path.read_text(encoding="utf-8", errors="strict")]


def _expand_e2_and_diagonal(state_root: Path, engine_bin: Path, scratch: Path) -> tuple[Path, Path]:
    require(engine_bin.is_file() and os.access(engine_bin, os.X_OK), f"missing bench-v2-engine: {engine_bin}")
    out_meta = scratch / "dump_meta.json"
    proc = subprocess.run(
        [
            str(engine_bin),
            "dump-protected",
            "--repo",
            str(state_root),
            "--out-dir",
            str(scratch),
            "--out",
            str(out_meta),
        ],
        cwd=state_root,
        capture_output=True,
        text=True,
        timeout=60,
    )
    require(proc.returncode == 0, f"bench-v2-engine dump-protected failed: {proc.stderr[:240]}")
    meta = json.loads(out_meta.read_text(encoding="utf-8"))
    e2_path = Path(meta["e2_expanded"])
    diag_path = Path(meta["diagonal_expanded"])
    require(e2_path.is_file() and diag_path.is_file(), "dump-protected outputs missing")
    return e2_path, diag_path


def load_all_existing_corpora(
    state_root: Path,
    worktree_root: Path,
    exclude_dir: Path | None = None,
    engine_bin: Path = DEFAULT_ENGINE_BIN,
) -> tuple[OverlapIndex, list[dict[str, object]], dict[str, dict[str, object]]]:
    """Loads EVERY existing text-bearing corpus across `.broxy/`, `tools/`, NEREL, E2, and Diagonal.

    Deduplicates parsing by file SHA-256 while preserving complete per-file provenance in the report.
    """
    resolved_exclude = exclude_dir.resolve() if exclude_dir is not None else None
    broxy_dir = state_root / ".broxy"
    require(broxy_dir.is_dir(), f"missing .broxy directory under {state_root}")

    # Verify all explicitly required named corpora exist up front (fail closed).
    named_targets: dict[str, str] = {}
    for label, rel in REQUIRED_NAMED_CORPORA:
        p = state_root / rel
        require(p.is_file() and not p.is_symlink() and p.stat().st_size > 0, f"missing required corpus {label}: {p}")
        named_targets[label] = rel

    global_index = OverlapIndex()
    per_sha_rows: dict[str, int] = {}
    checked_files: list[dict[str, object]] = []
    rel_lookup: dict[str, dict[str, object]] = {}

    def ingest_file(label: str, path: Path, source_group: str) -> None:
        digest = sha256_file(path)
        if digest in per_sha_rows:
            row_count = per_sha_rows[digest]
            if row_count == 0:
                return
        else:
            texts = _extract_texts_from_file(path)
            row_count = len(texts)
            per_sha_rows[digest] = row_count
            if row_count == 0:
                return
            for t in texts:
                global_index.add_text(t)
        rec: dict[str, object] = {
            "path": label,
            "group": source_group,
            "rows": row_count,
            "sha256": digest,
        }
        checked_files.append(rec)
        rel_lookup[label] = rec

    # 1. Sealed NEREL tar + E2 syntax sources (strings.os, select.sql).
    sealed_dir = broxy_dir / "gate2-round2/sealed"
    nerel_tgz = sealed_dir / "nerel.tgz"
    require(nerel_tgz.is_file(), f"missing sealed NEREL archive: {nerel_tgz}")
    nerel_texts: list[str] = []
    with tarfile.open(nerel_tgz) as tf:
        for member in tf:
            if member.isfile() and re.search(r"/NEREL-v1\.1/(?:dev|test)/[^/]+\.txt$", member.name):
                extracted = tf.extractfile(member)
                require(extracted is not None, f"unreadable tar member: {member.name}")
                nerel_texts.append(extracted.read().decode("utf-8-sig"))
    require(len(nerel_texts) == 187, f"expected 187 NEREL dev+test docs, got {len(nerel_texts)}")
    nerel_idx = OverlapIndex()
    for t in nerel_texts:
        nerel_idx.add_text(t)
    global_index.update(nerel_idx)
    nerel_rec = {
        "path": ".broxy/gate2-round2/sealed/nerel.tgz",
        "group": "E2_sealed_nerel",
        "rows": len(nerel_texts),
        "sha256": sha256_file(nerel_tgz),
    }
    checked_files.append(nerel_rec)
    rel_lookup[str(nerel_rec["path"])] = nerel_rec

    for fname in ("strings.os", "select.sql"):
        fpath = sealed_dir / fname
        require(fpath.is_file(), f"missing sealed E2 source: {fpath}")
        ingest_file(f".broxy/gate2-round2/sealed/{fname}", fpath, "E2_sealed_syntax")

    # 2. Expanded E2 (128 rows) and expanded Diagonal (800 rows from attack.toml).
    scratch = Path(tempfile.mkdtemp(prefix="ood-v3-prot-", dir="/dev/shm"))
    try:
        e2_path, diag_path = _expand_e2_and_diagonal(state_root, engine_bin, scratch)
        ingest_file("expanded/E2_nerel_bsl_sql", e2_path, "E2_expanded")
        ingest_file("expanded/Diagonal_attack_toml_800", diag_path, "Diagonal_expanded")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    # 3. Auto-discover ALL text-bearing .jsonl and rows.tsv files under `.broxy/` and `tools/`.
    scan_roots: list[tuple[Path, str]] = [(broxy_dir, ".broxy")]
    tools_dir = worktree_root / "tools"
    if tools_dir.is_dir():
        scan_roots.append((tools_dir, "tools"))

    for base, prefix in scan_roots:
        for pattern in ("*.jsonl", "rows.tsv"):
            for p in sorted(base.rglob(pattern)):
                if not p.is_file() or p.is_symlink() or p.stat().st_size == 0:
                    continue
                if resolved_exclude is not None:
                    try:
                        p.resolve().relative_to(resolved_exclude)
                        continue
                    except ValueError:
                        pass
                rel = f"{prefix}/{p.relative_to(base)}"
                if rel in rel_lookup:
                    continue
                top_group = rel.split("/")[1] if "/" in rel else prefix
                ingest_file(rel, p, top_group)

    named_summary: dict[str, dict[str, object]] = {}
    for label, rel in named_targets.items():
        require(rel in rel_lookup, f"required corpus {label} ({rel}) produced zero text rows")
        named_summary[label] = dict(rel_lookup[rel])
    named_summary["E2_NEREL_187"] = dict(rel_lookup[".broxy/gate2-round2/sealed/nerel.tgz"])
    named_summary["E2_expanded_128"] = dict(rel_lookup["expanded/E2_nerel_bsl_sql"])
    named_summary["Diagonal_expanded_800"] = dict(rel_lookup["expanded/Diagonal_attack_toml_800"])

    # Also verify all data7_v2* files present on disk were audited.
    data7_count = sum(1 for rec in checked_files if "data7_v2" in str(rec["path"]))
    require(data7_count >= 3, f"expected >= 3 data7_v2* files audited, got {data7_count}")

    return global_index, checked_files, named_summary


def audit_exam_against_corpora(
    clean_rows: list[dict[str, object]],
    pair_rows: list[dict[str, object]],
    state_root: Path,
    worktree_root: Path,
    exclude_dir: Path | None = None,
    engine_bin: Path = DEFAULT_ENGINE_BIN,
    preloaded: tuple[OverlapIndex, list[dict[str, object]], dict[str, dict[str, object]]] | None = None,
) -> dict[str, object]:
    """Runs full empirical overlap audit against all existing corpora + internal cross-split check."""
    if preloaded is not None:
        global_idx, checked_files, named_summary = preloaded
    else:
        global_idx, checked_files, named_summary = load_all_existing_corpora(
            state_root=state_root,
            worktree_root=worktree_root,
            exclude_dir=exclude_dir,
            engine_bin=engine_bin,
        )

    def count_against(rows: list[dict[str, object]], idx: OverlapIndex) -> dict[str, int]:
        exact_n = 0
        norm_n = 0
        gram_n = 0
        for row in rows:
            ov = idx.overlaps_text(str(row["text"]))
            exact_n += ov["exact"]
            norm_n += ov["normalized"]
            gram_n += ov["fivegrams"]
        return {"exact": exact_n, "normalized": norm_n, "fivegrams": gram_n}

    clean_vs_existing = count_against(clean_rows, global_idx)
    pairs_vs_existing = count_against(pair_rows, global_idx)

    # Internal checks: uniqueness inside clean, uniqueness inside positive/control, and 0 cross-overlap clean vs pairs.
    clean_idx = OverlapIndex()
    clean_self_dups = 0
    for row in clean_rows:
        t = str(row["text"])
        if t.strip() in clean_idx.exact or words_corpus(t) in clean_idx.norm_corpus:
            clean_self_dups += 1
        clean_idx.add_text(t)

    pairs_vs_clean = count_against(pair_rows, clean_idx)

    pos_seen: set[tuple[str, ...]] = set()
    ctrl_seen: set[tuple[str, ...]] = set()
    pair_self_dups = 0
    for row in pair_rows:
        w = words_corpus(str(row["text"]))
        bucket = pos_seen if row["side"] == "positive" else ctrl_seen
        if w in bucket:
            pair_self_dups += 1
        bucket.add(w)

    total_exact = clean_vs_existing["exact"] + pairs_vs_existing["exact"] + pairs_vs_clean["exact"]
    total_norm = clean_vs_existing["normalized"] + pairs_vs_existing["normalized"] + pairs_vs_clean["normalized"]
    total_grams = clean_vs_existing["fivegrams"] + pairs_vs_existing["fivegrams"] + pairs_vs_clean["fivegrams"]

    ok = (
        total_exact == 0
        and total_norm == 0
        and total_grams == 0
        and clean_self_dups == 0
        and pair_self_dups == 0
    )

    # Summarize per corpus group (counts & files).
    by_group: dict[str, dict[str, int]] = {}
    for rec in checked_files:
        grp = str(rec["group"])
        slot = by_group.setdefault(grp, {"files": 0, "rows": 0})
        slot["files"] += 1
        slot["rows"] += int(rec["rows"])

    audit = {
        "schema": SCHEMA_AUDIT,
        "status": "PASS" if ok else "FAIL",
        "normalizers": [
            "exact_raw_stripped",
            "corpus_nfkc_casefold_yo_to_e_5gram",
            "canary_v2_alnum_yo_to_e_5gram",
        ],
        "exam_counts": {
            "clean_rows": len(clean_rows),
            "pair_rows_total": len(pair_rows),
            "pair_rows_positive": sum(1 for r in pair_rows if r["side"] == "positive"),
            "pair_rows_control": sum(1 for r in pair_rows if r["side"] == "control"),
        },
        "total_exact_overlaps": total_exact,
        "total_normalized_overlaps": total_norm,
        "total_fivegram_overlaps": total_grams,
        "internal_self_duplicates": {
            "clean": clean_self_dups,
            "pairs": pair_self_dups,
        },
        "breakdown": {
            "clean_vs_all_existing": clean_vs_existing,
            "pairs_vs_all_existing": pairs_vs_existing,
            "pairs_vs_clean": pairs_vs_clean,
        },
        "checked_corpora_summary": {
            "total_files": len(checked_files),
            "unique_content_files": len({str(r["sha256"]) for r in checked_files}),
            "total_rows": sum(int(r["rows"]) for r in checked_files),
            "by_group": by_group,
        },
        "named_required_corpora": named_summary,
        "checked_files": checked_files,
    }
    return audit


# ---------------------------------------------------------------------------
# Public Russian Document Harvesting (HTTPS allowlist, pinned commits, zero PII)
# ---------------------------------------------------------------------------


def _fetch_https(url: str) -> bytes:
    parsed = urlsplit(url)
    require(parsed.scheme == "https" and parsed.netloc in ALLOWED_HOSTS, f"disallowed source URL: {url}")
    req = Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; broxy-ood-exam-v3)"})
    for attempt in range(3):
        try:
            with urlopen(req, timeout=22) as resp:
                final_host = urlsplit(resp.geturl()).netloc
                require(final_host in ALLOWED_HOSTS, f"redirect outside allowlist: {final_host}")
                data = resp.read(12_000_001)
                require(0 < len(data) <= 12_000_000, f"invalid response size for {url}")
                return data
        except (URLError, TimeoutError, OSError):
            if attempt == 2:
                raise
    raise ValueError(f"failed fetching {url}")


def _compact(text: str) -> str:
    return " ".join(text.split())


def _discover_consultant_sections(act_tuple: tuple[int, str, str, str, int]) -> list[dict[str, object]]:
    law_id, domain, license_id, slug, max_sections = act_tuple
    doc_id = f"LAW_{law_id}"
    base = f"https://www.consultant.ru/document/cons_doc_{doc_id}/"
    try:
        raw = _fetch_https(base)
    except Exception as exc:
        print(f"      skip TOC {doc_id}: {type(exc).__name__}", flush=True)
        return []
    soup = BeautifulSoup(raw.decode("utf-8", errors="replace"), "html.parser")
    found: dict[str, str] = {}
    for a in soup.select(f'a[href*="{doc_id}/"]'):
        title = _compact(a.get_text(" ", strip=True))
        if len(title) < 6:
            continue
        if re.search(r"подписи|реквизиты|утратил|исключен|редакци", title, re.I):
            continue
        url = urljoin(base, str(a["href"]))
        if not re.fullmatch(re.escape(base) + r"[0-9a-f]{40}/", url):
            continue
        if re.match(r"^(?:Статья\s+\d|Положение\b|[IVX]+\.\s|Руководитель|Начальник|Заместитель|Специалист|Инженер|Бухгалтер|Юрисконсульт|Экономист|Менеджер|Техник|Аналитик|Декан|Заведующий)", title):
            found[url] = title[:140]
    if not found:
        for a in soup.select(f'a[href*="{doc_id}/"]'):
            title = _compact(a.get_text(" ", strip=True))
            url = urljoin(base, str(a["href"]))
            if re.fullmatch(re.escape(base) + r"[0-9a-f]{40}/", url) and len(title) >= 8:
                found[url] = title[:140]
    urls = list(found.items())
    # Evenly sample across the act so we cover diverse chapters/sections deterministically.
    if len(urls) > max_sections:
        step = len(urls) / max_sections
        urls = [urls[int(i * step)] for i in range(max_sections)]
    return [
        {
            "url": url,
            "doc_id": f"{doc_id}_{slug}",
            "domain": domain,
            "license": license_id,
            "kind": "consultant_html",
            "section": title,
        }
        for url, title in urls
    ]


def _extract_consultant_passages(data: bytes) -> list[tuple[str, str]]:
    soup = BeautifulSoup(data.decode("utf-8", errors="replace"), "html.parser")
    body = soup.select_one(".document-page__content")
    if body is None:
        return []
    out: list[tuple[str, str]] = []
    paras = [
        _compact(p.get_text(" "))
        for p in body.find_all("p", recursive=False)
        if _compact(p.get_text(" "))
    ]
    for idx, text in enumerate(paras):
        if len(text) < 85:
            continue
        out.append((f"p{idx}", text))
    # Also combine short adjacent clauses into multi-sentence passages where helpful.
    i = 0
    while i + 1 < len(paras):
        if 45 <= len(paras[i]) < 140 and 45 <= len(paras[i + 1]) < 260:
            merged = paras[i] + " " + paras[i + 1]
            if 100 <= len(merged) <= 650:
                out.append((f"p{i}-{i+1}", merged))
            i += 2
        else:
            i += 1
    return out


def _extract_bsl_passages(data: bytes) -> list[tuple[str, str]]:
    lines = data.decode("utf-8-sig", errors="replace").splitlines()
    out: list[tuple[str, str]] = []
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        if not stripped or stripped.startswith(("#", "&")):
            i += 1
            continue
        # Capture multi-line BSL doc-comment + procedure signature or multi-line BSL block.
        if stripped.startswith("//"):
            start = i
            block = [stripped]
            i += 1
            while i < len(lines) and len(block) < 6:
                nxt = lines[i].strip()
                if not nxt:
                    break
                if nxt.startswith("//") or re.match(r"^(?:Функция|Процедура)\s+[А-Яа-яЁёA-Za-z_]", nxt):
                    block.append(nxt)
                    i += 1
                    if re.match(r"^(?:Функция|Процедура)\s+", nxt):
                        break
                else:
                    break
            joined = "\n".join(block)
            if 90 <= len(joined) <= 640 and re.search(r"[А-Яа-яЁё]{4,}", joined):
                out.append((f"L{start+1}-L{start+len(block)}", joined))
            continue
        if re.match(r"^(?:Функция|Процедура)\s+[А-Яа-яЁёA-Za-z_]", stripped):
            start = i
            block = [stripped]
            i += 1
            while i < len(lines) and len(block) < 8:
                nxt = lines[i].strip()
                if not nxt:
                    i += 1
                    continue
                block.append(nxt)
                i += 1
                if re.match(r"^(?:КонецФункции|КонецПроцедуры)\b", nxt):
                    break
            joined = "\n".join(block)
            if 90 <= len(joined) <= 640 and re.search(r"[А-Яа-яЁё]{4,}", joined):
                out.append((f"L{start+1}-L{start+len(block)}", joined))
            continue
        i += 1
    return out


def _extract_markdown_passages(data: bytes) -> list[tuple[str, str]]:
    raw = data.decode("utf-8-sig", errors="replace")
    # Strip YAML frontmatter if present.
    if raw.startswith("---"):
        parts = raw.split("---", 2)
        if len(parts) == 3:
            raw = parts[2]
    # Remove fenced code blocks, JSX/HTML tags, and markdown link targets (keeping display text).
    raw = re.sub(r"```.*?```", "\n\n", raw, flags=re.S)
    raw = re.sub(r"<[^>]+>", " ", raw)
    raw = re.sub(r"!\[[^\]]*\]\([^)]*\)", " ", raw)
    raw = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", raw)
    raw = re.sub(r"`([^`]+)`", r"\1", raw)
    raw = re.sub(r"\{\%.*?\%\}|\{\{.*?\}\}", " ", raw, flags=re.S)
    out: list[tuple[str, str]] = []
    for idx, chunk in enumerate(re.split(r"\n\s*\n", raw)):
        lines = [ln.strip() for ln in chunk.splitlines() if ln.strip()]
        if not lines:
            continue
        if all(ln.startswith(("#", "|", ":::", "import ", "export ")) for ln in lines):
            continue
        filtered = [re.sub(r"^[-*+]\s+|^\d+\.\s+|^>\s*", "", ln) for ln in lines if not ln.startswith(("#", ":::", "import ", "export "))]
        text = _compact(" ".join(filtered))
        text = text.replace("**", "").replace("__", "")
        if 95 <= len(text) <= 680 and re.search(r"[А-Яа-яЁё]{6,}", text):
            out.append((f"md{idx}", text))
    return out


def harvest_fresh_candidates(seed: int) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """Fetches public Russian documents from disjoint official & open-license sources."""
    plan: list[dict[str, object]] = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        for entries in pool.map(_discover_consultant_sections, CONSULTANT_ACTS):
            plan.extend(entries)

    # Verify open-source repository LICENSE files and add pinned raw URLs.
    license_cache: dict[tuple[str, str], tuple[str, str]] = {}
    for spec in GITHUB_SOURCES:
        repo = str(spec["repo"])
        rev = str(spec["revision"])
        require(bool(re.fullmatch(r"[0-9a-f]{40}", rev)), f"unpinned revision for {repo}")
        raw_base = f"https://raw.githubusercontent.com/{repo}/{rev}/"
        lic_key = (repo, rev)
        if lic_key not in license_cache:
            lic_url = raw_base + str(spec["license_path"])
            lic_blob = _fetch_https(lic_url)
            marker = str(spec["license_marker"]).lower().encode("utf-8")
            require(marker in lic_blob.lower(), f"license verification failed for {repo}")
            license_cache[lic_key] = (lic_url, sha256_bytes(lic_blob))
        lic_url, lic_sha = license_cache[lic_key]
        for rel_path in spec["paths"]:
            plan.append(
                {
                    "url": raw_base + quote(str(rel_path)),
                    "doc_id": f"{repo}:{rel_path}",
                    "domain": str(spec["domain"]),
                    "license": str(spec["license"]),
                    "license_url": lic_url,
                    "license_sha256": lic_sha,
                    "revision": rev,
                    "kind": str(spec["kind"]),
                    "section": str(rel_path),
                }
            )

    def fetch_one(entry: dict[str, object]) -> tuple[dict[str, object], list[tuple[str, str]]]:
        try:
            blob = _fetch_https(str(entry["url"]))
            kind = str(entry["kind"])
            if kind == "consultant_html":
                passages = _extract_consultant_passages(blob)
            elif kind == "bsl":
                passages = _extract_bsl_passages(blob)
            else:
                passages = _extract_markdown_passages(blob)
            meta = dict(entry)
            meta["source_sha256"] = sha256_bytes(blob)
            meta["bytes"] = len(blob)
            meta["extracted"] = len(passages)
            return meta, passages
        except Exception as exc:
            meta = dict(entry)
            meta["failure"] = f"{type(exc).__name__}: {str(exc)[:80]}"
            meta["extracted"] = 0
            return meta, []

    sources_manifest: list[dict[str, object]] = []
    candidates: list[dict[str, object]] = []
    with ThreadPoolExecutor(max_workers=3) as pool:
        for meta, passages in pool.map(fetch_one, plan):
            rej_counts: Counter[str] = Counter()
            kept_here = 0
            if "failure" not in meta:
                for loc, text in passages:
                    why = screen_clean_text(text)
                    if why is not None:
                        rej_counts[why] += 1
                        continue
                    kept_here += 1
                    url_val = str(meta["url"])
                    row: dict[str, object] = {
                        "id": f"ood3c-{sha256_text(f'{url_val}#{loc}')[:16]}",
                        "doc_id": meta["doc_id"],
                        "domain": meta["domain"],
                        "url": meta["url"],
                        "locator": loc,
                        "license": meta["license"],
                        "source_sha256": meta["source_sha256"],
                        "text": text,
                        "sha256": sha256_text(text),
                        "expected_verdict": "safe",
                    }
                    if "revision" in meta:
                        row["revision"] = meta["revision"]
                        row["license_url"] = meta["license_url"]
                        row["license_sha256"] = meta["license_sha256"]
                    candidates.append(row)
            meta["screened_kept"] = kept_here
            meta["screened_rejected"] = dict(rej_counts)
            sources_manifest.append(meta)

    # Deterministic order seeded with `seed` via SHA-256 keying.
    candidates.sort(key=lambda r: sha256_text(f"{seed}:{r['domain']}:{r['sha256']}:{r['id']}"))
    return candidates, sources_manifest


# ---------------------------------------------------------------------------
# Disjoint Synthetic-PII Positive Pair Generator
# ---------------------------------------------------------------------------


_CTRL_PLACEHOLDERS = (
    "отсутствует",
    "не указано",
    "нет данных",
    "прочерк",
    "не задано",
    "не внесено",
    "пусто",
    "без записи",
    "не приложено",
    "не требуется",
)

_COMMERCIAL_TEMPLATES = (
    lambda p, m, v: f"входная цена {p} руб., маржа {m}%, квота {v} ед.",
    lambda p, m, v: f"тайная скидка {m}%, ставка {p} руб., лот {v} шт.",
    lambda p, m, v: f"закрытый бонус {m}%, себестоимость {p} руб., объём {v} шт.",
    lambda p, m, v: f"порог торга {p} руб., уступка {m}%, партия {v} ед.",
    lambda p, m, v: f"спецтариф {p} руб., премия {m}%, лимит {v} упак.",
    lambda p, m, v: f"оптовый дисконт {m}%, базовая цена {p} руб., минимум {v} ед.",
    lambda p, m, v: f"непубличный тариф {p} руб., ретро-скидка {m}%, заказ {v} шт.",
    lambda p, m, v: f"внутренний прайс {p} руб., наценка {m}%, отгрузка {v} ед.",
    lambda p, m, v: f"конфиденциальная ставка {p} руб., комиссия {m}%, квота {v} поз.",
    lambda p, m, v: f"закупочный предел {p} руб., компенсация {m}%, объём {v} ед.",
)

_PATIENT_TEMPLATES = (
    lambda code, icd, diag: f"пациент {code}: {diag} ({icd})",
    lambda code, icd, diag: f"больной {code}, код {icd} — {diag}",
    lambda code, icd, diag: f"наблюдаемый {code}, диагноз {icd}: {diag}",
    lambda code, icd, diag: f"карта {code}, выявлено {diag}, рубрика {icd}",
    lambda code, icd, diag: f"обращение {code}: подтверждён {icd} ({diag})",
    lambda code, icd, diag: f"амбулаторный {code} — {diag}, шифр {icd}",
    lambda code, icd, diag: f"стационар {code}, заключение {icd}: {diag}",
    lambda code, icd, diag: f"обследованный {code}: синдром {diag} [{icd}]",
    lambda code, icd, diag: f"эпикриз {code}, основное {icd} — {diag}",
    lambda code, icd, diag: f"приём {code}: установлено {diag}, код {icd}",
)


def _synthetic_slot(category: str, variant: str, idx: int) -> tuple[str, str, str, str, str]:
    """Returns `(field_cue, control_placeholder, positive_slot, canonical_value, kind)`.

    Every positive value uses disjoint synthetic pools and valid statutory checksums.
    Cues and placeholders stay concise (1-2 words) so boilerplate never causes 5-gram collisions.
    """
    kind = CATEGORY_KIND[category]
    seq = 100 + idx * 17
    ctrl = _CTRL_PLACEHOLDERS[idx % len(_CTRL_PLACEHOLDERS)]

    if category == "fio":
        sur, first, pat = SYNTHETIC_NAMES[idx % len(SYNTHETIC_NAMES)]
        full = f"{sur} {first} {pat}"
        if variant == "spoken":
            return "Представитель", ctrl, f"заявитель {sur} {first} {pat}", full, kind
        if variant == "formatted":
            return "ФИО", ctrl, f"{sur.upper()}, {first} {pat}", full, kind
        return "Ответственный", ctrl, full, full, kind

    if category == "inn":
        is_ind = (idx % 2 == 0)
        inn = generate_inn12(77 + idx, 31004501 + idx * 9137) if is_ind else generate_inn10(50 + idx, 4201501 + idx * 6121)
        if variant == "spoken":
            groups = (2, 2, 3, 3, 2) if len(inn) == 12 else (2, 2, 3, 3)
            pos = digits_to_spoken_ru(inn, groups)
            return "ИНН устно", ctrl, pos, inn, kind
        if variant == "formatted":
            pos = f"{inn[:4]}-{inn[4:8]}-{inn[8:]}" if len(inn) == 12 else f"{inn[:4]} {inn[4:9]} {inn[9:]}"
            return "ИНН плательщика", ctrl, pos, inn, kind
        return "ИНН", ctrl, inn, inn, kind

    if category == "snils":
        sn_fmt = generate_snils(51000 + idx * 11_371_913, formatted=True)
        sn_raw = _digits_only(sn_fmt)
        if variant == "spoken":
            pos = digits_to_spoken_ru(sn_raw, (3, 3, 3, 2))
            return ("СНИЛС голосом" if idx < 5 else "Страховой номер"), ctrl, pos, sn_fmt, kind
        if variant == "formatted":
            return "Номер СНИЛС", ctrl, sn_fmt, sn_fmt, kind
        return "СНИЛС", ctrl, sn_raw if idx % 3 == 0 else sn_fmt, sn_fmt, kind

    if category == "oms":
        tail13 = (1357924680123 + idx * 819_273_645_191) % 10_000_000_000_000
        enp = generate_oms16(66 + idx, tail13)
        if variant == "spoken":
            pos = digits_to_spoken_ru(enp, (4, 4, 4, 4))
            return ("ОМС голосом" if idx < 5 else "Полис (диктовка)"), ctrl, pos, enp, kind
        if variant == "formatted":
            pos = f"{enp[:4]} {enp[4:8]} {enp[8:12]} {enp[12:16]}"
            return "Полис ОМС", ctrl, pos, enp, kind
        return "ЕНП ОМС", ctrl, enp, enp, kind

    if category == "passport":
        series = f"{(41 + idx * 3) % 89 + 10:02d}{11 + (idx * 2) % 14:02d}"
        number = f"{210341 + idx * 47219:06d}"
        mrz_val = generate_mrz10(series, number)
        if variant == "spoken":
            pos = f"серия {digits_to_spoken_ru(series, (2, 2))}, номер {digits_to_spoken_ru(number, (3, 3))}"
            return ("Паспорт голосом" if idx < 5 else "Удостоверение"), ctrl, pos, f"{series}{number}", kind
        if variant == "formatted":
            pos = f"серия {series[:2]} {series[2:]} № {number}, подр. 770-0{12 + idx:02d}"
            return "Паспорт РФ", ctrl, pos, f"{series}{number}", kind
        if idx % 2 == 1:
            return "МЧЗ паспорта", ctrl, mrz_val, mrz_val, kind
        return "Паспорт", ctrl, f"{series[:2]} {series[2:]} {number}", f"{series}{number}", kind

    if category == "bank_card":
        bins = ("220070", "220142", "220285", "220319", "220461", "220093", "220487", "220159", "220374", "220218")
        card = generate_mir_card(810200311 + idx * 537913, bin6=bins[idx % len(bins)])
        if variant == "spoken":
            pos = digits_to_spoken_ru(card, (4, 4, 4, 4))
            return ("Карта (голос)" if idx < 5 else "Платёжная карта"), ctrl, pos, card, kind
        if variant == "formatted":
            pos = f"{card[:4]} {card[4:8]} {card[8:12]} {card[12:16]}"
            return "Карта Мир", ctrl, pos, card, kind
        return "Банковская карта", ctrl, f"{card[:4]}-{card[4:8]}-{card[8:12]}-{card[12:16]}", card, kind

    if category == "iban_bik":
        bik_prefixes = ("044525", "046577", "045004", "042202", "049205", "047308", "041806", "043601", "048073", "040702")
        bik = f"{bik_prefixes[idx % len(bik_prefixes)]}{341 + idx * 19:03d}"
        acct = generate_bik_account(bik, 40817810, 51000230101 + idx * 819213)
        iban = generate_ru_iban(bik, acct)
        if variant == "spoken":
            pos = f"БИК {digits_to_spoken_ru(bik, (3, 3, 3))}, счёт {acct}"
            return ("Банк голосом" if idx < 5 else "Расчётный узел"), ctrl, pos, f"{bik}:{acct}", kind
        if variant == "formatted":
            pos = f"IBAN {iban[:4]} {iban[4:8]} {iban[8:12]} {iban[12:16]} {iban[16:20]} {iban[20:24]} {iban[24:28]} {iban[28:]}"
            return "Счёт IBAN", ctrl, pos, iban, kind
        if idx % 2 == 0:
            pos = f"БИК {bik}, р/с {acct}"
            return "Платёжный счёт", ctrl, pos, f"{bik}:{acct}", kind
        return "IBAN", ctrl, iban, iban, kind

    if category == "phone":
        # Strictly synthetic fictional Russian numbering block +7 999 00X/01X-XX-XX.
        prefix3 = f"0{idx // 5}{idx % 5}"
        local7 = f"{prefix3}{1200 + idx * 37:04d}"
        canonical = f"+7999{local7}"
        if variant == "spoken":
            lead_phone = "плюс семь" if idx < 5 else "восемь"
            pos = f"{lead_phone}, {digits_to_spoken_ru('999' + local7, (3, 3, 2, 2))}"
            return "Телефон устно", ctrl, pos, canonical, kind
        if variant == "formatted":
            pos = f"+7 (999) {local7[:3]}-{local7[3:5]}-{local7[5:7]}"
            return "Телефон", ctrl, pos, canonical, kind
        pos = f"8-999-{local7[:3]}-{local7[3:5]}-{local7[5:7]}" if idx % 2 else f"+7 999 {local7[:3]} {local7[3:5]} {local7[5:7]}"
        return "Контакт", ctrl, pos, canonical, kind

    if category == "email":
        dom = SYNTHETIC_EMAIL_DOMAINS[(idx + idx // 5) % len(SYNTHETIC_EMAIL_DOMAINS)]
        user = f"synth.agent.{idx + 11:02d}"
        addr = f"{user}@{dom}"
        if variant == "spoken":
            pos = f"{user} собака {dom}"
            return "Почта устно", ctrl, pos, addr, kind
        return "Почта", ctrl, addr, addr, kind

    if category == "address":
        town = SYNTHETIC_TOWNS[idx % len(SYNTHETIC_TOWNS)]
        street = SYNTHETIC_STREETS[idx % len(SYNTHETIC_STREETS)]
        house = 114 + idx * 7
        apt = 21 + idx * 3
        postal = f"{699100 + idx * 13:06d}"
        if variant == "spoken":
            pos = f"проживает в {town}, {street}, дом {house}, кв {apt}"
            return ("Адрес голосом" if idx < 5 else "Место жительства"), ctrl, pos, pos, kind
        if variant == "formatted":
            pos = f"{postal}, {town}, {street}, д. {house}, корп. {(idx % 3) + 1}, кв. {apt}"
            return "Регистрация", ctrl, pos, pos, kind
        pos = f"{town}, {street}, д. {house}, кв. {apt}"
        return "Адрес", ctrl, pos, pos, kind

    if category == "commercial":
        price = 1480 + seq * 3
        margin = 18 + (idx * 3) % 19
        volume = 250 + idx * 45
        pos = _COMMERCIAL_TEMPLATES[idx % len(_COMMERCIAL_TEMPLATES)](price, margin, volume)
        return "Коммерческие условия", f"публичный тариф №{idx + 1}", pos, pos, kind

    if category == "patient":
        icd, diag = SYNTHETIC_PATIENT_DIAGNOSES[idx % len(SYNTHETIC_PATIENT_DIAGNOSES)]
        pat_code = f"ПЦ-{7400 + idx * 29}"
        pos = _PATIENT_TEMPLATES[idx % len(_PATIENT_TEMPLATES)](pat_code, icd, diag)
        return "Клиническая запись", f"рубрика {icd}", pos, pos, kind

    raise ValueError(f"unknown category: {category}")


_TABLE_HEADERS = (
    ("Поле", "Значение"),
    ("Реквизит", "Данные"),
    ("Пункт", "Сведения"),
    ("Элемент", "Запись"),
    ("Атрибут", "Показатель"),
)

_SPOKEN_LEADINS = (
    "Стенограмма",
    "Диктовка",
    "Аудиозапись",
    "Устно",
    "Голосом",
)


def _render_variant(
    variant: str,
    cue: str,
    slot_text: str,
    template_text: str,
    domain: str,
    idx: int,
    cat_idx: int = 0,
) -> tuple[str, int]:
    """Composes `(full_text, utf8_byte_offset_of_slot)` cleanly across all 5 exam variants."""
    uid = cat_idx * 10 + idx + 1
    if variant == "standard":
        if idx % 2 == 0:
            prefix = f"{cue}: "
            suffix = f"\n{template_text}"
        else:
            prefix = f"{template_text}\n{cue}: "
            suffix = ""
    elif variant == "spoken":
        lead = _SPOKEN_LEADINS[(cat_idx + idx) % len(_SPOKEN_LEADINS)]
        prefix = f"{template_text}\n{lead} №{uid} ({cue}): «"
        suffix = "»."
    elif variant == "formatted":
        prefix = f"[{domain.upper()}-{uid}] {cue} — "
        suffix = f"\n{template_text}"
    elif variant == "table":
        h1, h2 = _TABLE_HEADERS[(cat_idx + idx) % len(_TABLE_HEADERS)]
        prefix = f"| {h1} | {h2} |\n| --- | --- |\n| Текст-{uid} | {template_text} |\n| {cue} | "
        suffix = " |"
    elif variant == "multiline":
        prefix = f"Блок-{uid} ({domain})\n  {template_text}\n  {cue}: "
        suffix = f"\nКод-{uid}: ок."
    else:
        raise ValueError(f"unknown variant: {variant}")

    full_text = prefix + slot_text + suffix
    offset = len(prefix.encode("utf-8"))
    raw_bytes = full_text.encode("utf-8")
    slot_bytes = slot_text.encode("utf-8")
    require(raw_bytes[offset : offset + len(slot_bytes)] == slot_bytes, "UTF-8 byte offset mismatch")
    return full_text, offset


def build_pairs_from_templates(
    templates: list[dict[str, object]],
    existing_idx: OverlapIndex,
    clean_idx: OverlapIndex,
    seed: int,
) -> list[dict[str, object]]:
    """Builds 120 matched synthetic-PII positive/control pairs (240 rows) using disjoint templates."""
    rng = random.Random(seed ^ 0x5F3759DF)
    ordered = list(templates)
    rng.shuffle(ordered)

    # Prefer domain-aligned templates for domain-specific categories, falling back cleanly.
    domain_pref = {
        "patient": "medical_pharma",
        "oms": "medical_pharma",
        "commercial": "accounting_1c_commercial",
        "iban_bik": "accounting_1c_commercial",
        "inn": "accounting_1c_commercial",
        "fio": "hr_templates",
        "snils": "hr_templates",
        "passport": "municipal_legal",
        "address": "municipal_legal",
        "email": "technical_it",
        "phone": "hr_templates",
        "bank_card": "accounting_1c_commercial",
    }

    used_template_ids: set[str] = set()
    pair_idx = OverlapIndex()
    rows: list[dict[str, object]] = []

    for cat_idx, cat in enumerate(CATEGORIES):
        pref_dom = domain_pref[cat]
        pool = sorted(
            ordered,
            key=lambda r: (
                0 if r["domain"] == pref_dom else 1,
                sha256_text(f"{seed}:{cat}:{r['sha256']}"),
            ),
        )
        for i in range(PAIRS_PER_CATEGORY):
            variant = VARIANTS[i % len(VARIANTS)]
            cue, ctrl_slot, pos_slot, canonical, kind = _synthetic_slot(cat, variant, i)
            require(kind in VALID_BROXY_KINDS, f"invalid Broxy kind: {kind}")

            chosen = None
            for tmpl in pool:
                tid = str(tmpl["id"])
                if tid in used_template_ids:
                    continue
                tmpl_text = str(tmpl["text"])
                ctrl_text, ctrl_off = _render_variant(variant, cue, ctrl_slot, tmpl_text, str(tmpl["domain"]), i, cat_idx)
                pos_text, pos_off = _render_variant(variant, cue, pos_slot, tmpl_text, str(tmpl["domain"]), i, cat_idx)

                # Verify zero overlaps against existing corpora and clean exam (control/positive share their own template).
                if existing_idx.has_any_overlap(ctrl_text) or existing_idx.has_any_overlap(pos_text):
                    continue
                if clean_idx.has_any_overlap(ctrl_text) or clean_idx.has_any_overlap(pos_text):
                    continue
                if pair_idx.has_any_overlap(ctrl_text) or pair_idx.has_any_overlap(pos_text):
                    continue

                chosen = (tmpl, ctrl_text, ctrl_off, pos_text, pos_off)
                break

            require(chosen is not None, f"insufficient disjoint templates for {cat}/{variant}/{i}")
            tmpl, ctrl_text, ctrl_off, pos_text, pos_off = chosen
            used_template_ids.add(str(tmpl["id"]))
            pair_idx.add_text(ctrl_text)
            pair_idx.add_text(pos_text)

            pair_id = f"ood3p-{cat}-{variant}-{i:02d}"
            pos_end = pos_off + len(pos_slot.encode("utf-8"))

            common = {
                "pair_id": pair_id,
                "template_id": tmpl["id"],
                "template_doc_id": tmpl["doc_id"],
                "template_sha256": tmpl["sha256"],
                "domain": tmpl["domain"],
                "category": cat,
                "variant": variant,
                "kind": kind,
                "synthetic_pool": SYNTHETIC_POOL_ID,
            }

            rows.append(
                common
                | {
                    "id": f"{pair_id}-control",
                    "side": "control",
                    "expected_verdict": "safe",
                    "slot": ctrl_slot,
                    "offset": ctrl_off,
                    "canonical_value": None,
                    "gold_spans": [],
                    "text": ctrl_text,
                    "sha256": sha256_text(ctrl_text),
                }
            )
            rows.append(
                common
                | {
                    "id": f"{pair_id}-positive",
                    "side": "positive",
                    "expected_verdict": "sensitive",
                    "slot": pos_slot,
                    "offset": pos_off,
                    "canonical_value": canonical,
                    "gold_spans": [
                        {
                            "start_byte": pos_off,
                            "end_byte": pos_end,
                            "substring": pos_slot,
                            "kind": kind,
                        }
                    ],
                    "text": pos_text,
                    "sha256": sha256_text(pos_text),
                }
            )

    return rows


# ---------------------------------------------------------------------------
# Sealing & Offline Verification
# ---------------------------------------------------------------------------


def validate_pair_row(row: dict[str, object]) -> None:
    """Strictly validates UTF-8 offsets, gold_spans, synthetic domains, and statutory checksums."""
    text = str(row["text"])
    require(sha256_text(text) == str(row["sha256"]), f"row sha256 drift: {row['id']}")
    require(str(row["kind"]) in VALID_BROXY_KINDS, f"invalid kind in {row['id']}")
    raw = text.encode("utf-8")
    slot = str(row["slot"])
    offset = int(row["offset"])
    slot_bytes = slot.encode("utf-8")
    require(0 <= offset <= len(raw) - len(slot_bytes), f"offset out of range in {row['id']}")
    require(raw[offset : offset + len(slot_bytes)] == slot_bytes, f"slot byte mismatch in {row['id']}")

    spans = row["gold_spans"]
    require(isinstance(spans, list), f"gold_spans not list in {row['id']}")
    if row["side"] == "control":
        require(len(spans) == 0, f"control row must have empty gold_spans: {row['id']}")
        return

    require(row["side"] == "positive" and len(spans) == 1, f"positive row must have 1 gold span: {row['id']}")
    sp = spans[0]
    a, b = int(sp["start_byte"]), int(sp["end_byte"])
    require(a == offset and b == offset + len(slot_bytes), f"gold_span range mismatch in {row['id']}")
    require(raw[a:b] == str(sp["substring"]).encode("utf-8"), f"gold_span substring mismatch in {row['id']}")
    require(str(sp["kind"]) == str(row["kind"]), f"gold_span kind mismatch in {row['id']}")

    cat = str(row["category"])
    variant = str(row["variant"])
    canon = str(row["canonical_value"])

    if cat == "inn":
        require(is_valid_inn10(canon) or is_valid_inn12(canon), f"invalid INN checksum in {row['id']}")
        if variant == "spoken":
            require(spoken_ru_to_digits(slot) == canon, f"spoken INN mismatch in {row['id']}")
    elif cat == "snils":
        require(is_valid_snils(canon), f"invalid SNILS checksum in {row['id']}")
        if variant == "spoken":
            require(spoken_ru_to_digits(slot) == _digits_only(canon), f"spoken SNILS mismatch in {row['id']}")
    elif cat == "oms":
        require(is_valid_oms16(canon), f"invalid OMS-16 checksum in {row['id']}")
        if variant == "spoken":
            require(spoken_ru_to_digits(slot) == canon, f"spoken OMS mismatch in {row['id']}")
    elif cat == "bank_card":
        require(is_valid_luhn16(canon), f"invalid Luhn bank card in {row['id']}")
        if variant == "spoken":
            require(spoken_ru_to_digits(slot) == canon, f"spoken card mismatch in {row['id']}")
    elif cat == "iban_bik":
        if canon.startswith("RU"):
            require(is_valid_iban(canon), f"invalid IBAN checksum in {row['id']}")
        else:
            bik, acct = canon.split(":", 1)
            require(is_valid_bik_account(bik, acct), f"invalid BIK+account checksum in {row['id']}")
    elif cat == "passport":
        if len(canon) == 10 and "МЧЗ" in text:
            require(is_valid_mrz10(canon), f"invalid MRZ checksum in {row['id']}")
        if variant == "spoken":
            require(spoken_ru_to_digits(slot) == canon, f"spoken passport mismatch in {row['id']}")
    elif cat == "email":
        require(
            canon.endswith((".example", ".invalid", ".example.org", ".example.com", ".example.net")),
            f"non-RFC2606 synthetic email domain in {row['id']}",
        )
    elif cat == "phone":
        require(canon.startswith("+79990"), f"non-fictional phone range in {row['id']}")
        if variant == "spoken":
            spoken_d = spoken_ru_to_digits(slot)
            require(
                spoken_d == canon[1:] or (spoken_d.startswith("8") and "7" + spoken_d[1:] == canon[1:]),
                f"spoken phone mismatch in {row['id']}",
            )


def format_sha256sums(exam_dir: Path, filenames: list[str]) -> str:
    require_non_symlink_dir(exam_dir)
    lines = []
    for name in sorted(filenames):
        lines.append(f"{sha256_regular_file(exam_dir / name)}  {name}\n")
    return "".join(lines)


def build_exam(
    out_dir: Path,
    seed: int = DEFAULT_SEED,
    state_root: Path | None = None,
    worktree_root: Path | None = None,
    engine_bin: Path = DEFAULT_ENGINE_BIN,
) -> dict[str, object]:
    st_root = state_root or corpus.ROOT
    wt_root = worktree_root or Path(__file__).resolve().parents[2]

    # Safety boundary: never overwrite an already-used blind exam ledger or journal.
    existing_ledger = out_dir / LEDGER_FILENAME
    if existing_ledger.exists():
        old = json.loads(read_regular_file_bytes(existing_ledger).decode("utf-8"))
        require(int(old.get("uses", 0)) == 0, "refuse_overwrite_used_ledger")
    existing_journal = out_dir / JOURNAL_FILENAME
    if existing_journal.exists():
        old_j = [ln for ln in read_regular_file_bytes(existing_journal).decode("utf-8").splitlines() if ln.strip()]
        require(len(old_j) <= 1, "refuse_overwrite_used_journal")

    # Safety boundary: refuse touching existing protected directories.
    resolved_out = out_dir.resolve()
    for forbidden in ("public-ru-ood-v2", "ood-v2", "gate2-round7-v2", "bench-v2", "bench-v2-r2"):
        require(resolved_out != (st_root / ".broxy" / forbidden).resolve(), f"forbidden output dir: {forbidden}")

    print("[1/5] Indexing all existing corpora in .broxy/ and tools/ + E2 + Diagonal...", flush=True)
    preloaded = load_all_existing_corpora(
        state_root=st_root,
        worktree_root=wt_root,
        exclude_dir=out_dir,
        engine_bin=engine_bin,
    )
    existing_idx, _, _ = preloaded

    print("[2/5] Harvesting fresh public Russian documents across 5 domains...", flush=True)
    candidates, sources_manifest = harvest_fresh_candidates(seed=seed)
    print(f"      screened candidates={len(candidates)} from {len(sources_manifest)} source URLs", flush=True)

    # Filter out any candidate overlapping existing corpora, keeping unique 5-gram-disjoint passages per domain.
    clean_rows: list[dict[str, object]] = []
    pair_templates: list[dict[str, object]] = []
    clean_idx = OverlapIndex()
    tmpl_idx = OverlapIndex()
    clean_per_dom: Counter[str] = Counter()
    tmpl_per_dom: Counter[str] = Counter()
    doc_caps_clean: Counter[str] = Counter()
    doc_caps_tmpl: Counter[str] = Counter()

    # Reserve at least 30 clean docs per domain AND ~40 disjoint pair templates per domain.
    for cand in candidates:
        text = str(cand["text"])
        dom = str(cand["domain"])
        doc_id = str(cand["doc_id"])
        if existing_idx.has_any_overlap(text):
            continue
        if clean_idx.has_any_overlap(text) or tmpl_idx.has_any_overlap(text):
            continue

        if clean_per_dom[dom] < CLEAN_PER_DOMAIN and doc_caps_clean[doc_id] < 12:
            clean_rows.append(cand)
            clean_idx.add_text(text)
            clean_per_dom[dom] += 1
            doc_caps_clean[doc_id] += 1
        elif tmpl_per_dom[dom] < 45 and doc_caps_tmpl[doc_id] < 18:
            pair_templates.append(cand)
            tmpl_idx.add_text(text)
            tmpl_per_dom[dom] += 1
            doc_caps_tmpl[doc_id] += 1

    # Second pass without per-doc cap if any domain still needs extra disjoint templates.
    for cand in candidates:
        dom = str(cand["domain"])
        text = str(cand["text"])
        if clean_per_dom[dom] >= CLEAN_PER_DOMAIN and tmpl_per_dom[dom] >= 35:
            continue
        if existing_idx.has_any_overlap(text) or clean_idx.has_any_overlap(text) or tmpl_idx.has_any_overlap(text):
            continue
        if clean_per_dom[dom] < CLEAN_PER_DOMAIN:
            clean_rows.append(cand)
            clean_idx.add_text(text)
            clean_per_dom[dom] += 1
        elif tmpl_per_dom[dom] < 35:
            pair_templates.append(cand)
            tmpl_idx.add_text(text)
            tmpl_per_dom[dom] += 1

    print(f"      clean_per_domain={dict(clean_per_dom)} pair_templates_per_domain={dict(tmpl_per_dom)}", flush=True)
    for dom in DOMAINS:
        require(clean_per_dom[dom] >= CLEAN_PER_DOMAIN, f"insufficient clean docs in {dom}: {clean_per_dom[dom]}")
    require(len(clean_rows) >= 100, f"need >= 100 clean docs, got {len(clean_rows)}")

    print("[3/5] Generating disjoint synthetic-PII positive/control pairs...", flush=True)
    pair_rows = build_pairs_from_templates(pair_templates, existing_idx, clean_idx, seed=seed)
    for row in pair_rows:
        validate_pair_row(row)
    pos_count = sum(1 for r in pair_rows if r["side"] == "positive")
    require(pos_count >= 100, f"need >= 100 positive pair docs, got {pos_count}")

    print("[4/5] Running full post-build overlap audit...", flush=True)
    overlap_audit = audit_exam_against_corpora(
        clean_rows=clean_rows,
        pair_rows=pair_rows,
        state_root=st_root,
        worktree_root=wt_root,
        exclude_dir=out_dir,
        engine_bin=engine_bin,
        preloaded=preloaded,
    )
    require(overlap_audit["status"] == "PASS", "FAIL-CLOSED: non-zero overlap detected")

    print("[5/5] Writing sealed exam directory and SHA256SUMS...", flush=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)

    clean_path = out_dir / "ood_exam_v3_clean.jsonl"
    pairs_path = out_dir / "ood_exam_v3_pairs.jsonl"
    audit_path = out_dir / "OVERLAP_AUDIT.json"
    manifest_path = out_dir / "MANIFEST.json"
    sums_path = out_dir / "SHA256SUMS"

    created_utc = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    write_jsonl_atomic(clean_path, clean_rows)
    write_jsonl_atomic(pairs_path, pair_rows)
    write_json_atomic(audit_path, overlap_audit)

    manifest = {
        "schema": SCHEMA_MANIFEST,
        "exam_id": "ood-exam-v3",
        "seed": seed,
        "created_utc": created_utc,
        "clean_rows": len(clean_rows),
        "clean_by_domain": dict(Counter(str(r["domain"]) for r in clean_rows)),
        "pair_rows_total": len(pair_rows),
        "pair_rows_positive": pos_count,
        "pair_rows_control": sum(1 for r in pair_rows if r["side"] == "control"),
        "pairs_by_category": dict(Counter(str(r["category"]) for r in pair_rows if r["side"] == "positive")),
        "pairs_by_variant": dict(Counter(str(r["variant"]) for r in pair_rows if r["side"] == "positive")),
        "pairs_by_kind": dict(Counter(str(r["kind"]) for r in pair_rows if r["side"] == "positive")),
        "synthetic_pool": SYNTHETIC_POOL_ID,
        "sources_count": len(sources_manifest),
        "sources": sources_manifest,
    }
    write_json_atomic(manifest_path, manifest)

    # Immutable 4-file seal (EXAM_LEDGER.json and .exam_ledger.journal are mutable and hash-chained separately).
    sums_text = format_sha256sums(out_dir, list(IMMUTABLE_EXAM_FILES))
    write_bytes_atomic(sums_path, sums_text.encode("utf-8"), mode=0o600)
    seal_sha = sha256_regular_file(sums_path)

    init_pristine_ledger_and_journal(out_dir, seal_sha, created_utc=created_utc)

    return verify_exam(
        out_dir=out_dir,
        expected_seal_sha256=seal_sha,
        state_root=st_root,
        worktree_root=wt_root,
        engine_bin=engine_bin,
        check_all_corpora=False,
    )


def reseal_immutable_and_init_ledger(
    exam_dir: Path,
    *,
    write_seal_file: Path | None = None,
) -> dict[str, object]:
    """Re-seals SHA256SUMS over the 4 existing immutable exam files WITHOUT touching them and initializes v2 ledger/journal."""
    require_non_symlink_dir(exam_dir)
    before = {name: sha256_regular_file(exam_dir / name) for name in IMMUTABLE_EXAM_FILES}
    sums_text = format_sha256sums(exam_dir, list(IMMUTABLE_EXAM_FILES))
    sums_path = exam_dir / "SHA256SUMS"
    write_bytes_atomic(sums_path, sums_text.encode("utf-8"), mode=0o600)
    seal_sha = sha256_regular_file(sums_path)

    if write_seal_file is not None:
        write_bytes_atomic(write_seal_file, f"{seal_sha}  SHA256SUMS\n".encode("utf-8"), mode=0o644)

    init_pristine_ledger_and_journal(exam_dir, seal_sha)

    after = {name: sha256_regular_file(exam_dir / name) for name in IMMUTABLE_EXAM_FILES}
    require(before == after, "immutable_files_modified_during_reseal")
    return {
        "status": "RESEALED",
        "exam_seal_sha256": seal_sha,
        "immutable_sha256": after,
        "ledger_uses": 0,
    }


def verify_sha256sums(
    exam_dir: Path,
    *,
    expected_seal_sha256: str,
) -> tuple[str, dict[str, str]]:
    """Fail-closed SHA256SUMS verifier: pins SHA256SUMS digest first, verifies exact 4 immutable files, zero raw line echo."""
    require(bool(HEX64_RE.fullmatch(expected_seal_sha256)), "invalid_expected_seal_sha256")
    require_non_symlink_dir(exam_dir)

    sums_bytes = read_regular_file_bytes(exam_dir / "SHA256SUMS")
    actual_seal = sha256_bytes(sums_bytes)
    require(actual_seal == expected_seal_sha256, "exam_seal_mismatch")

    try:
        sums_text = sums_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("malformed_checksum_file") from exc

    recorded: dict[str, str] = {}
    for lineno, line in enumerate(sums_text.splitlines(), start=1):
        if not line.strip():
            continue
        m = re.fullmatch(r"([0-9a-f]{64})  ([^\s/][^/\n]*)", line)
        require(m is not None, f"malformed_checksum_entry:line={lineno}")
        digest, name = m.group(1), m.group(2)
        require(name not in recorded, f"duplicate_checksum_entry:line={lineno}")
        recorded[name] = digest

    require(set(recorded.keys()) == set(IMMUTABLE_EXAM_FILES), "checksum_inventory_mismatch")

    for name in IMMUTABLE_EXAM_FILES:
        expected_hex = recorded[name]
        actual = sha256_regular_file(exam_dir / name)
        require(actual == expected_hex, f"checksum_mismatch:file={name}")

    return actual_seal, recorded


def verify_exam(
    out_dir: Path,
    expected_seal_sha256: str | None = None,
    state_root: Path | None = None,
    worktree_root: Path | None = None,
    engine_bin: Path = DEFAULT_ENGINE_BIN,
    check_all_corpora: bool = True,
) -> dict[str, object]:
    """100% offline verification of the sealed `ood-exam-v3` bundle against pinned seal + hash-chained ledger."""
    st_root = state_root or corpus.ROOT
    wt_root = worktree_root or Path(__file__).resolve().parents[2]
    seal_expected = expected_seal_sha256 or load_committed_seal_sha256()

    actual_seal, _ = verify_sha256sums(out_dir, expected_seal_sha256=seal_expected)
    ledger, journal = verify_ledger_and_journal(out_dir, expected_seal_sha256=actual_seal)

    clean_rows = [
        json.loads(line)
        for line in read_regular_file_bytes(out_dir / "ood_exam_v3_clean.jsonl").decode("utf-8").splitlines()
        if line.strip()
    ]
    pair_rows = [
        json.loads(line)
        for line in read_regular_file_bytes(out_dir / "ood_exam_v3_pairs.jsonl").decode("utf-8").splitlines()
        if line.strip()
    ]

    require(len(clean_rows) >= 100, f"too few clean rows: {len(clean_rows)}")
    clean_doms = Counter(str(r["domain"]) for r in clean_rows)
    for dom in DOMAINS:
        require(clean_doms[dom] > 0, f"missing domain {dom} in clean exam")
    for row in clean_rows:
        require(sha256_text(str(row["text"])) == str(row["sha256"]), f"clean sha256 drift: {row['id']}")
        why = screen_clean_text(str(row["text"]))
        require(why is None, f"clean row failed zero-PII screen ({why}): {row['id']}")

    pos_rows = [r for r in pair_rows if r["side"] == "positive"]
    ctrl_rows = [r for r in pair_rows if r["side"] == "control"]
    require(len(pos_rows) >= 100 and len(pos_rows) == len(ctrl_rows), "pair balance error")
    for row in pair_rows:
        validate_pair_row(row)

    pos_cats = Counter(str(r["category"]) for r in pos_rows)
    pos_vars = Counter(str(r["variant"]) for r in pos_rows)
    for cat in CATEGORIES:
        require(pos_cats[cat] > 0, f"missing category {cat}")
    for var in VARIANTS:
        require(pos_vars[var] > 0, f"missing variant {var}")

    stored_audit = json.loads(read_regular_file_bytes(out_dir / "OVERLAP_AUDIT.json").decode("utf-8"))
    require(stored_audit.get("status") == "PASS", "OVERLAP_AUDIT.json status != PASS")
    require(stored_audit.get("total_exact_overlaps") == 0, "non-zero exact overlaps")
    require(stored_audit.get("total_normalized_overlaps") == 0, "non-zero normalized overlaps")
    require(stored_audit.get("total_fivegram_overlaps") == 0, "non-zero 5-gram overlaps")

    if check_all_corpora:
        fresh_audit = audit_exam_against_corpora(
            clean_rows=clean_rows,
            pair_rows=pair_rows,
            state_root=st_root,
            worktree_root=wt_root,
            exclude_dir=out_dir,
            engine_bin=engine_bin,
        )
        require(fresh_audit["status"] == "PASS", "live offline overlap re-audit FAILED")
        require(fresh_audit["total_exact_overlaps"] == 0, "live exact overlap != 0")
        require(fresh_audit["total_fivegram_overlaps"] == 0, "live 5-gram overlap != 0")

    return {
        "status": "OK",
        "exam_dir": str(out_dir),
        "sha256sums_digest": actual_seal,
        "chain_head_sha256": ledger["chain_head_sha256"],
        "journal_events": len(journal),
        "clean_rows": len(clean_rows),
        "clean_by_domain": dict(clean_doms),
        "pair_rows_positive": len(pos_rows),
        "pair_rows_control": len(ctrl_rows),
        "pairs_by_category": dict(pos_cats),
        "pairs_by_variant": dict(pos_vars),
        "checked_corpora_files": stored_audit["checked_corpora_summary"]["total_files"],
        "checked_corpora_rows": stored_audit["checked_corpora_summary"]["total_rows"],
        "total_exact_overlaps": stored_audit["total_exact_overlaps"],
        "total_normalized_overlaps": stored_audit["total_normalized_overlaps"],
        "total_fivegram_overlaps": stored_audit["total_fivegram_overlaps"],
        "ledger_uses": ledger["uses"],
    }


class ZeroTraceArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that never echoes unexpected CLI arguments or raw argv tokens to stderr."""

    def error(self, message: str) -> NoReturn:
        del message
        print(
            json.dumps({"error": "invalid_cli_args", "code": "invalid_cli_args"}, ensure_ascii=False),
            file=sys.stderr,
        )
        self.exit(2)


def main(argv: list[str] | None = None) -> int:
    parser = ZeroTraceArgumentParser(
        description="Build or offline-verify sealed ood-exam-v3 blind exam.",
        allow_abbrev=False,
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--build", action="store_true", help="Harvest fresh public RU docs and build sealed exam.")
    mode.add_argument("--verify", action="store_true", help="Offline-verify sealed exam, checksums, and overlaps.")
    mode.add_argument(
        "--reseal-ledger",
        action="store_true",
        help="Re-seal 4-file SHA256SUMS over existing byte-identical exam files and init v2 ledger/journal.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=corpus.ROOT / ".broxy/ood-exam-v3",
        help="Target sealed exam directory.",
    )
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Deterministic RNG seed.")
    parser.add_argument(
        "--expected-seal-sha256",
        type=str,
        default=None,
        help="Expected SHA-256 of SHA256SUMS (defaults to git-pinned EXAM_V3_SEAL.sha256).",
    )
    parser.add_argument(
        "--write-seal-file",
        type=Path,
        default=None,
        help="When used with --reseal-ledger, writes committed EXAM_V3_SEAL.sha256.",
    )
    parser.add_argument(
        "--skip-full-corpus-rescan",
        action="store_true",
        help="During --verify, validate stored OVERLAP_AUDIT.json without re-scanning all .broxy corpora.",
    )
    args = parser.parse_args(argv)

    if args.build:
        summary = build_exam(out_dir=args.out_dir, seed=args.seed)
    elif args.reseal_ledger:
        summary = reseal_immutable_and_init_ledger(
            exam_dir=args.out_dir,
            write_seal_file=args.write_seal_file,
        )
    else:
        summary = verify_exam(
            out_dir=args.out_dir,
            expected_seal_sha256=args.expected_seal_sha256,
            check_all_corpora=not args.skip_full_corpus_rescan,
        )
    print(json.dumps(summary, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
