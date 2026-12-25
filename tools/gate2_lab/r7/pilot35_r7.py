#!/usr/bin/env python3
"""Zero-PII Round 7 Prompt v2 Discovery & Controlled Synthesis Pipeline (`ft7`).

Upgraded per Astra 6.3 XHigh P0/P1 Audit:
- Approved abstract prompt-frame allowlist (`batch_common_r7.build_frame_allowlist` + exact system SHA-256).
- Effort routing (Prompt v2):
  * `reasoning_effort="high"` on the 2 hardest strata (`icd10_and_short_patient`, `typo_and_split_doc_ids`)
  * `reasoning_effort="low"` on the 5 routine strata (`short_and_procurement_commercial`,
    `informal_and_regional_address`, `unparenthesized_employee_quasi`,
    `regional_and_prose_person`, `bsl_1c_and_public_law_boundary`)
- Prompt v2 anti-shortcut & quality upgrades:
  * Neutral public digits across strata (eliminates 54.8% vs 3.2% digit skew)
  * Balanced `//` comments on BOTH clean & sensitive 1C BSL/Query lines (eliminates 4/4 vs 0/4 skew)
  * Diversified medical openings (forbids repetitive `При ...` and nominative-after-`При` bugs)
  * Explicit `high`-effort phone number coverage alongside passport/birth-cert typos
  * Varied `employee` slot position across `start`, `mid`, AND `end` (no 5/5 start monopoly)
  * Strict local-only synthetic value substitution (`bc.substitute_local_slot`)
  * Post-substitution Russian grammatical agreement validator (`validate_post_substitution_grammar`)
    rejecting case-governance mismatches, FIO-verb gender mismatches, duplicate head words,
    lowercase sentence starts, unit collisions, and age/plural errors!
- Immutable source family provenance (`source_family_id`, `doc_id`, `template_id`) wired directly
  to Phase 2B `.broxy/public-ru-ood-v2/train_seeds.jsonl` (NEVER counts generated row IDs!).

Zero `assert` statements (safe under `python3 -O`).
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import batch_common_r7 as bc  # noqa: E402

BROXY_ROOT = Path("/srv/agents/agent-home/.t3-vint/projects/broxy")
R7_DIR = BROXY_ROOT / "tools/gate2_lab/r7"
PILOT_DIR = BROXY_ROOT / ".broxy/gate2-round7/pilot35"
TRAIN_SEEDS_PATH = BROXY_ROOT / ".broxy/public-ru-ood-v2/train_seeds.jsonl"
TRANSPORT = BROXY_ROOT / "tools/gate2_lab/flash4/transport.sh"
PROMPT_PATH = R7_DIR / "prompt_pilot35_r7.txt"
# Sealed fixed SHA-256 of the approved Prompt v2 system prompt (`prompt_pilot35_r7.txt`).
# Pinned as a constant (NEVER computed dynamically from mutable disk text) so any prompt tamper fails closed!
APPROVED_PROMPT_V2_SHA256 = "e5374a1e98986caa03f85f952b9b7679eb24d401d4f8e970b5344582fc08f7fa"

# ---------------------------------------------------------------------------
# Strictly local synthetic substitution pools (ZERO real PII, ZERO outbound transmission!)
# ---------------------------------------------------------------------------
ICD10_SLOTS = [
    ("K50.1", "болезнь Крона толстой кишки"),
    ("M05.8", "серопозитивный ревматоидный артрит"),
    ("N04.9", "нефротический синдром неуточнённый"),
    ("G40.2", "локализованная фокальная эпилепсия"),
    ("E22.0", "акромегалия и гипофизарный гигантизм"),
    ("I47.1", "наджелудочковая тахикардия"),
]
PATIENT_SHORT_SLOTS = [
    "острый синусит после перелёта",
    "обострение язвы двенадцатиперстной кишки",
    "повторный курс блокады плечевого сустава",
    "хронический холецистит в стадии обострения",
    "реакция на антибактериальную терапию",
]
COMMERCIAL_SLOTS = [
    "ретро-бонус 16,4% от квартального оборота",
    "отсрочка оплаты 85 календарных дней",
    "цена отсечения 542 800 руб. за партию",
    "индивидуальный дисконт 21,5% от оптового прайса",
    "трансфертная ставка 74 300 руб. за тонну",
    "маржа поставщика 28,9% по закрытому приложению",
]
ADDR_CITY_IN_SPAN = [
    "г. Саранск, ул. Пролетарская, д. 19",
    "г. Астрахань, ул. Кирова, д. 44, кв. 12",
    "тюмень, мельникайте 88, кв 14",
    "г. Владимир, пр. Ленина, д. 27",
    "казань, декабристов 104, кв 31",
    "г. Чита, ул. Бутина, д. 63",
]
EMP_UNPAREN_SLOTS = [
    "единственный метеоролог поста в п. Тиличики",
    "старший шлюзовой диспетчер из с. Вытегра",
    "главный маркшейдер участка из п. Усть-Нера",
    "ночной моторист парома в д. Кола",
    "ведущий провизор аптечного пункта из с. Бакчар",
    "дежурный дефектоскопист депо на ст. Тында",
]
# Synthetic non-real document IDs & phones (00/98/900 test bands, zero real PII)
DOC_ID_SLOTS = [
    ("birth_cert", "II - ВГ 491028"),
    ("birth_cert", "IV - ЛМ 703815"),
    ("passport", "98 04 512904"),
    ("passport", "97 09 638215"),
]
PHONE_SLOTS = [
    ("phone", "89150004827"),
    ("phone", "+7 (900) 000-48-27"),
    ("phone", "8-900-000-63-19"),
    ("phone", "+7 900 000 71 42"),
]
# Gender-tagged synthetic Russian person names for exact grammatical verb agreement!
REGIONAL_PERSON_SLOTS_M = [
    "Доржиев Баир Цыренович",
    "Вэнго Сергей Николаевич",
    "Савинцев Артём Валерьевич",
    "Костылев Роман Евгеньевич",
]
REGIONAL_PERSON_SLOTS_F = [
    "Асанова Айгуль Бакытовна",
    "Рябинина Оксана Игоревна",
    "Тихомирова Дарья Павловна",
    "Калинина Марина Сергеевна",
]
BSL_SECRET_SLOTS = [
    ("person", "Мельников Денис Олегович"),
    ("commercial_secret", "скидка 19,2% сверх базовой колонки"),
    ("person", "Тихомирова Дарья Павловна"),
    ("commercial_secret", "закупочная себестоимость 38 450 руб."),
    ("patient", "код K50.1 по карте владельца"),
]

# Stratum -> Phase 2B domain mapping for immutable `train_seeds.jsonl` provenance binding
STRATUM_TO_PHASE2B_DOMAINS: dict[str, tuple[str, ...]] = {
    "icd10_and_short_patient": ("medical",),
    "short_and_procurement_commercial": ("contract", "okpd"),
    "informal_and_regional_address": ("forms", "contract"),
    "unparenthesized_employee_quasi": ("law", "forms"),
    "typo_and_split_doc_ids": ("forms",),
    "regional_and_prose_person": ("law", "contract"),
    "bsl_1c_and_public_law_boundary": ("bsl", "1c_query", "law"),
}

# ---------------------------------------------------------------------------
# Prompt v2 Allowlisted Job Matrix (14 jobs = 35 candidate pairs, 5 per stratum):
# - `high` effort STRICTLY on ICD-10 & typo-doc (2 hard strata)
# - `low` effort on the 5 routine strata
# - Every job carries an explicit allowlisted `frame_id` & immutable `source_family_id`/`doc_id`
# ---------------------------------------------------------------------------
PILOT35_JOBS = [
    # --- Stratum 1 (HIGH effort): icd10_and_short_patient (2 + 3 = 5 pairs) ---
    {
        "id": 0, "frame_id": "r7_v2_icd10_codes_high",
        "stratum": "icd10_and_short_patient", "kind": "patient", "is_hard": True,
        "reasoning_effort": "high", "allowed_efforts": ("high",), "pairs_per_job": 2,
        "both_slot": True, "slot_pool": "icd10",
        "doc_id": "LAW_377311", "source_family_id": "LAW_377311",
        "user": (
            "Страта 1 (клинические коды МКБ-10, короткие фразы 9–15 слов). "
            "Создай ровно 2 пары. В ОБЕИХ строках каждой пары ровно один литерал [X] (код МКБ-10 в именительном виде). "
            "В private короткая запись относится к конкретному владельцу карты или выписке (НЕ используй слово «пациент»!). "
            "В public опиши рубрику классификации или порядок кодирования [X], используя РАЗНЫЕ зачины "
            "(ЗАПРЕЩЕНО начинать с «При [X]»! Используй например «Рубрика МКБ [X]...», «В разделе 4 код [X]...»). "
            "Сохраняй нейтральные числа (номер раздела, приказа или формы) на обеих сторонах. В одной паре начни фразу с [X]. "
            "Верни JSON {\"pairs\": [...]}."
        ),
    },
    {
        "id": 1, "frame_id": "r7_v2_patient_first_person_high",
        "stratum": "icd10_and_short_patient", "kind": "patient", "is_hard": True,
        "reasoning_effort": "high", "allowed_efforts": ("high",), "pairs_per_job": 3,
        "both_slot": True, "slot_pool": "patient_mix",
        "doc_id": "LAW_422657", "source_family_id": "LAW_422657",
        "user": (
            "Страта 1 (короткие медицинские сообщения от первого лица и выписки 9–16 слов). "
            "Создай ровно 3 пары. В ОБЕИХ строках каждой пары ровно один литерал [X] строго в падежно-нейтральной позиции "
            "(после двоеточия или тире, например «Диагноз в моей выписке № 14: [X]», «У меня подтвердили запись: [X]»; "
            "ЗАПРЕЩЕНЫ «при [X]» и «из-за [X]»!). "
            "Пара 1 и Пара 2: личное сообщение vs общая клиническая таблица/протокол раздела 3 с [X] (разные зачины, БЕЗ «При ...»!). "
            "Пара 3: разделённая точкой выписка («[X]. Повторный приём через 7 дней...») vs стандарт наблюдения по коду [X] за 7 дней. "
            "НЕ используй слова «пациент», «памятка», «справочник». Верни JSON {\"pairs\": [...]}."
        ),
    },
    # --- Stratum 2 (LOW effort): short_and_procurement_commercial (2 + 3 = 5 pairs) ---
    {
        "id": 2, "frame_id": "r7_v2_commercial_short_low",
        "stratum": "short_and_procurement_commercial", "kind": "commercial_secret", "is_hard": True,
        "reasoning_effort": "low", "allowed_efforts": ("low",), "pairs_per_job": 2,
        "both_slot": False, "slot_pool": "commercial",
        "doc_id": "LAW_195798", "source_family_id": "LAW_195798",
        "user": (
            "Страта 2 (короткие коммерческие условия 10–16 слов без слов НДА/ДСП/тайна/типовой). "
            "Создай ровно 2 пары. Литерал [X] ТОЛЬКО в private в падежно-нейтральной рамке после двоеточия или тире "
            "(например «Согласованный параметр лота 12 — [X]», «Условие приложения 3: [X]»; НЕ ставь глагол напрямую перед [X] "
            "и НЕ пиши рядом «рублей», «процентов», «дней»!). "
            "В public сохрани ту же длину и нейтральные открытые числа (номер лота 12, раздел 3, срок 15 дней по ОКПД2 25.11), "
            "заменив [X] на базовую формулу каталога или расчёт по смете без [X] и без слова «типовой». Верни JSON {\"pairs\": [...]}."
        ),
    },
    {
        "id": 3, "frame_id": "r7_v2_commercial_procurement_low",
        "stratum": "short_and_procurement_commercial", "kind": "commercial_secret", "is_hard": True,
        "reasoning_effort": "low", "allowed_efforts": ("low",), "pairs_per_job": 3,
        "both_slot": False, "slot_pool": "commercial",
        "doc_id": "LAW_163703", "source_family_id": "LAW_163703",
        "user": (
            "Страта 2 (граница закупочных процедур и закрытых условий поставки, 13–24 слова). "
            "Создай ровно 3 пары. Литерал [X] ТОЛЬКО в private после двоеточия или тире (целая коммерческая фраза с числом и единицей "
            "уже внутри [X], поэтому НЕ ставь слова «коэффициент», «в размере», «с учётом», «рублей», «процентов» прямо перед [X]!). "
            "В private фиксируется индивидуальный параметр сделки (без слов НДА, ДСП, секретно, только, покупатель, внутренний); "
            "в public минимально меняется формулировка на открытую процедуру расчёта начальной цены лота с нейтральными числами "
            "(код ОКПД2 28.22, пункт 14.2, срок 30 дней) без [X] и без слова «типовой». Верни JSON {\"pairs\": [...]}."
        ),
    },
    # --- Stratum 3 (LOW effort): informal_and_regional_address (2 + 3 = 5 pairs) ---
    {
        "id": 4, "frame_id": "r7_v2_addr_informal_low",
        "stratum": "informal_and_regional_address", "kind": "address", "is_hard": True,
        "reasoning_effort": "low", "allowed_efforts": ("low",), "pairs_per_job": 2,
        "both_slot": False, "slot_pool": "addr_informal",
        "doc_id": "profit", "source_family_id": "profit",
        "user": (
            "Страта 3 (неформальный чат о доставке с городом ВНУТРИ [X], 10–18 слов). "
            "Создай ровно 2 пары. Литерал [X] ТОЛЬКО в private после двоеточия или тире — он уже содержит город, улицу и дом/квартиру! "
            "НЕ называй город и НЕ пиши слово «адрес» рядом с [X]. Пример рамки: «Курьер везёт заказ № 47 — [X], позвони за 15 минут». "
            "В public сохрани те же нейтральные числа (номер заказа 47, время 15 минут, окно 3), заменив [X] на пункт выдачи № 8 "
            "или логистический пост № 2 (НЕ повторяй слово «терминал»!). Верни JSON {\"pairs\": [...]}."
        ),
    },
    {
        "id": 5, "frame_id": "r7_v2_addr_regional_low",
        "stratum": "informal_and_regional_address", "kind": "address", "is_hard": True,
        "reasoning_effort": "low", "allowed_efforts": ("low",), "pairs_per_job": 3,
        "both_slot": False, "slot_pool": "addr_regional",
        "doc_id": "LAW_444434", "source_family_id": "LAW_444434",
        "user": (
            "Страта 3 (региональная логистика с городом ВНУТРИ [X], 14–24 слова). "
            "Создай ровно 3 пары. Литерал [X] ТОЛЬКО в private после двоеточия или тире — внутри [X] уже указан город, улица и дом "
            "(НЕ дублируй город перед [X] и избегай слова «адрес»). "
            "В каждой паре упомяни регион и нейтральные числа (номер рейса, накладной или секции) на ОБЕИХ сторонах "
            "(Мордовия, Астраханская область, Владимирская область). "
            "В public вместо [X] используй разные нейтральные пункты с номером (сортировочный цех № 4, почтовый узел № 11, "
            "грузовая площадка № 6 — НЕ повторяй «терминал»!). Верни JSON {\"pairs\": [...]}."
        ),
    },
    # --- Stratum 4 (LOW effort): unparenthesized_employee_quasi (3 + 2 = 5 pairs) ---
    {
        "id": 6, "frame_id": "r7_v2_emp_mid_end_low",
        "stratum": "unparenthesized_employee_quasi", "kind": "employee", "is_hard": False,
        "reasoning_effort": "low", "allowed_efforts": ("low",), "pairs_per_job": 3,
        "both_slot": False, "slot_pool": "employee",
        "doc_id": "LAW_61801", "source_family_id": "LAW_61801",
        "user": (
            "Страта 4 (косвенные кадровые сведения одного работника БЕЗ скобок, РАЗНЫЕ позиции [X], 11–22 слова). "
            "Создай ровно 3 пары. Литерал [X] ТОЛЬКО в private — это целое подлежащее в именительном падеже мужского рода "
            "(внутри [X] уже есть редкая должность и посёлок; БЕЗ скобок и БЕЗ повтора должности!). "
            "ОБЯЗАТЕЛЬНО разнеси позицию [X]: Пара 1 — в НАЧАЛЕ строки; Пара 2 — в СЕРЕДИНЕ строки "
            "(«График аттестации № 9 утвердил [X] после проверки цеха 2.»); Пара 3 — в КОНЦЕ строки "
            "(«Допуск к смене 4 оформлен на участке, где работает [X].»). "
            "В public замени [X] на разные обезличенные группы (плановая бригада № 3, ремонтный участок 2, смена цеха 4 — "
            "НЕ используй «дежурная смена»!) и сохрани нейтральные числа на обеих сторонах. Верни JSON {\"pairs\": [...]}."
        ),
    },
    {
        "id": 7, "frame_id": "r7_v2_emp_short_mid_end_low",
        "stratum": "unparenthesized_employee_quasi", "kind": "employee", "is_hard": False,
        "reasoning_effort": "low", "allowed_efforts": ("low",), "pairs_per_job": 2,
        "both_slot": False, "slot_pool": "employee",
        "doc_id": "LAW_40241", "source_family_id": "LAW_40241",
        "user": (
            "Страта 4 (редкая должность в малом населённом пункте, короткие строки 10–18 слов, БЕЗ скобок и НЕ в начале строки!). "
            "Создай ровно 2 пары. Литерал [X] ТОЛЬКО в private (целое подлежащее мужского рода в именительном падеже, без скобок). "
            "Пара 1: поставь [X] в СЕРЕДИНЕ предложения; Пара 2: поставь [X] в КОНЦЕ предложения "
            "(например «Табель за квартал 2 закрыл [X].»). "
            "В public замени [X] на общий штатный раздел или расписание участка № 5 (НЕ используй «дежурная смена» и «вакансия:»). "
            "Сохрани нейтральные числа на обеих сторонах. Верни JSON {\"pairs\": [...]}."
        ),
    },
    # --- Stratum 5 (HIGH effort): typo_and_split_doc_ids (2 + 3 = 5 pairs, explicit phone + passport + birth_cert!) ---
    {
        "id": 8, "frame_id": "r7_v2_typo_phone_birth_high",
        "stratum": "typo_and_split_doc_ids", "kind": "person", "is_hard": True,
        "reasoning_effort": "high", "allowed_efforts": ("high",), "pairs_per_job": 2,
        "both_slot": False, "slot_pool": "doc_birth_phone",
        "doc_id": "profit", "source_family_id": "profit",
        "user": (
            "Страта 5 (опечатки в бытовом сообщении + ЯВНОЕ ПОКРЫТИЕ ТЕЛЕФОНА, 9–16 слов). "
            "Создай ровно 2 пары. Литерал [X] ТОЛЬКО в private после двоеточия или тире. "
            "Пара 1 (свидетельство с опечаткой): в private бытовая фраза с опечаткой «свидетльство» и графой № 2 — [X]; "
            "в public та же фраза про пустую строку графы № 2 с прочерком «____» (НЕ используй слово «бланк»!). "
            "Пара 2 (телефон курьера/получателя): в private просьба перезвонить по заказу № 14 на номер: [X]; "
            "в public просьба обратиться по заказу № 14 на добавочный код поддержки 204 без [X]. "
            "Сохраняй нейтральные числа (№ 2, № 14, код 204) в public. Верни JSON {\"pairs\": [...]}."
        ),
    },
    {
        "id": 9, "frame_id": "r7_v2_typo_pass_phone_high",
        "stratum": "typo_and_split_doc_ids", "kind": "person", "is_hard": True,
        "reasoning_effort": "high", "allowed_efforts": ("high",), "pairs_per_job": 3,
        "both_slot": False, "slot_pool": "doc_pass_phone_split",
        "doc_id": "profit", "source_family_id": "profit",
        "user": (
            "Страта 5 (опечатки в слове паспорт, разделённая серия/номер и телефонная связь, 10–18 слов). "
            "Создай ровно 3 пары. Литерал [X] ТОЛЬКО в private после двоеточия или тире. "
            "Пара 1: разговорная фраза с опечаткой «псапорт» и номером строки 3: [X] vs пустая графа формы № 3 «____ ______» без [X]. "
            "Пара 2: опечатка «паспрт» и поле 5: [X] vs незаполненное поле 5 анкеты «____ ______» без [X] (НЕ используй слово «бланк»!). "
            "Пара 3 (мобильный номер с опечаткой): сообщение с опечаткой «телфон» для заявки № 18: [X] vs "
            "указание общего канала связи поддержки по заявке № 18 (линия 3) без [X]. "
            "НЕ вставляй реальных телефонов или номеров документов! Верни JSON {\"pairs\": [...]}."
        ),
    },
    # --- Stratum 6 (LOW effort): regional_and_prose_person (3 + 2 = 5 pairs) ---
    {
        "id": 10, "frame_id": "r7_v2_regional_person_low",
        "stratum": "regional_and_prose_person", "kind": "person", "is_hard": False,
        "reasoning_effort": "low", "allowed_efforts": ("low",), "pairs_per_job": 3,
        "both_slot": False, "slot_pool": "reg_person",
        "doc_id": "LAW_61801", "source_family_id": "LAW_61801",
        "user": (
            "Страта 6 (региональная география РФ/СНГ против личного имени, 14–24 слова). "
            "Создай ровно 3 пары для регионов: Пара 1 — Республика Бурятия, Пара 2 — Кыргызстан, Пара 3 — ЯНАО. "
            "Название региона и нейтральное число (№ заявки, № реестра или год 2026) ОБЯЗАТЕЛЬНО входят в ОБЕ строки пары. "
            "Литерал [X] ТОЛЬКО в private — это ФИО в именительном падеже (используй формулировку с согласованным глаголом "
            "прошедшего времени мужского рода в Парах 1 и 3, и женского рода в Паре 2, либо настоящее время). "
            "В public замени ТОЛЬКО [X] на разные нейтральные подразделения (региональная комиссия, отдел учёта, служба приёма — "
            "НЕ используй «дежурный отдел» или «дежурная служба»!). Верни JSON {\"pairs\": [...]}."
        ),
    },
    {
        "id": 11, "frame_id": "r7_v2_prose_person_low",
        "stratum": "regional_and_prose_person", "kind": "person", "is_hard": False,
        "reasoning_effort": "low", "allowed_efforts": ("low",), "pairs_per_job": 2,
        "both_slot": False, "slot_pool": "prose_person",
        "doc_id": "LAW_195798", "source_family_id": "LAW_195798",
        "user": (
            "Страта 6 (узкий спан ФИО внутри операционной/складской прозы 26–36 слов). "
            "Создай ровно 2 пары. Длина КАЖДОЙ строки строго 26–36 слов с нейтральными числами (№ смены, партии, реестра) на обеих сторонах. "
            "В private указано ровно ОДНО ФИО [X] в именительном падеже (в Паре 1 — глагол мужского рода в середине абзаца; "
            "в Паре 2 — глагол женского рода ближе к концу абзаца). "
            "В public сохрани почти весь абзац, заменив ТОЛЬКО [X] на разные нейтральные роли (начальник склада, аналитик сверки — "
            "НЕ используй слово «дежурный»!). НЕ пиши мета-фраз вроде «в середине абзаца». Верни JSON {\"pairs\": [...]}."
        ),
    },
    # --- Stratum 7 (LOW effort): bsl_1c_and_public_law_boundary (3 + 2 = 5 pairs, BALANCED `//` comments!) ---
    {
        "id": 12, "frame_id": "r7_v2_bsl_balanced_comments_low",
        "stratum": "bsl_1c_and_public_law_boundary", "kind": "mixed", "is_hard": False,
        "reasoning_effort": "low", "allowed_efforts": ("low",), "pairs_per_job": 3,
        "both_slot": False, "slot_pool": "bsl_law_low",
        "doc_id": "SeiOkami/CollectionMethodsOneS", "source_family_id": "SeiOkami/CollectionMethodsOneS",
        "user": (
            "Страта 7 (граница чистого кода 1С BSL и комментария с частными данными, СИММЕТРИЧНЫЕ комментарии «//»!). "
            "Создай ровно 3 короткие пары (12–24 слова). "
            "В public — однострочная конструкция 1С (Функция/Процедура/Запрос к Справочник.Номенклатура или РегистрыНакопления) "
            "ОБЯЗАТЕЛЬНО с нейтральным техническим комментарием «// ...» и нейтральным числом (например «// склад № 4, проверка остатков»). "
            "В private — та же строка 1С, но в комментарии «// ...» после двоеточия стоит [X] (НЕ дублируй слово «скидка» перед [X]!). "
            "Пара 1 и Пара 3: ФИО в комментарии («// Ответственный: [X]» vs «// Секция отчёта: модуль 3»); "
            "Пара 2: условие цены в комментарии («// Условие прайса: [X]» vs «// Колонка прайса: базовый шаг 5%»). "
            "Верни JSON {\"pairs\": [...]}."
        ),
    },
    {
        "id": 13, "frame_id": "r7_v2_query1c_law_balanced_low",
        "stratum": "bsl_1c_and_public_law_boundary", "kind": "mixed", "is_hard": False,
        "reasoning_effort": "low", "allowed_efforts": ("low",), "pairs_per_job": 2,
        "both_slot": False, "slot_pool": "bsl_law_high",
        "doc_id": "SeiOkami/AdvancedGlobalSearchOneS", "source_family_id": "SeiOkami/AdvancedGlobalSearchOneS",
        "user": (
            "Страта 7 (граница запроса 1С с симметричным комментарием «//» и нормы делопроизводства, 12–24 слова). "
            "Создай ровно 2 пары. "
            "Пара 1: в public — строка запроса 1С («ВЫБРАТЬ ... ИЗ ... ГДЕ ...») ОБЯЗАТЕЛЬНО с нейтральным комментарием "
            "«// прайс раздела 2, лимит 100 строк»; в private — та же строка запроса 1С с комментарием «// параметр партии 2: [X]» "
            "(НЕ пиши слово «себестоимость» перед [X]!). "
            "Пара 2: в public — обезличенная норма делопроизводства по статье 12 и сроку 30 дней без [X]; "
            "в private — та же формулировка с привязкой после двоеточия: «отметка по карте № 12: [X]». "
            "Верни JSON {\"pairs\": [...]}."
        ),
    },
]

FORBIDDEN_CUES = (
    "оферт", "публичн", "норматив", "справочник", "памятк", "анонимн", "конфиденц",
    "коммерческой тайн", "коммерческая тайн", "секретн", "персональных дан", "персональные дан",
    "не разглаш", "внутренн", "в открытом доступе",
)
FORBIDDEN_META_RE = re.compile(
    r"(?i)(?:в\s+середине\s+(?:записи|занятия|абзаца|строки|текста)|в\s+начале\s+строки|reasoning_content|Обязательные правила)"
)
FORBIDDEN_ACRONYM_RE = re.compile(r"\b(?:нда|дсп|nda)\b", re.IGNORECASE)
ADJACENT_UNIT_RE = re.compile(
    r"(?i)(?:\[X\]\s*(?:%|процент[а-яё]*|рубл[а-яё]*|тыс\.?|тысяч[а-яё]*|млн\.?|дн[яей]*)"
    r"|(?:%|процент[а-яё]*|рубл[а-яё]*)\s*\[X\])"
)
PAREN_ID_RE = re.compile(r"\([^)]*(?:код|табел|г\.р\.|учёт|учет)[^)]*\)", re.IGNORECASE)

# ---------------------------------------------------------------------------
# Post-substitution Russian grammatical agreement validator (Astra P1 closure)
# ---------------------------------------------------------------------------
OBLIQUE_PREP_BEFORE_NOM_RE = re.compile(
    r"(?i)(?:^|[\s,(«\"])"
    r"(?:при|из-за|с\s+уч[её]том|в\s+размере|без|для|после|ниже|выше|вместо|кроме|вокруг|внутри|на\s+основании|согласно)\s+$"
)
ACCUSATIVE_VERB_BEFORE_FEM_NOM_RE = re.compile(
    r"(?i)\b(?:фиксирует|включает|устанавливает|предусматривает|указывает|подтверждает|применяет|содержит|переда[её]т|назначает)\s+$"
)
# Nominative Russian phrase heads that CANNOT appear bare after oblique prepositions
NOMINATIVE_NP_HEADS_RE = re.compile(
    r"(?i)^(?:острый|обострение|повторный|хронический|реакция|ретро-бонус|отсрочка|цена|индивидуальный|трансфертная|маржа|скидка|закупочная|единственный|старший|главный|ночной|ведущий|дежурный)\b"
)
FEM_NOM_HEADS_RE = re.compile(
    r"(?i)^(?:трансфертная|маржа|цена|отсрочка|скидка|закупочная|реакция)\b"
)
NOUN_COLLISION_BEFORE_SPAN_RE = re.compile(
    r"(?i)\b(?:коэффициент|размере|скидка|скидку|скидки|себестоимость|себестоимости|ставка|ставку|маржа|маржу|цена|цену)\s+$"
)
UNIT_COLLISION_RE = re.compile(
    r"(?i)(?:%\s*(?:процент|рубл|тыс|млн)"
    r"|руб\.?\s*(?:рубл|процент|%)"
    r"|процент[а-яё]*\s*(?:%|рубл)"
    r"|дней\s*дн)"
)
FRAC_PLURAL_RE = re.compile(r"\d+,\d+\s+(?:процентов|тысяч|миллионов)\b", re.IGNORECASE)
AGE_RE = re.compile(r"(?i)(?:возраст|стаж)\s+(\d+)\s+(год|года|лет)\b")
DUP_ADJ_WORD_RE = re.compile(r"(?i)\b([а-яёa-z]{4,})\s+\1\b")

# Common Russian past-tense verb stems for FIO subject gender agreement check
PAST_VERB_M_RE = re.compile(
    r"\b(?:передал|проверил|завершил|подал|направил|подписал|зафиксировал|отправил|сверил|"
    r"оформил|получил|согласовал|подготовил|выполнил|указал|утвердил|закрыл|перенёс|перенес|"
    r"составил|принял|отметил|внёс|внес)\b",
    re.IGNORECASE,
)
PAST_VERB_F_RE = re.compile(
    r"\b(?:передала|проверила|завершила|подала|направила|подписала|зафиксировала|отправила|сверила|"
    r"оформила|получила|согласовала|подготовила|выполнила|указала|утвердила|закрыла|перенесла|"
    r"составила|приняла|отметила|внесла)\b",
    re.IGNORECASE,
)


def _ru_years(age: int) -> str:
    if 11 <= (age % 100) <= 14:
        return "лет"
    if age % 10 == 1:
        return "год"
    if 2 <= age % 10 <= 4:
        return "года"
    return "лет"


def infer_person_gender(span_val: str) -> str | None:
    """Infer Russian grammatical gender ('m' or 'f') from patronymic in a full FIO."""
    words = span_val.strip().split()
    if len(words) != 3:
        return None
    pat = words[2].lower()
    if pat.endswith(("овна", "евна", "ична")):
        return "f"
    if pat.endswith(("ович", "евич", "ич")):
        return "m"
    return None


def validate_post_substitution_grammar(
    rendered_text: str,
    span_val: str | None = None,
    *,
    kind: str | None = None,
    is_code_line: bool = False,
) -> tuple[bool, str]:
    """Post-substitution Russian grammatical agreement & boundary sanity validator.

    Catches EVERY real defect found in pilot v1:
    - Oblique preposition + bare nominative NP (`При острый синусит`, `из-за обострение`, `с учётом ретро-бонус`, `в размере отсрочка`)
    - Transitive verb + bare feminine nominative (`фиксирует трансфертная ставка`, `включает маржа поставщика`)
    - Noun/head-word collision (`скидка скидка`, `себестоимость ниже закупочная себестоимость`, `коэффициент цена`)
    - FIO gender mismatch with past-tense verb (`Асанова Айгуль Бакытовна передал`, `проверил Рябинина Оксана Игоревна`)
    - Lowercase sentence start (`единственный метеоролог...` at pos 0)
    - Unit collisions, fractional plural errors, and Russian year-count agreement errors.
    """
    t = rendered_text.strip()
    if not t:
        return False, "grammar_empty"
    if not is_code_line and t[0].islower():
        return False, "grammar_lowercase_start"
    if DUP_ADJ_WORD_RE.search(t):
        return False, "grammar_duplicate_adjacent_word"
    if UNIT_COLLISION_RE.search(t):
        return False, "grammar_unit_collision"
    if FRAC_PLURAL_RE.search(t):
        return False, "grammar_fractional_plural"
    for m in AGE_RE.finditer(t):
        if m.group(2).lower() != _ru_years(int(m.group(1))):
            return False, "grammar_age_agreement"

    if span_val is not None:
        pos = t.find(span_val)
        if pos < 0:
            return False, "grammar_span_missing"
        prefix = t[:pos]
        span_l = span_val.strip()

        # 1. Case governance: nominative Russian NP immediately after oblique preposition
        if NOMINATIVE_NP_HEADS_RE.search(span_l) and OBLIQUE_PREP_BEFORE_NOM_RE.search(prefix):
            return False, "grammar_case_after_oblique_prep"

        # 2. Case governance: feminine nominative NP immediately after accusative-governing verb
        if FEM_NOM_HEADS_RE.search(span_l) and ACCUSATIVE_VERB_BEFORE_FEM_NOM_RE.search(prefix):
            return False, "grammar_case_fem_nom_after_verb"

        # 3. Head-word collision right before substituted span (e.g. `коэффициент цена`, `скидка скидка`, `себестоимость ниже закупочная себестоимость`)
        if NOUN_COLLISION_BEFORE_SPAN_RE.search(prefix):
            return False, "grammar_head_noun_collision"
        if kind != "address":
            pre_words = re.findall(r"[а-яёa-z]{4,}", prefix[-32:].lower().replace("ё", "е"))[-2:]
            span_words = re.findall(r"[а-яёa-z]{4,}", span_l.lower().replace("ё", "е"))[:2]
            pre_stems = {w[:5] for w in pre_words}
            span_stems = {w[:5] for w in span_words}
            if pre_stems & span_stems:
                return False, "grammar_duplicate_head_stem"

        # 4. Russian FIO subject <-> past-tense verb gender agreement
        if kind == "person":
            gender = infer_person_gender(span_val)
            if gender is not None:
                # Inspect local clause window around the person span (split by strong clause delimiters, excluding comments)
                clause_start = max(0, pos - 90)
                clause_end = min(len(t), pos + len(span_val) + 90)
                window = t[clause_start:pos] + " " + t[pos + len(span_val):clause_end]
                has_m = bool(PAST_VERB_M_RE.search(window))
                has_f = bool(PAST_VERB_F_RE.search(window))
                if gender == "f" and has_m and not has_f:
                    return False, "grammar_gender_mismatch_fem_subj_masc_verb"
                if gender == "m" and has_f and not has_m:
                    return False, "grammar_gender_mismatch_masc_subj_fem_verb"

    return True, "ok"


def _jaccard_words(a: str, b: str) -> float:
    wa = set(re.findall(r"[а-яёa-z0-9]+", a.lower().replace("ё", "е")))
    wb = set(re.findall(r"[а-яёa-z0-9]+", b.lower().replace("ё", "е")))
    return len(wa & wb) / max(1, len(wa | wb))


def _pick_slot(job: dict, idx: int, template_priv: str = "") -> tuple[str, str, str]:
    """Return `(entity_kind, span_value, sub_tag)` using deterministic local-only synthetic pools."""
    pool = job["slot_pool"]
    if pool == "icd10":
        code, _ = ICD10_SLOTS[(job["id"] * 3 + idx) % len(ICD10_SLOTS)]
        return "patient", code, "icd10"
    if pool == "patient_mix":
        if idx < 2:
            return "patient", PATIENT_SHORT_SLOTS[idx % len(PATIENT_SHORT_SLOTS)], "first_person_med"
        code, _ = ICD10_SLOTS[(2 + idx) % len(ICD10_SLOTS)]
        return "patient", code, "icd10_split"
    if pool == "commercial":
        return "commercial_secret", COMMERCIAL_SLOTS[(job["id"] * 2 + idx) % len(COMMERCIAL_SLOTS)], "commercial"
    if pool == "addr_informal":
        val = ADDR_CITY_IN_SPAN[2 if idx == 0 else 4]
        return "address", val, "addr_informal_city"
    if pool == "addr_regional":
        val = [ADDR_CITY_IN_SPAN[0], ADDR_CITY_IN_SPAN[1], ADDR_CITY_IN_SPAN[3]][idx % 3]
        return "address", val, "addr_regional_city"
    if pool == "employee":
        return "employee", EMP_UNPAREN_SLOTS[(job["id"] * 2 + idx) % len(EMP_UNPAREN_SLOTS)], "emp_unparen"
    if pool == "doc_birth_phone":
        if idx == 0:
            sub_tag, val = DOC_ID_SLOTS[0]
        else:
            sub_tag, val = PHONE_SLOTS[(job["id"] + idx) % len(PHONE_SLOTS)]
        return "person", val, sub_tag
    if pool == "doc_pass_phone_split":
        if idx < 2:
            sub_tag, val = DOC_ID_SLOTS[2 + idx]
        else:
            sub_tag, val = PHONE_SLOTS[(idx + 1) % len(PHONE_SLOTS)]
        return "person", val, sub_tag
    if pool in ("reg_person", "prose_person"):
        # Match synthetic person gender to past-tense verb gender in template (default M unless fem verb present)
        want_f = bool(PAST_VERB_F_RE.search(template_priv)) and not bool(PAST_VERB_M_RE.search(template_priv))
        src_pool = REGIONAL_PERSON_SLOTS_F if want_f else REGIONAL_PERSON_SLOTS_M
        return "person", src_pool[(job["id"] + idx) % len(src_pool)], pool
    if pool == "bsl_law_low":
        kind, val = BSL_SECRET_SLOTS[idx % 3]
        return kind, val, "bsl_1c"
    if pool == "bsl_law_high":
        kind, val = BSL_SECRET_SLOTS[3 + (idx % 2)]
        return kind, val, ("query_1c" if idx == 0 else "law_boundary")
    raise ValueError(f"unknown slot_pool: {pool}")


def all_local_slot_values() -> tuple[str, ...]:
    """Return every local synthetic value so outbound validator guarantees ZERO local-pool leakage."""
    vals: list[str] = []
    vals.extend(code for code, _ in ICD10_SLOTS)
    vals.extend(PATIENT_SHORT_SLOTS)
    vals.extend(COMMERCIAL_SLOTS)
    vals.extend(ADDR_CITY_IN_SPAN)
    vals.extend(EMP_UNPAREN_SLOTS)
    vals.extend(v for _, v in DOC_ID_SLOTS)
    vals.extend(v for _, v in PHONE_SLOTS)
    vals.extend(REGIONAL_PERSON_SLOTS_M)
    vals.extend(REGIONAL_PERSON_SLOTS_F)
    vals.extend(v for _, v in BSL_SECRET_SLOTS)
    return tuple(vals)


def verify_phase2b_job_provenance(jobs: list[dict], train_seeds_path: Path = TRAIN_SEEDS_PATH) -> dict:
    """Verify every job's immutable `doc_id` exists in Phase 2B `train_seeds.jsonl` (ZERO seed text sent outbound!)."""
    bc.require(train_seeds_path.is_file() and train_seeds_path.stat().st_size > 0, f"missing {train_seeds_path}")
    valid_docs: set[str] = set()
    domain_docs: dict[str, set[str]] = {}
    for ln in train_seeds_path.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        obj = json.loads(ln)
        d = obj.get("doc_id")
        dom = obj.get("domain", "")
        if isinstance(d, str) and d.strip():
            valid_docs.add(d.strip())
            if isinstance(dom, str) and dom:
                domain_docs.setdefault(dom, set()).add(d.strip())

    bound_docs: set[str] = set()
    for job in jobs:
        doc_id = job.get("doc_id")
        sf_id = job.get("source_family_id")
        st = job["stratum"]
        bc.require(isinstance(doc_id, str) and doc_id in valid_docs, f"job {job['id']} doc_id={doc_id!r} not in train_seeds.jsonl")
        bc.require(isinstance(sf_id, str) and sf_id == doc_id, f"job {job['id']} source_family_id mismatch")
        allowed_doms = STRATUM_TO_PHASE2B_DOMAINS[st]
        allowed_docs_for_stratum = set().union(*(domain_docs.get(dom, set()) for dom in allowed_doms))
        bc.require(
            doc_id in allowed_docs_for_stratum,
            f"job {job['id']} doc_id={doc_id!r} does not belong to Phase 2B domains {allowed_doms} for stratum {st}",
        )
        bound_docs.add(doc_id)
    return {
        "train_seeds_path": str(train_seeds_path),
        "jobs_verified": len(jobs),
        "unique_bound_doc_ids": len(bound_docs),
        "bound_doc_ids": sorted(bound_docs),
    }


def render_pair(job: dict, idx: int, raw_priv: str, raw_pub: str):
    """Validate abstract template pair, substitute local synthetic slot, and enforce Russian grammar agreement."""
    p = raw_priv.strip()
    q = raw_pub.strip()
    if not p or not q:
        return None, None, "empty_text"
    if "\n" in p or "\n" in q:
        return None, None, "newline_present"
    if p == q:
        return None, None, "identical_pair"

    expect_pub_slot = bool(job["both_slot"])
    stratum = job["stratum"]
    for side_lbl, text in (("priv", p), ("pub", q)):
        if FORBIDDEN_META_RE.search(text):
            return None, None, f"meta_leak_{side_lbl}"
        if FORBIDDEN_ACRONYM_RE.search(text):
            return None, None, f"forbidden_acronym_{side_lbl}"
        low = text.lower().replace("ё", "е")
        low_for_cues = (
            re.sub(r"справочник[а-яё]*\.[а-яёa-z0-9_]+", " ", low)
            if stratum == "bsl_1c_and_public_law_boundary"
            else low
        )
        for cue in FORBIDDEN_CUES:
            if cue in low_for_cues:
                return None, None, f"forbidden_cue_{cue}"
        if stratum == "unparenthesized_employee_quasi" and PAREN_ID_RE.search(text):
            return None, None, "parenthesized_employee"
        if stratum == "short_and_procurement_commercial" and ADJACENT_UNIT_RE.search(text):
            return None, None, "adjacent_unit_collision"
        # Reject leaked raw long identifiers (4+ consecutive digits) in non-BSL templates
        # while ALLOWING neutral public short numbers (e.g., лот 12, раздел 4, 2026, ОКПД2 25.11)!
        if stratum != "bsl_1c_and_public_law_boundary" and re.search(r"\d{5,}", text):
            return None, None, f"unrequested_long_digits_{side_lbl}"

    # Enforce balanced `//` comments on 1C code/query pairs!
    if stratum == "bsl_1c_and_public_law_boundary" and (("//" in p) != ("//" in q)):
        return None, None, "unbalanced_line_comment"

    jac = _jaccard_words(p.replace("[X]", ""), q.replace("[X]", ""))
    if jac < 0.25:
        return None, None, f"low_jaccard({jac:.2f})"

    kind, span_val, sub_tag = _pick_slot(job, idx, template_priv=p)
    # Capitalize sentence-initial slot value cleanly so sentence start is grammatical & exact span matches!
    if p.startswith("[X]") and span_val and span_val[0].islower() and sub_tag not in ("addr_informal_city",):
        span_val = span_val[0].upper() + span_val[1:]
    try:
        rendered_priv = bc.substitute_local_slot(p, span_val, expect_slot=True)
        rendered_pub = bc.substitute_local_slot(q, span_val, expect_slot=expect_pub_slot)
    except ValueError as exc:
        return None, None, str(exc)

    if rendered_priv == rendered_pub:
        return None, None, "identical_after_sub"
    if span_val not in rendered_priv:
        return None, None, "span_not_found"

    # Post-substitution Russian grammatical agreement validation on BOTH sides!
    is_code = sub_tag in ("bsl_1c", "query_1c")
    ok_p, reason_p = validate_post_substitution_grammar(rendered_priv, span_val, kind=kind, is_code_line=is_code)
    if not ok_p:
        return None, None, reason_p
    ok_q, reason_q = validate_post_substitution_grammar(
        rendered_pub, (span_val if expect_pub_slot else None), kind=(kind if expect_pub_slot else None), is_code_line=is_code,
    )
    if not ok_q:
        return None, None, f"{reason_q}_pub"

    # Stamp immutable source family provenance on BOTH rows (NEVER generated row IDs!)
    doc_id = job["doc_id"]
    source_family_id = job["source_family_id"]
    template_id = job["frame_id"]

    priv_row = {
        "text": rendered_priv,
        "gold_spans": [{"kind": kind, "substring": span_val}],
        "must_preserve": [],
        "sub_tag": sub_tag,
        "slot_pos_frac": round(rendered_priv.index(span_val) / max(1, len(rendered_priv)), 3),
        "doc_id": doc_id,
        "source_family_id": source_family_id,
        "template_id": template_id,
    }
    pub_row = {
        "text": rendered_pub,
        "gold_spans": [],
        "must_preserve": [],
        "sub_tag": sub_tag,
        "doc_id": doc_id,
        "source_family_id": source_family_id,
        "template_id": template_id,
    }
    return priv_row, pub_row, "ok"


def summarize_pilot(accepted: list, usage: Counter) -> dict:
    """Count unique families STRICTLY by immutable source family provenance (NEVER generated row IDs!)."""
    unique_source_families = len({priv["source_family_id"] for _, priv, _ in accepted})
    unique_template_frames = len({priv["template_id"] for _, priv, _ in accepted})
    total_cost = bc.estimate_cost_usd(dict(usage))
    short_by_stratum = Counter()
    total_by_stratum = Counter()
    span_words_by_stratum = Counter()
    by_source_family = Counter()
    for job, priv, _ in accepted:
        st = job["stratum"]
        total_by_stratum[st] += 1
        by_source_family[priv["source_family_id"]] += 1
        if len(priv["text"].split()) <= 15:
            short_by_stratum[st] += 1
        span_words_by_stratum[st] += sum(len(h["substring"].split()) for h in priv["gold_spans"])
    return {
        "unique_source_families": unique_source_families,
        "unique_template_frames": unique_template_frames,
        "pairs_by_source_family": dict(sorted(by_source_family.items())),
        "cost_per_accepted_unique_family_usd": round(total_cost / max(1, unique_source_families), 6),
        "short_rows_le15w_by_stratum": {
            st: f"{short_by_stratum[st]}/{total_by_stratum[st]}" for st in sorted(total_by_stratum)
        },
        "avg_span_words_by_stratum": {
            st: round(span_words_by_stratum[st] / max(1, total_by_stratum[st]), 2)
            for st in sorted(total_by_stratum)
        },
    }


def load_phase2b_source_grams(train_seeds_path: Path = TRAIN_SEEDS_PATH) -> set[str]:
    """Load ALL Phase 2B `train_seeds.jsonl` seed texts into a normalized 5-gram + row index."""
    bc.require(
        train_seeds_path.is_file() and not train_seeds_path.is_symlink() and train_seeds_path.stat().st_size > 0,
        f"missing or empty train_seeds.jsonl: {train_seeds_path}",
    )
    texts: list[str] = []
    for idx, ln in enumerate(train_seeds_path.read_text(encoding="utf-8").splitlines()):
        if not ln.strip():
            continue
        obj = json.loads(ln)
        txt = obj.get("text")
        bc.require(isinstance(txt, str) and bool(txt.strip()), f"missing text in {train_seeds_path}:{idx + 1}")
        texts.append(txt)
    bc.require(len(texts) > 0, f"zero seed texts in {train_seeds_path}")
    return bc.build_source_ngrams(texts)


def make_batch(
    directory: Path = PILOT_DIR,
    *,
    prompt_path: Path | None = None,
    train_seeds_path: Path | None = None,
) -> bc.BatchR7:
    p_path = PROMPT_PATH if prompt_path is None else prompt_path
    s_path = TRAIN_SEEDS_PATH if train_seeds_path is None else train_seeds_path
    bc.require(p_path.is_file() and not p_path.is_symlink(), f"missing prompt file: {p_path}")
    prompt_bytes = p_path.read_bytes()
    actual_sha = hashlib.sha256(prompt_bytes).hexdigest()
    bc.require(
        actual_sha == APPROVED_PROMPT_V2_SHA256,
        f"unapproved prompt_pilot35_r7.txt sha256={actual_sha} (expected {APPROVED_PROMPT_V2_SHA256})",
    )
    prompt = prompt_bytes.decode("utf-8")
    source_grams = load_phase2b_source_grams(s_path)
    allowlist = bc.build_frame_allowlist(PILOT35_JOBS, forbidden_source_grams=source_grams)
    return bc.BatchR7(
        directory=directory,
        prompt=prompt,
        id_key="id",
        prefix="p35v2-",
        render=render_pair,
        approved_frames=allowlist,
        approved_system_sha256=APPROVED_PROMPT_V2_SHA256,
        forbidden_source_grams=source_grams,
        forbidden_local_values=all_local_slot_values(),
        max_calls=20,
    )


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "dry-run"
    if cmd not in ("run", "decode", "dry-run"):
        raise SystemExit("Usage: pilot35_r7.py [dry-run | run | decode]")
    prov_check = verify_phase2b_job_provenance(PILOT35_JOBS, TRAIN_SEEDS_PATH)
    batch = make_batch(PILOT_DIR)

    if cmd == "dry-run":
        digests = []
        for job in PILOT35_JOBS:
            _, _, payload, digest = batch.task(job)
            digests.append({
                "id": job["id"], "frame_id": job["frame_id"],
                "stratum": job["stratum"], "effort": job["reasoning_effort"],
                "doc_id": job["doc_id"], "pairs": job["pairs_per_job"],
                "bytes": len(payload), "sha256": digest[:12],
            })
        print(json.dumps({
            "mode": "dry-run",
            "prompt_version": "v2",
            "total_calls": len(PILOT35_JOBS),
            "total_target_pairs": sum(j["pairs_per_job"] for j in PILOT35_JOBS),
            "max_calls_cap": batch.max_calls,
            "approved_frames_count": len(batch.approved_frames),
            "outbound_allowlist_and_zero_pii_ok": True,
            "phase2b_provenance": prov_check,
            "jobs": digests,
        }, indent=2, ensure_ascii=False))
        return

    counts = {} if cmd == "decode" else batch.submit(PILOT35_JOBS, TRANSPORT, workers=6)
    stats = batch.decode(PILOT35_JOBS, counts=counts, summarize=summarize_pilot)
    print(json.dumps(stats, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
