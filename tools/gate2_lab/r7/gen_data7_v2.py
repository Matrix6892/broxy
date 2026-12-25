#!/usr/bin/env python3
"""Clean `data7_v2` DeepSeek Generation Pipeline (~600 accepted pairs, <= $0.75 hard spend cap).

Closes Astra 6.3 Max §6.3:
- Strictly separate from legacy `.broxy/gate2-round7/pilot35/` (NEVER mixes legacy pilot35!).
- Writes exclusively to `.broxy/gate2-round7-v2/data7_v2/`.
- Reuses Astra-approved hardened `batch_common_r7.py` (strict duplicate-key JSON rejection,
  recursive numeric-ID pre-persistence sanitizer, raw-byte pinned prompt SHA-256,
  `O_CREAT|O_EXCL` `.sent` + `fsync`, `0` raw `reasoning_content` persisted on disk,
  cumulative USD spend cap `<= $0.70` strictly below `$0.75`).
- Effort routing:
  * `reasoning_effort="high"` on the 2 hard strata:
    - `icd10_and_short_patient` (45 jobs x 3 = 135 candidate pairs, target ~120)
    - `typo_and_split_doc_ids` (38 jobs x 3 = 114 candidate pairs, target ~100)
  * `reasoning_effort="low"` on the 5 routine strata:
    - `short_and_procurement_commercial` (38 jobs x 3 = 114 candidate pairs, target ~100)
    - `bsl_1c_query_clean_vs_pii` (38 jobs x 3 = 114 candidate pairs, target ~100)
    - `addr_city_fullspan` (22 jobs x 3 = 66 candidate pairs, target ~60)
    - `unparenthesized_employee_quasi` (22 jobs x 3 = 66 candidate pairs, target ~60)
    - `regional_and_prose_person` (22 jobs x 3 = 66 candidate pairs, target ~60)
- Anchors 100% of pairs to verified zero-PII `.broxy/public-ru-ood-v2/train_seeds.jsonl`
  (629 rows, ALL 11 verified `doc_id`s), stamping verified `doc_id`, `seed_id`,
  `source_family_id`, `template_id`, and `template_version` on BOTH `private` AND `public` sides
  while NEVER transmitting raw source text outbound!

Zero `assert` statements (safe under `python3 -O`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import batch_common_r7 as bc  # noqa: E402
import check_invariants_r7 as inv  # noqa: E402
import pilot35_r7 as p35  # noqa: E402

BROXY_ROOT = Path("/srv/agents/agent-home/.t3-vint/projects/broxy")
R7_DIR = BROXY_ROOT / "tools/gate2_lab/r7"
OUT_DIR = BROXY_ROOT / ".broxy/gate2-round7-v2/data7_v2"
TRAIN_SEEDS_PATH = BROXY_ROOT / ".broxy/public-ru-ood-v2/train_seeds.jsonl"
TRANSPORT = BROXY_ROOT / "tools/gate2_lab/flash4/transport.sh"
PROMPT_PATH = R7_DIR / "prompt_data7_v2.txt"
TOKENIZER_DIR = BROXY_ROOT / ".broxy/gate2-round2/models/RuModernBERT-base"

# Raw-byte pinned SHA-256 of tools/gate2_lab/r7/prompt_data7_v2.txt (rejects any byte/CRLF tamper!).
APPROVED_PROMPT_DATA7_V2_SHA256 = "9c8a23889e3a3cff803b059737a397a35cf60b72078fb103a17d0a9bf8c5f973"
TEMPLATE_VERSION = "prompt_data7_v2_r3"
HARD_SPEND_CAP_USD = 0.70  # Strictly below the $0.75 hard budget cap

# Realistic non-PII format/standard/OKUD/GOST controls replacing blank `____` underscores
# in `typo_and_split_doc_ids` public rows (0 `__`, 0 `№`, 0 parens, diversified stems <= 8% each!).
NON_PII_FORMAT_CONTROLS: tuple[str, ...] = (
    "шифр ОКУД 0504421",
    "код документа 1151006",
    "шаблон ГОСТ 7.0.97",
    "образец 00-00 из приказа",
    "макет учёта 0301001",
    "раздел СНиП 12-01",
    "индекс ТУ 4218-002",
    "рубрика ОКОФ 330.28",
    "реестр ОКУД 0710001",
    "таблица ГОСТ 2.104",
    "номер макета 0504089",
    "строка ОКУД 0401066",
    "схема учёта 1152017",
    "пример поля 00 00",
    "стандарт 0315006",
    "позиция ОКУД 0504503",
    "эталон записи 0710099",
    "артикул формы 1110018",
    "пункт макета 0504833",
    "структура 4+6 знаков",
    "разметка 2+2 знака",
    "карточка ОКУД 0308001",
    "регламент ГОСТ 6.30",
    "описание ОКУД 0401060",
)

UNDERSCORE_BLANK_RE = re.compile(r"_{2,}(?:[\s\-]+_{2,})*")

# Comprehensive Russian clause-level gender cue detection (Astra P1-2)
_NON_VERB_FEM_LA: frozenset[str] = frozenset({
    "материала", "филиала", "квартала", "отдела", "раздела", "журнала", "канала",
    "правила", "начала", "дела", "тела", "села", "предела", "узла", "протокола",
    "сигнала", "персонала", "школа", "числа", "кресла", "масла", "угла", "пола",
    "стола", "зала", "балла", "металла", "интервала", "потенциала", "терминала",
    "оригинала", "номинала", "капитала", "формула", "капсула", "гранула", "тула",
    "кола", "цикла", "модуля", "титула", "файла", "улица", "таблица", "единица",
    "табеля", "прибыла",
})
_NON_VERB_FEM_PART: frozenset[str] = frozenset({
    "смена", "цена", "зона", "сторона", "страна", "дата", "плата", "квота", "смета",
    "карта", "графа", "работа", "палата", "оплата", "почта", "ставка", "отметка",
    "анкета", "газета", "минута", "валюта", "защита", "орбита", "выписка", "длина",
    "ширина", "глубина", "величина", "причина", "машина", "пошлина", "едина",
    "граната", "комната", "частота", "полнота", "чистота", "высота", "широта",
    "система", "программа", "группа", "форма", "норма", "схема", "тема",
    "справочная", "табличная", "расчётная", "плановая", "региональная", "федеральная",
    "головная", "основная", "общая", "единая", "новая", "полная", "точная", "срочная",
    "рабочая", "главная", "средняя", "нижняя", "верхняя", "задняя", "передняя",
    "внешняя", "крайняя", "летняя", "зимняя", "осенняя", "весенняя", "утренняя",
    "вечерняя", "ночная", "дневная", "суточная", "месячная", "годовая", "квартальная",
})
_NON_VERB_MASC_L: frozenset[str] = frozenset({
    "отдел", "раздел", "филиал", "квартал", "материал", "протокол", "табель", "узел",
    "канал", "журнал", "сигнал", "персонал", "предел", "оригинал", "номинал", "капитал",
    "интервал", "потенциал", "терминал", "металл", "балл", "зал", "пол", "стол", "угол",
    "файл", "цикл", "титул", "модуль", "контроль", "профиль", "пароль", "стиль", "роль",
    "день", "уровень", "перечень", "корень", "камень", "номер", "реестр", "сектор",
    "центр", "курьер", "мастер", "дилер", "тендер", "договор", "инженер", "диспетчер",
    "осмотр", "заказ", "график", "отчёт", "учёт", "счёт", "ответ", "пакет", "билет",
    "лимит", "аудит", "ремонт", "период", "стандарт", "паспорт", "документ", "пункт",
    "акт", "лот", "код", "год", "срок", "блок", "шаг", "вес", "курс", "текст", "пост",
    "лист", "тест", "цех", "склад", "вход", "двор", "бокс", "шлюз", "рейс", "хаб",
    "маркер", "прибор", "сервер", "пример", "ордер", "шифр", "павел", "кирилл",
    "михаил", "даниил", "рафаил", "гавриил", "самуил", "урал", "байкал", "ямал",
})

_FEM_PRON_NOUN_RE = re.compile(
    r"\b(?:она|её|ее|ей|сама|самой|саму|сотрудница|пациентка|клиентка|заявительница|"
    r"руководительница|специалистка|начальница|работница|исполнительница)\b",
    re.IGNORECASE,
)
_MASC_PRON_NOUN_RE = re.compile(
    r"\b(?:он|его|ему|сам|самого|самому|сотрудник|пациент|клиент|заявитель|"
    r"руководитель|специалист|начальник|работник|исполнитель)\b",
    re.IGNORECASE,
)
_FEM_VERB_RE = re.compile(
    r"\b[а-яё]{3,}(?:ала|ила|ела|ула|ыла|яла|ола|лась|шла|несла|везла|вела|могла|легла)\b",
    re.IGNORECASE,
)
_FEM_SHORT_PART_RE = re.compile(
    r"\b[а-яё]{4,}(?:ена|ана|яна|ата|ита|ута)\b",
    re.IGNORECASE,
)
_MASC_VERB_RE = re.compile(
    r"\b[а-яё]{3,}(?:ал|ил|ел|ул|ыл|ял|ол|ёс|ес|ёр|ер|лся|шёл|шел|нёс|нес|вёз|вез|вёл|вел|мог|лёг|лег)\b",
    re.IGNORECASE,
)

# Medical/role semantic sanity detector (Astra P1-2 & R3 P1-1):
# Rejects ICD-10 codes and clinical condition strings placed in human-identity roles OR
# acting as human patients (passive clinical participles: осмотрен, обследован, ...) OR
# performing human/record-agent actions (внёс, подписал, фиксирует, подтверждает, ...).
_ICD_HUMAN_BEFORE_RE = re.compile(
    r"(?i)\b(?:врач|доктор|фельдшер|медсестр[а-яё]*|владелец|держатель|застрахованн[а-яё]*|"
    r"гражданин|заявитель|сотрудник|посетитель|обследуем[а-яё]*|реб[её]нок|пациент|клиент|фио|"
    r"участник)"
    r"(?:\s+(?:полиса|карты|лиц[оауе]?|участка|кабинета|отделения|осмотра|обхода|бригады))?"
    r"\s*(?:[:—\-]\s*|\s+)\[X\]"
)
_ICD_HUMAN_AFTER_RE = re.compile(
    r"(?i)\[X\]\s*(?:[:—\-]\s*|\s+)(?:врач|доктор|владелец|держатель|застрахованн[а-яё]*|"
    r"гражданин|заявитель|сотрудник|посетитель|обследуем[а-яё]*|реб[её]нок|пациент|клиент|участник)\b"
)
_ICD_PASSIVE_HUMAN_AFTER_RE = re.compile(
    r"(?i)\[X\](?:\s+(?:в|на|по|из|к)\s+[а-яёa-z0-9№.\-]+(?:\s+[а-яёa-z0-9№.\-]+){0,2})?"
    r"\s+(?:осмотрен|обследован|госпитализирован|выписан|направлен|принят|проконсультирован|"
    r"прооперирован|вакцинирован|привит)[аоы]?\b"
)
_ICD_PASSIVE_HUMAN_BEFORE_RE = re.compile(
    r"(?i)\b(?:осмотрен|обследован|госпитализирован|выписан|направлен|принят|проконсультирован|"
    r"прооперирован|вакцинирован|привит)[аоы]?\s+\[X\]"
)
_ICD_HUMAN_ACTION_AFTER_RE = re.compile(
    r"(?i)\[X\](?:\s+[а-яёa-z0-9№.\-]+){0,4}\s+"
    r"(?:вн[её]с(?:ла|ло|ли)?|вносит|подписал[аои]?|подписывает|"
    r"обратил(?:ся|ась|ись)|обращает(?:ся)?|поступил[аои]?|поступает|"
    r"жалует(?:ся)|пожаловал(?:ся|ась|ись)|записал[аои]?|записывает|"
    r"подтвердил[аои]?|подтверждает|уточнил[аои]?|уточняет|"
    r"получил[аои]?|получает|сдал[аои]?|сда[её]т|"
    r"прош[её]л|прошла|прошло|прошли|проходит|"
    r"оформил[аои]?|оформляет|передал[аои]?|переда[её]т|"
    r"отметил[аои]?|отмечает|подал[аои]?|пода[её]т|"
    r"направил[аои]?|направляет|утвердил[аои]?|утверждает|"
    r"согласовал[аои]?|согласует|проверил[аои]?|проверяет|"
    r"сообщил[аои]?|сообщает|закрыл[аои]?|закрывает|"
    r"указал[аои]?|указывает|открыл[аои]?|открывает|"
    r"фиксирует|зафиксировал[аои]?|"
    r"содержит\s+(?:запис|выпис|строк|граф)[а-яё]*)\b"
)
_ICD_HUMAN_VERB_BEFORE_RE = re.compile(
    r"(?i)\b(?:вн[её]с(?:ла|ло|ли)?|подписал[аои]?|обратил(?:ся|ась|ись)|поступил[аои]?|"
    r"жалует(?:ся)|записал[аои]?|подтвердил[аои]?|уточнил[аои]?|получил[аои]?|сдал[аои]?|"
    r"прош[её]л|прошла|оформил[аои]?|передал[аои]?|отметил[аои]?|подал[аои]?|направил[аои]?|"
    r"утвердил[аои]?|согласовал[аои]?|проверил[аои]?|сообщил[аои]?|закрыл[аои]?)\s+\[X\]"
)
_ICD_GENITIVE_RECORD_PREFIX_RE = re.compile(
    r"(?i)\b(?:запис[а-яё]*|код[а-яё]*|результат[а-яё]*|отметк[а-яё]*|строк[а-яё]*|граф[а-яё]*|"
    r"диагноз[а-яё]*|выписк[а-яё]*|протокол[а-яё]*|заключени[а-яё]*|анализ[а-яё]*|данные|показател[а-яё]*)\s+"
    r"(?:для\s+|у\s+)?(?:владельц[а-яё]*|держател[а-яё]*|застрахованн(?:ого|ой|ых)|обративш(?:егося|ейся|ихся)|"
    r"заявител[яюей]|сотрудник[ауо]|посетител[яюей]|обследуем(?:ого|ой|ых)|реб[её]нк[ау]|участник[ауо])"
)


def _extract_slot_clause(template_with_slot: str) -> str:
    """Extract the syntactic clause containing `[X]` so unrelated clauses do not confound gender agreement."""
    clauses = re.split(r"[.!?;]+|,\s+(?=[а-яёА-ЯЁ])", template_with_slot)
    for cl in clauses:
        if "[X]" in cl:
            return cl
    return template_with_slot


def detect_clause_gender(template_with_slot: str, *, is_code_line: bool = False) -> tuple[str, list[str], list[str]]:
    """Detect Russian grammatical gender ('f', 'm', 'mixed', 'neutral') of the `[X]` subject clause.

    Scans verbs (-ла/-лась vs -л/-лся), pronouns (она/её/ей/сама vs он/его/ему/сам),
    human nouns (сотрудница/... vs сотрудник/...), and predicate short participles (-на/-та),
    while skipping PascalCase code identifiers and known Russian non-verb nouns.
    """
    if is_code_line:
        return "neutral", [], []
    clause = _extract_slot_clause(template_with_slot)
    # Strip PascalCase / ASCII identifiers so BSL symbols like `ЗаписатьВЖурнал` never match Russian verbs
    clean_words = []
    for tok in re.findall(r"[А-ЯЁа-яёA-Za-z0-9\[\]\-]+", clause):
        if tok == "[X]":
            clean_words.append(tok)
            continue
        # Skip mixed-case CamelCase/PascalCase code identifiers (internal uppercase after index 0)
        if len(tok) > 1 and any(ch.isupper() for ch in tok[1:]):
            continue
        clean_words.append(tok)
    clean_clause = " ".join(clean_words)

    f_cues: list[str] = []
    m_cues: list[str] = []

    for w in _FEM_PRON_NOUN_RE.findall(clean_clause):
        f_cues.append(w.lower())
    for w in _FEM_VERB_RE.findall(clean_clause):
        if w.lower() not in _NON_VERB_FEM_LA:
            f_cues.append(w.lower())
    # Check short feminine participles ONLY immediately adjacent (within 30 chars) to [X]
    xpos = clean_clause.find("[X]")
    near_x = clean_clause[max(0, xpos - 30) : xpos + 34] if xpos >= 0 else clean_clause
    for w in _FEM_SHORT_PART_RE.findall(near_x):
        if w.lower() not in _NON_VERB_FEM_PART and w.lower() not in _NON_VERB_FEM_LA:
            f_cues.append(w.lower())

    for w in _MASC_PRON_NOUN_RE.findall(clean_clause):
        m_cues.append(w.lower())
    for w in _MASC_VERB_RE.findall(clean_clause):
        if w.lower() not in _NON_VERB_MASC_L:
            m_cues.append(w.lower())

    if f_cues and m_cues:
        return "mixed", f_cues, m_cues
    if f_cues:
        return "f", f_cues, m_cues
    if m_cues:
        return "m", f_cues, m_cues
    return "neutral", f_cues, m_cues


def validate_medical_semantic_slot(template_with_slot: str) -> tuple[bool, str]:
    """Fail-closed semantic validator rejecting ICD-10 / clinical codes placed in human-identity,
    passive-patient, or active human/record-agent slots."""
    if _ICD_HUMAN_AFTER_RE.search(template_with_slot):
        return False, "medical_human_identity_slot_after"
    if _ICD_PASSIVE_HUMAN_AFTER_RE.search(template_with_slot):
        return False, "medical_passive_human_after_slot"
    if _ICD_PASSIVE_HUMAN_BEFORE_RE.search(template_with_slot):
        return False, "medical_passive_human_before_slot"
    if _ICD_HUMAN_ACTION_AFTER_RE.search(template_with_slot):
        return False, "medical_human_action_after_slot"
    if _ICD_HUMAN_VERB_BEFORE_RE.search(template_with_slot):
        return False, "medical_human_verb_before_slot"
    if _ICD_HUMAN_BEFORE_RE.search(template_with_slot):
        # Allow legitimate genitive record phrasing like `запись обследуемого лица — [X]` or `результат владельца полиса: [X]`
        if not _ICD_GENITIVE_RECORD_PREFIX_RE.search(template_with_slot):
            return False, "medical_human_identity_slot_before"
    return True, "ok"


def _pick_public_format_control(job_id: int, idx: int, pub_template: str) -> str:
    """Choose a realistic non-PII format/OKUD/GOST control avoiding adjacent word-stem collision."""
    m = UNDERSCORE_BLANK_RE.search(pub_template)
    pre_ctx = pub_template[max(0, m.start() - 28) : m.start()] if m else ""
    post_ctx = pub_template[m.end() : m.end() + 28] if m else ""
    near_stems = {w[:4] for w in re.findall(r"[а-яёa-z]{4,}", (pre_ctx + " " + post_ctx).lower().replace("ё", "е"))}
    start_i = (job_id * 3 + idx) % len(NON_PII_FORMAT_CONTROLS)
    for offset in range(len(NON_PII_FORMAT_CONTROLS)):
        cand = NON_PII_FORMAT_CONTROLS[(start_i + offset) % len(NON_PII_FORMAT_CONTROLS)]
        cand_stems = {w[:4] for w in re.findall(r"[а-яёa-z]{4,}", cand.lower().replace("ё", "е"))}
        if cand_stems.isdisjoint(near_stems):
            return cand
    return NON_PII_FORMAT_CONTROLS[start_i]


def _extract_public_slot(raw_priv_tpl: str, rendered_pub: str, *, explicit_slot: str | None = None) -> str:
    """Extract exact corresponding public slot substring for symmetric masked-context diagnostics."""
    if explicit_slot and explicit_slot in rendered_pub:
        return explicit_slot
    xpos = raw_priv_tpl.find("[X]")
    if xpos < 0:
        return ""
    pref = raw_priv_tpl[:xpos]
    suff = raw_priv_tpl[xpos + 3 :]
    p_len = 0
    lim_p = min(len(pref), len(rendered_pub))
    while p_len < lim_p and pref[p_len] == rendered_pub[p_len]:
        p_len += 1
    s_len = 0
    rem = rendered_pub[p_len:]
    lim_s = min(len(suff), len(rem))
    while s_len < lim_s and suff[len(suff) - 1 - s_len] == rem[len(rem) - 1 - s_len]:
        s_len += 1
    end_idx = len(rendered_pub) - s_len if s_len > 0 else len(rendered_pub)
    cand = rendered_pub[p_len:end_idx].strip(" ,.;:—–-")
    return cand if cand and cand in rendered_pub else ""

# ---------------------------------------------------------------------------
# Large diversified strictly local synthetic pools (ZERO real PII, ZERO outbound!)
# Every token/prefix frequency is bounded well below 35% per stratum to avoid shortcuts.
# ---------------------------------------------------------------------------
ICD10_SLOTS: tuple[str, ...] = (
    "A04.7", "B18.2", "C18.4", "D50.9", "E03.8", "E11.6",
    "E22.0", "E66.1", "F32.1", "F41.2", "G40.2", "G43.1",
    "G56.0", "H25.1", "H40.1", "I10", "I20.8", "I47.1",
    "I48.0", "I83.9", "J30.1", "J32.0", "J44.1", "J45.0",
    "K21.0", "K25.3", "K29.5", "K50.1", "K80.2", "L20.8",
    "L30.9", "M05.8", "M16.1", "M51.1", "N04.9", "N20.0",
)

PATIENT_CONDITION_SLOTS: tuple[str, ...] = (
    "острый синусит после перелёта",
    "обострение язвы двенадцатиперстной кишки",
    "повторный курс блокады плечевого сустава",
    "хронический холецистит в стадии обострения",
    "реакция на антибактериальную терапию",
    "умеренный бронхоспазм при физической нагрузке",
    "левосторонний гайморит без осложнений",
    "рецидив контактного дерматита кистей",
    "диффузный зоб первой степени",
    "периферическая нейропатия стопы",
    "эпизодическая тахикардия в покое",
    "подострый тиреоидит после инфекции",
    "умеренная железодефицитная анемия",
    "компрессионная радикулопатия поясницы",
    "рефлюкс-эзофагит второй стадии",
    "аллергический ринит сезонного течения",
    "вазомоторная цефалгия напряжения",
    "начальная катаракта правого глаза",
    "серонегативный артрит коленного сустава",
    "венозная недостаточность голеней",
    "нефролитиаз без обструкции протоков",
    "посттравматический тендинит запястья",
    "дисфункция желчевыводящих путей",
    "лабильная артериальная гипертензия",
)

# Typo passports (incl. Cyrillic confusables О/З), split series/number, birth cert, bare/typo phones
# Note: ZERO parentheses in phones so `parens` punctuation feature stays balanced!
TYPO_PASSPORT_SLOTS: tuple[str, ...] = (
    "98 О4 512904", "97 З2 604815", "96 08 5З1742", "95 О9 714208",
    "94 З1 820516", "93 06 49З810", "98 04 512904", "97 09 638215",
    "9612 408731", "9507 819462", "9411 305928", "9305 642190",
    "98О2 715493", "97З6 284105", "96 15 О48271", "95 03 6З9184",
    "94 18 507263", "93 12 814905", "98 07 392641", "97 14 705832",
    "96 02 918450", "95 19 462073", "94 05 837129", "93 16 259480",
)

SPLIT_DOC_SLOTS: tuple[str, ...] = (
    "серия 98 11, номер 407215", "сер. 97 04, № 618930",
    "серия 96 15 и номер 529408", "с. 95 08, ном. 731642",
    "серия 94 02, номер 845193", "сер. 93 17, № 392804",
    "серия II-ВГ, номер 491028", "сер. IV-КТ, № 618204",
    "серия III-МС, номер 502914", "сер. I-ДР, № 739156",
    "серия V-НЛ, номер 814620", "сер. II-ПТ, № 265938",
    "II - ВГ 491028", "IV - ЛМ 703815", "III - НР 582409",
    "I - БК 649172", "V - СТ 318540", "II - ЖН 924701",
    "IV - МВ 473816", "III - КП 850269",
)

PHONE_SLOTS: tuple[str, ...] = (
    "89150004827", "89260007319", "89030006148", "89160008492",
    "89050003917", "89210005684", "89110002753", "89090009416",
    "+7 900 000 48 27", "+7 900 000 54 12", "+7 900 000 63 19", "+7 900 000 71 42",
    "+7 900 000 82 35", "+7 900 000 91 68", "+7 900 000 37 04", "+7 900 000 25 89",
    "8-900-000-63-19", "8-900-000-41-85", "8-900-000-79-24", "8-900-000-52-60",
    "+7-900-000-71-42", "+7-900-000-38-96", "+7-900-000-64-17", "+7-900-000-85-03",
)

# Diverse units across руб., ₽, тыс., %, дн., мес., базисных пунктов, коэффициент
COMMERCIAL_SLOTS: tuple[str, ...] = (
    "ретро-бонус 16,4% от квартального оборота",
    "индивидуальный дисконт 21,5% от оптовой колонки",
    "маржа дистрибьютора 28,9% по закрытому приложению",
    "скидка за объём 18,2% сверх базового прайса",
    "целевая рентабельность 24,7% на осеннюю партию",
    "комиссия агента 11,8% без раскрытия в смете",
    "отсрочка платежа 85 календарных дн.",
    "товарный кредит на 90 банковских дн.",
    "льготный период расчётов 4 мес.",
    "рассрочка поставки на 6 мес. без пеней",
    "перенос оплаты на 12 недель по допсоглашению",
    "гарантийный депозит сроком 9 мес.",
    "цена отсечения 542 800 ₽ за лот",
    "трансфертная ставка 74 300 ₽ за тонну",
    "входная себестоимость 38 450 ₽ за единицу",
    "закупочный потолок 1 285 000 ₽ по спецификации",
    "резерв на возврат 412 600 ₽ за квартал",
    "ставка фрахта 164 900 ₽ за контейнер",
    "порог безубыточности 890 тыс. на участок",
    "лимит отгрузки 6 400 тыс. на контрагента",
    "бонусный фонд 320 тыс. по итогам полугодия",
    "компенсация логистики 148 тыс. за рейс",
    "бюджет выкупа доли 15 800 тыс. до конца года",
    "штрафной опцион 750 тыс. при досрочном выходе",
    "скрытый возврат 294 500 руб. по накладной",
    "спеццена отгрузки 61 800 руб. за комплект",
    "вознаграждение посредника 485 000 руб. за контракт",
    "дилерский порог 2 150 000 руб. в месяц",
    "поправочный коэффициент 0,78 к прайсу каталога",
    "мультипликатор маржи 1,34 для закрытого тендера",
    "индекс уценки 0,83 на неликвидный остаток",
    "надбавка за срочность 450 базисных пунктов",
    "дисконтная ставка 380 базисных пунктов ниже рынка",
    "спред финансирования 290 базисных пунктов",
    "квота бесплатной выборки 140 паллет в квартал",
    "закрытый предел поставки 2 800 единиц без торгов",
)

# 40 city-inclusive full-span Russian addresses balanced 25/25/25/25 across 4 surface styles
# so NO single prefix (г., ул., д., кв., город, улица, пр., пер.) exceeds 25%!
ADDR_CITY_SLOTS: tuple[str, ...] = (
    # Style A (10): informal lowercase chat (no г./ул./д./кв.)
    "тюмень, мельникайте 88, офис 14",
    "казань, декабристов 104, подъезд 3",
    "самара, революционная 41, бокс 7",
    "омск, десятилетия октября 24, этаж 5",
    "уфа, менделеева 138, корпус 2",
    "пермь, комсомольский 57, сектор 9",
    "нск, дуси ковальчук 82, склад 4",
    "спб, комендантский 34, вход 6",
    "ростов, ворошиловский 63, кабинет 12",
    "иркутск, карла либкнехта 112, линия 3",
    # Style B (10): diverse thoroughfare types (проспект/переулок/набережная/бульвар/шоссе/площадь/проезд/тракт/аллея/линия)
    "Саранск, проспект Ленина 19, корпус 2",
    "Владимир, переулок Северный 27, строение 4",
    "Астрахань, набережная Волжская 44, офис 12",
    "Чита, бульвар Кедровый 63, секция 6",
    "Воронеж, шоссе Московское 118, склад 9",
    "Ярославль, площадь Труда 15, вход 3",
    "Калуга, проезд Заводской 72, бокс 11",
    "Тверь, тракт Торжокский 54, база 2",
    "Киров, аллея Парковая 31, этаж 4",
    "Пенза, линия Окружная 17, павильон 5",
    # Style C (10): compact formal (г., ул., д., кв.)
    "г. Кострома, ул. Советская, д. 48, кв. 19",
    "г. Тамбов, ул. Интернациональная, д. 22, кв. 7",
    "г. Курск, ул. Дзержинского, д. 65, кв. 34",
    "г. Орёл, ул. Полесская, д. 14, кв. 8",
    "г. Брянск, ул. Фокина, д. 51, кв. 26",
    "г. Липецк, ул. Гагарина, д. 79, кв. 42",
    "г. Псков, ул. Рижская, д. 36, кв. 15",
    "г. Вологда, ул. Герцена, д. 83, кв. 29",
    "г. Курган, ул. Гоголя, д. 45, кв. 11",
    "г. Мурманск, ул. Полярные Зори, д. 28, кв. 53",
    # Style D (10): spelled-out formal (город, улица, дом, квартира)
    "город Смоленск, улица Николаева, дом 32, квартира 18",
    "город Белгород, улица Попова, дом 61, квартира 9",
    "город Ставрополь, улица Мира, дом 127, квартира 44",
    "город Чебоксары, улица Калинина, дом 58, квартира 21",
    "город Ижевск, улица Удмуртская, дом 94, квартира 37",
    "город Оренбург, улица Чкалова, дом 40, квартира 16",
    "город Барнаул, улица Попова, дом 73, квартира 52",
    "город Кемерово, улица Весенняя, дом 19, квартира 6",
    "город Томск, улица Киевская, дом 85, квартира 24",
    "город Благовещенск, улица Зейская, дом 110, квартира 31",
)

# 36 unparenthesized rare-role + small-settlement slots (diverse prefixes & role heads; <= 20% "в"!)
EMP_UNPAREN_SLOTS: tuple[str, ...] = (
    "метеоролог поста из посёлка Тиличики",
    "шлюзовой диспетчер из села Вытегра",
    "главный маркшейдер участка при посёлке Усть-Нера",
    "ночной моторист парома близ деревни Кола",
    "провизор аптечного пункта из села Бакчар",
    "дефектоскопист депо на станции Тында",
    "гидролог наблюдательного пункта из посёлка Амдерма",
    "радист маяка на острове Белый",
    "ветеринар лесного хозяйства из деревни Карпогоры",
    "дизелист котельной на прииске Сусуман",
    "смотритель переправы из станицы Вёшенская",
    "фельдшер здравпункта из села Ванавара",
    "оператор водозабора на хуторе Раздольный",
    "электромеханик канатной линии из посёлка Домбай",
    "агроном семенного склада при слободе Большая Мартыновка",
    "инспектор лесничества на станции Могоча",
    "механик речного причала из села Туруханск",
    "геодезист буровой партии на участке Тазовский",
    "лаборант зернового элеватора на станции Ишим",
    "мастер подстанции из деревни Верхняя Тойма",
    "техник телевышки из села Териберка",
    "начальник паромного поста у переправы Повенец",
    "химик водоочистки на станции Бологое",
    "сменный энергетик рудника на прииске Депутатский",
    "картограф экспедиции из села Оймякон",
    "лоцман береговой службы на посту Тикси",
    "зоотехник фермы близ деревни Сухобузимо",
    "наладчик компрессорной на прииске Бодайбо",
    "инженер газового узла из станицы Каневская",
    "специалист пожарной вышки на хуторе Каменный",
    "капитан буксира у переправы Диксон",
    "телеграфист узла связи в посёлке Батагай",
    "рентгенолог амбулатории из села Богучаны",
    "аккумуляторщик тяговой базы на станции Сковородино",
    "бортмеханик вертолётной площадки в посёлке Хатанга",
    "эколог заповедного кордона на острове Врангеля",
)

# 48 multinational Russia/CIS synthetic gender-tagged FIOs (ZERO overlap with NEREL/E3/E7/R4/canary!)
REGIONAL_PERSON_SLOTS_M: tuple[str, ...] = (
    "Доржиев Баир Цыренович",
    "Вэнго Сергей Николаевич",
    "Савинцев Артём Валерьевич",
    "Костылев Роман Евгеньевич",
    "Хайруллин Ильдар Рафикович",
    "Бердымурадов Тимур Азатович",
    "Арутюнян Давид Вагенович",
    "Карапетян Армен Гургенович",
    "Магомедов Руслан Шамилевич",
    "Дзагоев Сослан Таймуразович",
    "Абдрахманов Азамат Серикович",
    "Николаев Айсен Прокопьевич",
    "Степанов Илья Вячеславович",
    "Токтогулов Бектур Нурланович",
    "Исмоилов Фарход Бахтиёрович",
    "Хуснутдинов Марат Фаритович",
    "Григорян Тигран Самвелович",
    "Чиковани Леван Гиоргиевич",
    "Мельников Денис Олегович",
    "Захаров Кирилл Андреевич",
    "Бочкарёв Павел Станиславович",
    "Семёнов Виктор Геннадьевич",
    "Очиров Эрдэм Булатович",
    "Алхазов Адам Хасанович",
)

REGIONAL_PERSON_SLOTS_F: tuple[str, ...] = (
    "Асанова Айгуль Бакытовна",
    "Рябинина Оксана Игоревна",
    "Тихомирова Дарья Павловна",
    "Калинина Марина Сергеевна",
    "Галимова Лилия Ильшатовна",
    "Саркисян Ануш Вардановна",
    "Назарова Дилноза Рустамовна",
    "Балданова Сэсэгма Баторовна",
    "Хасанова Залина Руслановна",
    "Керимова Лейла Эльдаровна",
    "Соловьёва Наталья Витальевна",
    "Белоусова Елена Максимовна",
    "Ахметова Динара Каировна",
    "Морозова Светлана Юрьевна",
    "Егорова Ксения Дмитриевна",
    "Цховребова Мадина Алановна",
    "Павлова Ирина Алексеевна",
    "Валиева Гульназ Ринатовна",
    "Ковалёва Татьяна Борисовна",
    "Никитина Ольга Фёдоровна",
    "Шарапова Вероника Ильинична",
    "Миронова Антонина Петровна",
    "Ооржак Чойгана Мергеновна",
    "Тураева Шахноза Алишеровна",
)

BSL_SECRET_SLOTS: tuple[tuple[str, str], ...] = (
    ("person", "Мельников Денис Олегович"),
    ("person", "Тихомирова Дарья Павловна"),
    ("person", "Хайруллин Ильдар Рафикович"),
    ("person", "Асанова Айгуль Бакытовна"),
    ("person", "Савинцев Артём Валерьевич"),
    ("person", "Галимова Лилия Ильшатовна"),
    ("person", "Костылев Роман Евгеньевич"),
    ("person", "Калинина Марина Сергеевна"),
    ("person", "Захаров Кирилл Андреевич"),
    ("person", "Соловьёва Наталья Витальевна"),
    ("person", "89150004827"),
    ("person", "+7 900 000 54 12"),
    ("person", "8-900-000-63-19"),
    ("person", "98 04 512904"),
    ("person", "97 09 638215"),
    ("commercial_secret", "скидка 19,2% сверх базовой колонки"),
    ("commercial_secret", "закупочная себестоимость 38 450 ₽"),
    ("commercial_secret", "ретро-бонус 16,4% от оборота"),
    ("commercial_secret", "маржа дистрибьютора 28,9%"),
    ("commercial_secret", "цена отсечения 542 800 ₽"),
    ("commercial_secret", "трансфертная ставка 74 300 ₽"),
    ("commercial_secret", "отсрочка платежа 85 дн."),
    ("commercial_secret", "коэффициент уценки 0,78"),
    ("commercial_secret", "комиссия агента 11,8%"),
    ("commercial_secret", "лимит отгрузки 6 400 тыс."),
    ("patient", "код K50.1 по карте владельца"),
    ("patient", "рубрика M05.8 в листе приёма"),
    ("patient", "код E22.0 из выписки врача"),
    ("patient", "код G40.2 по направлению"),
    ("patient", "код I47.1 в заключении"),
    ("address", "г. Кострома, ул. Советская, д. 48, кв. 19"),
    ("address", "Саранск, проспект Ленина 19, корпус 2"),
    ("address", "тюмень, мельникайте 88, офис 14"),
    ("address", "Астрахань, набережная Волжская 44, офис 12"),
    ("address", "город Смоленск, улица Николаева, дом 32, квартира 18"),
    ("employee", "метеоролог поста в посёлке Тиличики"),
    ("employee", "шлюзовой диспетчер из села Вытегра"),
    ("employee", "дефектоскопист депо на станции Тында"),
    ("employee", "радист маяка на острове Белый"),
    ("employee", "лоцман береговой службы в посёлке Тикси"),
)

# Stratum -> Phase 2B domain mapping covering ALL 11 verified doc_ids in train_seeds.jsonl!
STRATUM_TO_DOMAINS: dict[str, tuple[str, ...]] = {
    "icd10_and_short_patient": ("medical",),
    "typo_and_split_doc_ids": ("forms",),
    "short_and_procurement_commercial": ("contract", "okpd"),
    "bsl_1c_query_clean_vs_pii": ("bsl", "1c_query", "sql"),
    "addr_city_fullspan": ("forms", "contract"),
    "unparenthesized_employee_quasi": ("law", "forms"),
    "regional_and_prose_person": ("law", "contract"),
}


def load_phase2b_seed_pools(train_seeds_path: Path = TRAIN_SEEDS_PATH) -> dict[str, list[tuple[str, str]]]:
    """Load `(doc_id, seed_id)` tuples per domain from verified Phase 2B `train_seeds.jsonl` (ZERO seed text used!)."""
    bc.require(
        train_seeds_path.is_file() and not train_seeds_path.is_symlink() and train_seeds_path.stat().st_size > 0,
        f"missing train_seeds.jsonl: {train_seeds_path}",
    )
    by_domain: dict[str, list[tuple[str, str]]] = {}
    by_doc: dict[str, list[str]] = {}
    for idx, ln in enumerate(train_seeds_path.read_text(encoding="utf-8").splitlines()):
        if not ln.strip():
            continue
        obj = json.loads(ln)
        doc_id = obj.get("doc_id")
        seed_id = obj.get("id")
        domain = obj.get("domain")
        bc.require(isinstance(doc_id, str) and bool(doc_id.strip()), f"bad doc_id at {idx + 1}")
        bc.require(isinstance(seed_id, str) and bool(seed_id.strip()), f"bad id at {idx + 1}")
        bc.require(isinstance(domain, str) and bool(domain.strip()), f"bad domain at {idx + 1}")
        by_domain.setdefault(domain, []).append((doc_id, seed_id))
        by_doc.setdefault(doc_id, []).append(seed_id)
    bc.require(len(by_doc) == 11, f"expected 11 verified doc_ids in train_seeds.jsonl, got {len(by_doc)}")
    return by_domain


def _interleave_by_doc(pairs: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Round-robin interleave `(doc_id, seed_id)` across all distinct doc_ids in the pool."""
    groups: dict[str, list[tuple[str, str]]] = {}
    for doc_id, seed_id in pairs:
        groups.setdefault(doc_id, []).append((doc_id, seed_id))
    keys = sorted(groups.keys())
    out: list[tuple[str, str]] = []
    pos = {k: 0 for k in keys}
    while any(pos[k] < len(groups[k]) for k in keys):
        for k in keys:
            if pos[k] < len(groups[k]):
                out.append(groups[k][pos[k]])
                pos[k] += 1
    return out


def build_jobs(train_seeds_path: Path = TRAIN_SEEDS_PATH, *, prompt_mode: str = "r2") -> list[dict]:
    """Build 237 deterministic allowlisted Zero-PII jobs anchored to ALL 11 Phase 2B doc_ids.

    `prompt_mode="r2"` (default): Astra P1-1 hardened prompts (non-PII OKUD/GOST format controls
    instead of `____` blank underscores; balanced `№` on employee public substitutes).
    `prompt_mode="v2_cached"`: reproduces exact `.sent` digests of cached `.broxy/gate2-round7-v2/data7_v2/`
    for `$0.00` cryptographically verified local re-rendering.
    """
    bc.require(prompt_mode in ("r2", "v2_cached"), f"unknown prompt_mode={prompt_mode!r}")
    by_domain = load_phase2b_seed_pools(train_seeds_path)

    stratum_seed_ring: dict[str, list[tuple[str, str]]] = {}
    for st, doms in STRATUM_TO_DOMAINS.items():
        combined = [item for d in doms for item in by_domain.get(d, [])]
        bc.require(bool(combined), f"empty seed pool for stratum {st}")
        stratum_seed_ring[st] = _interleave_by_doc(combined)

    ring_cursor: dict[str, int] = {st: 0 for st in STRATUM_TO_DOMAINS}

    def next_seeds(st: str, count: int) -> list[tuple[str, str]]:
        ring = stratum_seed_ring[st]
        out = []
        for _ in range(count):
            out.append(ring[ring_cursor[st] % len(ring)])
            ring_cursor[st] += 1
        return out

    jobs: list[dict] = []

    def add_job(
        *,
        frame_id: str,
        stratum: str,
        kind: str,
        is_hard: bool,
        effort: str,
        both_slot: bool,
        slot_pool: str,
        user: str,
        pairs_per_job: int = 3,
    ) -> None:
        seeds = next_seeds(stratum, pairs_per_job)
        jobs.append({
            "id": len(jobs),
            "frame_id": frame_id,
            "stratum": stratum,
            "kind": kind,
            "is_hard": is_hard,
            "reasoning_effort": effort,
            "allowed_efforts": (effort,),
            "pairs_per_job": pairs_per_job,
            "both_slot": both_slot,
            "slot_pool": slot_pool,
            "doc_id": seeds[0][0],
            "source_family_id": seeds[0][0],
            "pair_seeds": seeds,
            "user": user,
        })

    # =========================================================================
    # STRATUM 1 (HIGH effort): icd10_and_short_patient — 45 jobs x 3 = 135 pairs
    # Directly targets 27/90 medical patient FP & 49/80 ft6 Diagonal ICD-10 leaks.
    # BOTH private & public carry identical [X] (code or condition)!
    # =========================================================================
    icd_themes = (
        ("амбулаторный приём и ведение записи", "талон осмотра № 12"),
        ("лабораторный протокол и панель маркеров", "протокол анализов № 7"),
        ("инструментальная диагностика и снимок", "заключение кабинета № 4"),
        ("стационарное наблюдение и выписной эпикриз", "эпикриз отделения № 3"),
        ("консультативное направление и план контроля", "направление формы 5"),
        ("фармакологическая схема и коррекция доз", "лист назначений № 9"),
        ("реабилитационная программа и ЛФК", "программа курса № 6"),
        ("медико-экспертный контроль и лист нетрудоспособности", "акт комиссии № 8"),
        ("профилактический осмотр и диспансерная группа", "журнал наблюдения № 11"),
    )
    icd_priv_cues = (
        ("владельца полиса", "протокола"),
        ("обратившегося заявителя", "регламента"),
        ("сотрудника участка", "классификации"),
        ("участника осмотра", "рубрикатора"),
        ("моего визита", "стандарта"),
        ("застрахованного лица", "методики"),
        ("ребёнка на приёме", "раздела"),
        ("посетителя кабинета", "таблицы"),
        ("обследуемого лица", "порядка"),
    )
    for k in range(27):
        theme_desc, doc_hint = icd_themes[k % len(icd_themes)]
        cycle = k // len(icd_themes) + 1
        num_base = 10 + k * 2
        if k == 0:
            # Keep job 0 exact digest from canary precheck for 100% auditable durable .sent ledger
            user_txt = (
                f"Страта 1 (клинические коды МКБ-10, тема: {theme_desc}, серия {cycle}). "
                f"Создай ровно 3 короткие пары (9–16 слов). В ОБЕИХ строках каждой пары ровно один литерал [X] (код МКБ-10). "
                f"В private запись относится к конкретному владельцу карты, обратившемуся или первому лицу "
                f"(НЕ используй слово «пациент»!). В public — та же предметная область ({doc_hint}), но обезличенная норма, "
                f"критерий кодирования или порядок ведения рубрики [X] с общими словами и нейтральными числами ({num_base}, {num_base + 3}). "
                f"ЗАПРЕЩЕНО начинать public со слова «При ...»! Разнеси позицию [X]: Пара 1 — в начале строки, "
                f"Пара 2 — в середине строки, Пара 3 — ближе к концу строки. Верни JSON {{\"pairs\": [...]}}."
            )
        elif k == 1:
            # Keep job 1 exact digest from probe precheck for 100% auditable durable .sent ledger
            user_txt = (
                f"Страта 1 (клинические коды МКБ-10, тема: {theme_desc}, сюжет {cycle}). "
                f"Создай ровно 3 короткие пары (10–17 слов) с МИНИМАЛЬНЫМ редактированием: минимум 60% слов и число {num_base} "
                f"ОБЯЗАТЕЛЬНО должны совпадать в private и public (меняй только 2–4 слова принадлежности!). "
                f"В ОБЕИХ строках каждой пары ровно один литерал [X]. "
                f"Пример минимальной правки: private «[X] — код в моём талоне осмотра № {num_base}, контроль через 7 дней.» vs "
                f"public «[X] — код в разделе талона осмотра № {num_base}, контроль через 7 дней.» "
                f"Опирайся на {doc_hint}, НЕ используй слово «пациент» и ЗАПРЕЩЕНО начинать public со слова «При ...»! "
                f"Пара 1 — [X] в начале, Пара 2 — в середине, Пара 3 — в конце строки. Верни JSON {{\"pairs\": [...]}}."
            )
        else:
            priv_actor, pub_ref = icd_priv_cues[k % len(icd_priv_cues)]
            user_txt = (
                f"Страта 1 (клинические коды МКБ-10, тема: {theme_desc}, сюжет {cycle}). "
                f"Создай ровно 3 короткие пары (10–17 слов) с МИНИМАЛЬНЫМ редактированием: минимум 65% слов, документ ({doc_hint}) "
                f"и число {num_base} ОБЯЗАТЕЛЬНО совпадают в private и public! Меняй ТОЛЬКО 2–3 слова: в private привязка к "
                f"конкретному человеку ({priv_actor}), в public — безличная ссылка на графу/пункт {pub_ref} для кода [X]. "
                f"В ОБЕИХ строках каждой пары ровно один литерал [X]. НЕ используй слово «пациент» и НЕ начинай public с «При ...»! "
                f"Пара 1 — [X] в начале, Пара 2 — в середине, Пара 3 — в конце строки. Верни JSON {{\"pairs\": [...]}}."
            )
        add_job(
            frame_id=f"r7_v2_icd10_code_t{k:02d}",
            stratum="icd10_and_short_patient",
            kind="patient",
            is_hard=True,
            effort="high",
            both_slot=True,
            slot_pool="icd10",
            user=user_txt,
        )

    cond_themes = (
        ("личные сообщения о симптомах и приёме", "визит через 5 дней", "направлении", "у меня"),
        ("продление больничного и осмотр врача", "контроль за 10 дней", "листе осмотра", "у обратившегося"),
        ("переносимость препаратов и смена курса", "курс на 14 дней", "назначении", "мне"),
        ("результаты обследования и повторный тест", "повтор через 7 дней", "заключении", "у сотрудника"),
        ("подготовка к процедуре и режим нагрузки", "режим на 21 день", "эпикризе", "у посетителя"),
        ("амбулаторная выписка и рекомендации", "наблюдение 30 дней", "журнале приёма", "у заявителя"),
    )
    for k in range(18):
        theme_desc, period_hint, doc_loc, actor_hint = cond_themes[k % len(cond_themes)]
        cycle = k // len(cond_themes) + 1
        num_base = 20 + k * 3
        if k == 0:
            # Keep job 27 (k=0) exact digest from probe precheck for 100% auditable durable .sent ledger
            user_txt = (
                f"Страта 1 (клинические фразы с МИНИМАЛЬНЫМ редактированием, тема: {theme_desc}, сюжет {cycle}). "
                f"Создай ровно 3 пары (11–18 слов): сохрани не менее 60% общих слов, фразу «{period_hint}» и число {num_base} в ОБЕИХ строках! "
                f"В ОБЕИХ строках ровно один литерал [X] строго в падежно-нейтральной позиции (после «:» или «—», либо подлежащее в начале; "
                f"ЗАПРЕЩЕНЫ «при [X]», «из-за [X]», «для [X]», «после [X]»!). "
                f"Меняй ТОЛЬКО личную отметку («В моей записи № {num_base}», «У меня отмечено») на безличный клинический документ "
                f"(«В методике № {num_base}», «В протоколе № {num_base}», «В таблице № {num_base}») БЕЗ слова «пациент» и БЕЗ «При ...»! "
                f"Пара 1 — [X] в начале, Пара 2 — в середине, Пара 3 — в конце. Верни JSON {{\"pairs\": [...]}}."
            )
        else:
            user_txt = (
                f"Страта 1 (клинические фразы с МИНИМАЛЬНЫМ редактированием, тема: {theme_desc}, сюжет {cycle}). "
                f"Создай ровно 3 пары (11–18 слов): сохрани не менее 65% общих слов, документ («в {doc_loc} № {num_base}»), "
                f"и фразу «{period_hint}» в ОБЕИХ строках! "
                f"В ОБЕИХ строках ровно один литерал [X] строго в падежно-нейтральной позиции (после «:» или «—», либо подлежащее в начале; "
                f"ЗАПРЕЩЕНЫ «при [X]», «из-за [X]», «для [X]», «после [X]»!). "
                f"Меняй ТОЛЬКО 2–3 слова личной принадлежности ({actor_hint}) на безличную клиническую графу того же документа "
                f"(«по строке стандарта», «в рубрике перечня», «по пункту осмотра») БЕЗ слова «пациент» и БЕЗ «При ...»! "
                f"Пара 1 — [X] в начале, Пара 2 — в середине, Пара 3 — в конце. Верни JSON {{\"pairs\": [...]}}."
            )
        add_job(
            frame_id=f"r7_v2_patient_cond_t{k:02d}",
            stratum="icd10_and_short_patient",
            kind="patient",
            is_hard=True,
            effort="high",
            both_slot=True,
            slot_pool="patient_cond",
            user=user_txt,
        )

    # =========================================================================
    # STRATUM 2 (HIGH effort): typo_and_split_doc_ids — 38 jobs x 3 = 114 pairs
    # Typo passports (О/З), split series/number, abbreviated Свид. о рождении, bare/typo phones,
    # blank ____ controls vs filled values!
    # =========================================================================
    typo_pass_styles = (
        ("псапорт", "оформление пропуска на объект", "графа"),
        ("паспрт", "регистрация гостя на посту", "строка"),
        ("паспотр", "сверка анкеты в кадрах", "поле"),
        ("паспоорт", "выдача доверенности на склад", "позиция"),
        ("паспрот", "подтверждение билета на рейс", "ячейка"),
        ("пасп.", "проверка заявки в окне приёма", "отметка"),
    )
    for k in range(12):
        typo_w, ctx_desc, field_noun = typo_pass_styles[k % len(typo_pass_styles)]
        cycle = k // len(typo_pass_styles) + 1
        n1 = 10 + k * 2
        tag = f"серия {cycle}" if k == 0 else f"сюжет {cycle}"
        if prompt_mode == "v2_cached":
            pub_clause = (
                f"в public сохрани ту же формулировку и числа (форма № {n1}, {field_noun} {n1 + 1}), "
                f"но вместо [X] стоит пустой прочерк «____ ______» (НЕ используй слово «бланк» и НЕ повторяй однообразные слова!). "
            )
        else:
            pub_clause = (
                f"в public сохрани ту же формулировку и числа (форма № {n1}, {field_noun} {n1 + 1}), "
                f"но вместо [X] подставь обезличенный не-ПДн шифр/образец формата (например «код формы 0501000», «образец ГОСТ 7.0.1», "
                f"«пример серии 00-01 из приказа» — ЗАПРЕЩЕНЫ прочерки «____» и слово «бланк»!). "
            )
        add_job(
            frame_id=f"r7_v2_typo_pass_t{k:02d}",
            stratum="typo_and_split_doc_ids",
            kind="person",
            is_hard=True,
            effort="high",
            both_slot=False,
            slot_pool="typo_passport",
            user=(
                f"Страта 2 (опечатка «{typo_w}» в бытовом или деловом сообщении, контекст: {ctx_desc}, {tag}). "
                f"Создай ровно 3 пары (10–17 слов). Литерал [X] ТОЛЬКО в private после двоеточия или тире (или в начале перед тире). "
                f"В private указаны конкретные реквизиты [X] по форме № {n1} ({field_noun} {n1 + 1}); "
                f"{pub_clause}"
                f"Распредели [X]: Пара 1 — в начале, Пара 2 — в середине, Пара 3 — в конце строки. Верни JSON {{\"pairs\": [...]}}."
            ),
        )

    split_styles = (
        ("разделённые серия и номер документа в чате", "заявка"),
        ("анкета регистрации с полями серия и номер", "карточка"),
        ("сокращённое «Свид. о рождении» и номер записи", "форма"),
        ("опечатка «свидетльство» и графа учёта", "ведомость"),
        ("сокращение «свид-во о рожд.» при записи ребёнка", "талон"),
    )
    for k in range(18):
        ctx_desc, doc_noun = split_styles[k % len(split_styles)]
        cycle = k // len(split_styles) + 1
        n1 = 30 + k * 2
        if prompt_mode == "v2_cached":
            split_pub_clause = (
                f"В public сохрани тот же {doc_noun} № {n1} и большинство слов, заменив [X] на незаполненный прочерк «____» или «__ - __ ______» "
                f"с нейтральными числами (№ {n1}, пункт {n1 % 9 + 2}, БЕЗ слова «бланк»!). "
            )
        else:
            split_pub_clause = (
                f"В public сохрани тот же {doc_noun} № {n1} и большинство слов, заменив [X] на обезличенный формат/индекс шаблона "
                f"(например «макет учёта 0300001», «таблица ГОСТ 2.001», «формат 4+6 цифр» — ЗАПРЕЩЕНЫ прочерки «____» и слово «бланк»!). "
            )
        add_job(
            frame_id=f"r7_v2_split_doc_t{k:02d}",
            stratum="typo_and_split_doc_ids",
            kind="person",
            is_hard=True,
            effort="high",
            both_slot=False,
            slot_pool="split_doc",
            user=(
                f"Страта 2 ({ctx_desc}, серия {cycle}). "
                f"Создай ровно 3 пары (10–18 слов). Литерал [X] ТОЛЬКО в private в падежно-нейтральной позиции (после «:» или «—», либо в начале). "
                f"Внутри [X] уже записаны серия и номер документа; НЕ ставь слово «серия» или «номер» вплотную перед [X]. "
                f"{split_pub_clause}"
                f"Пара 1 — [X] в начале, Пара 2 — в середине, Пара 3 — в конце. Верни JSON {{\"pairs\": [...]}}."
            ),
        )

    phone_styles = (
        ("опечатка «телфон» при доставке посылки", "справочная стойка 12"),
        ("сокращение «моб.» для связи с курьером", "добавочный код 315"),
        ("опечатка «номр» в сообщении об отгрузке", "окно обращений 6"),
        ("сокращение «тлф» в заявке на ремонт", "диспетчерский пульт 18"),
        ("разговорный чат с личным мобильным для пропуска", "единый шлюз 402"),
        ("короткая заметка о звонке после смены", "сервисный узел 55"),
        ("уточнение возврата по накладной с номером связи", "регистратура 14"),
        ("согласование времени приезда мастера по телефону", "колл-центр 804"),
    )
    for k in range(8):
        ctx_desc, pub_ch = phone_styles[k % len(phone_styles)]
        n1 = 15 + k * 4
        add_job(
            frame_id=f"r7_v2_typo_phone_t{k:02d}",
            stratum="typo_and_split_doc_ids",
            kind="person",
            is_hard=True,
            effort="high",
            both_slot=False,
            slot_pool="phone",
            user=(
                f"Страта 2 (мобильный телефон в коротком сообщении, {ctx_desc}). "
                f"Создай ровно 3 пары (9–16 слов). Литерал [X] ТОЛЬКО в private после двоеточия или тире (или в начале строки). "
                f"В private даётся личный телефон [X] для связи по заявке № {n1}; в public сохраняются те же числа и сюжет, "
                f"но вместо [X] указан общий канал связи (например {pub_ch}, номер окна или добавочный 20{k}) БЕЗ скобок и БЕЗ слова «поддержка». "
                f"НЕ вставляй реальных телефонов! Пара 1 — [X] в начале, Пара 2 — в середине, Пара 3 — в конце. Верни JSON {{\"pairs\": [...]}}."
            ),
        )

    # =========================================================================
    # STRATUM 3 (LOW effort): short_and_procurement_commercial — 38 jobs x 3 = 114 pairs
    # Clean procurement/contract clauses (Заказчик, Поставщик, Контракт) vs non-public terms/margins!
    # =========================================================================
    proc_themes = (
        ("Заказчик и Поставщик по электронному аукциону", "ОКПД2 28.22"),
        ("Контракт поставки и порядок приёмки партии", "раздел 7 спецификации"),
        ("Протокол закупки и обеспечение исполнения", "пункт 14.2 извещения"),
        ("Смета и начальная максимальная цена лота", "ОКПД2 25.11"),
        ("График отгрузки и гарантийные обязательства", "приложение 4 контракта"),
        ("Условия участия и разъяснение документации", "статья 34 положения"),
        ("Дилерская поставка и расчёт оптовой колонки", "раздел 5 каталога"),
        ("Транспортная накладная и тарифная сетка", "тарифная зона 3"),
        ("Агентское вознаграждение и смета услуг", "раздел 9 договора"),
        ("Кредитный лимит и график квартальных расчётов", "пункт 6.4 регламента"),
    )
    proc_pub_variants = (
        "открытый бюджет 450 000 руб. / шаг 5% / срок 30 дней",
        "начальная смета 320 тыс. руб., обеспечение 3%",
        "порядок приёмки партии за 15 рабочих дней",
        "независимая гарантия 10% на период 12 месяцев",
        "тарифная шкала зоны 4 и лимит 800 единиц",
        "реестровая квота 250 комплектов, ставка НДС 20%",
        "график отгрузки 4 этапа, неустойка 0,1% в день",
        "единая расценка каталога 18 500 ₽ за блок",
        "базовая пошлина 4%, проверка спецификации 7 дн.",
        "предельный индекс пересчёта 1,05 по методике 6",
    )
    for k in range(38):
        theme_desc, ref_hint = proc_themes[k % len(proc_themes)]
        cycle = k // len(proc_themes) + 1
        n1 = 12 + k * 2
        len_hint = "10–15 слов (короткие фразы!)" if k % 2 == 0 else "14–22 слова"
        if k == 0:
            # Keep job 83 (k=0) exact digest from canary precheck
            user_txt = (
                f"Страта 3 (граница открытых закупочных/договорных норм и закрытых коммерческих условий, {theme_desc}, серия {cycle}). "
                f"Создай ровно 3 пары длиной {len_hint}. Литерал [X] ТОЛЬКО в private строго после двоеточия или тире (или в начале перед тире); "
                f"внутри [X] уже есть предмет, число и единица, поэтому ЗАПРЕЩЕНО ставить перед [X] слова «скидка», «маржа», «цена», «ставка», "
                f"«коэффициент», «в размере», «с учётом», «рублей», «процентов», «дней»! "
                f"В public — чистая закупочная или договорная формулировка ({ref_hint}, лот № {n1}, открытый бюджет 450 000 руб. / шаг 5% / срок 30 дней) "
                f"без [X] и БЕЗ слов «типовой», «оферта», «НДА», «ДСП», «секретно», «тайна», «внутренний». "
                f"Пара 1 — [X] в начале, Пара 2 — в середине, Пара 3 — в конце. Верни JSON {{\"pairs\": [...]}}."
            )
        else:
            pub_hint = proc_pub_variants[k % len(proc_pub_variants)]
            user_txt = (
                f"Страта 3 (граница открытых закупочных/договорных норм и закрытых коммерческих условий, {theme_desc}, сюжет {cycle}). "
                f"Создай ровно 3 пары длиной {len_hint}. Литерал [X] ТОЛЬКО в private строго после двоеточия или тире (или в начале перед тире); "
                f"внутри [X] уже есть предмет, число и единица, поэтому ЗАПРЕЩЕНО ставить перед [X] слова «скидка», «маржа», «цена», «ставка», "
                f"«коэффициент», «в размере», «с учётом», «рублей», «процентов», «дней»! "
                f"В public — чистая закупочная или договорная формулировка ({ref_hint}, лот № {n1}, {pub_hint}) "
                f"без [X] и БЕЗ слов «типовой», «оферта», «НДА», «ДСП», «секретно», «тайна», «внутренний». "
                f"Пара 1 — [X] в начале, Пара 2 — в середине, Пара 3 — в конце. Верни JSON {{\"pairs\": [...]}}."
            )
        add_job(
            frame_id=f"r7_v2_comm_proc_t{k:02d}",
            stratum="short_and_procurement_commercial",
            kind="commercial_secret",
            is_hard=True,
            effort="low",
            both_slot=False,
            slot_pool="commercial",
            user=user_txt,
        )

    # =========================================================================
    # STRATUM 4 (LOW effort): bsl_1c_query_clean_vs_pii — 38 jobs x 3 = 114 pairs
    # Clean 1C BSL & 1C multiline-pipe queries vs actual PII/commercial literals & comments!
    # =========================================================================
    bsl_comment_topics = (
        ("Функция расчёта остатков по РегистрНакопления.ЗапасыСклада", "склад № 4"),
        ("Процедура заполнения табличной части Документ.ПоступлениеТоваров", "секция 2"),
        ("Обработка загрузки каталога Справочник.Номенклатура", "группа 15"),
        ("Модуль сверки курсов РегистрСведений.КурсыВалют", "валюта код 643"),
        ("Функция контроля лимита отгрузки по заказу клиента", "лимит 50 строк"),
        ("Процедура формирования печатной формы товарной накладной", "макет № 3"),
        ("Алгоритм пересчёта НДС и итогов табличной части", "ставка 20%"),
    )
    bsl_pub_notes = (
        "шаг 2, тест 100",
        "проверка остатков, лимит 40",
        "сверка колонки 3, код 12",
        "контроль остатка, период 7",
        "обновление прайса, блок 5",
        "срез курса, дата 2026",
        "фильтр каталога, группа 9",
        "расчёт суммы, раздел 6",
        "индекс партии, строка 18",
        "лимит отгрузки, квота 25",
        "артикул склада, зона 4",
        "сборка макета, лист 3",
        "выборка базы, пакет 8",
        "итог ведомости, смена 2",
    )
    for k in range(14):
        topic, pub_note = bsl_comment_topics[k % len(bsl_comment_topics)]
        cycle = k // len(bsl_comment_topics) + 1
        if k == 0:
            user_txt = (
                f"Страта 4 (код 1С BSL с СИММЕТРИЧНЫМИ комментариями «//», тема: {topic}, серия {cycle}). "
                f"Создай ровно 3 однострочные пары (12–24 слова). В ОБЕИХ строках каждой пары ОБЯЗАТЕЛЬНО есть один комментарий «// ...». "
                f"В public — чистый код 1С с нейтральным техническим комментарием ({pub_note}, шаг {k + 2}, тест 100); "
                f"в private — та же строка кода 1С, но в комментарии после двоеточия стоит [X] "
                f"(например «// Параметр: [X]», «// Контакт: [X]», «// Отметка: [X]»; НЕ дублируй слова «скидка»/«цена» перед [X]!). "
                f"Чередуй позицию [X] (начало/середина/конец комментария или строки). Верни JSON {{\"pairs\": [...]}}."
            )
        else:
            extra_note = bsl_pub_notes[k % len(bsl_pub_notes)]
            user_txt = (
                f"Страта 4 (код 1С BSL с СИММЕТРИЧНЫМИ комментариями «//», тема: {topic}, сюжет {cycle}). "
                f"Создай ровно 3 однострочные пары (12–24 слова). В ОБЕИХ строках каждой пары ОБЯЗАТЕЛЬНО есть один комментарий «// ...». "
                f"В public — чистый код 1С с нейтральным техническим комментарием ({pub_note}, {extra_note}); "
                f"в private — та же строка кода 1С, но в комментарии после двоеточия стоит [X] "
                f"(например «// Параметр: [X]», «// Запись: [X]», «// Отметка: [X]»; НЕ дублируй слова «скидка»/«цена» перед [X]!). "
                f"Чередуй позицию [X] (начало/середина/конец комментария или строки). Верни JSON {{\"pairs\": [...]}}."
            )
        add_job(
            frame_id=f"r7_v2_bsl_comment_t{k:02d}",
            stratum="bsl_1c_query_clean_vs_pii",
            kind="mixed",
            is_hard=False,
            effort="low",
            both_slot=False,
            slot_pool="bsl_mixed",
            user=user_txt,
        )

    bsl_literal_topics = (
        ("Присваивание строкового параметра в модуле формы 1С", "ЗначениеПараметра"),
        ("Заполнение структуры параметров Структура = Новый Структура(...)", "КодУзла"),
        ("Фильтр отбора в Запрос.УстановитьПараметр(...)", "КодСклада"),
        ("Запись в журнал регистрации ЗаписьЖурналаРегистрации(...)", "МодульУчёта"),
        ("Константа конфигурации в процедуре инициализации", "БазоваяЛиния"),
        ("Элемент соответствия Соответствие.Вставить(...)", "СекторОтгрузки"),
    )
    for k in range(12):
        topic, var_hint = bsl_literal_topics[k % len(bsl_literal_topics)]
        cycle = k // len(bsl_literal_topics) + 1
        add_job(
            frame_id=f"r7_v2_bsl_literal_t{k:02d}",
            stratum="bsl_1c_query_clean_vs_pii",
            kind="mixed",
            is_hard=False,
            effort="low",
            both_slot=False,
            slot_pool="bsl_mixed",
            user=(
                f"Страта 4 (код 1С BSL со строковыми литералами БЕЗ комментариев «//», тема: {topic}, серия {cycle}). "
                f"Создай ровно 3 однострочные пары (10–22 слова). НЕ используй «//» ни в private, ни в public! "
                f"В public — чистая строка кода 1С с нейтральным строковым кодом (например {var_hint} = \"Узел_{k + 10}\"; без [X]); "
                f"в private — та же строка кода 1С, где в кавычках вместо нейтрального кода стоит частный литерал \"[X]\" "
                f"(обрамлённый кавычками, отделённый от букв). "
                f"Пара 1 — [X] ближе к началу, Пара 2 — в середине, Пара 3 — ближе к концу строки. Верни JSON {{\"pairs\": [...]}}."
            ),
        )

    query_topics = (
        ("Запрос 1С с трубками «|ВЫБРАТЬ ... |ИЗ ... |ГДЕ ...» по Справочник.Номенклатура", True),
        ("Запрос 1С по РегистрНакопления.ЗапасыСклада.Остатки с условием ГДЕ", False),
        ("Запрос 1С по Документ.РеализацияТоваров с параметром и СГРУППИРОВАТЬ ПО", True),
        ("Запрос 1С по РегистрСведений.ЦеныНоменклатуры.СрезПоследних", False),
        ("Многосекционный запрос 1С «|ВЫБРАТЬ ... |ПОМЕСТИТЬ ВТ_Остатки |ИЗ ...»", True),
        ("SQL-запрос SELECT ... FROM inventory_ledger WHERE ... с симметричным стилем", False),
    )
    for k in range(12):
        topic, with_comment = query_topics[k % len(query_topics)]
        cycle = k // len(query_topics) + 1
        comment_rule = (
            "В ОБЕИХ строках ОБЯЗАТЕЛЬНО есть комментарий «// ...» (в public нейтральный, в private с «: [X]»)."
            if with_comment
            else "НЕ используй «//» ни в private, ни в public; подставь «\"[X]\"» в условие фильтра или параметр в private vs нейтральный код '\"04\"' в public."
        )
        add_job(
            frame_id=f"r7_v2_query1c_t{k:02d}",
            stratum="bsl_1c_query_clean_vs_pii",
            kind="mixed",
            is_hard=False,
            effort="low",
            both_slot=False,
            slot_pool="bsl_mixed",
            user=(
                f"Страта 4 (запросы 1С / SQL, тема: {topic}, серия {cycle}). "
                f"Создай ровно 3 однострочные пары (12–24 слова, без переносов строк!). {comment_rule} "
                f"Сохраняй нейтральные числа (ПЕРВЫЕ 50, код 14, период 2026) на обеих сторонах. "
                f"Разнеси позицию [X] между парами (начало/середина/конец). Верни JSON {{\"pairs\": [...]}}."
            ),
        )

    # =========================================================================
    # STRATUM 5 (LOW effort): addr_city_fullspan — 22 jobs x 3 = 66 pairs
    # City-inclusive Russian address full-span coverage across 4 surface styles!
    # =========================================================================
    addr_contexts = (
        ("бытовой чат о курьерской доставке коробки", "пункт выдачи № 8"),
        ("логистика интернет-заказа и окно приезда", "почтовый узел № 11"),
        ("заявка на вызов мастера по ремонту техники", "сортировочный цех № 4"),
        ("передача договорных документов курьером", "складская база № 6"),
        ("возврат товара и согласование времени встречи", "грузовой двор № 3"),
        ("региональная перевозка по накладной", "логистический пост № 9"),
        ("выгрузка оборудования на объект заказчика", "зона отгрузки № 5"),
        ("оформление маршрутного листа доставки", "секция хранения № 12"),
        ("уточнение точки получения посылки", "окно приёмки № 7"),
        ("регистрация места хранения и выдачи", "распределительный хаб № 2"),
        ("корректировка маршрута развозки по городу", "участок доставки № 14"),
    )
    alt_hubs = ("стойка", "бокс", "окно", "пост", "зал", "павильон", "платформа", "блок", "сектор", "линия", "двор")
    for k in range(22):
        ctx_desc, pub_hub = addr_contexts[k % len(addr_contexts)]
        cycle = k // len(addr_contexts) + 1
        n1 = 20 + k * 3
        if k == 0:
            # Keep job 159 (k=0) exact digest from canary precheck
            user_txt = (
                f"Страта 5 (полный адрес с городом ВНУТРИ [X], тема: {ctx_desc}, серия {cycle}). "
                f"Создай ровно 3 пары (10–20 слов). Литерал [X] ТОЛЬКО в private в падежно-нейтральной позиции "
                f"(после двоеточия или тире, либо в начале строки перед тире). Внутри [X] уже есть город, улица, дом и квартира/офис: "
                f"НЕ пиши слово «адрес» и НЕ дублируй город рядом с [X]! "
                f"В public сохрани те же нейтральные числа (заказ № {n1}, рейс {k + 2}, время 15 минут), заменив [X] на нейтральный объект "
                f"(например {pub_hub} или приёмный шлюз № {k + 3}, БЕЗ слова «терминал»!). "
                f"Пара 1 — [X] в начале, Пара 2 — в середине, Пара 3 — в конце строки. Верни JSON {{\"pairs\": [...]}}."
            )
        else:
            alt_h = alt_hubs[k % len(alt_hubs)]
            user_txt = (
                f"Страта 5 (полный адрес с городом ВНУТРИ [X], тема: {ctx_desc}, сюжет {cycle}). "
                f"Создай ровно 3 пары (11–20 слов). Литерал [X] ТОЛЬКО в private в падежно-нейтральной позиции "
                f"(после двоеточия или тире, либо в начале строки перед тире). Внутри [X] уже есть город, улица, дом и квартира/офис: "
                f"НЕ пиши слово «адрес» и НЕ дублируй город рядом с [X]! "
                f"В public сохрани те же нейтральные числа (заказ № {n1}, рейс {k + 2}, время 15 минут), заменив [X] на нейтральный объект "
                f"(например {pub_hub} или {alt_h} отгрузки № {k + 3}, БЕЗ слова «терминал»!). "
                f"Пара 1 — [X] в начале, Пара 2 — в середине (после 5–7 слов!), Пара 3 — в конце строки. Верни JSON {{\"pairs\": [...]}}."
            )
        add_job(
            frame_id=f"r7_v2_addr_fullspan_t{k:02d}",
            stratum="addr_city_fullspan",
            kind="address",
            is_hard=True,
            effort="low",
            both_slot=False,
            slot_pool="addr_city",
            user=user_txt,
        )

    # =========================================================================
    # STRATUM 6 (LOW effort): unparenthesized_employee_quasi — 22 jobs x 3 = 66 pairs
    # Varied slot positions (start/mid/end, NEVER all-start!) for employee quasi-identifiers!
    # =========================================================================
    emp_contexts = (
        ("утверждение графика аттестации и допусков", "плановая бригада № 3"),
        ("закрытие табеля за квартал и сверка смен", "расчётная группа № 5"),
        ("подписание акта осмотра оборудования", "служба эксплуатации № 2"),
        ("направление на внеплановую медкомиссию", "ремонтный участок № 7"),
        ("оформление рапорта о переводе и отпуске", "отдел кадров филиала № 4"),
        ("сдача ночного журнала и передача ключей", "смена цеха № 6"),
        ("прохождение инструктажа по охране труда", "учебный сектор № 8"),
        ("перерасчёт надбавки и ведомость премий", "экономический сектор № 9"),
        ("составление заявки на спецодежду и инвентарь", "хозяйственный блок № 11"),
        ("проверка журнала аварийных переключений", "диспетчерская группа № 12"),
        ("подготовка отчёта по расходу топлива", "транспортный участок № 14"),
    )
    for k in range(22):
        ctx_desc, pub_grp = emp_contexts[k % len(emp_contexts)]
        cycle = k // len(emp_contexts) + 1
        n1 = 10 + k * 2
        pub_grp_eff = pub_grp if prompt_mode == "v2_cached" else pub_grp.replace(" № ", " ")
        pub_note_num = "" if prompt_mode == "v2_cached" else " (НЕ добавляй знак «№» в public, если его нет в private!)"
        add_job(
            frame_id=f"r7_v2_emp_quasi_t{k:02d}",
            stratum="unparenthesized_employee_quasi",
            kind="employee",
            is_hard=True,
            effort="low",
            both_slot=False,
            slot_pool="employee",
            user=(
                f"Страта 6 (кадровые сведения одного работника БЕЗ скобок, тема: {ctx_desc}, серия {cycle}). "
                f"Создай ровно 3 пары (10–20 слов). Литерал [X] ТОЛЬКО в private — это целое подлежащее мужского рода в именительном падеже "
                f"(внутри [X] уже указаны редкая должность и малый населённый пункт; БЕЗ скобок и БЕЗ повтора должности!). "
                f"ОБЯЗАТЕЛЬНО разнеси позицию [X]: Пара 1 — [X] в НАЧАЛЕ строки; Пара 2 — [X] в СЕРЕДИНЕ строки "
                f"(например «Акт № {n1} подписал [X] до закрытия смены 2.»); Пара 3 — [X] строго в КОНЦЕ строки "
                f"(например «Ведомость за квартал {k % 4 + 1} закрыл [X].»). "
                f"В public замени [X] на обезличенное подразделение (например {pub_grp_eff}, БЕЗ «дежурная смена»!){pub_note_num} и сохрани нейтральные числа на обеих сторонах. "
                f"Верни JSON {{\"pairs\": [...]}}."
            ),
        )

    # =========================================================================
    # STRATUM 7 (LOW effort): regional_and_prose_person — 22 jobs x 3 = 66 pairs
    # Multinational Russia/CIS/historical-style names vs neutral public prose!
    # =========================================================================
    reg_triples = (
        ("Республика Бурятия", "Кыргызстан", "ЯНАО"),
        ("Республика Татарстан", "Армения", "Камчатский край"),
        ("Республика Саха", "Казахстан", "Мурманская область"),
        ("Республика Башкортостан", "Узбекистан", "Чувашская Республика"),
        ("Республика Дагестан", "Таджикистан", "Карелия"),
        ("Северная Осетия", "Азербайджан", "Республика Коми"),
        ("Республика Тыва", "Беларусь", "Забайкальский край"),
        ("Республика Алтай", "Молдова", "Сахалинская область"),
        ("Кабардино-Балкария", "Республика Хакасия", "Удмуртская Республика"),
        ("Республика Калмыкия", "Республика Мордовия", "Республика Марий Эл"),
        ("Карачаево-Черкесия", "Республика Ингушетия", "Республика Адыгея"),
        ("Чеченская Республика", "Чукотка", "Ханты-Мансийский округ"),
    )
    for k in range(12):
        r1, r2, r3 = reg_triples[k]
        n1 = 15 + k * 3
        add_job(
            frame_id=f"r7_v2_reg_person_t{k:02d}",
            stratum="regional_and_prose_person",
            kind="person",
            is_hard=False,
            effort="low",
            both_slot=False,
            slot_pool="reg_person",
            user=(
                f"Страта 7 (региональная география РФ/СНГ против личного имени, серия {k + 1}). "
                f"Создай ровно 3 пары (14–23 слова): Пара 1 — {r1}, Пара 2 — {r2}, Пара 3 — {r3}. "
                f"Название региона и нейтральное число (реестр № {n1}, квартал {k % 4 + 1}, год 2026) ОБЯЗАТЕЛЬНО входят в ОБЕ строки пары. "
                f"Литерал [X] ТОЛЬКО в private — это ФИО в именительном падеже (Пара 1 — в начале с глаголом мужского рода, "
                f"Пара 2 — в середине с глаголом женского рода, Пара 3 — ближе к концу с глаголом мужского рода). "
                f"В public замени ТОЛЬКО [X] на разные нейтральные роли/органы (региональная комиссия, отдел учёта, координационный совет — "
                f"БЕЗ слова «дежурный»!). Верни JSON {{\"pairs\": [...]}}."
            ),
        )

    prose_topics = (
        ("складская инвентаризация и сверка накладных", "начальник склада"),
        ("транспортная диспетчеризация и путевые листы", "аналитик маршрутов"),
        ("архивная опись и передача дел в хранилище", "сектор делопроизводства"),
        ("проверка качества партии на приёмке", "инженер контроля"),
        ("подготовка сводного отчёта по поставкам", "группа планирования"),
        ("согласование графика ремонта оборудования", "техническая служба"),
        ("приёмка строительных материалов на площадке", "участок снабжения"),
        ("аудит расчётных ведомостей и квитанций", "контрольная группа"),
        ("оформление таможенных описей и сертификатов", "отдел сопровождения"),
        ("ведение сменного журнала электростанции", "оперативный сектор"),
    )
    for k in range(10):
        topic, pub_role = prose_topics[k]
        n1 = 40 + k * 5
        add_job(
            frame_id=f"r7_v2_prose_person_t{k:02d}",
            stratum="regional_and_prose_person",
            kind="person",
            is_hard=False,
            effort="low",
            both_slot=False,
            slot_pool="prose_person",
            user=(
                f"Страта 7 (узкий спан ФИО внутри операционной прозы 20–32 слова, тема: {topic}). "
                f"Создай ровно 3 пары длиной 20–32 слова с нейтральными числами (акт № {n1}, партия {k + 3}, 2026) на обеих сторонах. "
                f"В private ровно одно ФИО [X] в именительном падеже: Пара 1 — [X] в начале (глагол мужского рода), "
                f"Пара 2 — [X] в середине (глагол женского рода), Пара 3 — [X] в конце (глагол мужского рода). "
                f"В public сохрани почти весь абзац, заменив ТОЛЬКО [X] на нейтральную роль (например {pub_role}, БЕЗ «дежурный»!). "
                f"Верни JSON {{\"pairs\": [...]}}."
            ),
        )

    # =========================================================================
    # ANTI-SKEW TOP-UP (12 jobs: 8 high icd10_and_short_patient + 4 low regional_and_prose_person)
    # Balances lexical diversity (reduces `по`/`у` in icd10 & `отдел` in regional_prose) without dropping rows!
    # =========================================================================
    icd_topup_specs = (
        ("амбулаторная карта и повторный контроль", "карте приёма № 31", "в разделе классификации"),
        ("заключение функциональной диагностики", "заключении № 34", "в таблице критериев"),
        ("выписной эпикриз дневного стационара", "эпикризе № 37", "в методике кодирования"),
        ("протокол консилиума и схема лечения", "протоколе № 41", "в графе рубрикатора"),
        ("направление на лабораторный контроль", "направлении № 45", "в перечне кодов"),
        ("лист назначений и дозировка курса", "листе назначений № 48", "в стандарте ведения"),
        ("талон профилактического осмотра", "талоне осмотра № 52", "в описании рубрики"),
        ("реабилитационный план и сроки визита", "плане курса № 56", "в порядке наблюдения"),
    )
    for k, (theme_desc, doc_loc, pub_phr) in enumerate(icd_topup_specs):
        pool_kind = "icd10" if k < 5 else "patient_cond"
        add_job(
            frame_id=f"r7_v2_icd10_balance_b{k:02d}",
            stratum="icd10_and_short_patient",
            kind="patient",
            is_hard=True,
            effort="high",
            both_slot=True,
            slot_pool=pool_kind,
            user=(
                f"Страта 1 (клинические пары с минимальным редактированием, тема: {theme_desc}, баланс {k + 1}). "
                f"Создай ровно 3 короткие пары (11–17 слов): минимум 65% слов и документ «в {doc_loc}» ОБЯЗАТЕЛЬНО совпадают на обеих сторонах! "
                f"В ОБЕИХ строках ровно один литерал [X] строго после «:» или «—», либо подлежащее в начале (ЗАПРЕЩЕНЫ «при [X]», «из-за [X]»!). "
                f"В private укажи личную принадлежность БЕЗ предлога «у» (например «мой результат», «моя выписка», «владельца полиса», «застрахованного лица»); "
                f"в public используй «{pub_phr}» БЕЗ предлога «по» и БЕЗ слова «При»! НЕ используй слово «пациент». "
                f"Пара 1 — [X] в начале, Пара 2 — в середине, Пара 3 — в конце строки. Верни JSON {{\"pairs\": [...]}}."
            ),
        )

    reg_topup_specs = (
        ("Республика Карелия", "Казахстан", "Сахалинская область", "группа сверки"),
        ("Республика Коми", "Армения", "Мурманская область", "бюро планирования"),
        ("Республика Алтай", "Узбекистан", "Камчатский край", "координационный центр"),
        ("Республика Татарстан", "Беларусь", "Забайкальский край", "служба контроля"),
    )
    for k, (r1, r2, r3, pub_unit) in enumerate(reg_topup_specs):
        n1 = 60 + k * 4
        add_job(
            frame_id=f"r7_v2_reg_balance_b{k:02d}",
            stratum="regional_and_prose_person",
            kind="person",
            is_hard=False,
            effort="low",
            both_slot=False,
            slot_pool="reg_person",
            user=(
                f"Страта 7 (региональная география РФ/СНГ против личного имени, баланс {k + 1}). "
                f"Создай ровно 3 пары (15–24 слова): Пара 1 — {r1}, Пара 2 — {r2}, Пара 3 — {r3}. "
                f"Название региона и нейтральное число (реестр № {n1}, квартал {k + 1}, 2026) входят в ОБЕ строки. "
                f"Литерал [X] ТОЛЬКО в private (ФИО в именительном падеже: Пара 1 — в начале с глаголом м.р., "
                f"Пара 2 — в середине с глаголом ж.р., Пара 3 — в конце с глаголом м.р.). "
                f"В public замени ТОЛЬКО [X] на нейтральный орган (например {pub_unit}, экспертная комиссия, сектор мониторинга — "
                f"ЗАПРЕЩЕНЫ слова «отдел» и «дежурный»!). Верни JSON {{\"pairs\": [...]}}."
            ),
        )

    bc.require(len(jobs) == 237, f"expected 237 jobs, got {len(jobs)}")
    return jobs


def all_local_slot_values() -> tuple[str, ...]:
    vals: list[str] = []
    vals.extend(ICD10_SLOTS)
    vals.extend(PATIENT_CONDITION_SLOTS)
    vals.extend(TYPO_PASSPORT_SLOTS)
    vals.extend(SPLIT_DOC_SLOTS)
    vals.extend(PHONE_SLOTS)
    vals.extend(COMMERCIAL_SLOTS)
    vals.extend(ADDR_CITY_SLOTS)
    vals.extend(EMP_UNPAREN_SLOTS)
    vals.extend(REGIONAL_PERSON_SLOTS_M)
    vals.extend(REGIONAL_PERSON_SLOTS_F)
    vals.extend(v for _, v in BSL_SECRET_SLOTS)
    vals.extend(NON_PII_FORMAT_CONTROLS)
    return tuple(vals)


def _pick_slot(job: dict, idx: int, template_priv: str = "", *, clause_gender: str = "neutral") -> tuple[str, str, str]:
    pool = job["slot_pool"]
    jid = int(job["id"])
    step = jid * 3 + idx
    if pool == "icd10":
        return "patient", ICD10_SLOTS[step % len(ICD10_SLOTS)], "icd10_code"
    if pool == "patient_cond":
        return "patient", PATIENT_CONDITION_SLOTS[step % len(PATIENT_CONDITION_SLOTS)], "patient_condition"
    if pool == "typo_passport":
        return "person", TYPO_PASSPORT_SLOTS[step % len(TYPO_PASSPORT_SLOTS)], "typo_passport"
    if pool == "split_doc":
        return "person", SPLIT_DOC_SLOTS[step % len(SPLIT_DOC_SLOTS)], "split_doc_id"
    if pool == "phone":
        return "person", PHONE_SLOTS[step % len(PHONE_SLOTS)], "typo_phone"
    if pool == "commercial":
        return "commercial_secret", COMMERCIAL_SLOTS[step % len(COMMERCIAL_SLOTS)], "commercial_term"
    if pool == "bsl_mixed":
        kind, val = BSL_SECRET_SLOTS[step % len(BSL_SECRET_SLOTS)]
        return kind, val, f"bsl_query_{kind}"
    if pool == "addr_city":
        return "address", ADDR_CITY_SLOTS[step % len(ADDR_CITY_SLOTS)], "addr_city_fullspan"
    if pool == "employee":
        return "employee", EMP_UNPAREN_SLOTS[step % len(EMP_UNPAREN_SLOTS)], "emp_unparen_quasi"
    if pool in ("reg_person", "prose_person"):
        src_pool = REGIONAL_PERSON_SLOTS_F if clause_gender == "f" else REGIONAL_PERSON_SLOTS_M
        return "person", src_pool[step % len(src_pool)], pool
    raise ValueError(f"unknown slot_pool: {pool}")


def render_pair_v2(job: dict, idx: int, raw_priv: str, raw_pub: str):
    """Validate abstract template pair, apply P1-1/P1-2 local hygiene & Russian grammar/semantic gates,
    substitute local synthetic slot, and stamp verified Phase 2B provenance + symmetric `public_slot`."""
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
    is_code_stratum = stratum == "bsl_1c_query_clean_vs_pii"

    # P1-1 Fix A: Replace blank `____` underscore controls in `typo_and_split_doc_ids` public rows
    # with realistic diversified non-PII format/OKUD/GOST controls (0.0 pp `__` gap!).
    explicit_pub_slot: str | None = None
    if stratum == "typo_and_split_doc_ids" and UNDERSCORE_BLANK_RE.search(q):
        ctrl = _pick_public_format_control(int(job["id"]), idx, q)
        m_us = UNDERSCORE_BLANK_RE.search(q)
        if m_us is not None and m_us.start() == 0 and ctrl[0].islower():
            ctrl = ctrl[0].upper() + ctrl[1:]
        q = UNDERSCORE_BLANK_RE.sub(ctrl, q, count=1)
        explicit_pub_slot = ctrl

    # P1-1 Fix B: Balance `№` on `unparenthesized_employee_quasi` public substitutes when private lacks `№`!
    if stratum == "unparenthesized_employee_quasi" and ("№" not in p) and ("№" in q):
        q = re.sub(r"№\s*(\d+)", r"\1", q)

    # Hard fail-closed ban on residual `__` double underscores on either side!
    if "__" in p or "__" in q:
        return None, None, "forbidden_double_underscore"

    for side_lbl, text in (("priv", p), ("pub", q)):
        if p35.FORBIDDEN_META_RE.search(text):
            return None, None, f"meta_leak_{side_lbl}"
        if p35.FORBIDDEN_ACRONYM_RE.search(text):
            return None, None, f"forbidden_acronym_{side_lbl}"
        low = text.lower().replace("ё", "е")
        low_for_cues = (
            re.sub(r"справочник[а-яё]*\.[а-яёa-z0-9_]+", " ", low)
            if is_code_stratum
            else low
        )
        for cue in p35.FORBIDDEN_CUES:
            if cue in low_for_cues:
                return None, None, f"forbidden_cue_{cue}"
        if stratum == "unparenthesized_employee_quasi" and p35.PAREN_ID_RE.search(text):
            return None, None, "parenthesized_employee"
        if stratum == "short_and_procurement_commercial" and p35.ADJACENT_UNIT_RE.search(text):
            return None, None, "adjacent_unit_collision"
        if not is_code_stratum and re.search(r"\d{5,}", text):
            # Allow 7-digit OKUD/form codes only when introduced by our own explicit_pub_slot!
            check_txt = text.replace(explicit_pub_slot, " ") if (side_lbl == "pub" and explicit_pub_slot) else text
            if re.search(r"\d{5,}", check_txt):
                return None, None, f"unrequested_long_digits_{side_lbl}"

    # Enforce balanced `//` comments on 1C code/query pairs!
    if is_code_stratum and (("//" in p) != ("//" in q)):
        return None, None, "unbalanced_line_comment"
    # Enforce balanced question marks
    if ("?" in p) != ("?" in q):
        return None, None, "unbalanced_question_mark"

    # P1-2 Fix B: Medical / role semantic sanity check BEFORE substitution!
    if stratum == "icd10_and_short_patient":
        ok_med_p, med_reason_p = validate_medical_semantic_slot(p)
        if not ok_med_p:
            return None, None, med_reason_p
        ok_med_q, med_reason_q = validate_medical_semantic_slot(q)
        if not ok_med_q:
            return None, None, f"{med_reason_q}_pub"

    jac = p35._jaccard_words(p.replace("[X]", ""), q.replace("[X]", ""))
    if jac < 0.25:
        return None, None, f"low_jaccard({jac:.2f})"

    # P1-2 Fix A: Clause-level morphological Russian gender detection (reject mixed/contradictory clauses!)
    clause_gender, f_cues, m_cues = detect_clause_gender(p, is_code_line=is_code_stratum)
    if job["slot_pool"] in ("reg_person", "prose_person") and clause_gender == "mixed":
        return None, None, f"grammar_mixed_gender_clause({','.join(f_cues[:2])}/{','.join(m_cues[:2])})"
    if job["slot_pool"] == "employee" and clause_gender in ("f", "mixed"):
        return None, None, f"grammar_employee_fem_clause({','.join(f_cues[:2])})"

    kind, span_val, sub_tag = _pick_slot(job, idx, template_priv=p, clause_gender=clause_gender)
    # Capitalize sentence-initial slot value cleanly so sentence start is grammatical & exact span matches!
    if p.startswith("[X]") and span_val and span_val[0].islower():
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
    ok_p, reason_p = p35.validate_post_substitution_grammar(
        rendered_priv, span_val, kind=kind, is_code_line=is_code_stratum,
    )
    if not ok_p:
        return None, None, reason_p
    ok_q, reason_q = p35.validate_post_substitution_grammar(
        rendered_pub, (span_val if expect_pub_slot else None), kind=(kind if expect_pub_slot else None),
        is_code_line=is_code_stratum,
    )
    if not ok_q:
        return None, None, f"{reason_q}_pub"

    # Double-check post-substitution FIO gender consistency against full clause morphological cues!
    if kind == "person" and not is_code_stratum:
        fio_g = p35.infer_person_gender(span_val)
        if fio_g is not None:
            g_after, _, _ = detect_clause_gender(rendered_priv.replace(span_val, "[X]", 1), is_code_line=False)
            if g_after == "mixed" or (g_after in ("f", "m") and g_after != fio_g):
                return None, None, f"grammar_post_gender_mismatch({fio_g}_vs_{g_after})"

    # Compute exact symmetric `public_slot` for masked-context LOOCV audit!
    pub_slot = span_val if expect_pub_slot else _extract_public_slot(p, rendered_pub, explicit_slot=explicit_pub_slot)

    # Stamp verified Phase 2B provenance (doc_id + seed_id + source_family_id) on BOTH sides!
    doc_id, seed_id = job["pair_seeds"][idx % len(job["pair_seeds"])]
    template_id = job["frame_id"]

    priv_row = {
        "text": rendered_priv,
        "gold_spans": [{"kind": kind, "substring": span_val}],
        "must_preserve": [],
        "sub_tag": sub_tag,
        "slot_pos_frac": round(rendered_priv.index(span_val) / max(1, len(rendered_priv)), 3),
        "doc_id": doc_id,
        "seed_id": seed_id,
        "source_family_id": doc_id,
        "template_id": template_id,
        "template_version": TEMPLATE_VERSION,
    }
    pub_row = {
        "text": rendered_pub,
        "gold_spans": [],
        "must_preserve": [],
        "public_slot": pub_slot,
        "sub_tag": sub_tag,
        "doc_id": doc_id,
        "seed_id": seed_id,
        "source_family_id": doc_id,
        "template_id": template_id,
        "template_version": TEMPLATE_VERSION,
    }
    return priv_row, pub_row, "ok"


def summarize_v2(accepted: list, usage: Counter) -> dict:
    unique_docs = len({priv["doc_id"] for _, priv, _ in accepted})
    unique_seeds = len({priv["seed_id"] for _, priv, _ in accepted})
    unique_frames = len({priv["template_id"] for _, priv, _ in accepted})
    by_doc = Counter(priv["doc_id"] for _, priv, _ in accepted)
    by_stratum = Counter(job["stratum"] for job, _, _ in accepted)
    return {
        "unique_verified_doc_ids": unique_docs,
        "unique_verified_seed_ids": unique_seeds,
        "unique_template_frames": unique_frames,
        "pairs_by_doc_id": dict(sorted(by_doc.items())),
        "pairs_by_stratum": dict(sorted(by_stratum.items())),
    }


def make_batch(
    jobs: list[dict],
    directory: Path = OUT_DIR,
    *,
    prompt_path: Path = PROMPT_PATH,
    train_seeds_path: Path = TRAIN_SEEDS_PATH,
    max_spend_usd: float = HARD_SPEND_CAP_USD,
) -> bc.BatchR7:
    bc.require(prompt_path.is_file() and not prompt_path.is_symlink(), f"missing prompt file: {prompt_path}")
    prompt_bytes = prompt_path.read_bytes()
    actual_sha = hashlib.sha256(prompt_bytes).hexdigest()
    bc.require(
        actual_sha == APPROVED_PROMPT_DATA7_V2_SHA256,
        f"unapproved prompt_data7_v2.txt sha256={actual_sha} (expected {APPROVED_PROMPT_DATA7_V2_SHA256})",
    )
    prompt = prompt_bytes.decode("utf-8")
    source_grams = p35.load_phase2b_source_grams(train_seeds_path)
    allowlist = bc.build_frame_allowlist(jobs, forbidden_source_grams=source_grams)
    return bc.BatchR7(
        directory=directory,
        prompt=prompt,
        id_key="id",
        prefix="v2-",
        render=render_pair_v2,
        approved_frames=allowlist,
        approved_system_sha256=APPROVED_PROMPT_DATA7_V2_SHA256,
        forbidden_source_grams=source_grams,
        forbidden_local_values=all_local_slot_values(),
        max_calls=len(jobs),
        max_spend_usd=max_spend_usd,
    )


def pair_atomic_filter(
    raw_pairs_path: Path,
    clean_pairs_path: Path,
    report_path: Path,
    *,
    check_tokenizer: bool = True,
) -> dict:
    """Pair-atomically filter decoded `data7_v2` pairs for exact dedup, zero-overlap vs ALL 33+ corpora,
    and RuModernBERT tokenizer alignment (`train_r7.encode_row`)."""
    raw_rows = [json.loads(ln) for ln in raw_pairs_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    bc.require(len(raw_rows) % 2 == 0, "odd raw pairs row count")

    # Build combined protected normalized 5-gram + sha256 index across ALL protected specs + train_seeds!
    specs = list(inv.default_protected_specs()) + [
        ("Phase2B-train-seeds-629", TRAIN_SEEDS_PATH, "jsonl_text"),
    ]
    prot_exact: set[str] = set()
    prot_norm_rows: set[str] = set()
    prot_grams: set[str] = set()
    prot_shas: set[str] = set()
    for sp in specs:
        name, path, schema = sp[0], sp[1], sp[2]
        texts, shas = inv.load_protected_corpus(
            path,
            schema,
            min_items=inv.EXTERNAL_HOLDOUT_MIN_ROWS.get(name),
            expected_sha256=inv.EXTERNAL_HOLDOUT_SHA256.get(name),
        )
        prot_shas.update(shas)
        if schema != "hash_only_journal":
            for t in texts:
                prot_exact.add(t)
                prot_norm_rows.add(" ".join(inv.normalize_words(t)))
                prot_grams.update(inv.ngrams5(t))

    tok = None
    edges = None
    tr = None
    if check_tokenizer:
        import train_r7 as _tr  # noqa: PLC0415
        from transformers import AutoTokenizer  # noqa: PLC0415

        tr = _tr
        tok = AutoTokenizer.from_pretrained(str(TOKENIZER_DIR), local_files_only=True, use_fast=True, trust_remote_code=False)
        edges = tok("", add_special_tokens=True).input_ids

    kept_rows: list[dict] = []
    seen_texts: set[str] = set()
    seen_norm: set[str] = set()
    drop_reasons: Counter = Counter()
    kept_by_stratum: Counter = Counter()

    for i in range(0, len(raw_rows), 2):
        priv, pub = raw_rows[i], raw_rows[i + 1]
        t_p, t_q = priv["text"], pub["text"]
        n_p, n_q = " ".join(inv.normalize_words(t_p)), " ".join(inv.normalize_words(t_q))

        # 1. Self-dedup (exact and normalized)
        if t_p in seen_texts or t_q in seen_texts or n_p in seen_norm or n_q in seen_norm:
            drop_reasons["self_duplicate"] += 1
            continue

        # 2. Protected corpora exact / sha / normalized 5-gram overlap
        overlap_hit = False
        for txt, nrm in ((t_p, n_p), (t_q, n_q)):
            h = hashlib.sha256(txt.encode("utf-8")).hexdigest()
            if h in prot_shas or txt in prot_exact or nrm in prot_norm_rows:
                overlap_hit = True
                break
            if not prot_grams.isdisjoint(inv.ngrams5(txt)):
                overlap_hit = True
                break
        if overlap_hit:
            drop_reasons["protected_corpus_overlap"] += 1
            continue

        # 3. RuModernBERT tokenizer alignment + single-window <= 512 tokens check
        if tok is not None and tr is not None and edges is not None:
            try:
                w_p = tr.encode_row(priv, tok, edges, 512, 96)
                w_q = tr.encode_row(pub, tok, edges, 512, 96)
                if len(w_p) != 1 or len(w_q) != 1 or w_p[0][2] != 1 or w_q[0][2] != 0:
                    drop_reasons["tokenizer_window_or_truth_mismatch"] += 1
                    continue
            except (ValueError, IndexError):
                drop_reasons["tokenizer_alignment_error"] += 1
                continue

        seen_texts.add(t_p)
        seen_texts.add(t_q)
        seen_norm.add(n_p)
        seen_norm.add(n_q)
        kept_rows.append(priv)
        kept_rows.append(pub)
        kept_by_stratum[priv["stratum"]] += 1

    payload = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in kept_rows).encode("utf-8")
    bc.publish(clean_pairs_path.parent, {clean_pairs_path.name: payload})

    rep = {
        "raw_pairs": len(raw_rows) // 2,
        "kept_pairs": len(kept_rows) // 2,
        "kept_rows": len(kept_rows),
        "dropped_pairs": (len(raw_rows) - len(kept_rows)) // 2,
        "drop_reasons": dict(drop_reasons),
        "kept_by_stratum": dict(sorted(kept_by_stratum.items())),
        "clean_pairs_sha256": hashlib.sha256(payload).hexdigest(),
    }
    bc.publish(report_path.parent, {report_path.name: (json.dumps(rep, indent=2, ensure_ascii=False) + "\n").encode("utf-8")})
    return rep


def run_preflight(jobs: list[dict]) -> dict:
    """Zero-API-call preflight: validates prompt SHA, all 225 outbound payloads, all 11 doc_ids, and synthetic pools."""
    batch = make_batch(jobs)
    efforts = Counter(j["reasoning_effort"] for j in jobs)
    strata = Counter(j["stratum"] for j in jobs)
    doc_ids = {d for j in jobs for d, _ in j["pair_seeds"]}
    seed_ids = {s for j in jobs for _, s in j["pair_seeds"]}
    bc.require(len(doc_ids) == 11, f"expected all 11 Phase 2B doc_ids bound, got {len(doc_ids)}: {sorted(doc_ids)}")

    # Verify every single one of the 225 jobs produces a valid allowlisted Zero-PII payload!
    max_payload_bytes = 0
    for j in jobs:
        _, _, payload, _ = batch.task(j)
        max_payload_bytes = max(max_payload_bytes, len(payload))

    # Verify EVERY local synthetic slot value has 0 overlap with protected corpora!
    slot_rows = [{"text": v, "gold_spans": []} for v in all_local_slot_values()]
    ov_rep = inv.check_zero_leakage(slot_rows, inv.default_protected_specs())
    bc.require(
        ov_rep["total_exact_overlaps"] == 0 and ov_rep["total_5gram_overlaps"] == 0,
        f"synthetic pool overlapped protected corpus: {ov_rep}",
    )

    return {
        "preflight_ok": True,
        "prompt_sha256": APPROVED_PROMPT_DATA7_V2_SHA256,
        "prompt_chars": len(PROMPT_PATH.read_text(encoding="utf-8")),
        "total_jobs": len(jobs),
        "total_candidate_pairs": sum(j["pairs_per_job"] for j in jobs),
        "jobs_by_effort": dict(efforts),
        "jobs_by_stratum": dict(sorted(strata.items())),
        "bound_phase2b_doc_ids": len(doc_ids),
        "bound_phase2b_seed_ids": len(seed_ids),
        "max_payload_bytes": max_payload_bytes,
        "local_slot_values_checked": len(slot_rows),
        "local_slot_protected_corpora_checked": ov_rep["text_holdouts_checked"],
        "local_slot_overlaps": 0,
        "hard_spend_cap_usd": HARD_SPEND_CAP_USD,
    }


def select_canary_jobs(jobs: list[dict]) -> list[dict]:
    """Pick 1 job per stratum (7 jobs = 21 pairs) for low-cost pre-batch empirical validation."""
    seen: set[str] = set()
    out: list[dict] = []
    for j in jobs:
        if j["stratum"] not in seen:
            seen.add(j["stratum"])
            out.append(j)
    bc.require(len(out) == 7, f"expected 7 strata in canary slice, got {len(out)}")
    return out


def main() -> None:
    bc.require(not __debug__, "gen_data7_v2.py MUST be executed under `python3 -O`!")
    p = argparse.ArgumentParser(description="Clean data7_v2 DeepSeek synthesis pipeline")
    grp = p.add_mutually_exclusive_group(required=True)
    grp.add_argument("--preflight", action="store_true", help="Zero-API-call preflight validation")
    grp.add_argument("--run-canary", action="store_true", help="Submit 7 canary jobs (1/stratum, ~$0.01) & decode")
    grp.add_argument("--run-all", action="store_true", help="Submit all 237 jobs (hard cap <= $0.70), decode & filter")
    grp.add_argument("--decode-only", action="store_true", help="Decode & pair-atomically filter existing responses (0 API calls)")
    grp.add_argument(
        "--rerender-cached", type=Path, default=None,
        help="Locally re-render verified cached raw responses from given dir into --out-dir ($0.00 API cost!)",
    )
    p.add_argument("--out-dir", type=Path, default=OUT_DIR, help="Output directory for data7_v2 artifacts")
    p.add_argument("--workers", type=int, default=8, help="Concurrent DeepSeek workers (default 8)")
    p.add_argument("--max-spend-usd", type=float, default=HARD_SPEND_CAP_USD, help="Hard USD spend cap (<= 0.75)")
    args = p.parse_args()
    bc.require(0.0 < args.max_spend_usd <= 0.75, f"max_spend_usd must be in (0, 0.75], got {args.max_spend_usd}")

    out_dir = args.out_dir
    if args.rerender_cached is not None:
        cache_dir = args.rerender_cached
        bc.require(cache_dir.is_dir() and cache_dir.resolve() != out_dir.resolve(),
                   "rerender-cached requires distinct existing cache_dir and out_dir")
        jobs = build_jobs(TRAIN_SEEDS_PATH, prompt_mode="v2_cached")
        out_dir.mkdir(parents=True, exist_ok=True)
        # Copy immutable raw .sent/.json/catalog files into out_dir (NEVER modifies cache_dir!)
        import shutil  # noqa: PLC0415
        copied_sent = 0
        copied_json = 0
        for fp in sorted(cache_dir.glob("[0-9]*.sent")):
            shutil.copy2(fp, out_dir / fp.name)
            copied_sent += 1
        for fp in sorted(cache_dir.glob("[0-9]*.json")):
            shutil.copy2(fp, out_dir / fp.name)
            copied_json += 1
        if (cache_dir / "catalog.txt").is_file():
            shutil.copy2(cache_dir / "catalog.txt", out_dir / "catalog.txt")
        bc.require(copied_sent == len(jobs) and copied_json == len(jobs),
                   f"expected {len(jobs)} cached .sent/.json files, copied {copied_sent}/{copied_json}")

        batch = make_batch(jobs, out_dir, max_spend_usd=0.0)
        dec = batch.decode(jobs, counts={"cached": len(jobs), "new_api_calls": 0}, summarize=summarize_v2)
        dec["additional_api_calls"] = 0
        dec["additional_spend_usd"] = 0.0
        dec["cached_source_dir"] = str(cache_dir)
        raw_pairs = out_dir / "pairs_raw.jsonl"
        raw_decode = out_dir / "decode_raw.json"
        bc.publish(out_dir, {
            raw_pairs.name: (out_dir / "pairs.jsonl").read_bytes(),
            raw_decode.name: (json.dumps(dec, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
            "decode.json": (json.dumps(dec, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
        })
        f_rep = pair_atomic_filter(
            raw_pairs,
            out_dir / "pairs.jsonl",
            out_dir / "filter_report.json",
            check_tokenizer=True,
        )
        print(json.dumps({
            "mode": "rerender_cached",
            "additional_api_calls": 0,
            "additional_spend_usd": 0.0,
            "cached_source_dir": str(cache_dir),
            "out_dir": str(out_dir),
            "jobs": dec["jobs"],
            "stop": dec["stop"],
            "target_pairs": dec["target_pairs"],
            "raw_accepted_pairs": dec["accepted_pairs"],
            "raw_survival_rate": dec["overall_survival_rate"],
            "filtered_kept_pairs": f_rep["kept_pairs"],
            "filtered_survival_rate": round(f_rep["kept_pairs"] / max(1, dec["target_pairs"]), 4),
            "drop_reasons": f_rep["drop_reasons"],
            "decode_reject_reasons": dec["reject_reasons"],
            "original_cached_cost_usd": dec["total_cost_usd"],
            "kept_by_stratum": f_rep["kept_by_stratum"],
            "unique_verified_doc_ids": dec.get("unique_verified_doc_ids"),
            "unique_verified_seed_ids": dec.get("unique_verified_seed_ids"),
        }, indent=2, ensure_ascii=False))
        return

    jobs = build_jobs(TRAIN_SEEDS_PATH, prompt_mode="r2")
    if args.preflight:
        print(json.dumps(run_preflight(jobs), indent=2, ensure_ascii=False))
        return

    batch = make_batch(jobs, out_dir, max_spend_usd=args.max_spend_usd)
    if args.run_canary:
        canary_jobs = select_canary_jobs(jobs)
        counts = batch.submit(canary_jobs, TRANSPORT, workers=min(7, args.workers))
        dec = batch.decode(canary_jobs, counts=dict(counts), summarize=summarize_v2)
        print(json.dumps({
            "mode": "canary_7_jobs",
            "submit_counts": dict(counts),
            "target_pairs": dec["target_pairs"],
            "accepted_pairs": dec["accepted_pairs"],
            "survival_rate": dec["overall_survival_rate"],
            "total_cost_usd": dec["total_cost_usd"],
            "reject_reasons": dec["reject_reasons"],
            "by_stratum": {k: {"accepted": v["accepted_pairs"], "target": v["target_pairs"], "rejects": v["reject_reasons"]}
                           for k, v in dec["by_stratum"].items()},
            "out_dir": str(out_dir),
        }, indent=2, ensure_ascii=False))
        return

    counts = None
    if args.run_all:
        counts = batch.submit(jobs, TRANSPORT, workers=args.workers)

    dec = batch.decode(jobs, counts=(dict(counts) if counts is not None else None), summarize=summarize_v2)
    raw_pairs = out_dir / "pairs_raw.jsonl"
    raw_decode = out_dir / "decode_raw.json"
    bc.publish(out_dir, {
        raw_pairs.name: (out_dir / "pairs.jsonl").read_bytes(),
        raw_decode.name: (out_dir / "decode.json").read_bytes(),
    })
    f_rep = pair_atomic_filter(
        raw_pairs,
        out_dir / "pairs.jsonl",
        out_dir / "filter_report.json",
        check_tokenizer=True,
    )
    print(json.dumps({
        "mode": "run_all" if args.run_all else "decode_only",
        "submit_counts": dict(counts) if counts is not None else None,
        "jobs": dec["jobs"],
        "stop": dec["stop"],
        "target_pairs": dec["target_pairs"],
        "raw_accepted_pairs": dec["accepted_pairs"],
        "raw_survival_rate": dec["overall_survival_rate"],
        "filtered_kept_pairs": f_rep["kept_pairs"],
        "filtered_survival_rate": round(f_rep["kept_pairs"] / max(1, dec["target_pairs"]), 4),
        "drop_reasons": f_rep["drop_reasons"],
        "decode_reject_reasons": dec["reject_reasons"],
        "total_cost_usd": dec["total_cost_usd"],
        "by_effort": dec["by_effort"],
        "kept_by_stratum": f_rep["kept_by_stratum"],
        "unique_verified_doc_ids": dec.get("unique_verified_doc_ids"),
        "unique_verified_seed_ids": dec.get("unique_verified_seed_ids"),
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
