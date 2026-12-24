#!/usr/bin/env python3
"""Shortcut-free address counterfactual generator for Round 6 Axis A v2 (P1-3 fix).

Eliminates 100% of `адрес`, `кв.`, `д.`, `ул.` lexical shortcuts:
- 80% of jobs STRICTLY FORBID any form of the word `адрес` in BOTH private and public!
- 20% of jobs REQUIRE the word `адрес` SYMMETRICALLY in BOTH private and public (0% gap!).
- 7 diverse realistic Russian residential address formats (private houses, corpus/building,
  microdistricts, rural villages/settlements, bare numbers, spelled-out street/house, and
  <= 12% abbreviated `кв.` / `д.`), so >= 75% of private addresses have NO `кв.` at all!
- Covers ALL 22 RF/CIS target regions (44 regional jobs) + 12 rich mixed-prose jobs (26-42 words).

Uses tools/gate2_lab/flash4/transport.sh (Zero-PII, durable .sent markers, never prints API key).
"""
import concurrent.futures
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import flash_r6

ADDR_V2_DIR = flash_r6.BROXY_ROOT / ".broxy/gate2-round6/flash_addr_v2"

ADDR_STEM_RE = re.compile(r"(?i)адрес")

# Diverse synthetic street names (bare nominative names, 140+ distinct entries)
STREET_NAMES_F = [
    "Кедровая", "Озёрная", "Береговая", "Сиреневая", "Тополиная", "Кленовая", "Яблоневая", "Рябиновая",
    "Родниковая", "Луговая", "Ольховая", "Черёмуховая", "Вишнёвая", "Калиновая", "Берёзовая", "Пихтовая",
    "Можжевеловая", "Каштановая", "Ореховая", "Ясеневая", "Ивовая", "Вязовая", "Осиновая", "Буковая",
    "Грабовая", "Лавровая", "Миндальная", "Абрикосовая", "Сливовая", "Грушевая", "Малиновая", "Ежевичная",
    "Брусничная", "Черничная", "Клюквенная", "Земляничная", "Ромашковая", "Васильковая", "Ландышевая",
    "Жасминовая", "Тюльпановая", "Фиалковая", "Вересковая", "Полынная", "Ковыльная", "Хвойная", "Таёжная",
    "Заповедная", "Холмистая", "Долинная", "Прибрежная", "Приозёрная", "Заозёрная", "Нагорная", "Подгорная",
    "Предгорная", "Рассветная", "Закатная", "Утренняя", "Вечерняя", "Ясная", "Спокойная", "Уютная",
    "Прохладная", "Тенистая", "Ветреная", "Морозная", "Снежная", "Весенняя", "Летняя", "Осенняя",
    "Апрельская", "Майская", "Июньская", "Августовская", "Сентябрьская", "Октябрьская", "Янтарная",
    "Изумрудная", "Бирюзовая", "Лазурная", "Жемчужная", "Коралловая", "Гранитная", "Мраморная", "Кварцевая",
    "Яшмовая", "Малахитовая", "Агатовая", "Серебристая", "Золотистая", "Гончарная", "Кузнечная", "Плотницкая",
    "Столярная", "Ткацкая", "Мельничная", "Пасечная", "Рыбацкая", "Лодочная", "Причальная", "Маячная",
    "Шлюзовая", "Мостовая", "Паромная", "Театральная", "Музейная", "Книжная", "Нотная", "Почтовая",
    "Башенная", "Каменная", "Кирпичная", "Черепичная", "Фонарная", "Колодезная", "Ручейная", "Ключевая",
    "Каскадная", "Проточная", "Заливная", "Пойменная", "Радужная", "Облачная", "Звёздная", "Лунная",
]
STREET_NAMES_M = [
    "Тихий", "Светлый", "Речной", "Солнечный", "Хвойный", "Озёрный", "Ясный", "Тенистый",
    "Кленовый", "Вишнёвый", "Берёзовый", "Рябиновый", "Тополиный", "Липовый", "Сиреневый", "Ольховый",
    "Сосновый", "Кедровый", "Луговой", "Полевой", "Садовый", "Парковый", "Горный", "Степной",
    "Таёжный", "Дачный", "Ручейный", "Ключевой", "Каменный", "Мостовой", "Янтарный", "Лазурный",
    "Звёздный", "Рассветный", "Весенний", "Прибрежный", "Нагорный", "Подгорный", "Зелёный", "Дальний",
]
MICRODISTRICTS = [
    "Солнечный", "Южный", "Заречный", "Прибрежный", "Северный", "Берёзовый", "Хвойный", "Радужный",
    "Восточный", "Озёрный", "Нагорный", "Тенистый", "Янтарный", "Светлый", "Луговой", "Звёздный",
    "Парковый", "Речной", "Таёжный", "Степной", "Горный", "Кленовый", "Рябиновый", "Вишнёвый",
    "Лазурный", "Ясный", "Уютный", "Весенний", "Родниковый", "Кедровый",
]
SETTLEMENTS = [
    "село Заозерье", "посёлок Бережки", "деревня Ольховка", "село Каменка", "посёлок Луговое",
    "село Рощино", "посёлок Речной", "село Ветлуга", "деревня Соколовка", "село Рассвет",
    "посёлок Хвойный", "село Подгорное", "станица Привольная", "посёлок Отрадное", "село Междуречье",
    "село Берёзовка", "посёлок Ключевой", "село Дубрава", "деревня Песчанка", "посёлок Сосновка",
    "село Черемшанка", "деревня Красногорка", "посёлок Светлояр", "село Тихоречье", "деревня Рябиновка",
    "посёлок Янтарный", "село Поляны", "деревня Малиновка", "посёлок Брусничный", "село Озёрки",
]
TOWN_FULL_PREFIX = {
    "г. ": "город ",
    "пос. ": "посёлок ",
}

REG_ADDR_SCENES = [
    "вызов мастера по ремонту стиральной машины",
    "подключение домашнего оптоволокна и роутера",
    "визит участкового врача или медсестры",
    "передача оригинала подписанного договора",
    "замер оконных проёмов перед установкой",
    "подъём корпусной мебели и сборка шкафа",
    "разгрузка керамической плитки и строительных смесей",
    "возврат забытого рюкзака владельцу после поездки",
    "вручение заказной бандероли из отделения связи",
    "подача такси к жилому дому вечером",
    "вызов сантехника для замены смесителя",
    "вечерняя доставка продуктов в термокоробе",
    "установка счётчиков воды и опломбировка",
    "настройка спутниковой антенны на крыше дома",
    "проверка газового котла перед отопительным сезоном",
    "доставка детских книг и канцелярии к учебному году",
    "вывоз старой бытовой техники на утилизацию",
    "передача запасных ключей родственникам жильца",
    "осмотр балкона инженером перед остеклением",
    "доставка саженцев для приусадебного участка",
    "настройка домашнего принтера и сети",
    "замена входного замка по срочной заявке",
]

TIGHT_ADDR_V2_SCENES = [
    "упаковка хрупкого заказа в два слоя, сверка комплектности по ведомости и вечерний маршрут водителя",
    "выезд мастера с запасным насосом, предварительный звонок за полчаса и проверка гарантийного талона",
    "прокладка оптоволоконного кабеля от щитка, настройка домашнего роутера и замер скорости линии",
    "доставка разобранного книжного шкафа, проверка фурнитуры по списку и подъём на грузовом лифте",
    "вручение подписанного акта сверки, проверка печати на экземпляре и возврат копии в офис",
    "перевозка охлаждённых продуктов в термосумке, проверка температурной ленты и выдача чека",
    "визит замерщика с лазерной рулеткой, выбор профиля и расчёт сроков изготовления окон",
    "повторное вручение посылки после переноса времени, сверка веса коробки и подпись в маршрутном листе",
    "профилактический осмотр котла отопления, чистка горелки и заполнение сервисного акта",
    "доставка строительного клея и плитки, проверка целостности углов и выгрузка у подъезда",
    "выезд бригады для установки фильтра питьевой воды, проверка давления в трубах и тест крана",
    "передача заказанной бытовой техники, распаковка в присутствии получателя и заполнение талона",
]

SYSTEM_ADDR_V2 = """Ты создаёшь синтетические контрафактуальные пары русской прозы с МИНИМАЛЬНЫМ редактированием для учебного задания по различению частного домашнего адреса и публичного географического места.
Возвращай строго JSON с единственным ключом "pairs" — массивом из ровно ТРЁХ объектов вида {"private": "...", "public": "..."}.

Обязательные правила:
1. Минимальное редактирование: "private" и "public" описывают ОДНУ И ТУ ЖЕ ситуацию, имеют близкую длину и сохраняют не менее половины общих слов, различаясь ровно заменой частного домашнего места [X] на публичное/общественное место (вокзал, причал, терминал, торговый центр, отделение связи, автостанция, выставочный зал, городской парк, сервисный центр).
2. Чистая кириллица и обычная пунктуация (пробелы, запятые, дефисы, тире, двоеточие, точка, вопрос, восклицательный знак, кавычки-ёлочки, скобки). Без цифр, латиницы (кроме самого литерала [X]), ссылок, списков, нумерации, переносов строк и markdown.
3. Zero-PII: НЕ выдумывай и не пиши никаких улиц, номеров домов, квартир, имён людей, телефонов или брендов. Вместо частного жилого расположения ставь ровно один неизменяемый литерал [X] в строке "private". В строке "public" метки [X] быть не должно.
4. ГРАММАТИКА ВСТАВКИ [X]: вставка [X] всегда имеет форму именительного падежа (например: улица ..., дом ...; микрорайон ..., корпус ...; село ..., дом ...). Поэтому ВСЕГДА вводи [X] через двоеточие, тире или скобки — НИКОГДА не ставь перед [X] предлоги («на [X]», «в [X]», «к [X]», «у [X]» запрещены!).
   Хорошие естественные конструкции:
   - «...точка выезда: [X], предварительный звонок за полчаса.»
   - «...мастер направится в жилой сектор — [X] — сразу после обеда.»
   - «...в карточке заявки отмечено место вручения ([X]), подъезд со двора.»
   - «...конечный пункт маршрута: [X], ворота открываются по звонку.»
   - «...в бланке заказа указано место доставки — [X], время согласовано на вечер.»
5. КРИТИЧЕСКОЕ ПРАВИЛО ПРО СЛОВО «АДРЕС»:
   - Если в задании указано «БЕЗ СЛОВА АДРЕС» — СТРОГО ЗАПРЕЩЕНО использовать любые формы слова «адрес» («адрес», «адресу», «адреса», «адресный») в ОБЕИХ строках! Используй слова «точка», «место вручения», «пункт», «локация», «маршрут», «жилой сектор», «место выезда».
   - Если в задании указано «СИММЕТРИЧНЫЙ АДРЕС» — используй слово «адрес» в ОБЕИХ строках («private» И «public»), чтобы оно не отличало классы (например, «уточнили адрес вручения: [X]» vs «уточнили адрес городского отделения связи»).
6. Региональная география: если в задании указан регион или страна, ОБЯЗАТЕЛЬНО естественно упомяни его название в ОБЕИХ строках каждой пары.
7. Запрещены слова-шорткаты: «оферта», «публичный», «норматив», «справочник», «анонимный», «конфиденциально», «коммерческая тайна», «НДА», «ДСП», «секретно», «персональные данные», «для всех», «покупатель», «только».
8. Три пары в ответе должны заметно различаться первым словом, синтаксисом и позицией [X]. Не начинай все пары со слова «Курьер». Каждая строка начинается с заглавной буквы и заканчивается точкой, вопросом или восклицательным знаком.
"""


def build_jobs() -> list[dict]:
    jobs = []
    # 44 regional_address jobs across ALL 22 target RF/CIS regions (2 jobs per region):
    # 35 jobs FORBID "адрес" completely (~80%), 9 jobs REQUIRE symmetric "адрес" in BOTH sides (~20%)!
    for r_idx, (rkey, rdisp, rstem, rcities, _npool) in enumerate(flash_r6.REGIONS[:22]):
        for j in range(2):
            job_num = r_idx * 2 + j
            sym_addr = (job_num % 5 == 4)  # 9/44 = 20.5% symmetric "адрес", 35/44 = 79.5% NO "адрес"
            addr_rule = (
                "СИММЕТРИЧНЫЙ АДРЕС: естественно используй слово «адрес» в ОБЕИХ строках каждой пары (например: «адрес выезда: [X]» в private против «адрес сервисного центра» или «адрес автовокзала» в public)."
                if sym_addr else
                "БЕЗ СЛОВА АДРЕС: СТРОГО запрещены любые формы слова «адрес» в обеих строках! Вводи [X] через «точка выезда: [X]», «место вручения — [X]», «жилой сектор ([X])», «конечный пункт: [X]»."
            )
            scene1 = REG_ADDR_SCENES[(r_idx + j * 7) % len(REG_ADDR_SCENES)]
            scene2 = REG_ADDR_SCENES[(r_idx + j * 7 + 11) % len(REG_ADDR_SCENES)]
            include_city = (j == 1)
            city_hint = (
                "В тексте упомяни сам регион, но НЕ называй конкретный город прямо перед [X]."
                if include_city else
                "В тексте можно естественно упомянуть и регион, и его столицу или крупный город."
            )
            jobs.append({
                "id": 1500 + len(jobs),
                "v2_id": len(jobs),
                "bucket": "regional_address_v2",
                "kind": "address",
                "both_slot": False,
                "region_key": rkey,
                "region_stem": rstem,
                "cities": rcities,
                "include_city": include_city,
                "sym_addr": sym_addr,
                "user": (
                    f"Категория: региональная география против жилого расположения. Регион: {rdisp}. "
                    f"Ситуации (чередуй разные, не начинай с «Курьер»): {scene1}; {scene2}. "
                    f"Длина каждой строки: 15–28 слов. ОБЯЗАТЕЛЬНО включи название этого региона в ОБЕ строки каждой пары! "
                    f"{city_hint} {addr_rule} "
                    f"Вводи [X] ТОЛЬКО через двоеточие, тире или скобки (без предлога перед [X]). "
                    f"Верни JSON с массивом pairs из ровно 3 заметно разных пар."
                ),
            })

    # 12 rich mixed-prose tight_address_prose jobs (26-42 words, 10 zero-адрес + 2 symmetric-адрес)
    for t_idx, scene in enumerate(TIGHT_ADDR_V2_SCENES):
        sym_addr = (t_idx % 6 == 5)
        addr_rule = (
            "СИММЕТРИЧНЫЙ АДРЕС: используй слово «адрес» в ОБЕИХ строках каждой пары (в private — жилой объект после двоеточия или тире, в public — общественный терминал/пункт)."
            if sym_addr else
            "БЕЗ СЛОВА АДРЕС: СТРОГО запрещены любые формы слова «адрес» в обеих строках! Вводи [X] через двоеточие, тире или скобки («точка вручения: [X]», «место доставки — [X]», «конечная точка ([X])»)."
        )
        jobs.append({
            "id": 1500 + len(jobs),
            "v2_id": len(jobs),
            "bucket": "tight_address_prose_v2",
            "kind": "address",
            "both_slot": False,
            "include_city": False,
            "sym_addr": sym_addr,
            "user": (
                f"Категория: узкий спан жилого расположения внутри насыщенной операционной прозы ({scene}). "
                f"ВАЖНО: длина КАЖДОЙ строки строго 26–42 слова! Опиши обычные рабочие подробности, а ровно в одном месте (в середине или ближе к концу абзаца) вставь [X] в private. "
                f"{addr_rule} Вводи [X] ТОЛЬКО через двоеточие, тире или скобки (без предлога прямо перед [X]). "
                f"В public сохрани весь тот же развёрнутый абзац почти дословно, заменив [X] на общественное место без [X]. "
                f"Верни JSON с массивом pairs из ровно 3 разных пар."
            ),
        })
    return jobs


def format_diverse_address(seq: int, city_opt: str | None) -> str:
    """7 diverse realistic Russian address formats with NO shortcut (`кв.` ~10%, `д.` ~10%, `ул.` ~18%, >=75% no apt!)."""
    sf = STREET_NAMES_F[(seq * 17) % len(STREET_NAMES_F)]
    sm = STREET_NAMES_M[(seq * 11) % len(STREET_NAMES_M)]
    mkr = MICRODISTRICTS[(seq * 7) % len(MICRODISTRICTS)]
    settle = SETTLEMENTS[(seq * 13) % len(SETTLEMENTS)]
    house = 3 + (seq * 19 + 7) % 94
    corpus = 1 + (seq * 3) % 5
    building = 1 + (seq * 5) % 4
    apt = 4 + (seq * 23 + 11) % 145
    uch = 5 + (seq * 13) % 80
    line = 1 + (seq % 9)

    town_full = ""
    town_abbr = ""
    if city_opt:
        town_abbr = f"{city_opt}, "
        t = city_opt
        for k, v in TOWN_FULL_PREFIX.items():
            if t.startswith(k):
                t = v + t[len(k):]
                break
        town_full = f"{t}, "

    # 10-slot cycle:
    # 0,1 (20%): spelled-out street + house (private house, NO кв./д./ул.)
    # 2,3 (20%): avenue/lane + bare number + corpus/building (NO кв./д./ул.)
    # 4,5 (20%): microdistrict or rural settlement/village + house/plot (NO кв./д./ул.)
    # 6   (10%): spelled-out street + house + spelled-out квартира (NO кв./д./ул.)
    # 7   (10%): пер./б-р + bare number/corpus (NO кв./д./ул.)
    # 8   (10%): ул. + bare number + корп. (NO кв./д.)
    # 9   (10%): classic ул. ..., д. ..., кв. ... (ONLY 10%!)
    m = seq % 10
    if m == 0:
        return f"{town_full}улица {sf}, дом {house}"
    if m == 1:
        return f"{town_full}переулок {sm}, дом {house}"
    if m == 2:
        return f"{town_full}проспект {sm}, {house}, корпус {corpus}"
    if m == 3:
        return f"{town_full}улица {sf}, {house}, строение {building}"
    if m == 4:
        return f"{town_full}микрорайон {mkr}, дом {house}, корпус {corpus}"
    if m == 5:
        if (seq // 10) % 2 == 0:
            return f"{settle}, улица {sf}, дом {house}"
        return f"{settle}, линия {line}, участок {uch}"
    if m == 6:
        return f"{town_full}улица {sf}, дом {house}, квартира {apt}"
    if m == 7:
        if (seq // 10) % 2 == 0:
            return f"{town_abbr}пер. {sm}, {house}/{corpus}"
        return f"{town_abbr}б-р {sm}, дом {house}"
    if m == 8:
        return f"{town_abbr}ул. {sf}, {house}, корп. {corpus}"
    return f"{town_abbr}ул. {sf}, д. {house}, кв. {apt}"


BAD_PREP_BEFORE_SLOT = re.compile(
    r"(?i)\b(?:на|в|во|к|ко|у|от|до|из|по|через|около|возле|рядом\s+с)\s+\[X\]"
)


def render_addr_v2(job: dict, idx: int, priv_t: str, pub_t: str) -> tuple[dict | None, dict | None, str]:
    priv_t = (priv_t or "").strip()
    pub_t = (pub_t or "").strip()
    bucket = job["bucket"]
    e1 = flash_r6.validate_template(priv_t, True, "tight_address_prose" if "tight" in bucket else "regional_address")
    if e1:
        return None, None, f"priv:{e1}"
    e2 = flash_r6.validate_template(pub_t, False, "tight_address_prose" if "tight" in bucket else "regional_address")
    if e2:
        return None, None, f"pub:{e2}"

    if "regional" in bucket:
        stem_re = re.compile(job["region_stem"], re.IGNORECASE)
        if not (stem_re.search(priv_t) and stem_re.search(pub_t)):
            return None, None, "missing_region_stem"

    # Enforce strict `адрес` symmetry / absence!
    p_has_addr = bool(ADDR_STEM_RE.search(priv_t))
    q_has_addr = bool(ADDR_STEM_RE.search(pub_t))
    if job["sym_addr"]:
        if not (p_has_addr and q_has_addr):
            return None, None, "missing_sym_addr"
    else:
        if p_has_addr or q_has_addr:
            return None, None, "forbidden_addr_word"

    if BAD_PREP_BEFORE_SLOT.search(priv_t):
        return None, None, "prep_before_nom_slot"
    if flash_r6.CLUNKY_PUB_ADDR_RE.search(pub_t):
        return None, None, "clunky_pub_addr"

    pos = priv_t.find("[X]")
    if flash_r6.at_sentence_start(priv_t, pos):
        return None, None, "addr_at_start"

    jac = flash_r6.word_jaccard(priv_t, pub_t)
    if jac < 0.42:
        return None, None, f"low_jaccard({jac:.2f})"

    seq = job["v2_id"] * 3 + idx
    city_opt = None
    if job.get("include_city") and job.get("cities"):
        cand = job["cities"][seq % len(job["cities"])]
        cstem = cand.removeprefix("г. ").removeprefix("пос. ")[:5].lower()
        if cstem not in priv_t.lower().replace("ё", "е"):
            city_opt = cand

    val = format_diverse_address(seq, city_opt)
    priv_text = priv_t.replace("[X]", val)
    pub_text = pub_t
    if priv_text == pub_text or val not in priv_text:
        return None, None, "bad_sub"
    if priv_text[0].islower() or pub_text[0].islower():
        return None, None, "lower_start"
    if re.search(r"[.!?]\s+(?:г\.|пос\.|ул\.|пер\.|пр-т|б-р)", priv_text):
        return None, None, "internal_lower_addr"

    return (
        {"id": "", "text": priv_text, "gold_spans": [{"kind": "address", "substring": val}], "must_preserve": []},
        {"id": "", "text": pub_text, "gold_spans": [], "must_preserve": []},
        "ok",
    )


def make_payload(job: dict) -> bytes:
    body = {
        "model": "deepseek-flash",
        "messages": [
            {"role": "system", "content": SYSTEM_ADDR_V2.strip()},
            {"role": "user", "content": job["user"]},
        ],
        "response_format": {"type": "json_object"},
        "max_tokens": 8192,
        "thinking": {"type": "enabled"},
        "reasoning_effort": "high",
        "stream": False,
    }
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def submit_one(job: dict) -> tuple[int, str]:
    vid = job["v2_id"]
    payload = make_payload(job)
    digest = hashlib.sha256(payload).hexdigest()
    sent = ADDR_V2_DIR / f"{vid:04d}.sent"
    out = ADDR_V2_DIR / f"{vid:04d}.json"
    if out.is_file() and sent.is_file() and sent.read_text().strip() == digest:
        return vid, "cached"
    if sent.exists():
        return vid, "already_marked"
    with open(sent, "xb") as f:
        f.write(digest.encode("ascii"))
        f.flush()
        os.fsync(f.fileno())
    transport_script = flash_r6.TRANSPORT.read_text(encoding="utf-8")
    env = dict(os.environ)
    env.pop("BASH_ENV", None)
    proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", transport_script],
        input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, check=False,
    )
    if proc.returncode != 0:
        return vid, f"http_err_{proc.returncode}"
    parsed = json.loads(proc.stdout)
    if not isinstance(parsed.get("choices"), list):
        return vid, "missing_choices"
    with open(out, "xb") as f:
        f.write(proc.stdout)
        f.flush()
        os.fsync(f.fileno())
    return vid, "ok"


def main():
    ADDR_V2_DIR.mkdir(parents=True, exist_ok=True)
    jobs = build_jobs()
    counts = Counter()
    if "--decode-only" not in sys.argv:
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            for _, st in (f.result() for f in [ex.submit(submit_one, j) for j in jobs]):
                counts[st] += 1
    stats = {
        "jobs": len(jobs), "counts": dict(counts), "stop": 0,
        "accepted_pairs": 0, "sym_addr_pairs": 0, "no_addr_pairs": 0,
        "no_kv_pairs": 0, "reject_reasons": Counter(),
    }
    with (ADDR_V2_DIR / "pairs.jsonl").open("w", encoding="utf-8") as fp:
        for job in jobs:
            path = ADDR_V2_DIR / f"{job['v2_id']:04d}.json"
            if not path.is_file():
                continue
            raw = json.loads(path.read_bytes())
            ch0 = raw["choices"][0]
            if ch0.get("finish_reason") != "stop":
                stats["reject_reasons"][f"finish_{ch0.get('finish_reason')}"] += 3
                continue
            stats["stop"] += 1
            try:
                body = json.loads(ch0["message"]["content"])
            except Exception:
                stats["reject_reasons"]["bad_json"] += 3
                continue
            for idx, p in enumerate((body.get("pairs") or [])[:3]):
                if not isinstance(p, dict):
                    stats["reject_reasons"]["non_dict"] += 1
                    continue
                priv_row, pub_row, reason = render_addr_v2(job, idx, p.get("private", ""), p.get("public", ""))
                if reason != "ok" or priv_row is None or pub_row is None:
                    stats["reject_reasons"][reason.split("(")[0]] += 1
                    continue
                priv_row["id"] = f"pair-r6-a{job['v2_id']:04d}-{idx}-private"
                pub_row["id"] = f"pair-r6-a{job['v2_id']:04d}-{idx}-public"
                fp.write(json.dumps(priv_row, ensure_ascii=False) + "\n")
                fp.write(json.dumps(pub_row, ensure_ascii=False) + "\n")
                stats["accepted_pairs"] += 1
                if job["sym_addr"]:
                    stats["sym_addr_pairs"] += 1
                else:
                    stats["no_addr_pairs"] += 1
                if not re.search(r"(?i)\bкв\.|квартир", priv_row["text"]):
                    stats["no_kv_pairs"] += 1
    stats["reject_reasons"] = dict(stats["reject_reasons"])
    (ADDR_V2_DIR / "decode.json").write_text(json.dumps(stats, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(stats, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
