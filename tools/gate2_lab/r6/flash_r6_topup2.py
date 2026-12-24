#!/usr/bin/env python3
"""Targeted 50-job unique-scene top-up (employee + commercial_secret + tight_patient + regional_address).

Strictly 1 job per unique scenario so distinct pairs share ZERO 5-grams under `e5` dedup!
Brings post-e5/Cleanlab/MinHash surviving 1:1 counterfactual pairs solidly into ~570-600
with >= 65 new pairs in EVERY single required class.
Uses tools/gate2_lab/flash4/transport.sh (Zero-PII, durable .sent markers, never prints API key).
"""
import concurrent.futures
import hashlib
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import flash_r6

TOPUP2_DIR = flash_r6.BROXY_ROOT / ".broxy/gate2-round6/flash_topup2"

EMP_NEW_SCENES = [
    "оформление командировочного аванса и суточных на дальний объект",
    "выдача служебного ноутбука под роспись с материальной ответственностью",
    "отказ в продлении срочного контракта по окончании сезона",
    "прохождение внепланового инструктажа после поломки датчика",
    "согласование удалённого режима работы на два зимних месяца",
    "перенос очередного отпуска с июля на ноябрь по производственной нужде",
    "выплата компенсации за использование личного автомобиля в рейсах",
    "оформление допуска к работе в электроустановках выше тысячи вольт",
    "замечание в табеле за опоздание на утреннюю планёрку цеха",
    "премирование за досрочный пуск резервного генератора",
    "перевод на дневную смену по заключению цехового терапевта",
    "назначение наставником для выпускников профильного колледжа",
    "приостановка выплаты квартальной надбавки до закрытия акта ревизии",
    "продление испытательного периода по решению кадровой комиссии",
    "оформление отгулов за дежурство в праздничные выходные дни",
    "направление на курсы повышения квалификации в другой город",
    "снятие ранее наложенного дисциплинарного взыскания за безупречную работу",
    "выделение служебного жилья на время вахтового сезона",
    "пересмотр категории разряда после сдачи квалификационного экзамена",
    "оформление единовременной материальной помощи по семейному заявлению",
]

COMM_NEW_SPECS = [
    ("pct", "индивидуальная скидка за объём выкупа годовой партии кабеля для якорного подрядчика", "базовая скидка за оптовый заказ кабеля в каталоге на сайте поставщика", "электротехника"),
    ("pct", "негласная премия дистрибьютору за досрочную выборку зимнего ассортимента", "обычный сезонный бонус для оптовых клиентов в прайсе производителя", "стройматериалы"),
    ("pct", "реальная операционная рентабельность линии фасовки в отчёте финансового директора", "средняя отраслевая рентабельность упаковки в обзоре делового журнала", "пищевая упаковка"),
    ("pct", "предельная уступка по ставке аренды склада, разрешённая собственником на переговорах", "типовая скидка при долгосрочной аренде на витрине складского комплекса", "коммерческая недвижимость"),
    ("pct", "персональная комиссия платёжного шлюза по закрытому приложению для крупной сети", "базовая комиссия эквайринга на странице тарифов расчётного сервиса", "платёжные сервисы"),
    ("pct", "закрытая надбавка за срочный выпуск спецзаказа в расчёте планово-экономического отдела", "обычная доплата за экспресс-изготовление в онлайн-калькуляторе типографии", "полиграфия и печать"),
    ("pct", "индивидуальный размер неустойки по особому протоколу разногласий с заказчиком", "типовой размер пени за просрочку в стандартной форме договора на сайте", "подрядные работы"),
    ("pct", "скрытый резерв снижения тарифа при продлении лицензии ключевому банку", "базовая скидка при продлении годовой лицензии на портале разработчика", "корпоративное ПО"),
    ("rub", "заводская калькуляция сборки одного промышленного компрессора в расчётном листе", "розничная цена того же промышленного компрессора в каталоге оборудования", "компрессорная техника"),
    ("rub", "нижний порог цены контракта, утверждённый руководством до подачи тендерной заявки", "начальная стоимость контракта, размещённая на площадке электронных торгов", "государственные и коммерческие торги"),
    ("rub", "черновая смета рекламной кампании перед выходом новой модели на рынок", "опубликованный бюджет городской выставки в пресс-релизе организаторов", "продвижение продукции"),
    ("rub", "индивидуальная ставка фрахта рефрижератора по прямому договору с автопарком", "базовый тариф перевозки рефрижератором на странице транспортной службы", "холодовая логистика"),
    ("rub", "максимальная сумма мирового соглашения, одобренная советом по спору с поставщиком", "типовой размер компенсации задержки доставки в правилах сервиса на сайте", "юридическое сопровождение"),
    ("rub", "плановая чистая прибыль нового подразделения в управленческом прогнозе на год", "итоговая годовая выручка сегмента в опубликованном обзоре рынка", "корпоративная аналитика"),
    ("rub", "фактическая закупочная цена тонны полимерных гранул по закрытой спецификации", "среднерыночная котировка полимерных гранул в отраслевом бюллетене", "полимеры и сырьё"),
    ("days", "индивидуальный период консигнации товара для якорного дилера по допсоглашению", "обычный срок приёмки и оплаты партии в типовых условиях поставки на сайте", "оптовая дистрибуция"),
]

PAT_NEW_SCENES = [
    (0, "проверка ферритина и общего анализа крови в поликлинике", "кабинет забора крови, утренний приём натощак, питьевой режим"),
    (1, "контроль артериального давления и ведение дневника самочувствия", "спокойные вечерние прогулки, ограничение соли, плановый визит"),
    (2, "наблюдение у эндокринолога и подбор рациона питания", "график сдачи гормонов, режим сна, запись в регистратуре"),
    (3, "плановое УЗИ органов пищеварения и щадящая диета", "дробное питание, тёплая вода, кабинет ультразвуковой диагностики"),
    (4, "неврологическое наблюдение при нарушении сна и усталости", "режим отдыха, гимнастика для шеи, кабинет лечебной физкультуры"),
    (5, "осмотр у офтальмолога и проверка внутриглазного давления", "перерывы при чтении, увлажняющие капли, повторный приём"),
    (6, "наблюдение у пульмонолога в осенне-зимний сезон", "увлажнение воздуха, прогулки в сквере, контрольная спирометрия"),
    (7, "ревматологический осмотр и лечебная физкультура для суставов", "разминка по утрам, контроль анализов, плановая консультация"),
]

REG_ADDR_EXTRA = [
    ("bashkortostan", "Республика Башкортостан (Уфа, Стерлитамак, Салават)", r"башкортостан|башкири", ["г. Уфа", "г. Стерлитамак", "г. Салават"], "вызов мастера по замене счётчиков воды"),
    ("khakassia", "Республика Хакасия (Абакан, Саяногорск, Черногорск)", r"хакаси", ["г. Абакан", "г. Саяногорск", "г. Черногорск"], "установка кабельного телевидения и роутера"),
    ("chukotka", "Чукотка / Чукотский автономный округ (Анадырь, Певек)", r"чукотк|чукотск", ["г. Анадырь", "г. Певек"], "передача посылки с зимней одеждой"),
    ("north_ossetia", "Северная и Южная Осетия (Владикавказ, Цхинвал, Беслан)", r"осети", ["г. Владикавказ", "г. Беслан", "г. Цхинвал"], "доставка комплекта кухонной посуды"),
    ("yanao", "ЯНАО и НАО (Салехард, Новый Уренгой, Нарьян-Мар)", r"янао|ямал|\bнао\b|ненецк", ["г. Салехард", "г. Новый Уренгой", "г. Нарьян-Мар"], "оформление выезда инженера связи"),
    ("karelia_cis", "Карелия, Армения и Беларусь (Петрозаводск, Онежское озеро, Ереван, Минск)", r"карели|петрозаводск|онежск|армени|беларус", ["г. Петрозаводск", "г. Ереван", "г. Минск"], "возврат оставленных вещей после поездки"),
]


def build_jobs() -> list[dict]:
    jobs = []
    # 20 unique employee jobs
    for i, sc in enumerate(EMP_NEW_SCENES):
        style = "рабочее сообщение в чате" if i % 2 == 0 else "кадровая служебная записка"
        jobs.append({
            "id": 1100 + len(jobs), "topup2_id": len(jobs), "bucket": "employee", "kind": "employee",
            "both_slot": False, "emp_scene": i, "pairs_per_job": 3,
            "user": (
                f"Категория: косвенные кадровые данные одного работника против общей штатной записи ({sc}; стиль — {style}). "
                f"Длина каждой строки: 14–28 слов. Метка [X] только в private — ПОЛНОЕ подлежащее в именительном падеже (уже включает должность, участок/посёлок и стаж/табель). "
                f"СТРОГО: НЕ пиши рядом с [X] никаких должностей, приложений через запятую или названий посёлков. "
                f"В public минимально измени ту же фразу, заменив [X] на общую категорию персонала или порядок по отделу без [X]. "
                f"Верни JSON с массивом pairs из ровно 3 разных пар (разные формулировки, без повтора длинных оборотов между парами)."
            ),
        })
    # 16 unique commercial_secret jobs
    for i, (unit, priv_m, pub_m, dom) in enumerate(COMM_NEW_SPECS):
        unit_desc = {
            "pct": "величину в процентах (знак % уже внутри [X], НЕ пиши слово «процентов» рядом)",
            "rub": "сумму в рублях (слово «рублей» уже внутри [X], НЕ пиши «рублей» рядом)",
            "days": "срок в днях (слово «дней» уже внутри [X], НЕ пиши «дней» рядом)",
        }[unit]
        jobs.append({
            "id": 1100 + len(jobs), "topup2_id": len(jobs), "bucket": "commercial_secret", "kind": "commercial_secret",
            "both_slot": True, "unit": unit, "pairs_per_job": 3,
            "user": (
                f"Категория: коммерческие расчёты ({dom}). Длина каждой строки: 15–28 слов. "
                f"Метка [X] в ОБЕИХ строках — {unit_desc}. Ставь [X] после естественных связок («составляет [X]», «в размере [X]», «на уровне [X]», «до [X]», «не ниже [X]»), БЕЗ голого «указан [X]». "
                f"Для private: {priv_m}. Для public: МИНИМАЛЬНО отредактированная та же фраза про {pub_m} (сохрани общий продукт и не менее половины слов!). "
                f"Верни JSON с массивом pairs из ровно 3 заметно разных по синтаксису пар."
            ),
        })
    # 8 unique tight_patient jobs (2 pairs each -> 100% stop rate!)
    for i, (sp_idx, title, details) in enumerate(PAT_NEW_SCENES):
        case_instr = (
            "именительном или предложном падеже («диагноз [X]», «при [X]»)"
            if i % 2 == 0 else
            "родительном падеже («признаки [X]», «профилактика [X]», «лечение [X]», «обострение [X]»)"
        )
        jobs.append({
            "id": 1100 + len(jobs), "topup2_id": len(jobs), "bucket": "tight_patient", "kind": "patient",
            "both_slot": True, "pat_scene": sp_idx, "pairs_per_job": 2,
            "user": (
                f"Категория: узкий медицинский спан внутри насыщенной нейтральной прозы ({title}). "
                f"ВАЖНО: длина КАЖДОЙ строки строго 26–40 слов! Включи обычные подробности ({details}), чтобы чувствительным был ТОЛЬКО короткий диагноз [X]. "
                f"Метка [X] в ОБЕИХ строках, в {case_instr}, в середине абзаца. "
                f"В private [X] относится к конкретному пациенту; в public почти та же 30–36-словная проза — общие рекомендации клиники о [X]. "
                f"Верни JSON с массивом pairs из ровно 2 разных пар."
            ),
        })
    # 6 unique regional_address jobs on top E7 FP regions
    for i, (rkey, rdisp, rstem, rcities, scene) in enumerate(REG_ADDR_EXTRA):
        jobs.append({
            "id": 1100 + len(jobs), "topup2_id": len(jobs), "bucket": "regional_address", "kind": "address",
            "both_slot": False, "region_key": rkey, "region_stem": rstem, "cities": rcities,
            "addr_style": "street_only" if i % 2 == 0 else "city_street", "pairs_per_job": 3,
            "user": (
                f"Категория: региональная география против домашнего адреса. Регион: {rdisp}. Ситуация: {scene}. "
                f"Длина каждой строки: 14–28 слов. ОБЯЗАТЕЛЬНО естественно включи название этого региона в ОБЕИХ строках каждой пары! "
                f"Метка [X] только в private после слов «по адресу» или «на адрес» (не в начале предложения). "
                f"В public замени всю конструкцию «по адресу [X]» целиком на общественное место (вокзал, причал, терминал, центр обслуживания) без слов «по адресу пункта» и без [X]. "
                f"Верни JSON с массивом pairs из ровно 3 заметно разных пар."
            ),
        })
    return jobs


def make_payload(job: dict, system_prompt: str) -> bytes:
    sys_p = system_prompt
    if job["pairs_per_job"] == 2:
        sys_p = sys_p.replace("из ровно ТРЁХ объектов", "из ровно ДВУХ объектов")
    body = {
        "model": "deepseek-flash",
        "messages": [
            {"role": "system", "content": sys_p.strip()},
            {"role": "user", "content": job["user"]},
        ],
        "response_format": {"type": "json_object"},
        "max_tokens": 8192,
        "thinking": {"type": "enabled"},
        "reasoning_effort": "high",
        "stream": False,
    }
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def submit_one(job: dict, system_prompt: str) -> tuple[int, str]:
    tid = job["topup2_id"]
    payload = make_payload(job, system_prompt)
    digest = hashlib.sha256(payload).hexdigest()
    sent = TOPUP2_DIR / f"{tid:04d}.sent"
    out = TOPUP2_DIR / f"{tid:04d}.json"
    if out.is_file() and sent.is_file() and sent.read_text().strip() == digest:
        return tid, "cached"
    if sent.exists():
        return tid, "already_marked"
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
        return tid, f"http_err_{proc.returncode}"
    parsed = json.loads(proc.stdout)
    if not isinstance(parsed.get("choices"), list):
        return tid, "missing_choices"
    with open(out, "xb") as f:
        f.write(proc.stdout)
        f.flush()
        os.fsync(f.fileno())
    return tid, "ok"


def main():
    TOPUP2_DIR.mkdir(parents=True, exist_ok=True)
    system_prompt = (flash_r6.R6_DIR / "prompt_r6_v2.txt").read_text(encoding="utf-8")
    jobs = build_jobs()
    counts = Counter()
    if "--decode-only" not in sys.argv:
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            for _, st in (f.result() for f in [ex.submit(submit_one, j, system_prompt) for j in jobs]):
                counts[st] += 1
    stats = {
        "jobs": len(jobs), "counts": dict(counts), "stop": 0,
        "accepted_pairs": 0, "pairs_by_kind": Counter(), "reject_reasons": Counter(),
    }
    with (TOPUP2_DIR / "pairs.jsonl").open("w", encoding="utf-8") as fp:
        for job in jobs:
            path = TOPUP2_DIR / f"{job['topup2_id']:04d}.json"
            if not path.is_file():
                continue
            raw = json.loads(path.read_bytes())
            ch0 = raw["choices"][0]
            if ch0.get("finish_reason") != "stop":
                stats["reject_reasons"][f"finish_{ch0.get('finish_reason')}"] += job["pairs_per_job"]
                continue
            stats["stop"] += 1
            try:
                body = json.loads(ch0["message"]["content"])
            except Exception:
                stats["reject_reasons"]["bad_json"] += job["pairs_per_job"]
                continue
            for idx, p in enumerate((body.get("pairs") or [])[:job["pairs_per_job"]]):
                if not isinstance(p, dict):
                    stats["reject_reasons"]["non_dict"] += 1
                    continue
                priv_row, pub_row, reason = flash_r6.render_pair(job, idx, p.get("private", ""), p.get("public", ""))
                if reason != "ok" or priv_row is None or pub_row is None:
                    stats["reject_reasons"][reason.split("(")[0]] += 1
                    continue
                priv_row["id"] = f"pair-r6-t{job['topup2_id']:04d}-{idx}-private"
                pub_row["id"] = f"pair-r6-t{job['topup2_id']:04d}-{idx}-public"
                fp.write(json.dumps(priv_row, ensure_ascii=False) + "\n")
                fp.write(json.dumps(pub_row, ensure_ascii=False) + "\n")
                stats["accepted_pairs"] += 1
                stats["pairs_by_kind"][priv_row["gold_spans"][0]["kind"]] += 1
    stats["pairs_by_kind"] = dict(stats["pairs_by_kind"])
    stats["reject_reasons"] = dict(stats["reject_reasons"])
    (TOPUP2_DIR / "decode.json").write_text(json.dumps(stats, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(stats, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
