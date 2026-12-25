#!/usr/bin/env python3
"""Shortcut-free commercial_secret 1:1 contrastive pair generator (30 jobs, max_tokens=6144).

Explicitly avoids asymmetric lexical cues ('для всех', 'покупатель', 'только').
Uses tools/gate2_lab/flash4/transport.sh (Zero-PII, never prints API key).
"""
import concurrent.futures
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import flash_r5

COMM_ROOT = Path(".broxy/gate2-round5/flash_comm")

SCENES = [
    ("переговоры по закрытому допсоглашению на поставку металла", "раздел открытого прайс-листа на поставку металла"),
    ("внутренний расчёт себестоимости новой модели насоса", "розничная стоимость серийного насоса в каталоге"),
    ("негласный квартальный ретробонус якорному дистрибьютору", "базовый бонус по стандартной партнёрской программе"),
    ("предел снижения цены перед участием в электронном аукционе", "стартовая цена открытого аукциона на торговой площадке"),
    ("внутренняя маржинальность облачной подписки в финмодели", "стандартная ставка комиссии в открытом сборнике тарифов"),
    ("закупочная ставка сырья на заводе в закрытой спецификации", "среднерыночная цена сырья в открытом отраслевом обзоре"),
    ("особая отсрочка платежа по индивидуальному приложению к сделке", "типовой срок оплаты заказа по стандартному договору"),
    ("черновая оценка бизнеса перед сделкой слияния в закрытом файле", "опубликованная стоимость лота на открытых торгах"),
    ("скрытый дисконт дилеру на прямую отгрузку партии оборудования", "сезонная скидка на оборудование на сайте поставщика"),
    ("внутренний бюджет осеннего запуска до официального анонса", "открытая смета проведения городского отраслевого форума"),
    ("индивидуальная наценка на логистику по закрытому протоколу", "стандартная стоимость доставки груза по городу на сайте"),
    ("закрытый порог выкупа партии по приложению к контракту", "минимальный объём оптовой отгрузки в открытом каталоге"),
    ("внутренний лимит компенсации клиенту при споре по договору", "стандартный размер возврата за отмену брони на стенде"),
    ("плановая выручка филиала в закрытом управленческом отчёте", "годовой показатель выручки отрасли в новостной сводке"),
    ("индивидуальная ставка агентского вознаграждения в переписке", "открытый размер вознаграждения на странице партнёрской сети"),
]
DOMAINS = [
    "промышленные поставки и логистика",
    "корпоративные услуги и торговля",
]  # 15 * 2 = 30 jobs -> up to 90 pairs


def build_jobs():
    jobs = []
    for priv_s, pub_s in SCENES:
        for dom in DOMAINS:
            jid = len(jobs)
            jobs.append({
                "id": 500 + jid,
                "comm_id": jid,
                "group": "commercial_secret",
                "effort": "high",
                "both_slot": True,
                "user": (
                    f"Категория: коммерческие расчёты ({dom}). Метка [X] обозначает цену, процент, ставку или сумму — "
                    f"метка в обеих строках, в одинаковом типе единиц (обе про проценты ИЛИ обе про рубли, без слова рублей/процентов рядом с [X]). "
                    f"Для private: {priv_s}. Для public: {pub_s}. "
                    f"СТРОГО запрещены слова «для всех», «покупатель», «покупателей», «покупателям», «только». "
                    f"Используй нейтральные деловые термины (заказчик, партнёр, клиент, заказ, поставка, каталог, сайт). "
                    f"Пиши кратко и ёмко, ровно три пары в JSON."
                ),
            })
    return jobs


def make_payload(job: dict, prompt_pairs: str) -> bytes:
    body = {
        "model": "deepseek-flash",
        "messages": [
            {"role": "system", "content": prompt_pairs.strip()},
            {"role": "user", "content": job["user"]},
        ],
        "response_format": {"type": "json_object"},
        "max_tokens": 6144,
        "thinking": {"type": "enabled"},
        "reasoning_effort": "high",
        "stream": False,
    }
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def submit_one(job: dict, prompt_pairs: str):
    cid = job["comm_id"]
    payload = make_payload(job, prompt_pairs)
    digest = hashlib.sha256(payload).hexdigest()
    sent = COMM_ROOT / f"{cid:04d}.sent"
    out = COMM_ROOT / f"{cid:04d}.json"
    if out.is_file() and sent.is_file() and sent.read_text().strip() == digest:
        return cid, "cached"
    if sent.exists():
        return cid, "already_marked"
    with open(sent, "xb") as f:
        f.write(digest.encode("ascii"))
        f.flush()
        os.fsync(f.fileno())
    transport_script = flash_r5.TRANSPORT.read_text(encoding="utf-8")
    env = dict(os.environ)
    env.pop("BASH_ENV", None)
    proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", transport_script],
        input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, check=False,
    )
    if proc.returncode != 0:
        return cid, f"http_err_{proc.returncode}"
    parsed = json.loads(proc.stdout)
    if not isinstance(parsed.get("choices"), list):
        return cid, "missing_choices"
    with open(out, "xb") as f:
        f.write(proc.stdout)
        f.flush()
        os.fsync(f.fileno())
    return cid, "ok"


def main():
    COMM_ROOT.mkdir(parents=True, exist_ok=True)
    prompt_pairs = (flash_r5.LAB / "prompt_pairs.txt").read_text(encoding="utf-8")
    jobs = build_jobs()
    counts = {}
    if "--decode-only" not in sys.argv:
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            for _, st in (f.result() for f in [ex.submit(submit_one, j, prompt_pairs) for j in jobs]):
                counts[st] = counts.get(st, 0) + 1
    stats = {"jobs": len(jobs), "counts": counts, "pairs": 0, "stop": 0, "skipped": 0}
    with (COMM_ROOT / "pairs.jsonl").open("w", encoding="utf-8") as fp:
        for job in jobs:
            path = COMM_ROOT / f"{job['comm_id']:04d}.json"
            if not path.is_file():
                continue
            raw = json.loads(path.read_bytes())
            ch0 = raw["choices"][0]
            if ch0.get("finish_reason") != "stop":
                continue
            stats["stop"] += 1
            try:
                body = json.loads(ch0["message"]["content"])
            except Exception:
                continue
            for idx, p in enumerate((body.get("pairs") or [])[:3]):
                if not isinstance(p, dict):
                    stats["skipped"] += 1
                    continue
                rendered = flash_r5.render_pair(job, idx + 200, p.get("private", ""), p.get("public", ""))
                if rendered is None:
                    stats["skipped"] += 1
                    continue
                priv_row, pub_row = rendered
                priv_row["id"] = f"r5pair-c{job['comm_id']}-{idx}-private"
                pub_row["id"] = f"r5pair-c{job['comm_id']}-{idx}-public"
                fp.write(json.dumps(priv_row, ensure_ascii=False) + "\n")
                fp.write(json.dumps(pub_row, ensure_ascii=False) + "\n")
                stats["pairs"] += 1
    (COMM_ROOT / "decode.json").write_text(json.dumps(stats, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps(stats, ensure_ascii=False))


if __name__ == "__main__":
    main()
