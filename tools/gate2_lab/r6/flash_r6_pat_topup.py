#!/usr/bin/env python3
"""Targeted tight-span patient counterfactual top-up (18 jobs x 2 pairs = 36 raw pairs).

Compensates for the 9 tight_patient Stage 2 jobs that hit finish_length on 3-pair batches
by requesting 2 rich-prose pairs per call at max_tokens=8192 (~100% stop rate).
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

TOPUP_DIR = flash_r6.BROXY_ROOT / ".broxy/gate2-round6/flash_pat_topup"


def build_jobs() -> list[dict]:
    jobs = []
    scenes = [
        (0, "амбулаторный анализ крови и биохимия", "нормальные границы гемоглобина, запись в процедурный кабинет, питьевой режим"),
        (1, "суточное мониторирование давления и пульса", "дневник утренних замеров, ходьба в спокойном темпе, кабинет ЭКГ"),
        (2, "эндокринологический контроль гормонов щитовидной железы", "анализ крови натощак, режим питания, плановый приём через месяц"),
        (3, "гастроэнтерологический осмотр и УЗИ брюшной полости", "щадящий рацион, график дробного питания, расписание кабинета УЗИ"),
        (4, "неврологическая консультация по головной боли и сну", "гигиена сна, перерывы в работе за монитором, кабинет физиотерапии"),
        (5, "офтальмологическая проверка остроты зрения и глазного дна", "освещение рабочего стола, капли по расписанию, повторная проверка"),
        (6, "пульмонологический осмотр и спирометрия", "дыхательные упражнения, влажность воздуха в комнате, прогулки"),
        (7, "ревматологический контроль подвижности суставов", "лечебная гимнастика, анализы в лаборатории, график процедур"),
        (8, "дерматологический осмотр и уход за кожей", "нейтральные средства ухода, влажность в помещении, повторный визит"),
        (9, "нефрологическое наблюдение и анализ мочи", "питьевой режим, лабораторный контроль, запись в кабинет УЗИ"),
        (10, "осмотр ЛОР-врача и сезонная профилактика", "проветривание комнаты, влажная уборка, плановая проверка"),
        (11, "спортивный медосмотр и восстановление после нагрузок", "разминка, контроль пульса, допуск к тренировкам"),
        (12, "выписное наблюдение и реабилитация после стационара", "маршрутный лист поликлиники, график перевязок и ЛФК"),
        (13, "плановая диспансеризация и профилактический скрининг", "кабинет доврачебного контроля, маршрутный лист, анализы"),
        (1, "кардиологическая памятка и приём в поликлинике", "утренний замер пульса, отказ от позднего кофе, контрольный визит"),
        (3, "наблюдение у гастроэнтеролога после обследования", "режим питания, запись в регистратуре, контрольное УЗИ"),
        (6, "профилактика сезонных обострений дыхательных путей", "прогулки в парке, дыхательная гимнастика, плановый осмотр"),
        (9, "амбулаторный контроль работы почек", "утренний анализ в лаборатории, баланс жидкости, консультация врача"),
    ]
    for idx, (sp_idx, title, details) in enumerate(scenes):
        case_instr = (
            "именительном или предложном падеже («диагноз [X]», «при [X]»)"
            if idx % 2 == 0 else
            "родительном падеже («признаки [X]», «профилактика [X]», «лечение [X]», «обострение [X]»)"
        )
        jobs.append({
            "id": 900 + idx,
            "topup_id": idx,
            "bucket": "tight_patient",
            "kind": "patient",
            "both_slot": True,
            "pat_scene": sp_idx,
            "user": (
                f"Категория: узкий медицинский спан внутри насыщенной нейтральной прозы ({title}). "
                f"ВАЖНО: длина КАЖДОЙ строки строго 26–40 слов! Включи обычные подробности ({details}), чтобы чувствительным был ТОЛЬКО короткий диагноз [X]. "
                f"Метка [X] в ОБЕИХ строках, в {case_instr}, в середине абзаца. "
                f"В private [X] относится к конкретному пациенту в карте или после осмотра; в public почти та же 30–36-словная проза описывает общие рекомендации, памятку клиники или статью о [X]. "
                f"Верни JSON с массивом pairs из ровно 2 разных пар."
            ),
        })
    return jobs


def make_payload(job: dict, system_prompt: str) -> bytes:
    sys_2 = system_prompt.replace("из ровно ТРЁХ объектов", "из ровно ДВУХ объектов")
    body = {
        "model": "deepseek-flash",
        "messages": [
            {"role": "system", "content": sys_2.strip()},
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
    tid = job["topup_id"]
    payload = make_payload(job, system_prompt)
    digest = hashlib.sha256(payload).hexdigest()
    sent = TOPUP_DIR / f"{tid:04d}.sent"
    out = TOPUP_DIR / f"{tid:04d}.json"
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
    TOPUP_DIR.mkdir(parents=True, exist_ok=True)
    system_prompt = (flash_r6.R6_DIR / "prompt_r6_v2.txt").read_text(encoding="utf-8")
    jobs = build_jobs()
    counts = Counter()
    if "--decode-only" not in sys.argv:
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            for _, st in (f.result() for f in [ex.submit(submit_one, j, system_prompt) for j in jobs]):
                counts[st] += 1
    stats = {"jobs": len(jobs), "counts": dict(counts), "stop": 0, "accepted_pairs": 0, "reject_reasons": Counter()}
    with (TOPUP_DIR / "pairs.jsonl").open("w", encoding="utf-8") as fp:
        for job in jobs:
            path = TOPUP_DIR / f"{job['topup_id']:04d}.json"
            if not path.is_file():
                continue
            raw = json.loads(path.read_bytes())
            ch0 = raw["choices"][0]
            if ch0.get("finish_reason") != "stop":
                stats["reject_reasons"][f"finish_{ch0.get('finish_reason')}"] += 2
                continue
            stats["stop"] += 1
            try:
                body = json.loads(ch0["message"]["content"])
            except Exception:
                stats["reject_reasons"]["bad_json"] += 2
                continue
            for idx, p in enumerate((body.get("pairs") or [])[:2]):
                if not isinstance(p, dict):
                    stats["reject_reasons"]["non_dict"] += 1
                    continue
                priv_row, pub_row, reason = flash_r6.render_pair(job, idx, p.get("private", ""), p.get("public", ""))
                if reason != "ok" or priv_row is None or pub_row is None:
                    stats["reject_reasons"][reason.split("(")[0]] += 1
                    continue
                priv_row["id"] = f"pair-r6-p{job['topup_id']:04d}-{idx}-private"
                pub_row["id"] = f"pair-r6-p{job['topup_id']:04d}-{idx}-public"
                fp.write(json.dumps(priv_row, ensure_ascii=False) + "\n")
                fp.write(json.dumps(pub_row, ensure_ascii=False) + "\n")
                stats["accepted_pairs"] += 1
    stats["reject_reasons"] = dict(stats["reject_reasons"])
    (TOPUP_DIR / "decode.json").write_text(json.dumps(stats, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(stats, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
