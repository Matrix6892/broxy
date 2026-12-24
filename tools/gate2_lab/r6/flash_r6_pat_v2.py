#!/usr/bin/env python3
"""Shortcut-free tight_patient counterfactual top-up (14 jobs x 2 pairs = 28 raw pairs).

Explicitly forbids `памятка` in public controls so the `patient` class has ZERO lexical
shortcuts (using diverse public medical genres: lectures, reviews, clinic websites, FAQ,
medical articles, preventive brochures, clinical chapters, podcasts).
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

PAT_V2_DIR = flash_r6.BROXY_ROOT / ".broxy/gate2-round6/flash_pat_v2"
PAMYAT_RE = re.compile(r"(?i)памятк")

SCENES = [
    (0, "общий анализ крови и визит к терапевту", "лекции для ординаторов поликлиники"),
    (1, "суточный контроль давления и кардиология", "научно-популярной статье о работе сердца"),
    (2, "эндокринология и гормональный скрининг", "разделе вопросов и ответов на сайте клиники"),
    (3, "гастроэнтерология и УЗИ брюшной полости", "главе учебного пособия по внутренним болезням"),
    (4, "неврология, головная боль и гигиена сна", "обзорной колонке медицинского журнала"),
    (5, "офтальмология и проверка глазного дна", "информационном плакате в коридоре поликлиники"),
    (6, "пульмонология и сезонная спирометрия", "обзоре профилактических мер на портале здравоохранения"),
    (7, "ревматология и подвижность суставов", "выпуске подкаста о лечебной физкультуре"),
    (8, "дерматология и уход за чувствительной кожей", "методическом разделе для врачей общей практики"),
    (9, "нефрология и контроль водного баланса", "учебном разборе для студентов медицинского вуза"),
    (10, "осмотр ЛОР-врача и дыхание в отопительный сезон", "рубрике советов врача в городской газете"),
    (11, "спортивная медицина и контроль пульса", "статье о безопасном восстановлении после тренировок"),
    (12, "реабилитация после стационара и ЛФК", "открытом вебинаре отделения восстановительной медицины"),
    (13, "плановая диспансеризация и профилактика", "ежегодном обзоре профилактической медицины"),
]


def build_jobs() -> list[dict]:
    jobs = []
    for idx, (sp_idx, title, pub_genre) in enumerate(SCENES):
        case_instr = (
            "именительном или предложном падеже («диагноз [X]», «при [X]»)"
            if idx % 2 == 0 else
            "родительном падеже («признаки [X]», «профилактика [X]», «лечение [X]», «течение [X]»)"
        )
        jobs.append({
            "id": 1800 + idx,
            "v2_id": idx,
            "bucket": "tight_patient",
            "kind": "patient",
            "both_slot": True,
            "pat_scene": sp_idx,
            "user": (
                f"Категория: узкий медицинский спан внутри насыщенной нейтральной прозы ({title}). "
                f"ВАЖНО: длина КАЖДОЙ строки строго 26–40 слов! Включи обычные бытовые и клинические подробности, чтобы чувствительным оставался ТОЛЬКО короткий диагноз [X]. "
                f"Метка [X] в ОБЕИХ строках, в {case_instr}, в середине абзаца. "
                f"В private [X] относится к конкретному человеку в карте или на приёме; в public почти та же 30–36-словная проза взята из {pub_genre} о [X]. "
                f"СТРОГО запрещено слово «памятка» и его формы в обеих строках! "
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
    vid = job["v2_id"]
    payload = make_payload(job, system_prompt)
    digest = hashlib.sha256(payload).hexdigest()
    sent = PAT_V2_DIR / f"{vid:04d}.sent"
    out = PAT_V2_DIR / f"{vid:04d}.json"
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
    PAT_V2_DIR.mkdir(parents=True, exist_ok=True)
    system_prompt = (flash_r6.R6_DIR / "prompt_r6_v2.txt").read_text(encoding="utf-8")
    jobs = build_jobs()
    counts = Counter()
    if "--decode-only" not in sys.argv:
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            for _, st in (f.result() for f in [ex.submit(submit_one, j, system_prompt) for j in jobs]):
                counts[st] += 1
    stats = {"jobs": len(jobs), "counts": dict(counts), "stop": 0, "accepted_pairs": 0, "reject_reasons": Counter()}
    with (PAT_V2_DIR / "pairs.jsonl").open("w", encoding="utf-8") as fp:
        for job in jobs:
            path = PAT_V2_DIR / f"{job['v2_id']:04d}.json"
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
                if PAMYAT_RE.search(p.get("private", "")) or PAMYAT_RE.search(p.get("public", "")):
                    stats["reject_reasons"]["pamyatka_forbidden"] += 1
                    continue
                priv_row, pub_row, reason = flash_r6.render_pair(job, idx, p.get("private", ""), p.get("public", ""))
                if reason != "ok" or priv_row is None or pub_row is None:
                    stats["reject_reasons"][reason.split("(")[0]] += 1
                    continue
                priv_row["id"] = f"pair-r6-q{job['v2_id']:04d}-{idx}-private"
                pub_row["id"] = f"pair-r6-q{job['v2_id']:04d}-{idx}-public"
                fp.write(json.dumps(priv_row, ensure_ascii=False) + "\n")
                fp.write(json.dumps(pub_row, ensure_ascii=False) + "\n")
                stats["accepted_pairs"] += 1
    stats["reject_reasons"] = dict(stats["reject_reasons"])
    (PAT_V2_DIR / "decode.json").write_text(json.dumps(stats, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(stats, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
