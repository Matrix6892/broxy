#!/usr/bin/env python3
"""Shortcut-free tight_patient counterfactual top-up (14 jobs x 2 pairs = 28 raw pairs).

Explicitly forbids `памятка` in public controls so the `patient` class has ZERO lexical
shortcuts (using diverse public medical genres: lectures, reviews, clinic websites, FAQ,
medical articles, preventive brochures, clinical chapters, podcasts).
Uses tools/gate2_lab/flash4/transport.sh (Zero-PII, durable .sent markers, never prints API key).
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import flash_r6
from batch_common import Batch, run_batch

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


def render_patient(job, idx, private, public):
    if PAMYAT_RE.search(private) or PAMYAT_RE.search(public):
        return None, None, "pamyatka_forbidden"
    return flash_r6.render_pair(job, idx, private, public)


def main():
    batch = Batch(PAT_V2_DIR, flash_r6.system_prompt(), "v2_id", "q", render_patient, count=2)
    run_batch(batch, build_jobs(), flash_r6.TRANSPORT, "--decode-only" in sys.argv, workers=10)


if __name__ == "__main__":
    main()
