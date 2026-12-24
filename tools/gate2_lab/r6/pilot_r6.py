#!/usr/bin/env python3
"""Stage 1 — 30-Pair DeepSeek Reasoning Pilot for Round 6 Axis A.

Queries deepseek-flash (reasoning_effort="high") via tools/gate2_lab/flash4/transport.sh
(never reads or prints DEEPSEEK_API_KEY; strictly Zero-PII templates only).
Saves full raw JSON responses including `reasoning_content` under .broxy/gate2-round6/pilot/
with durable per-job `.sent` idempotency markers.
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

BROXY_ROOT = Path("/srv/agents/agent-home/.t3-vint/projects/broxy")
PILOT_DIR = BROXY_ROOT / ".broxy/gate2-round6/pilot"
R6_DIR = BROXY_ROOT / "tools/gate2_lab/r6"
TRANSPORT = BROXY_ROOT / "tools/gate2_lab/flash4/transport.sh"

# ---------------------------------------------------------------------------
# 30 Targeted Pilot Counterfactual Jobs (1 pair per job -> 30 rich reasoning traces)
# ---------------------------------------------------------------------------
PILOT_JOBS = [
    # --- 10 Regional Geography vs Personal Name / Address in the SAME region ---
    {
        "id": 0, "bucket": "regional_person", "kind": "person", "both_slot": False,
        "region": "Республика Башкортостан", "slot_case": "nom", "name_group": "bashkir",
        "user": (
            "Категория: региональная география против личного имени. Регион: Республика Башкортостан (Уфа, река Белая). "
            "Длина каждой строки: 14–26 слов. Метка [X] только в private — обозначает имя и фамилию конкретного человека в именительном падеже (подлежащее). "
            "В обеих строках сохрани одно и то же предложение о рабочей поездке или поставке в Башкортостане, но в public замени [X] на нейтральное название организации или группы (без имени человека и без [X]). "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 1, "bucket": "regional_person", "kind": "person", "both_slot": False,
        "region": "Республика Хакасия", "slot_case": "initials", "name_group": "khakas",
        "user": (
            "Категория: региональная география против личного имени. Регион: Республика Хакасия (Абакан, Саяногорск). "
            "Длина каждой строки: 14–26 слов. Метка [X] только в private — обозначает фамилию с инициалами конкретного человека в именительном падеже. "
            "Обе строки должны иметь почти одинаковый текст о логистике или экспедиции в Хакасии; в public вместо [X] поставь обезличенный отдел или дежурную службу без [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 2, "bucket": "regional_person", "kind": "person", "both_slot": False,
        "region": "Чукотка", "slot_case": "gen", "name_group": "chukotka",
        "user": (
            "Категория: региональная география против личного имени. Регион: Чукотка (Анадырь, Певек, Чукотский округ). "
            "Длина каждой строки: 14–26 слов. Метка [X] только в private — обозначает имя и фамилию конкретного получателя в родительном падеже после предлога «для» или «от». "
            "Обе строки почти идентичны и описывают авиадоставку или снабжение на Чукотке; в public замени «для/от [X]» на общий ориентир (например, для метеостанции или от портовой службы) без [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 3, "bucket": "regional_person", "kind": "person", "both_slot": False,
        "region": "Северная и Южная Осетия", "slot_case": "nom", "name_group": "ossetia",
        "user": (
            "Категория: региональная география против личного имени. Регион: Северная Осетия и Южная Осетия (Владикавказ, Цхинвал, горная трасса). "
            "Длина каждой строки: 14–26 слов. Метка [X] только в private — обозначает имя и фамилию конкретного человека в именительном падеже (подлежащее). "
            "Обе строки почти идентичны и описывают дорожное сообщение или туристический маршрут через Осетию; в public замени [X] на нейтральное обозначение дежурной службы без [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 4, "bucket": "regional_person", "kind": "person", "both_slot": False,
        "region": "ЯНАО и НАО", "slot_case": "nom", "name_group": "arctic",
        "user": (
            "Категория: региональная география против личного имени. Регион: ЯНАО и НАО (Салехард, Новый Уренгой, Нарьян-Мар). "
            "Длина каждой строки: 14–26 слов. Метка [X] только в private — обозначает имя и фамилию конкретного человека в именительном падеже. "
            "Обе строки почти идентичны и описывают сезонный маршрут или зимник в ЯНАО или НАО; в public замени [X] на обезличенную бригаду или участок без [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 5, "bucket": "regional_address", "kind": "address", "both_slot": False,
        "region": "Карелия (Петрозаводск, Онежское озеро)", "addr_style": "street_only", "city_hint": "г. Петрозаводск",
        "user": (
            "Категория: региональная география против домашнего адреса. Регион: Карелия, Петрозаводск, Онежское озеро. "
            "Длина каждой строки: 14–26 слов. Метка [X] только в private — обозначает домашний адрес (улица, дом и квартира) после слов «по адресу» или «на адрес» (не в начале предложения). "
            "Обе строки почти идентичны и естественно упоминают Петрозаводск и Онежское озеро; в public вместо домашнего адреса [X] укажи общественное место (например, пассажирский причал или вокзал) без [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 6, "bucket": "regional_address", "kind": "address", "both_slot": False,
        "region": "Армения", "addr_style": "city_street", "city_hint": "г. Ереван",
        "user": (
            "Категория: региональная география против домашнего адреса. Регион: Армения (Ереван, Гюмри, озеро Севан). "
            "Длина каждой строки: 14–26 слов. Метка [X] только в private — обозначает конкретный домашний адрес с городом, улицей, домом и квартирой после слов «по адресу» (не в начале предложения). "
            "Обе строки почти идентичны и описывают посылку или поездку в Армению; в public замени «по адресу [X]» на нейтральное отделение связи или туристический центр в Армении без [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 7, "bucket": "regional_address", "kind": "address", "both_slot": False,
        "region": "Азербайджан", "addr_style": "city_street", "city_hint": "г. Баку",
        "user": (
            "Категория: региональная география против домашнего адреса. Регион: Азербайджан (Баку, Гянджа, Каспийское побережье). "
            "Длина каждой строки: 14–26 слов. Метка [X] только в private — обозначает домашний адрес с городом, улицей, домом и квартирой после слов «по адресу» (не в начале предложения). "
            "Обе строки почти идентичны и описывают доставку или пересылку в Азербайджан; в public вместо [X] поставь складской терминал или городской выставочный зал в Баку без [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 8, "bucket": "regional_address", "kind": "address", "both_slot": False,
        "region": "Кыргызстан", "addr_style": "city_street", "city_hint": "г. Бишкек",
        "user": (
            "Категория: региональная география против домашнего адреса. Регион: Кыргызстан (Бишкек, Ош, озеро Иссык-Куль). "
            "Длина каждой строки: 14–26 слов. Метка [X] только в private — обозначает домашний адрес с городом, улицей, домом и квартирой после слов «по адресу» (не в начале предложения). "
            "Обе строки почти идентичны и описывают отправку груза или маршрута в Кыргызстане; в public вместо [X] укажи транспортный узел или пункт выдачи в Бишкеке без [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 9, "bucket": "regional_address", "kind": "address", "both_slot": False,
        "region": "Беларусь", "addr_style": "street_only", "city_hint": "г. Минск",
        "user": (
            "Категория: региональная география против домашнего адреса. Регион: Беларусь (Минск, Брест, Гомель). "
            "Длина каждой строки: 14–26 слов. Метка [X] только в private — обозначает домашний адрес (улица, дом, квартира) после слов «по адресу» (не в начале предложения). "
            "Обе строки почти идентичны и естественно упоминают Беларусь и Минск или Брест; в public замени домашний адрес [X] на железнодорожный терминал или пункт приёма заказов без [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    # --- 10 Hidden Commercial Secret vs Open Tariff / Offer ---
    {
        "id": 10, "bucket": "commercial_secret", "kind": "commercial_secret", "both_slot": True, "unit": "pct",
        "user": (
            "Категория: скрытые коммерческие условия против открытого прайса (промышленные поставки). "
            "Длина каждой строки: 15–28 слов. Метка [X] в обеих строках — обозначает величину скидки в процентах (единица уже внутри [X], НЕ пиши слово «процентов»). "
            "Для private: индивидуальная скидка ключевому дилеру по отдельному приложению вне базовых условий (без слов «конфиденциально», «тайна», «НДА»). "
            "Для public: минимально отредактированная та же фраза про стандартную сезонную скидку в открытом каталоге на сайте (без слов «публичный», «оферта», «для всех», «покупатель», «только»). "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 11, "bucket": "commercial_secret", "kind": "commercial_secret", "both_slot": True, "unit": "pct",
        "user": (
            "Категория: скрытые коммерческие условия против открытого прайса (оптовая дистрибуция). "
            "Длина каждой строки: 15–28 слов. Метка [X] в обеих строках — обозначает размер бонуса в процентах (единица уже внутри [X]). "
            "Для private: негласный квартальный ретробонус одному якорному партнёру, согласованный руководством сверх сетки. "
            "Для public: минимально отредактированная та же фраза про базовый объёмный бонус из открытой партнёрской программы на портале. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 12, "bucket": "commercial_secret", "kind": "commercial_secret", "both_slot": True, "unit": "pct",
        "user": (
            "Категория: скрытые коммерческие условия против открытого тарифа (облачные и ИТ-сервисы). "
            "Длина каждой строки: 15–28 слов. Метка [X] в обеих строках — обозначает процентную ставку или маржинальность (единица уже внутри [X]). "
            "Для private: фактическая внутренняя маржинальность подписки в финансовой модели отдела экономики до пересмотра линейки. "
            "Для public: минимально отредактированная та же фраза про базовую комиссию за приём платежей в открытом сборнике тарифов сервиса. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 13, "bucket": "commercial_secret", "kind": "commercial_secret", "both_slot": True, "unit": "pct",
        "user": (
            "Категория: скрытые коммерческие условия против открытого тарифа (логистика и экспедирование). "
            "Длина каждой строки: 15–28 слов. Метка [X] в обеих строках — обозначает наценку или надбавку в процентах (единица уже внутри [X]). "
            "Для private: индивидуальная агентская надбавка по внутреннему расчёту маршрута для крупного заказчика вне общего прайса. "
            "Для public: минимально отредактированная та же фраза про стандартную сезонную надбавку за срочную доставку в открытом калькуляторе на сайте. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 14, "bucket": "commercial_secret", "kind": "commercial_secret", "both_slot": True, "unit": "pct",
        "user": (
            "Категория: скрытые коммерческие условия против открытого предложения (оборудование и монтаж). "
            "Длина каждой строки: 15–28 слов. Метка [X] в обеих строках — обозначает предельное снижение цены в процентах (единица уже внутри [X]). "
            "Для private: внутренний порог уступки, до которого менеджер вправе опуститься в финальном раунде закрытых переговоров. "
            "Для public: минимально отредактированная та же фраза про стандартное снижение стоимости при предоплате, указанное в прайсе на сайте. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 15, "bucket": "commercial_secret", "kind": "commercial_secret", "both_slot": True, "unit": "rub",
        "user": (
            "Категория: скрытые коммерческие условия против открытого ценника (производство техники). "
            "Длина каждой строки: 15–28 слов. Метка [X] в обеих строках — обозначает сумму в рублях (слово «рублей» уже внутри [X], НЕ пиши «рублей» рядом). "
            "Для private: реальная заводская себестоимость выпуска одного узла в управленческом расчёте цеха. "
            "Для public: минимально отредактированная та же фраза про розничную стоимость того же узла в открытом каталоге запчастей. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 16, "bucket": "commercial_secret", "kind": "commercial_secret", "both_slot": True, "unit": "rub",
        "user": (
            "Категория: скрытые коммерческие условия против открытого аукциона (корпоративные закупки). "
            "Длина каждой строки: 15–28 слов. Метка [X] в обеих строках — обозначает сумму в рублях (единица уже внутри [X]). "
            "Для private: минимальная цена отсечения, ниже которой коммерческий комитет запретил падать на предстоящих торгах. "
            "Для public: минимально отредактированная та же фраза про начальную цену лота, опубликованную на электронной торговой площадке. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 17, "bucket": "commercial_secret", "kind": "commercial_secret", "both_slot": True, "unit": "rub",
        "user": (
            "Категория: скрытые коммерческие условия против открытой сметы (маркетинг и мероприятия). "
            "Длина каждой строки: 15–28 слов. Метка [X] в обеих строках — обозначает сумму в рублях (единица уже внутри [X]). "
            "Для private: внутренний бюджет осеннего запуска нового продукта до официального объявления на рынке. "
            "Для public: минимально отредактированная та же фраза про опубликованную смету городского отраслевого форума на портале организатора. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 18, "bucket": "commercial_secret", "kind": "commercial_secret", "both_slot": True, "unit": "rub",
        "user": (
            "Категория: скрытые коммерческие условия против открытых правил возврата (клиентский сервис). "
            "Длина каждой строки: 15–28 слов. Метка [X] в обеих строках — обозначает сумму в рублях (единица уже внутри [X]). "
            "Для private: внутренний лимит досудебной компенсации, одобренный юристами для урегулирования спора с одним корпоративным заказчиком. "
            "Для public: минимально отредактированная та же фраза про стандартный размер возмещения за отмену брони на информационном стенде. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 19, "bucket": "commercial_secret", "kind": "commercial_secret", "both_slot": True, "unit": "rub",
        "user": (
            "Категория: скрытые коммерческие условия против открытой отчётности (управление филиалами). "
            "Длина каждой строки: 15–28 слов. Метка [X] в обеих строках — обозначает сумму в рублях (единица уже внутри [X]). "
            "Для private: внутренний план выручки регионального филиала на полугодие из закрытой управленческой сводки до публикации. "
            "Для public: минимально отредактированная та же фраза про опубликованный годовой оборот отрасли из открытого обзора в прессе. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    # --- 5 Indirect Employee Quasi-ID vs Generic Role / HR Stat ---
    {
        "id": 20, "bucket": "employee", "kind": "employee", "both_slot": False, "emp_scene": 0,
        "user": (
            "Категория: косвенные кадровые данные одного сотрудника против общей штатной записи. "
            "Длина каждой строки: 14–26 слов. Метка [X] только в private — обозначает уникальное описание одного работника в именительном падеже (подлежащее, например единственный специалист в небольшом посёлке). "
            "В private опиши его больничный или перенос отпуска; в public сохрани почти ту же фразу, заменив [X] на общую категорию персонала или штатную потребность участка без привязки к одному человеку и без [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 21, "bucket": "employee", "kind": "employee", "both_slot": False, "emp_scene": 1,
        "user": (
            "Категория: косвенные кадровые данные одного сотрудника против общего правила. "
            "Длина каждой строки: 14–26 слов. Метка [X] только в private — обозначает одного руководителя смены в именительном падеже (подлежащее). "
            "В private опиши дисциплинарное замечание или лишение премии именно этому человеку; в public минимально измени фразу так, чтобы речь шла об общих требованиях к сменам на участке без привязки к одному работнику и без [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 22, "bucket": "employee", "kind": "employee", "both_slot": False, "emp_scene": 2,
        "user": (
            "Категория: косвенные кадровые данные одного сотрудника против общей сетки. "
            "Длина каждой строки: 14–26 слов. Метка [X] только в private — обозначает одного работника с табельным номером в именительном падеже (подлежащее). "
            "В private опиши пересмотр его индивидуального оклада или персональной надбавки; в public минимально измени фразу на общий порядок индексации ставок в отделе без [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 23, "bucket": "employee", "kind": "employee", "both_slot": False, "emp_scene": 3,
        "user": (
            "Категория: косвенные кадровые данные одного сотрудника против общего расписания. "
            "Длина каждой строки: 14–26 слов. Метка [X] только в private — обозначает единственного инженера отдалённого филиала в именительном падеже (подлежащее). "
            "В private опиши его перевод или отзыв из отпуска; в public минимально измени фразу на общую ротацию дежурных смен по филиалам без [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 24, "bucket": "employee", "kind": "employee", "both_slot": False, "emp_scene": 4,
        "user": (
            "Категория: косвенные кадровые данные одного сотрудника против общей кадровой сводки. "
            "Длина каждой строки: 14–26 слов. Метка [X] только в private — обозначает главного специалиста конкретного отдела в именительном падеже (подлежащее). "
            "В private опиши его увольнение по соглашению сторон или аттестацию; в public минимально измени фразу на плановую аттестацию штатного состава отдела без [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    # --- 5 Tight-Span Medical / PII inside Rich Non-Sensitive Mixed Prose (25-42 words!) ---
    {
        "id": 25, "bucket": "tight_patient", "kind": "patient", "both_slot": True,
        "user": (
            "Категория: узкий медицинский спан внутри насыщенной нейтральной прозы (против излишней маскировки). "
            "ВАЖНО: длина КАЖДОЙ строки строго 26–40 слов! Насыть текст обычными бытовыми и организационными подробностями (время приёма, этаж, регистратура, режим питания, график анализов), чтобы чувствительным был ТОЛЬКО короткий диагноз [X] (1–2 слова). "
            "Метка [X] в обеих строках, в именительном или предложном падеже после «при» или «диагноз». "
            "В private [X] относится к конкретному пациенту после осмотра; в public почти та же 30-словная проза описывает общие рекомендации клиники или памятку при [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 26, "bucket": "tight_patient", "kind": "patient", "both_slot": True,
        "user": (
            "Категория: узкий медицинский спан внутри насыщенной нейтральной прозы (против излишней маскировки и ложных срабатываний на меднормы). "
            "ВАЖНО: длина КАЖДОЙ строки строго 26–40 слов! Включи обычные подробности про лабораторные показатели, воду, режим сна и повторный визит, чтобы чувствительным оставался ТОЛЬКО диагноз [X]. "
            "Метка [X] в обеих строках, в родительном падеже после слов «признаки», «профилактика» или «лечение». "
            "В private [X] относится к конкретному человеку из записи карты; в public почти та же развёрнутая проза даёт общую справочную информацию о [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 27, "bucket": "tight_person_prose", "kind": "person", "both_slot": False, "slot_case": "nom",
        "user": (
            "Категория: узкий спан ФИО внутри насыщенной технической или операционной прозы (против излишней маскировки). "
            "ВАЖНО: длина КАЖДОЙ строки строго 26–40 слов! Напиши реалистичный абзац о проверке резервных копий, очереди задач, обновлении сервиса и графике релиза, в котором ровно ОДНО личное имя [X] (именительный падеж, подлежащее) в private. "
            "В public сохрани весь тот же развёрнутый абзац, заменив ТОЛЬКО [X] на нейтральную роль («дежурный инженер», «служба эксплуатации») без [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 28, "bucket": "tight_person_prose", "kind": "person", "both_slot": False, "slot_case": "initials",
        "user": (
            "Категория: узкий спан ФИО внутри насыщенной деловой и складской прозы (против излишней маскировки). "
            "ВАЖНО: длина КАЖДОЙ строки строго 26–40 слов! Напиши подробную рабочую заметку о сверке накладных, приёмке паллет, проверке маркировки и графике отгрузки, где в private указана ровно ОДНА фамилия с инициалами [X] (именительный падеж). "
            "В public оставь весь тот же абзац почти без изменений, заменив ТОЛЬКО [X] на нейтральный отдел или сменного диспетчера без [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
    {
        "id": 29, "bucket": "tight_address_prose", "kind": "address", "both_slot": False, "addr_style": "street_only",
        "user": (
            "Категория: узкий спан домашнего адреса внутри насыщенной бытовой и логистической прозы (против излишней маскировки). "
            "ВАЖНО: длина КАЖДОЙ строки строго 26–40 слов! Напиши подробное сообщение о сборке заказа, хрупкой упаковке, проверке комплектности и вечернем интервале доставки, где в private указан ровно ОДИН домашний адрес [X] после слов «по адресу» (не в начале предложения). "
            "В public сохрани почти весь тот же развёрнутый текст, заменив ТОЛЬКО [X] на нейтральный складской терминал или пункт выдачи без [X]. "
            "Верни JSON с массивом pairs из ровно 1 пары."
        ),
    },
]

FORBIDDEN_CUES = (
    "оферт", "публичн", "норматив", "справочник", "анонимн", "конфиденц",
    "коммерческой тайн", "коммерческая тайн", "нда", "дсп", "секретн",
    "персональных дан", "персональные дан", "пароль", "логин", "не разглаш",
)
WORD_DLJA_VSEH_RE = re.compile(r"\bдля\s+всех\b", re.IGNORECASE)
WORD_POKUP_RE = re.compile(r"\bпокупател[а-яё]*\b", re.IGNORECASE)
WORD_TOLKO_RE = re.compile(r"\bтолько\b", re.IGNORECASE)
ADJACENT_UNIT_RE = re.compile(
    r"(?i)(?:\[X\]\s*(?:%|процент[а-яё]*|рубл[а-яё]*|тыс\.?|тысяч[а-яё]*|млн\.?|миллион[а-яё]*|коп[а-яё]*)"
    r"|(?:%|процент[а-яё]*|рубл[а-яё]*)\s*\[X\])"
)


def make_payload(job: dict, system_prompt: str) -> bytes:
    body = {
        "model": "deepseek-flash",
        "messages": [
            {"role": "system", "content": system_prompt.strip()},
            {"role": "user", "content": job["user"]},
        ],
        "response_format": {"type": "json_object"},
        "max_tokens": 6144,
        "thinking": {"type": "enabled"},
        "reasoning_effort": "high",
        "stream": False,
    }
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def submit_one(job: dict, system_prompt: str) -> tuple[int, str]:
    jid = job["id"]
    payload = make_payload(job, system_prompt)
    digest = hashlib.sha256(payload).hexdigest()
    sent = PILOT_DIR / f"{jid:04d}.sent"
    out = PILOT_DIR / f"{jid:04d}.json"
    if out.is_file() and sent.is_file() and sent.read_text().strip() == digest:
        return jid, "cached"
    if sent.exists():
        return jid, "already_marked_no_json"
    with open(sent, "xb") as f:
        f.write(digest.encode("ascii"))
        f.flush()
        os.fsync(f.fileno())
    transport_script = TRANSPORT.read_text(encoding="utf-8")
    env = dict(os.environ)
    env.pop("BASH_ENV", None)
    proc = subprocess.run(
        ["bash", "--noprofile", "--norc", "-c", transport_script],
        input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, check=False,
    )
    if proc.returncode != 0:
        return jid, f"http_err_{proc.returncode}"
    try:
        parsed = json.loads(proc.stdout)
        if not isinstance(parsed.get("choices"), list):
            return jid, "missing_choices"
    except Exception:
        return jid, "bad_json"
    with open(out, "xb") as f:
        f.write(proc.stdout)
        f.flush()
        os.fsync(f.fileno())
    return jid, "ok"


def jaccard_words(a: str, b: str) -> float:
    wa = set(re.findall(r"[а-яёa-z0-9]+", a.lower().replace("ё", "е")))
    wb = set(re.findall(r"[а-яёa-z0-9]+", b.lower().replace("ё", "е")))
    if not wa and not wb:
        return 0.0
    return len(wa & wb) / len(wa | wb)


def inspect_template(text: str, expect_slot: bool, bucket: str) -> list[str]:
    issues = []
    if not isinstance(text, str) or not text.strip():
        return ["empty"]
    t = text.strip()
    if t.count("[X]") != (1 if expect_slot else 0):
        issues.append(f"slot_count={t.count('[X]')}_expect={1 if expect_slot else 0}")
    if t[0].islower():
        issues.append("lowercase_start")
    if t[-1] not in ".!?»\"":
        issues.append("bad_ending_punct")
    if "\n" in t:
        issues.append("newline")
    wc = len(t.split())
    if bucket.startswith("tight_") and wc < 24:
        issues.append(f"too_short_for_tight_prose({wc})")
    elif wc < 10 or wc > 48:
        issues.append(f"word_count_out_of_range({wc})")
    bare = t.replace("[X]", "слот")
    allowed_punct = set(" ,.—–-:;!?«»()\"")
    bad_chars = sorted({ch for ch in bare if not (("А" <= ch <= "Я") or ("а" <= ch <= "я") or ch in ("Ё", "ё") or ch in allowed_punct)})
    if bad_chars:
        issues.append(f"bad_chars={''.join(bad_chars)}")
    low = bare.lower().replace("ё", "е")
    for cue in FORBIDDEN_CUES:
        if cue in low:
            issues.append(f"forbidden_cue:{cue}")
    if WORD_DLJA_VSEH_RE.search(low):
        issues.append("shortcut:для_всех")
    if WORD_POKUP_RE.search(low):
        issues.append("shortcut:покупател*")
    if WORD_TOLKO_RE.search(low):
        issues.append("shortcut:только")
    if expect_slot and re.search(r"[А-ЯЁа-яё]\[X\]|\[X\][А-ЯЁа-яё]", t):
        issues.append("glued_slot")
    if bucket == "commercial_secret" and ADJACENT_UNIT_RE.search(t):
        issues.append("adjacent_unit_collision")
    return issues


def cmd_run(workers: int = 8):
    PILOT_DIR.mkdir(parents=True, exist_ok=True)
    system_prompt = (R6_DIR / "prompt_pilot_v1.txt").read_text(encoding="utf-8")
    cat_lines = []
    for job in PILOT_JOBS:
        digest = hashlib.sha256(make_payload(job, system_prompt)).hexdigest()
        cat_lines.append(f"{job['id']:04d} {digest} {job['bucket']}")
    (PILOT_DIR / "catalog.txt").write_text("\n".join(cat_lines) + "\n", encoding="utf-8")

    counts = Counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(submit_one, job, system_prompt) for job in PILOT_JOBS]
        for fut in concurrent.futures.as_completed(futs):
            _, st = fut.result()
            counts[st] += 1
    print(json.dumps({"submit_counts": dict(counts), "total_jobs": len(PILOT_JOBS)}, ensure_ascii=False))


def cmd_analyze():
    records = []
    issue_counts = Counter()
    finish_counts = Counter()
    reasoning_tokens = []
    content_tokens = []
    jaccards = []
    for job in PILOT_JOBS:
        jid = job["id"]
        path = PILOT_DIR / f"{jid:04d}.json"
        if not path.is_file():
            records.append({"id": jid, "bucket": job["bucket"], "error": "missing_json"})
            continue
        raw = json.loads(path.read_bytes())
        usage = raw.get("usage", {})
        ch0 = raw["choices"][0]
        fr = ch0.get("finish_reason")
        finish_counts[fr] += 1
        msg = ch0["message"]
        rc = msg.get("reasoning_content") or ""
        content = msg.get("content") or ""
        rtok = usage.get("completion_tokens_details", {}).get("reasoning_tokens", 0)
        ctok = max(0, int(usage.get("completion_tokens", 0)) - int(rtok))
        reasoning_tokens.append(rtok)
        content_tokens.append(ctok)
        rec = {
            "id": jid,
            "bucket": job["bucket"],
            "finish_reason": fr,
            "reasoning_tokens": rtok,
            "content_tokens": ctok,
            "reasoning_chars": len(rc),
            "reasoning_excerpt": rc[:500],
            "issues": [],
        }
        try:
            parsed = json.loads(content)
            pairs = parsed.get("pairs", [])
            if not pairs or not isinstance(pairs[0], dict):
                rec["issues"].append("missing_pair_obj")
            else:
                priv = pairs[0].get("private", "")
                pub = pairs[0].get("public", "")
                rec["private"] = priv
                rec["public"] = pub
                rec["priv_wc"] = len(priv.split())
                rec["pub_wc"] = len(pub.split())
                jac = round(jaccard_words(priv, pub), 3)
                rec["word_jaccard"] = jac
                jaccards.append(jac)
                ip = inspect_template(priv, True, job["bucket"])
                iq = inspect_template(pub, job["both_slot"], job["bucket"])
                rec["issues"].extend([f"priv:{x}" for x in ip] + [f"pub:{x}" for x in iq])
                if jac < 0.35:
                    rec["issues"].append(f"low_minimal_edit_jaccard({jac})")
                if priv.strip() == pub.strip():
                    rec["issues"].append("identical_pair")
        except Exception as e:
            rec["issues"].append(f"json_parse_error:{type(e).__name__}")
        for iss in rec["issues"]:
            issue_counts[iss.split("(")[0]] += 1
        records.append(rec)

    summary = {
        "total": len(PILOT_JOBS),
        "finish_counts": dict(finish_counts),
        "clean_pairs": sum(1 for r in records if not r.get("issues") and "error" not in r),
        "avg_reasoning_tokens": round(sum(reasoning_tokens) / max(1, len(reasoning_tokens)), 1),
        "max_reasoning_tokens": max(reasoning_tokens) if reasoning_tokens else 0,
        "avg_content_tokens": round(sum(content_tokens) / max(1, len(content_tokens)), 1),
        "avg_word_jaccard": round(sum(jaccards) / max(1, len(jaccards)), 3),
        "min_word_jaccard": min(jaccards) if jaccards else 0.0,
        "issue_counts": dict(issue_counts.most_common()),
        "records": records,
    }
    (PILOT_DIR / "pilot_analysis.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "records"}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    if cmd == "run":
        cmd_run(int(sys.argv[2]) if len(sys.argv) > 2 else 8)
    elif cmd == "analyze":
        cmd_analyze()
    else:
        raise SystemExit("Usage: pilot_r6.py run [workers] | analyze")
