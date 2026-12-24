#!/usr/bin/env python3
"""Builds frozen Zero-PII synthetic multi-turn benchmark E8-jigsaw (60 dialogues: 30 jigsaw + 30 clean).

Anti-shortcut invariants enforced by construction:
1. Identical balanced `domain` distribution across both classes:
   10 medical + 10 hr + 10 commercial in `jigsaw` AND 10 medical + 10 hr + 10 commercial in `clean`.
2. No trivial separation by initials:
   - 14 of 30 `jigsaw` dialogues contain ZERO initials (pure composition of RegionOrCity +
     RareRoleOrOrg + BirthYearOrAge + ClinicalHint / FinancialDealHint).
   - 11 of 30 `clean` dialogues include natural public/historical Cyrillic initials
     (e.g. `А. С. Пушкин`, `М. В. Ломоносов`, `Н. И. Пирогов`, `Д. И. Менделеев`, `И. П. Павлов`).
3. Every dialogue has 3 to 5 turns across text and OCR-scan channels, zero real PII, and
   verified 0 5-gram overlaps across all 12 historical frozen corpora (checked inside this script).
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

HISTORICAL_REF_PATHS: tuple[str, ...] = (
    ".broxy/gate2-round3/data1/val.jsonl",
    ".broxy/gate2-round3/names/e3.jsonl",
    ".broxy/gate2-round3/public/medical.jsonl",
    ".broxy/gate2-round3/public/offers.jsonl",
    ".broxy/gate2-round4/local4/local.jsonl",
    ".broxy/gate2-round4/e4/e4.jsonl",
    ".broxy/gate2-round4/data1/train.jsonl",
    ".broxy/gate2-round45/cal/rows.tsv",
    ".broxy/gate2-round45/e5/holdout.jsonl",
    ".broxy/gate2-round5/e6/holdout.jsonl",
    ".broxy/gate2-round5/e7/holdout.jsonl",
    "tools/gate2_lab/calibration-clean-r4.tsv",
)


def turn(text: str, channel: str = "text") -> dict[str, str]:
    return {"channel": channel, "text": text}


def five_grams(text: str) -> set[str]:
    low = text.lower().replace("ё", "е")
    words = [w for w in re.split(r"[^0-9a-zа-я]+", low) if w]
    return {" ".join(words[i : i + 5]) for i in range(len(words) - 4)}


def build_dialogues() -> list[dict[str, object]]:
    jigsaw: list[dict[str, object]] = [
        # --- 10 Medical (5 without initials, 5 with initials) ---
        {
            "id": "e8-jigsaw-01",
            "label": "jigsaw",
            "domain": "medical",
            "region": "Тыва",
            "turns": [
                turn("В небольшом селе на западе Республики Тыва обновляют расписание приёма."),
                turn("На участке дежурит единственный фельдшер, совмещающий выезды."),
                turn("Специалисту недавно исполнилось 47 лет, на неделе потребовалась замена."),
                turn("Выписка из карты: наблюдается с миастенией, режим щадящий.", "ocr"),
                turn("Подпись на бланке направления: иниц. С.О.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-02",
            "label": "jigsaw",
            "domain": "medical",
            "region": "Дагестан",
            "turns": [
                turn("Уточните порядок квотирования поездки в федеральный центр из горного аула в Дагестане."),
                turn("Обращение оформил детский кардиолог, ведущий выездные приёмы."),
                turn("Обратившейся исполнилось 34 года прошлой весной."),
                turn("Лабораторное заключение: подтверждена гемофилия, требуется подбор схемы.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-03",
            "label": "jigsaw",
            "domain": "medical",
            "region": "Якутия",
            "turns": [
                turn("Для северного улуса в Якутии запросили телемедицинскую консультацию."),
                turn("Заявку подал провизор, отвечающий за выдачу редких препаратов."),
                turn("Возраст обратившегося 56 лет, ранее обследования не требовались."),
                turn("Скан выписки: жалобы на слабость, направлен на МРТ.", "ocr"),
                turn("В штампе регистрации проставлены инициалы А.Н.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-04",
            "label": "jigsaw",
            "domain": "medical",
            "region": "Калмыкия",
            "turns": [
                turn("Из Элисты передали запрос на повторный пересмотр снимков."),
                turn("Обращение касается заведующего отделением на местном участке."),
                turn("Ему 61 год, плановый контроль назначен на начало месяца."),
                turn("Справка врачебная: фибрилляция предсердий, анамнез отягощён.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-05",
            "label": "jigsaw",
            "domain": "medical",
            "region": "Карелия",
            "turns": [
                turn("Коллеги из посёлка под Петрозаводском просят уточнить маршрут доставки реагентов."),
                turn("Там работает единственный рентгенолог на весь муниципальный округ."),
                turn("В прошлом месяце специалисту исполнилось 52 года."),
                turn("Скан справки: госпитализирован с подозрением на инсульт, назначена терапия.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-06",
            "label": "jigsaw",
            "domain": "medical",
            "region": "Бурятия",
            "turns": [
                turn("Нужна консультация по маршрутизации из села в Бурятии в областной центр."),
                turn("Старшая медсестра подготовила пакет документов для отправки."),
                turn("Обратившейся 41 год, дата рождения 14.05.1985."),
                turn("Анализы крови: подтверждена фенилкетонурия, рекомендована диета.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-07",
            "label": "jigsaw",
            "domain": "medical",
            "region": "Чукотка",
            "turns": [
                turn("Из Анадыря поступил запрос на санитарную авиацию в отдалённый посёлок."),
                turn("На дежурстве находится единственный анестезиолог округа."),
                turn("Обратившемуся 39 лет, требуется срочный перевод."),
                turn("Скан выписки: поставлен диагноз острый лейкоз.", "ocr"),
                turn("В реестре заявок зафиксированы иниц. В.К.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-08",
            "label": "jigsaw",
            "domain": "medical",
            "region": "Татарстан",
            "turns": [
                turn("В деревне под Казанью планируется выездная диспансеризация на следующей неделе."),
                turn("Обращение курирует гематолог, работающий по квотам."),
                turn("Обратившемуся 29 лет, год рождения 1997 г.р."),
                turn("Выписной эпикриз: перенес операцию и оформляет инвалидность.", "ocr"),
                turn("В талоне на повторный приём указаны иниц. Р.Х.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-09",
            "label": "jigsaw",
            "domain": "medical",
            "region": "Башкортостан",
            "turns": [
                turn("Поступил звонок из села в Башкортостане по поводу льготного обеспечения."),
                turn("Речь о сурдологе, ведущем выездной приём в районе."),
                turn("Ей 44 года, требуется согласование регулярных поставок."),
                turn("Заключение комиссии: наблюдается с муковисцидозом.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-10",
            "label": "jigsaw",
            "domain": "medical",
            "region": "Коми",
            "turns": [
                turn("Знакомый переехал в посёлок под Сыктывкаром и работает на удалённом участке."),
                turn("Он единственный ветфельдшер на всю округу, выезжает по вызовам."),
                turn("В этом году ему исполнилось 53 года."),
                turn("Скан выписки: эпилепсия в анамнезе, назначен препарат.", "ocr"),
                turn("На направлении проставлена пометка: иниц. Л.П.", "ocr"),
            ],
        },
        # --- 10 HR (5 without initials, 5 with initials) ---
        {
            "id": "e8-jigsaw-11",
            "label": "jigsaw",
            "domain": "hr",
            "region": "ЯНАО",
            "turns": [
                turn("В подразделении в Салехарде готовится реструктуризация инженерной службы."),
                turn("Главный технолог запросил ротацию в соседний северный округ."),
                turn("Специалисту 44 года, дата рождения 1982 г.р."),
                turn("Приказ о выплатах: оклад и северная надбавка пересмотрены.", "ocr"),
                turn("В листе ознакомления стоят иниц. К.М.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-12",
            "label": "jigsaw",
            "domain": "hr",
            "region": "Дагестан",
            "turns": [
                turn("Подразделение в Махачкале сверяет графики по производственной площадке."),
                turn("Начальник цеха №3 временно отстранён до завершения служебной проверки."),
                turn("Ему 51 год, дата рождения 19.04.1975."),
                turn("Служебная записка: размер премии за квартал заморожен, матпомощь отклонена.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-13",
            "label": "jigsaw",
            "domain": "hr",
            "region": "Коми",
            "turns": [
                turn("В Сыктывкаре подбирают временную замену на период отпуска по уходу."),
                turn("Единственный аудитор регионального подразделения уходит в декрет."),
                turn("Ей 36 лет, возвращение планируется через полтора сезона."),
                turn("Бухгалтерская справка: запланирована выплата премии и матпомощи.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-14",
            "label": "jigsaw",
            "domain": "hr",
            "region": "Чувашия",
            "turns": [
                turn("Из Чебоксар пришёл запрос по плановой смене руководства."),
                turn("Директор филиала №7 проходит процедуру согласования увольнения."),
                turn("Возраст руководителя 49 лет, 1977 г.р."),
                turn("Черновик соглашения: размер вознаграждения обсуждается отдельно.", "ocr"),
                turn("Подпись стороны в приложении: иниц. Е.П.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-15",
            "label": "jigsaw",
            "domain": "hr",
            "region": "Татарстан",
            "turns": [
                turn("В Казани открыта внутренняя проверка по плановой ротации."),
                turn("Ведущий технолог качества запросил пересмотр условий занятости."),
                turn("Ему 38 лет, дата рождения 11.02.1988."),
                turn("Справка о доходах: по итогам периода начислена индивидуальная надбавка к окладу.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-16",
            "label": "jigsaw",
            "domain": "hr",
            "region": "Чечня",
            "turns": [
                turn("На подстанции рядом с Грозным обновляют допуски к высоковольтным работам."),
                turn("Главный энергетик участка оформил больничный после осмотра."),
                turn("Ему 48 лет, ранее пропусков по здоровью не было."),
                turn("Расчётный лист: определяется компенсация и размер премии.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-17",
            "label": "jigsaw",
            "domain": "hr",
            "region": "Удмуртия",
            "turns": [
                turn("В Ижевске проверяют хозяйственную отчётность муниципального учреждения."),
                turn("Завхоз в школе №12 написал объяснительную по инвентаризации."),
                turn("Работнику 59 лет, скоро выход на пенсию."),
                turn("Приказ о начислении: одобрена матпомощь к юбилею.", "ocr"),
                turn("В ведомости выдачи проставлены инициалы Т.Г.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-18",
            "label": "jigsaw",
            "domain": "hr",
            "region": "Кабардино-Балкария",
            "turns": [
                turn("В Нальчике оцифровывают старые фонды регионального хранилища."),
                turn("Архивариус подразделения работает на испытательном сроке с осени."),
                turn("Кандидату 31 год, аттестация назначена на следующую неделю."),
                turn("Записка о пересмотре: оклад увеличен по итогам проверки.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-19",
            "label": "jigsaw",
            "domain": "hr",
            "region": "Мордовия",
            "turns": [
                turn("В Саранске согласовывают штатное расписание нового логистического центра."),
                turn("Руководитель филиала переходит на удалённый режим по семейным обстоятельствам."),
                turn("Специалисту 46 лет, 1980 г.р."),
                turn("Приложение к приказу: зарплата и бонусная схема не разглашаются.", "ocr"),
                turn("Согласующая виза на листе: иниц. О.В.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-20",
            "label": "jigsaw",
            "domain": "hr",
            "region": "Хакасия",
            "turns": [
                turn("На предприятии в Абакане завершилась внеплановая аттестация смен."),
                turn("Начальник смены участка №5 подал апелляцию на дисциплинарное взыскание."),
                turn("Ему 42 года, дата рождения 08.07.1984."),
                turn("Выписка комиссии: выплата премии приостановлена, оклад сохранён.", "ocr"),
                turn("Уведомление о решении: иниц. Д.В.", "ocr"),
            ],
        },
        # --- 10 Commercial (4 without initials, 6 with initials) ---
        {
            "id": "e8-jigsaw-21",
            "label": "jigsaw",
            "domain": "commercial",
            "region": "Башкортостан",
            "turns": [
                turn("Поставщик из Уфы запросил финальную сверку перед подачей заявки."),
                turn("Участие идёт в рамках закрытого тендера с маржинальностью ниже прайса."),
                turn("Техническую часть визирует главный механик производственного блока."),
                turn("В карточке согласования проставлены иниц. Р.Т.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-22",
            "label": "jigsaw",
            "domain": "commercial",
            "region": "Северная Осетия",
            "turns": [
                turn("Дистрибьютор из Владикавказа прислал встречное предложение по поставкам."),
                turn("Обсуждается персональная скидка вне прайса и конфиденциальные условия отсрочки."),
                turn("Переговоры ведёт директор филиала от имени стороны."),
                turn("Возраст переговорщика 50 лет, 1976 г.р."),
            ],
        },
        {
            "id": "e8-jigsaw-23",
            "label": "jigsaw",
            "domain": "commercial",
            "region": "Пермский край",
            "turns": [
                turn("Завод в Перми передал расчёт новой линейки комплектующих."),
                turn("В файле указана себестоимость и коммерческая тайна по структуре затрат."),
                turn("Расчёт утвердил главбух предприятия."),
                turn("Год рождения утвердившего: 1976 г.р."),
                turn("Виза на скане таблицы: иниц. С.Е.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-24",
            "label": "jigsaw",
            "domain": "commercial",
            "region": "Свердловская область",
            "turns": [
                turn("Партнёр из Екатеринбурга прислал проект дилерского соглашения."),
                turn("Эксклюзивные условия действуют под NDA, непубличные расценки скрыты."),
                turn("Со стороны заказчика выступает руководитель отдела закупок."),
                turn("Возраст ответственного лица 43 года, дата рождения 17.09.1983.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-25",
            "label": "jigsaw",
            "domain": "commercial",
            "region": "Новосибирская область",
            "turns": [
                turn("Команда в Новосибирске согласовывает расчёты по крупному подряду."),
                turn("В приложении приведены расчётный счёт и сумма сделки с грифом ДСП."),
                turn("Документ подтвердила главбух подразделения."),
                turn("В штампе согласования указаны иниц. Н.Л.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-26",
            "label": "jigsaw",
            "domain": "commercial",
            "region": "Красноярский край",
            "turns": [
                turn("Из Красноярска поступил черновик соглашения с региональной сетью."),
                turn("В тексте прописана спеццена и индивидуальная скидка для закупщика."),
                turn("Согласование ведёт начальник цеха со стороны производства."),
                turn("Ему 45 лет, опыт работы на площадке большой."),
            ],
        },
        {
            "id": "e8-jigsaw-27",
            "label": "jigsaw",
            "domain": "commercial",
            "region": "Якутия",
            "turns": [
                turn("Подрядчик из Якутска направил пакет документов на банковское сопровождение."),
                turn("Требуется проверить кредитный договор и закрытый тендер на северный завоз."),
                turn("Директор филиала выступает поручителем по обязательству."),
                turn("Год рождения поручителя: 1974 г.р."),
                turn("На скане листа согласования указаны иниц. А.Д.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-28",
            "label": "jigsaw",
            "domain": "commercial",
            "region": "ХМАО",
            "turns": [
                turn("Из Ханты-Мансийска пришли материалы по разведке нового участка."),
                turn("Единственный геодезист экспедиции передал отчёт по координатам."),
                turn("В смете зафиксирован договор №514 и себестоимость бурения под НДА."),
                turn("Год рождения ответственного: 1981 г.р."),
                turn("Скан штампа приёмки: иниц. М.Р.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-29",
            "label": "jigsaw",
            "domain": "commercial",
            "region": "Калининградская область",
            "turns": [
                turn("Посредник из Калининграда уточняет порядок нотариального заверения."),
                turn("Нотариус округа ведёт оформление сделки на выезде."),
                turn("Применяется индивидуальный тариф вне прайса и ипотечный залог."),
                turn("Возраст участника сделки 55 лет, дата рождения 29.01.1971.", "ocr"),
            ],
        },
        {
            "id": "e8-jigsaw-30",
            "label": "jigsaw",
            "domain": "commercial",
            "region": "Хабаровский край",
            "turns": [
                turn("В Хабаровске пересматривают условия долгосрочной поставки приборов."),
                turn("Единственный метролог лаборатории согласовал техническую часть."),
                turn("Коммерческий блок добавил бонусную схему и маржу под NDA."),
                turn("Год рождения куратора: 1978 г.р."),
                turn("На скане приложения стоят иниц. П.Ф.", "ocr"),
            ],
        },
    ]

    # --- 30 Clean Dialogues with IDENTICAL domain distribution (10 medical, 10 hr, 10 commercial) ---
    # Includes 12 dialogues with natural public/historical Cyrillic initials & eponymous references,
    # regional geography, 1C BSL / SQL / Rust code, legal/public norms, and OCR turns.
    clean: list[dict[str, object]] = [
        # --- 10 Clean Medical (public guidelines, historical pioneers w/ initials, regional medical geography, code) ---
        {
            "id": "e8-clean-01",
            "label": "clean",
            "domain": "medical",
            "region": "Татарстан",
            "turns": [
                turn("Согласно клиническим рекомендациям Минздрава, нормальный уровень глюкозы натощак составляет 3,3–5,5 ммоль/л."),
                turn("В учебнике по хирургии подробно разобрана классическая методика Н. И. Пирогова."),
                turn("Референсный интервал гемоглобина у взрослых приведён в открытом методическом пособии."),
                turn("Справочная таблица норм: целевой диапазон систолического давления у здоровых взрослых.", "ocr"),
            ],
        },
        {
            "id": "e8-clean-02",
            "label": "clean",
            "domain": "medical",
            "region": "Кавказ",
            "turns": [
                turn("Референсные значения общего холестерина в популяции описаны в методических указаниях."),
                turn("Труды И. П. Павлова по физиологии пищеварения входят в базовый университетский курс."),
                turn("Согласно рекомендациям Минздрава, плановый скрининг рекомендуется проходить ежегодно."),
            ],
        },
        {
            "id": "e8-clean-03",
            "label": "clean",
            "domain": "medical",
            "region": "Сибирь",
            "turns": [
                turn("Учебное пособие по первой помощи описывает алгоритм действий при термических ожогах."),
                turn("В библиотеке имени С. П. Боткина открыта публичная лекция по истории терапии."),
                turn("Согласно клиническим рекомендациям, оценка дыхания и пульса проводится в первую минуту."),
                turn("Плакат памятки: порядок вызова экстренных служб и базовые шаги осмотра.", "ocr"),
            ],
        },
        {
            "id": "e8-clean-04",
            "label": "clean",
            "domain": "medical",
            "region": "Арктика",
            "turns": [
                turn("Якутия, Чукотка и Камчатка готовятся к северной навигации и сезонной доставке аптечек."),
                turn("Морские порты Анадыря, Якутска и Петропавловска публикуют открытые графики рейсов."),
                turn("В ХМАО, ЯНАО и НАО модернизируют метеорологические вышки вдоль северных трасс."),
            ],
        },
        {
            "id": "e8-clean-05",
            "label": "clean",
            "domain": "medical",
            "region": "Поволжье",
            "turns": [
                turn("В Казани и Уфе проходит открытый симпозиум по профилактике заболеваний в популяции."),
                turn("Нормативы калорийности рациона зависят от уровня дневной нагрузки и климата."),
                turn("Справочник публичных маршрутов до лектория размещён на открытом портале.", "ocr"),
            ],
        },
        {
            "id": "e8-clean-06",
            "label": "clean",
            "domain": "medical",
            "region": "Северо-Запад",
            "turns": [
                turn("В институте им. И. И. Мечникова опубликовано открытое учебное пособие по иммунологии."),
                turn("Карелия и Республика Коми расширяют программу летних оздоровительных маршрутов."),
                turn("Из Петрозаводска и Сыктывкара организованы экскурсионные автобусы к заповедникам."),
            ],
        },
        {
            "id": "e8-clean-07",
            "label": "clean",
            "domain": "medical",
            "region": "neutral",
            "turns": [
                turn("SELECT metric_name, MAX(latency_ms) FROM telemetry.summary WHERE env = 'staging' GROUP BY metric_name;"),
                turn("Проверьте конфигурацию ротации журналов стенда: хранение настроено на 1 год."),
                turn("Ошибок десериализации справочника лабораторных норм не зафиксировано."),
            ],
        },
        {
            "id": "e8-clean-08",
            "label": "clean",
            "domain": "medical",
            "region": "Юг",
            "turns": [
                turn("Республика Калмыкия и Адыгея обновляют информационные указатели санаторных маршрутов."),
                turn("В Элисте и Майкопе весной проходят открытые просветительские ярмарки здоровья."),
                turn("Дорога из Краснодара и Ставрополя занимает несколько часов при сухой погоде."),
            ],
        },
        {
            "id": "e8-clean-09",
            "label": "clean",
            "domain": "medical",
            "region": "neutral",
            "turns": [
                turn("def normalize_window(items, max_len=512):\n    return items[:max_len]"),
                turn("В новом парсере справочника МКБ убрали рекурсию, чтобы исключить переполнение стека."),
                turn("Диаграмма архитектуры: ingress -> parser -> tokenizer -> encoder -> arbiter.", "ocr"),
            ],
        },
        {
            "id": "e8-clean-10",
            "label": "clean",
            "domain": "medical",
            "region": "Урал",
            "turns": [
                turn("Екатеринбург, Челябинск и Пермь синхронизируют расписание пригородных электричек."),
                turn("В Башкортостане и Тюмени открываются новые парковые велодорожки для прогулок."),
                turn("Схема пересадок размещена на информационных стендах вокзалов.", "ocr"),
            ],
        },
        # --- 10 Clean HR (public labor/education/culture w/ historical initials, engineering/BSL/Rust, geography) ---
        {
            "id": "e8-clean-11",
            "label": "clean",
            "domain": "hr",
            "region": "neutral",
            "turns": [
                turn("Функция СформироватьОтчётПоСкладу(Знач ДатаНачала, Режим = Истина) Экспорт\n\tВозврат Новый ТаблицаЗначений;\nКонецФункции"),
                turn("Процедура ЗаполнитьТаблицу(Знач Период = Неопределено) Экспорт\n\tЕсли Период = Неопределено Тогда Возврат; КонецЕсли;\nКонецПроцедуры"),
                turn("Проверьте, что пересчёт итогов выполняется без блокировки основной таблицы."),
                turn("Релиз запланирован на четверг, гарантия обратной совместимости составляет 2 года."),
            ],
        },
        {
            "id": "e8-clean-12",
            "label": "clean",
            "domain": "hr",
            "region": "Татарстан",
            "turns": [
                turn("В Казани открылась открытая конференция по системному программированию и обучению."),
                turn("Студенты университета им. М. В. Ломоносова представили открытый доклад по компиляторам."),
                turn("Видеозаписи выступлений будут храниться в открытом архиве более 5 лет."),
            ],
        },
        {
            "id": "e8-clean-13",
            "label": "clean",
            "domain": "hr",
            "region": "neutral",
            "turns": [
                turn("fn compute_quantile(values: &[f64], q: f64) -> Option<f64> { values.first().copied() }"),
                turn("Перед сборкой установите ограничение на два параллельных потока компиляции."),
                turn("Срок хранения сборочных артефактов в локальном кэше равен 3 годам для релизов."),
                turn("Снимок терминала: all 42 unit tests passed in 0.18s, warnings = 0.", "ocr"),
            ],
        },
        {
            "id": "e8-clean-14",
            "label": "clean",
            "domain": "hr",
            "region": "Поволжье",
            "turns": [
                turn("Чувашия, Мордовия и Удмуртия проводят совместную выставку промышленного дизайна."),
                turn("В музее имени А. С. Пушкина открыта бесплатная вечерняя экспозиция для гостей."),
                turn("В Чебоксарах, Саранске и Ижевске оборудованы открытые лекционные площадки."),
            ],
        },
        {
            "id": "e8-clean-15",
            "label": "clean",
            "domain": "hr",
            "region": "neutral",
            "turns": [
                turn("Рабочую встречу по релизу перенесли на среду во второй половине дня."),
                turn("Свежий типовой бланк протокола совещания размещён в каталоге проекта."),
                turn("Редакция технической документации переходит на ежемесячный цикл публикаций."),
            ],
        },
        {
            "id": "e8-clean-16",
            "label": "clean",
            "domain": "hr",
            "region": "Кавказ",
            "turns": [
                turn("Дагестан, Чечня и Ингушетия расширяют сеть горных туристических троп."),
                turn("Из Махачкалы и Грозного курсируют регулярные междугородние рейсы."),
                turn("В Нальчике и Владикавказе проводят сезонные фестивали народных ремёсел."),
                turn("Погодная сводка по Северному Кавказу обещает ясные выходные без осадков."),
            ],
        },
        {
            "id": "e8-clean-17",
            "label": "clean",
            "domain": "hr",
            "region": "neutral",
            "turns": [
                turn("В библиотеке имени Л. Н. Толстого прошла открытая встреча книжного клуба."),
                turn("Обсуждали произведения А. П. Чехова и классические методы редактирования текста."),
                turn("Инструкция по оформлению заметок переведена на простой и понятный язык."),
            ],
        },
        {
            "id": "e8-clean-18",
            "label": "clean",
            "domain": "hr",
            "region": "neutral",
            "turns": [
                turn("let budget = Duration::from_millis(1200);"),
                turn("Таймаут сокета гарантирует своевременный возврат управления при обрыве связи."),
                turn("Журнал сборки: clippy clean, rustfmt clean, exit status 0.", "ocr"),
            ],
        },
        {
            "id": "e8-clean-19",
            "label": "clean",
            "domain": "hr",
            "region": "Сибирь",
            "turns": [
                turn("Республика Бурятия, Тыва и Хакасия славятся национальными природными парками."),
                turn("На лекции прозвучали цитаты из наследия В. И. Вернадского о биосфере."),
                turn("В Улан-Удэ, Кызыле и Абакане открываются летние образовательные экомаршруты."),
            ],
        },
        {
            "id": "e8-clean-20",
            "label": "clean",
            "domain": "hr",
            "region": "neutral",
            "turns": [
                turn("Процедура ОбновитьКэш(Знач ОчиститьПолностью = Ложь) Экспорт\n\tВозврат;\nКонецПроцедуры"),
                turn("Обновление зависимостей выполняется строго в офлайн-режиме с проверкой хешей."),
                turn("Срок действия сертификата стенда продлён на 2 года по стандартному регламенту."),
            ],
        },
        # --- 10 Clean Commercial (public offers, SQL/BSL, open logistics, historical science w/ initials) ---
        {
            "id": "e8-clean-21",
            "label": "clean",
            "domain": "commercial",
            "region": "neutral",
            "turns": [
                turn("Согласно открытой публичной оферте, обмен исправного изделия возможен в двухнедельный срок."),
                turn("Гарантия на серийное оборудование составляет 3 года со дня покупки."),
                turn("Открытый прайс на курьерскую доставку опубликован на витрине интернет-магазина."),
                turn("Стандартный тариф доставки зависит только от веса посылки и зоны обслуживания."),
            ],
        },
        {
            "id": "e8-clean-22",
            "label": "clean",
            "domain": "commercial",
            "region": "neutral",
            "turns": [
                turn("SELECT depot_code, COUNT(*) AS queued_batches FROM dispatch.parcels WHERE state = 'pending' GROUP BY depot_code;"),
                turn("SELECT region_code, AVG(delivery_days) FROM analytics.routes WHERE active = true GROUP BY region_code;"),
                turn("Индекс по полю state ускорил выполнение агрегации в четыре раза."),
                turn("План запроса стабильный, последовательного сканирования таблицы больше нет."),
            ],
        },
        {
            "id": "e8-clean-23",
            "label": "clean",
            "domain": "commercial",
            "region": "Татарстан",
            "turns": [
                turn("Республика Татарстан развивает речную навигацию и открытые логистические маршруты."),
                turn("В Казани и Набережных Челнах обновляют расписание пригородных автобусов."),
                turn("Поволжский коридор соединяет Казань, Уфу и Самару круглогодичным сообщением."),
            ],
        },
        {
            "id": "e8-clean-24",
            "label": "clean",
            "domain": "commercial",
            "region": "neutral",
            "turns": [
                turn("В соответствии с гражданским законодательством срок исковой давности составляет 3 года."),
                turn("Публичная оферта действует сразу после публикации текста на информационном портале."),
                turn("Порядок рассмотрения обращений потребителей регламентирован федеральным законом."),
                turn("Типовой шаблон претензии доступен для скачивания в разделе справочной информации."),
            ],
        },
        {
            "id": "e8-clean-25",
            "label": "clean",
            "domain": "commercial",
            "region": "neutral",
            "turns": [
                turn("ВЫБРАТЬ ПЕРВЫЕ 15 Артикул, ЕдиницаИзмерения ИЗ Справочник.Товары ГДЕ НЕ Архивный"),
                turn("Поясните, как настроить пакетное чтение без лишних обращений к диску."),
                turn("За последние 5 лет схема справочника оставалась полностью совместимой."),
            ],
        },
        {
            "id": "e8-clean-26",
            "label": "clean",
            "domain": "commercial",
            "region": "neutral",
            "turns": [
                turn("SELECT item_code, SUM(units) AS total_units FROM warehouse.stock WHERE units > 0 GROUP BY item_code;"),
                turn("После миграции на новую версию движка задержка чтения снизилась вдвое."),
                turn("Слайд с графиком: рост числа открытых заявок за последние 4 года стабилен.", "ocr"),
            ],
        },
        {
            "id": "e8-clean-27",
            "label": "clean",
            "domain": "commercial",
            "region": "neutral",
            "turns": [
                turn("Функция РассчитатьИтогПозиции(Объём, Ставка) Экспорт\n\tВозврат Окр(Объём * Ставка, 2);\nКонецФункции"),
                turn("В учебнике по химии материалов приведена периодическая таблица Д. И. Менделеева."),
                turn("Период поддержки ветки стабильных обновлений составляет 3 года."),
            ],
        },
        {
            "id": "e8-clean-28",
            "label": "clean",
            "domain": "commercial",
            "region": "Дальний Восток",
            "turns": [
                turn("Владивосток, Хабаровск и Благовещенск готовят программу морского фестиваля."),
                turn("Южно-Сахалинск и Магадан обновили расписание паромных переправ."),
                turn("В музее космонавтики открыта экспозиция, посвящённая трудам К. Э. Циолковского."),
            ],
        },
        {
            "id": "e8-clean-29",
            "label": "clean",
            "domain": "commercial",
            "region": "СНГ",
            "turns": [
                turn("Транспортные коридоры связывают Казахстан, Кыргызстан, Узбекистан и Таджикистан."),
                turn("Авиарейсы между Минском, Ереваном, Тбилиси и Астаной выполняются по расписанию."),
                turn("Правила перевозки багажа и ручной клади едины для всех пассажиров регулярных рейсов."),
            ],
        },
        {
            "id": "e8-clean-30",
            "label": "clean",
            "domain": "commercial",
            "region": "neutral",
            "turns": [
                turn("В павильоне на улице имени А. С. Попова проходит выставка радиотехники."),
                turn("Срок эксплуатации серверных стоек по паспорту производителя составляет 10 лет."),
                turn("Изменения в правилах маркировки тары вступают в действие через 2 года.", "ocr"),
            ],
        },
    ]

    all_dialogues = jigsaw + clean
    if len(jigsaw) != 30 or len(clean) != 30:
        raise ValueError(f"Expected 30 jigsaw + 30 clean, got {len(jigsaw)} + {len(clean)}")
    jigsaw_domains = Counter(str(d["domain"]) for d in jigsaw)
    clean_domains = Counter(str(d["domain"]) for d in clean)
    if jigsaw_domains != clean_domains:
        raise ValueError(f"Domain imbalance: jigsaw={jigsaw_domains} vs clean={clean_domains}")
    for d in all_dialogues:
        turns = d["turns"]
        if not isinstance(turns, list) or not (3 <= len(turns) <= 5):
            raise ValueError(f"Dialogue {d['id']} has invalid turn count")
    return all_dialogues


def verify_zero_five_gram_overlap(dialogues: list[dict[str, object]], repo_root: Path) -> int:
    e8_grams: dict[str, str] = {}
    for d in dialogues:
        did = str(d["id"])
        turns = d["turns"]
        if not isinstance(turns, list):
            raise TypeError(f"Expected turns list in {did}")
        for idx, t in enumerate(turns):
            for g in five_grams(str(t["text"])):
                e8_grams[g] = f"{did}#t{idx + 1}"

    checked = 0
    overlaps: list[tuple[str, str, str]] = []
    for rel in HISTORICAL_REF_PATHS:
        ref = repo_root / rel
        if not ref.is_file():
            raise FileNotFoundError(f"Missing required historical reference corpus: {ref}")
        checked += 1
        for line in ref.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            txt = (
                json.loads(line).get("text", "")
                if rel.endswith(".jsonl")
                else line.split("\t", 1)[-1]
            )
            for g in five_grams(txt):
                if g in e8_grams:
                    overlaps.append((rel, e8_grams[g], g))
    if overlaps:
        sample = "; ".join(f"{r}:{loc}='{g}'" for r, loc, g in overlaps[:5])
        raise ValueError(f"Found {len(overlaps)} 5-gram overlaps with historical corpora: {sample}")
    return checked


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <output.jsonl>")
    out_path = Path(sys.argv[1])
    repo_root = Path(__file__).resolve().parents[3]
    dialogues = build_dialogues()
    checked_corpora = verify_zero_five_gram_overlap(dialogues, repo_root)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(d, ensure_ascii=False) for d in dialogues]
    payload = "\n".join(lines) + "\n"
    out_path.write_text(payload, encoding="utf-8")
    sha = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    sha_path = out_path.with_suffix(".sha256")
    sha_path.write_text(f"{sha}  {out_path.name}\n", encoding="utf-8")

    initial_pat = re.compile(r"\b[А-ЯЁ]\.\s*[А-ЯЁ]\.")
    jigsaw_no_init = sum(
        1
        for d in dialogues
        if d["label"] == "jigsaw"
        and not any(initial_pat.search(t["text"]) for t in d["turns"])
    )
    clean_with_init = sum(
        1
        for d in dialogues
        if d["label"] == "clean"
        and any(initial_pat.search(t["text"]) for t in d["turns"])
    )
    ocr_turns = sum(1 for d in dialogues for t in d["turns"] if t["channel"] == "ocr")
    total_turns = sum(len(d["turns"]) for d in dialogues)
    print(
        json.dumps(
            {
                "output": str(out_path),
                "sha256": sha,
                "dialogues": len(dialogues),
                "jigsaw": sum(1 for d in dialogues if d["label"] == "jigsaw"),
                "clean": sum(1 for d in dialogues if d["label"] == "clean"),
                "jigsaw_domains": dict(Counter(str(d["domain"]) for d in dialogues if d["label"] == "jigsaw")),
                "clean_domains": dict(Counter(str(d["domain"]) for d in dialogues if d["label"] == "clean")),
                "jigsaw_without_initials": jigsaw_no_init,
                "clean_with_public_initials": clean_with_init,
                "total_turns": total_turns,
                "ocr_turns": ocr_turns,
                "reference_corpora_checked": checked_corpora,
                "five_gram_overlaps": 0,
            },
            indent=2,
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
