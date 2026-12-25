//! Invented names and place names. No records, exports, user text or network input.
const STEMS: &[&str] = &[
    "Тирвел",
    "Шавринт",
    "Ромзен",
    "Квичан",
    "Гелмар",
    "Варнет",
    "Нолвин",
    "Зимчар",
    "Делчан",
    "Севрич",
    "Бурлинк",
    "Лувеш",
    "Лисогор",
    "Звездин",
    "Теплореч",
    "Клеверян",
    "Ветлох",
    "Золотняк",
    "Руднен",
    "Берестян",
    "Вереск",
    "Солонец",
    "Рябинц",
    "Черемшан",
    "Парусин",
    "Лапчев",
    "Гориц",
    "Мяглов",
    "Ольшан",
    "Синец",
    "Вьюгин",
    "Зарниц",
];
const MEN: &[(&str, &str, &str)] = &[
    ("Павел", "Павла", "Павлу"),
    ("Лев", "Льва", "Льву"),
    ("Игорь", "Игоря", "Игорю"),
    ("Ян", "Яна", "Яну"),
    ("Иван", "Ивана", "Ивану"),
    ("Олег", "Олега", "Олегу"),
    ("Денис", "Дениса", "Денису"),
    ("Кирилл", "Кирилла", "Кириллу"),
    ("Фёдор", "Фёдора", "Фёдору"),
    ("Пётр", "Петра", "Петру"),
    ("Аркадий", "Аркадия", "Аркадию"),
    ("Никита", "Никиты", "Никите"),
];
const WOMEN: &[(&str, &str, &str)] = &[
    ("Алина", "Алины", "Алине"),
    ("Ирина", "Ирины", "Ирине"),
    ("Елена", "Елены", "Елене"),
    ("Вера", "Веры", "Вере"),
    ("Майя", "Майи", "Майе"),
    ("Лидия", "Лидии", "Лидии"),
    ("Ольга", "Ольги", "Ольге"),
    ("Татьяна", "Татьяны", "Татьяне"),
    ("Мария", "Марии", "Марии"),
    ("Софья", "Софьи", "Софье"),
    ("Яна", "Яны", "Яне"),
    ("Анна", "Анны", "Анне"),
];
const ROLES: &[&str] = &[
    "технолог",
    "бухгалтер",
    "юрист",
    "директор",
    "водитель",
    "диспетчер",
    "врач",
    "завхоз",
    "санитар",
    "логопед",
    "начальник смены",
    "сторож",
    "провизор",
    "тренер",
    "хирург",
    "экспедитор",
    "лаборант",
    "инженер",
    "разработчик",
    "крановщик",
    "сварщик",
    "терапевт",
    "заведующий",
    "фельдшер",
    "пилот",
    "курьер",
    "оператор",
    "ветеринар",
    "кассир",
    "монтажник",
    "невролог",
    "неонатолог",
];
const DIAGS: &[&str] = &[
    "муковисцидоз",
    "синдром Марфана",
    "синдром Ретта",
    "акромегалия",
    "болезнь Фабри",
    "лимфома",
    "нарколепсия",
    "миастения",
    "гемофилия",
    "синдром Гийена-Барре",
    "врождённый порок сердца",
    "фенилкетонурия",
    "лёгочная гипертензия",
    "болезнь Крона",
    "синдром Элерса-Данлоса",
    "порфирия",
    "царапина роговицы",
    "болезнь Вильсона",
    "аутоиммунный гепатит",
    "миелома",
    "системная склеродермия",
    "целиакия",
    "неврит",
    "эпилепсия",
    "саркоидоз",
    "сахарный диабет",
    "мигрень",
    "астма",
    "ретинопатия",
    "врождённая катаракта",
    "вирусный гепатит",
    "синдром Жильбера",
];
const PARENTS: &[&str] = &[
    "Петров",
    "Иванов",
    "Максимов",
    "Андреев",
    "Артёмов",
    "Борисов",
    "Романов",
    "Леонидов",
];
const STREETS: &[&str] = &[
    "Клеверная",
    "Садовая",
    "Ромашковая",
    "Береговая",
    "Черёмуховая",
    "Сосновая",
    "Тихая",
    "Школьная",
    "Прудовая",
    "Гончарная",
];
fn pick<T>(pool: &[T], n: usize) -> Result<&T, &'static str> {
    pool.get(n.checked_rem(pool.len()).ok_or("empty dictionary")?)
        .ok_or("empty dictionary")
}
pub fn expand(template: &str, n: usize) -> Result<String, &'static str> {
    if n > 100_000_000 {
        return Err("variant out of bounds");
    }
    let stem = pick(STEMS, n / 2)?;
    let female = n.is_multiple_of(2);
    let name = pick(if female { WOMEN } else { MEN }, n / 64 + n / 7)?;
    let parent = pick(PARENTS, n / 43 + n / 9)?;
    let suffix = if (n / 64).is_multiple_of(2) {
        "ов"
    } else {
        "ин"
    };
    let mut base = format!("{stem}{suffix}");
    if n.is_multiple_of(13) {
        base = base.replace('о', "o").replace('а', "a");
    }
    let (nom, genitive, dat, pat) = if female {
        ("а", "ой", "ой", "на")
    } else {
        ("", "а", "у", "ич")
    };
    let first = name.0.chars().next().ok_or("missing first name")?;
    let second = parent.chars().next().ok_or("missing patronymic")?;
    let initials = format!("{base}{nom} {first}.{second}.");
    let fio = format!("{base}{nom} {} {parent}{pat}", name.0);
    let location = pick(STEMS, n * 7 + 11)?;
    let place = format!(
        "{location}{}",
        pick(
            &[
                "ское",
                "овка",
                "ино",
                "ово",
                "ная",
                "ск",
                "ицы",
                "ье",
                "овск",
                "ичи",
                "иха",
                "овское",
                "ево",
                "овская",
                "инск",
                "енка"
            ],
            n / 32
        )?
    );
    let street = pick(STREETS, n / 5)?;
    let addr = format!(
        "г. {place}, ул. {street}, д. {}, кв. {}",
        n % 97 + 1,
        n % 203 + 1
    );
    let role = pick(ROLES, n)?;
    let diag = pick(DIAGS, n * 11)?;
    let date = format!(
        "{:02}.{:02}.20{:02}",
        1 + n % 28,
        1 + (n / 28) % 12,
        20 + (n / 336) % 7
    );
    let mut out = template.to_owned();
    for (key, value) in [
        ("{fio}", fio),
        ("{gen}", format!("{base}{genitive} {}", name.1)),
        ("{dat}", format!("{base}{dat} {}", name.2)),
        ("{initials}", initials),
        ("{place}", place),
        ("{role}", role.to_string()),
        ("{diag}", diag.to_string()),
        ("{age}", (20 + n % 70).to_string()),
        ("{price}", (7 + n % 1601).to_string()),
        ("{pct}", (2 + n % 49).to_string()),
        ("{date}", date),
        ("{addr}", addr),
        ("{mail}", format!("user.{}@mail.example", n % 1973)),
        ("{office}", format!("info@office{}.example", n % 379)),
    ] {
        out = out.replace(key, &value);
    }
    Ok(out)
}
pub fn inject(template: &str, n: usize) -> String {
    // Decouple placement from gender, diagnosis and surname selection.
    let n = n.wrapping_mul(2_654_435_761) >> 16;
    if !n.is_multiple_of(4) {
        return template.to_owned();
    }
    let stamp = if (n / 4).is_multiple_of(2) {
        format!("@P{}", n % 103 + 1)
    } else {
        format!("{{{{ref:sec_{n:08x}}}}}")
    };
    let mut choices = vec![0, template.len()];
    let mut in_tag = false;
    for (offset, c) in template.char_indices() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            ' ' if !in_tag => choices.push(offset),
            _ => {}
        }
    }
    let Some(index) = choices.get((n / 8) % choices.len()) else {
        return template.to_owned();
    };
    let mut out = template.to_owned();
    out.insert_str(*index, &format!(" {stamp} "));
    out.trim().replace("  ", " ")
}
