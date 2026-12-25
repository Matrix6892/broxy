//! Pure 1C BSL syntactic helpers for Gate 2 `Genre::Code` classification.

const BSL_KEYWORDS: &[&str] = &[
    "возврат",
    "новый",
    "если",
    "иначеесли",
    "тогда",
    "иначе",
    "пока",
    "цикл",
    "для",
    "каждого",
    "по",
    "из",
    "и",
    "в",
    "между",
    "истина",
    "ложь",
    "неопределено",
    "экспорт",
    "знач",
    "перем",
    "процедура",
    "функция",
    "попытка",
    "исключение",
    "продолжить",
    "прервать",
    "перейти",
    "выбрать",
    "выбор",
    "когда",
    "конец",
    "где",
    "как",
    "не",
    "или",
    "итоги",
    "сумма",
    "поместить",
    "упорядочить",
    "сгруппировать",
    "левое",
    "правое",
    "внутреннее",
    "полное",
    "соединение",
    "различные",
    "первые",
    "иерархии",
    "естьnull",
    "null",
    "конецесли",
    "конеццикла",
    "конецпроцедуры",
    "конецфункции",
    "конецпопытки",
];

/// Case-sensitive capitalized plural 1C global manager objects and CamelCase query registers.
/// Never includes lowercase words (`документ.`, `запрос.`) that collide with prose typos.
const BSL_MANAGER_PREFIXES: &[&str] = &[
    "Справочники.",
    "Документы.",
    "РегистрыСведений.",
    "РегистрыНакопления.",
    "РегистрыБухгалтерии.",
    "РегистрыРасчета.",
    "ПланыВидовХарактеристик.",
    "ПланыСчетов.",
    "БизнесПроцессы.",
    "Перечисления.",
    "Обработки.",
    "Отчеты.",
    "Отчёты.",
    "РегистрСведений.",
    "РегистрНакопления.",
    "РегистрБухгалтерии.",
];

pub(crate) fn is_bsl_keyword(word: &str) -> bool {
    let low = word.to_lowercase().replace('ё', "е");
    BSL_KEYWORDS.contains(&low.as_str())
}

/// Detects genuine 1C BSL syntactic structure without matching Russian prose.
pub(super) fn has_bsl_code_syntax(text: &str) -> bool {
    has_bsl_metadata_dot_access(text) || has_bsl_camel_statement(text)
}

fn has_bsl_metadata_dot_access(text: &str) -> bool {
    for prefix in BSL_MANAGER_PREFIXES {
        for (pos, _) in text.match_indices(prefix) {
            let left_ok = pos == 0
                || text
                    .get(..pos)
                    .and_then(|s| s.chars().next_back())
                    .is_some_and(|c| !c.is_alphanumeric() && c != '_');
            if !left_ok {
                continue;
            }
            let Some(tail) = text.get(pos + prefix.len()..) else {
                continue;
            };
            let ident_len: usize = tail
                .chars()
                .take_while(|c| c.is_alphabetic() || *c == '_')
                .map(char::len_utf8)
                .sum();
            let Some(member) = tail.get(..ident_len) else {
                continue;
            };
            let starts_upper_cyr = member
                .chars()
                .next()
                .is_some_and(|c| ('А'..='Я').contains(&c) || c == 'Ё');
            if !starts_upper_cyr {
                continue;
            }
            if is_cyrillic_camel_word(member) {
                return true;
            }
            if let Some(after_dot) = tail.get(ident_len..).and_then(|r| r.strip_prefix('.')) {
                let next_len: usize = after_dot
                    .chars()
                    .take_while(|c| c.is_alphabetic() || *c == '_')
                    .map(char::len_utf8)
                    .sum();
                if let Some(method) = after_dot.get(..next_len)
                    && method
                        .chars()
                        .next()
                        .is_some_and(|c| ('А'..='Я').contains(&c) || c == 'Ё')
                    && is_cyrillic_camel_word(method)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn is_cyrillic_camel_word(word: &str) -> bool {
    let mut prev_lower_cyr = false;
    for ch in word.chars() {
        let is_upper_cyr = ('А'..='Я').contains(&ch) || ch == 'Ё';
        let is_lower_cyr = ('а'..='я').contains(&ch) || ch == 'ё';
        if prev_lower_cyr && is_upper_cyr {
            return true;
        }
        prev_lower_cyr = is_lower_cyr;
    }
    false
}

fn scan_unquoted_camel_and_prose(text: &str) -> (bool, bool, bool) {
    let mut quote: Option<char> = None;
    let mut in_comment = false;
    let mut start: Option<usize> = None;
    let mut has_camel = false;
    let mut has_prose_bigram = false;
    let mut has_inner_semi = false;
    let mut prev_lower_prose = false;
    let trimmed_end = text.trim_end().len();
    let bytes = text.as_bytes();
    for (i, c) in text
        .char_indices()
        .chain(std::iter::once((text.len(), ' ')))
    {
        if quote.is_none() && c == '/' && bytes.get(i + 1) == Some(&b'/') {
            in_comment = true;
        }
        if c.is_alphabetic() {
            start.get_or_insert(i);
            continue;
        }
        if let Some(a) = start.take() {
            if quote.is_none() && !in_comment {
                if let Some(word) = text.get(a..i) {
                    if is_cyrillic_camel_word(word) {
                        has_camel = true;
                    }
                    let lower_cyr_word = word.chars().count() >= 2
                        && word.chars().all(|ch| ('а'..='я').contains(&ch) || ch == 'ё')
                        && !is_bsl_keyword(word);
                    if prev_lower_prose && lower_cyr_word {
                        has_prose_bigram = true;
                    }
                    prev_lower_prose = lower_cyr_word;
                }
            } else {
                prev_lower_prose = false;
            }
        }
        if !in_comment && matches!(c, '"' | '\'') {
            quote = if quote == Some(c) { None } else { quote.or(Some(c)) };
            prev_lower_prose = false;
        }
        if c == '\n' {
            in_comment = false;
            prev_lower_prose = false;
        }
        if quote.is_none() && !in_comment && c == ';' && i + 1 < trimmed_end {
            has_inner_semi = true;
        }
        if !matches!(c, ' ' | '\t' | '\u{a0}') {
            prev_lower_prose = false;
        }
    }
    (has_camel, has_prose_bigram, has_inner_semi)
}

fn has_bsl_camel_statement(text: &str) -> bool {
    let (has_camel, has_prose_bigram, has_inner_semi) = scan_unquoted_camel_and_prose(text);
    if !has_camel || has_prose_bigram || has_inner_semi {
        return false;
    }
    let trimmed = text.trim();
    if trimmed.ends_with(';') && trimmed.contains(['=', '(']) {
        return true;
    }
    let low = trimmed.to_lowercase().replace('ё', "е");
    ((low.starts_with("если ") || low.starts_with("иначеесли ")) && low.ends_with(" тогда"))
        || (low.starts_with("для ") && low.ends_with(" цикл"))
}
