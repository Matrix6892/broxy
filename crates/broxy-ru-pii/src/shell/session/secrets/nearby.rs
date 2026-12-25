use super::Label;

const STOPWORDS: &[&str] = &[
    "год",
    "года",
    "году",
    "порта",
    "порт",
    "артикул",
    "товара",
    "версии",
    "кодировка",
    "uuid",
    "хэш",
    "хеш",
    "sha",
    "sha256",
    "md5",
    "checksum",
    "digest",
    "commit",
    "коммит",
    "контрольная",
    "контрольной",
    "url",
    "id",
    "const",
    "let",
    "var",
    "отпечаток",
];

pub(super) fn label(prefix: &str, value: &str) -> Option<Label> {
    let numeric = (3..=4).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit());
    if !numeric
        && (value.len() < 16
            || value.starts_with("//")
            || super::uuid(value)
            || value.contains('/')
            || value.contains('.')
            || !value.bytes().any(|b| b.is_ascii_digit()))
    {
        return None;
    }
    if ["sk-", "ghp_", "github_pat_", "xoxb-", "xoxp-", "glpat-"]
        .iter()
        .any(|mark| value.starts_with(mark))
        && super::high_entropy(value)
    {
        return Some(Label::Credential);
    }
    let start = prefix.ceil_char_boundary(prefix.len().saturating_sub(144));
    let window = prefix.get(start..)?;
    let tail = window.rsplit(['.', ';', '!', '?', '\n']).next()?;
    if tail.contains("://") || tail.contains(['{', '}', '<', '>']) || tail.trim_end().ends_with('(')
    {
        return None;
    }
    let low = zeroize::Zeroizing::new(tail.to_lowercase());
    let words: Vec<_> = low
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .rev()
        .take(10)
        .collect();
    if words.iter().any(|w| STOPWORDS.contains(w)) {
        return None;
    }
    if let Some(found) = classify(&words, numeric, value) {
        return Some(found);
    }
    cross_sentence(window, tail, &words, numeric, value)
}

fn classify(words: &[&str], numeric: bool, value: &str) -> Option<Label> {
    if numeric {
        if words.iter().any(|s| s.chars().any(char::is_numeric)) {
            return None;
        }
        if words
            .iter()
            .any(|w| matches!(*w, "cvc" | "cvv" | "cvc2" | "cvv2"))
            || (words.iter().any(|w| {
                matches!(
                    *w,
                    "карты" | "картой" | "карте" | "карта" | "оплаты" | "платежа"
                )
            }) && words.iter().any(|w| {
                matches!(
                    *w,
                    "проверки"
                        | "безопасности"
                        | "обороте"
                        | "обратной"
                        | "защитный"
                        | "кодом"
                        | "стороны"
                        | "проверочный"
                        | "верификации"
                )
            }))
        {
            return Some(Label::Verification);
        }
        return None;
    }
    if words.iter().any(|w| is_credential_word(w, value.len()))
        && (super::high_entropy(value)
            || (value.len() >= 24 && value.bytes().any(|b| b.is_ascii_alphabetic())))
    {
        return Some(Label::Credential);
    }
    None
}

fn is_credential_word(word: &str, len: usize) -> bool {
    matches!(
        word,
        "ключ"
            | "ключа"
            | "ключом"
            | "ключи"
            | "токену"
            | "доступа"
            | "авторизации"
            | "secret"
            | "token"
            | "токен"
            | "токена"
            | "токеном"
            | "bearer"
            | "api"
            | "секрет"
            | "токены"
    ) || (len >= 24
        && matches!(
            word,
            "код"
                | "кода"
                | "кодом"
                | "подтверждения"
                | "активации"
                | "интеграции"
                | "верификации"
                | "сессии"
        ))
}

fn cross_sentence(
    window: &str,
    tail: &str,
    words: &[&str],
    numeric: bool,
    value: &str,
) -> Option<Label> {
    let head = window.get(..window.len().checked_sub(tail.len())?)?;
    if head.is_empty() {
        return None;
    }
    let prev = zeroize::Zeroizing::new(head.to_lowercase());
    let prev_words: Vec<_> = prev
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .rev()
        .take(10)
        .collect();
    if numeric {
        let short_reply = words.len() <= 4
            && !words.iter().any(|s| s.chars().any(char::is_numeric))
            && head.trim_end().ends_with(['?', '\n'])
            && !prev_words.iter().any(|w| STOPWORDS.contains(w));
        if short_reply
            && prev_words
                .iter()
                .any(|w| matches!(*w, "cvc" | "cvv" | "cvc2" | "cvv2"))
        {
            return Some(Label::Verification);
        }
        return None;
    }
    let mixed_high_entropy = value.len() >= 24
        && super::high_entropy(value)
        && value.bytes().any(|b| b.is_ascii_uppercase())
        && value.bytes().any(|b| b.is_ascii_lowercase());
    if mixed_high_entropy
        && prev_words
            .iter()
            .any(|w| is_credential_word(w, value.len()))
    {
        return Some(Label::Credential);
    }
    None
}
