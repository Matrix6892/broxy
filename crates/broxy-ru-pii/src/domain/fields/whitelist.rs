//! Safe preservation whitelist for 1C accounting, Russian VAT rates, BSL identifiers, and dates.

/// Reason why a token is preserved verbatim for accurate 1C / accounting / tax LLM reasoning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PreservedKind {
    /// 1C / RF Ministry of Finance Order 94n Chart of Accounts code (e.g. `60.01`, `62.01`, `70`).
    ChartOfAccounts,
    /// Official Russian VAT rate literal (`0%`, `5%`, `7%`, `10%`, `20%`, `22%`, `20/120`, `Без НДС`).
    VatRate,
    /// 1C Built-in Scripting Language (BSL) keyword or global metadata identifier.
    BslIdentifier,
    /// Standard accounting/document date (`DD.MM.YYYY` or `YYYY-MM-DD`, outside birth-date fields).
    DocumentDate,
}

const VAT_RATES: &[&str] = &[
    "0%", "5%", "7%", "10%", "20%", "22%", "5/105", "7/107", "10/110", "20/120", "22/122",
    "без ндс", "ндс0", "ндс5", "ндс7", "ндс10", "ндс20", "ндс22", "безндс", "ндс20_120",
    "ндс10_110",
];

const BSL_IDENTIFIERS: &[&str] = &[
    "процедура",
    "конецпроцедуры",
    "функция",
    "конецфункции",
    "справочники",
    "документы",
    "регистрысведений",
    "регистрынакопления",
    "регистрыбухгалтерии",
    "регистрырасчета",
    "планысчетов",
    "планывидовхарактеристик",
    "запрос",
    "выполнитьзапрос",
    "выборкадетальныезаписи",
    "таблицазначений",
    "структура",
    "соответствие",
    "провести",
    "записать",
    "начатьтранзакцию",
    "зафиксироватьтранзакцию",
    "отменитьтранзакцию",
    "объект",
    "элементы",
    "метаданные",
    "&насервере",
    "&наклиенте",
    "&насерверебезконтекста",
    "&наклиентенасерверебезконтекста",
];

/// Classifies whether `token` is a safe accounting/1C/BSL value that must be preserved verbatim.
#[must_use]
pub fn classify_preserved_value(token: &str) -> Option<PreservedKind> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    if is_vat_rate(trimmed) {
        return Some(PreservedKind::VatRate);
    }
    if is_bsl_identifier(trimmed) {
        return Some(PreservedKind::BslIdentifier);
    }
    if is_chart_of_accounts_code(trimmed) {
        return Some(PreservedKind::ChartOfAccounts);
    }
    if is_document_date(trimmed) {
        return Some(PreservedKind::DocumentDate);
    }
    None
}

/// Returns true when `token` matches an RF Ministry of Finance Order 94n / 1C chart of accounts code
/// (synthetic accounts `01`..`99`, off-balance `001`..`011`, and subaccounts like `60.01`, `68.04.1`).
#[must_use]
pub fn is_chart_of_accounts_code(token: &str) -> bool {
    let trimmed = token.trim();
    if matches!(trimmed, "МЦ" | "МЦ.02" | "МЦ.04" | "ГТД" | "УСН" | "НЕ" | "РВ") {
        return true;
    }
    let mut parts = trimmed.split('.');
    let Some(root) = parts.next() else {
        return false;
    };
    let root_ok = is_valid_account_root(root);
    if !root_ok {
        return false;
    }
    let mut sub_count = 0usize;
    for sub in parts {
        sub_count += 1;
        if sub_count > 2 || !(1..=2).contains(&sub.len()) || !sub.bytes().all(|b| b.is_ascii_digit())
        {
            return false;
        }
    }
    true
}

/// Returns true when `value` matches the strict domain grammar for `reason`.
/// Rejects arbitrary or spoofed strings stuffed into `SafePreserved` field names (e.g. an INN
/// or free-text PII placed inside `"СтавкаНДС"` or `"СчетУчета"`).
#[must_use]
pub fn is_valid_safe_field_value(
    reason: crate::domain::fields::SafeFieldReason,
    value: &str,
) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return false;
    }
    match reason {
        crate::domain::fields::SafeFieldReason::ChartOfAccounts => {
            is_chart_of_accounts_code(trimmed)
        }
        crate::domain::fields::SafeFieldReason::TaxAndVat => {
            let lower = trimmed.to_lowercase();
            is_vat_rate(trimmed)
                || matches!(
                    lower.as_str(),
                    "осно" | "усн" | "усн доходы" | "усн доходы-расходы" | "псн" | "есхн" | "аусн" | "нпд"
                )
        }
        crate::domain::fields::SafeFieldReason::BslCodeMetadata => {
            is_bsl_identifier(trimmed)
                || trimmed
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '&'))
        }
        crate::domain::fields::SafeFieldReason::DocumentMetadata => {
            is_document_date(trimmed)
                || matches!(
                    trimmed,
                    "RUB" | "RUR" | "USD" | "EUR" | "CNY" | "KZT" | "BYN" | "643" | "810" | "840"
                        | "978" | "156" | "руб." | "руб" | "₽"
                )
                || (trimmed.len() <= 32
                    && crate::domain::detectors::scan_ru_pii(trimmed).is_empty()
                    && trimmed.split_whitespace().count() <= 3
                    && trimmed
                        .chars()
                        .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '/' | '.' | ' ' | '№')))
        }
    }
}

/// Returns true when `token` is an official Russian VAT rate literal.
#[must_use]
pub fn is_vat_rate(token: &str) -> bool {
    let lower = token.trim().to_lowercase();
    VAT_RATES.iter().any(|&rate| rate == lower)
}

/// Returns true when `token` is a 1C BSL keyword or standard metadata global identifier.
#[must_use]
pub fn is_bsl_identifier(token: &str) -> bool {
    let lower = token.trim().to_lowercase().replace('ё', "е");
    BSL_IDENTIFIERS.iter().any(|&kw| kw == lower)
}

/// Returns true when `token` matches an ISO (`YYYY-MM-DD`) or Russian (`DD.MM.YYYY`) date.
#[must_use]
pub fn is_document_date(token: &str) -> bool {
    let trimmed = token.trim();
    if is_ru_date(trimmed) || is_iso_date(trimmed) {
        return true;
    }
    if let Some((date_part, time_part)) = trimmed.split_once('T') {
        return is_iso_date(date_part) && is_iso_time_prefix(time_part);
    }
    false
}

fn is_valid_account_root(root: &str) -> bool {
    if let Ok([b0, b1]) = <[u8; 2]>::try_from(root.as_bytes())
        && b0.is_ascii_digit()
        && b1.is_ascii_digit()
    {
        let code = (b0 - b'0') * 10 + (b1 - b'0');
        return (1..=99).contains(&code);
    }
    if let Ok([b'0', b'0', b2]) = <[u8; 3]>::try_from(root.as_bytes())
        && b2.is_ascii_digit()
    {
        let code = b2 - b'0';
        return (1..=9).contains(&code);
    }
    matches!(root, "010" | "011")
}

fn is_ru_date(s: &str) -> bool {
    let Ok([d0, d1, b'.', m0, m1, b'.', y0, y1, y2, y3]) = <[u8; 10]>::try_from(s.as_bytes())
    else {
        return false;
    };
    let Some(day) = parse_two_digits(d0, d1) else {
        return false;
    };
    let Some(month) = parse_two_digits(m0, m1) else {
        return false;
    };
    let year_ok = [y0, y1, y2, y3].iter().all(u8::is_ascii_digit);
    year_ok && (1..=31).contains(&day) && (1..=12).contains(&month)
}

fn is_iso_date(s: &str) -> bool {
    let Ok([y0, y1, y2, y3, b'-', m0, m1, b'-', d0, d1]) = <[u8; 10]>::try_from(s.as_bytes())
    else {
        return false;
    };
    let year_ok = [y0, y1, y2, y3].iter().all(u8::is_ascii_digit);
    let Some(month) = parse_two_digits(m0, m1) else {
        return false;
    };
    let Some(day) = parse_two_digits(d0, d1) else {
        return false;
    };
    year_ok && (1..=12).contains(&month) && (1..=31).contains(&day)
}

fn is_iso_time_prefix(s: &str) -> bool {
    let Some(prefix) = s.as_bytes().get(..8) else {
        return false;
    };
    let Ok([h0, h1, b':', m0, m1, b':', s0, s1]) = <[u8; 8]>::try_from(prefix) else {
        return false;
    };
    [h0, h1, m0, m1, s0, s1].iter().all(u8::is_ascii_digit)
}

fn parse_two_digits(hi: u8, lo: u8) -> Option<u8> {
    if !hi.is_ascii_digit() || !lo.is_ascii_digit() {
        return None;
    }
    Some((hi - b'0') * 10 + (lo - b'0'))
}
