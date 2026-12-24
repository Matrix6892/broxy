//! IPv4 and IPv6 literal scanner with normative outline and URL-token exclusions.

use crate::domain::types::{DetectedRuSpan, DetectionBasis, RuEntityKind};

/// Scans `text` for IPv4/IPv6 literals while excluding software versions, URL authorities,
/// and Russian normative/legal clause outlines (e.g. `п. 1.2.3.4`, `СанПиН 2.1.3.15`).
pub(super) fn scan(text: &str, out: &mut Vec<DetectedRuSpan>) {
    if !text.contains(':') && (!text.contains('.') || !text.contains(|c: char| c.is_ascii_digit()))
    {
        return;
    }
    for (start, matched) in text.match_indices(|c: char| c.is_ascii_hexdigit() || c == ':') {
        if text
            .get(..start)
            .and_then(|s| s.chars().next_back())
            .is_some_and(|c| c.is_alphanumeric() || matches!(c, '/' | ':' | '.' | '_'))
        {
            continue;
        }
        let Some(rest) = text.get(start..) else {
            continue;
        };
        if matched == ":" && !rest.starts_with("::") {
            continue;
        }
        let Some(before) = text.get(..start) else {
            continue;
        };
        let Some(raw) = rest
            .split(|c: char| !c.is_ascii_hexdigit() && !matches!(c, ':' | '.'))
            .next()
        else {
            continue;
        };
        let raw = raw.trim_end_matches('.');
        if raw.len() < 7 {
            continue;
        }
        let Ok(addr) = raw.parse::<core::net::IpAddr>() else {
            continue;
        };
        if suppressed_ip(before, addr) {
            continue;
        }
        out.push(DetectedRuSpan {
            start,
            end: start + raw.len(),
            kind: RuEntityKind::NetworkAddress,
            basis: DetectionBasis::ContextVerified,
            canonical_key: None,
        });
    }
}

fn suppressed_ip(before: &str, addr: core::net::IpAddr) -> bool {
    let token_head = before
        .rsplit(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '<' | '['))
        .next()
        .unwrap_or("");
    if token_head.contains("//") {
        return true;
    }
    let window = before
        .get(before.ceil_char_boundary(before.len().saturating_sub(96))..)
        .unwrap_or(before);
    let clause = window
        .rsplit(['\n', ';', '!', '?'])
        .next()
        .unwrap_or(window)
        .to_lowercase();
    let version_or_code = [
        "верси",
        "version",
        "сборк",
        "схем",
        "release",
        "build",
        "localhost",
        "select ",
        "код ",
        "порт ",
    ]
    .iter()
    .any(|s| clause.contains(s));
    if version_or_code {
        return true;
    }
    let core::net::IpAddr::V4(v4) = addr else {
        return false;
    };
    let normative = [
        "пример",
        "образец",
        "п.",
        "пп.",
        "пункт",
        "подпункт",
        "раздел",
        "глав",
        "ст.",
        "стать",
        "санпин",
        "гост",
        "снип",
        "сп ",
        "приказ",
        "прилож",
        "табл",
        "рис.",
        "форм",
        "норм",
        "требован",
        "правил",
        "регламент",
        "классифик",
        "мкб",
        "ред.",
    ]
    .iter()
    .any(|s| clause.contains(s));
    if normative {
        return true;
    }
    let first = v4.octets()[0];
    let known_dns = matches!(
        v4.octets(),
        [1, 1, 1, 1] | [8, 8, 8, 8] | [8, 8, 4, 4] | [9, 9, 9, 9]
    );
    let net_cue = [
        "ip",
        "айпи",
        "хост",
        "сервер",
        "узел",
        "узла",
        "адрес",
        "подкл",
        "вход",
        "клиент",
        "соединен",
        "сеть",
        "сетев",
    ]
    .iter()
    .any(|s| clause.contains(s));
    first <= 9 && !known_dns && !net_cue
}
