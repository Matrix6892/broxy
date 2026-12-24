//! URL parsing, eTLD+1 extraction (strictly for organizer grouping), canonical HTTPS exact-origin
//! extraction (for `Pending::bind`), and account classification.

use crate::domain::types::AccountClass;
use url::{Host, Url};

/// Parsed non-secret origin metadata extracted from a Bitwarden login URI.
/// Path, query parameters (`?token=...`), fragments, and userinfo are ALWAYS stripped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOrigin {
    /// Registrable domain (`eTLD+1`) via `url` + `psl` — ONLY for organizer `service_group`.
    pub etld_plus_one: Option<String>,
    /// Canonical exact HTTPS origin (`https://<lowercase-domain>`) for `Pending::bind`.
    pub exact_origin: Option<String>,
}

/// Extracts `etld_plus_one` and canonical HTTPS `exact_origin` from a raw URI string.
/// Never retains credentials, query strings, paths, or fragments.
#[must_use]
pub fn parse_origin_metadata(raw_uri: &str) -> ParsedOrigin {
    let Ok(url) = Url::parse(raw_uri.trim()) else {
        return ParsedOrigin {
            etld_plus_one: None,
            exact_origin: None,
        };
    };
    let Some(Host::Domain(domain)) = url.host() else {
        return ParsedOrigin {
            etld_plus_one: None,
            exact_origin: None,
        };
    };
    if domain.ends_with('.') {
        return ParsedOrigin {
            etld_plus_one: None,
            exact_origin: None,
        };
    }
    let host = domain.to_ascii_lowercase();
    if !is_canonical_domain(&host) {
        return ParsedOrigin {
            etld_plus_one: None,
            exact_origin: None,
        };
    }
    let etld_plus_one = psl::domain_str(&host).map(str::to_owned);
    let is_default_https = url.scheme() == "https" && url.port().is_none();
    let has_userinfo = !url.username().is_empty() || url.password().is_some();
    let exact_origin = if is_default_https && !has_userinfo {
        Some(format!("https://{host}"))
    } else {
        None
    };
    ParsedOrigin {
        etld_plus_one,
        exact_origin,
    }
}

/// Classifies an item's sensitivity solely from non-secret `eTLD+1`, folder tag, and TOTP presence.
#[must_use]
pub fn classify_account(
    etld_plus_one: Option<&str>,
    folder_name: Option<&str>,
    has_totp: bool,
) -> AccountClass {
    let folder_low = folder_name.map(str::to_ascii_lowercase);
    let domain_low = etld_plus_one.map(str::to_ascii_lowercase);
    if is_bank_hint(domain_low.as_deref(), folder_low.as_deref()) {
        return AccountClass::Bank;
    }
    if is_gov_hint(domain_low.as_deref(), folder_low.as_deref()) {
        return AccountClass::Government;
    }
    if has_totp || is_second_factor_hint(domain_low.as_deref(), folder_low.as_deref()) {
        return AccountClass::SecondFactor;
    }
    AccountClass::Standard
}

fn is_bank_hint(domain: Option<&str>, folder: Option<&str>) -> bool {
    let dom = domain.is_some_and(|d| d.contains("bank") || d.contains("finpay"));
    let fld = folder.is_some_and(|f| f.contains("bank") || f.contains("банк"));
    dom || fld
}

fn is_gov_hint(domain: Option<&str>, folder: Option<&str>) -> bool {
    let dom =
        domain.is_some_and(|d| d.contains("gov") || d.contains("gosuslugi") || d.contains("nalog"));
    let fld = folder.is_some_and(|f| f.contains("gov") || f.contains("госуслуг"));
    dom || fld
}

fn is_second_factor_hint(domain: Option<&str>, folder: Option<&str>) -> bool {
    let dom = domain.is_some_and(|d| d.contains("2fa") || d.contains("totp"));
    let fld = folder.is_some_and(|f| f.contains("2fa") || f.contains("двухфактор"));
    dom || fld
}

/// Mirrors `broxy_gate2d::domain::vault::Pending::bind` canonical domain constraints.
#[must_use]
pub fn is_canonical_domain(host: &str) -> bool {
    if host.len() > 253 || !host.contains('.') {
        return false;
    }
    let labels_ok = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    let tld_ok = host
        .rsplit('.')
        .next()
        .is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_lowercase()));
    labels_ok && tld_ok
}
