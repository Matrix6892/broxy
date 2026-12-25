//! Boundary-aware scanning for contiguous checksum-verified RF identifiers.

use crate::domain::checksum::banking::has_cbr_account_prefix;
use crate::domain::checksum::{
    CardNetwork, SnilsCheck, is_valid_bik, is_valid_cbr_account, is_valid_inn_10, is_valid_inn_12,
    is_valid_kpp, is_valid_ogrn, is_valid_ogrnip, is_valid_oms_enp, validate_card_number,
    validate_snils,
};
use crate::domain::detectors::context::{context_window, window_has_any};
use crate::domain::detectors::formatted::{
    scan_cadastral_numbers, scan_formatted_cards_and_oms, scan_formatted_snils,
};
use crate::domain::types::{DetectedRuSpan, DetectionBasis, RuEntityKind};

const BANK_CONTEXT: &[&str] = &[
    "бик", "bik", "банк", "р/с", "к/с", "расчетн", "корр", "счет", "реквизит", "account",
];
const KPP_CONTEXT: &[&str] = &["кпп", "kpp", "инн", "огрн", "организац", "контрагент", "реквизит"];
pub(crate) const OMS_CONTEXT: &[&str] = &["омс", "полис", "енп", "смо", "oms", "медицин", "пациент"];
pub(crate) const SNILS_CONTEXT: &[&str] = &["снилс", "snils", "пфр", "сфр", "страхов"];
const TIMESTAMP_CONTEXT: &[&str] = &["timestamp", "epoch", "created_at", "updated_at", "unix_ts"];

/// Scans `text` for INN-10/12, SNILS, OGRN/OGRNIP, BIK + CBR 20-digit accounts, cards, OMS, KPP,
/// and Rosreestr cadastral numbers.
pub fn scan_numeric_detectors(text: &str, out: &mut Vec<DetectedRuSpan>) {
    let bks = collect_candidate_biks(text);
    scan_cadastral_numbers(text, out);
    scan_formatted_snils(text, out);
    scan_formatted_cards_and_oms(text, out);
    scan_contiguous_tokens(text, &bks, out);
}

fn collect_candidate_biks(text: &str) -> Vec<(usize, usize)> {
    let mut bks = Vec::new();
    for (start, end) in iter_alnum_ascii_runs(text) {
        if end - start == 9
            && let Some(token) = text.get(start..end)
            && is_valid_bik(token)
        {
            bks.push((start, end));
        }
    }
    bks
}

fn scan_contiguous_tokens(
    text: &str,
    candidate_biks: &[(usize, usize)],
    out: &mut Vec<DetectedRuSpan>,
) {
    let mut paired_biks = vec![false; candidate_biks.len()];

    for (start, end) in iter_alnum_ascii_runs(text) {
        let Some(token) = text.get(start..end) else {
            continue;
        };
        match token.len() {
            20 => classify_account_20(text, (start, end), candidate_biks, &mut paired_biks, out),
            16..=19 => classify_card_or_oms(text, start, end, token, out),
            15 if is_valid_ogrnip(token) => push(
                out,
                start,
                end,
                RuEntityKind::Ogrnip,
                DetectionBasis::ChecksumVerified,
            ),
            13 if is_valid_ogrn(token) => push(
                out,
                start,
                end,
                RuEntityKind::Ogrn,
                DetectionBasis::ChecksumVerified,
            ),
            12 if is_valid_inn_12(token) => push(
                out,
                start,
                end,
                RuEntityKind::InnPerson,
                DetectionBasis::ChecksumVerified,
            ),
            11 => classify_contiguous_11(text, start, end, token, out),
            10 => classify_contiguous_10(text, start, end, token, out),
            9 => classify_contiguous_9(text, start, end, token, out),
            _ => {}
        }
    }

    for (&(start, end), &paired) in candidate_biks.iter().zip(paired_biks.iter()) {
        if paired {
            push(out, start, end, RuEntityKind::Bik, DetectionBasis::ChecksumVerified);
        }
    }
}

fn classify_account_20(
    text: &str,
    span: (usize, usize),
    candidate_biks: &[(usize, usize)],
    paired_biks: &mut [bool],
    out: &mut Vec<DetectedRuSpan>,
) {
    let (start, end) = span;
    let Some(token) = text.get(start..end) else {
        return;
    };
    let kind = if token.starts_with("30101") {
        RuEntityKind::BankAccountCorrespondent
    } else {
        RuEntityKind::BankAccountSettlement
    };
    let mut verified_by_bik = false;
    for (idx, &(b_start, b_end)) in candidate_biks.iter().enumerate() {
        if let Some(bik) = text.get(b_start..b_end)
            && is_valid_cbr_account(bik, token)
        {
            verified_by_bik = true;
            if let Some(flag) = paired_biks.get_mut(idx) {
                *flag = true;
            }
        }
    }
    if verified_by_bik {
        push(out, start, end, kind, DetectionBasis::ChecksumVerified);
    } else if has_cbr_account_prefix(token)
        && window_has_any(&context_window(text, start, end, 64, 16), BANK_CONTEXT)
    {
        push(out, start, end, kind, DetectionBasis::ContextVerified);
    }
}

fn classify_card_or_oms(
    text: &str,
    start: usize,
    end: usize,
    token: &str,
    out: &mut Vec<DetectedRuSpan>,
) {
    let win = context_window(text, start, end, 48, 16);
    if window_has_any(&win, OMS_CONTEXT) && is_valid_oms_enp(token) {
        push(out, start, end, RuEntityKind::OmsPolicy, DetectionBasis::ChecksumVerified);
        return;
    }
    if let Some(network) = validate_card_number(token) {
        push(out, start, end, card_kind(network), DetectionBasis::ChecksumVerified);
    }
}

fn classify_contiguous_11(
    text: &str,
    start: usize,
    end: usize,
    token: &str,
    out: &mut Vec<DetectedRuSpan>,
) {
    let win = context_window(text, start, end, 48, 16);
    match validate_snils(token) {
        SnilsCheck::ValidChecksum => {
            let looks_like_phone = token.starts_with("79") || token.starts_with("89");
            let explicit_snils = window_has_any(&win, SNILS_CONTEXT);
            if explicit_snils || !looks_like_phone {
                push(out, start, end, RuEntityKind::Snils, DetectionBasis::ChecksumVerified);
            }
        }
        SnilsCheck::LegacyRangeUnchecked => {
            if window_has_any(&win, SNILS_CONTEXT) {
                push(out, start, end, RuEntityKind::Snils, DetectionBasis::ContextVerified);
            }
        }
        SnilsCheck::Invalid => {}
    }
}

fn classify_contiguous_10(
    text: &str,
    start: usize,
    end: usize,
    token: &str,
    out: &mut Vec<DetectedRuSpan>,
) {
    if !is_valid_inn_10(token) {
        return;
    }
    let win = context_window(text, start, end, 32, 8);
    if window_has_any(&win, TIMESTAMP_CONTEXT) {
        return;
    }
    push(out, start, end, RuEntityKind::InnOrg, DetectionBasis::ChecksumVerified);
}

fn classify_contiguous_9(
    text: &str,
    start: usize,
    end: usize,
    token: &str,
    out: &mut Vec<DetectedRuSpan>,
) {
    let win = context_window(text, start, end, 48, 16);
    if is_valid_bik(token) && window_has_any(&win, BANK_CONTEXT) {
        push(out, start, end, RuEntityKind::Bik, DetectionBasis::ContextVerified);
        return;
    }
    if is_valid_kpp(token) && window_has_any(&win, KPP_CONTEXT) {
        push(out, start, end, RuEntityKind::Kpp, DetectionBasis::ContextVerified);
    }
}

fn iter_alnum_ascii_runs(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut runs = Vec::new();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes.get(idx).is_some_and(u8::is_ascii_alphanumeric) {
            let start = idx;
            while bytes.get(idx).is_some_and(u8::is_ascii_alphanumeric) {
                idx += 1;
            }
            // Underscore (`_`) separates identifiers from numeric PII (e.g. `inn_7707083893`).
            let left_ok = start == 0
                || text
                    .get(..start)
                    .and_then(|s| s.chars().next_back())
                    .is_some_and(|ch| !ch.is_alphanumeric());
            let right_ok = idx >= text.len()
                || text
                    .get(idx..)
                    .and_then(|s| s.chars().next())
                    .is_some_and(|ch| !ch.is_alphanumeric());
            if left_ok && right_ok {
                runs.push((start, idx));
            }
        } else {
            idx = next_char_index(text, idx);
        }
    }
    runs
}

pub(crate) const fn card_kind(network: CardNetwork) -> RuEntityKind {
    match network {
        CardNetwork::Mir => RuEntityKind::BankCardMir,
        CardNetwork::Visa => RuEntityKind::BankCardVisa,
        CardNetwork::Mastercard => RuEntityKind::BankCardMastercard,
    }
}

pub(crate) fn push(
    out: &mut Vec<DetectedRuSpan>,
    start: usize,
    end: usize,
    kind: RuEntityKind,
    basis: DetectionBasis,
) {
    out.push(DetectedRuSpan {
        start,
        end,
        kind,
        basis,
        canonical_key: None,
    });
}

fn next_char_index(text: &str, idx: usize) -> usize {
    text.get(idx..)
        .and_then(|s| s.chars().next())
        .map_or(text.len(), |ch| idx + ch.len_utf8())
}
