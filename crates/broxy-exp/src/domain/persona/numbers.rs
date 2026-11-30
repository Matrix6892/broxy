pub(super) fn band_large_numbers(text: &str) -> (String, Option<String>) {
    let mut out = String::with_capacity(text.len());
    let mut first_band = None;
    let bytes = text.as_bytes();
    let mut idx = 0usize;

    while let Some(byte) = bytes.get(idx) {
        if byte.is_ascii_digit() {
            let left_ok = idx
                .checked_sub(1)
                .and_then(|i| bytes.get(i))
                .is_none_or(|b| !b.is_ascii_alphanumeric());
            let start = idx;
            while bytes.get(idx).is_some_and(u8::is_ascii_digit) {
                idx += 1;
            }
            let right_ok = bytes.get(idx).is_none_or(|b| !b.is_ascii_alphanumeric());
            let num_str = text.get(start..idx).unwrap_or("");
            if left_ok
                && right_ok
                && let Ok(val) = num_str.parse::<u64>()
                && val >= 1_000
            {
                let band = corridor_band_for(val);
                if first_band.is_none() {
                    first_band = Some(band.clone());
                }
                out.push_str(&band);
                continue;
            }
            out.push_str(num_str);
            continue;
        }
        if let Some(ch) = text.get(idx..).and_then(|s| s.chars().next()) {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, first_band)
}

fn corridor_band_for(val: u64) -> String {
    match val {
        0..=9_999 => "[1k..10k]".to_string(),
        10_000..=49_999 => "[10k..50k]".to_string(),
        50_000..=249_999 => "[50k..250k]".to_string(),
        250_000..=999_999 => "[250k..1M]".to_string(),
        _ => "[>=1M]".to_string(),
    }
}

pub(super) fn scale_plain_amounts(text: &str, factor: f64) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while let Some(byte) = bytes.get(idx) {
        if byte.is_ascii_digit() {
            let left_ok = idx
                .checked_sub(1)
                .and_then(|i| bytes.get(i))
                .is_none_or(|b| !b.is_ascii_alphanumeric());
            let start = idx;
            while bytes.get(idx).is_some_and(u8::is_ascii_digit) {
                idx += 1;
            }
            let right_ok = bytes.get(idx).is_none_or(|b| !b.is_ascii_alphanumeric());
            let num_str = text.get(start..idx).unwrap_or("");
            if left_ok
                && right_ok
                && let Ok(val) = num_str.parse::<u32>()
                && val >= 100
            {
                let scaled = (f64::from(val) * factor).round();
                if let Some(rounded) = f64_to_u64_checked(scaled) {
                    out.push_str(&rounded.to_string());
                    continue;
                }
            }
            out.push_str(num_str);
            continue;
        }
        if let Some(ch) = text.get(idx..).and_then(|s| s.chars().next()) {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn f64_to_u64_checked(val: f64) -> Option<u64> {
    if !val.is_finite() || val < 0.0 || val > 1.0e15 {
        return None;
    }
    let formatted = format!("{val:.0}");
    formatted.parse::<u64>().ok()
}
