//! Exact integer duration parsing, range formatting, and MAD-based outlier detection.

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DurationUnit {
    Ns,
    Us,
    Ms,
    Sec,
}

impl DurationUnit {
    const fn scale_ns(self) -> u64 {
        match self {
            Self::Ns => 1,
            Self::Us => 1_000,
            Self::Ms => 1_000_000,
            Self::Sec => 1_000_000_000,
        }
    }

    const fn suffix(self) -> &'static str {
        match self {
            Self::Ns => "ns",
            Self::Us => "us",
            Self::Ms => "ms",
            Self::Sec => "s",
        }
    }
}

pub(super) fn parse_duration_ns(raw: &str) -> Option<(u64, DurationUnit)> {
    let (num, unit) = if let Some(n) = raw.strip_suffix("ns") {
        (n, DurationUnit::Ns)
    } else if let Some(n) = raw.strip_suffix("us").or_else(|| raw.strip_suffix("µs")) {
        (n, DurationUnit::Us)
    } else if let Some(n) = raw.strip_suffix("ms") {
        (n, DurationUnit::Ms)
    } else {
        let n = raw.strip_suffix('s')?;
        (n, DurationUnit::Sec)
    };
    let ns = parse_decimal_scaled(num, unit)?;
    Some((ns, unit))
}

pub(super) fn parse_decimal_scaled(raw: &str, unit: DurationUnit) -> Option<u64> {
    let (whole_s, frac_s) = raw.split_once('.').unwrap_or((raw, ""));
    if whole_s.is_empty()
        || whole_s.len() > 12
        || !whole_s.bytes().all(|b| b.is_ascii_digit())
        || frac_s.len() > 9
        || !frac_s.bytes().all(|b| b.is_ascii_digit())
        || (raw.contains('.') && frac_s.is_empty())
    {
        return None;
    }
    let scale = unit.scale_ns();
    let whole = whole_s.parse::<u64>().ok()?.checked_mul(scale)?;
    if frac_s.is_empty() {
        return Some(whole);
    }
    let mut frac_ns = 0u64;
    let mut place = scale;
    for b in frac_s.bytes() {
        place /= 10;
        if place == 0 {
            break;
        }
        let digit = u64::from(b.checked_sub(b'0')?);
        frac_ns = frac_ns.checked_add(digit.checked_mul(place)?)?;
    }
    whole.checked_add(frac_ns)
}

pub(super) fn format_duration_range(min_ns: u64, max_ns: u64, preferred: DurationUnit) -> String {
    let unit = choose_display_unit(min_ns, max_ns, preferred);
    let suffix = unit.suffix();
    if min_ns == max_ns {
        return format!("{}{suffix}", format_scaled_value(min_ns, unit));
    }
    let lo = format_scaled_value(min_ns, unit);
    let hi = format_scaled_value(max_ns, unit);
    if min_ns > 0 && lo == "0" {
        let lo_unit = choose_display_unit(min_ns, min_ns, preferred);
        return format!(
            "{}{}..{}{suffix}",
            format_scaled_value(min_ns, lo_unit),
            lo_unit.suffix(),
            hi
        );
    }
    format!("{lo}..{hi}{suffix}")
}

pub(super) fn detect_duration_anomalies(values: &[u64], zero_floor_ns: u64) -> Vec<bool> {
    let n = values.len();
    if n < 3 {
        return vec![false; n];
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let Some(&median) = sorted.get(n / 2) else {
        return vec![false; n];
    };
    let mut devs: Vec<u64> = values.iter().map(|&v| v.abs_diff(median)).collect();
    devs.sort_unstable();
    let mad = devs.get(n / 2).copied().unwrap_or(0);
    let mad_band = median.saturating_add(mad.saturating_mul(5));
    values
        .iter()
        .map(|&v| is_duration_outlier(v, median, mad_band, zero_floor_ns))
        .collect()
}

fn is_duration_outlier(v: u64, median: u64, mad_band: u64, zero_floor_ns: u64) -> bool {
    const NS_1MS: u64 = 1_000_000;
    const NS_10MS: u64 = 10_000_000;
    const NS_50MS: u64 = 50_000_000;
    const NS_250MS: u64 = 250_000_000;
    const NS_1S: u64 = 1_000_000_000;
    if median == 0 {
        return v >= zero_floor_ns && v > mad_band;
    }
    let high_4x =
        v >= median.saturating_mul(4) && v >= median.saturating_add(NS_10MS) && v > mad_band;
    let high_10x = v >= median.saturating_mul(10) && v >= NS_1MS && v > mad_band;
    let slow_abs = v >= NS_1S && median < NS_250MS;
    let zero_drop = v == 0 && median >= NS_50MS;
    high_4x || high_10x || slow_abs || zero_drop
}

fn choose_display_unit(min_ns: u64, max_ns: u64, preferred: DurationUnit) -> DurationUnit {
    if min_ns == 0 && max_ns == 0 {
        return preferred;
    }
    if max_ns >= preferred.scale_ns()
        && (min_ns == 0 || min_ns.saturating_mul(100) >= preferred.scale_ns())
    {
        return preferred;
    }
    if max_ns >= DurationUnit::Sec.scale_ns() {
        DurationUnit::Sec
    } else if max_ns >= DurationUnit::Ms.scale_ns() {
        DurationUnit::Ms
    } else if max_ns >= DurationUnit::Us.scale_ns() {
        DurationUnit::Us
    } else {
        DurationUnit::Ns
    }
}

fn format_scaled_value(ns: u64, unit: DurationUnit) -> String {
    let scale = unit.scale_ns();
    let whole = ns / scale;
    let rem = ns % scale;
    if rem == 0 {
        return whole.to_string();
    }
    let hundredths = rem.saturating_mul(100) / scale;
    if hundredths == 0 {
        return whole.to_string();
    }
    if hundredths.is_multiple_of(10) {
        format!("{whole}.{}", hundredths / 10)
    } else {
        format!("{whole}.{hundredths:02}")
    }
}
