//! YAML 1.2 core-schema scalar identity (sections 3.2.1.3 and 10.3.2).
//! Keep exact decimal values: rounding a key through f64 can merge distinct mappings.
use saphyr_parser::ScalarStyle;

pub(super) const CORE: &str = "tag:yaml.org,2002:";

pub(super) fn resolve(
    text: &str,
    style: ScalarStyle,
    tag: Option<String>,
) -> Result<(String, String), String> {
    match tag {
        Some(tag) if tag != "!" => {
            let value = match tag.strip_prefix(CORE) {
                Some("int") => integer(text),
                Some("float") => float(text),
                Some("bool") => boolean(text),
                Some("null") => null(text),
                Some("map" | "seq") => None,
                _ => Some(text.to_owned()),
            };
            value
                .map(|v| (tag.clone(), v))
                .ok_or_else(|| format!("invalid {tag} scalar {text:?}"))
        }
        None if style == ScalarStyle::Plain => {
            for (kind, convert) in CONVERSIONS {
                if let Some(value) = convert(text) {
                    return Ok((format!("{CORE}{kind}"), value));
                }
            }
            Ok((format!("{CORE}str"), text.to_owned()))
        }
        Some(_) | None => Ok((format!("{CORE}str"), text.to_owned())),
    }
}

type Conversion = fn(&str) -> Option<String>;
const CONVERSIONS: &[(&str, Conversion)] = &[
    ("null", null),
    ("bool", boolean),
    ("int", integer),
    ("float", float),
];

fn null(text: &str) -> Option<String> {
    matches!(text, "" | "~" | "null" | "Null" | "NULL").then(String::new)
}

fn boolean(text: &str) -> Option<String> {
    match text {
        "true" | "True" | "TRUE" => Some("true".into()),
        "false" | "False" | "FALSE" => Some("false".into()),
        _ => None,
    }
}

fn signed(text: &str) -> (&str, &str) {
    if let Some(rest) = text.strip_prefix('-') {
        ("-", rest)
    } else {
        ("", text.strip_prefix('+').unwrap_or(text))
    }
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn integer(text: &str) -> Option<String> {
    if let Some(hex) = text.strip_prefix("0x") {
        return radix_to_decimal(hex, 16);
    }
    if let Some(octal) = text.strip_prefix("0o") {
        return radix_to_decimal(octal, 8);
    }
    let (sign, mag) = signed(text);
    if !digits(mag) {
        return None;
    }
    let mag = mag.trim_start_matches('0');
    Some(if mag.is_empty() {
        "0".into()
    } else {
        format!("{sign}{mag}")
    })
}

// Eight decimal digits per limb leave room for multiplication by 16 in u32.
fn radix_to_decimal(input: &str, radix: u32) -> Option<String> {
    const BASE: u32 = 100_000_000;
    if input.is_empty() {
        return None;
    }
    let mut limbs = vec![0u32];
    for digit in input.chars() {
        let mut carry = digit.to_digit(radix)?;
        for limb in &mut limbs {
            let n = *limb * radix + carry;
            *limb = n % BASE;
            carry = n / BASE;
        }
        if carry != 0 {
            limbs.push(carry);
        }
    }
    let mut out = limbs.pop()?.to_string();
    for limb in limbs.iter().rev() {
        out.push_str(&format!("{limb:08}"));
    }
    Some(out)
}

fn float(text: &str) -> Option<String> {
    let (sign, number) = signed(text);
    if matches!(number, ".inf" | ".Inf" | ".INF") {
        return Some(format!("{sign}inf"));
    }
    if matches!(text, ".nan" | ".NaN" | ".NAN") {
        return Some("nan".into());
    }
    let (mantissa, exponent) = number.split_once(['e', 'E']).unwrap_or((number, "0"));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let coefficient = format!("{whole}{fraction}");
    if !digits(&coefficient) || !digits(signed(exponent).1) {
        return None;
    }
    let nonzero = coefficient.trim_start_matches('0');
    if nonzero.is_empty() {
        return Some("0".into());
    }
    let normalized = nonzero.trim_end_matches('0');
    let trailing = i128::try_from(nonzero.len() - normalized.len()).ok()?;
    let shift = trailing - i128::try_from(fraction.len()).ok()?;
    Some(format!(
        "{sign}{normalized}e{}",
        shifted_exponent(exponent, shift)?
    ))
}

// The shift is bounded by the input length. A larger exponent keeps its
// original sign; adjust its decimal digits without expanding a power of ten.
fn shifted_exponent(exponent: &str, shift: i128) -> Option<String> {
    let (sign, magnitude) = signed(exponent);
    let mag = magnitude.trim_start_matches('0');
    if mag.is_empty() {
        return Some(shift.to_string());
    }
    if mag.len() <= 30 {
        let n = mag.parse::<i128>().ok()?;
        return Some((shift + if sign.is_empty() { n } else { -n }).to_string());
    }
    let mut carry = if sign.is_empty() { shift } else { -shift };
    let mut reversed = Vec::with_capacity(mag.len() + 1);
    for d in mag.bytes().rev() {
        let n = i128::from(d - b'0') + carry;
        reversed.push(b'0' + u8::try_from(n.rem_euclid(10)).ok()?);
        carry = n.div_euclid(10);
    }
    if carry != 0 {
        reversed.push(b'0' + u8::try_from(carry).ok()?);
    }
    reversed.reverse();
    let adjusted = std::str::from_utf8(&reversed).ok()?.trim_start_matches('0');
    Some(format!("{sign}{adjusted}"))
}
