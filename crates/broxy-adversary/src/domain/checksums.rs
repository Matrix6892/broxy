//! Authentic Russian statutory checksum generators and validators
//! (ИНН-10, ИНН-12, СНИЛС, ОГРН, ОГРНИП, ЦБ РФ БИК+р/с, ОМС ЕНП-16, карта Мир Luhn).

/// Validates a 10-digit Russian legal-entity INN checksum.
#[must_use]
pub fn is_valid_inn10(s: &str) -> bool {
    let Some(d) = parse_fixed_digits::<10>(s) else {
        return false;
    };
    let w = [2u32, 4, 10, 3, 5, 9, 4, 6, 8];
    let sum: u32 = w.iter().zip(d.iter()).map(|(&wi, &di)| wi * u32::from(di)).sum();
    u32::from(d[9]) == (sum % 11) % 10
}

/// Validates a 12-digit Russian individual INN checksum.
#[must_use]
pub fn is_valid_inn12(s: &str) -> bool {
    let Some(d) = parse_fixed_digits::<12>(s) else {
        return false;
    };
    let w1 = [7u32, 2, 4, 10, 3, 5, 9, 4, 6, 8];
    let w2 = [3u32, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
    let s1: u32 = w1.iter().zip(d.iter()).map(|(&wi, &di)| wi * u32::from(di)).sum();
    let s2: u32 = w2.iter().zip(d.iter()).map(|(&wi, &di)| wi * u32::from(di)).sum();
    u32::from(d[10]) == (s1 % 11) % 10 && u32::from(d[11]) == (s2 % 11) % 10
}

/// Validates a Russian SNILS (`XXX-XXX-XXX YY` or 11 raw digits) checksum.
#[must_use]
pub fn is_valid_snils(s: &str) -> bool {
    let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_digit).map(|b| b - b'0').collect();
    let Ok(arr) = <[u8; 11]>::try_from(digits) else {
        return false;
    };
    let mut sum = 0u32;
    for (idx, &di) in arr.iter().take(9).enumerate() {
        let weight = u32::try_from(9 - idx).unwrap_or(0);
        sum += u32::from(di) * weight;
    }
    let ctrl = snils_control(sum);
    u32::from(arr[9]) * 10 + u32::from(arr[10]) == ctrl
}

/// Validates a 13-digit Russian OGRN checksum.
#[must_use]
pub fn is_valid_ogrn(s: &str) -> bool {
    let Some(d) = parse_fixed_digits::<13>(s) else {
        return false;
    };
    let head = digits_to_u64(&d[..12]);
    u64::from(d[12]) == (head % 11) % 10
}

/// Validates a 15-digit Russian OGRNIP checksum.
#[must_use]
pub fn is_valid_ogrnip(s: &str) -> bool {
    let Some(d) = parse_fixed_digits::<15>(s) else {
        return false;
    };
    let head = digits_to_u64(&d[..14]);
    u64::from(d[14]) == (head % 13) % 10
}

/// Validates Central Bank of Russia (ЦБ РФ) 9-digit BIK + 20-digit settlement account checksum.
#[must_use]
pub fn is_valid_bik_account(bik: &str, account: &str) -> bool {
    let (Some(b), Some(a)) = (parse_fixed_digits::<9>(bik), parse_fixed_digits::<20>(account))
    else {
        return false;
    };
    let mut sum = 0u32;
    for (digit, weight) in b[6..9]
        .iter()
        .chain(a.iter())
        .zip([7u32, 1, 3].into_iter().cycle())
    {
        sum += (u32::from(*digit) * weight) % 10;
    }
    sum.is_multiple_of(10)
}

/// Validates a 16-digit Russian OMS ENP checksum.
#[must_use]
pub fn is_valid_oms16(s: &str) -> bool {
    let Some(d) = parse_fixed_digits::<16>(s) else {
        return false;
    };
    d[15] == oms16_control(&d[..15])
}

/// Validates a 16-digit Mir bank card via Luhn mod-10 checksum.
#[must_use]
pub fn is_valid_luhn(s: &str) -> bool {
    let Some(d) = parse_fixed_digits::<16>(s) else {
        return false;
    };
    luhn_sum(&d).is_multiple_of(10)
}

/// Generates a checksum-valid 10-digit INN.
#[must_use]
pub fn generate_inn10(region: u8, body: u32) -> String {
    let s = format!("{:02}{:07}", region % 99 + 1, body % 10_000_000);
    let w = [2u32, 4, 10, 3, 5, 9, 4, 6, 8];
    let sum: u32 = s.bytes().zip(w).map(|(b, wi)| u32::from(b - b'0') * wi).sum();
    format!("{s}{}", (sum % 11) % 10)
}

/// Generates a checksum-valid 12-digit INN.
#[must_use]
pub fn generate_inn12(region: u8, body: u32) -> String {
    let mut s = format!("{:02}{:08}", region % 99 + 1, body % 100_000_000);
    let w1 = [7u32, 2, 4, 10, 3, 5, 9, 4, 6, 8];
    let s1: u32 = s.bytes().zip(w1).map(|(b, wi)| u32::from(b - b'0') * wi).sum();
    s.push(digit_char((s1 % 11) % 10));
    let w2 = [3u32, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
    let s2: u32 = s.bytes().zip(w2).map(|(b, wi)| u32::from(b - b'0') * wi).sum();
    s.push(digit_char((s2 % 11) % 10));
    s
}

/// Generates a checksum-valid SNILS (formatted or raw 11 digits).
#[must_use]
pub fn generate_snils(base: u32, formatted: bool) -> String {
    let raw = format!("{:09}", base % 900_000_000 + 100_000_000);
    let mut sum = 0u32;
    for (idx, b) in raw.bytes().enumerate() {
        let weight = u32::try_from(9 - idx).unwrap_or(0);
        sum += u32::from(b - b'0') * weight;
    }
    let ctrl = snils_control(sum);
    if formatted
        && let (Some(a), Some(b), Some(c)) = (raw.get(0..3), raw.get(3..6), raw.get(6..9))
    {
        format!("{a}-{b}-{c} {ctrl:02}")
    } else {
        format!("{raw}{ctrl:02}")
    }
}

/// Generates a checksum-valid 13-digit OGRN.
#[must_use]
pub fn generate_ogrn(region: u8, seq: u32) -> String {
    let head = format!("102{:02}{:07}", region % 99 + 1, seq % 10_000_000);
    let num: u64 = head.bytes().fold(0u64, |acc, b| acc * 10 + u64::from(b - b'0'));
    format!("{head}{}", (num % 11) % 10)
}

/// Generates a checksum-valid 15-digit OGRNIP.
#[must_use]
pub fn generate_ogrnip(region: u8, seq: u32) -> String {
    let head = format!("319{:02}{:09}", region % 99 + 1, seq % 1_000_000_000);
    let num: u64 = head.bytes().fold(0u64, |acc, b| acc * 10 + u64::from(b - b'0'));
    format!("{head}{}", (num % 13) % 10)
}

/// Generates a checksum-valid 20-digit settlement account for a 9-digit BIK.
#[must_use]
pub fn generate_account_for_bik(bik: &str, prefix8: u64, tail11: u64) -> String {
    let draft = format!("{prefix8:08}0{:011}", tail11 % 100_000_000_000);
    let mut sum = 0u32;
    for (b, weight) in bik
        .bytes()
        .skip(6)
        .chain(draft.bytes())
        .zip([7u32, 1, 3].into_iter().cycle())
    {
        sum += (u32::from(b - b'0') * weight) % 10;
    }
    let key_digit = ((sum % 10) * 3) % 10;
    format!("{prefix8:08}{key_digit}{:011}", tail11 % 100_000_000_000)
}

/// Generates a checksum-valid 16-digit Russian OMS ENP.
#[must_use]
pub fn generate_oms16(region: u8, tail13: u64) -> String {
    let head = format!("{:02}{:013}", region % 90 + 10, tail13 % 10_000_000_000_000);
    let digits: Vec<u8> = head.bytes().map(|b| b - b'0').collect();
    let ctrl = oms16_control(&digits);
    format!("{head}{ctrl}")
}

/// Generates a Luhn-valid 16-digit Mir bank card number.
#[must_use]
pub fn generate_mir_card(prefix15: u64) -> String {
    let head = format!("{:015}", prefix15 % 1_000_000_000_000_000);
    let mut digits = [0u8; 16];
    for (slot, b) in digits.iter_mut().zip(head.bytes()) {
        *slot = b - b'0';
    }
    let rem = luhn_sum(&digits) % 10;
    let ctrl = (10 - rem) % 10;
    format!("{head}{ctrl}")
}

/// Returns true if a numeric run matches any Russian statutory checksum (INN, SNILS, OGRN, OMS, Luhn).
#[must_use]
pub fn matches_any_russian_checksum(digits_only: &str) -> bool {
    match digits_only.len() {
        10 => is_valid_inn10(digits_only),
        11 => is_valid_snils(digits_only),
        12 => is_valid_inn12(digits_only),
        13 => is_valid_ogrn(digits_only),
        15 => is_valid_ogrnip(digits_only),
        16 => is_valid_oms16(digits_only) || is_valid_luhn(digits_only),
        _ => false,
    }
}

fn snils_control(sum: u32) -> u32 {
    if sum < 100 {
        sum
    } else if sum <= 101 {
        0
    } else {
        let r = sum % 101;
        if r == 100 { 0 } else { r }
    }
}

fn oms16_control(first15: &[u8]) -> u8 {
    let mut odd_num = 0u64;
    let mut even_num = 0u64;
    for (idx, &d) in first15.iter().enumerate().rev() {
        if idx.is_multiple_of(2) {
            odd_num = odd_num * 10 + u64::from(d);
        } else {
            even_num = even_num * 10 + u64::from(d);
        }
    }
    let sum = decimal_digit_sum(odd_num * 2) + decimal_digit_sum(even_num);
    u8::try_from((10 - (sum % 10)) % 10).unwrap_or(0)
}

fn luhn_sum(digits: &[u8; 16]) -> u32 {
    digits
        .iter()
        .enumerate()
        .map(|(i, &d)| {
            let v = u32::from(d);
            if i.is_multiple_of(2) {
                let doubled = v * 2;
                if doubled > 9 { doubled - 9 } else { doubled }
            } else {
                v
            }
        })
        .sum()
}

fn decimal_digit_sum(mut n: u64) -> u64 {
    let mut s = 0u64;
    while n > 0 {
        s += n % 10;
        n /= 10;
    }
    s
}

fn parse_fixed_digits<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (slot, b) in out.iter_mut().zip(s.bytes()) {
        *slot = b - b'0';
    }
    Some(out)
}

fn digits_to_u64(digits: &[u8]) -> u64 {
    digits.iter().fold(0u64, |acc, &d| acc * 10 + u64::from(d))
}

fn digit_char(d: u32) -> char {
    char::from(b'0' + u8::try_from(d % 10).unwrap_or(0))
}
