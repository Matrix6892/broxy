use super::{Lexeme, NumberKind, TokenKind, ident_start};

pub(super) fn number(s: &str) -> Lexeme {
    let (tail, pg_radix) = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
    {
        (digit_run(hex, |c| c.is_ascii_hexdigit())?, false)
    } else if let Some(bin) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        (digit_run(bin, |c| matches!(c, '0' | '1'))?, true)
    } else if let Some(oct) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        (digit_run(oct, |c| matches!(c, '0'..='7'))?, true)
    } else {
        (decimal(s)?, false)
    };
    if tail.starts_with(ident_start) {
        return Err("invalid numeric suffix");
    }
    let len = s.len() - tail.len();
    let spelling = s.get(..len).ok_or("invalid numeric boundary")?;
    let kind = if pg_radix || spelling.contains('_') {
        NumberKind::Separated
    } else {
        NumberKind::Plain
    };
    Ok((TokenKind::Number(kind), len))
}

fn decimal(s: &str) -> Result<&str, &'static str> {
    let digit = |c: char| c.is_ascii_digit();
    let mut tail = if s.starts_with('.') {
        s
    } else {
        digit_run(s, digit)?
    };
    if let Some(fraction) = tail.strip_prefix('.') {
        tail = if fraction.starts_with(digit) {
            digit_run(fraction, digit)?
        } else {
            fraction
        };
    }
    if let Some(exponent) = tail.strip_prefix(['e', 'E']) {
        return digit_run(exponent.strip_prefix(['+', '-']).unwrap_or(exponent), digit);
    }
    Ok(tail)
}

// Each group needs at least one digit, including the group after every underscore.
fn digit_run(mut s: &str, digit: fn(char) -> bool) -> Result<&str, &'static str> {
    loop {
        let tail = s.trim_start_matches(digit);
        if tail.len() == s.len() {
            return Err("expected digit in numeric literal");
        }
        let Some(next) = tail.strip_prefix('_') else {
            return Ok(tail);
        };
        s = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separators_belong_to_one_numeric_literal() -> Result<(), &'static str> {
        for literal in ["1_0", ".2_3", "2.5e+1_0", "0xF_F"] {
            let (kind, bytes) = number(&format!("{literal},next"))?;
            assert!(matches!(kind, TokenKind::Number(NumberKind::Separated)));
            assert_eq!(bytes, literal.len());
        }
        assert!(matches!(
            number("100")?,
            (TokenKind::Number(NumberKind::Plain), 3)
        ));
        for suffix in ["_", "__0", "_π", "e_1", "._1"] {
            assert!(number(&format!("1{suffix}")).is_err());
        }
        Ok(())
    }
}
