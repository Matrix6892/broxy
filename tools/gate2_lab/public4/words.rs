//! One document per line. Keep the Unicode rules of domain::audit::grams.
use std::io::{self, Write};

fn words(text: &str) -> String {
    let folded = text.to_lowercase().replace('ё', "е");
    let tokens: Vec<_> = folded
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    tokens.join(" ")
}

fn main() -> io::Result<()> {
    let mut output = io::stdout().lock();
    for row in io::stdin().lines() {
        writeln!(output, "{}", words(&row?))?;
    }
    output.flush()
}

#[test]
fn folds_case_and_yo_and_splits_punctuation() {
    assert_eq!(words("Ёмкость: 12,5 мг/мл"), "емкость 12 5 мг мл");
}

#[test]
fn punctuation_alone_has_no_tokens() {
    assert_eq!(words("— «…» № /"), "");
}
