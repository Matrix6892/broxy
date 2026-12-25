//! Independent scoring. No imports from the training generator or training dictionaries.
use serde::Serialize;
use std::collections::BTreeSet;
use std::ops::Range;

pub fn upper95(leaks: u32, n: u32) -> Result<f64, &'static str> {
    upper_bound(leaks, n, 0.05)
}
pub fn upper_bound(leaks: u32, n: u32, alpha: f64) -> Result<f64, &'static str> {
    if !(0.0..1.0).contains(&alpha) || alpha == 0.0 || n == 0 || n > 100_000 || leaks > n {
        return Err("invalid binomial sample");
    }
    if leaks == n {
        return Ok(1.0);
    }
    let (mut lo, mut hi) = (0.0_f64, 1.0_f64);
    for _step in 0..60 {
        let p = (lo + hi) / 2.;
        let q = (-p).ln_1p();
        let mut term = f64::from(n) * q;
        let mut cdf = term.exp();
        for k in 1..=leaks {
            term += (f64::from(n - k + 1) / f64::from(k)).ln() + p.ln() - q;
            cdf += term.exp();
        }
        if cdf > alpha {
            lo = p;
        } else {
            hi = p;
        }
    }
    Ok(hi)
}
pub fn grams(text: &str) -> BTreeSet<String> {
    let folded = text.to_lowercase().replace('ё', "е");
    let words: Vec<_> = folded
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    words.windows(5).map(|w| w.join(" ")).collect()
}
pub struct Sample {
    pub text: String,
    pub gold: Vec<Range<usize>>,
}
pub fn nerel(
    text: &str,
    ann: &str,
    banned: &BTreeSet<String>,
) -> Result<Option<Sample>, &'static str> {
    let indices: Vec<_> = text
        .char_indices()
        .map(|(i, _)| i)
        .chain(std::iter::once(text.len()))
        .collect();
    let mut names = Vec::new();
    for line in ann.lines() {
        let mut fields = line.splitn(3, '\t');
        let tag = fields.next().ok_or("BRAT tag")?;
        let Some(rest) = fields.next().and_then(|s| s.strip_prefix("PERSON ")) else {
            continue;
        };
        if !tag.starts_with('T') {
            continue;
        }
        let (a, b) = rest.split_once(' ').ok_or("discontinuous label")?;
        let pos = |n: &str| {
            n.parse::<usize>()
                .ok()
                .and_then(|i| indices.get(i))
                .copied()
                .ok_or("BRAT offset")
        };
        let span = pos(a)?..pos(b)?;
        if span.is_empty() || text.get(span.clone()) != fields.next() {
            return Err("BRAT mismatch");
        }
        names.push(span);
    }
    let mut start = 0;
    for paragraph in text.split_inclusive('\n') {
        let line = paragraph.trim_end_matches(['\n', '\r']);
        let end = start + line.len();
        if (5..=1500).contains(&line.chars().count()) && line.split_whitespace().count() >= 5 {
            let gold: Vec<_> = names
                .iter()
                .filter(|r| start <= r.start && r.end <= end)
                .map(|r| r.start - start..r.end - start)
                .collect();
            let crosses = names
                .iter()
                .any(|r| r.start < end && start < r.end && (r.start < start || r.end > end));
            let words = grams(line);
            if !gold.is_empty() && !crosses && !words.is_empty() && words.is_disjoint(banned) {
                return Ok(Some(Sample {
                    text: line.to_owned(),
                    gold,
                }));
            }
        }
        start += paragraph.len();
    }
    Ok(None)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
pub enum Outcome {
    Protected,
    Leak,
    Blocked,
    Kept,
    Over,
    BrokenLock,
}
pub fn classify(input: &Sample, masked: &[Range<usize>]) -> Outcome {
    if broxy_proxy::domain::gate2_proto::armored_ranges(&input.text)
        .iter()
        .any(|lock| {
            masked
                .iter()
                .any(|span| span.start < lock.end && lock.start < span.end)
        })
    {
        return Outcome::BrokenLock;
    }
    if input.gold.is_empty() {
        return if masked.is_empty() {
            Outcome::Kept
        } else {
            Outcome::Over
        };
    }
    if input
        .gold
        .iter()
        .any(|r| r.clone().any(|i| !masked.iter().any(|m| m.contains(&i))))
    {
        Outcome::Leak
    } else {
        Outcome::Protected
    }
}

#[derive(Default, Serialize)]
pub struct Counts {
    pub sensitive: u32,
    pub leaked: u32,
    pub protected: u32,
    pub blocked_sensitive: u32,
    pub clean: u32,
    pub over: u32,
    pub blocked_clean: u32,
    pub broken_locks: u32,
}
impl Counts {
    pub fn observe(&mut self, positive: bool, result: Outcome) {
        if positive {
            self.sensitive += 1;
        } else {
            self.clean += 1;
        }
        match result {
            Outcome::Protected => self.protected += 1,
            Outcome::Leak => self.leaked += 1,
            Outcome::Blocked if positive => self.blocked_sensitive += 1,
            Outcome::Blocked => {
                self.blocked_clean += 1;
                self.over += 1;
            }
            Outcome::Kept => {}
            Outcome::Over => self.over += 1,
            Outcome::BrokenLock => {
                self.broken_locks += 1;
                if positive {
                    self.leaked += 1;
                } else {
                    self.over += 1;
                }
            }
        }
    }
}
