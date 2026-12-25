//! MinHash proposes candidates. Only an exact comparison can reject a group.
use super::{Cause, Group, Issue, Row};
use broxy_gate2d::shell::Result;
use std::collections::{BTreeMap, BTreeSet};

type Band = (usize, [u64; 4]);

struct Document {
    line: usize,
    text: String,
    shingles: BTreeSet<String>,
    bands: Vec<Band>,
}

#[test]
fn a_band_collision_cannot_reject_a_dissimilar_case() -> Result<()> {
    let mut index = Index::default();
    let document = |line, text: &str| Document {
        line,
        text: text.to_owned(),
        shingles: shingles(text),
        bands: vec![(0, [3; 4])],
    };
    index.insert(document(1, "один два три четыре"));
    assert!(index.check(&document(2, "один два три пять"))?.is_none());
    Ok(())
}

#[derive(Default)]
struct Index {
    exact: BTreeMap<String, usize>,
    buckets: BTreeMap<Band, Vec<usize>>,
    documents: BTreeMap<usize, BTreeSet<String>>,
}

pub(super) fn words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(|word| word.to_lowercase().replace('ё', "е"))
        .collect()
}

fn shingles(text: &str) -> BTreeSet<String> {
    let tokens = words(text);
    if tokens.is_empty() {
        // Distinct punctuation-only controls have no common word shingle.
        return BTreeSet::from([text.to_owned()]);
    }
    tokens
        .windows(tokens.len().min(3))
        .map(|s| s.join(" "))
        .collect()
}

pub(super) fn hash(bytes: &[u8]) -> u64 {
    // Fixed FNV-1a seed. Hash collisions cannot decide Jaccard equality.
    bytes.iter().fold(0xcbf29ce484222325, |state, byte| {
        (state ^ u64::from(*byte)).wrapping_mul(0x100000001b3)
    })
}

pub(super) fn mix(value: u64) -> u64 {
    // SplitMix64 finalizer gives each seeded shingle ordering a full-width key.
    let a = (value ^ (value >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    let b = (a ^ (a >> 27)).wrapping_mul(0x94d049bb133111eb);
    b ^ (b >> 31)
}

fn minhash(set: &BTreeSet<String>) -> Vec<Band> {
    let mut signature = [u64::MAX; 64];
    for shingle in set {
        let key = hash(shingle.as_bytes());
        for (seed, slot) in (1_u64..).zip(&mut signature) {
            *slot = (*slot).min(mix(key ^ seed.wrapping_mul(0x9e3779b97f4a7c15)));
        }
    }
    let (bands, _) = signature.as_chunks::<4>();
    bands.iter().copied().enumerate().collect()
}

fn jaccard(a: &BTreeSet<String>, b: &BTreeSet<String>) -> Result<f64> {
    let common = a.intersection(b).count();
    let union = a.len() + b.len() - common;
    Ok(f64::from(u32::try_from(common)?) / f64::from(u32::try_from(union)?))
}

impl Document {
    fn new(row: &Row) -> Result<Self> {
        let text = &row.valid()?.text;
        let shingles = shingles(text);
        let bands = minhash(&shingles);
        Ok(Self {
            line: row.line,
            text: text.to_owned(),
            shingles,
            bands,
        })
    }
}

impl Index {
    fn check(&self, doc: &Document) -> Result<Option<Issue>> {
        if let Some(line) = self.exact.get(&doc.text) {
            return Ok(Some(Issue {
                cause: Cause::ExactDuplicate,
                trigger_line: doc.line,
                detail: format!("same text as line {line}"),
            }));
        }
        let mut candidates = BTreeSet::new();
        for band in &doc.bands {
            if let Some(lines) = self.buckets.get(band) {
                candidates.extend(lines.iter().copied());
            }
        }
        for line in candidates {
            let other = self
                .documents
                .get(&line)
                .ok_or("missing MinHash candidate")?;
            let score = jaccard(&doc.shingles, other)?;
            if score >= 0.85 {
                return Ok(Some(Issue {
                    cause: Cause::NearDuplicate,
                    trigger_line: doc.line,
                    detail: format!("line {line}, Jaccard {score:.6}"),
                }));
            }
        }
        Ok(None)
    }

    fn insert(&mut self, doc: Document) {
        self.exact.entry(doc.text).or_insert(doc.line);
        for band in doc.bands {
            self.buckets.entry(band).or_default().push(doc.line);
        }
        self.documents.insert(doc.line, doc.shingles);
    }

    fn screen(&mut self, group: &Group) -> Result<Option<Issue>> {
        // No group member becomes visible until every member has passed.
        let mut pending = Vec::new();
        for row in &group.rows {
            let doc = Document::new(row)?;
            if let Some(issue) = self.check(&doc)? {
                return Ok(Some(issue));
            }
            pending.push(doc);
        }
        for doc in pending {
            self.insert(doc);
        }
        Ok(None)
    }
}

pub(super) fn filter(groups: &mut [Group]) -> Result<()> {
    let mut index = Index::default();
    for group in groups {
        if group.issue.is_none() {
            group.issue = index.screen(group)?;
        }
    }
    Ok(())
}
