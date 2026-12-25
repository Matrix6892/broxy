//! Exact, local reconciliation. Reports expose counts, positions and an opt-in aggregate.
mod input;

use input::{Cell, Fields, rows};
use serde::Serialize;
use std::collections::BTreeMap;

const MAX_SAMPLES: usize = 16;
const MAX_OUTPUT_BYTES: usize = 2048;
const INVALID_KEY: &str = "reconcile expects a nonblank string or signed integer key on every row";
const INVALID_AMOUNT: &str = "reconcile expects a signed integer amount on every row";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec(Mode);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Mode {
    Ids,
    Table { key: String, amount: Option<String> },
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Text(String),
    Integer(i64),
}

impl Key {
    fn parse(cell: Cell) -> Result<Self, &'static str> {
        match cell {
            Cell::Text(text) if !text.trim().is_empty() => Ok(Self::Text(text)),
            Cell::Integer(number) => Ok(Self::Integer(number)),
            Cell::Null | Cell::Bool(_) | Cell::Text(_) => Err(INVALID_KEY),
        }
    }
}

#[derive(PartialEq, Eq)]
struct Record {
    fields: Fields,
    amount: Option<i64>,
}

struct Entry {
    position: usize,
    record: Record,
}

#[derive(Default)]
struct Group {
    before: Vec<Entry>,
    after: Vec<Entry>,
}

impl Spec {
    pub fn new(key: Option<String>, amount: Option<String>) -> Result<Self, &'static str> {
        let mode = match (key, amount) {
            (None, None) => Mode::Ids,
            (None, Some(_)) => return Err("--amount requires --key"),
            (Some(key), amount) => {
                if key.trim().is_empty()
                    || amount
                        .as_ref()
                        .is_some_and(|a| a.trim().is_empty() || a == &key)
                {
                    return Err("reconcile requires distinct nonblank field names");
                }
                Mode::Table { key, amount }
            }
        };
        Ok(Self(mode))
    }

    fn records(&self, bytes: &[u8]) -> Result<Vec<(Key, Record)>, &'static str> {
        match &self.0 {
            Mode::Ids => rows::<Cell>(bytes)?
                .into_iter()
                .map(|cell| {
                    let key = Key::parse(cell)?;
                    Ok((
                        key,
                        Record {
                            fields: Fields::default(),
                            amount: None,
                        },
                    ))
                })
                .collect(),
            Mode::Table { key, amount } => rows::<Fields>(bytes)?
                .into_iter()
                .map(|fields| table_record(fields, key, amount.as_deref()))
                .collect(),
        }
    }

    pub fn compare(&self, before: &[u8], after: &[u8]) -> Result<(Verdict, String), &'static str> {
        let before = self.records(before)?;
        let after = self.records(after)?;
        let sizes = (before.len(), after.len());
        let mut groups = BTreeMap::<Key, Group>::new();
        for (index, (key, record)) in before.into_iter().enumerate() {
            groups.entry(key).or_default().before.push(Entry {
                position: index + 1,
                record,
            });
        }
        for (index, (key, record)) in after.into_iter().enumerate() {
            groups.entry(key).or_default().after.push(Entry {
                position: index + 1,
                record,
            });
        }
        let mut summary = Summary::default();
        for group in groups.values() {
            summary.observe(group)?;
        }
        let report = summary.finish(sizes.0, sizes.1, &self.0)?;
        let json = serde_json::to_string(&report).map_err(|_| "cannot encode reconciliation")?;
        if json.len() >= MAX_OUTPUT_BYTES {
            return Err("reconciliation report exceeds output limit");
        }
        Ok((report.verdict, json))
    }
}

fn table_record(
    mut fields: Fields,
    key: &str,
    amount: Option<&str>,
) -> Result<(Key, Record), &'static str> {
    let id = Key::parse(fields.0.remove(key).ok_or(INVALID_KEY)?)?;
    let amount = match amount {
        Some(field) => {
            let Some(Cell::Integer(value)) = fields.0.remove(field) else {
                return Err(INVALID_AMOUNT);
            };
            Some(value)
        }
        None => None,
    };
    Ok((id, Record { fields, amount }))
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Equal,
    Different,
    Ambiguous,
}

#[derive(Serialize)]
struct Report {
    schema: &'static str,
    verdict: Verdict,
    before_rows: usize,
    after_rows: usize,
    #[serde(flatten)]
    counts: Counts,
    #[serde(skip_serializing_if = "Option::is_none")]
    amounts: Option<Amounts>,
    samples: Vec<Sample>,
    omitted: usize,
}

#[derive(Default, Serialize)]
struct Counts {
    matched: usize,
    changed: usize,
    before_only: usize,
    after_only: usize,
    before_duplicates: usize,
    after_duplicates: usize,
    ambiguous_keys: usize,
}

#[derive(Serialize)]
struct Amounts {
    mismatches: usize,
    net_delta_minor: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Difference {
    BeforeOnly,
    AfterOnly,
    Changed,
    Ambiguous,
}

#[derive(Serialize)]
struct Sample {
    kind: Difference,
    before: Vec<usize>,
    after: Vec<usize>,
}

#[derive(Default)]
struct Summary {
    counts: Counts,
    mismatches: usize,
    delta: i128,
    samples: Vec<Sample>,
}

impl Summary {
    fn observe(&mut self, group: &Group) -> Result<(), &'static str> {
        let c = &mut self.counts;
        c.before_duplicates += group.before.len().saturating_sub(1);
        c.after_duplicates += group.after.len().saturating_sub(1);
        let kind = match (group.before.as_slice(), group.after.as_slice()) {
            ([old], [new]) if old.record == new.record => {
                c.matched += 1;
                return Ok(());
            }
            ([old], [new]) => {
                c.changed += 1;
                if let (Some(a), Some(b)) = (old.record.amount, new.record.amount)
                    && a != b
                {
                    self.mismatches += 1;
                    let change = i128::from(b) - i128::from(a);
                    self.delta = self.delta.checked_add(change).ok_or("amount overflow")?;
                }
                Difference::Changed
            }
            ([_], []) => {
                c.before_only += 1;
                Difference::BeforeOnly
            }
            ([], [_]) => {
                c.after_only += 1;
                Difference::AfterOnly
            }
            ([_, _, ..], _) | (_, [_, _, ..]) => {
                c.ambiguous_keys += 1;
                Difference::Ambiguous
            }
            ([], []) => return Err("empty reconciliation group"),
        };
        self.samples.push(Sample {
            kind,
            before: positions(&group.before),
            after: positions(&group.after),
        });
        Ok(())
    }

    fn finish(
        self,
        before_rows: usize,
        after_rows: usize,
        mode: &Mode,
    ) -> Result<Report, &'static str> {
        let verdict = if self.counts.ambiguous_keys > 0 {
            Verdict::Ambiguous
        } else if self.counts.matched == before_rows && self.counts.matched == after_rows {
            Verdict::Equal
        } else {
            Verdict::Different
        };
        let amounts = match mode {
            Mode::Ids | Mode::Table { amount: None, .. } => None,
            Mode::Table {
                amount: Some(_), ..
            } => {
                let net = i64::try_from(self.delta).map_err(|_| "amount overflow")?;
                Some(Amounts {
                    mismatches: self.mismatches,
                    net_delta_minor: (self.counts.matched + self.counts.changed > 0)
                        .then(|| net.to_string()),
                })
            }
        };
        // Sampling by key would disclose relative order of private identifiers.
        let mut samples = self.samples;
        samples.sort_unstable_by_key(|s| {
            (
                s.before.is_empty(),
                s.before.first().copied(),
                s.after.first().copied(),
            )
        });
        let omitted = samples.len().saturating_sub(MAX_SAMPLES);
        samples.truncate(MAX_SAMPLES);
        Ok(Report {
            schema: "broxy.reconcile.v1",
            verdict,
            before_rows,
            after_rows,
            counts: self.counts,
            amounts,
            samples,
            omitted,
        })
    }
}

fn positions(entries: &[Entry]) -> Vec<usize> {
    entries.iter().take(2).map(|entry| entry.position).collect()
}
