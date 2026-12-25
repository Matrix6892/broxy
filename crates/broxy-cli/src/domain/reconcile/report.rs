//! Compact, zero-trace reconciliation report types and aggregation.
use super::{Entry, Group, Payload, Record};
use serde::Serialize;

const MAX_SAMPLES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Equal,
    Different,
    Ambiguous,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Scope {
    SelectedFields,
    SelectedFieldsAndAmount,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AmountMode {
    Disabled,
    Enabled,
}

#[derive(Serialize)]
pub(super) struct Report {
    pub schema: &'static str,
    pub verdict: Verdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    pub before_rows: usize,
    pub after_rows: usize,
    #[serde(flatten)]
    pub counts: Counts,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amounts: Option<Amounts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_changes: Option<Vec<usize>>,
    pub samples: Vec<Sample>,
    pub omitted: usize,
}

#[derive(Default, Serialize)]
pub(super) struct Counts {
    pub matched: usize,
    pub changed: usize,
    pub before_only: usize,
    pub after_only: usize,
    pub before_duplicates: usize,
    pub after_duplicates: usize,
    pub ambiguous_keys: usize,
}

#[derive(Serialize)]
pub(super) struct Amounts {
    pub mismatches: usize,
    pub net_delta_minor: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Difference {
    BeforeOnly,
    AfterOnly,
    Changed,
    Ambiguous,
}

#[derive(Serialize)]
pub(super) struct Sample {
    pub kind: Difference,
    pub before: Vec<usize>,
    pub after: Vec<usize>,
}

pub(super) struct Summary {
    counts: Counts,
    mismatches: usize,
    delta: i128,
    field_changes: Option<Vec<usize>>,
    samples: Vec<Sample>,
}

impl Summary {
    pub(super) fn new(selected_count: Option<usize>) -> Self {
        Self {
            counts: Counts::default(),
            mismatches: 0,
            delta: 0,
            field_changes: selected_count.map(|count| vec![0; count]),
            samples: Vec::new(),
        }
    }

    pub(super) fn observe(&mut self, group: &Group) -> Result<(), &'static str> {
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
                self.observe_pair(&old.record, &new.record)?;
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

    fn observe_pair(&mut self, old: &Record, new: &Record) -> Result<(), &'static str> {
        if let (Some(a), Some(b)) = (old.amount, new.amount)
            && a != b
        {
            self.mismatches += 1;
            let change = i128::from(b) - i128::from(a);
            self.delta = self.delta.checked_add(change).ok_or("amount overflow")?;
        }
        if let (Payload::Selected(before), Payload::Selected(after), Some(counts)) =
            (&old.payload, &new.payload, self.field_changes.as_mut())
        {
            for ((count, left), right) in counts.iter_mut().zip(before).zip(after) {
                if left != right {
                    *count += 1;
                }
            }
        }
        Ok(())
    }

    pub(super) fn finish(
        self,
        before_rows: usize,
        after_rows: usize,
        scope: Option<Scope>,
        amount_mode: AmountMode,
    ) -> Result<Report, &'static str> {
        let verdict = if self.counts.ambiguous_keys > 0 {
            Verdict::Ambiguous
        } else if self.counts.matched == before_rows && self.counts.matched == after_rows {
            Verdict::Equal
        } else {
            Verdict::Different
        };
        let amounts = match amount_mode {
            AmountMode::Disabled => None,
            AmountMode::Enabled => {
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
            scope,
            before_rows,
            after_rows,
            counts: self.counts,
            amounts,
            field_changes: self.field_changes,
            samples,
            omitted,
        })
    }
}

fn positions(entries: &[Entry]) -> Vec<usize> {
    entries.iter().take(2).map(|entry| entry.position).collect()
}
