mod confident;
mod model;
mod similarity;
#[cfg(test)]
mod tests;

use broxy_gate2d::{
    domain::corpus::{self, Case},
    shell::Result,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const MAX_ROWS: usize = 5000;
pub(super) const MAX_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Deserialize)]
struct Header {
    id: String,
}

pub(super) struct Row {
    pub line: usize,
    pub raw: String,
    pub id: String,
    case: std::result::Result<Case, &'static str>,
}

pub(super) struct Group {
    pub rows: Vec<Row>,
    pub issue: Option<Issue>,
}

#[derive(Serialize, Debug, Eq, Ord, PartialEq, PartialOrd, Copy, Clone)]
#[serde(rename_all = "snake_case")]
enum Cause {
    Invalid,
    IncompletePair,
    PairLabels,
    ExactDuplicate,
    NearDuplicate,
    MissingGold,
}

#[derive(Serialize, Debug)]
pub(super) struct Issue {
    cause: Cause,
    trigger_line: usize,
    detail: String,
}

#[derive(Serialize)]
pub(super) struct Report {
    input_sha256: String,
    input_rows: usize,
    groups: usize,
    pairs: usize,
    accepted_rows: usize,
    flagged_rows: usize,
    flagged_groups: usize,
    groups_by_reason: BTreeMap<Cause, usize>,
    prediction_rows: usize,
    suspicious_rows: usize,
    obvious_rows: usize,
    prediction_lines: Vec<usize>,
    prediction_folds: Vec<usize>,
    neutral_folds: Vec<usize>,
    #[serde(flatten)]
    labels: confident::Summary,
}

pub(super) struct Audit {
    pub groups: Vec<Group>,
    pub predictions: Vec<model::Prediction>,
    pub report: Report,
}

impl Row {
    fn parse(line: usize, raw: &str) -> Result<Self> {
        let (id, case) = match serde_json::from_str::<Case>(raw) {
            Ok(value) => {
                // validate builds the wire response and calls verify_gate2_v1_response.
                let id = value.id.to_owned();
                (id, corpus::validate(&value).map(|()| value))
            }
            Err(_) => {
                // Without an id we cannot decide which adjacent row belongs to this group.
                let header: Header = serde_json::from_str(raw)
                    .map_err(|_| format!("line {line}: malformed JSON or missing string id"))?;
                (header.id, Err("invalid Gate2 case"))
            }
        };
        Ok(Self {
            line,
            raw: raw.to_owned(),
            id,
            case,
        })
    }

    fn valid(&self) -> Result<&Case> {
        self.case.as_ref().map_err(|reason| (*reason).into())
    }
}

impl Group {
    fn check(&self) -> Result<Option<Issue>> {
        let first = self.rows.first().ok_or("empty group")?;
        for row in &self.rows {
            if let Err(reason) = &row.case {
                return Ok(Some(Issue {
                    cause: Cause::Invalid,
                    trigger_line: row.line,
                    detail: (*reason).to_owned(),
                }));
            }
        }
        if !first.id.starts_with("pair-") {
            return Ok(None);
        }
        let [left, right] = self.rows.as_slice() else {
            return Ok(Some(Issue {
                cause: Cause::IncompletePair,
                trigger_line: first.line,
                detail: "expected adjacent pair- row".into(),
            }));
        };
        if left.valid()?.gold_spans.is_empty() == right.valid()?.gold_spans.is_empty() {
            return Ok(Some(Issue {
                cause: Cause::PairLabels,
                trigger_line: first.line,
                detail: "expected one clean and one sensitive row".into(),
            }));
        }
        Ok(None)
    }
}

fn collect(input: &str) -> Result<Vec<Group>> {
    if input.is_empty() || u64::try_from(input.len())? > MAX_BYTES {
        return Err("expected non-empty JSONL up to 32 MiB".into());
    }
    if input.lines().count() > MAX_ROWS {
        return Err("quality4 supports at most 5000 rows".into());
    }
    let rows = input
        .split_inclusive('\n')
        .enumerate()
        .map(|(i, raw)| Row::parse(i + 1, raw))
        .collect::<Result<Vec<_>>>()?;
    let mut iter = rows.into_iter().peekable();
    let mut groups = Vec::new();
    while let Some(row) = iter.next() {
        let paired = row.id.starts_with("pair-");
        let mut rows = vec![row];
        if paired && let Some(next) = iter.next_if(|other| other.id.starts_with("pair-")) {
            rows.push(next);
        }
        let mut group = Group { rows, issue: None };
        group.issue = group.check()?;
        groups.push(group);
    }
    Ok(groups)
}

fn samples(groups: &[Group]) -> Result<Vec<(usize, &Case)>> {
    let mut result = Vec::new();
    for (index, group) in groups.iter().enumerate() {
        if group.issue.is_none() {
            for row in &group.rows {
                result.push((index, row.valid()?));
            }
        }
    }
    Ok(result)
}

fn summarize(
    input: &str,
    groups: &[Group],
    forecast: &model::Forecast,
    labels: confident::Summary,
) -> Report {
    let mut prediction_lines = Vec::new();
    let mut groups_by_reason = BTreeMap::new();
    let mut input_rows = 0;
    let mut flagged_rows = 0;
    for group in groups {
        input_rows += group.rows.len();
        if let Some(issue) = &group.issue {
            *groups_by_reason.entry(issue.cause).or_insert(0) += 1;
            flagged_rows += group.rows.len();
            if issue.cause != Cause::MissingGold {
                continue;
            }
        }
        prediction_lines.extend(group.rows.iter().map(|row| row.line));
    }
    Report {
        input_sha256: format!("{:x}", Sha256::digest(input.as_bytes())),
        input_rows,
        groups: groups.len(),
        pairs: groups.iter().filter(|group| group.rows.len() == 2).count(),
        accepted_rows: input_rows - flagged_rows,
        flagged_rows,
        flagged_groups: groups_by_reason.values().sum(),
        groups_by_reason,
        prediction_rows: forecast.rows.len(),
        suspicious_rows: labels.suspicious_indices.len(),
        obvious_rows: labels.obvious_indices.len(),
        prediction_lines,
        prediction_folds: forecast.folds.to_vec(),
        neutral_folds: forecast.neutral_folds.to_vec(),
        labels,
    }
}

pub(super) fn assess(input: &str) -> Result<Audit> {
    let mut groups = collect(input)?;
    similarity::filter(&mut groups)?;
    let data = samples(&groups)?;
    let forecast = model::predict(&data)?;
    let labels = confident::review(&data, &forecast)?;
    confident::apply(&mut groups, &labels);
    let report = summarize(input, &groups, &forecast, labels);
    Ok(Audit {
        groups,
        predictions: forecast.rows,
        report,
    })
}
