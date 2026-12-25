//! Exact, local reconciliation. Reports expose counts, positions and opt-in field/amount slices.
mod input;
mod report;

use input::{Cell, Fields, MAX_FIELDS, rows};
use report::{AmountMode, Scope, Summary};
pub use report::Verdict;
use std::collections::{BTreeMap, BTreeSet};

const MAX_OUTPUT_BYTES: usize = 2048;
const INVALID_KEY: &str = "reconcile expects a nonblank string or signed integer key on every row";
const INVALID_AMOUNT: &str = "reconcile expects a signed integer amount on every row";
const INVALID_FIELD: &str = "reconcile expects every selected field on every row";
const INVALID_SELECTION: &str = "reconcile requires distinct nonblank field names";
const TOO_MANY_FIELDS: &str = "reconcile selects at most 31 non-key fields";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec(Mode);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Mode {
    Ids,
    Table {
        key: String,
        amount: Option<String>,
        selection: Selection,
    },
}

impl Mode {
    fn scope(&self) -> Option<Scope> {
        match self {
            Self::Ids
            | Self::Table {
                selection: Selection::All,
                ..
            } => None,
            Self::Table {
                selection: Selection::Selected { scope, .. },
                ..
            } => Some(*scope),
        }
    }

    fn selected_count(&self) -> Option<usize> {
        match self {
            Self::Ids
            | Self::Table {
                selection: Selection::All,
                ..
            } => None,
            Self::Table {
                selection: Selection::Selected { fields, .. },
                ..
            } => Some(fields.len()),
        }
    }

    fn amount_mode(&self) -> AmountMode {
        match self {
            Self::Ids | Self::Table { amount: None, .. } => AmountMode::Disabled,
            Self::Table {
                amount: Some(_), ..
            } => AmountMode::Enabled,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Selection {
    All,
    Selected {
        fields: Vec<String>,
        scope: Scope,
    },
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
enum Payload {
    All(Fields),
    Selected(Vec<Cell>),
}

#[derive(PartialEq, Eq)]
struct Record {
    payload: Payload,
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
    pub fn new(
        key: Option<String>,
        amount: Option<String>,
        fields: Vec<String>,
    ) -> Result<Self, &'static str> {
        let Some(key) = key else {
            if amount.is_some() {
                return Err("--amount requires --key");
            }
            if !fields.is_empty() {
                return Err("--field requires --key");
            }
            return Ok(Self(Mode::Ids));
        };
        if key.trim().is_empty()
            || amount
                .as_ref()
                .is_some_and(|a| a.trim().is_empty() || a == &key)
        {
            return Err(INVALID_SELECTION);
        }
        let selection = validate_selection(&key, amount.as_deref(), fields)?;
        Ok(Self(Mode::Table {
            key,
            amount,
            selection,
        }))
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
                            payload: Payload::All(Fields::default()),
                            amount: None,
                        },
                    ))
                })
                .collect(),
            Mode::Table {
                key,
                amount,
                selection,
            } => rows::<Fields>(bytes)?
                .into_iter()
                .map(|fields| table_record(fields, key, amount.as_deref(), selection))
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
        let mut summary = Summary::new(self.0.selected_count());
        for group in groups.values() {
            summary.observe(group)?;
        }
        let report = summary.finish(sizes.0, sizes.1, self.0.scope(), self.0.amount_mode())?;
        let json = serde_json::to_string(&report).map_err(|_| "cannot encode reconciliation")?;
        if json.len() >= MAX_OUTPUT_BYTES {
            return Err("reconciliation report exceeds output limit");
        }
        Ok((report.verdict, json))
    }
}

fn validate_selection(
    key: &str,
    amount: Option<&str>,
    fields: Vec<String>,
) -> Result<Selection, &'static str> {
    if fields.is_empty() {
        return Ok(Selection::All);
    }
    let scope = {
        let mut seen = BTreeSet::new();
        for field in &fields {
            if field.trim().is_empty() || field == key || !seen.insert(field.as_str()) {
                return Err(INVALID_SELECTION);
            }
        }
        let (scope, total_non_key) = match amount {
            Some(field) if !seen.contains(field) => {
                (Scope::SelectedFieldsAndAmount, fields.len().saturating_add(1))
            }
            Some(_) | None => (Scope::SelectedFields, fields.len()),
        };
        if total_non_key >= MAX_FIELDS {
            return Err(TOO_MANY_FIELDS);
        }
        scope
    };
    Ok(Selection::Selected { fields, scope })
}

fn read_amount(cell: Option<&Cell>) -> Result<i64, &'static str> {
    match cell {
        Some(Cell::Integer(value)) => Ok(*value),
        Some(Cell::Text(_) | Cell::Bool(_) | Cell::Null) | None => Err(INVALID_AMOUNT),
    }
}

fn table_record(
    mut fields: Fields,
    key: &str,
    amount: Option<&str>,
    selection: &Selection,
) -> Result<(Key, Record), &'static str> {
    let id = Key::parse(fields.0.remove(key).ok_or(INVALID_KEY)?)?;
    let (payload, amount) = match selection {
        Selection::All => {
            let amount = match amount {
                Some(field) => Some(read_amount(fields.0.remove(field).as_ref())?),
                None => None,
            };
            (Payload::All(fields), amount)
        }
        Selection::Selected {
            fields: selected, ..
        } => {
            let amount = match amount {
                Some(field) => Some(read_amount(fields.0.get(field))?),
                None => None,
            };
            let mut values = Vec::with_capacity(selected.len());
            for name in selected {
                values.push(fields.0.remove(name).ok_or(INVALID_FIELD)?);
            }
            (Payload::Selected(values), amount)
        }
    };
    Ok((id, Record { payload, amount }))
}
