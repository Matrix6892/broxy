//! Local exact-kopeck (`i64`) accounting reconciliation and anonymized tabular projection.
//! Eliminates floating-point drift and shrinks multi-thousand-row ledgers into a compact
//! discrepancy graph using session-salted semantic entity IDs.
mod alias;
mod model;
mod money;

use crate::domain::error::ContourError;
use alias::{EntityAliaser, normalize_doc_number};
use std::collections::BTreeMap;

pub use model::{
    Anomaly, AnomalyKind, CounterpartyRollup, LedgerEntry, LedgerSide, ReconcileConfig,
    ReconciliationDigest,
};
pub use money::{Kopecks, VatRate};

#[derive(Default)]
struct RollupAcc {
    internal_total: Kopecks,
    external_total: Kopecks,
    anomaly_count: usize,
}

type DocKey = (String, String);

struct ReconcileState {
    vat_tolerance: i64,
    aliaser: EntityAliaser,
    rollups: BTreeMap<String, RollupAcc>,
    anomalies: Vec<Anomaly>,
}

impl ReconcileState {
    const fn new(config: ReconcileConfig) -> Self {
        Self {
            vat_tolerance: config.vat_tolerance_kopecks,
            aliaser: EntityAliaser::new(config.session_salt),
            rollups: BTreeMap::new(),
            anomalies: Vec::new(),
        }
    }

    fn index_side<'a>(
        &mut self,
        entries: &'a [LedgerEntry],
        side: LedgerSide,
    ) -> Result<(BTreeMap<DocKey, Vec<&'a LedgerEntry>>, Kopecks), ContourError> {
        let mut by_key: BTreeMap<DocKey, Vec<&'a LedgerEntry>> = BTreeMap::new();
        let mut total = Kopecks::ZERO;

        for entry in entries {
            let cp_id = self.aliaser.alias(&entry.counterparty_raw);
            let doc_key = normalize_doc_number(&entry.doc_number);
            total = total.checked_add(entry.amount_kopecks)?;
            let acc = self.rollups.entry(cp_id.clone()).or_default();
            match side {
                LedgerSide::Internal1C => {
                    acc.internal_total = acc.internal_total.checked_add(entry.amount_kopecks)?;
                }
                LedgerSide::ExternalCounterparty => {
                    acc.external_total = acc.external_total.checked_add(entry.amount_kopecks)?;
                }
            }
            check_vat(
                entry,
                side,
                &cp_id,
                &doc_key,
                self.vat_tolerance,
                acc,
                &mut self.anomalies,
            )?;
            by_key.entry((cp_id, doc_key)).or_default().push(entry);
        }

        detect_duplicates(&by_key, side, &mut self.rollups, &mut self.anomalies)?;
        Ok((by_key, total))
    }
}

/// Reconciles an internal 1C ledger against an external counterparty act locally in Rust.
pub fn reconcile_ledgers(
    internal: &[LedgerEntry],
    external: &[LedgerEntry],
    config: ReconcileConfig,
) -> Result<ReconciliationDigest, ContourError> {
    let mut state = ReconcileState::new(config);
    let (int_map, internal_total) = state.index_side(internal, LedgerSide::Internal1C)?;
    let (ext_map, external_total) = state.index_side(external, LedgerSide::ExternalCounterparty)?;

    let matched_rows =
        compare_indexed(&int_map, &ext_map, &mut state.rollups, &mut state.anomalies)?;
    state.anomalies.sort_by(|a, b| {
        b.impact_kopecks
            .cmp(&a.impact_kopecks)
            .then_with(|| a.counterparty_id.cmp(&b.counterparty_id))
            .then_with(|| a.doc_number.cmp(&b.doc_number))
    });

    let total_anomalies = state.anomalies.len();
    let omitted_anomalies = total_anomalies.saturating_sub(config.max_anomalies);
    state.anomalies.truncate(config.max_anomalies);

    let net_delta = internal_total.checked_sub(external_total)?;
    let counterparty_rollups = build_rollups(state.rollups)?;

    Ok(ReconciliationDigest {
        schema: "broxy.reconcile.v1".into(),
        internal_rows: internal.len(),
        external_rows: external.len(),
        matched_rows,
        internal_total_kopecks: internal_total.raw(),
        external_total_kopecks: external_total.raw(),
        net_delta_kopecks: net_delta.raw(),
        total_anomalies,
        omitted_anomalies,
        anomalies: state.anomalies,
        counterparty_rollups,
    })
}

fn detect_duplicates(
    by_key: &BTreeMap<DocKey, Vec<&LedgerEntry>>,
    side: LedgerSide,
    rollups: &mut BTreeMap<String, RollupAcc>,
    anomalies: &mut Vec<Anomaly>,
) -> Result<(), ContourError> {
    for ((cp_id, doc_key), bucket) in by_key {
        if bucket.len() <= 1 {
            continue;
        }
        let sum = sum_bucket(bucket)?;
        record_anomaly(rollups, cp_id);
        anomalies.push(Anomaly {
            counterparty_id: cp_id.clone(),
            doc_number: doc_key.clone(),
            account_code: first_account(bucket),
            impact_kopecks: sum.checked_abs()?,
            kind: AnomalyKind::DuplicateEntry {
                side,
                count: bucket.len(),
                total_kopecks: sum.raw(),
            },
        });
    }
    Ok(())
}

fn check_vat(
    entry: &LedgerEntry,
    side: LedgerSide,
    cp_id: &str,
    doc_key: &str,
    vat_tolerance: i64,
    acc: &mut RollupAcc,
    anomalies: &mut Vec<Anomaly>,
) -> Result<(), ContourError> {
    let expected = entry.vat_rate.expected_inclusive_vat(entry.amount_kopecks)?;
    let diff = entry.vat_kopecks.checked_sub(expected)?.checked_abs()?;
    if diff > vat_tolerance {
        acc.anomaly_count += 1;
        anomalies.push(Anomaly {
            counterparty_id: cp_id.to_owned(),
            doc_number: doc_key.to_owned(),
            account_code: entry.account_code.clone(),
            impact_kopecks: diff,
            kind: AnomalyKind::VatMismatch {
                side,
                expected_vat_kopecks: expected.raw(),
                actual_vat_kopecks: entry.vat_kopecks.raw(),
                vat_rate: entry.vat_rate,
            },
        });
    }
    Ok(())
}

fn compare_indexed(
    int_map: &BTreeMap<DocKey, Vec<&LedgerEntry>>,
    ext_map: &BTreeMap<DocKey, Vec<&LedgerEntry>>,
    rollups: &mut BTreeMap<String, RollupAcc>,
    anomalies: &mut Vec<Anomaly>,
) -> Result<usize, ContourError> {
    let mut matched = 0usize;

    for (key, int_bucket) in int_map {
        let int_sum = sum_bucket(int_bucket)?;
        let account = first_account(int_bucket);
        match ext_map.get(key) {
            None => {
                record_anomaly(rollups, &key.0);
                anomalies.push(Anomaly {
                    counterparty_id: key.0.clone(),
                    doc_number: key.1.clone(),
                    account_code: account,
                    impact_kopecks: int_sum.checked_abs()?,
                    kind: AnomalyKind::MissingInExternal {
                        internal_kopecks: int_sum.raw(),
                    },
                });
            }
            Some(ext_bucket) => {
                matched += compare_pair(key, int_bucket, ext_bucket, int_sum, rollups, anomalies)?;
            }
        }
    }

    for (key, ext_bucket) in ext_map {
        if !int_map.contains_key(key) {
            let ext_sum = sum_bucket(ext_bucket)?;
            record_anomaly(rollups, &key.0);
            anomalies.push(Anomaly {
                counterparty_id: key.0.clone(),
                doc_number: key.1.clone(),
                account_code: first_account(ext_bucket),
                impact_kopecks: ext_sum.checked_abs()?,
                kind: AnomalyKind::MissingInInternal {
                    external_kopecks: ext_sum.raw(),
                },
            });
        }
    }
    Ok(matched)
}

fn compare_pair(
    key: &DocKey,
    int_bucket: &[&LedgerEntry],
    ext_bucket: &[&LedgerEntry],
    int_sum: Kopecks,
    rollups: &mut BTreeMap<String, RollupAcc>,
    anomalies: &mut Vec<Anomaly>,
) -> Result<usize, ContourError> {
    let ext_sum = sum_bucket(ext_bucket)?;
    let delta = int_sum.checked_sub(ext_sum)?;
    let account = first_account(int_bucket);
    let matched = if delta.raw() == 0 {
        1
    } else {
        record_anomaly(rollups, &key.0);
        anomalies.push(Anomaly {
            counterparty_id: key.0.clone(),
            doc_number: key.1.clone(),
            account_code: account.clone(),
            impact_kopecks: delta.checked_abs()?,
            kind: AnomalyKind::AmountMismatch {
                internal_kopecks: int_sum.raw(),
                external_kopecks: ext_sum.raw(),
                delta_kopecks: delta.raw(),
            },
        });
        0
    };
    if let (Some(i_first), Some(e_first)) = (int_bucket.first(), ext_bucket.first()) {
        let skew = i_first
            .day_offset
            .checked_sub(e_first.day_offset)
            .ok_or(ContourError::ArithmeticOverflow("date skew"))?;
        if skew != 0 {
            record_anomaly(rollups, &key.0);
            anomalies.push(Anomaly {
                counterparty_id: key.0.clone(),
                doc_number: key.1.clone(),
                account_code: account,
                impact_kopecks: 0,
                kind: AnomalyKind::DateSkew {
                    internal_day: i_first.day_offset,
                    external_day: e_first.day_offset,
                    skew_days: skew,
                },
            });
        }
    }
    Ok(matched)
}

fn sum_bucket(bucket: &[&LedgerEntry]) -> Result<Kopecks, ContourError> {
    let mut sum = Kopecks::ZERO;
    for entry in bucket {
        sum = sum.checked_add(entry.amount_kopecks)?;
    }
    Ok(sum)
}

fn first_account(bucket: &[&LedgerEntry]) -> String {
    bucket
        .first()
        .map_or_else(String::new, |e| e.account_code.clone())
}

fn record_anomaly(rollups: &mut BTreeMap<String, RollupAcc>, cp_id: &str) {
    if let Some(acc) = rollups.get_mut(cp_id) {
        acc.anomaly_count += 1;
    }
}

fn build_rollups(
    rollups: BTreeMap<String, RollupAcc>,
) -> Result<Vec<CounterpartyRollup>, ContourError> {
    let mut out = Vec::new();
    for (cp_id, acc) in rollups {
        let net_delta = acc.internal_total.checked_sub(acc.external_total)?;
        if net_delta.raw() != 0 || acc.anomaly_count > 0 {
            out.push(CounterpartyRollup {
                counterparty_id: cp_id,
                internal_total_kopecks: acc.internal_total.raw(),
                external_total_kopecks: acc.external_total.raw(),
                net_delta_kopecks: net_delta.raw(),
                anomaly_count: acc.anomaly_count,
            });
        }
    }
    Ok(out)
}
