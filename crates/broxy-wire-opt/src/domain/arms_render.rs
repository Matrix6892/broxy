//! Deterministic payload renderers for Arms A, B, C1, C2, and D across all 3 workloads.

use broxy_vault::{RefHandle, RefKind};

use super::arms_render_hash::{
    render_hash_aliased, render_hash_broxy, render_hash_coproc, render_hash_raw,
};
use super::arms_render_labs::{
    render_labs_aliased, render_labs_broxy, render_labs_coproc, render_labs_raw,
};
use super::cache_alias::{AliasKind, AppendOnlyAliaser, CanonicalRef};
use super::workloads::{EntityRole, InvoiceRow, WorkloadBundle, WorkloadId};

/// Encoded turn payload before assembling cumulative multi-turn API history.
pub struct TurnPayload {
    pub data_block: String,
    pub legend_delta: String,
}

/// Renders one turn's data payload for Arm A (raw realistic verbose JSON/OData/FHIR).
#[must_use]
pub fn render_raw_turn(bundle: &WorkloadBundle, workload: WorkloadId, turn: u32) -> TurnPayload {
    let data_block = match (workload, turn) {
        (WorkloadId::HashUuid, 1) => render_hash_raw(&bundle.hash_pairs),
        (WorkloadId::Odata1c, 1) => render_invoices_raw(&bundle.invoices_initial),
        (WorkloadId::Odata1c, 4) => render_invoices_raw(&bundle.invoices_followup),
        (WorkloadId::MisClinical, 1) => render_labs_raw(&bundle.lab_samples, 1),
        (WorkloadId::MisClinical, 3) => render_labs_raw(&bundle.lab_samples, 2),
        (WorkloadId::MisClinical, 5) => render_labs_raw(&bundle.lab_samples, 3),
        _ => String::new(),
    };
    TurnPayload {
        data_block,
        legend_delta: String::new(),
    }
}

/// Renders one turn's data payload for Arm B (current Broxy `{{ref:...}}` handles, verbose JSON).
#[must_use]
pub fn render_broxy_ref_turn(bundle: &WorkloadBundle, workload: WorkloadId, turn: u32) -> TurnPayload {
    let data_block = match (workload, turn) {
        (WorkloadId::HashUuid, 1) => render_hash_broxy(&bundle.hash_pairs),
        (WorkloadId::Odata1c, 1) => render_invoices_broxy(&bundle.invoices_initial),
        (WorkloadId::Odata1c, 4) => render_invoices_broxy(&bundle.invoices_followup),
        (WorkloadId::MisClinical, 1) => render_labs_broxy(&bundle.lab_samples, 1),
        (WorkloadId::MisClinical, 3) => render_labs_broxy(&bundle.lab_samples, 2),
        (WorkloadId::MisClinical, 5) => render_labs_broxy(&bundle.lab_samples, 3),
        _ => String::new(),
    };
    TurnPayload {
        data_block,
        legend_delta: String::new(),
    }
}

/// Renders one turn for Arm C1 (append-only micro-tokens + Markdown/TSV) or C2 (columnar BXT1).
pub fn render_aliased_turn(
    aliaser: &mut AppendOnlyAliaser,
    bundle: &WorkloadBundle,
    workload: WorkloadId,
    turn: u32,
    columnar: bool,
) -> Result<TurnPayload, super::error::WireOptError> {
    let prev_len = aliaser.ledger().len();
    let data_block = match (workload, turn) {
        (WorkloadId::HashUuid, 1) => render_hash_aliased(aliaser, &bundle.hash_pairs, turn, columnar)?,
        (WorkloadId::Odata1c, 1) => render_invoices_aliased(aliaser, &bundle.invoices_initial, turn, columnar)?,
        (WorkloadId::Odata1c, 4) => render_invoices_aliased(aliaser, &bundle.invoices_followup, turn, columnar)?,
        (WorkloadId::MisClinical, 1) => {
            return render_labs_aliased(aliaser, &bundle.lab_samples, 1, turn, columnar);
        }
        (WorkloadId::MisClinical, 3) => {
            return render_labs_aliased(aliaser, &bundle.lab_samples, 2, turn, columnar);
        }
        (WorkloadId::MisClinical, 5) => {
            return render_labs_aliased(aliaser, &bundle.lab_samples, 3, turn, columnar);
        }
        _ => String::new(),
    };
    Ok(TurnPayload {
        data_block,
        legend_delta: format_legend_delta(aliaser, prev_len),
    })
}

/// Renders one turn for Arm D (local deterministic coprocessor digest + append-only micro-tokens).
pub fn render_coproc_turn(
    aliaser: &mut AppendOnlyAliaser,
    bundle: &WorkloadBundle,
    workload: WorkloadId,
    turn: u32,
) -> Result<TurnPayload, super::error::WireOptError> {
    let prev_len = aliaser.ledger().len();
    let data_block = match (workload, turn) {
        (WorkloadId::HashUuid, 1) => render_hash_coproc(aliaser, &bundle.hash_pairs, turn)?,
        (WorkloadId::Odata1c, 1) => render_invoices_coproc(aliaser, &bundle.invoices_initial, turn, "batch1")?,
        (WorkloadId::Odata1c, 4) => render_invoices_coproc(aliaser, &bundle.invoices_followup, turn, "batch2")?,
        (WorkloadId::MisClinical, 1) => {
            return render_labs_coproc(aliaser, &bundle.lab_samples, 1, turn);
        }
        (WorkloadId::MisClinical, 3) => {
            return render_labs_coproc(aliaser, &bundle.lab_samples, 2, turn);
        }
        (WorkloadId::MisClinical, 5) => {
            return render_labs_coproc(aliaser, &bundle.lab_samples, 3, turn);
        }
        _ => String::new(),
    };
    Ok(TurnPayload {
        data_block,
        legend_delta: format_legend_delta(aliaser, prev_len),
    })
}

/// Helper mapping any value string into a deterministic synthetic 12-hex canonical handle.
pub fn synth_handle(kind: RefKind, seed: &str) -> String {
    let mut acc: u64 = 0xcbf2_9ce4_8422_2325;
    for b in seed.bytes() {
        acc ^= u64::from(b);
        acc = acc.wrapping_mul(0x0100_0000_01b3);
    }
    let hex = format!("{:012x}", acc & 0x0000_ffff_ffff_ffff);
    format!("{{{{ref:{}_{hex}}}}}", kind.tag())
}

pub(super) fn assign_synth(
    aliaser: &mut AppendOnlyAliaser,
    alias_kind: AliasKind,
    ref_kind: RefKind,
    seed: &str,
    turn: u32,
) -> Result<String, super::error::WireOptError> {
    let raw = synth_handle(ref_kind, seed);
    let parsed = RefHandle::parse(&raw)?;
    let canon = CanonicalRef::from_handle(&parsed)?;
    let (tok, _) = aliaser.assign(alias_kind, &canon, turn)?;
    Ok(tok.as_str().to_string())
}

pub(super) fn format_legend_delta(aliaser: &AppendOnlyAliaser, prev_len: usize) -> String {
    let delta = aliaser.ledger_since(prev_len);
    if delta.is_empty() {
        return String::new();
    }
    let mut out = String::from("NEW_ALIASES:");
    for binding in delta {
        out.push(' ');
        out.push_str(binding.token.as_str());
        out.push('=');
        out.push_str(&binding.target.lookup_key());
    }
    out
}

fn role_to_alias_kind(role: EntityRole) -> AliasKind {
    match role {
        EntityRole::Company => AliasKind::Company,
        EntityRole::Proprietor => AliasKind::Proprietor,
        EntityRole::Person => AliasKind::Person,
    }
}

fn render_invoices_raw(rows: &[InvoiceRow]) -> String {
    let mut out = String::from("[");
    for (idx, r) in rows.iter().enumerate() {
        if idx > 0 { out.push(','); }
        out.push_str(&format!(
            "\n  {{\"Number\":\"{}\",\"Date\":\"{}\",\"Ref_Key\":\"{}\",\"Контрагент\":\"{}\",\"ИНН\":\"{}\",\"КПП\":\"{}\",\"РасчетныйСчет\":\"{}\",\"СуммаПоСчетуКоп\":{},\"СуммаПоБанкуКоп\":{},\"НДС\":\"{}\",\"Статус\":\"{}\",\"Комментарий\":\"{}\"}}",
            r.number, r.date_iso, r.ref_key, r.counterparty_name, r.inn, r.kpp,
            r.bank_account, r.sum_invoice_kop, r.sum_bank_kop, r.vat_label, r.status, r.comment
        ));
    }
    out.push_str("\n]");
    out
}

fn render_invoices_broxy(rows: &[InvoiceRow]) -> String {
    let mut out = String::from("[");
    for (idx, r) in rows.iter().enumerate() {
        if idx > 0 { out.push(','); }
        out.push_str(&format!(
            "\n  {{\"Number\":\"{}\",\"Date\":\"{}\",\"Ref_Key\":\"{}\",\"Контрагент\":\"{}\",\"ИНН\":\"{}\",\"КПП\":\"{}\",\"РасчетныйСчет\":\"{}\",\"СуммаПоСчетуКоп\":{},\"СуммаПоБанкуКоп\":{},\"НДС\":\"{}\",\"Статус\":\"{}\",\"Комментарий\":\"{}\"}}",
            r.number, r.date_iso,
            synth_handle(RefKind::Uuid, &r.ref_key),
            synth_handle(RefKind::Env, &r.entity_tag),
            synth_handle(RefKind::Env, &r.inn),
            if r.kpp.is_empty() { String::new() } else { synth_handle(RefKind::Env, &r.kpp) },
            synth_handle(RefKind::Env, &r.account_tag),
            r.sum_invoice_kop, r.sum_bank_kop, r.vat_label, r.status, r.comment
        ));
    }
    out.push_str("\n]");
    out
}

fn render_invoices_aliased(
    aliaser: &mut AppendOnlyAliaser,
    rows: &[InvoiceRow],
    turn: u32,
    columnar: bool,
) -> Result<String, super::error::WireOptError> {
    let mut out = if columnar {
        String::from("BXT1 odata_1c [num|dt|rk|cp|acct|inv_kop|bank_kop|vat|st|note]\n")
    } else {
        String::from("num\tdt\trk\tcp\tacct\tinv_kop\tbank_kop\tvat\tst\tnote\n")
    };
    for r in rows {
        let rk = assign_synth(aliaser, AliasKind::Hash, RefKind::Uuid, &r.ref_key, turn)?;
        let cp = assign_synth(aliaser, role_to_alias_kind(r.entity_kind), RefKind::Env, &r.entity_tag, turn)?;
        let acct = assign_synth(aliaser, AliasKind::BankAccount, RefKind::Env, &r.account_tag, turn)?;
        let safe_note = aliaser.encode_text(&r.comment, |_| AliasKind::Hash, turn)?;
        let dt = r.date_iso.get(..10).unwrap_or(&r.date_iso);
        if columnar {
            out.push_str(&format!("{}|{dt}|{rk}|{cp}|{acct}|{}|{}|{}|{}|{safe_note}\n",
                r.number, r.sum_invoice_kop, r.sum_bank_kop, r.vat_label, r.status));
        } else {
            out.push_str(&format!("{}\t{dt}\t{rk}\t{cp}\t{acct}\t{}\t{}\t{}\t{}\t{safe_note}\n",
                r.number, r.sum_invoice_kop, r.sum_bank_kop, r.vat_label, r.status));
        }
    }
    Ok(out)
}

fn render_invoices_coproc(
    aliaser: &mut AppendOnlyAliaser,
    rows: &[InvoiceRow],
    turn: u32,
    label: &str,
) -> Result<String, super::error::WireOptError> {
    let total_delta: i64 = rows.iter().map(|r| r.sum_bank_kop - r.sum_invoice_kop).sum();
    let mismatch_count = rows.iter().filter(|r| r.sum_bank_kop != r.sum_invoice_kop).count();
    let mut acct_owners: std::collections::BTreeMap<&str, Vec<String>> = std::collections::BTreeMap::new();
    let mut anomalies = String::new();
    for r in rows {
        let cp = assign_synth(aliaser, role_to_alias_kind(r.entity_kind), RefKind::Env, &r.entity_tag, turn)?;
        let acct = assign_synth(aliaser, AliasKind::BankAccount, RefKind::Env, &r.account_tag, turn)?;
        let owners = acct_owners.entry(r.account_tag.as_str()).or_default();
        if !owners.contains(&cp) {
            owners.push(cp.clone());
        }
        let delta = r.sum_bank_kop - r.sum_invoice_kop;
        if delta != 0 || r.status == "ПроверкаРекв" {
            let safe_note = aliaser.encode_text(&r.comment, |_| AliasKind::Hash, turn)?;
            anomalies.push_str(&format!("{}\t{cp}\t{acct}\tdelta={delta}\t{}\t{safe_note}\n", r.number, r.status));
        }
        let _ = acct;
    }
    let mut out = format!("COPROC 1c_{label}: rows={} mismatches={mismatch_count} sum_delta_kop={total_delta}\n", rows.len());
    for (acct_tag, owners) in acct_owners {
        if owners.len() > 1 {
            let acct_tok = assign_synth(aliaser, AliasKind::BankAccount, RefKind::Env, acct_tag, turn)?;
            out.push_str(&format!("DUP_ACCT {acct_tok} shared_by={}\n", owners.join(",")));
        }
    }
    out.push_str(&anomalies);
    Ok(out)
}
