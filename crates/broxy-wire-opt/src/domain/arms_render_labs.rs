//! МИС / FHIR / СЭМД clinical lab renderers for Arms A, B, C1, C2, and D.

use broxy_vault::RefKind;

use super::arms_render::{TurnPayload, assign_synth, format_legend_delta, synth_handle};
use super::cache_alias::{AliasKind, AppendOnlyAliaser};
use super::error::WireOptError;
use super::workloads::LabSample;

/// Renders raw JSON FHIR observations for Arm A.
#[must_use]
pub fn render_labs_raw(samples: &[LabSample], batch: u8) -> String {
    let mut out = String::from("[");
    let mut first = true;
    for s in samples.iter().filter(|x| x.batch == batch) {
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(&format!(
            "\n  {{\"resourceType\":\"Observation\",\"subject\":\"{}\",\"oms\":\"{}\",\"encounter\":\"{}\",\"effectiveDateTime\":\"{}\",\"code\":\"{}\",\"value\":{},\"unit\":\"{}\",\"ref\":\"{}-{}\",\"flag\":\"{}\",\"note\":\"{}\"}}",
            s.patient_uuid,
            s.oms_number,
            s.encounter_uuid,
            s.semd_iso,
            s.marker,
            format_tenths(s.value_tenths),
            s.unit,
            format_tenths(s.ref_low_tenths),
            format_tenths(s.ref_high_tenths),
            s.flag,
            s.note
        ));
    }
    out.push_str("\n]");
    out
}

/// Renders Broxy `{{ref:...}}` FHIR observations for Arm B.
#[must_use]
pub fn render_labs_broxy(samples: &[LabSample], batch: u8) -> String {
    let mut out = String::from("[");
    let mut first = true;
    for s in samples.iter().filter(|x| x.batch == batch) {
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(&format!(
            "\n  {{\"resourceType\":\"Observation\",\"subject\":\"{}\",\"oms\":\"{}\",\"encounter\":\"{}\",\"effectiveDateTime\":\"{}\",\"code\":\"{}\",\"value\":{},\"unit\":\"{}\",\"ref\":\"{}-{}\",\"flag\":\"{}\",\"note\":\"{}\"}}",
            synth_handle(RefKind::Uuid, &s.patient_uuid),
            synth_handle(RefKind::Env, &s.oms_number),
            synth_handle(RefKind::Uuid, &s.encounter_uuid),
            s.semd_iso,
            s.marker,
            format_tenths(s.value_tenths),
            s.unit,
            format_tenths(s.ref_low_tenths),
            format_tenths(s.ref_high_tenths),
            s.flag,
            s.note
        ));
    }
    out.push_str("\n]");
    out
}

/// Renders compact TSV (Arm C1) or schema-factored columnar `BXT1` (Arm C2) lab rows.
pub fn render_labs_aliased(
    aliaser: &mut AppendOnlyAliaser,
    samples: &[LabSample],
    batch: u8,
    turn: u32,
    columnar: bool,
) -> Result<TurnPayload, WireOptError> {
    let prev_len = aliaser.ledger().len();
    let mut out = if columnar {
        String::from("BXT1 mis_labs [pt|day|marker|val|unit|flag]\n")
    } else {
        String::from("pt\tday\tmarker\tval\tunit\tflag\n")
    };
    for s in samples.iter().filter(|x| x.batch == batch) {
        let pt = assign_synth(aliaser, AliasKind::Patient, RefKind::Env, &s.patient_tag, turn)?;
        let val = format_tenths(s.value_tenths);
        if columnar {
            out.push_str(&format!(
                "{pt}|T+{}d|{}|{val}|{}|{}\n",
                s.day_offset, s.marker, s.unit, s.flag
            ));
        } else {
            out.push_str(&format!(
                "{pt}\tT+{}d\t{}\t{val}\t{}\t{}\n",
                s.day_offset, s.marker, s.unit, s.flag
            ));
        }
    }
    Ok(TurnPayload {
        data_block: out,
        legend_delta: format_legend_delta(aliaser, prev_len),
    })
}

/// Renders local deterministic coprocessor clinical deltas (Arm D) using `T+Nd` timeline.
pub fn render_labs_coproc(
    aliaser: &mut AppendOnlyAliaser,
    samples: &[LabSample],
    batch: u8,
    turn: u32,
) -> Result<TurnPayload, WireOptError> {
    let prev_len = aliaser.ledger().len();
    let mut out = format!("COPROC mis_batch{batch} (T+Nd vs first observed baseline):\n");
    for s in samples.iter().filter(|x| x.batch == batch) {
        let pt = assign_synth(aliaser, AliasKind::Patient, RefKind::Env, &s.patient_tag, turn)?;
        let val = format_tenths(s.value_tenths);
        let baseline = samples
            .iter()
            .find(|b| b.patient_tag == s.patient_tag && b.marker == s.marker)
            .map_or(s.value_tenths, |b| b.value_tenths);
        let delta = s.value_tenths - baseline;
        let pct = if baseline > 0 {
            (delta * 100) / baseline
        } else {
            0
        };
        out.push_str(&format!(
            "{pt}\tT+{}d\t{}\t{val}\t{}({pct:+}%)\t{}\n",
            s.day_offset,
            s.marker,
            format_tenths(delta),
            s.flag
        ));
    }
    Ok(TurnPayload {
        data_block: out,
        legend_delta: format_legend_delta(aliaser, prev_len),
    })
}

fn format_tenths(v: i64) -> String {
    let sign = if v < 0 { "-" } else { "" };
    let abs = v.abs();
    format!("{sign}{}.{}", abs / 10, abs % 10)
}
