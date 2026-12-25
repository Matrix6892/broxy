//! Hash & UUID integrity renderers for Arms A, B, C1, C2, and D.

use broxy_vault::RefKind;

use super::alias_types::AliasKind;
use super::arms_render::{assign_synth, synth_handle};
use super::cache_alias::AppendOnlyAliaser;
use super::error::WireOptError;
use super::workloads_hash::{HashPair, first_diff_pos};

/// Renders raw JSON SHA-256 and UUID pairs (Arm A).
#[must_use]
pub fn render_hash_raw(pairs: &[HashPair]) -> String {
    let mut out = String::from("[");
    for (idx, p) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "\n  {{\"artifact\":\"{}\",\"prod_sha256\":\"{}\",\"stage_sha256\":\"{}\",\"backup_sha256\":\"{}\",\"hotfix_sha256\":\"{}\",\"prod_ref_key\":\"{}\",\"stage_ref_key\":\"{}\",\"retry_ref_key\":\"{}\"}}",
            p.artifact, p.prod_sha256, p.stage_sha256, p.backup_sha256, p.hotfix_sha256,
            p.prod_ref_key, p.stage_ref_key, p.retry_ref_key
        ));
    }
    out.push_str("\n]");
    out
}

/// Renders Broxy `{{ref:...}}` JSON SHA-256 and UUID pairs (Arm B).
#[must_use]
pub fn render_hash_broxy(pairs: &[HashPair]) -> String {
    let mut out = String::from("[");
    for (idx, p) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "\n  {{\"artifact\":\"{}\",\"prod_sha256\":\"{}\",\"stage_sha256\":\"{}\",\"backup_sha256\":\"{}\",\"hotfix_sha256\":\"{}\",\"prod_ref_key\":\"{}\",\"stage_ref_key\":\"{}\",\"retry_ref_key\":\"{}\"}}",
            p.artifact,
            synth_handle(RefKind::Sha256, &p.prod_sha256),
            synth_handle(RefKind::Sha256, &p.stage_sha256),
            synth_handle(RefKind::Sha256, &p.backup_sha256),
            synth_handle(RefKind::Sha256, &p.hotfix_sha256),
            synth_handle(RefKind::Uuid, &p.prod_ref_key),
            synth_handle(RefKind::Uuid, &p.stage_ref_key),
            synth_handle(RefKind::Uuid, &p.retry_ref_key),
        ));
    }
    out.push_str("\n]");
    out
}

/// Renders Markdown (Arm C1) or `BXT1` columnar (Arm C2) hash audit table.
pub fn render_hash_aliased(
    aliaser: &mut AppendOnlyAliaser,
    pairs: &[HashPair],
    turn: u32,
    columnar: bool,
) -> Result<String, WireOptError> {
    let mut out = if columnar {
        String::from("BXT1 hash_audit [art|prod|stage|bk|hf|rk_p|rk_s|rk_r]\n")
    } else {
        String::from("| artifact | prod | stage | backup | hotfix | prod_rk | stage_rk | retry_rk |\n|---|---|---|---|---|---|---|---|\n")
    };
    for p in pairs {
        let p_h = assign_synth(aliaser, AliasKind::Hash, RefKind::Sha256, &p.prod_sha256, turn)?;
        let s_h = assign_synth(aliaser, AliasKind::Hash, RefKind::Sha256, &p.stage_sha256, turn)?;
        let b_h = assign_synth(aliaser, AliasKind::Hash, RefKind::Sha256, &p.backup_sha256, turn)?;
        let f_h = assign_synth(aliaser, AliasKind::Hash, RefKind::Sha256, &p.hotfix_sha256, turn)?;
        let kp = assign_synth(aliaser, AliasKind::Hash, RefKind::Uuid, &p.prod_ref_key, turn)?;
        let ks = assign_synth(aliaser, AliasKind::Hash, RefKind::Uuid, &p.stage_ref_key, turn)?;
        let kr = assign_synth(aliaser, AliasKind::Hash, RefKind::Uuid, &p.retry_ref_key, turn)?;
        if columnar {
            out.push_str(&format!("{}|{p_h}|{s_h}|{b_h}|{f_h}|{kp}|{ks}|{kr}\n", p.artifact));
        } else {
            out.push_str(&format!("| {} | {p_h} | {s_h} | {b_h} | {f_h} | {kp} | {ks} | {kr} |\n", p.artifact));
        }
    }
    Ok(out)
}

/// Renders deterministic `broxy_eq` coprocessor digest for Arm D.
pub fn render_hash_coproc(
    aliaser: &mut AppendOnlyAliaser,
    pairs: &[HashPair],
    turn: u32,
) -> Result<String, WireOptError> {
    let mut out = String::from(
        "COPROC broxy_eq:\nartifact\tp=s\tp=bk\thf=s\thf=p\trk_p=rk_s\trk_p=rk_r\tfirst_diff\n",
    );
    for p in pairs {
        let _ = assign_synth(aliaser, AliasKind::Hash, RefKind::Sha256, &p.prod_sha256, turn)?;
        let ps = p.prod_sha256 == p.stage_sha256;
        let pb = p.prod_sha256 == p.backup_sha256;
        let hs = p.hotfix_sha256 == p.stage_sha256;
        let hp = p.hotfix_sha256 == p.prod_sha256;
        let ks = p.prod_ref_key == p.stage_ref_key;
        let kr = p.prod_ref_key == p.retry_ref_key;
        let diff = if !ps {
            diff_label("p/s", &p.prod_sha256, &p.stage_sha256)
        } else if !pb {
            diff_label("p/bk", &p.prod_sha256, &p.backup_sha256)
        } else if !hp {
            diff_label("p/hf", &p.prod_sha256, &p.hotfix_sha256)
        } else {
            "none".to_string()
        };
        out.push_str(&format!("{}\t{ps}\t{pb}\t{hs}\t{hp}\t{ks}\t{kr}\t{diff}\n", p.artifact));
    }
    Ok(out)
}

fn diff_label(tag: &str, a: &str, b: &str) -> String {
    match first_diff_pos(a, b) {
        Some((pos, ca, cb)) => format!("{tag}@{pos}:{ca}!={cb}"),
        None => "none".to_string(),
    }
}
