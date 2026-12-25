//! Monotonic restart-safe visual-only alias allocator (`[V<16hex>_<n>]`) and secret/block-safe builder.

use super::super::{
    live_gate::{GuardBlockReason, GuardedLineOutcome},
    ocr_orient::OrientedPageScan,
};
use crate::{
    Failure, Result,
    domain::{
        ocr_post::OcrLine,
        pdf_audit::{ApprovedSafeLine, MIN_SHORT_SPAN_ALNUM, alnum_char_count},
        visual_vault::{MaskRenderReport, RedactionRegion},
    },
};
use broxy_proxy::VisualAlias;
use broxy_ru_pii::scan_ru_pii;
use std::{fs::File, io::Read};

/// Monotonic visual-only placeholder generator (`[V<16hex>_<n>]`) seeded with a 64-bit OS CSPRNG
/// epoch per daemon start so tags never collide with text `@P1`/`@O1`/`@M1` aliases, never collide
/// across sequential attachments, and survive daemon restarts without overwriting earlier sessions.
#[derive(Clone, Debug)]
pub struct VisualAliasCounters {
    epoch_hex: String,
    visual_seq: u64,
    secret_seq: u64,
    blocked_seq: u64,
    barcode_seq: u64,
}

impl VisualAliasCounters {
    /// Creates counters with an explicit 8-byte (`16`-hex, 64-bit) epoch prefix (deterministic for unit tests).
    #[must_use]
    pub fn with_epoch(epoch: [u8; 8]) -> Self {
        let mut epoch_hex = String::with_capacity(16);
        for b in epoch {
            epoch_hex.push_str(&format!("{b:02x}"));
        }
        Self {
            epoch_hex,
            visual_seq: 0,
            secret_seq: 0,
            blocked_seq: 0,
            barcode_seq: 0,
        }
    }

    /// Reads 8 cryptographically random bytes (64-bit) from `/dev/urandom` to seed a restart-unique epoch.
    pub fn from_os_random() -> Result<Self> {
        let mut buf = [0_u8; 8];
        let mut f = File::open("/dev/urandom").map_err(|_| Failure::Vault)?;
        f.read_exact(&mut buf).map_err(|_| Failure::Vault)?;
        Ok(Self::with_epoch(buf))
    }

    #[must_use]
    pub fn epoch_hex(&self) -> &str {
        &self.epoch_hex
    }

    /// Allocates a unique visual alias (`[V<16hex>_<n>]`) and entity kind for a reversible PII line.
    pub fn next_visual_alias(&mut self, outcome: &GuardedLineOutcome) -> (String, &'static str) {
        let is_med = outcome
            .entity_tags
            .iter()
            .any(|t| t.contains("Пациент") || t.contains("СНИЛС") || t.contains("ОМС"));
        let is_org = outcome.entity_tags.iter().any(|t| {
            t.contains("ИНН-ЮЛ")
                || t.contains("КПП")
                || t.contains("БИК")
                || t.contains("Р/С")
                || t.contains("К/С")
                || t.contains("Счет")
                || t.contains("ООО")
                || t.contains("АО")
                || t.contains("Организ")
                || t.contains("ИП")
        });
        self.visual_seq = self.visual_seq.saturating_add(1);
        let kind = if is_med {
            "patient"
        } else if is_org {
            "org"
        } else {
            "person"
        };
        (format!("[V{}_{}]", self.epoch_hex, self.visual_seq), kind)
    }

    /// Allocates an irreversible opaque secret mask label (never emitted into reversible `aliases`).
    pub fn next_secret_mask(&mut self) -> String {
        self.secret_seq = self.secret_seq.saturating_add(1);
        format!("[SECRET_{}]", self.secret_seq)
    }

    /// Allocates an irreversible opaque Gate-2 fail-closed block label (never emitted into `aliases`).
    pub fn next_blocked_mask(&mut self) -> String {
        self.blocked_seq = self.blocked_seq.saturating_add(1);
        format!("[BLOCKED_{}]", self.blocked_seq)
    }

    pub fn next_barcode(&mut self) -> String {
        self.barcode_seq = self.barcode_seq.saturating_add(1);
        format!("[BARCODE_{}]", self.barcode_seq)
    }
}

/// Converts guarded OCR lines into opaque mask regions, leak-check needles, and reversible
/// `[V<16hex>_<n>]` aliases. Both irreversible secret lines (`sec_*`/`pem_*`/`jwt_*`) AND
/// Gate-2 fail-closed blocked lines (`blocked_fail_closed`) are masked opaquely and NEVER
/// emitted into reversible `aliases`.
pub fn build_line_regions_and_aliases(
    ocr_lines: &[OcrLine],
    per_line: &[GuardedLineOutcome],
    ocr_count: usize,
    aliases: &mut Vec<VisualAlias>,
    counters: &mut VisualAliasCounters,
) -> (Vec<RedactionRegion>, Vec<String>) {
    let mut regions = Vec::new();
    let mut needles = Vec::new();
    for (line, outcome) in ocr_lines.iter().zip(per_line.iter().take(ocr_count)) {
        if !outcome.redacted {
            continue;
        }
        collect_sensitive_needles(&line.text, outcome, &mut needles);
        push_line_region(line, outcome, aliases, counters, &mut regions);
    }
    (regions, needles)
}

/// Full redaction & post-packaging verification plan for one oriented page scan.
pub struct ScanRedactionPlan {
    pub regions: Vec<RedactionRegion>,
    /// Strict PII/secret/entity needles that must never appear anywhere on the emitted page.
    pub sensitive_needles: Vec<String>,
    /// Full-line needles from `blocked_fail_closed`-only lines (zero Gate-1 PII/secret hits).
    pub blocked_context_needles: Vec<String>,
    /// Pass-1 OCR lines explicitly cleared as `Safe` by live Gate 1 + Gate 2.
    pub approved_safe_lines: Vec<ApprovedSafeLine>,
}

/// Shared production + evaluation builder separating strict PII/secret needles from
/// `blocked_fail_closed`-only line needles and recording Pass-1 Gate-approved safe lines.
pub fn build_scan_redaction_plan(
    scan: &OrientedPageScan,
    per_line: &[GuardedLineOutcome],
    ocr_count: usize,
    aliases: &mut Vec<VisualAlias>,
    counters: &mut VisualAliasCounters,
) -> ScanRedactionPlan {
    let mut regions = Vec::new();
    let mut sensitive_needles = Vec::new();
    let mut blocked_context_needles = Vec::new();
    let mut approved_safe_lines = Vec::new();
    for (line, outcome) in scan
        .ocr_doc
        .lines
        .iter()
        .zip(per_line.iter().take(ocr_count))
    {
        if !outcome.redacted {
            approved_safe_lines.push(ApprovedSafeLine {
                bbox: line.bbox,
                text: line.text.clone(),
            });
            continue;
        }
        collect_classified_needles(
            &line.text,
            outcome,
            &mut sensitive_needles,
            &mut blocked_context_needles,
        );
        push_line_region(line, outcome, aliases, counters, &mut regions);
    }
    blocked_context_needles.retain(|bn| {
        let lower = bn.to_lowercase();
        !sensitive_needles.iter().any(|s| s.to_lowercase() == lower)
    });
    append_non_text_regions(scan, &mut regions, counters);
    ScanRedactionPlan {
        regions,
        sensitive_needles,
        blocked_context_needles,
        approved_safe_lines,
    }
}

fn push_line_region(
    line: &OcrLine,
    outcome: &GuardedLineOutcome,
    aliases: &mut Vec<VisualAlias>,
    counters: &mut VisualAliasCounters,
    regions: &mut Vec<RedactionRegion>,
) {
    if outcome.contains_secret {
        regions.push(RedactionRegion {
            bbox: line.bbox,
            placeholder: counters.next_secret_mask(),
            original_text: String::new(),
        });
        return;
    }
    if outcome.blocked_fail_closed {
        regions.push(RedactionRegion {
            bbox: line.bbox,
            placeholder: counters.next_blocked_mask(),
            original_text: String::new(),
        });
        return;
    }
    let (placeholder, kind) = counters.next_visual_alias(outcome);
    aliases.push(VisualAlias {
        placeholder: placeholder.clone(),
        original: line.text.clone(),
        kind: Some(kind.to_owned()),
    });
    regions.push(RedactionRegion {
        bbox: line.bbox,
        placeholder,
        original_text: line.text.clone(),
    });
}

/// Shared production + evaluation builder: constructs ALL mask regions (guarded OCR lines +
/// barcodes + faces + neural stamps/signatures + residual graphics), leak-check needles, and
/// reversible `[V<16hex>_<n>]` aliases for one oriented page scan.
pub fn build_scan_regions_and_aliases(
    scan: &OrientedPageScan,
    per_line: &[GuardedLineOutcome],
    ocr_count: usize,
    aliases: &mut Vec<VisualAlias>,
    counters: &mut VisualAliasCounters,
) -> (Vec<RedactionRegion>, Vec<String>) {
    let (mut regions, needles) = build_line_regions_and_aliases(
        &scan.ocr_doc.lines,
        per_line,
        ocr_count,
        aliases,
        counters,
    );
    append_non_text_regions(scan, &mut regions, counters);
    (regions, needles)
}

/// Drops reversible aliases whose rendered opaque mask boxes were too narrow for a legible
/// placeholder label so production and evaluation alias counts stay 1:1 aligned.
pub fn prune_unrecoverable_aliases(
    aliases: &mut Vec<VisualAlias>,
    mask_report: &MaskRenderReport,
) {
    if !mask_report.all_legible() {
        aliases.retain(|a| {
            !mask_report
                .unrecoverable_placeholders
                .iter()
                .any(|u| u == &a.placeholder)
        });
    }
}

fn append_non_text_regions(
    scan: &OrientedPageScan,
    regions: &mut Vec<RedactionRegion>,
    counters: &mut VisualAliasCounters,
) {
    for bc in &scan.barcodes {
        regions.push(RedactionRegion {
            bbox: bc.bbox,
            placeholder: counters.next_barcode(),
            original_text: bc.decoded_text.clone(),
        });
    }
    for (idx, v) in scan
        .faces
        .iter()
        .chain(&scan.stamps_sigs_nn)
        .chain(&scan.residual_graphics)
        .enumerate()
    {
        regions.push(RedactionRegion {
            bbox: v.bbox,
            placeholder: format!("[{:?}_{}]", v.kind, idx + 1),
            original_text: String::new(),
        });
    }
}

fn push_unique_needle(out: &mut Vec<String>, candidate: &str) {
    let trimmed = candidate.trim();
    if alnum_char_count(trimmed) >= MIN_SHORT_SPAN_ALNUM {
        let lower = trimmed.to_lowercase();
        if !out.iter().any(|existing| existing.to_lowercase() == lower) {
            out.push(trimmed.to_owned());
        }
    }
}

fn collect_sensitive_needles(line: &str, outcome: &GuardedLineOutcome, out: &mut Vec<String>) {
    for span in &outcome.redacted_spans {
        push_unique_needle(out, span);
    }
    for span in scan_ru_pii(line) {
        if let Some(slice) = line.get(span.start..span.end) {
            push_unique_needle(out, slice);
        }
    }
    if outcome.blocked_fail_closed || outcome.redacted_spans.is_empty() {
        push_unique_needle(out, line);
    }
}

fn collect_classified_needles(
    line: &str,
    outcome: &GuardedLineOutcome,
    sensitive: &mut Vec<String>,
    blocked_context: &mut Vec<String>,
) {
    let g1_spans = scan_ru_pii(line);
    for span in &g1_spans {
        if let Some(slice) = line.get(span.start..span.end) {
            push_unique_needle(sensitive, slice);
        }
    }
    if outcome.blocked_fail_closed {
        if outcome.contains_secret
            || outcome.block_reason == GuardBlockReason::ResidualPii
            || !outcome.entity_tags.is_empty()
            || !g1_spans.is_empty()
        {
            for span in &outcome.redacted_spans {
                push_unique_needle(sensitive, span);
            }
            push_unique_needle(sensitive, line);
        } else {
            push_unique_needle(blocked_context, line);
        }
        return;
    }
    for span in &outcome.redacted_spans {
        push_unique_needle(sensitive, span);
    }
    if outcome.redacted_spans.is_empty() {
        push_unique_needle(sensitive, line);
    }
}
