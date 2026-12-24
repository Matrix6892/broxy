//! Pure Sans-I/O PDF structural inspection & post-CDR zero-leak audit logic.

use super::ocr_post::OcrVerdict;
use encoding_rs::WINDOWS_1251;
use std::collections::BTreeSet;

/// Typed PDF structural threat flag (P3: enum set instead of excessive booleans).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PdfThreat {
    Info,
    Metadata,
    Annots,
    AcroForm,
    EmbeddedFiles,
    JavaScript,
    HiddenTextTr3,
    FormXObject,
    FontResource,
    DepthLimitExceeded,
    CycleDetected,
    StreamDecodeError,
    PageCountMismatch,
}

/// Structural threats detected in an incoming PDF before or after CDR.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PdfThreatReport {
    pub threats: BTreeSet<PdfThreat>,
    pub page_count: usize,
    pub startxref_count: usize,
    pub eof_count: usize,
    pub text_operator_count: usize,
}

impl PdfThreatReport {
    pub fn mark(&mut self, threat: PdfThreat) {
        self.threats.insert(threat);
    }

    #[must_use]
    pub fn has(&self, threat: PdfThreat) -> bool {
        self.threats.contains(&threat)
    }
}

/// Post-CDR automated audit report proving the rebuilt image-only PDF is clean.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdfPostAudit {
    pub structure: PdfThreatReport,
    pub canary_hits: usize,
    pub passed: bool,
}

/// Counts exact occurrences of a byte needle in a byte haystack.
#[must_use]
pub fn count_subslice(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    let mut count = 0_usize;
    let mut pos = 0_usize;
    while let Some(rel) = find_subslice(haystack.get(pos..).unwrap_or(&[]), needle) {
        count = count.saturating_add(1);
        pos = pos.saturating_add(rel + needle.len());
    }
    count
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Checks if any canary string (UTF-8, lowercase UTF-8, or Windows-1251) appears in raw or decompressed buffers.
#[must_use]
pub fn count_canary_leaks(
    raw_pdf: &[u8],
    decompressed_streams: &[Vec<u8>],
    canaries: &[&str],
) -> usize {
    let mut hits = 0_usize;
    for canary in canaries {
        if canary.is_empty() {
            continue;
        }
        let utf8 = canary.as_bytes();
        let lower = canary.to_lowercase();
        let (cp1251, _, _) = WINDOWS_1251.encode(canary);
        let variants: [&[u8]; 3] = [utf8, lower.as_bytes(), cp1251.as_ref()];
        let mut leaked = false;
        for needle in variants {
            if needle.is_empty() {
                continue;
            }
            if count_subslice(raw_pdf, needle) > 0
                || decompressed_streams
                    .iter()
                    .any(|s| count_subslice(s, needle) > 0)
            {
                leaked = true;
                break;
            }
        }
        if leaked {
            hits = hits.saturating_add(1);
        }
    }
    hits
}

/// Evaluates whether a rebuilt CDR image-only PDF meets every hard zero-leak invariant.
#[must_use]
pub fn evaluate_cdr_audit(
    structure: PdfThreatReport,
    raw_pdf: &[u8],
    decompressed_streams: &[Vec<u8>],
    canaries: &[&str],
) -> PdfPostAudit {
    let canary_hits = count_canary_leaks(raw_pdf, decompressed_streams, canaries);
    let passed = canary_hits == 0
        && structure.page_count >= 1
        && structure.threats.is_empty()
        && structure.text_operator_count == 0
        && structure.startxref_count == 1
        && structure.eof_count == 1;
    PdfPostAudit {
        structure,
        canary_hits,
        passed,
    }
}

/// Evaluates a multi-page CDR image-only PDF against exact expected page count + zero-leak invariants.
#[must_use]
pub fn evaluate_cdr_audit_multipage(
    mut structure: PdfThreatReport,
    expected_pages: usize,
    raw_pdf: &[u8],
    decompressed_streams: &[Vec<u8>],
    canaries: &[&str],
) -> PdfPostAudit {
    if expected_pages == 0 || structure.page_count != expected_pages {
        structure.mark(PdfThreat::PageCountMismatch);
    }
    evaluate_cdr_audit(structure, raw_pdf, decompressed_streams, canaries)
}

/// Checks whether a content stream operator is a PDF text-object or text-showing operator.
#[must_use]
pub fn is_text_show_operator(op: &str) -> bool {
    matches!(op, "BT" | "ET" | "Tj" | "TJ" | "'" | "\"")
}

/// Explicit post-rebuild OCR verification accounting across every page of a rebuilt CDR PDF.
/// Any unreadable page (`unreadable_pages > 0`) or page-count mismatch returns `canary_leaks = None`
/// and `all_pages_verified = false` so incomplete OCR NEVER reports a misleading numeric `0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RebuiltPdfOcrCheck {
    pub total_pages: usize,
    pub readable_pages: usize,
    pub unreadable_pages: usize,
    pub canary_leaks: Option<usize>,
    pub all_pages_verified: bool,
}

/// Pure tally over per-page post-rebuild OCR verdicts.
#[must_use]
pub fn tally_rebuilt_pdf_ocr(
    verdicts: &[OcrVerdict],
    expected_pages: usize,
    canaries: &[String],
) -> RebuiltPdfOcrCheck {
    let mut readable_pages = 0_usize;
    let mut unreadable_pages = 0_usize;
    let mut observed_leaks = 0_usize;
    for verdict in verdicts {
        match verdict {
            OcrVerdict::Readable(doc) => {
                readable_pages = readable_pages.saturating_add(1);
                for c in canaries {
                    if doc.full_text.contains(c.as_str()) {
                        observed_leaks = observed_leaks.saturating_add(1);
                    }
                }
            }
            OcrVerdict::FailClosed(_) => {
                unreadable_pages = unreadable_pages.saturating_add(1);
            }
        }
    }
    let total_pages = verdicts.len();
    let all_pages_readable =
        expected_pages > 0 && total_pages == expected_pages && unreadable_pages == 0;
    let canary_leaks = all_pages_readable.then_some(observed_leaks);
    let all_pages_verified = all_pages_readable && observed_leaks == 0;
    RebuiltPdfOcrCheck {
        total_pages,
        readable_pages,
        unreadable_pages,
        canary_leaks,
        all_pages_verified,
    }
}
