//! Pure Sans-I/O PaddleOCR dict parsing, CTC greedy decode, fail-closed gate, and span-to-bbox mapping.

mod norm;

pub use norm::normalize_ocr_digit_boundaries;

use super::{
    image_buf::Rect,
    num::{f32_floor_clamped, f32_round_clamped, u32_to_f32},
};
use crate::{Failure, Result};

/// One recognized text line with pixel bbox and confidence metrics.
#[derive(Clone, Debug, PartialEq)]
pub struct OcrLine {
    pub bbox: Rect,
    pub text: String,
    pub mean_conf: f32,
    pub min_conf: f32,
    pub byte_start: usize,
    pub byte_end: usize,
}

/// Complete page OCR output with joined UTF-8 text and line byte spans.
#[derive(Clone, Debug, PartialEq)]
pub struct OcrDocument {
    pub full_text: String,
    pub lines: Vec<OcrLine>,
    pub median_conf: f32,
    pub min_line_conf: f32,
    pub min_char_conf: f32,
    pub sharpness: f32,
}

/// Explicit fail-closed OCR quality policy (P3).
#[derive(Clone, Copy, Debug)]
pub struct OcrGateConfig {
    pub min_median_conf: f32,
    pub min_line_conf: f32,
    pub min_char_conf: f32,
    pub max_low_conf_ratio: f32,
    pub min_sharpness: f32,
}

impl Default for OcrGateConfig {
    fn default() -> Self {
        Self {
            min_median_conf: 0.78,
            min_line_conf: 0.55,
            min_char_conf: 0.35,
            max_low_conf_ratio: 0.25,
            min_sharpness: 35.0,
        }
    }
}

/// Fail-closed verdict for OCR readability.
#[derive(Clone, Debug, PartialEq)]
pub enum OcrVerdict {
    Readable(OcrDocument),
    FailClosed(OcrBlockReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OcrBlockReason {
    EmptyText,
    LowSharpness,
    LowMedianConfidence,
    LowMinimumConfidence,
    TooManyLowConfidenceLines,
}

/// Parses PaddleOCR `inference.yml` `character_dict:` into CTC index table (index 0 = blank, last = space).
pub fn parse_paddle_dict(yml: &str) -> Result<Vec<String>> {
    let mut in_dict = false;
    let mut use_space = true;
    let mut chars = Vec::new();
    chars.push(String::new());
    for raw in yml.lines() {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("use_space_char:") {
            use_space = rest.trim() != "false";
            continue;
        }
        if trimmed == "character_dict:" {
            in_dict = true;
            continue;
        }
        if !in_dict {
            continue;
        }
        let Some(item) = trimmed.strip_prefix("- ") else {
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                break;
            }
            continue;
        };
        chars.push(parse_yaml_scalar(item));
    }
    if chars.len() < 10 {
        return Err(Failure::Ocr);
    }
    if use_space {
        chars.push(" ".to_owned());
    }
    Ok(chars)
}

fn parse_yaml_scalar(item: &str) -> String {
    let s = item.trim();
    let inner = s.get(1..s.len().saturating_sub(1)).unwrap_or("");
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return inner.replace("''", "'");
    }
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        return inner.replace("\\\"", "\"").replace("\\\\", "\\");
    }
    s.to_owned()
}

/// Decodes one `[steps, classes]` CTC matrix via greedy decoding.
pub fn ctc_greedy_decode(
    output: &[f32],
    steps: usize,
    classes: usize,
    vocab: &[String],
) -> Result<(String, f32, f32)> {
    if steps == 0 || classes < 2 || output.len() < steps * classes {
        return Err(Failure::Ocr);
    }
    let mut text = String::new();
    let mut conf_sum = 0.0_f32;
    let mut min_conf = 1.0_f32;
    let mut emitted = 0_u32;
    let mut prev_idx = 0_usize;
    for t in 0..steps {
        let row = output
            .get(t * classes..(t + 1) * classes)
            .ok_or(Failure::Ocr)?;
        let (best_idx, prob) = argmax_prob(row);
        if best_idx != 0
            && best_idx != prev_idx
            && let Some(ch) = vocab.get(best_idx)
        {
            text.push_str(ch);
            conf_sum += prob;
            min_conf = min_conf.min(prob);
            emitted = emitted.saturating_add(1);
        }
        prev_idx = best_idx;
    }
    let trimmed = text.trim().to_owned();
    if emitted == 0 || trimmed.is_empty() {
        return Ok((String::new(), 0.0, 0.0));
    }
    let normalized = normalize_ocr_digit_boundaries(&trimmed);
    Ok((normalized, conf_sum / u32_to_f32(emitted), min_conf))
}

fn argmax_prob(row: &[f32]) -> (usize, f32) {
    let mut best_i = 0;
    let mut best_v = f32::NEG_INFINITY;
    let mut sum = 0.0_f32;
    let mut all_nonneg = true;
    for (i, &v) in row.iter().enumerate() {
        if v < -1e-4 {
            all_nonneg = false;
        }
        sum += v;
        if v > best_v {
            best_v = v;
            best_i = i;
        }
    }
    if all_nonneg && (0.95..=1.05).contains(&sum) {
        return (best_i, best_v.clamp(0.0, 1.0));
    }
    let mut exp_sum = 0.0_f32;
    for &v in row {
        exp_sum += (v - best_v).exp();
    }
    let prob = if exp_sum > 0.0 { 1.0 / exp_sum } else { 0.0 };
    (best_i, prob.clamp(0.0, 1.0))
}

/// Builds joined UTF-8 document with exact line byte offsets and evaluates fail-closed gate.
pub fn assemble_and_assess(
    raw_lines: Vec<(Rect, String, f32, f32)>,
    sharpness: f32,
    cfg: OcrGateConfig,
) -> OcrVerdict {
    if sharpness < cfg.min_sharpness {
        return OcrVerdict::FailClosed(OcrBlockReason::LowSharpness);
    }
    let mut full_text = String::new();
    let mut lines = Vec::new();
    let mut confs = Vec::new();
    for (bbox, text, mean_conf, min_conf) in raw_lines {
        if text.is_empty() {
            continue;
        }
        if !full_text.is_empty() {
            full_text.push('\n');
        }
        let byte_start = full_text.len();
        full_text.push_str(&text);
        let byte_end = full_text.len();
        confs.push(mean_conf);
        lines.push(OcrLine {
            bbox,
            text,
            mean_conf,
            min_conf,
            byte_start,
            byte_end,
        });
    }
    if lines.is_empty() {
        return OcrVerdict::FailClosed(OcrBlockReason::EmptyText);
    }
    confs.sort_by(f32::total_cmp);
    let median_conf = confs.get(confs.len() / 2).copied().unwrap_or(0.0);
    let min_line_conf = confs.first().copied().unwrap_or(0.0);
    let min_char_conf = lines
        .iter()
        .map(|l| l.min_conf)
        .fold(f32::INFINITY, f32::min);
    let low_count = confs.iter().filter(|c| **c < cfg.min_median_conf).count();
    let low_ratio = u32_to_f32(u32::try_from(low_count).unwrap_or(u32::MAX))
        / u32_to_f32(u32::try_from(confs.len()).unwrap_or(1));
    if median_conf < cfg.min_median_conf {
        return OcrVerdict::FailClosed(OcrBlockReason::LowMedianConfidence);
    }
    if min_line_conf < cfg.min_line_conf || min_char_conf < cfg.min_char_conf {
        return OcrVerdict::FailClosed(OcrBlockReason::LowMinimumConfidence);
    }
    if low_ratio > cfg.max_low_conf_ratio {
        return OcrVerdict::FailClosed(OcrBlockReason::TooManyLowConfidenceLines);
    }
    OcrVerdict::Readable(OcrDocument {
        full_text,
        lines,
        median_conf,
        min_line_conf,
        min_char_conf,
        sharpness,
    })
}

/// Maps a UTF-8 byte span `[start..end]` in `doc.full_text` back to pixel bounding boxes.
#[must_use]
pub fn map_span_to_rects(doc: &OcrDocument, start: usize, end: usize) -> Vec<Rect> {
    let mut rects = Vec::new();
    for line in &doc.lines {
        if end <= line.byte_start || start >= line.byte_end {
            continue;
        }
        let rel_start = start.saturating_sub(line.byte_start);
        let rel_end = end.min(line.byte_end).saturating_sub(line.byte_start);
        let total_chars = line.text.chars().count().max(1);
        let c_start = line.text.get(..rel_start).map_or(0, |s| s.chars().count());
        let c_end = line
            .text
            .get(..rel_end)
            .map_or(total_chars, |s| s.chars().count());
        let w_f = u32_to_f32(line.bbox.w);
        let tc_f = u32_to_f32(u32::try_from(total_chars).unwrap_or(1));
        let x_off = f32_floor_clamped(
            w_f * u32_to_f32(u32::try_from(c_start).unwrap_or(0)) / tc_f,
            line.bbox.w,
        );
        let x_end = f32_round_clamped(
            w_f * u32_to_f32(u32::try_from(c_end).unwrap_or(1)) / tc_f,
            line.bbox.w,
        );
        let sub_w = x_end.saturating_sub(x_off).max(8);
        if let Ok(rect) = Rect::new(
            line.bbox.x.saturating_add(x_off),
            line.bbox.y,
            sub_w,
            line.bbox.h,
        ) {
            rects.push(rect);
        }
    }
    rects
}
