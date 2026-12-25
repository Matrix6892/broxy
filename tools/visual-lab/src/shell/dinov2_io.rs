//! CPU ONNX Runtime runner for `dinov2-small` INT8 residual non-text visual anomaly guard.

use super::ort_ocr::{PinnedAsset, build_cpu_session, load_verified_bytes};
use crate::{
    Failure, Result,
    domain::{
        dinov2_guard::{
            Dinov2AnomalyScore, Dinov2Embedding, SHA_DINOV2_SMALL_INT8, dinov2_decode_hidden,
            dinov2_preprocess_rgb, score_residual_anomaly,
        },
        image_buf::RgbImageBuf,
    },
};
use ort::{environment::Environment, session::Session, value::Tensor};
use std::{path::Path, time::Instant};

/// Default cosine distance threshold flagging unmasked residual photos/signatures/graphics.
pub const DEFAULT_DINOV2_ANOMALY_THRESH: f32 = 0.08;

/// Holds a loaded `dinov2-small` INT8 session and its calibrated blank-paper reference embedding.
pub struct Dinov2VisualGuard {
    session: Session,
    blank_ref: Dinov2Embedding,
    threshold: f32,
}

impl Dinov2VisualGuard {
    /// Verifies SHA-256 of `model_path`, loads the INT8 ONNX session, and computes a blank baseline.
    pub fn load(env: &Environment, model_path: &Path, threads: usize) -> Result<Self> {
        let asset = PinnedAsset {
            path: model_path.to_path_buf(),
            expected_sha256: SHA_DINOV2_SMALL_INT8.to_owned(),
        };
        let bytes = load_verified_bytes(&asset)?;
        let mut session = build_cpu_session(env, &bytes, threads)?;
        let blank = RgbImageBuf::new(224, 224, [255, 255, 255])?;
        let blank_ref = embed_image(&mut session, &blank)?;
        Ok(Self {
            session,
            blank_ref,
            threshold: DEFAULT_DINOV2_ANOMALY_THRESH,
        })
    }

    /// Evaluates a residual image (after blanking OCR/face/stamp/barcode boxes) and returns
    /// `(score, elapsed_ns)`.
    pub fn scan_residual_anomaly(
        &mut self,
        residual: &RgbImageBuf,
    ) -> Result<(Dinov2AnomalyScore, u128)> {
        let start = Instant::now();
        let observed = embed_image(&mut self.session, residual)?;
        let score = score_residual_anomaly(&self.blank_ref, &observed, self.threshold)?;
        Ok((score, start.elapsed().as_nanos()))
    }
}

fn embed_image(session: &mut Session, img: &RgbImageBuf) -> Result<Dinov2Embedding> {
    let input = dinov2_preprocess_rgb(img)?;
    let tensor = Tensor::from_array(([1_i64, 3, 224, 224], input)).map_err(|_| Failure::Ocr)?;
    let outputs = session
        .run(ort::inputs![tensor])
        .map_err(|_| Failure::Ocr)?;
    let (shape, values) = outputs
        .get("last_hidden_state")
        .ok_or(Failure::Ocr)?
        .try_extract_tensor::<f32>()
        .map_err(|_| Failure::Ocr)?;
    dinov2_decode_hidden(shape, values)
}
