//! CPU ONNX Runtime runner for `PP-LCNet_x1_0_doc_ori` (Apache-2.0) with strict SHA-256 check.

use super::ort_ocr::{PinnedAsset, build_cpu_session, load_verified_bytes};
use crate::{
    Failure, Result,
    domain::{
        doc_ori::{
            DEFAULT_DOC_ORI_CONF_THRESH, DocOrientationPrediction, SHA_DOC_ORI_ONNX,
            decode_doc_ori_output, doc_ori_preprocess_bgr,
        },
        image_buf::RgbImageBuf,
    },
};
use ort::{environment::Environment, session::Session, value::Tensor};
use std::{path::Path, time::Instant};

/// Fast CPU document orientation classifier (`~10–20 ms` vs `~1300 ms` 4-pass OCR).
pub struct DocOrientationClassifier {
    session: Session,
    threshold: f32,
}

impl DocOrientationClassifier {
    /// Verifies exact SHA-256 of `model_path` before loading into ONNX Runtime.
    pub fn load(env: &Environment, model_path: &Path, threads: usize) -> Result<Self> {
        Self::load_with_threshold(env, model_path, threads, DEFAULT_DOC_ORI_CONF_THRESH)
    }

    pub fn load_with_threshold(
        env: &Environment,
        model_path: &Path,
        threads: usize,
        threshold: f32,
    ) -> Result<Self> {
        let asset = PinnedAsset {
            path: model_path.to_path_buf(),
            expected_sha256: SHA_DOC_ORI_ONNX.to_owned(),
        };
        let bytes = load_verified_bytes(&asset)?;
        let session = build_cpu_session(env, &bytes, threads)?;
        Ok(Self { session, threshold })
    }

    #[must_use]
    pub const fn threshold(&self) -> f32 {
        self.threshold
    }

    /// Classifies upright/rotated page orientation (`0°/90°/180°/270°`) and returns elapsed ns.
    pub fn classify(&mut self, img: &RgbImageBuf) -> Result<(DocOrientationPrediction, u128)> {
        let start = Instant::now();
        let input = doc_ori_preprocess_bgr(img)?;
        let tensor = Tensor::from_array(([1_i64, 3, 224, 224], input)).map_err(|_| Failure::Ocr)?;
        let outputs = self
            .session
            .run(ort::inputs![tensor])
            .map_err(|_| Failure::Ocr)?;
        let (shape, values) = outputs
            .get("fetch_name_0")
            .ok_or(Failure::Ocr)?
            .try_extract_tensor::<f32>()
            .map_err(|_| Failure::Ocr)?;
        let pred = decode_doc_ori_output(shape, values)?;
        Ok((pred, start.elapsed().as_nanos()))
    }
}
