//! CPU ONNX Cyrillic OCR engine (`ort = "=2.0.0-rc.15"` dynamic load + SHA-256 verified weights).

use crate::{
    Failure, Result,
    domain::{
        image_buf::{Rect, RgbImageBuf},
        ocr_dbnet::{
            clean_ocr_line_crop, dbnet_extract_boxes, deoverlap_vertical_boxes, det_preprocess_bgr,
            rec_preprocess_bgr,
        },
        ocr_post::{
            OcrGateConfig, OcrVerdict, assemble_and_assess, ctc_greedy_decode, parse_paddle_dict,
        },
    },
};
use ort::{environment::Environment, session::Session, value::Tensor};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::OnceLock,
    time::Instant,
};

static SHARED_ORT_ENV: OnceLock<Environment> = OnceLock::new();

/// Pinned model asset with required lowercase hex SHA-256 verification.
pub struct PinnedAsset {
    pub path: PathBuf,
    pub expected_sha256: String,
}

/// Verified bytes loaded from disk after strict SHA-256 check.
pub fn load_verified_bytes(asset: &PinnedAsset) -> Result<Vec<u8>> {
    let bytes = std::fs::read(&asset.path).map_err(|_| Failure::Ocr)?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    if digest != asset.expected_sha256 {
        return Err(Failure::Oracle);
    }
    Ok(bytes)
}

/// Initializes ONNX Runtime once per process from an explicit `libonnxruntime.so` path.
pub fn init_ort_env(runtime_lib: &Path) -> Result<Environment> {
    if let Some(env) = SHARED_ORT_ENV.get() {
        return Ok(env.clone());
    }
    let canon = runtime_lib.canonicalize().map_err(|_| Failure::Ocr)?;
    let env = ort::init_from(canon)
        .map_err(|_| Failure::Ocr)?
        .build()
        .map_err(|_| Failure::Ocr)?;
    if SHARED_ORT_ENV.set(env.clone()).is_err() {
        return Ok(SHARED_ORT_ENV.get().cloned().unwrap_or(env));
    }
    Ok(env)
}

/// Builds a CPU session with bounded threads and no spin-wait.
pub fn build_cpu_session(env: &Environment, weights: &[u8], threads: usize) -> Result<Session> {
    let mut builder = Session::builder(env)
        .map_err(|_| Failure::Ocr)?
        .with_intra_op_spinning(false)
        .map_err(|_| Failure::Ocr)?
        .with_intra_threads(threads)
        .map_err(|_| Failure::Ocr)?
        .with_inter_threads(1)
        .map_err(|_| Failure::Ocr)?;
    builder
        .commit_from_memory(weights)
        .map_err(|_| Failure::Ocr)
}

/// Stage latencies (nanoseconds) for one OCR page pass.
#[derive(Clone, Copy, Debug, Default)]
pub struct OcrTimings {
    pub det_ns: u128,
    pub rec_ns: u128,
    pub total_ns: u128,
    pub line_count: usize,
}

/// Paired DBNet detector + CTC recognizer (supports both PP-OCRv5 eslav and PP-OCRv6 cyrillic).
pub struct OnnxOcrEngine {
    det: Session,
    rec: Session,
    vocab: Vec<String>,
    rec_max_w: u32,
}

impl OnnxOcrEngine {
    pub fn load(
        env: &Environment,
        det_onnx: &PinnedAsset,
        rec_onnx: &PinnedAsset,
        rec_yml: &PinnedAsset,
        rec_max_w: u32,
        threads: usize,
    ) -> Result<Self> {
        let det_bytes = load_verified_bytes(det_onnx)?;
        let rec_bytes = load_verified_bytes(rec_onnx)?;
        let yml_bytes = load_verified_bytes(rec_yml)?;
        let yml_text = std::str::from_utf8(&yml_bytes).map_err(|_| Failure::Ocr)?;
        let vocab = parse_paddle_dict(yml_text)?;
        let det = build_cpu_session(env, &det_bytes, threads)?;
        let rec = build_cpu_session(env, &rec_bytes, threads)?;
        Ok(Self {
            det,
            rec,
            vocab,
            rec_max_w,
        })
    }

    /// Replaces only the CTC recognizer session, reusing the loaded DBNet detector (keeps RSS low).
    pub fn swap_recognizer(
        &mut self,
        env: &Environment,
        rec_onnx: &PinnedAsset,
        rec_yml: &PinnedAsset,
        rec_max_w: u32,
        threads: usize,
    ) -> Result<()> {
        let rec_bytes = load_verified_bytes(rec_onnx)?;
        let yml_bytes = load_verified_bytes(rec_yml)?;
        let yml_text = std::str::from_utf8(&yml_bytes).map_err(|_| Failure::Ocr)?;
        self.vocab = parse_paddle_dict(yml_text)?;
        self.rec = build_cpu_session(env, &rec_bytes, threads)?;
        self.rec_max_w = rec_max_w;
        Ok(())
    }

    pub fn run_page(
        &mut self,
        img: &RgbImageBuf,
        gate: OcrGateConfig,
    ) -> Result<(OcrVerdict, OcrTimings)> {
        let t_total = Instant::now();
        let sharpness = img.laplacian_variance();

        let t_det = Instant::now();
        let mut boxes = self.detect_boxes(img)?;
        deoverlap_vertical_boxes(img, &mut boxes);
        let det_ns = t_det.elapsed().as_nanos();

        let t_rec = Instant::now();
        let mut raw_lines = Vec::with_capacity(boxes.len());
        for bbox in boxes {
            let crop = img.crop(bbox)?;
            let cleaned = clean_ocr_line_crop(&crop);
            let (text, mean_conf, min_conf) = self.recognize_crop(&cleaned)?;
            if !text.is_empty() {
                raw_lines.push((bbox, text, mean_conf, min_conf));
            }
        }
        let rec_ns = t_rec.elapsed().as_nanos();
        let line_count = raw_lines.len();
        let verdict = assemble_and_assess(raw_lines, sharpness, gate);
        Ok((
            verdict,
            OcrTimings {
                det_ns,
                rec_ns,
                total_ns: t_total.elapsed().as_nanos(),
                line_count,
            },
        ))
    }

    pub fn detect_boxes(&mut self, img: &RgbImageBuf) -> Result<Vec<Rect>> {
        let (resized, meta) = img.resize_dbnet(960)?;
        let input = det_preprocess_bgr(&resized)?;
        let shape = [1_i64, 3, i64::from(meta.dst_h), i64::from(meta.dst_w)];
        let tensor = Tensor::from_array((shape, input)).map_err(|_| Failure::Ocr)?;
        let outputs = self
            .det
            .run(ort::inputs![tensor])
            .map_err(|_| Failure::Ocr)?;
        let (_out_shape, prob) = outputs
            .get("fetch_name_0")
            .ok_or(Failure::Ocr)?
            .try_extract_tensor::<f32>()
            .map_err(|_| Failure::Ocr)?;
        dbnet_extract_boxes(prob, meta, 0.3, 0.55, 1.55)
    }

    pub fn recognize_crop(&mut self, crop: &RgbImageBuf) -> Result<(String, f32, f32)> {
        let (input, width) = rec_preprocess_bgr(crop, 48, self.rec_max_w)?;
        let shape = [1_i64, 3, 48, i64::from(width)];
        let tensor = Tensor::from_array((shape, input)).map_err(|_| Failure::Ocr)?;
        let outputs = self
            .rec
            .run(ort::inputs![tensor])
            .map_err(|_| Failure::Ocr)?;
        let (out_shape, scores) = outputs
            .get("fetch_name_0")
            .ok_or(Failure::Ocr)?
            .try_extract_tensor::<f32>()
            .map_err(|_| Failure::Ocr)?;
        let dims: &[i64] = out_shape;
        let [_, steps_i, classes_i] = *dims else {
            return Err(Failure::Ocr);
        };
        let steps = usize::try_from(steps_i).map_err(|_| Failure::Ocr)?;
        let classes = usize::try_from(classes_i).map_err(|_| Failure::Ocr)?;
        ctc_greedy_decode(scores, steps, classes, &self.vocab)
    }
}
