//! CPU ONNX non-OCR visual PII detectors: YuNet face detector (MIT) & RF-DETR stamp/signature (Apache-2.0).

use super::ort_ocr::{PinnedAsset, build_cpu_session, load_verified_bytes};
use crate::{
    Failure, Result,
    domain::{
        image_buf::{Rect, RgbImageBuf},
        vision_post::{
            VisualDetection, YunetHead, detect_residual_graphics, rf_detr_decode,
            rf_detr_preprocess_rgb, yunet_decode, yunet_preprocess_bgr,
        },
    },
};
use ort::{environment::Environment, session::Session, value::Tensor};
use std::time::Instant;

/// Stage timings and detections for non-OCR visual PII guard.
#[derive(Clone, Debug)]
pub struct VisionGuardOutput {
    pub faces: Vec<VisualDetection>,
    pub stamps_sigs_nn: Vec<VisualDetection>,
    pub residual_graphics: Vec<VisualDetection>,
    pub yunet_ns: u128,
    pub rf_detr_ns: u128,
    pub residual_ns: u128,
}

impl VisionGuardOutput {
    #[must_use]
    pub fn all_boxes(&self) -> Vec<VisualDetection> {
        let mut all = Vec::new();
        all.extend(self.faces.iter().copied());
        all.extend(self.stamps_sigs_nn.iter().copied());
        all.extend(self.residual_graphics.iter().copied());
        all
    }
}

/// CPU visual PII guard combining YuNet (faces), RF-DETR (stamps/signatures), and residual blob guard.
pub struct OnnxVisionGuard {
    yunet: Session,
    rf_detr: Option<Session>,
}

impl OnnxVisionGuard {
    pub fn load(
        env: &Environment,
        yunet_asset: &PinnedAsset,
        rf_detr_asset: Option<&PinnedAsset>,
        threads: usize,
    ) -> Result<Self> {
        let yunet_bytes = load_verified_bytes(yunet_asset)?;
        let yunet = build_cpu_session(env, &yunet_bytes, threads)?;
        let rf_detr = match rf_detr_asset {
            Some(asset) => {
                let bytes = load_verified_bytes(asset)?;
                Some(build_cpu_session(env, &bytes, threads)?)
            }
            None => None,
        };
        Ok(Self { yunet, rf_detr })
    }

    /// Stage 1 (pre-OCR): detects faces (YuNet) and stamps/signatures (RF-DETR).
    pub fn scan_neural(
        &mut self,
        img: &RgbImageBuf,
        run_rf_detr: bool,
    ) -> Result<(Vec<VisualDetection>, Vec<VisualDetection>, u128, u128)> {
        let t_face = Instant::now();
        let faces = self.detect_faces(img, 0.55)?;
        let yunet_ns = t_face.elapsed().as_nanos();

        let t_rf = Instant::now();
        let stamps_sigs_nn = if run_rf_detr {
            self.detect_stamps_signatures(img, 0.35)?
        } else {
            Vec::new()
        };
        let rf_detr_ns = t_rf.elapsed().as_nanos();
        Ok((faces, stamps_sigs_nn, yunet_ns, rf_detr_ns))
    }

    /// Stage 3 (post-OCR): detects any non-text residual graphic/ink blobs outside cleared boxes.
    pub fn scan_residual(
        img: &RgbImageBuf,
        cleared_boxes: &[Rect],
    ) -> Result<(Vec<VisualDetection>, u128)> {
        let t_res = Instant::now();
        let residual_graphics = detect_residual_graphics(img, cleared_boxes)?;
        Ok((residual_graphics, t_res.elapsed().as_nanos()))
    }

    pub fn detect_faces(&mut self, img: &RgbImageBuf, thresh: f32) -> Result<Vec<VisualDetection>> {
        let (input, meta) = yunet_preprocess_bgr(img)?;
        let tensor = Tensor::from_array(([1_i64, 3, 640, 640], input)).map_err(|_| Failure::Ocr)?;
        let outputs = self
            .yunet
            .run(ort::inputs![tensor])
            .map_err(|_| Failure::Ocr)?;
        let get_f32 = |name: &str| -> Result<Vec<f32>> {
            let (_, slice) = outputs
                .get(name)
                .ok_or(Failure::Ocr)?
                .try_extract_tensor::<f32>()
                .map_err(|_| Failure::Ocr)?;
            Ok(slice.to_vec())
        };
        let heads = [
            YunetHead {
                stride: 8,
                cls: get_f32("cls_8")?,
                obj: get_f32("obj_8")?,
                bbox: get_f32("bbox_8")?,
            },
            YunetHead {
                stride: 16,
                cls: get_f32("cls_16")?,
                obj: get_f32("obj_16")?,
                bbox: get_f32("bbox_16")?,
            },
            YunetHead {
                stride: 32,
                cls: get_f32("cls_32")?,
                obj: get_f32("obj_32")?,
                bbox: get_f32("bbox_32")?,
            },
        ];
        Ok(yunet_decode(&heads, meta, thresh, 0.3))
    }

    pub fn detect_stamps_signatures(
        &mut self,
        img: &RgbImageBuf,
        thresh: f32,
    ) -> Result<Vec<VisualDetection>> {
        let Some(session) = &mut self.rf_detr else {
            return Ok(Vec::new());
        };
        let input = rf_detr_preprocess_rgb(img)?;
        let tensor = Tensor::from_array(([1_i64, 3, 560, 560], input)).map_err(|_| Failure::Ocr)?;
        let outputs = session
            .run(ort::inputs![tensor])
            .map_err(|_| Failure::Ocr)?;
        let (det_shape, dets) = outputs
            .get("dets")
            .ok_or(Failure::Ocr)?
            .try_extract_tensor::<f32>()
            .map_err(|_| Failure::Ocr)?;
        let (_, labels) = outputs
            .get("labels")
            .ok_or(Failure::Ocr)?
            .try_extract_tensor::<f32>()
            .map_err(|_| Failure::Ocr)?;
        let dims: &[i64] = det_shape;
        let [_, queries_i, 4] = *dims else {
            return Err(Failure::Ocr);
        };
        let queries = usize::try_from(queries_i).map_err(|_| Failure::Ocr)?;
        Ok(rf_detr_decode(
            dets, labels, queries, img.width, img.height, thresh,
        ))
    }
}
