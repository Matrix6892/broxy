//! Offline unit tests for Stage 2: 0°/90°/180°/270° rotation geometry and `dinov2-small` guard.

use crate::{
    Failure, Result,
    domain::{
        dinov2_guard::{
            DINOV2_DIM, Dinov2Embedding, dinov2_decode_hidden, dinov2_preprocess_rgb,
            score_residual_anomaly,
        },
        image_buf::RgbImageBuf,
    },
};

#[test]
fn rotations_preserve_dimensions_pixels_and_group_identities() -> Result<()> {
    let mut img = RgbImageBuf::new(6, 4, [255, 255, 255])?;
    img.set_pixel(0, 0, [10, 20, 30]);
    img.set_pixel(5, 0, [40, 50, 60]);
    img.set_pixel(0, 3, [70, 80, 90]);
    img.set_pixel(5, 3, [100, 110, 120]);

    let r90 = img.rotate_90_cw()?;
    assert_eq!((r90.width, r90.height), (4, 6));
    assert_eq!(r90.get_pixel(3, 0), Some([10, 20, 30]));
    assert_eq!(r90.get_pixel(3, 5), Some([40, 50, 60]));
    assert_eq!(r90.get_pixel(0, 0), Some([70, 80, 90]));
    assert_eq!(r90.get_pixel(0, 5), Some([100, 110, 120]));

    let r180 = img.rotate_180()?;
    assert_eq!((r180.width, r180.height), (6, 4));
    assert_eq!(r180.get_pixel(5, 3), Some([10, 20, 30]));
    assert_eq!(r180.rotate_180()?, img);

    let r270 = img.rotate_270_cw()?;
    assert_eq!((r270.width, r270.height), (4, 6));
    assert_eq!(r90.rotate_270_cw()?, img);
    assert_eq!(r270.rotate_90_cw()?, img);
    assert_eq!(r90.rotate_90_cw()?, r180);
    assert_eq!(img.rotate_cw(0)?, img);
    assert_eq!(img.rotate_cw(1)?, r90);
    assert_eq!(img.rotate_cw(2)?, r180);
    assert_eq!(img.rotate_cw(3)?, r270);
    assert_eq!(img.rotate_cw(4)?, img);
    Ok(())
}

#[test]
fn dinov2_preprocess_decode_and_anomaly_scoring_fail_closed() -> Result<()> {
    let blank = RgbImageBuf::new(64, 48, [255, 255, 255])?;
    let tensor = dinov2_preprocess_rgb(&blank)?;
    assert_eq!(tensor.len(), 3 * 224 * 224);
    assert!(tensor.iter().all(|v| v.is_finite()));

    // Synthetic [1, 257, 384] hidden state with distinct CLS and patch directions.
    let mut hidden = vec![0.0_f32; 257 * DINOV2_DIM];
    if let Some(slot) = hidden.first_mut() {
        *slot = 3.0;
    }
    for row in 1..257 {
        if let Some(slot) = hidden.get_mut(row * DINOV2_DIM + 1) {
            *slot = 2.0;
        }
    }
    let emb = dinov2_decode_hidden(&[1, 257, 384], &hidden)?;
    assert_eq!(emb.cls.len(), DINOV2_DIM);
    assert_eq!(emb.mean_patch.len(), DINOV2_DIM);
    assert!((emb.cls.first().copied().unwrap_or(0.0) - 1.0).abs() < 1e-5);
    assert!((emb.mean_patch.get(1).copied().unwrap_or(0.0) - 1.0).abs() < 1e-5);

    // Wrong tensor shape fails closed.
    assert!(dinov2_decode_hidden(&[1, 10, 384], &hidden).is_err());

    // Identical baseline -> 0 distance, not anomalous.
    let same = score_residual_anomaly(&emb, &emb, 0.08)?;
    assert!(!same.anomalous && same.max_distance < 1e-4);

    // Orthogonal embedding -> cosine distance ~1.0, flagged anomalous.
    let mut alt_cls = vec![0.0_f32; DINOV2_DIM];
    if let Some(slot) = alt_cls.get_mut(5) {
        *slot = 1.0;
    }
    let alt = Dinov2Embedding {
        cls: alt_cls,
        mean_patch: emb.mean_patch.clone(),
    };
    let diff = score_residual_anomaly(&emb, &alt, 0.08)?;
    assert!(diff.anomalous && diff.cls_distance > 0.99);

    // Non-finite embedding fails closed with error.
    let mut bad = alt;
    if let Some(slot) = bad.cls.first_mut() {
        *slot = f32::NAN;
    }
    if score_residual_anomaly(&emb, &bad, 0.08).is_ok() {
        return Err(Failure::Ocr);
    }
    Ok(())
}
