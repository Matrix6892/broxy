//! Offline experiment only. Never called by Gate 1 or the live verifier.
use broxy_gate2d::shell::Result;
use ort::{session::Session, value::Tensor};
use sha2::{Digest, Sha256};
use std::{path::Path, time::Instant};

const CASES: [&str; 8] = [
    "invoice", "diagram", "speck", "stamp", "scribble", "photo", "matrix", "blur",
];
struct Feature {
    risk: bool,
    class: Vec<f32>,
    patches: Vec<f32>,
}
fn pixels(bytes: &[u8]) -> Result<Vec<f32>> {
    let gray = bytes
        .strip_prefix(b"P5\n192 64\n255\n")
        .ok_or("PGM header")?;
    if gray.len() != 192 * 64 {
        return Err("PGM length".into());
    }
    let mut rgb = Vec::with_capacity(3 * 224 * 224);
    // Fixed nearest-neighbor resize for the very small OCR residuals.
    for (mean, std) in [(0.485, 0.229), (0.456, 0.224), (0.406, 0.225)] {
        for y in 0..224 {
            for x in 0..224 {
                let index = (y * 64 / 224) * 192 + x * 192 / 224;
                let value = *gray.get(index).ok_or("pixel")?;
                rgb.push((f32::from(value) / 255. - mean) / std);
            }
        }
    }
    Ok(rgb)
}
fn unit(mut values: Vec<f32>) -> Result<Vec<f32>> {
    let norm = values.iter().map(|v| v * v).sum::<f32>().sqrt();
    if !norm.is_finite() || norm <= 0. {
        return Err("invalid feature".into());
    }
    for value in &mut values {
        *value /= norm;
    }
    Ok(values)
}
fn encode(session: &mut Session, bytes: &[u8], risk: bool) -> Result<Feature> {
    let tensor = Tensor::from_array(([1usize, 3, 224, 224], pixels(bytes)?))?;
    let outputs = session.run(ort::inputs![tensor])?;
    let (shape, values) = outputs
        .get("last_hidden_state")
        .ok_or("output")?
        .try_extract_tensor::<f32>()?;
    if **shape != [1, 257, 384] {
        return Err("encoder geometry".into());
    }
    let (rows, []) = values.as_chunks::<384>() else {
        return Err("incomplete embedding".into());
    };
    let (first, rows) = rows.split_first().ok_or("no CLS")?;
    let class = unit(first.to_vec())?;
    let mut patches = vec![0.; 384];
    for row in rows {
        for (total, value) in patches.iter_mut().zip(row) {
            *total += value;
        }
    }
    Ok(Feature {
        risk,
        class,
        patches: unit(patches)?,
    })
}
fn classify(bank: &[Feature], values: &[f32], select: fn(&Feature) -> &[f32]) -> Result<bool> {
    let mut closest = [f32::NEG_INFINITY; 2];
    for reference in bank {
        let other = select(reference);
        if values.len() != other.len() {
            return Err("dimensions".into());
        }
        let score = values.iter().zip(other).map(|(x, y)| x * y).sum::<f32>();
        let best = closest
            .get_mut(usize::from(reference.risk))
            .ok_or("class")?;
        *best = best.max(score);
    }
    let [clean, sensitive] = closest;
    if !clean.is_finite() || !sensitive.is_finite() {
        return Err("class missing".into());
    }
    Ok(sensitive >= clean)
}
fn study(session: &mut Session, folder: &Path) -> Result<serde_json::Value> {
    let mut bank = Vec::new();
    let mut times = Vec::new();
    let mut matrix = std::collections::BTreeMap::new();
    for index in 0..8 {
        for (group, name) in CASES.iter().enumerate() {
            let bytes = std::fs::read(folder.join(format!("{name}-{index:03}-residual.pgm")))?;
            let start = Instant::now();
            let risk = group >= 3;
            let test = encode(session, &bytes, risk)?;
            if index < 4 {
                bank.push(test);
                continue;
            }
            let cls = classify(&bank, &test.class, |f| &f.class)?;
            let patch = classify(&bank, &test.patches, |f| &f.patches)?;
            times.push(start.elapsed().as_micros());
            let (a, b) = matrix.entry(name).or_insert((0usize, 0usize));
            *a += usize::from(cls);
            *b += usize::from(patch);
        }
    }
    times.sort_unstable();
    Ok(
        serde_json::json!({"calibration":bank.len(),"test":times.len(),"flagged_cls_patch":matrix,
        "p50_us": times.get(15).ok_or("p50")?, "p95_us":times.get(30).ok_or("p95")?}),
    )
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [lib, model, sha, folder] = args.as_slice() else {
        return Err("expected runtime model SHA pgm_dir".into());
    };
    let data = std::fs::read(model)?;
    if format!("{:x}", Sha256::digest(&data)) != *sha {
        return Err("unexpected model".into());
    }
    let env = ort::init_from(Path::new(lib).canonicalize()?)?.build()?;
    let mut session = Session::builder(&env)?
        .with_intra_threads(4)
        .map_err(|e| e.to_string())?
        .with_inter_threads(1)
        .map_err(|e| e.to_string())?
        .commit_from_memory(&data)?;
    let mut result = study(&mut session, Path::new(folder))?;
    let status = std::fs::read_to_string("/proc/self/status")?;
    let peak: u64 = status
        .lines()
        .find_map(|s| s.strip_prefix("VmHWM:"))
        .and_then(|s| s.split_whitespace().next())
        .ok_or("peak RSS")?
        .parse()?;
    result
        .as_object_mut()
        .ok_or("study record")?
        .insert("rss_kib".into(), serde_json::json!(peak));
    println!("{result}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pgm_length_is_exact() -> Result<()> {
        let mut bytes = b"P5\n192 64\n255\n".to_vec();
        assert!(pixels(&bytes).is_err());
        bytes.extend([255; 192 * 64]);
        assert_eq!(pixels(&bytes)?.len(), 3 * 224 * 224);
        bytes.push(0);
        assert!(pixels(&bytes).is_err());
        Ok(())
    }

    #[test]
    fn ambiguous_or_invalid_input() -> Result<()> {
        assert!(unit(vec![f32::NAN]).is_err());
        assert!(unit(vec![0.]).is_err());
        let bank = [false, true].map(|risk| Feature {
            risk,
            class: vec![1.],
            patches: vec![0.],
        });
        assert!(classify(&bank, &[1.], |f| &f.class)?);
        assert!(classify(&[], &[1.], |f| &f.class).is_err());
        Ok(())
    }
}
