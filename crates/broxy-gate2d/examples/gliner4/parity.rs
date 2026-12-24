//! Full tensor comparison against the original PyTorch extractor, using
//! the same dynamic library and code as the deployed laboratory example.
use super::*;
use ort::session::SessionOutputs;
use serde::Deserialize;
use std::{fs, io::Read};

#[derive(Deserialize)]
struct Fixture {
    text: String,
    labels: Vec<String>,
    ids: Vec<i64>,
    words: Vec<i64>,
    queries: Vec<i64>,
    offsets: Vec<(usize, usize)>,
    keys: Vec<(i64, i64)>,
    spans: Vec<(usize, usize, usize)>,
}

fn check_values(values: &[f32], expected: &mut &[u8], max: &mut f32, tol: f32) -> Result<()> {
    for &actual in values {
        let mut buf = [0; 4];
        expected.read_exact(&mut buf)?;
        let delta = (actual - f32::from_le_bytes(buf)).abs();
        assert!(
            delta.is_finite() && delta <= tol,
            "delta {delta} exceeds {tol}"
        );
        *max = max.max(delta);
    }
    Ok(())
}

fn compare_outputs(
    output: &SessionOutputs<'_>,
    fixture: &Fixture,
    oracle: &mut &[u8],
    peaks: &mut [f32; 3],
) -> Result<()> {
    let (shape, hidden) = output
        .get("hidden")
        .ok_or("hidden")?
        .try_extract_tensor::<f32>()?;
    assert_eq!(**shape, [1, i64::try_from(fixture.ids.len())?, 768]);
    check_values(hidden, oracle, &mut peaks[0], 5e-4)?;
    let (_, null) = output
        .get("null_logits")
        .ok_or("null")?
        .try_extract_tensor::<f32>()?;
    check_values(null, oracle, &mut peaks[1], 5e-4)?;
    let (_, indices) = output
        .get("indices")
        .ok_or("indices")?
        .try_extract_tensor::<i64>()?;
    let (_, valid) = output
        .get("valid")
        .ok_or("mask")?
        .try_extract_tensor::<bool>()?;
    let (_, scores) = output
        .get("logits")
        .ok_or("scores")?
        .try_extract_tensor::<f32>()?;
    let mut keys = Vec::new();
    let (pairs, remainder) = indices.as_chunks::<2>();
    assert!(remainder.is_empty());
    for (i, ([start, end], &use_pair)) in pairs.iter().zip(valid).enumerate() {
        if use_pair {
            keys.push(((*start, *end), i));
        }
    }
    keys.sort();
    assert_eq!(keys.len(), fixture.keys.len());
    let (rows, remainder) = scores.as_chunks::<512>();
    assert!(remainder.is_empty());
    for ((pair, index), expected) in keys.into_iter().zip(&fixture.keys) {
        assert_eq!(&pair, expected);
        for row in rows {
            let value = row.get(index).ok_or("missing pair")?;
            check_values(std::slice::from_ref(value), oracle, &mut peaks[2], 2e-3)?;
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires the verified local FP32 export"]
fn oracle_cpu() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = root.join(DIR);
    let cases: Vec<Fixture> = serde_json::from_slice(&fs::read(dir.join("fixtures.json"))?)?;
    assert!(cases.len() >= 15);
    let oracle = fs::read(dir.join("fp32.bin"))?;
    let mut expected = oracle.as_slice();
    let mut peaks = [0.0; 3];
    let mut model = Model::open(&root)?;
    let mut candidates = 0;
    let mut found = 0;
    for fixture in &cases {
        let input = model.processor.encode(&fixture.text, &fixture.labels)?;
        assert_eq!(input.ids, fixture.ids);
        assert_eq!(input.words, fixture.words);
        assert_eq!(input.queries, fixture.queries);
        assert_eq!(input.offsets, fixture.offsets);
        let settings =
            Settings::parse(["--labels".to_owned(), fixture.labels.join(",")].into_iter())?;
        let output = model.session.run(ort::inputs![
            tensor(input.ids)?,
            tensor(input.words)?,
            tensor(input.queries)?
        ])?;
        let mut spans = decode(&output, &input.offsets, &settings)?;
        spans.sort();
        let matches: Vec<_> = spans
            .into_iter()
            .map(|s| (s.label, s.start, s.end))
            .collect();
        assert_eq!(matches, fixture.spans);
        compare_outputs(&output, fixture, &mut expected, &mut peaks)?;
        candidates += fixture.keys.len();
        found += matches.len();
    }
    assert!(expected.is_empty());
    eprintln!(
        "{} fixtures, {candidates} candidates, {found} labeled spans, max abs hidden/null/pair {peaks:?}",
        cases.len()
    );
    Ok(())
}
