use broxy_gate2d::shell::Result;
use ort::session::SessionOutputs;
use std::cmp::Ordering;

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Span {
    pub label: usize,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Copy, Clone, PartialEq)]
struct Pair {
    start: usize,
    end: usize,
    score: f32,
}

fn rank(a: &Pair, b: &Pair) -> Ordering {
    b.score
        .total_cmp(&a.score)
        .then_with(|| a.start.cmp(&b.start))
        .then_with(|| a.end.cmp(&b.end))
}

fn prefer(left: &(f64, Vec<Pair>), right: &(f64, Vec<Pair>)) -> bool {
    match left
        .0
        .total_cmp(&right.0)
        .then_with(|| left.1.len().cmp(&right.1.len()))
    {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => {
            let mut a = left.1.to_vec();
            let mut b = right.1.to_vec();
            a.sort_by(rank);
            b.sort_by(rank);
            a.iter()
                .zip(&b)
                .map(|(x, y)| rank(x, y))
                .find(|o| *o != Ordering::Equal)
                == Some(Ordering::Less)
        }
    }
}

fn flat(mut pairs: Vec<Pair>) -> Result<Vec<Pair>> {
    // GLiNER2's flat policy maximizes total confidence separately for
    // each label. A greedy longest-span selection changes predictions.
    pairs.sort_by_key(|p| (p.end, p.start));
    let mut best = vec![(0.0, Vec::<Pair>::new())];
    for (i, pair) in pairs.iter().enumerate() {
        let before = pairs.get(..i).ok_or("interval index")?;
        let cut = before.partition_point(|p| p.end <= pair.start);
        let (score, chosen) = best.get(cut).ok_or("interval predecessor")?;
        let mut with = (*score + f64::from(pair.score), chosen.to_vec());
        with.1.push(*pair);
        let without = best.last().ok_or("empty interval table")?;
        let next = if prefer(&with, without) {
            with
        } else {
            (without.0, without.1.to_vec())
        };
        best.push(next);
    }
    let mut selected = best.pop().ok_or("missing selection")?.1;
    selected.sort_by(rank);
    Ok(selected)
}

fn candidates(
    indices: &[i64],
    valid: &[bool],
    scores: &[f32],
    threshold: f32,
) -> Result<Vec<Pair>> {
    if valid.len() != scores.len() || indices.len() != 2 * scores.len() {
        return Err("candidate count".into());
    }
    let mut pairs = Vec::new();
    let (pairs_by_index, _) = indices.as_chunks::<2>();
    for (([start, end], &use_pair), &logit) in pairs_by_index.iter().zip(valid).zip(scores) {
        if !logit.is_finite() {
            return Err("invalid score".into());
        }
        let score = 1.0 / (1.0 + (-logit).exp());
        if use_pair && score >= threshold {
            if start >= end {
                return Err("inverted pair".into());
            }
            pairs.push(Pair {
                start: usize::try_from(*start)?,
                end: usize::try_from(*end)?,
                score,
            });
        }
    }
    Ok(pairs)
}

fn byte_span(label: usize, pair: Pair, offsets: &[(usize, usize)]) -> Result<Span> {
    let interval = offsets.get(pair.start..pair.end).ok_or("span bounds")?;
    let start = interval.first().ok_or("empty span")?.0;
    let end = interval.last().ok_or("empty span")?.1;
    Ok(Span { label, start, end })
}

pub fn decode(
    outputs: &SessionOutputs<'_>,
    offsets: &[(usize, usize)],
    settings: &super::Settings,
) -> Result<Vec<Span>> {
    let (i_shape, indices) = outputs
        .get("indices")
        .ok_or("indices")?
        .try_extract_tensor::<i64>()?;
    let (v_shape, valid) = outputs
        .get("valid")
        .ok_or("valid")?
        .try_extract_tensor::<bool>()?;
    let (l_shape, logits) = outputs
        .get("logits")
        .ok_or("logits")?
        .try_extract_tensor::<f32>()?;
    let (n_shape, null) = outputs
        .get("null_logits")
        .ok_or("null")?
        .try_extract_tensor::<f32>()?;
    let q = i64::try_from(settings.labels.len())?;
    if **i_shape != [1, 512, 2]
        || **v_shape != [1, 512]
        || **l_shape != [1, q, 512]
        || **n_shape != [1, q]
    {
        return Err("unexpected decoder shape".into());
    }
    if !null.iter().chain(logits).all(|x| x.is_finite()) {
        return Err("non-finite decoder result".into());
    }
    let mut spans = Vec::new();
    let (rows, _) = logits.as_chunks::<512>();
    for (label, (&abstain, scores)) in null.iter().zip(rows).enumerate() {
        if 1.0 / (1.0 + (-abstain).exp()) > 0.5 {
            continue;
        }
        let pairs = candidates(indices, valid, scores, settings.threshold)?;
        for pair in flat(pairs)? {
            let span = byte_span(label, pair, offsets)?;
            if span.start < span.end {
                spans.push(span);
            }
        }
    }
    Ok(spans)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flat_maximizes_the_sum_and_ties_prefer_more_mentions() -> Result<()> {
        let a = Pair {
            start: 0,
            end: 1,
            score: 0.5,
        };
        let b = Pair {
            start: 1,
            end: 3,
            score: 0.5,
        };
        let whole = Pair {
            start: 0,
            end: 3,
            score: 0.96,
        };
        assert_eq!(flat(vec![whole, a, b])?, vec![a, b]);
        assert_eq!(flat(vec![Pair { score: 1., ..whole }, a, b])?, vec![a, b]);
        let earlier = Pair {
            start: 0,
            end: 2,
            score: 0.5,
        };
        assert_eq!(flat(vec![b, earlier])?, vec![earlier]);
        Ok(())
    }

    #[test]
    fn threshold_is_inclusive_and_masks_are_obligatory() -> Result<()> {
        let found = candidates(&[0, 1, 0, 2], &[true, false], &[0., 9.], 0.5)?;
        assert_eq!(
            found,
            vec![Pair {
                start: 0,
                end: 1,
                score: 0.5
            }]
        );
        assert!(candidates(&[0, 1], &[true], &[f32::NAN], 0.5).is_err());
        assert!(candidates(&[1, 1], &[true], &[1.], 0.5).is_err());
        assert!(candidates(&[0, 1], &[true], &[-0.01], 0.5)?.is_empty());
        Ok(())
    }
}
