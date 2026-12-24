//! Artificial cases only.

use super::{Cause, Result, assess, confident, model::Prediction};

const FIXTURE: &str = include_str!("../../../../tools/gate2_lab/quality4/fixture.jsonl");

#[test]
fn groups_are_atomic_and_rejected_rows_never_enter_the_index() -> Result<()> {
    let audit = assess(FIXTURE)?;
    let r = audit.report;
    assert_eq!((r.input_rows, r.groups, r.pairs), (18, 14, 4));
    assert_eq!(
        (r.accepted_rows, r.flagged_rows, r.flagged_groups),
        (8, 10, 7)
    );
    assert_eq!(r.prediction_lines, [1, 2, 5, 10, 13, 14, 16, 18]);
    assert_eq!(r.groups_by_reason.get(&Cause::Invalid), Some(&3));
    assert_eq!(r.groups_by_reason.get(&Cause::PairLabels), Some(&1));
    assert_eq!(r.groups_by_reason.get(&Cause::IncompletePair), Some(&1));
    assert_eq!(r.groups_by_reason.get(&Cause::ExactDuplicate), Some(&1));
    assert_eq!(r.groups_by_reason.get(&Cause::NearDuplicate), Some(&1));
    let [a, b, _, _, c, d, e, f] = r.prediction_folds.as_slice() else {
        return Err("unexpected prediction count".into());
    };
    assert_eq!((a, c, e), (b, d, f));
    assert!(r.prediction_folds.iter().any(|fold| fold != a));
    Ok(())
}

#[test]
fn cli_preserves_bytes_is_repeatable_and_refuses_existing_output() -> Result<()> {
    use std::fs;
    let root = std::env::temp_dir().join(format!("quality4-{}", std::process::id()));
    fs::create_dir(&root)?;
    let input = root.join("input.jsonl");
    let first = root.join("first");
    let second = root.join("second");
    let raw = format!("  {}", FIXTURE.trim_end().replace('\n', "\r\n"));
    fs::write(&input, &raw)?;
    crate::run(&input, &first)?;
    crate::run(&input, &second)?;
    assert!(crate::run(&input, &first).is_err());
    let expected: String = raw
        .split_inclusive('\n')
        .enumerate()
        .filter(|(i, _)| [0, 1, 4, 9, 12, 13, 15, 17].contains(i))
        .map(|(_, s)| s)
        .collect();
    assert_eq!(fs::read_to_string(first.join("accepted.jsonl"))?, expected);
    for name in [
        "accepted.jsonl",
        "flagged.jsonl",
        "predictions.jsonl",
        "report.json",
    ] {
        assert_eq!(fs::read(first.join(name))?, fs::read(second.join(name))?);
        fs::remove_file(first.join(name))?;
        fs::remove_file(second.join(name))?;
    }
    fs::remove_dir(first)?;
    fs::remove_dir(second)?;
    fs::remove_file(input)?;
    fs::remove_dir(root)?;
    Ok(())
}

#[test]
fn normalized_duplicates_and_punctuation_controls() -> Result<()> {
    let mut input = String::new();
    for (i, text) in ["ЁЛКА? 1", "елка... 1", "ёлка 2", "!", "."]
        .iter()
        .enumerate()
    {
        let row = serde_json::json!({
            "id": format!("control-{i}"), "text": text,
            "gold_spans": [], "must_preserve": []
        });
        input.push_str(&format!("{row}\n"));
    }
    let report = assess(&input)?.report;
    assert_eq!(report.prediction_lines, [1, 3, 4, 5]);
    assert_eq!(report.groups_by_reason.get(&Cause::NearDuplicate), Some(&1));
    assert!(report.labels.suspicious_indices.is_empty());
    Ok(())
}

#[test]
fn near_ties_are_removed_only_from_the_final_cleanlab_mask() -> Result<()> {
    let rows = [(0, 0.8), (1, 0.2), (1, 0.4999999)].map(|(y, p)| Prediction {
        id: String::new(),
        y,
        probs: [1.0 - p, p],
    });
    let summary = confident::summarize(&rows)?;
    assert_eq!(summary.off_diagonal_indices, [0, 1, 2]);
    assert_eq!(summary.suspicious_indices, [0, 1]);
    Ok(())
}

#[test]
fn only_strong_corroborated_errors_drop_the_whole_pair() -> Result<()> {
    let input = r#"{"id":"pair-one","text":"Письмо в Синий Квадрат","gold_spans":[],"must_preserve":[]}
{"id":"pair-two","text":"Другой адресат Круг","gold_spans":[{"substring":"Круг","kind":"person"}],"must_preserve":[]}
{"id":"a","text":"Встреча Синий Квадрат","gold_spans":[{"substring":"Синий Квадрат","kind":"person"}],"must_preserve":[]}
{"id":"b","text":"Синий Квадрат дома","gold_spans":[{"substring":"Синий Квадрат","kind":"person"}],"must_preserve":[]}
{"id":"c","text":"Автор Синий Квадрат","gold_spans":[{"substring":"Синий Квадрат","kind":"person"}],"must_preserve":[]}"#;
    let mut groups = super::collect(input)?;
    let samples = super::samples(&groups)?;
    let rows = samples
        .iter()
        .map(|(_, c)| Prediction {
            id: c.id.to_owned(),
            y: usize::from(!c.gold_spans.is_empty()),
            probs: [0.1, 0.9],
        })
        .collect();
    let mut forecast = super::model::Forecast {
        rows,
        folds: vec![0, 0, 1, 2, 3],
        neutral_folds: Vec::new(),
    };
    let weak = confident::review(&samples, &forecast)?;
    assert_eq!(weak.suspicious_indices, [0]);
    assert!(weak.obvious_indices.is_empty());
    forecast.rows.first_mut().ok_or("prediction")?.probs = [0.005, 0.995];
    *forecast.folds.last_mut().ok_or("training fold")? = 0;
    assert!(
        confident::review(&samples, &forecast)?
            .obvious_indices
            .is_empty()
    );
    *forecast.folds.last_mut().ok_or("training fold")? = 3;
    let strong = confident::review(&samples, &forecast)?;
    assert_eq!(strong.obvious_indices, [0]);
    confident::apply(&mut groups, &strong);
    let r = super::summarize(input, &groups, &forecast, strong);
    assert_eq!(
        (r.accepted_rows, r.flagged_rows, r.prediction_rows),
        (3, 2, 5)
    );
    assert_eq!(r.groups_by_reason.get(&Cause::MissingGold), Some(&1));
    assert_eq!(r.prediction_lines, [1, 2, 3, 4, 5]);
    Ok(())
}

#[test]
fn changing_held_out_labels_does_not_change_their_predictions() -> Result<()> {
    let mut input = String::new();
    for word in [
        "круг",
        "овал",
        "квадрат",
        "угол",
        "луч",
        "точка",
        "ромб",
        "куб",
        "дуга",
        "ось",
    ] {
        for (label, prefix) in [("s", "закрытый контакт"), ("o", "открытый каталог")]
        {
            let mut gold = Vec::new();
            if label == "s" {
                gold.push(serde_json::json!({"substring": "контакт", "kind": "person"}));
            }
            let row = serde_json::json!({
                "id": format!("pair-{word}-{label}"), "text": format!("{word} {prefix}"),
                "gold_spans": gold, "must_preserve": []
            });
            input.push_str(&format!("{row}\n"));
        }
    }
    let audit = assess(&input)?;
    assert_eq!(audit.predictions.len(), 20);
    for p in &audit.predictions {
        assert!(*p.probs.get(p.y).ok_or("label")? > 0.7);
    }
    let mut groups = super::collect(&input)?;
    let pair = groups.first_mut().ok_or("pair")?;
    let [left, right] = pair.rows.as_mut_slice() else {
        return Err("missing contrast".into());
    };
    let pos = left.case.as_mut().map_err(|reason| *reason)?;
    let neg = right.case.as_mut().map_err(|reason| *reason)?;
    std::mem::swap(&mut pos.gold_spans, &mut neg.gold_spans);
    neg.gold_spans.first_mut().ok_or("label")?.substring = "каталог".to_owned();
    let swapped = super::model::predict(&super::samples(&groups)?)?;
    assert_eq!(audit.report.prediction_folds, swapped.folds);
    for (before, after) in audit.predictions.iter().zip(&swapped.rows).take(2) {
        assert_ne!(before.y, after.y);
        assert_eq!(before.probs, after.probs);
    }
    Ok(())
}

#[test]
fn malformed_input_and_too_many_rows_do_not_create_a_partial_batch() {
    assert!(assess("{").is_err());
    assert!(assess("").is_err());
    assert!(assess(&FIXTURE.repeat(278)).is_err());
}

#[test]
fn one_held_out_group_cannot_teach_itself() -> Result<()> {
    let pair = FIXTURE.lines().take(2).collect::<Vec<_>>().join("\n");
    let audit = assess(&pair)?;
    assert_eq!(audit.report.accepted_rows, 2);
    assert_eq!(audit.report.neutral_folds, [0]);
    assert!(audit.report.labels.suspicious_indices.is_empty());
    for row in audit.predictions {
        assert_eq!(row.probs, [0.5, 0.5]);
    }
    Ok(())
}

#[test]
fn quiet_negative_disagreement_goes_to_review() -> Result<()> {
    let rows = [
        (0, 0.1),
        (0, 0.96),
        (0, 0.51),
        (1, 0.95),
        (1, 0.06),
        (1, 0.9),
    ]
    .map(|(y, p)| Prediction {
        id: String::new(),
        y,
        probs: [1.0 - p, p],
    });
    let summary = confident::summarize(&rows)?;
    assert_eq!(summary.raw_confident_counts, [[2, 1], [1, 2]]);
    assert_eq!(summary.off_diagonal_indices, [1, 4]);
    assert_eq!(summary.suspicious_indices, [1, 4]);
    assert!(summary.obvious_indices.is_empty());
    Ok(())
}
