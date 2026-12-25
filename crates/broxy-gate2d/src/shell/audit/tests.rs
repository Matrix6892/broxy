use super::*;

#[test]
fn mixed_masks_count_only_exact_original_ranges() -> Result<()> {
    let guard = actor(None)?;
    let client = guard.client();
    let text = "CVV 078 и ИНН 7707083893, токен: ".to_owned() + &"ab".repeat(32);
    let mut gold = Vec::new();
    for (prefix, n) in [("CVV ", 3), ("ИНН ", 10), ("токен: ", 64)] {
        let start = text.find(prefix).ok_or("synthetic prefix")? + prefix.len();
        gold.push(start..start + n);
    }
    let sample = Sample { text, gold };
    let (result, retained) = inspect_retained(&client, &sample, sample.text.as_bytes().to_vec())?;
    assert_eq!(result, Outcome::Protected);
    assert_eq!(retained, "CVV  и ИНН , токен: ".chars().count());
    Ok(())
}

#[test]
fn a_marker_cannot_claim_an_unrelated_or_partial_interval() -> Result<()> {
    let guard = actor(None)?;
    let client = guard.client();
    let bytes = client.redact_outbound_text(b"CVC 123".to_vec())?;
    let out = std::str::from_utf8(&bytes)?;
    assert!(measure_masks(&client, "CVC 123x", out).is_err());
    assert!(measure_masks(&client, "CVC 123", &format!("{out}x")).is_err());
    assert!(measure_masks(&client, "CVC 123", &out.replace("CVC ", "CVC 1")).is_err());
    assert!(measure_masks(&client, out, out)?.is_empty());
    Ok(())
}

#[test]
fn reveal_only_the_missing_ordinal_even_for_partial_coverage() -> Result<()> {
    let guard = actor(None)?;
    let client = guard.client();
    let text = "CVV 018 либо тест";
    for boundary in [7, 8] {
        let sample = Sample {
            text: text.to_owned(),
            gold: vec![4..boundary, 9..text.len()],
        };
        let result = inspect_coverage(&client, &sample, text.as_bytes().to_vec())?;
        assert!(result.outcome == Outcome::Leak);
        assert_eq!(
            result.missing,
            if boundary == 7 { vec![1] } else { vec![0, 1] }
        );
    }
    Ok(())
}
