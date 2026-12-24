use broxy_proxy::{Gate2Decision, verify_gate2_v1_response};

fn decide(text: &str, needle: &str) -> Result<Gate2Decision, &'static str> {
    let start = text.find(needle).ok_or("fixture")?;
    let reply = serde_json::json!({
        "protocol":"broxy.gate2.v1","request_id":"test","verdict":"sensitive",
        "spans":[{"text":needle,"start_byte":start,"end_byte":start + needle.len()}]
    });
    Ok(verify_gate2_v1_response("test", text, &reply.to_string()))
}

#[test]
fn protected_interiors_and_repeats_are_atomic() -> Result<(), &'static str> {
    let handle = ["{{", "ref:sec_abcdef12", "}}"].concat();
    for (text, needle) in [
        (handle.to_owned(), "abcdef"),
        (format!("abcdef {handle}"), "abcdef"),
        ("Пример @P123".to_owned(), "P12"),
        ("17 и @M17".to_owned(), "17"),
    ] {
        assert!(matches!(
            decide(&text, needle)?,
            Gate2Decision::FailClosed(_)
        ));
    }
    Ok(())
}

#[test]
fn nearby_text_and_overlapping_repeats() -> Result<(), &'static str> {
    let Gate2Decision::RedactSpans(spans) = decide("@P1 абаба", "аба")? else {
        return Err("expected redaction");
    };
    let [span] = spans.as_slice() else {
        return Err("expected one span");
    };
    assert_eq!(span.start_byte, 4);
    assert_eq!(span.end_byte, "@P1 абаба".len());
    Ok(())
}

#[test]
fn invented_class_is_not_a_person() {
    let reply = serde_json::json!({
        "protocol":"broxy.gate2.v1","request_id":"test","verdict":"sensitive",
        "spans":[{"text":"x","start_byte":0,"end_byte":1,"kind":"invented"}]
    });
    assert!(matches!(
        verify_gate2_v1_response("test", "x", &reply.to_string()),
        Gate2Decision::FailClosed(_)
    ));
}

#[test]
fn alias_interiors_are_protected_next_to_punctuation() -> Result<(), &'static str> {
    for prefix in ['O', 'I', 'P', 'M', 'A', 'H'] {
        for punctuation in [".", "—", "»", "…"] {
            let text = format!("«@{prefix}47{punctuation}");
            assert!(matches!(decide(&text, "47")?, Gate2Decision::FailClosed(_)));
        }
    }
    assert!(matches!(
        decide("«@X47»", "47")?,
        Gate2Decision::RedactSpans(_)
    ));
    Ok(())
}
