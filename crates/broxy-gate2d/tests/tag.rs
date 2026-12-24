use broxy_gate2d::domain::tag::tag;
#[test]
fn utf8_and_whitespace() -> Result<(), &'static str> {
    let yes = [0., 1., 0., 0., 0., 0.];
    let no = [1., 0., 0., 0., 0., 0.];
    let hits = tag("Я Ян.", &[(0, 2), (3, 7), (7, 8)], &[yes, yes, no].concat())?;
    assert_eq!(hits.first().ok_or("first result")?.substring, "Я Ян");
    assert!(tag("Я", &[(0, 1)], &yes).is_err());
    assert!(tag("Я", &[(0, 2)], &[f32::NAN; 6]).is_err());
    assert!(tag("Я", &[(0, 2)], &no[..5]).is_err());
    Ok(())
}

#[test]
fn split_beginnings_and_abstain_on_risk_disagreement() -> Result<(), &'static str> {
    use broxy_gate2d::domain::tag::Policy;
    let policy=Policy::parse(br#"{"format":"bio-v2","classes":["outside","person","address","patient","employee","commercial_secret"],"max_len":512,"threshold":0.5,"margin":0.04}"#)?;
    let mut begin = [0.; 11];
    begin[1] = 10.;
    let offsets = [(0, 2), (2, 7)];
    let scores = [begin, begin].concat();
    let spans = policy.decode("Я Ян", &offsets, &scores, &[0., 8.])?;
    assert_eq!(spans.len(), 2);
    assert_eq!(spans.get(1).ok_or("second result")?.substring, "Ян");
    assert!(policy.decode("Я Ян", &offsets, &scores, &[0., 0.]).is_err());
    assert!(policy.decode("Я Ян", &offsets, &scores, &[8., 0.]).is_err());
    assert!(Policy::parse(b"{}").is_err());
    Ok(())
}

#[test]
fn bpe_shares_one_multibyte_character_but_cannot_rewind() -> Result<(), &'static str> {
    use broxy_gate2d::domain::tag::Policy;
    let policy=Policy::parse(br#"{"format":"bio-v2","classes":["outside","person","address","patient","employee","commercial_secret"],"max_len":512,"threshold":0.5,"margin":0.04}"#)?;
    let mut begin = [0.; 11];
    let mut inside = [0.; 11];
    begin[1] = 10.;
    inside[2] = 10.;
    let scores = [begin, inside].concat();
    let decode = |text, offsets| policy.decode(text, offsets, &scores, &[0., 8.]);
    let hits = decode("Ян", &[(0, 2), (0, 4)])?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits.first().ok_or("first result")?.substring, "Ян");
    let mut outside = [0.; 11];
    outside[0] = 10.;
    let split = policy.decode(
        "Ян",
        &[(0, 2), (0, 4)],
        &[outside, begin].concat(),
        &[0., 8.],
    )?;
    assert_eq!(split.first().ok_or("first result")?.substring, "Ян");
    assert!(decode("Яна", &[(0, 4), (0, 6)]).is_err());
    assert!(decode("AB", &[(0, 1), (0, 2)]).is_err());
    assert!(decode("Яна", &[(2, 6), (0, 2)]).is_err());
    Ok(())
}

#[test]
fn conflicting_labels_on_the_same_scalar_keep_patient() -> Result<(), &'static str> {
    use broxy_gate2d::domain::{tag::Policy, wire::Kind};
    const DATA:&[u8] = br#"{"format":"bio-v2","classes":["outside","person","address","patient","employee","commercial_secret"],"max_len":512,"threshold":0.5,"margin":0.04}"#;
    let policy = Policy::parse(DATA)?;
    let mut person = [0.; 11];
    let mut patient = [0.; 11];
    person[1] = 9.;
    patient[5] = 9.;
    for scores in [[person, patient], [patient, person]] {
        let hits = policy.decode("Я", &[(0, 2), (0, 2)], &scores.concat(), &[0., 8.])?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits.first().ok_or("empty")?.kind, Kind::Patient);
    }
    Ok(())
}
