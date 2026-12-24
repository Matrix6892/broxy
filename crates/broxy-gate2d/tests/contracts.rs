use broxy_gate2d::domain::{corpus::*, score::Score, vault::*, wire::*};
use broxy_proxy::{Gate2Decision, Gate2Request, verify_gate2_v1_response};

#[test]
fn cyrillic_repeats_are_verified_and_handles_atomic() -> Result<(), &'static str> {
    let req = Gate2Request::new("a".into(), "Ира @P123 Ира".into());
    let run = |s: &str| {
        response(
            &req,
            &[Hit {
                substring: s.into(),
                kind: Kind::Person,
            }],
        )
    };
    let wire = run("Ира")?;
    let Gate2Decision::RedactSpans(s) = verify_gate2_v1_response("a", &req.text, &wire) else {
        return Err("spans");
    };
    assert_eq!(s.len(), 2);
    assert_eq!(s.first().ok_or("first result")?.end_byte, 6);
    assert!(run("Игорь").is_err());
    assert!(run("123").is_err());
    assert!(run("").is_err());
    let mut rejected = Score::default();
    for part in ["Игорь", "123"] {
        rejected.rejected(run(part).err().ok_or("unexpected acceptance")?);
    }
    assert_eq!(rejected.rejected_armor, 1);
    assert_eq!(rejected.rejected_hallucination, 1);
    Ok(())
}

#[test]
fn generated_cases_and_legacy_offsets() -> Result<(), &'static str> {
    let c = synth("Автор <person|{fio}>", "c".into(), 111)?;
    validate(&c)?;
    assert!(!c.text.contains("{fio}"));
    assert!(synth("Ошибка <other|Ира>", "d".into(), 73).is_err());
    for line in include_str!("../../../tools/gate2_eval/ru_gray_zone_corpus.jsonl").lines() {
        validate(&decode(line)?)?;
    }
    Ok(())
}

#[test]
fn block_costs_utility_and_partial_detection_leaks() -> Result<(), &'static str> {
    let c = synth("Автор <person|{fio}>", "c".into(), 111)?;
    let mut s = Score::default();
    s.add(&c, &Gate2Decision::Safe);
    s.add(&c, &Gate2Decision::FailClosed("unknown"));
    assert_eq!((s.leaks, s.blocks, s.sensitive), (1, 1, 2));
    assert!(s.over_redactions > 0);
    Ok(())
}
#[test]
fn redirect_and_bank_never_automate() -> Result<(), &'static str> {
    let items = [
        Record {
            group: 1,
            site: Site::Live,
            account: Account::Bank,
            priority: Priority::Weak,
        },
        Record {
            group: 1,
            site: Site::Redirect,
            account: Account::Standard,
            priority: Priority::Old,
        },
        Record {
            group: 2,
            site: Site::Live,
            account: Account::Standard,
            priority: Priority::Compromised,
        },
    ];
    let plan = organize(&items);
    let [bank, redirect, pending] = plan.as_slice() else {
        return Err("expected three records");
    };
    assert_eq!(bank.duplicates, 1);
    assert_eq!(bank.action, Action::HumanReview);
    assert_eq!(redirect.action, Action::CheckSite);
    assert_eq!(pending.action, Action::PreparePending);
    Ok(())
}

#[test]
fn repeated_labels_cannot_assign_two_owners_to_one_character() -> Result<(), &'static str> {
    let bad = synth(
        "В <address|Заре> работает <employee|смотритель в Заре>.",
        "holdout-bad".into(),
        92,
    )?;
    assert!(validate(&bad).is_err());
    let good = synth(
        "В <address|Заре> работает <employee|смотритель> в <address|Заре>.",
        "holdout-good".into(),
        92,
    )?;
    validate(&good)?;
    Ok(())
}

#[test]
fn coverage_and_class_are_independent() -> Result<(), &'static str> {
    let case = synth("<patient|Лев>", "holdout-typed".into(), 42)?;
    for (kind, expected) in [(Kind::Patient, 1), (Kind::Person, 0)] {
        let req = Gate2Request::new(case.id.to_owned(), case.text.to_owned());
        let wire = response(
            &req,
            &[Hit {
                substring: "Лев".into(),
                kind,
            }],
        )?;
        let mut score = Score::default();
        score.add(
            &case,
            &verify_gate2_v1_response(&case.id, &case.text, &wire),
        );
        assert_eq!(
            (score.leaks, score.exact_boundaries, score.exact_with_class),
            (0, 1, expected)
        );
    }
    Ok(())
}

#[test]
fn overlaps_in_preserved_text_are_counted() -> Result<(), &'static str> {
    let case = Case {
        id: "gold".into(),
        text: "aaab".into(),
        gold_spans: vec![Hit {
            substring: "b".into(),
            kind: Kind::Person,
        }],
        must_preserve: vec!["aa".into()],
    };
    let req = Gate2Request::new("gold".into(), case.text.to_owned());
    let reply = response(
        &req,
        &[Hit {
            substring: "ab".into(),
            kind: Kind::Person,
        }],
    )?;
    let mut score = Score::default();
    score.add(&case, &verify_gate2_v1_response("gold", &case.text, &reply));
    assert_eq!(score.over_redactions, 1);
    Ok(())
}
