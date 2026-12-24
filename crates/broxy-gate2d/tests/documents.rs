use broxy_gate2d::{
    domain::corpus::{synth, validate},
    shell::documents::Prose,
};
#[test]
fn missing_tokenizer_rejects_documents() {
    let missing = std::path::Path::new("/dev/null/not-a-tokenizer");
    assert!(Prose::load(missing, missing).is_err());
}
#[test]
fn pair_prefix_is_independent_of_the_label() -> broxy_gate2d::shell::Result<()> {
    let mut markers = 0;
    for seed in 1..100 {
        let a = synth("Письмо для <person|{dat}>.", "pair-a".into(), seed)?;
        let c = synth("Письмо для {dat}.", "pair-c".into(), seed)?;
        validate(&a)?;
        validate(&c)?;
        assert_eq!(a.text, c.text);
        assert_eq!(a.gold_spans.len(), 1);
        assert!(c.gold_spans.is_empty());
        markers += usize::from(!c.text.starts_with("Письмо"));
    }
    assert!(markers > 0);
    Ok(())
}
