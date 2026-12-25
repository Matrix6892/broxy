use crate::{
    Failure, Result,
    domain::ocr_profile::OcrProfile,
    shell::forms_bench::{FormsBenchArgs, parse_forms_args},
};
use std::ffi::OsString;

fn parse(extra: &[&str]) -> Result<FormsBenchArgs> {
    let base = [
        "--forms-dir",
        "/forms",
        "--socket",
        "/gate",
        "--models-dir",
        "/models",
        "--runtime",
        "/runtime",
    ];
    parse_forms_args(
        base.into_iter()
            .chain(extra.iter().copied())
            .map(OsString::from),
    )
}

#[test]
fn strict_by_default_and_dense_only_by_opt_in() -> Result<()> {
    assert_eq!(OcrProfile::default(), OcrProfile::Strict);
    assert_eq!(parse(&[])?.ocr_profile, OcrProfile::Strict);
    assert_eq!(
        parse(&["--ocr-profile", "strict"])?.ocr_profile,
        OcrProfile::Strict
    );
    assert_eq!(
        parse(&["--ocr-profile", "dense-form"])?.ocr_profile,
        OcrProfile::DenseForm
    );
    assert_eq!(OcrProfile::Strict.name(), "strict");
    assert_eq!(OcrProfile::DenseForm.name(), "dense_form");
    Ok(())
}

#[test]
fn reject_ambiguous_missing_or_unknown_profile() {
    for args in [
        &["--ocr-profile"][..],
        &["--ocr-profile", "dense_form"],
        &["--ocr-profile", "unknown"],
        &["--ocr-profile", "strict", "--ocr-profile", "dense-form"],
    ] {
        assert!(matches!(parse(args), Err(Failure::Usage)));
    }
}

#[test]
fn exact_input_thresholds() {
    for (profile, line, character, ratio) in [
        (OcrProfile::Strict, 0.55, 0.35, 0.25),
        (OcrProfile::DenseForm, 0.0, 0.0, 1.0),
    ] {
        let gate = profile.gate();
        assert_eq!(gate.min_median_conf, 0.78);
        assert_eq!(gate.min_line_conf, line);
        assert_eq!(gate.min_char_conf, character);
        assert_eq!(gate.max_low_conf_ratio, ratio);
        assert_eq!(gate.min_sharpness, 35.0);
    }
}
