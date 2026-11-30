use super::*;
use regex_automata::meta::Regex;

// Independent compatibility grammar from the original batch scanner.
const STRUCTURED_SECRET_PATTERNS: &[&str] = &[
    r"\b(?:sk-ant-api[0-9A-Za-z_-]{16,}|sk-proj-[0-9A-Za-z_-]{16,}|sk-[0-9A-Za-z_-]{20,}|sk_(?:live|test)_[0-9A-Za-z]{16,}|rk_(?:live|test)_[0-9A-Za-z]{16,}|gh[pousr]_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[bporas]-[0-9A-Za-z-]{10,}|glpat-[0-9A-Za-z_-]{20,}|hf_[0-9A-Za-z]{20,}|npm_[0-9A-Za-z]{20,}|pypi-[0-9A-Za-z_-]{20,}|SG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,})\b",
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
    r#"(?i-u:postgres|postgresql|mysql|mongodb\+srv|mongodb|rediss|redis|amqps|amqp)://[^:\s/"]*:[^@\s/"]+@[^\s"',;|]+"#,
];

const BEARER_PATTERN: &str = r"(?i)\b(?:Bearer|Basic)[ \t]+([A-Za-z0-9._~+/=-]*(?:\{\{ref:[^}\s]+\}\}[A-Za-z0-9._~+/=-]*)+|[A-Za-z0-9._~+/=-]{16,})";

const KV_SECRET_PATTERN: &str = r#"(?i)(?:\b(?:authorization|password|passwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|token)["'][ \t\r\n]*[:=][ \t\r\n]*|\b(?:authorization|password|passwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|token)[ \t]*[:=][ \t]*)(?:"((?:[^"\\\r\n]|\\.){8,})|'([^'\r\n]{8,})|([^\s"';,}\]]{8,}))"#;

#[test]
fn prefilters_never_drop_any_direct_regex_match_including_unicode_case_folding() {
    let engine_res = ScannerEngine::new();
    assert!(engine_res.is_ok(), "ScannerEngine::new failed");
    let Ok(engine) = engine_res else {
        return;
    };
    let policy = ScanPolicy::default();
    let samples = [
        "Authorization: Bearer\tTabSecretToken123456789",
        "Authorization: Ba\u{017F}ic\tQWxhZGRpbjpvcGVuIHNlc2FtZQ==",
        "privatekey = testdata",
        "private_key = testdata",
        "private-key = testdata",
        "to\u{212A}en = testdata",
        "pa\u{017F}\u{017F}word = testdata",
        "api\u{212A}ey = testdata",
        "client\u{017F}ecret = testdata",
        "xoxo-1234567890abcdef",
        r#"password="red fox sleeps""#,
        r#""password":"my_low_entropy_pass""#,
        "\"password\"\n:\n  \"my_low_entropy_pass\"",
        "password='red fox sleeps'",
        "REDIS://:my_low_entropy_pass@cache.example:6379/0",
        "redis://:pa'ss@cache.example:6379/0",
    ];

    let structured = Regex::new_many(STRUCTURED_SECRET_PATTERNS).expect("legacy structured");
    let bearer = Regex::new(BEARER_PATTERN).expect("legacy bearer");
    let kv = Regex::new(KV_SECRET_PATTERN).expect("legacy KV");
    for sample in samples {
        let mut expected_spans: Vec<(usize, usize)> = Vec::new();
        for m in structured.find_iter(sample) {
            expected_spans.push((m.start(), m.end()));
        }
        for caps in bearer.captures_iter(sample) {
            if let Some(g) = caps.get_group(1) {
                expected_spans.push((g.start, g.end));
            }
        }
        for caps in kv.captures_iter(sample) {
            if let Some(g) = caps
                .get_group(1)
                .or_else(|| caps.get_group(2))
                .or_else(|| caps.get_group(3))
            {
                expected_spans.push((g.start, g.end));
            }
        }
        assert!(!expected_spans.is_empty(), "fixture should match regex: {sample}");
        let actual = engine.find_spans(sample, &policy);
        for (es, ee) in expected_spans {
            let covered = actual.iter().any(|s| s.start <= es && s.end >= ee);
            assert!(
                covered,
                "prefilter dropped direct regex span ({es}..{ee}) for `{sample}` -> {actual:?}"
            );
        }
    }
}
