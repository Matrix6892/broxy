//! The generator assigns ownership before rendering. Neither side of this oracle calls a detector.
use broxy_scanner::{ScanPolicy, ScannerEngine, StreamScanner, domain::stream::redact_whole, redact_text};
use broxy_vault::{RefHandle, RefKind, SessionSalt, Vault, VaultConfig, VaultError};
use proptest::prelude::*;
use std::sync::OnceLock;

#[derive(Clone, Debug)]
enum Interval {
    Public(String),
    Secret(RefKind, String),
    ExistingHandle(String),
}
use Interval::{ExistingHandle, Public, Secret};
use RefKind::{Jwt, Pem};
fn public(s: &str) -> Interval {
    Public(s.into())
}
fn secret(s: &str) -> Interval {
    Secret(RefKind::Secret, s.into())
}
fn hole() -> Interval {
    ExistingHandle("{{ref:env_a31f}}".into())
}
fn source(parts: &[Interval]) -> String {
    parts
        .iter()
        .map(|p| match p {
            Public(s) | Secret(_, s) | ExistingHandle(s) => s.as_str(),
        })
        .collect()
}
fn engine() -> &'static ScannerEngine {
    static ENGINE: OnceLock<ScannerEngine> = OnceLock::new();
    ENGINE.get_or_init(|| ScannerEngine::new().expect("compile scanner"))
}
fn record() -> impl Strategy<Value = Vec<Interval>> {
    prop_oneof![
        ("[a-z]{2,8}", 2000u16..2100, 1u8..13, 1u8..29).prop_map(|(word, y, m, d)| vec![Public(format!(
            "π | git=yes | br=feature/{word}-build-{y}{m:02}{d:02}|sha=169a7dfe"
        ))]),
        ("[A-Z0-9]{8}", any::<bool>()).prop_map(|(tail, b)| vec![
            public(if b { "branch=" } else { "br=" }),
            Secret(RefKind::Secret, format!("Zp2wAa9mFh7rVk4uSc6jYt0e{tail}==")),
            public("|sha=169a7dfe")
        ]),
        ("[a-z]{8,20}", "[a-f0-9]{4,12}").prop_map(|(value, id)| vec![
            public("{\"paſſword\"\r\n:\t\""),
            secret(&value),
            ExistingHandle(format!("{{{{ref:env_{id}}}}}")),
            secret(r#"élan \"fin\""#),
            public("\"}")
        ]),
        ("[a-z]{8,20}", "[A-Z0-9]{8,16}").prop_map(|(pass, sig)| vec![
            public("br="),
            Secret(RefKind::Secret, format!("ReDiS://:{pass}'x@cache.example/1")),
            public("|branch="),
            Secret(Jwt, format!("eyJaaaaaaaa.eyJbbbbbbbb.{sig}"))
        ]),
        Just(vec![
            public("password='"),
            secret("before "),
            Secret(Pem, "-----BEGIN PRIVATE KEY-----bytes-----END PRIVATE KEY-----".into()),
            secret(" after"),
            public("'")
        ]),
        Just(vec![public("token="), secret("lowentropy"), public("|sha=169a7dfe")]),
        Just(vec![public("α Bearer "), secret("abcdefghijklmnop"), public("!公開 "), hole()]),
    ]
}

fn check(parts: &[Interval], cuts: &[usize], streaming: bool) -> Result<(), TestCaseError> {
    let input = source(parts);
    let mut stored = Vec::new();
    let mut put = |kind, data: &[u8]| {
        let h = RefHandle::build(kind, &format!("{:08x}", stored.len()), data)?;
        stored.push((h.clone(), data.to_vec()));
        Ok(h)
    };
    let policy = ScanPolicy::default();
    let actual = if streaming {
        let mut scanner = StreamScanner::new();
        let mut wire = String::new();
        let mut start = 0;
        let mut offsets = cuts.to_vec();
        offsets.sort_unstable();
        for end in offsets.into_iter().chain(std::iter::once(input.len())) {
            let end = end.min(input.len());
            wire.push_str(&scanner.push_bytes(&input.as_bytes()[start..end], engine(), &policy, &mut put)?);
            start = end;
        }
        wire.push_str(&scanner.flush(engine(), &policy, &mut put)?);
        wire
    } else {
        redact_whole(engine(), &policy, &input, &mut put)?
    };
    let mut expected = String::new();
    let mut writes = stored.into_iter();
    let mut suppressed = None;
    let mut after_hole = false;
    for part in parts {
        match part {
            Public(s) => {
                expected.push_str(s);
                suppressed = None;
            }
            ExistingHandle(s) => {
                expected.push_str(s);
                after_hole = true;
            }
            Secret(kind, _) if after_hole && suppressed == Some(*kind) => { after_hole = false; }
            Secret(kind, s) => {
                after_hole = false;
                suppressed = None;
                let (handle, data) = writes.next().ok_or_else(|| TestCaseError::fail("missing store call"))?;
                prop_assert_eq!(handle.kind(), *kind);
                if streaming && s.len() >= 3840 {
                    prop_assert!(
                        !data.is_empty() && s.as_bytes().starts_with(&data),
                        "vaulted bytes must be an input prefix"
                    );
                    if data.len() < s.len() {
                        suppressed = Some(*kind);
                    }
                } else {
                    prop_assert_eq!(data.as_slice(), s.as_bytes(), "wrong stored interval");
                }
                expected.push_str(handle.as_str());
            }
        }
    }
    prop_assert!(writes.next().is_none(), "unexpected store call");
    prop_assert_eq!(actual, expected);
    Ok(())
}

fn both(parts: &[Interval], cuts: &[usize]) -> Result<(), TestCaseError> {
    check(parts, cuts, false)?;
    check(parts, cuts, true)
}

#[test]
fn pipe_and_unicode_delimiters_belong_to_the_public_inventory() -> Result<(), TestCaseError> {
    both(&[public("token="), secret("lowentropy"), public("|sha=169a7dfe")], &[3, 14])?;
    both(&[public("password="), secret("aëbcdefgh"), public("\u{a0}public")], &[11, 12])
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(48)))]
    #[test]
    fn labeled_documents(rows in prop::collection::vec(record(),1..10),
        padding in 0usize..512, cuts in prop::collection::vec(0usize..1800,0..80)) {
        let mut parts = vec![Public(" ".repeat(padding))];
        for row in rows { parts.extend(row); parts.push(public("\n")); }
        both(&parts, &cuts)?;
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(48)))]
    #[test]
    fn boundary_documents(delta in -1i32..=1, cuts in prop::collection::vec(0usize..17000,0..96),
        quote in any::<bool>(), eof in any::<bool>(), limit in prop::sample::select(vec![256i32,4096,16384])) {
        let n = usize::try_from(limit + delta)?;
        let parts = if limit == 16384 {
            let begin = "-----BEGIN PRIVATE KEY-----";
            let end = if eof { "" } else { "-----END PRIVATE KEY-----" };
            vec![Secret(Pem,format!("{begin}{}{end}", "P".repeat(n-begin.len()-end.len())))]
        } else {
            let head = if quote { "password=\"" } else { "password=" };
            let suffix = if eof { "" } else if quote { "\"|public" } else { "|public" };
            vec![public(head), Secret(RefKind::Secret, "x".repeat(n-head.len())), public(suffix)]
        };
        both(&parts,&cuts)?;
    }
}

#[test]
fn eof_in_each_leading_and_value_state() -> Result<(), TestCaseError> {
    for keyword in ["Bearer", "Basic", "token", "toKen", "\"password\""] {
        for suffix in ["", " ", "\t", ":", "=", "=\n", "=\"", "='"] {
            let input = format!("{keyword}{suffix}");
            both(&[Public(input)], &[1, 5, 7])?;
        }
    }
    let ws = " ".repeat(4352);
    for before in ["Bearer", "password", "password:", "\"password\"", "\"password\"\n:\r\n"] {
        both(&[Public(format!("{before}{ws}"))], &[255, 4096])?;
    }
    for (lead, value) in [
        ("token=", "unquotedvalue"),
        ("Bearer ", "abcdefghijklmnop"),
        ("token='", "single value"),
        ("token=\"", "double value"),
        ("token=\"", "pending escape\\"),
    ] {
        both(&[public(lead), secret(value)], &[1, 3, 7])?;
    }
    // Partial multi-part introductions are public at ordinary EOF. After overflow
    // their prefix was already committed and the stream remains fail-closed.
    for intro in ["redis://user:", "eyJaaaaaaaa.eyJ", "SG.aaaaaaaaaaaaaaaa."] {
        both(&[public(intro)], &[1, 4])?;
        let large = format!("{intro}{}", "x".repeat(4200));
        let kind = if intro.starts_with("eyJ") { Jwt } else { RefKind::Secret };
        check(&[Secret(kind, large)], &[255, 4096], true)?;
    }
    for parts in [
        vec![public("br="), secret("redis://u:p@host/path")],
        vec![Secret(Pem, "-----BEGIN PRIVATE KEY-----".into())],
        vec![Secret(Pem, format!("-----BEGIN PRIVATE KEY-----{}", "π".repeat(8300)))],
    ] {
        both(&parts, &[1, 255, 256, 257, 4095, 4096, 4097, 16383, 16384, 16385])?;
    }
    Ok(())
}

#[test]
fn every_limit_and_mid_scalar_cut() -> Result<(), TestCaseError> {
    for limit in [256usize, 4096, 16384] {
        for n in [limit - 1, limit, limit + 1] {
            let parts = vec![
                Public(format!("{}π", " ".repeat(n - 1))),
                public(" token="),
                secret("x中xx中xxx"),
                public("|sha=abc"),
            ];
            both(&parts, &[n - 1, n, n + 1])?;
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(24)))]
    #[test]
    fn rejected_store_is_terminal(fail_at in 0usize..5, cut in 1usize..600) {
        let parts = (0..6).flat_map(|_| [public("token="), secret("fixturevalue"), Public(" ".repeat(275))]).collect::<Vec<_>>();
        let input = source(&parts);
        let policy = ScanPolicy::default();
        let mut calls = 0;
        let mut put = |kind, raw: &[u8]| {
            calls += 1;
            if calls == fail_at + 1 { return Err(VaultError::Sealed); }
            RefHandle::build(kind,"a31f",raw)
        };
        let mut scanner = StreamScanner::new();
        let mut result = Ok(String::new());
        for chunk in input.as_bytes().chunks(cut) {
            result = scanner.push_bytes(chunk,engine(),&policy,&mut put);
            if result.is_err() { break; }
        }
        if result.is_ok() { result = scanner.flush(engine(),&policy,&mut put); }
        let cause = Err(broxy_scanner::ScannerError::Vault(VaultError::Sealed));
        prop_assert_eq!(result, cause.clone());
        prop_assert_eq!(scanner.push_bytes(b"next",engine(),&policy,&mut put),cause.clone());
        prop_assert_eq!(scanner.flush(engine(),&policy,&mut put),cause);
        prop_assert_eq!(calls,fail_at+1);
    }

    #[test]
    fn repeated_rows_with_zero_ttl(rows in 2usize..22, value in "[a-z]{8,24}", stride in 1usize..260) {
        let row = [public("git=yes | password="),secret(&value),public("|sha=169a7dfe\n")];
        let parts: Vec<_> = (0..rows).flat_map(|_| row.iter().cloned()).collect();
        let input = source(&parts);
        let fresh = || Vault::with_salt(VaultConfig {ttl_ms:0,..VaultConfig::default()},SessionSalt::from_bytes([91;32]));
        let mut oracle = fresh();
        let mut expected = String::new();
        for part in parts {
            match part {
                Secret(kind,s) => expected.push_str(oracle.put(kind,s.as_bytes(),1)?.as_str()),
                Public(s) | ExistingHandle(s) => expected.push_str(&s),
            }
        }
        let mut batch = fresh();
        prop_assert_eq!(redact_text(engine(),&ScanPolicy::default(),&mut batch,&input,1)?,expected.as_str());
        prop_assert_eq!(batch.stats(),oracle.stats());
        let mut vault = fresh();
        let mut scanner = StreamScanner::new();
        let mut out = String::new();
        let mut store = |k, bytes: &[u8]| vault.put(k,bytes,1);
        for chunk in input.as_bytes().chunks(stride) {
            out.push_str(&scanner.push_bytes(chunk,engine(),&ScanPolicy::default(),&mut store)?);
        }
        out.push_str(&scanner.flush(engine(),&ScanPolicy::default(),&mut store)?);
        prop_assert_eq!(out,expected);
        prop_assert_eq!(vault.stats(),oracle.stats());
    }
}

#[test]
fn late_holes_and_crossing_values_keep_their_owners() -> Result<(), TestCaseError> {
    for prefix in [16380usize, 16384, 16700] {
        let parts = [
            Secret(Pem, format!("-----BEGIN PRIVATE KEY-----{}", "x".repeat(prefix))),
            hole(),
            Secret(Pem, "payload-----END PRIVATE KEY-----".into()),
            public("|sha=1234"),
        ];
        both(&parts, &[255, 4096, 16383, 16384, 16385])?;
    }
    for n in [28, 4100] {
        let uri = format!("redis://user@name:{}'p,z@cache/db", "p".repeat(n));
        both(&[public("br="), secret(&uri), public("|end")], &[13, 256, 4095])?;
    }
    let nested = [
        public("password="),
        secret("outer.value.password="),
        public(" "),
        secret("inner_value"),
        public("|done"),
    ];
    both(&nested, &[12, 17])?;
    let quoted = [
        public("password=\""),
        secret("outer prefix "),
        Secret(Jwt, "eyJaaaaaaaa.eyJbbbbbbbb.cccccccc".into()),
        Secret(RefKind::Secret, format!(" {} hidden", "x".repeat(4300))),
        public("\"|done"),
    ];
    both(&quoted, &[245, 1024, 4096])?;
    Ok(())
}

#[test]
fn forced_cuts_preserve_original_word_boundaries() -> Result<(), TestCaseError> {
    for prev in ["x", "π"] {
        let text = format!("{}{prev}password=lowentropy{}", "x".repeat(3840 - prev.len()), "!".repeat(300));
        both(&[Public(text)], &[255, 256, 4095, 4096])?;
    }
    Ok(())
}

#[test]
fn eof_after_overflow_in_each_value_grammar() -> Result<(), TestCaseError> {
    let run = "x".repeat(4352);
    let cuts = [255, 256, 257, 4000, 4095, 4096, 4097, 4351];
    for lead in ["Bearer ", "token=", "password='", "password=\""] {
        both(&[public(lead), secret(&run)], &cuts)?;
    }
    both(&[public("password=\""), secret(&format!("{run}\\"))], &cuts)?;
    both(&[secret(&format!("redis://user:password@{run}"))], &cuts)?;

    // A batch can rule out a credential at EOF. A stream which already committed
    // a prefix cannot retract its handle while waiting for the missing component.
    for (kind, input) in [
        (RefKind::Secret, format!("redis://{run}")),
        (RefKind::Secret, format!("redis://{run}:")),
        (RefKind::Secret, format!("redis://user:{run}")),
        (RefKind::Secret, format!("redis://user:{run}@")),
        (Jwt, format!("eyJ{run}")),
        (Jwt, format!("eyJaaaaaaaa.eyJ{run}.")),
        (RefKind::Secret, format!("SG.{run}.")),
    ] {
        check(&[public(&input)], &cuts, false)?;
        check(&[Secret(kind, input)], &cuts, true)?;
    }
    Ok(())
}

#[test]
fn nested_introduction_crosses_oversized_outer_quote() -> Result<(), TestCaseError> {
    let outer = format!("{} password={}", "x".repeat(4300), " ".repeat(600));
    both(&[public("password='"), secret(&outer), public("'"), secret("ten red foxes"), public("'|end")],
        &[245, 4096, 4812])?;
    let crossing = format!("{} password=\"{}", "x".repeat(4300), "a".repeat(600));
    both(&[public("password='"), secret(&crossing), secret("'ten red foxes"), public("\"|end")],
        &[256, 4097, 4800])?;
    for padding in [30, 700, 4400] {
        let outer = format!("{} redis://user:{}", "x".repeat(4300), "p".repeat(padding));
        check(&[public("password='"), secret(&outer), public("'unfinished")], &[], false)?;
        check(&[public("password='"), secret(&format!("{outer}'unfinished"))], &[255, 4096], true)?;
    }
    Ok(())
}

#[test]
fn paired_delimiters_inside_a_bare_credential() -> Result<(), TestCaseError> {
    for value in ["aaBB9[]nnZZ66", "aaBB9{xy}nnZZ66", "a1b2[]c3{}d4"] {
        both(&[public("[password="), secret(value), public("] ready")], &[9, 15, 16, 17])?;
    }
    both(&[public("[password="), secret("ordinary_value"), public("] ready")], &[])
}
