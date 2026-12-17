//! Credential families and their accepted introductory literals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Letters {
    Alnum,
    Upper,
    Url,
    Slack,
    Github,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Rule {
    Key,
    Auth,
    Run(Letters, usize, usize),
    Jwt,
    Sendgrid,
    Uri,
}

use Letters::{Alnum, Github, Slack, Upper, Url};
use Rule::{Auth, Key, Run};
pub(super) const MANY: usize = usize::MAX;
pub(super) const RULES: &[(Rule, &[&str])] = &[
    (Key, crate::domain::fingerprint::CREDENTIALS),
    (Auth, &["bearer", "basic"]),
    (Run(Url, 20, MANY), &["sk-", "xai-", "gsk_", "nvapi-", "glpat-", "pypi-"]),
    (
        Run(Alnum, 16, MANY),
        &["sk_live_", "sk_test_", "rk_live_", "rk_test_"],
    ),
    (
        Run(Alnum, 20, MANY),
        &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "hf_", "npm_"],
    ),
    (Run(Github, 20, MANY), &["github_pat_"]),
    (Run(Upper, 16, 16), &["AKIA", "ASIA"]),
    (Run(Url, 35, 35), &["AIza"]),
    (
        Run(Slack, 10, MANY),
        &["xoxb-", "xoxp-", "xoxo-", "xoxa-", "xoxr-", "xoxs-"],
    ),
    (Rule::Sendgrid, &["SG."]),
    (Rule::Jwt, &["eyJ"]),
    (Rule::Uri, &[
        "postgres://", "postgresql://", "mysql://", "mongodb+srv://", "mongodb://",
        "rediss://", "redis://", "amqps://", "amqp://", "ftp://", "ftps://", "sftp://", "ssh://",
        "smtp://", "smtps://", "imap://", "imaps://", "ldap://", "ldaps://", "socks4://",
        "socks5://", "socks5h://", "nats://", "clickhouse://", "mariadb://", "cockroachdb://",
        "mssql://", "sqlserver://", "neo4j://", "bolt://", "pulsar://",
    ]),
];

// Unicode simple folding of ASCII letters has exactly these two non-ASCII equivalents.
// Expand combinations (including both s's of "password") before building the prefilter.
pub(super) fn folded_literals(word: &str) -> Vec<String> {
    let mut variants = vec![String::new()];
    for ch in word.chars() {
        let alternate = match ch {
            's' => Some('ſ'),
            'k' => Some('K'),
            _ => None,
        };
        if let Some(fold) = alternate {
            let folded: Vec<_> = variants.iter().map(|s| format!("{s}{fold}")).collect();
            for s in &mut variants {
                s.push(ch);
            }
            variants.extend(folded);
        } else {
            for s in &mut variants {
                s.push(ch);
            }
        }
    }
    variants
}

impl Rule {
    pub(super) fn variants(self, word: &str) -> Vec<String> {
        if self == Key && word.contains('_') {
            [word.to_owned(), word.replace('_', "-"), word.replace('_', "")]
                .iter().flat_map(|s| folded_literals(s)).collect()
        } else if matches!(self, Key | Auth) {
            folded_literals(word)
        } else {
            vec![word.to_owned()]
        }
    }
}
