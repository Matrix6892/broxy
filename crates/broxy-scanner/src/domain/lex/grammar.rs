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
    (
        Key,
        &[
            "authorization",
            "password",
            "passwd",
            "secret",
            "token",
            "apikey",
            "api_key",
            "api-key",
            "x-api-key",
            "x_api_key",
            "signing_key",
            "webhook_secret",
            "bot_token",
            "accesstoken",
            "access_token",
            "access-token",
            "authtoken",
            "auth_token",
            "auth-token",
            "clientsecret",
            "client_secret",
            "client-secret",
            "privatekey",
            "private_key",
            "private-key",
            "aws_secret_access_key",
        ],
    ),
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
    (
        Rule::Uri,
        &[
            "postgres://",
            "postgresql://",
            "mysql://",
            "mongodb+srv://",
            "mongodb://",
            "rediss://",
            "redis://",
            "amqps://",
            "amqp://",
        ],
    ),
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
