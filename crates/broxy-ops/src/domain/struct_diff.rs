//! Compact closed-world structural config diff for JSON, TOML, YAML, and text coordinates.
//! Emits changed key paths and safe scalar deltas while withholding secrets and private strings.
use super::diff::{DiffOutcome, diff_bytes};
use super::validate::{FormatKind, validate_syntax};
use saphyr_parser::{Event, Parser, ScalarStyle};
use serde::{Deserialize, Deserializer, Serialize, de::{MapAccess, SeqAccess, Visitor}};
use std::collections::BTreeMap;

const MAX_CHANGES: usize = 256;

/// Typed structured document tree shared by structural config diff and local diagnostic projection.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Tree {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Seq(Vec<Tree>),
    Map(BTreeMap<String, Tree>),
}

impl<'de> Deserialize<'de> for Tree {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct TreeVisitor;
        impl<'de> Visitor<'de> for TreeVisitor {
            type Value = Tree;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str("structured value") }
            fn visit_bool<E>(self, v: bool) -> Result<Tree, E> { Ok(Tree::Bool(v)) }
            fn visit_i64<E>(self, v: i64) -> Result<Tree, E> { Ok(Tree::Int(v)) }
            fn visit_u64<E>(self, v: u64) -> Result<Tree, E> {
                Ok(i64::try_from(v).map_or_else(|_| Tree::Str(v.to_string()), Tree::Int))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Tree, E> { Ok(Tree::Float(v)) }
            fn visit_str<E>(self, v: &str) -> Result<Tree, E> { Ok(Tree::Str(v.to_owned())) }
            fn visit_string<E>(self, v: String) -> Result<Tree, E> { Ok(Tree::Str(v)) }
            fn visit_unit<E>(self) -> Result<Tree, E> { Ok(Tree::Null) }
            fn visit_none<E>(self) -> Result<Tree, E> { Ok(Tree::Null) }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Tree, A::Error> {
                let mut out = Vec::new();
                while let Some(v) = seq.next_element()? { out.push(v); }
                Ok(Tree::Seq(out))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Tree, A::Error> {
                let mut out = BTreeMap::new();
                while let Some((k, v)) = map.next_entry()? {
                    if out.insert(k, v).is_some() { return Err(serde::de::Error::custom("duplicate key")); }
                }
                Ok(Tree::Map(out))
            }
        }
        d.deserialize_any(TreeVisitor)
    }
}

#[derive(Serialize)]
struct StructuralDiff {
    format: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")] identical: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")] changes: Vec<Change>,
    #[serde(skip_serializing_if = "Option::is_none")] total: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")] truncated: Option<bool>,
}

#[derive(Serialize)]
struct TextSummary {
    format: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")] identical: Option<bool>,
    added_lines: usize,
    removed_lines: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")] hunks: Vec<[usize; 4]>,
}

#[derive(Serialize)]
struct Change {
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")] op: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")] old: Option<Tree>,
    #[serde(skip_serializing_if = "Option::is_none")] new: Option<Tree>,
    #[serde(skip_serializing_if = "Option::is_none")] redacted: Option<bool>,
}

/// Computes a compact closed-world structural diff summary for JSON, TOML, YAML, or text.
pub fn structural_diff_summary(
    bytes_a: &[u8], bytes_b: &[u8], hint_a: &str, hint_b: &str,
) -> Result<(bool, String), String> {
    if bytes_a == bytes_b {
        let out = serde_json::to_string(&StructuralDiff {
            format: "exact", identical: Some(true), changes: Vec::new(), total: None, truncated: None,
        }).map_err(|e| e.to_string())?;
        return Ok((true, out));
    }
    if let (Ok(ta), Ok(tb)) = (std::str::from_utf8(bytes_a), std::str::from_utf8(bytes_b))
        && let Some((fmt, va, vb)) = detect_and_parse(ta, tb, hint_a, hint_b)
    {
        let (mut changes, mut total) = (Vec::new(), 0usize);
        compare_trees("", "", &va, &vb, &mut changes, &mut total);
        let (identical, truncated) = (total == 0, total > changes.len());
        let out = serde_json::to_string(&StructuralDiff {
            format: fmt, identical: identical.then_some(true), changes,
            total: truncated.then_some(total), truncated: truncated.then_some(true),
        }).map_err(|e| e.to_string())?;
        return Ok((identical, out));
    }
    text_or_binary_summary(bytes_a, bytes_b)
}

fn detect_and_parse(ta: &str, tb: &str, ha: &str, hb: &str) -> Option<(&'static str, Tree, Tree)> {
    let ext = |p: &str| p.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    let order: &[&str] = match (ext(ha).as_str(), ext(hb).as_str()) {
        ("json", _) | (_, "json") => &["json"],
        ("toml", _) | (_, "toml") => &["toml"],
        ("yaml" | "yml", _) | (_, "yaml" | "yml") => &["yaml"],
        _ => &["json", "toml", "yaml"],
    };
    order.iter().find_map(|&fmt| Some((fmt, parse_doc(fmt, ta)?, parse_doc(fmt, tb)?)))
}

fn parse_doc(fmt: &str, text: &str) -> Option<Tree> {
    match fmt {
        "json" => text.trim_start().starts_with(['{', '['])
            .then(|| serde_json::from_str::<Tree>(text).ok()).flatten(),
        "toml" => toml::from_str::<BTreeMap<String, Tree>>(text).ok()
            .filter(|m| !m.is_empty()).map(Tree::Map),
        "yaml" => parse_yaml(text).filter(|v| matches!(v, Tree::Map(_) | Tree::Seq(_))),
        _ => None,
    }
}

enum YamlFrame { Seq(Vec<Tree>), Map(BTreeMap<String, Tree>, Option<String>) }

fn parse_yaml(text: &str) -> Option<Tree> {
    if !validate_syntax(FormatKind::Yaml, text).is_valid() { return None; }
    let (mut stack, mut root): (Vec<YamlFrame>, Option<Tree>) = (Vec::new(), None);
    for item in Parser::new_from_str(text) {
        match item.ok()?.0 {
            Event::StreamStart | Event::StreamEnd | Event::DocumentStart(_)
            | Event::DocumentEnd | Event::Nothing => {}
            Event::MappingStart(_, _) => stack.push(YamlFrame::Map(BTreeMap::new(), None)),
            Event::SequenceStart(_, _) => stack.push(YamlFrame::Seq(Vec::new())),
            Event::MappingEnd => {
                let Some(YamlFrame::Map(m, None)) = stack.pop() else { return None };
                push_yaml(&mut stack, &mut root, Tree::Map(m))?;
            }
            Event::SequenceEnd => {
                let Some(YamlFrame::Seq(s)) = stack.pop() else { return None };
                push_yaml(&mut stack, &mut root, Tree::Seq(s))?;
            }
            Event::Scalar(val, style, _, _) => push_yaml(&mut stack, &mut root, yaml_scalar(&val, style))?,
            Event::Alias(_) => return None,
        }
    }
    stack.is_empty().then_some(root).flatten()
}

fn yaml_scalar(val: &str, style: ScalarStyle) -> Tree {
    if style != ScalarStyle::Plain { return Tree::Str(val.to_owned()); }
    match val {
        "" | "null" | "Null" | "NULL" | "~" => Tree::Null,
        "true" | "True" | "TRUE" => Tree::Bool(true),
        "false" | "False" | "FALSE" => Tree::Bool(false),
        _ => val.parse::<i64>().map(Tree::Int)
            .or_else(|_| val.parse::<f64>().ok().filter(|f| f.is_finite()).map(Tree::Float).ok_or(()))
            .unwrap_or_else(|()| Tree::Str(val.to_owned())),
    }
}

fn push_yaml(stack: &mut [YamlFrame], root: &mut Option<Tree>, val: Tree) -> Option<()> {
    match stack.last_mut() {
        None if root.is_none() => { *root = Some(val); Some(()) }
        None => None,
        Some(YamlFrame::Seq(items)) => { items.push(val); Some(()) }
        Some(YamlFrame::Map(map, slot)) => {
            if let Some(key) = slot.take() { map.insert(key, val); }
            else {
                *slot = Some(match val {
                    Tree::Str(s) => s, Tree::Int(n) => n.to_string(), Tree::Bool(b) => b.to_string(),
                    Tree::Null | Tree::Float(_) | Tree::Seq(_) | Tree::Map(_) => return None,
                });
            }
            Some(())
        }
    }
}

fn text_or_binary_summary(bytes_a: &[u8], bytes_b: &[u8]) -> Result<(bool, String), String> {
    let outcome = diff_bytes(bytes_a, bytes_b, "a", "b");
    let identical = matches!(outcome, DiffOutcome::Identical);
    let (format, added, removed, hunks) = match &outcome {
        DiffOutcome::Identical => ("exact", 0, 0, Vec::new()),
        DiffOutcome::BinaryDiffer { .. } => ("binary", 0, 0, Vec::new()),
        DiffOutcome::TextUnified(unified) => {
            let (mut add, mut rem, mut hunks) = (0usize, 0usize, Vec::new());
            for line in unified.lines() {
                if let Some(c) = parse_hunk(line) { if hunks.len() < MAX_CHANGES { hunks.push(c); } }
                else if line.starts_with('+') && !line.starts_with("+++ ") { add += 1; }
                else if line.starts_with('-') && !line.starts_with("--- ") { rem += 1; }
            }
            ("text", add, rem, hunks)
        }
    };
    let out = serde_json::to_string(&TextSummary {
        format, identical: identical.then_some(true), added_lines: added, removed_lines: removed, hunks,
    }).map_err(|e| e.to_string())?;
    Ok((identical, out))
}

fn parse_hunk(line: &str) -> Option<[usize; 4]> {
    let (l, r) = line.strip_prefix("@@ ")?.strip_suffix(" @@")?.split_once(' ')?;
    let span = |s: &str| match s.split_once(',') {
        Some((a, b)) => Some((a.parse().ok()?, b.parse().ok()?)),
        None => Some((s.parse().ok()?, 1)),
    };
    let ((os, ol), (ns, nl)) = (span(l.strip_prefix('-')?)?, span(r.strip_prefix('+')?)?);
    Some([os, ol, ns, nl])
}

fn compare_trees(path: &str, key: &str, a: &Tree, b: &Tree, out: &mut Vec<Change>, total: &mut usize) {
    if a == b { return; }
    // Do not descend into credentials. Child names and numbers can be secrets too.
    if matches!(a, Tree::Map(_) | Tree::Seq(_)) && secret_group(&normalized(key)) {
        return push_change(path, key, None, Some(a), Some(b), out, total);
    }
    match (a, b) {
        (Tree::Map(ma), Tree::Map(mb)) => {
            for (k, va) in ma {
                let child = join_path(path, &safe_key(k));
                match mb.get(k) {
                    Some(vb) => compare_trees(&child, k, va, vb, out, total),
                    None => push_change(&child, k, Some("removed"), Some(va), None, out, total),
                }
            }
            for (k, vb) in mb {
                if !ma.contains_key(k) {
                    push_change(&join_path(path, &safe_key(k)), k, Some("added"), None, Some(vb), out, total);
                }
            }
        }
        (Tree::Seq(sa), Tree::Seq(sb)) => {
            for (i, (va, vb)) in sa.iter().zip(sb.iter()).enumerate() {
                compare_trees(&format!("{path}[{i}]"), key, va, vb, out, total);
            }
            for (i, v) in sa.iter().enumerate().skip(sb.len()) {
                push_change(&format!("{path}[{i}]"), key, Some("removed"), Some(v), None, out, total);
            }
            for (i, v) in sb.iter().enumerate().skip(sa.len()) {
                push_change(&format!("{path}[{i}]"), key, Some("added"), None, Some(v), out, total);
            }
        }
        _ => {
            let op = (std::mem::discriminant(a) != std::mem::discriminant(b)).then_some("type_changed");
            push_change(path, key, op, Some(a), Some(b), out, total);
        }
    }
}

fn push_change(path: &str, key: &str, op: Option<&'static str>, old: Option<&Tree>, new: Option<&Tree>,
    out: &mut Vec<Change>, total: &mut usize) {
    *total += 1;
    if out.len() >= MAX_CHANGES { return; }
    let sensitive = is_private_key(key);
    let safe_old = old.and_then(|v| safe_scalar(v, sensitive));
    let safe_new = new.and_then(|v| safe_scalar(v, sensitive));
    let redacted = sensitive || (old.is_some() && safe_old.is_none()) || (new.is_some() && safe_new.is_none());
    out.push(Change {
        path: if path.is_empty() { "$".into() } else { path.to_owned() },
        op, old: safe_old, new: safe_new, redacted: redacted.then_some(true),
    });
}

fn safe_scalar(v: &Tree, sensitive: bool) -> Option<Tree> {
    if sensitive { return None; }
    match v {
        Tree::Null | Tree::Bool(_) | Tree::Int(_) => Some(v.clone()),
        Tree::Float(f) if f.is_finite() => Some(Tree::Float(*f)),
        Tree::Str(s) if is_safe_str(s) => Some(Tree::Str(s.clone())),
        Tree::Float(_) | Tree::Str(_) | Tree::Seq(_) | Tree::Map(_) => None,
    }
}

fn is_safe_str(s: &str) -> bool {
    if matches!(s, "localhost" | "127.0.0.1" | "0.0.0.0" | "::1" | "::") { return true; }
    let mut p = s.strip_prefix('v').unwrap_or(s).split('.');
    if let (Some(a), Some(b), Some(c), None) = (p.next(), p.next(), p.next(), p.next())
        && [a, b, c].iter().all(|x| !x.is_empty() && x.len() <= 5 && x.bytes().all(|d| d.is_ascii_digit()))
    { return true; }
    matches!(s.to_ascii_lowercase().as_str(),
        "ok" | "healthy" | "unhealthy" | "failed" | "degraded" | "reachable" | "unreachable"
            | "online" | "offline" | "enabled" | "disabled" | "true" | "false" | "strict"
            | "dev" | "minimal" | "info" | "warn" | "error" | "debug" | "trace" | "http"
            | "https" | "tcp" | "udp" | "grpc" | "always" | "never" | "ifnotpresent"
            | "rollingupdate" | "recreate" | "get" | "post" | "put" | "delete" | "json" | "toml" | "yaml" | "sql")
}

fn normalized(key: &str) -> String {
    key.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect()
}

fn secret_group(norm: &str) -> bool {
    const SECRETS: &[&str] = &[
        "password", "passwd", "secret", "token", "apikey", "key", "pin", "otp", "auth", "cookie",
        "credential", "private",
    ];
    SECRETS.iter().any(|p| norm.contains(p))
}

fn is_private_key(key: &str) -> bool {
    let norm = normalized(key);
    const PATTERNS: &[&str] = &[
        "user", "login", "owner", "email", "mail", "phone", "author",
        "maintainer", "contact", "host", "node", "peer", "server", "endpoint", "url", "uri",
        "dsn", "addr", "ip", "image", "registry", "tenant", "customer", "client", "org", "cluster",
        "workdir", "path", "dir", "home", "note", "comment", "message", "account", "session",
        "device", "machine", "computer", "subject", "issuer",
    ];
    secret_group(&norm) || PATTERNS.iter().any(|p| norm.contains(p))
}

fn safe_key(key: &str) -> String {
    if key.is_empty() || key.len() > 48 || key.contains(['@', '/', '\\', ' ', '\t', '\n', ':'])
        || key.parse::<core::net::IpAddr>().is_ok()
    { "<opaque_key>".to_owned() } else { key.to_owned() }
}

fn join_path(parent: &str, segment: &str) -> String {
    if parent.is_empty() { segment.to_owned() } else { format!("{parent}.{segment}") }
}
