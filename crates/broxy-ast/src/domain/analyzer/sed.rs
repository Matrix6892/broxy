//! Sed programs have their own write operations, independent of in-place input files.

use super::effects::Effect;
use super::options::Options;
use super::{Word, WordKind};

pub(super) fn effects(opts: &Options, args: &[Word], operands: &[&Word]) -> Vec<Effect> {
    if opts.unknown() || opts.has(&["-f", "--file"]) {
        return vec![Effect::UnverifiedWrite(
            "unverified sed option or external program",
        )];
    }
    let mut scripts: Vec<_> = opts
        .flags
        .iter()
        .filter(|f| matches!(f.name.as_str(), "-e" | "--expression"))
        .map(|f| f.value(args))
        .collect();
    let mut files = operands.iter();
    if scripts.is_empty()
        && let Some(script) = files.next()
    {
        scripts.push(script.literal());
    }
    let mut effects = Vec::new();
    for file in files {
        effects.push(if opts.has(&["-i", "--in-place"]) {
            Effect::write(file.value.kind.clone())
        } else {
            Effect::Read(file.value.kind.clone())
        });
    }
    for program in scripts {
        if let Some(script) = program {
            effects.extend(
                script
                    .split([';', '\n'])
                    .filter_map(write_target)
                    .map(|s| Effect::write(WordKind::from_literal(Some(s)))),
            );
        } else {
            effects.push(Effect::UnverifiedWrite("unresolved sed program"));
        }
    }
    effects
}

fn write_target(sub: &str) -> Option<&str> {
    let cmd = strip_sed_prefix(sub);
    if let Some(target) = cmd.strip_prefix(['w', 'W']) {
        return Some(target.trim());
    }
    let flags = extract_sed_subst_flags(cmd)?;
    flags.get(flags.find(['w', 'W'])? + 1..).map(str::trim)
}

fn strip_sed_prefix(sub: &str) -> &str {
    let mut rest = sub.trim();
    loop {
        let before = rest;
        rest = rest.trim_start_matches(|c: char| {
            c.is_ascii_whitespace()
                || c.is_ascii_digit()
                || matches!(c, ',' | '$' | '!' | '{' | '}')
        });
        if let Some(after_slash) = rest.strip_prefix('/') {
            let mut escaped = false;
            for (idx, ch) in after_slash.char_indices() {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '/' {
                    rest = after_slash.get(idx + 1..).unwrap_or("");
                    break;
                }
            }
        }
        if rest == before {
            break;
        }
    }
    rest.trim_end_matches(['}', ' ', '\t'])
}

fn extract_sed_subst_flags(cmd: &str) -> Option<&str> {
    let after_s = cmd.strip_prefix('s')?;
    let delim = after_s.chars().next()?;
    let mut delim_count = 0usize;
    let mut escaped = false;
    for (idx, ch) in after_s.char_indices().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == delim {
            delim_count += 1;
            if delim_count == 2 {
                return after_s.get(idx + ch.len_utf8()..);
            }
        }
    }
    None
}
