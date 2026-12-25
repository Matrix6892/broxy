//! Anti-pattern baseline that sorts aliases by cumulative frequency and places the mutable
//! dictionary header in the prompt prefix, invalidating KV-cache on subsequent turns.

use std::collections::HashMap;

use broxy_vault::{RefHandle, iter_handles};

use super::cache_alias::{AliasKind, CanonicalRef, MicroToken, push_escaped_at};
use super::error::WireOptError;

/// Re-numbering aliaser demonstrating the Prompt-Caching Trap across multi-turn prompts.
#[derive(Debug, Clone, Default)]
pub struct NaiveRenumberingAliaser {
    counts: HashMap<String, usize>,
    kinds: HashMap<String, AliasKind>,
    history: Vec<String>,
}

impl NaiveRenumberingAliaser {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a new turn text containing canonical `{{ref:...}}` handles and renders the
    /// full prompt with a re-sorted dictionary header placed at the prefix.
    pub fn push_turn_and_render(
        &mut self,
        system_prefix: &str,
        turn_text: &str,
        kind_for: impl Fn(&RefHandle) -> AliasKind,
    ) -> Result<String, WireOptError> {
        for span in iter_handles(turn_text) {
            let canonical = CanonicalRef::from_handle(&span.handle)?;
            let key = canonical.lookup_key();
            *self.counts.entry(key.clone()).or_insert(0) += 1;
            self.kinds.entry(key).or_insert_with(|| kind_for(&span.handle));
        }
        self.history.push(turn_text.to_string());

        let mut ranked: Vec<(&str, usize, AliasKind)> = self
            .counts
            .iter()
            .filter_map(|(k, c)| Some((k.as_str(), *c, *self.kinds.get(k)?)))
            .collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));

        let mut map = HashMap::new();
        let mut counters = [0u32; 6];
        let mut dict_lines = String::from("DICT:\n");
        for (key, _, kind) in ranked {
            let counter = counters
                .get_mut(kind.slot())
                .ok_or_else(|| WireOptError::CounterExhausted(kind.prefix()))?;
            let next = counter
                .checked_add(1)
                .ok_or_else(|| WireOptError::CounterExhausted(kind.prefix()))?;
            *counter = next;
            let tok = MicroToken::new(kind, next)?;
            dict_lines.push_str(tok.as_str());
            dict_lines.push('=');
            dict_lines.push_str(key);
            dict_lines.push('\n');
            map.insert(key, tok);
        }

        let mut rendered = String::from(system_prefix);
        rendered.push('\n');
        rendered.push_str(&dict_lines);
        for (turn_idx, body) in self.history.iter().enumerate() {
            rendered.push_str(&format!("\n[T{}]\n", turn_idx + 1));
            rendered.push_str(&rewrite_with_map(body, &map));
        }
        Ok(rendered)
    }
}

fn rewrite_with_map(text: &str, map: &HashMap<&str, MicroToken>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for span in iter_handles(text) {
        if let Some(gap) = text.get(cursor..span.start) {
            push_escaped_at(&mut out, gap);
        }
        let key = span.handle.lookup_key();
        if let Some(tok) = map.get(key.as_str()) {
            out.push_str(tok.as_str());
        } else {
            out.push_str(span.handle.as_str());
        }
        cursor = span.end;
    }
    if let Some(tail) = text.get(cursor..) {
        push_escaped_at(&mut out, tail);
    }
    out
}
