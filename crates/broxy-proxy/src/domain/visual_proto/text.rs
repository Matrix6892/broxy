//! Per-slot streaming visual placeholder buffer ([`VisualTextStream`]) and display-text-only
//! buffered JSON restoration ([`restore_display_json_bytes`]) strictly excluding tool arguments.

use crate::domain::error::ProxyError;
use crate::domain::guard_json;
use crate::domain::json_node::JsonNode;
use crate::domain::session_alias::{is_left_boundary_byte, parse_bounded_alias_at};

use super::VisualReplyContext;

/// Per-slot incremental visual placeholder restorer holding partial token prefixes across deltas.
#[derive(Default)]
pub struct VisualTextStream {
    pending: String,
    prev_byte: Option<u8>,
}

impl VisualTextStream {
    /// Pushes one display-text delta and returns the maximal safe restored prefix.
    #[must_use]
    pub fn push(&mut self, chunk: &str, ctx: &VisualReplyContext) -> String {
        if ctx.is_empty() {
            if let Some(&b) = chunk.as_bytes().last() {
                self.prev_byte = Some(b);
            }
            return chunk.to_owned();
        }
        if chunk.is_empty() {
            return String::new();
        }
        self.pending.push_str(chunk);
        self.drain_ready(ctx, false)
    }

    /// Flushes any buffered incomplete prefix verbatim (restoring any complete trailing aliases).
    #[must_use]
    pub fn flush(&mut self, ctx: &VisualReplyContext) -> String {
        if self.pending.is_empty() {
            return String::new();
        }
        if ctx.is_empty() {
            let tail = std::mem::take(&mut self.pending);
            if let Some(&b) = tail.as_bytes().last() {
                self.prev_byte = Some(b);
            }
            return tail;
        }
        self.drain_ready(ctx, true)
    }

    fn drain_ready(&mut self, ctx: &VisualReplyContext, eof: bool) -> String {
        let mut ordered = ctx.alias_pairs();
        ordered.sort_by_key(|(ph, _)| std::cmp::Reverse(ph.len()));

        let mut out = String::with_capacity(self.pending.len());
        let mut pos = 0usize;
        while let Some(rest) = self.pending.get(pos..) {
            if rest.is_empty() {
                break;
            }
            let left_ok = if pos == 0 {
                self.prev_byte.is_none_or(is_left_boundary_byte)
            } else {
                self.pending
                    .as_bytes()
                    .get(pos.saturating_sub(1))
                    .copied()
                    .is_none_or(is_left_boundary_byte)
            };
            if !eof && should_wait_for_more(&ordered, rest, left_ok) {
                break;
            }
            let matched = ordered.iter().find(|&&(ph, _)| {
                if ph.is_empty() || !rest.starts_with(ph) {
                    return false;
                }
                if ph.starts_with('@') {
                    left_ok
                        && parse_bounded_alias_at(&self.pending, pos)
                            .is_some_and(|(len, _, _)| len == ph.len())
                } else {
                    true
                }
            });
            if let Some(&(ph, orig)) = matched {
                out.push_str(orig);
                if let Some(&b) = orig.as_bytes().last() {
                    self.prev_byte = Some(b);
                }
                pos = pos.saturating_add(ph.len());
            } else if let Some(ch) = rest.chars().next() {
                out.push(ch);
                let mut utf8 = [0u8; 4];
                let enc = ch.encode_utf8(&mut utf8);
                if let Some(&b) = enc.as_bytes().last() {
                    self.prev_byte = Some(b);
                }
                pos = pos.saturating_add(ch.len_utf8());
            } else {
                break;
            }
        }
        self.pending.drain(..pos);
        out
    }
}

fn should_wait_for_more(ordered: &[(&str, &str)], rest: &str, left_ok: bool) -> bool {
    ordered.iter().any(|&(ph, _)| {
        if ph.is_empty() {
            return false;
        }
        let at_alias = ph.starts_with('@');
        if at_alias && !left_ok {
            return false;
        }
        let is_proper_prefix = ph.len() > rest.len() && ph.starts_with(rest);
        let at_needs_right_boundary = at_alias && rest == ph;
        is_proper_prefix || at_needs_right_boundary
    })
}

/// Restores visual aliases ONLY inside display text fields of a buffered JSON model response,
/// strictly excluding tool-call arguments (`tool_calls`, `function_call`, `tool_use`, `functionCall`).
pub(super) fn restore_display_json_bytes(
    body: &[u8],
    ctx: &VisualReplyContext,
) -> Result<Vec<u8>, ProxyError> {
    if ctx.is_empty() || body.is_empty() {
        return Ok(body.to_vec());
    }
    let Ok(mut root) = serde_json::from_slice::<JsonNode>(body) else {
        return Ok(body.to_vec());
    };
    let mut changed = false;
    changed |= restore_openai_choices(&mut root, ctx);
    changed |= restore_anthropic_content(&mut root, ctx);
    changed |= restore_responses_output(&mut root, ctx);
    changed |= restore_gemini_candidates(&mut root, ctx);
    if root.get("type").and_then(JsonNode::as_str) == Some("content_block_delta")
        && root.pointer("/delta/type").and_then(JsonNode::as_str) == Some("text_delta")
        && root.pointer("/delta/partial_json").is_none()
        && let Some(JsonNode::String(s)) = root.pointer_mut("/delta/text")
    {
        changed |= restore_str_in_place(s, ctx);
    }
    if root.get("type").and_then(JsonNode::as_str) == Some("response.output_text.delta")
        && let Some(JsonNode::String(s)) = root.get_mut("delta")
    {
        changed |= restore_str_in_place(s, ctx);
    }
    if !changed {
        return Ok(body.to_vec());
    }
    guard_json::rewrite(body, &root)
}

fn restore_openai_choices(root: &mut JsonNode, ctx: &VisualReplyContext) -> bool {
    let mut changed = false;
    if let Some(choices) = root.get_mut("choices").and_then(JsonNode::as_array_mut) {
        for choice in choices {
            if let Some(c) = choice.pointer_mut("/message/content") {
                changed |= restore_content_node(c, ctx);
            }
            if let Some(JsonNode::String(s)) = choice.pointer_mut("/delta/content") {
                changed |= restore_str_in_place(s, ctx);
            }
        }
    }
    changed
}

fn restore_anthropic_content(root: &mut JsonNode, ctx: &VisualReplyContext) -> bool {
    let mut changed = false;
    if let Some(content) = root.get_mut("content").and_then(JsonNode::as_array_mut) {
        for block in content {
            let is_text = block
                .get("type")
                .and_then(JsonNode::as_str)
                .is_none_or(|t| matches!(t, "text" | "output_text"));
            if is_text
                && block.get("input").is_none()
                && let Some(JsonNode::String(s)) = block.get_mut("text")
            {
                changed |= restore_str_in_place(s, ctx);
            }
        }
    }
    changed
}

fn restore_responses_output(root: &mut JsonNode, ctx: &VisualReplyContext) -> bool {
    let mut changed = false;
    if let Some(output) = root.get_mut("output").and_then(JsonNode::as_array_mut) {
        for item in output {
            if item.get("type").and_then(JsonNode::as_str) == Some("message")
                && let Some(parts) = item.get_mut("content").and_then(JsonNode::as_array_mut)
            {
                for part in parts {
                    if part
                        .get("type")
                        .and_then(JsonNode::as_str)
                        .is_some_and(|t| matches!(t, "output_text" | "text"))
                        && let Some(JsonNode::String(s)) = part.get_mut("text")
                    {
                        changed |= restore_str_in_place(s, ctx);
                    }
                }
            }
        }
    }
    changed
}

fn restore_gemini_candidates(root: &mut JsonNode, ctx: &VisualReplyContext) -> bool {
    let mut changed = false;
    if let Some(cands) = root.get_mut("candidates").and_then(JsonNode::as_array_mut) {
        for cand in cands {
            if let Some(parts) = cand
                .pointer_mut("/content/parts")
                .and_then(JsonNode::as_array_mut)
            {
                for part in parts {
                    if part.get("functionCall").is_none()
                        && let Some(JsonNode::String(s)) = part.get_mut("text")
                    {
                        changed |= restore_str_in_place(s, ctx);
                    }
                }
            }
        }
    }
    changed
}

pub(super) fn restore_content_node(node: &mut JsonNode, ctx: &VisualReplyContext) -> bool {
    match node {
        JsonNode::String(s) => restore_str_in_place(s, ctx),
        JsonNode::Array(parts) => {
            let mut changed = false;
            for part in parts {
                let is_text = part
                    .get("type")
                    .and_then(JsonNode::as_str)
                    .is_none_or(|t| matches!(t, "text" | "output_text"));
                if is_text && let Some(JsonNode::String(s)) = part.get_mut("text") {
                    changed |= restore_str_in_place(s, ctx);
                }
            }
            changed
        }
        JsonNode::Null | JsonNode::Bool(_) | JsonNode::Number(_) | JsonNode::Object(_) => false,
    }
}

fn restore_str_in_place(s: &mut String, ctx: &VisualReplyContext) -> bool {
    let next = ctx.restore_text(s);
    if next != *s {
        *s = next;
        true
    } else {
        false
    }
}
