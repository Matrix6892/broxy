use super::json_node::JsonNode;
use crate::ProxyError;
use broxy_ast::AstGuard;
use std::sync::LazyLock;

pub(crate) const NOTICE: &str = "[BROXY BLOCKED TOOL CALL: policy]";
#[derive(Clone, Debug)]
pub struct ToolGuardPolicy {
    /// Whether inbound LLM tool-call AST filtering is active (default `true`).
    pub enabled: bool,
    /// Maximum encoded argument bytes per call.
    pub max_tool_call_bytes: usize,
}
impl Default for ToolGuardPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            max_tool_call_bytes: 64 * 1024,
        }
    }
}
#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub argument_bytes: usize,
}

pub(super) enum ToolGuardMode {
    Off,
    Enforce(Limits),
}

// The payload is owned by the authorization result. Raw replay only accepts this type.
pub(super) struct Authorized<T>(T);
impl<T> Authorized<T> {
    pub(super) fn into_inner(self) -> T {
        self.0
    }
}
impl ToolGuardPolicy {
    pub(super) fn mode(&self) -> ToolGuardMode {
        if self.enabled {
            ToolGuardMode::Enforce(self.limits())
        } else {
            ToolGuardMode::Off
        }
    }
    fn limits(&self) -> Limits {
        Limits {
            argument_bytes: self.max_tool_call_bytes,
        }
    }
    pub fn permits<T: serde::Serialize>(&self, name: &str, input: &T) -> bool {
        let Ok(bytes) = serde_json::to_vec(input) else {
            return false;
        };
        let Ok(node) = super::guard_json::parse(&bytes) else {
            return false;
        };
        self.limits().authorize(name, &node, ()).is_some()
    }
    pub fn filter_json(&self, bytes: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        match self.mode() {
            ToolGuardMode::Off => Ok(bytes),
            ToolGuardMode::Enforce(limits) => limits.filter_json(bytes),
        }
    }
}

fn blocked_text_part() -> JsonNode {
    JsonNode::obj([("type", JsonNode::from("text")), ("text", JsonNode::from(NOTICE))])
}

fn blocked_output_item() -> JsonNode {
    let text = JsonNode::obj([
        ("type", JsonNode::from("output_text")),
        ("text", JsonNode::from(NOTICE)),
        ("annotations", JsonNode::Array(Vec::new())),
    ]);
    JsonNode::obj([
        ("type", JsonNode::from("message")),
        ("role", JsonNode::from("assistant")),
        ("content", JsonNode::Array(vec![text])),
    ])
}

impl Limits {
    pub(super) fn authorize<T>(
        &self,
        name: &str,
        input: &JsonNode,
        payload: T,
    ) -> Option<Authorized<T>> {
        if name.is_empty()
            || !input.is_object()
            || serde_json::to_vec(input).ok()?.len() > self.argument_bytes
        {
            return None;
        }
        static GUARD: LazyLock<AstGuard> = LazyLock::new(AstGuard::default);
        if !inspect(input, &GUARD) {
            return None;
        }
        let shell = [
            "bash",
            "sh",
            "shell",
            "exec",
            "run_command",
            "terminal",
            "execute_command",
            "computer",
        ]
        .iter()
        .any(|tool| name.eq_ignore_ascii_case(tool));
        let has_command = ["cmd", "command", "script"]
            .iter()
            .any(|k| input.get(k).is_some_and(JsonNode::is_string));
        (!shell || has_command).then_some(Authorized(payload))
    }
    pub(super) fn encoded<T>(&self, name: &str, raw: &str, payload: T) -> Option<Authorized<T>> {
        if raw.len() > self.argument_bytes {
            return None;
        }
        let args = super::guard_json::parse(raw.as_bytes()).ok()?;
        self.authorize(name, &args, payload)
    }
    pub(crate) fn function_allowed(&self, function: &JsonNode) -> bool {
        function
            .get("name")
            .and_then(JsonNode::as_str)
            .zip(function.get("arguments").and_then(JsonNode::as_str))
            .and_then(|(name, raw)| self.encoded(name, raw, ()))
            .is_some()
    }

    pub fn filter_json(&self, bytes: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        if bytes.is_empty() {
            return Ok(bytes);
        }
        let mut root: JsonNode = super::guard_json::parse(&bytes)?;
        let mut changed = self.filter_openai_choices(&mut root)?;
        changed |= self.filter_anthropic_content(&mut root);
        changed |= self.filter_responses_output(&mut root);
        changed |= self.filter_gemini_candidates(&mut root);
        if changed {
            super::guard_json::rewrite(&bytes, &root)
        } else {
            Ok(bytes)
        }
    }

    fn filter_openai_choices(&self, root: &mut JsonNode) -> Result<bool, ProxyError> {
        let mut changed = false;
        let Some(choices) = root.get_mut("choices").and_then(JsonNode::as_array_mut) else {
            return Ok(false);
        };
        for choice in choices {
            let Some(message) = choice.get_mut("message") else {
                continue;
            };
            let mut blocked = false;
            if let Some(calls) = message.get_mut("tool_calls").filter(|v| !v.is_null()) {
                let calls = calls.as_array_mut().ok_or_else(malformed)?;
                calls.retain(|call| {
                    let allow = function_fragment(call)
                        .ok()
                        .flatten()
                        .is_some_and(|f| self.function_allowed(f));
                    blocked |= !allow;
                    allow
                });
            }
            if let Some(obj) = message.as_object_mut()
                && obj
                    .get("function_call")
                    .is_some_and(|f| !f.is_null() && !self.function_allowed(f))
            {
                obj.remove("function_call");
                blocked = true;
            }
            if blocked {
                if let Some(parts) = message.get_mut("content").and_then(JsonNode::as_array_mut) {
                    parts.push(blocked_text_part());
                } else {
                    let text = message.get("content").and_then(JsonNode::as_str).unwrap_or("");
                    let merged = format!("{text}{NOTICE}");
                    message.set_field("content", JsonNode::from(merged));
                }
                let has_calls = message
                    .get("tool_calls")
                    .and_then(JsonNode::as_array)
                    .is_some_and(|v| !v.is_empty());
                let no_fn = message.get("function_call").is_none_or(JsonNode::is_null);
                if !has_calls && no_fn {
                    choice.set_field("finish_reason", JsonNode::from("stop"));
                }
                changed = true;
            }
        }
        Ok(changed)
    }

    fn filter_anthropic_content(&self, root: &mut JsonNode) -> bool {
        let mut changed = false;
        if let Some(content) = root.get_mut("content").and_then(JsonNode::as_array_mut) {
            for block in content {
                let is_tool = block.get("type").is_some_and(|v| *v == "tool_use");
                let allowed = block
                    .get("name")
                    .and_then(JsonNode::as_str)
                    .zip(block.get("input"))
                    .is_some_and(|(n, inp)| self.authorize(n, inp, ()).is_some());
                if is_tool && !allowed {
                    *block = blocked_text_part();
                    changed = true;
                }
            }
        }
        if changed
            && root.get("stop_reason").is_some_and(|v| *v == "tool_use")
            && root
                .get("content")
                .and_then(JsonNode::as_array)
                .is_some_and(|items| {
                    items
                        .iter()
                        .all(|v| v.get("type") != Some(&JsonNode::from("tool_use")))
                })
            && let Some(reason) = root.get_mut("stop_reason")
        {
            *reason = JsonNode::from("end_turn");
        }
        changed
    }

    fn filter_responses_output(&self, root: &mut JsonNode) -> bool {
        let mut changed = false;
        if let Some(output) = root.get_mut("output").and_then(JsonNode::as_array_mut) {
            for item in output {
                if item.get("type").is_some_and(|v| *v == "function_call")
                    && !self.function_allowed(item)
                {
                    *item = blocked_output_item();
                    changed = true;
                }
            }
        }
        changed
    }

    fn filter_gemini_candidates(&self, root: &mut JsonNode) -> bool {
        let mut changed = false;
        if let Some(cands) = root.get_mut("candidates").and_then(JsonNode::as_array_mut) {
            for cand in cands {
                let Some(parts) = cand
                    .get_mut("content")
                    .and_then(|c| c.get_mut("parts"))
                    .and_then(JsonNode::as_array_mut)
                else {
                    continue;
                };
                for part in parts {
                    if let Some(fc) = part.get("functionCall") {
                        let allowed = fc
                            .get("name")
                            .and_then(JsonNode::as_str)
                            .zip(fc.get("args"))
                            .is_some_and(|(n, args)| self.authorize(n, args, ()).is_some());
                        if !allowed {
                            let mut obj = std::collections::BTreeMap::new();
                            obj.insert("text".into(), JsonNode::from(NOTICE));
                            *part = JsonNode::Object(obj);
                            changed = true;
                        }
                    }
                }
            }
        }
        changed
    }
}
pub(super) fn function_fragment(call: &JsonNode) -> Result<Option<&JsonNode>, ProxyError> {
    let function = call.get("function");
    if call.get("type").is_some_and(|v| *v != "function")
        || call.get("custom").is_some()
        || function.is_some_and(|f| !f.is_object())
    {
        return Err(malformed());
    }
    Ok(function)
}
pub(crate) fn malformed() -> ProxyError {
    ProxyError::InvalidHttp("malformed tool response".into())
}

fn inspect(value: &JsonNode, guard: &AstGuard) -> bool {
    match value {
        JsonNode::String(s) => ![
            "{{ref:sec_",
            "{{ref:pem_",
            "{{ref:jwt_",
            "{{ref:pii_",
            "{{ref:org_",
            "{{ref:pat_",
            "{{ref:acc_",
            "broxy.toml",
        ]
        .iter()
        .any(|needle| s.contains(needle)),
        JsonNode::Array(items) => items.iter().all(|v| inspect(v, guard)),
        JsonNode::Object(fields) => fields.iter().all(|(key, v)| {
            if matches!(key.to_ascii_lowercase().as_str(), "cmd" | "command" | "script") {
                let Some(script) = v.as_str() else {
                    return false;
                };
                if !guard.check(script).is_allowed() {
                    return false;
                }
            }
            inspect(v, guard)
        }),
        JsonNode::Number(_) | JsonNode::Null | JsonNode::Bool(_) => true,
    }
}
