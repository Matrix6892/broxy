use crate::ProxyError;
use broxy_ast::AstGuard;
use serde_json::{Value, json};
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
    pub fn permits(&self, name: &str, input: &Value) -> bool {
        self.limits().authorize(name, input, ()).is_some()
    }
    pub fn filter_json(&self, bytes: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        match self.mode() {
            ToolGuardMode::Off => Ok(bytes),
            ToolGuardMode::Enforce(limits) => limits.filter_json(bytes),
        }
    }
}
impl Limits {
    pub(super) fn authorize<T>(
        &self,
        name: &str,
        input: &Value,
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
            .any(|k| input.get(k).is_some_and(Value::is_string));
        (!shell || has_command).then_some(Authorized(payload))
    }
    pub(super) fn encoded<T>(&self, name: &str, raw: &str, payload: T) -> Option<Authorized<T>> {
        if raw.len() > self.argument_bytes {
            return None;
        }
        let args = super::guard_json::parse(raw.as_bytes()).ok()?;
        self.authorize(name, &args, payload)
    }
    pub(crate) fn function_allowed(&self, function: &Value) -> bool {
        function["name"]
            .as_str()
            .zip(function["arguments"].as_str())
            .and_then(|(name, raw)| self.encoded(name, raw, ()))
            .is_some()
    }

    pub fn filter_json(&self, bytes: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        if bytes.is_empty() {
            return Ok(bytes);
        }
        let mut root: Value = super::guard_json::parse(&bytes)?;
        let mut changed = false;
        if let Some(choices) = root.get_mut("choices").and_then(Value::as_array_mut) {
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
                    if let Some(parts) = message.get_mut("content").and_then(Value::as_array_mut) {
                        parts.push(json!({"type":"text","text":NOTICE}));
                    } else {
                        let text = message["content"].as_str().unwrap_or("");
                        message["content"] = json!(format!("{text}{NOTICE}"));
                    }
                    if !message["tool_calls"]
                        .as_array()
                        .is_some_and(|v| !v.is_empty())
                        && message["function_call"].is_null()
                    {
                        choice["finish_reason"] = json!("stop");
                    }
                    changed = true;
                }
            }
        }
        if let Some(content) = root.get_mut("content").and_then(Value::as_array_mut) {
            for block in content {
                if block["type"] == "tool_use"
                    && !block["name"]
                        .as_str()
                        .is_some_and(|n| self.authorize(n, &block["input"], ()).is_some())
                {
                    *block = json!({"type":"text","text":NOTICE});
                    changed = true;
                }
            }
        }
        if changed
            && root.get("stop_reason").is_some_and(|v| v == "tool_use")
            && root
                .get("content")
                .and_then(Value::as_array)
                .is_some_and(|items| items.iter().all(|v| v["type"] != "tool_use"))
            && let Some(reason) = root.get_mut("stop_reason")
        {
            *reason = json!("end_turn");
        }
        if let Some(output) = root.get_mut("output").and_then(Value::as_array_mut) {
            for item in output {
                if item["type"] == "function_call" && !self.function_allowed(item) {
                    *item = json!({"type":"message","role":"assistant","content":[{"type":"output_text","text":NOTICE,"annotations":[]}]});
                    changed = true;
                }
            }
        }
        if changed {
            super::guard_json::rewrite(&bytes, &root)
        } else {
            Ok(bytes)
        }
    }
}
pub(super) fn function_fragment(call: &Value) -> Result<Option<&Value>, ProxyError> {
    let function = call.get("function");
    if call.get("type").is_some_and(|v| v != "function")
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

fn inspect(value: &Value, guard: &AstGuard) -> bool {
    match value {
        Value::String(s) => !["{{ref:sec_", "{{ref:pem_", "{{ref:jwt_", "broxy.toml"]
            .iter()
            .any(|needle| s.contains(needle)),
        Value::Array(items) => items.iter().all(|v| inspect(v, guard)),
        Value::Object(fields) => fields.iter().all(|(key, v)| {
            if matches!(
                key.to_ascii_lowercase().as_str(),
                "cmd" | "command" | "script"
            ) {
                let Some(script) = v.as_str() else {
                    return false;
                };
                if !guard.check(script).is_allowed() {
                    return false;
                }
            }
            inspect(v, guard)
        }),
        Value::Number(_) | Value::Null | Value::Bool(_) => true,
    }
}
