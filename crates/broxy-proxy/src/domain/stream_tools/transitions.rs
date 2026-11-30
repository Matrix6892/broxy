use super::*;

impl StreamTools {
    pub(super) fn transition(
        &mut self,
        key: SlotKey,
        event: CallEvent,
    ) -> Result<Option<Authorized<Vec<Box<RawValue>>>>, ProxyError> {
        match event {
            CallEvent::Start(call) => {
                if self.closed.contains(&key.group()) || self.calls.contains_key(&key) {
                    return Err(malformed());
                }
                if self.calls.len() >= SLOTS {
                    return Err(limit());
                }
                if self.argument_bytes + call.initial_bytes > CAP {
                    return Err(limit());
                }
                self.argument_bytes += call.initial_bytes;
                self.calls.insert(key, call);
            }
            CallEvent::Append(delta, raw) => {
                let call = self.calls.get_mut(&key).ok_or_else(malformed)?;
                let (name, args) = match key {
                    SlotKey::OpenAi(_, _) => (delta.get("name"), delta.get("arguments")),
                    SlotKey::Anthropic(_) => (None, delta.get("partial_json")),
                };
                let name = string_part(name)?;
                let args = string_part(args)?;
                if !name.is_empty() && !call.name.is_empty() {
                    return Err(malformed());
                }
                if call.bytes + raw.get().len() > CAP || self.argument_bytes + args.len() > CAP {
                    return Err(limit());
                }
                if call.arguments.len() + args.len() > self.limits.argument_bytes {
                    return Err(ProxyError::BodyTooLarge {
                        limit: self.limits.argument_bytes,
                    });
                }
                call.name.push_str(name);
                call.arguments.push_str(args);
                self.argument_bytes += args.len();
                call.bytes += raw.get().len();
                call.fragments.push(raw);
            }
            CallEvent::End => {
                let call = self.calls.remove(&key).ok_or_else(malformed)?;
                self.argument_bytes -= call.initial_bytes + call.arguments.len();
                let result = match call.initial_input {
                    Some(input) if call.arguments.is_empty() => {
                        self.limits.authorize(&call.name, &input, call.fragments)
                    }
                    Some(input) if !input.as_object().is_some_and(|o| o.is_empty()) => None,
                    Some(_) | None => {
                        self.limits
                            .encoded(&call.name, &call.arguments, call.fragments)
                    }
                };
                return Ok(result);
            }
        }
        Ok(None)
    }
}
