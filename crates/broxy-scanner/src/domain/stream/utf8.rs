/// Chunk-boundary-safe UTF-8 byte assembler (holds at most 3 incomplete trailing bytes).
#[derive(Debug, Default)]
pub(super) struct Utf8Carry {
    pub(super) tail: Vec<u8>,
}

impl Utf8Carry {
    pub(super) fn push_into(&mut self, chunk: &[u8], out: &mut String) {
        if self.tail.is_empty() {
            drain_valid_utf8(chunk, out, &mut self.tail);
            return;
        }
        self.tail.extend_from_slice(chunk);
        let combined = std::mem::take(&mut self.tail);
        drain_valid_utf8(&combined, out, &mut self.tail);
    }

    pub(super) fn flush_into(&mut self, out: &mut String) {
        if !self.tail.is_empty() {
            out.push_str(&String::from_utf8_lossy(&self.tail));
            self.tail.clear();
        }
    }
}

fn drain_valid_utf8(bytes: &[u8], out: &mut String, remainder: &mut Vec<u8>) {
    let mut parts = bytes.utf8_chunks().peekable();
    while let Some(part) = parts.next() {
        out.push_str(part.valid());
        let invalid = part.invalid();
        if invalid.is_empty() {
            continue;
        }
        if parts.peek().is_none() && std::str::from_utf8(invalid).is_err_and(|e| e.error_len().is_none()) {
            remainder.extend_from_slice(invalid);
        } else {
            out.push(char::REPLACEMENT_CHARACTER);
        }
    }
}
