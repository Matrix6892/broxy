//! Compact only exact adjacent diagnostic lines in the agent view.
//! A pipeline, regular source file, JSON value or pair of similar errors stays literal.
pub fn diagnostics(text: String) -> String {
    if !text.contains('\n') {
        return text;
    }
    let mut lines = text.split_inclusive('\n').peekable();
    let mut out = String::new();
    let mut copied = 0;
    let mut offset = 0;
    while let Some(line) = lines.next() {
        let start = offset;
        offset += line.len();
        if lines.peek() != Some(&line)
            || !["INFO ", "WARN ", "ERROR ", "DEBUG ", "TRACE "].iter().any(|p| line.starts_with(p))
        {
            continue;
        }
        let mut count = 1usize;
        while lines.next_if_eq(&line).is_some() {
            count += 1;
            offset += line.len();
        }
        if count >= 3 {
            out.push_str(&text[copied..start]);
            out.push_str(&format!("[x{count}] "));
            out.push_str(line);
            copied = offset;
        }
    }
    if copied == 0 {
        return text;
    }
    out.push_str(&text[copied..]);
    out
}
