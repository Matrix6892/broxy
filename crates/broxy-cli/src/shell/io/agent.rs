//! Agent-only presentation. Original commands and vault keys remain unchanged.
pub(super) struct View {
    roots: Vec<(String, String)>,
}

impl View {
    pub(super) fn local() -> Self {
        let mut roots = Vec::new();
        if let Ok(cwd) = std::env::current_dir()
            && let Some(root) = cwd.ancestors().find(|p| p.join(".git").exists())
            && let Some(path) = root.to_str().filter(|p| *p != "/")
        {
            roots.push((path.to_owned(), "$REPO".to_owned()));
        }
        if let Ok(home) = std::env::var("HOME")
            && home.starts_with('/')
            && home.len() > 1
        {
            roots.push((home, "$HOME".to_owned()));
        }
        Self { roots }
    }

    pub(super) fn render(&self, mut text: String) -> String {
        for (root, label) in &self.roots {
            if !text.contains(root) {
                continue;
            }
            let mut out = String::with_capacity(text.len());
            let mut cursor = 0;
            for (at, _) in text.match_indices(root) {
                let end = at + root.len();
                if text[end..]
                    .starts_with(|c: char| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
                {
                    continue;
                }
                out.push_str(&text[cursor..at]);
                out.push_str(label);
                cursor = end;
            }
            out.push_str(&text[cursor..]);
            text = out;
        }
        if !text.contains("{{ref:") || !text.contains('|') {
            return text;
        }
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for span in broxy_vault::extract_handles(&text) {
            if span.handle.kind().allows_passport_preview() {
                out.push_str(&text[cursor..span.start]);
                out.push_str(&format!("{{{{ref:{}}}}}", span.handle.lookup_key()));
                cursor = span.end;
            }
        }
        out.push_str(&text[cursor..]);
        out
    }
}
