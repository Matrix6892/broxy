//! Agent-only presentation. Original commands and vault keys remain unchanged.
use crate::domain::impact::boundary;

pub(super) struct View {
    pub(super) meter: Option<crate::domain::impact::Meter>,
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
        Self { roots, meter: None }
    }

    pub(super) fn render(&mut self, mut text: String) -> String {
        // Count scanner aliases before introducing local path aliases. Each local
        // replacement is known directly, even when a summary omits literal labels.
        if let Some(meter) = &mut self.meter {
            meter.aliases(&text);
        }
        for (root, label) in &self.roots {
            let mut cursor = 0;
            let mut out = String::new();
            for (at, _) in text.match_indices(root) {
                let end = at + root.len();
                if !boundary(&text[end..]) {
                    continue;
                }
                out.push_str(&text[cursor..at]);
                out.push_str(label);
                cursor = end;
                if let Some(meter) = &mut self.meter {
                    meter.replaced();
                }
            }
            if cursor > 0 {
                out.push_str(&text[cursor..]);
                text = out;
            }
        }
        if self.meter.is_none() && !text.contains('|') {
            return text;
        }
        let mut out = String::new();
        let mut cursor = 0;
        for span in broxy_vault::iter_handles(&text) {
            let kind = span.handle.kind();
            if let Some(meter) = &mut self.meter {
                meter.handle(kind);
            }
            if kind.allows_passport_preview() && span.handle.as_str().contains('|') {
                out.push_str(&text[cursor..span.start]);
                out.push_str("{{ref:");
                out.push_str(&span.handle.lookup_key());
                out.push_str("}}");
                cursor = span.end;
            }
        }
        if cursor == 0 {
            return text;
        }
        out.push_str(&text[cursor..]);
        out
    }
}
