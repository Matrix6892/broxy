//! Keep escape state across reads so color and hyperlink sequences cannot split a match.
#[derive(Default)]
pub enum Ansi {
    #[default]
    Text,
    Escape,
    Csi,
    Osc,
    OscEscape,
}

impl Ansi {
    pub fn push(&mut self, input: &str) -> String {
        if matches!(self, Self::Text) && !input.contains('\x1b') { return input.to_owned(); }
        let mut out = String::with_capacity(input.len());
        for c in input.chars() {
            *self = match (&*self, c) {
                (Self::Text, '\x1b') => Self::Escape,
                (Self::Text, _) => { out.push(c); Self::Text }
                (Self::Escape, '[') => Self::Csi,
                (Self::Escape, ']') => Self::Osc,
                (Self::Escape, _) | (Self::Csi, '@'..='~') => Self::Text,
                (Self::Csi, _) => Self::Csi,
                (Self::OscEscape, '\\') | (Self::Osc | Self::OscEscape, '\x07') => Self::Text,
                (Self::Osc | Self::OscEscape, '\x1b') => Self::OscEscape,
                (Self::Osc | Self::OscEscape, _) => Self::Osc,
            };
        }
        out
    }
}

#[must_use]
pub fn strip_ansi(input: &str) -> String { Ansi::default().push(input) }
