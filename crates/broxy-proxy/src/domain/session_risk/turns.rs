//! Transient turn inputs live only until the actor observes this request.
use broxy_vault::Zeroizing;

pub(super) fn normalize(text: &str) -> Zeroizing<String> {
    let mut normalized = Zeroizing::new(String::with_capacity(text.len()));
    for token in text.split_whitespace() {
        if !normalized.is_empty() {
            normalized.push(' ');
        }
        normalized.push_str(token);
    }
    normalized
}

pub(crate) struct Turn {
    pub role: Zeroizing<String>,
    pub text: Zeroizing<String>,
}

impl Turn {
    pub fn new(role: &str) -> Self {
        Self {
            role: Zeroizing::new(role.to_owned()),
            text: Zeroizing::new(String::new()),
        }
    }

    pub fn append(&mut self, text: &str) {
        let fragment = normalize(text);
        if fragment.is_empty() || fragment == self.text {
            return;
        }
        if !self.text.is_empty() {
            self.text.push(' ');
        }
        self.text.push_str(&fragment);
    }
}
