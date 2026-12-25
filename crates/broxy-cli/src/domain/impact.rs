//! Measurement at the CLI boundary. Only daily totals are serializable.
use serde::{Deserialize, Serialize};

#[derive(Default, Copy, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Impact {
    pub pairs: u64,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub log_read_bytes: u64,
    pub expanded: u64,
    pub truncated: u64,
    pub privacy_marks: u64,
    pub identifier_marks: u64,
}

#[derive(Default)]
struct Marks {
    aliases: [u64; 3],
    private: [u64; 8],
    ids: [u64; 3],
}

#[derive(Default)]
pub struct Meter {
    input: Option<(u64, Option<Marks>)>,
    bytes: u64,
    marks: Marks,
    direct: u64,
}

pub fn boundary(tail: &str) -> bool {
    !tail.starts_with(|c: char| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

impl Marks {
    fn aliases(&mut self, text: &str) {
        for (at, _) in text.match_indices('$') {
            let labels = ["$HOME", "$REPO", "$USER@$HOST"];
            for (label, count) in labels.into_iter().zip(&mut self.aliases) {
                if text[at..].strip_prefix(label).is_some_and(boundary) {
                    *count = count.saturating_add(1);
                    break;
                }
            }
        }
    }
    fn handle(&mut self, kind: broxy_vault::RefKind) {
        use broxy_vault::RefKind;
        let count = match kind {
            RefKind::Secret => &mut self.private[0],
            RefKind::Pem => &mut self.private[1],
            RefKind::Jwt => &mut self.private[2],
            RefKind::Env => &mut self.private[3],
            RefKind::Pii => &mut self.private[4],
            RefKind::Org => &mut self.private[5],
            RefKind::Patient => &mut self.private[6],
            RefKind::Account => &mut self.private[7],
            RefKind::Sha256 => &mut self.ids[0],
            RefKind::Hash => &mut self.ids[1],
            RefKind::Uuid => &mut self.ids[2],
            RefKind::Log => return,
        };
        *count = count.saturating_add(1);
    }

    fn add(&mut self, text: &str) {
        self.aliases(text);
        for span in broxy_vault::iter_handles(text) {
            self.handle(span.handle.kind());
        }
    }
}

fn gains<const N: usize>(after: [u64; N], before: [u64; N]) -> u64 {
    after
        .into_iter()
        .zip(before)
        .map(|(a, b)| a.saturating_sub(b))
        .fold(0, u64::saturating_add)
}

impl Meter {
    pub fn aliases(&mut self, text: &str) {
        if matches!(self.input, Some((_, Some(_)))) {
            self.marks.aliases(text);
        }
    }
    pub fn replaced(&mut self) {
        self.direct = self.direct.saturating_add(1);
    }
    pub fn handle(&mut self, kind: broxy_vault::RefKind) {
        if matches!(self.input, Some((_, Some(_)))) {
            self.marks.handle(kind);
        }
    }

    pub fn input(&mut self, bytes: u64, whole: Option<&str>) {
        self.input = Some((
            bytes,
            whole.map(|text| {
                let mut marks = Marks::default();
                marks.add(text);
                marks
            }),
        ));
    }
    pub fn output(&mut self, text: &str) {
        if let Ok(bytes) = u64::try_from(text.len()) {
            self.bytes = self.bytes.saturating_add(bytes);
        }
    }
    pub fn sample(&self, log_read: bool) -> Impact {
        let mut impact = Impact::default();
        if log_read {
            impact.log_read_bytes = self.bytes;
        } else if let Some((bytes, before)) = &self.input {
            impact.pairs = 1;
            impact.input_bytes = *bytes;
            impact.output_bytes = self.bytes;
            impact.expanded = u64::from(self.bytes > *bytes);
            if let Some(old) = before {
                impact.privacy_marks = self
                    .direct
                    .saturating_add(gains(self.marks.aliases, old.aliases))
                    .saturating_add(gains(self.marks.private, old.private));
                impact.identifier_marks = gains(self.marks.ids, old.ids);
            } else {
                impact.truncated = 1;
            }
        }
        impact
    }
}

impl Impact {
    pub fn merge(&mut self, other: Self) {
        for (dest, n) in [
            (&mut self.pairs, other.pairs),
            (&mut self.input_bytes, other.input_bytes),
            (&mut self.output_bytes, other.output_bytes),
            (&mut self.log_read_bytes, other.log_read_bytes),
            (&mut self.expanded, other.expanded),
            (&mut self.truncated, other.truncated),
            (&mut self.privacy_marks, other.privacy_marks),
            (&mut self.identifier_marks, other.identifier_marks),
        ] {
            *dest = dest.saturating_add(n);
        }
    }
    pub fn net_bytes(self) -> i128 {
        i128::from(self.input_bytes)
            - i128::from(self.output_bytes)
            - i128::from(self.log_read_bytes)
    }
}
