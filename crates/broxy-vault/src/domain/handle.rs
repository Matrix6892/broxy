//! Typed pass-by-reference handles (`{{ref:...}}`) and taint classification.

use super::error::VaultError;

/// Prefix that begins every Broxy reference handle.
pub const HANDLE_PREFIX: &str = "{{ref:";
/// Suffix that terminates every Broxy reference handle.
pub const HANDLE_SUFFIX: &str = "}}";
/// Maximum byte length of a valid handle token.
pub const MAX_HANDLE_BYTES: usize = 96;

/// Security taint classification of a stored reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaintLevel {
    /// Secret material: must never leak to LLM, logs, stdout, or untrusted sinks.
    Tainted,
    /// Non-secret precision or structural reference (hash, UUID, log, scrubbed env).
    Clean,
}

/// Semantic category of a vaulted handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefKind {
    /// API keys, passwords, bearer tokens, high-entropy secrets.
    Secret,
    /// PEM-encoded private key blocks.
    Pem,
    /// JSON Web Tokens.
    Jwt,
    /// 64-hex SHA-256 digests.
    Sha256,
    /// Other long cryptographic hex digests (SHA-1, SHA-512).
    Hash,
    /// RFC-4122 UUIDs.
    Uuid,
    /// Full raw command logs managed by LogZoom.
    Log,
    /// Scrubbed environment fingerprints (home paths, private IPs, hostnames).
    Env,
}

impl RefKind {
    /// Short wire tag used inside `{{ref:<tag>_...}}`.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Secret => "sec",
            Self::Pem => "pem",
            Self::Jwt => "jwt",
            Self::Sha256 => "sha",
            Self::Hash => "hash",
            Self::Uuid => "uuid",
            Self::Log => "log",
            Self::Env => "env",
        }
    }

    /// Parses a wire tag into a [`RefKind`].
    pub fn from_tag(tag: &str) -> Result<Self, VaultError> {
        match tag {
            "sec" => Ok(Self::Secret),
            "pem" => Ok(Self::Pem),
            "jwt" => Ok(Self::Jwt),
            "sha" => Ok(Self::Sha256),
            "hash" => Ok(Self::Hash),
            "uuid" => Ok(Self::Uuid),
            "log" => Ok(Self::Log),
            "env" => Ok(Self::Env),
            other => Err(VaultError::UnknownKind(other.to_string())),
        }
    }

    /// Returns whether values of this kind carry security taint.
    #[must_use]
    pub const fn taint(self) -> TaintLevel {
        match self {
            Self::Secret | Self::Pem | Self::Jwt => TaintLevel::Tainted,
            Self::Sha256 | Self::Hash | Self::Uuid | Self::Log | Self::Env => TaintLevel::Clean,
        }
    }

    /// Whether this kind emits a non-secret passport preview (`|len=N|head..tail`).
    #[must_use]
    pub const fn allows_passport_preview(self) -> bool {
        match self {
            Self::Sha256 | Self::Hash | Self::Uuid => true,
            Self::Secret | Self::Pem | Self::Jwt | Self::Log | Self::Env => false,
        }
    }
}

/// Validated typed handle (`{{ref:<kind>_<hex_id>}}` or passport variant).
///
/// The validated representation is private.
///
/// ```compile_fail,E0451
/// use broxy_vault::{RefHandle, RefKind};
/// let _ = RefHandle { kind: RefKind::Env, id: String::new(), rendered: String::new() };
/// ```
///
/// The classification cannot be changed after parsing.
///
/// ```compile_fail,E0616
/// fn alter(mut handle: broxy_vault::RefHandle) { handle.kind = broxy_vault::RefKind::Env; }
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RefHandle {
    kind: RefKind,
    id: String,
    rendered: String,
}

impl RefHandle {
    /// Constructs a validated handle from kind, salted hex id, and optional plaintext bytes
    /// (plaintext preview is ONLY generated when `kind.allows_passport_preview()` is true).
    pub fn build(kind: RefKind, hex_id: &str, value_for_preview: &[u8]) -> Result<Self, VaultError> {
        if !is_valid_hex_id(hex_id) {
            return Err(VaultError::InvalidHandleFormat(hex_id.to_string()));
        }
        let rendered = if kind.allows_passport_preview() {
            format_passport(kind, hex_id, value_for_preview)
        } else {
            format!("{HANDLE_PREFIX}{}_{hex_id}{HANDLE_SUFFIX}", kind.tag())
        };
        Ok(Self {
            kind,
            id: hex_id.to_string(),
            rendered,
        })
    }

    /// Parses and validates a raw `{{ref:...}}` token.
    pub fn parse(raw: &str) -> Result<Self, VaultError> {
        if raw.len() > MAX_HANDLE_BYTES {
            return Err(VaultError::InvalidHandleFormat(raw.to_string()));
        }
        let body = raw
            .strip_prefix(HANDLE_PREFIX)
            .and_then(|s| s.strip_suffix(HANDLE_SUFFIX))
            .ok_or_else(|| VaultError::InvalidHandleFormat(raw.to_string()))?;

        let (head, meta) = match body.split_once('|') {
            Some((h, m)) => (h, Some(m)),
            None => (body, None),
        };
        let (tag, hex_id) = head
            .split_once('_')
            .ok_or_else(|| VaultError::InvalidHandleFormat(raw.to_string()))?;
        let kind = RefKind::from_tag(tag)?;
        if !is_valid_hex_id(hex_id) {
            return Err(VaultError::InvalidHandleFormat(raw.to_string()));
        }
        if let Some(m) = meta
            && (!kind.allows_passport_preview() || !is_valid_meta(m))
        {
            return Err(VaultError::InvalidHandleFormat(raw.to_string()));
        }
        Ok(Self {
            kind,
            id: hex_id.to_string(),
            rendered: raw.to_string(),
        })
    }

    /// Returns the semantic kind of this handle.
    #[must_use]
    pub const fn kind(&self) -> RefKind {
        self.kind
    }

    /// Returns the taint level of this handle.
    #[must_use]
    pub const fn taint(&self) -> TaintLevel {
        self.kind.taint()
    }

    /// Returns true if this handle references tainted secret material.
    #[must_use]
    pub const fn is_tainted(&self) -> bool {
        matches!(self.kind.taint(), TaintLevel::Tainted)
    }

    /// Canonical lookup key (`<tag>_<hex_id>`) independent of optional passport metadata.
    #[must_use]
    pub fn lookup_key(&self) -> String {
        format!("{}_{}", self.kind.tag(), self.id)
    }

    /// Full rendered wire representation (`{{ref:...}}`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.rendered
    }
}

// Parsed passport metadata can be arbitrary caller text.
impl std::fmt::Debug for RefHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefHandle").field("kind", &self.kind).finish_non_exhaustive()
    }
}

impl TryFrom<String> for RefHandle {
    type Error = VaultError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

/// Byte span of a parsed handle inside an arbitrary UTF-8 string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleSpan {
    pub start: usize,
    pub end: usize,
    pub handle: RefHandle,
}

/// Yields validated handles in source order without retaining a list.
pub fn iter_handles(text: &str) -> impl Iterator<Item = HandleSpan> + '_ {
    let mut cursor = 0;
    std::iter::from_fn(move || {
        while let Some(offset) = text.get(cursor..)?.find(HANDLE_PREFIX) {
            let start = cursor + offset;
            cursor = start + HANDLE_PREFIX.len();
            let limit = text.floor_char_boundary(text.len().min(start.saturating_add(MAX_HANDLE_BYTES)));
            if let Some(close) = text.get(cursor..limit)?.find(HANDLE_SUFFIX) {
                let end = cursor + close + HANDLE_SUFFIX.len();
                if let Ok(handle) = RefHandle::parse(text.get(start..end)?) {
                    cursor = end;
                    return Some(HandleSpan {start, end, handle});
                }
            }
        }
        None
    })
}

/// Collect all valid handles in left-to-right order.
#[must_use]
pub fn extract_handles(text: &str) -> Vec<HandleSpan> {
    iter_handles(text).collect()
}

/// Returns true if `text` contains at least one tainted secret handle (`sec`, `pem`, `jwt`).
#[must_use]
pub fn is_tainted_text(text: &str) -> bool {
    iter_handles(text).any(|span| span.handle.is_tainted())
}

fn format_passport(kind: RefKind, hex_id: &str, value: &[u8]) -> String {
    let len = value.len();
    let preview = if len >= 10 {
        let head = value.get(..4).unwrap_or(&[]);
        let tail = value.get(len.saturating_sub(4)..).unwrap_or(&[]);
        let head_ok = head.iter().all(|b| is_passport_preview_byte(*b));
        let tail_ok = tail.iter().all(|b| is_passport_preview_byte(*b));
        let body_graphic = value.iter().all(|b| b.is_ascii_graphic() && *b != b'|' && *b != b'}');
        if head_ok && tail_ok && body_graphic {
            let head_str = std::str::from_utf8(head).unwrap_or("");
            let tail_str = std::str::from_utf8(tail).unwrap_or("");
            let candidate = format!(
                "{HANDLE_PREFIX}{}_{hex_id}|len={len}|{head_str}..{tail_str}{HANDLE_SUFFIX}",
                kind.tag()
            );
            (candidate.len() <= MAX_HANDLE_BYTES).then_some(candidate)
        } else {
            None
        }
    } else {
        None
    };
    preview.unwrap_or_else(|| {
        let len_only = format!("{HANDLE_PREFIX}{}_{hex_id}|len={len}{HANDLE_SUFFIX}", kind.tag());
        if len_only.len() <= MAX_HANDLE_BYTES {
            len_only
        } else {
            format!("{HANDLE_PREFIX}{}_{hex_id}{HANDLE_SUFFIX}", kind.tag())
        }
    })
}

fn is_valid_hex_id(id: &str) -> bool {
    (4..=24).contains(&id.len()) && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_passport_preview_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'=' | b'.' | b'-' | b'_')
}

fn is_valid_meta(meta: &str) -> bool {
    !meta.is_empty() && meta.bytes().all(|b| b == b'|' || is_passport_preview_byte(b))
}

/// Strip even caller-supplied passport metadata before posting text to an agent.
pub fn compact_handles(text: String, mut observe: impl FnMut(RefKind)) -> String {
    let mut out = String::new();
    let mut cursor = 0;
    for span in iter_handles(&text) {
        let kind = span.handle.kind();
        observe(kind);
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
