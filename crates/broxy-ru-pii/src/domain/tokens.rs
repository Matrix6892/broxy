//! Semantic-Preserving Typed Tokens (`[<SemanticTag>:{{ref:<kind>_<hex>}}]`).
//!
//! Preserves legal/tax/clinical form (`ООО` vs `ИП` vs `Сотрудник` vs `Пациент` vs `Карта-МИР`)
//! for cloud LLM reasoning while keeping the underlying `ScopedPii` vault handle sealed.

use std::fmt;

use broxy_vault::{HANDLE_PREFIX, HANDLE_SUFFIX, RefHandle, TaintLevel};

use crate::domain::error::RuPiiError;
use crate::domain::types::RuEntityKind;

/// Maximum UTF-8 byte length of a rendered semantic token.
pub const MAX_SEMANTIC_TOKEN_BYTES: usize = 128;

/// Validated semantic-preserving typed PII token (`[ООО:{{ref:org_<hex>}}]`).
///
/// Direct construction without kind/handle alignment check is forbidden.
///
/// ```compile_fail,E0451
/// use broxy_ru_pii::{RuEntityKind, SemanticToken};
/// fn forge(handle: broxy_vault::RefHandle) {
///     let _ = SemanticToken { kind: RuEntityKind::OrgOoo, handle, rendered: String::new() };
/// }
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SemanticToken {
    kind: RuEntityKind,
    handle: RefHandle,
    rendered: String,
}

impl SemanticToken {
    /// Builds a validated semantic token, enforcing that `handle` is `ScopedPii` and matches `kind`.
    pub fn new(kind: RuEntityKind, handle: RefHandle) -> Result<Self, RuPiiError> {
        if handle.taint() != TaintLevel::ScopedPii || handle.kind() != kind.ref_kind() {
            return Err(RuPiiError::InvalidSemanticToken);
        }
        let rendered = format!("[{}:{}]", kind.semantic_tag(), handle.as_str());
        if rendered.len() > MAX_SEMANTIC_TOKEN_BYTES {
            return Err(RuPiiError::InvalidSemanticToken);
        }
        Ok(Self {
            kind,
            handle,
            rendered,
        })
    }

    /// Parses and validates a wire semantic token `[<SemanticTag>:{{ref:<kind>_<hex>}}]`.
    pub fn parse(raw: &str) -> Result<Self, RuPiiError> {
        if raw.len() > MAX_SEMANTIC_TOKEN_BYTES {
            return Err(RuPiiError::InvalidSemanticToken);
        }
        let inner = raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .ok_or(RuPiiError::InvalidSemanticToken)?;
        let (tag, handle_raw) = inner
            .split_once(':')
            .ok_or(RuPiiError::InvalidSemanticToken)?;
        let kind = RuEntityKind::from_semantic_tag(tag).ok_or(RuPiiError::InvalidSemanticToken)?;
        let handle = RefHandle::parse(handle_raw).map_err(|_| RuPiiError::InvalidSemanticToken)?;
        if handle.taint() != TaintLevel::ScopedPii || handle.kind() != kind.ref_kind() {
            return Err(RuPiiError::InvalidSemanticToken);
        }
        Ok(Self {
            kind,
            handle,
            rendered: raw.to_owned(),
        })
    }

    /// Semantic entity kind preserved by this token.
    #[must_use]
    pub const fn kind(&self) -> RuEntityKind {
        self.kind
    }

    /// Underlying `broxy-vault` `ScopedPii` handle.
    #[must_use]
    pub const fn handle(&self) -> &RefHandle {
        &self.handle
    }

    /// Rendered wire representation safe for cloud LLM context.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.rendered
    }
}

impl fmt::Display for SemanticToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.rendered)
    }
}

impl fmt::Debug for SemanticToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SemanticToken")
            .field("kind", &self.kind)
            .field("ref_kind", &self.handle.kind())
            .finish_non_exhaustive()
    }
}

/// Byte span of a parsed [`SemanticToken`] in UTF-8 text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticTokenSpan {
    pub start: usize,
    pub end: usize,
    pub token: SemanticToken,
}

/// Yields all validated semantic tokens in source order for local authorized sink rehydration.
pub fn iter_semantic_tokens(text: &str) -> impl Iterator<Item = SemanticTokenSpan> + '_ {
    let mut cursor = 0usize;
    std::iter::from_fn(move || {
        while let Some(offset) = text.get(cursor..)?.find('[') {
            let start = cursor + offset;
            cursor = start + 1;
            let limit = text
                .floor_char_boundary(text.len().min(start.saturating_add(MAX_SEMANTIC_TOKEN_BYTES)));
            let window = text.get(start..limit)?;
            if !window.contains(HANDLE_PREFIX) {
                continue;
            }
            if let Some(close_rel) = window.find(&format!("{HANDLE_SUFFIX}]")) {
                let end = start + close_rel + HANDLE_SUFFIX.len() + 1;
                if let Some(candidate) = text.get(start..end)
                    && let Ok(token) = SemanticToken::parse(candidate)
                {
                    cursor = end;
                    return Some(SemanticTokenSpan { start, end, token });
                }
            }
        }
        None
    })
}
