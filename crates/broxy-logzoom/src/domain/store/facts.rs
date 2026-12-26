//! Key-linked fact extraction with explicit ambiguity, incompleteness, and strict ID boundaries.
use std::collections::BTreeSet;
use std::num::NonZeroUsize;

use super::{ByteBudget, Context, LogEntry, LogStore, LogZoomError, LogView, RawSlice, ViewFormat};

mod boundary;
mod extract;
mod json;
mod kv;
mod notices;
mod render;

const MAX_KEY_BYTES: usize = 256;
const MAX_FIELD_BYTES: usize = 128;
const MAX_FIELDS: usize = 32;
const MAX_LIMIT: usize = 500;
const DEFAULT_LIMIT: usize = 50;
const DEFAULT_CONTEXT: usize = 4;
const DEFAULT_BUDGET: usize = 16 * 1024;
const IPC_TRANSPORT_BUDGET: usize = 262_144;

const ERR_KEY: &str = "key must be 1..=256 single-line non-control UTF-8 bytes";
const ERR_FIELD: &str = "--field requires distinct nonblank field names (1..=128 bytes, max 32)";
const ERR_LIMIT: &str = "--limit must be in 1..=500";

/// Validated non-empty literal key for linked fact lookup (never echoed in error messages).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactKey(String);

impl TryFrom<String> for FactKey {
    type Error = &'static str;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        validate_key(&raw)?;
        Ok(Self(raw))
    }
}

impl TryFrom<&str> for FactKey {
    type Error = &'static str;

    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        validate_key(raw)?;
        Ok(Self(raw.to_owned()))
    }
}

impl FactKey {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Compiles a token-boundary-safe `regex-automata` pattern for existing `LogView::Grep`.
    #[must_use]
    pub fn daemon_pattern(&self) -> String {
        boundary::daemon_pattern(&self.0)
    }
}

/// Validated field name requested for projection (never echoed in validation errors).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldName(String);

impl TryFrom<String> for FieldName {
    type Error = &'static str;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        validate_field(&raw)?;
        Ok(Self(raw))
    }
}

impl TryFrom<&str> for FieldName {
    type Error = &'static str;

    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        validate_field(raw)?;
        Ok(Self(raw.to_owned()))
    }
}

impl FieldName {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Bounded maximum number of matched records returned by one fact lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactLimit(usize);

impl FactLimit {
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

impl TryFrom<usize> for FactLimit {
    type Error = &'static str;

    fn try_from(value: usize) -> Result<Self, Self::Error> {
        if !(1..=MAX_LIMIT).contains(&value) {
            return Err(ERR_LIMIT);
        }
        Ok(Self(value))
    }
}

/// Validated query for key-linked fact retrieval in a stored redacted log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactQuery {
    key: FactKey,
    fields: Vec<FieldName>,
    limit: FactLimit,
    from: NonZeroUsize,
    context: Context,
    budget: ByteBudget,
}

impl FactQuery {
    /// Validates and constructs a key-linked fact query with default paging when omitted.
    pub fn try_new(
        key: FactKey,
        fields: Vec<FieldName>,
        limit: Option<FactLimit>,
        from: Option<NonZeroUsize>,
        context: Option<Context>,
        budget: Option<ByteBudget>,
    ) -> Result<Self, &'static str> {
        if fields.len() > MAX_FIELDS {
            return Err(ERR_FIELD);
        }
        let mut unique = BTreeSet::new();
        for field in &fields {
            if !unique.insert(field.as_str()) {
                return Err(ERR_FIELD);
            }
        }
        Ok(Self {
            key,
            fields,
            limit: limit.unwrap_or(FactLimit(DEFAULT_LIMIT)),
            from: from.unwrap_or(NonZeroUsize::MIN),
            context: match context {
                Some(value) => value,
                None => Context::try_from(DEFAULT_CONTEXT)?,
            },
            budget: match budget {
                Some(value) => value,
                None => ByteBudget::try_from(DEFAULT_BUDGET)?,
            },
        })
    }

    #[must_use]
    pub const fn key(&self) -> &FactKey {
        &self.key
    }

    #[must_use]
    pub fn fields(&self) -> &[FieldName] {
        &self.fields
    }

    #[must_use]
    pub const fn limit(&self) -> FactLimit {
        self.limit
    }

    #[must_use]
    pub const fn from(&self) -> NonZeroUsize {
        self.from
    }

    #[must_use]
    pub const fn context(&self) -> Context {
        self.context
    }

    #[must_use]
    pub const fn budget(&self) -> ByteBudget {
        self.budget
    }

    /// Builds the single `log_view.v1` IPC request executed on an unchanged running daemon.
    pub fn daemon_view(&self) -> Result<LogView, &'static str> {
        let daemon_limit = self
            .limit
            .get()
            .saturating_mul(2)
            .clamp(self.limit.get().saturating_add(1), MAX_LIMIT.saturating_add(12));
        Ok(LogView::Grep {
            pattern: self.key.daemon_pattern(),
            max_matches: daemon_limit,
            from: self.from,
            context: self.context,
            output: ViewFormat::Numbered(ByteBudget::try_from(IPC_TRANSPORT_BUDGET)?),
        })
    }

    /// Builds a numbered view carrying the caller's byte budget for post-alias limiting.
    #[must_use]
    pub fn render_view(&self) -> LogView {
        LogView::Grep {
            pattern: String::new(),
            max_matches: self.limit.get(),
            from: self.from,
            context: self.context,
            output: ViewFormat::Numbered(self.budget),
        }
    }
}

fn validate_key(raw: &str) -> Result<(), &'static str> {
    if raw.is_empty()
        || raw.len() > MAX_KEY_BYTES
        || raw.trim().is_empty()
        || raw.chars().any(char::is_control)
    {
        return Err(ERR_KEY);
    }
    Ok(())
}

fn validate_field(raw: &str) -> Result<(), &'static str> {
    if raw.is_empty()
        || raw.len() > MAX_FIELD_BYTES
        || raw.trim() != raw
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ERR_FIELD);
    }
    Ok(())
}

impl LogStore {
    /// Extracts key-linked facts directly from a live stored log entry.
    pub fn facts_at(
        &mut self,
        handle: &str,
        query: &FactQuery,
        now_ms: u64,
    ) -> Result<RawSlice, LogZoomError> {
        self.lookup(handle, now_ms)?.facts(query)
    }
}

impl LogEntry {
    /// Extracts key-linked facts directly from this indexed entry.
    pub fn facts(&self, query: &FactQuery) -> Result<RawSlice, LogZoomError> {
        let mut meta = notices::SourceMeta::default();
        if self.omitted_lines > 0 {
            let unit = if self.omitted_lines == 1 { "line" } else { "lines" };
            meta.partial_notices.push(format!(
                "partial log: omitted {} malformed private JSON {unit}",
                self.omitted_lines
            ));
        }
        if self.extent != super::Extent::Complete
            || self.map.source(self.line_count()) > self.line_count()
        {
            meta.capture_incomplete = true;
        }
        let pattern = query.key().daemon_pattern();
        let daemon_limit = query
            .limit()
            .get()
            .saturating_mul(2)
            .clamp(query.limit().get().saturating_add(1), MAX_LIMIT.saturating_add(12));
        let mut selected = Vec::new();
        let mut seen = 0usize;
        let mut next = 1usize;
        self.search(&pattern, |first, last| {
            let hit = self.map.source(first);
            if hit < query.from().get() {
                return true;
            }
            if seen == daemon_limit {
                meta.daemon_match_limit_from = Some(hit);
                return false;
            }
            seen += 1;
            let (left, right) =
                self.map
                    .neighbors(first, last, query.context().get(), self.line_count());
            for row in left.max(next)..=right {
                selected.push((
                    self.map.source(row),
                    self.rows(row, row).trim_end_matches(['\r', '\n']),
                ));
                next = row + 1;
            }
            true
        })?;
        Ok(render::render_facts(
            self.handle().as_str(),
            &selected,
            query,
            meta,
        ))
    }
}

/// Analyzes and projects a numbered page returned by `LogView::Grep` on an existing daemon.
pub fn facts_from_view_page(
    handle: &str,
    query: &FactQuery,
    page: &RawSlice,
) -> Result<RawSlice, LogZoomError> {
    let (owned_rows, meta) = notices::decode_view_page(page)?;
    let rows: Vec<(usize, &str)> = owned_rows
        .iter()
        .map(|(line_no, body)| (*line_no, body.as_str()))
        .collect();
    Ok(render::render_facts(handle, &rows, query, meta))
}
