//! Read-only bounded SQL query guard stopping DML/DDL, stacked queries, and mass PII dumps.
use crate::domain::action_guard::sql_lex::{SqlToken, lex_sql};
use crate::domain::action_guard::{ActionViolation, ApprovedSqlQuery, RowBudget};
use serde::{Deserialize, Serialize};

const MAX_SQL_BYTES: usize = 32 * 1024;

const FORBIDDEN_KEYWORDS: &[&str] = &[
    "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "TRUNCATE", "CREATE", "GRANT", "REVOKE",
    "COPY", "MERGE", "CALL", "EXEC", "EXECUTE", "ATTACH", "DETACH", "PRAGMA", "VACUUM", "INTO",
    "LOCK", "SET", "DO", "LOAD", "REINDEX", "CLUSTER", "EXPLAIN", "PREPARE", "DEALLOCATE",
    "OUTFILE", "DUMPFILE",
];

const DANGEROUS_FUNCTIONS: &[&str] = &[
    "PG_READ_FILE", "PG_READ_BINARY_FILE", "PG_LS_DIR", "PG_STAT_FILE", "LO_IMPORT", "LO_EXPORT",
    "XP_CMDSHELL", "LOAD_FILE", "DBLINK", "DBLINK_EXEC", "PG_SLEEP",
];

/// Policy for SQL query validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlGuardPolicy {
    pub max_rows: RowBudget,
    pub forbid_select_star: bool,
}

impl SqlGuardPolicy {
    pub const fn strict(max_rows: RowBudget) -> Self {
        Self {
            max_rows,
            forbid_select_star: true,
        }
    }

    pub const fn allow_select_star(max_rows: RowBudget) -> Self {
        Self {
            max_rows,
            forbid_select_star: false,
        }
    }
}

pub(super) fn authorize(
    policy: &SqlGuardPolicy,
    query: &str,
) -> Result<ApprovedSqlQuery, Vec<ActionViolation>> {
    if query.len() > MAX_SQL_BYTES {
        return Err(vec![ActionViolation::SqlSyntaxError(
            "SQL query exceeds 32 KiB limit".into(),
        )]);
    }
    let tokens = match lex_sql(query) {
        Ok(t) => t,
        Err(msg) => return Err(vec![ActionViolation::SqlSyntaxError(msg)]),
    };
    let tokens = strip_single_trailing_semicolon(&tokens)?;
    if tokens.is_empty() {
        return Err(vec![ActionViolation::SqlSyntaxError(
            "empty SQL query".into(),
        )]);
    }

    let mut violations = Vec::new();
    check_leading_select(tokens, &mut violations);
    check_forbidden_tokens(tokens, policy, &mut violations);
    let outer_limit = extract_outer_limit(tokens, policy.max_rows, &mut violations);

    if violations.is_empty() {
        let verified = outer_limit.unwrap_or(policy.max_rows.get());
        Ok(ApprovedSqlQuery::new(query.to_owned(), verified))
    } else {
        Err(violations)
    }
}

fn strip_single_trailing_semicolon(tokens: &[SqlToken]) -> Result<&[SqlToken], Vec<ActionViolation>> {
    let trimmed = if matches!(tokens.last(), Some(SqlToken::Semicolon)) {
        tokens.get(..tokens.len().saturating_sub(1)).unwrap_or(&[])
    } else {
        tokens
    };
    if trimmed.iter().any(|t| matches!(t, SqlToken::Semicolon)) {
        return Err(vec![ActionViolation::SqlStackedQueryForbidden]);
    }
    Ok(trimmed)
}

fn check_leading_select(tokens: &[SqlToken], violations: &mut Vec<ActionViolation>) {
    match tokens.first() {
        Some(SqlToken::Word(w)) if w == "SELECT" => {}
        Some(SqlToken::Word(w)) if w == "WITH" => {
            if !has_outer_select(tokens) {
                violations.push(ActionViolation::SqlMustStartWithSelect);
            }
        }
        Some(
            SqlToken::Word(_)
            | SqlToken::Number(_)
            | SqlToken::QuotedIdent
            | SqlToken::StringLiteral
            | SqlToken::LParen
            | SqlToken::RParen
            | SqlToken::Comma
            | SqlToken::Dot
            | SqlToken::Star
            | SqlToken::Semicolon
            | SqlToken::Other,
        )
        | None => violations.push(ActionViolation::SqlMustStartWithSelect),
    }
}

fn has_outer_select(tokens: &[SqlToken]) -> bool {
    let mut depth: usize = 0;
    for tok in tokens {
        match tok {
            SqlToken::LParen => depth += 1,
            SqlToken::RParen => depth = depth.saturating_sub(1),
            SqlToken::Word(w) if depth == 0 && w == "SELECT" => return true,
            SqlToken::Word(_)
            | SqlToken::Number(_)
            | SqlToken::QuotedIdent
            | SqlToken::StringLiteral
            | SqlToken::Comma
            | SqlToken::Dot
            | SqlToken::Star
            | SqlToken::Semicolon
            | SqlToken::Other => {}
        }
    }
    false
}

fn check_forbidden_tokens(
    tokens: &[SqlToken],
    policy: &SqlGuardPolicy,
    violations: &mut Vec<ActionViolation>,
) {
    let mut depth: usize = 0;
    for (idx, tok) in tokens.iter().enumerate() {
        match tok {
            SqlToken::LParen => depth += 1,
            SqlToken::RParen => {
                if depth == 0 {
                    violations.push(ActionViolation::SqlSyntaxError(
                        "unmatched closing parenthesis".into(),
                    ));
                } else {
                    depth -= 1;
                }
            }
            SqlToken::Word(word) => {
                if FORBIDDEN_KEYWORDS.contains(&word.as_str()) {
                    violations.push(ActionViolation::SqlWriteOrDdlForbidden(word.clone()));
                }
                if DANGEROUS_FUNCTIONS.contains(&word.as_str()) {
                    violations.push(ActionViolation::SqlDangerousFunctionForbidden(word.clone()));
                }
                if word == "FOR" && is_locking_clause(tokens, idx) {
                    violations.push(ActionViolation::SqlLockingClauseForbidden);
                }
            }
            SqlToken::Star if policy.forbid_select_star && !is_count_star(tokens, idx) => {
                violations.push(ActionViolation::SqlSelectStarForbidden);
            }
            SqlToken::Star
            | SqlToken::Number(_)
            | SqlToken::QuotedIdent
            | SqlToken::StringLiteral
            | SqlToken::Comma
            | SqlToken::Dot
            | SqlToken::Semicolon
            | SqlToken::Other => {}
        }
    }
    if depth != 0 {
        violations.push(ActionViolation::SqlSyntaxError(
            "unclosed parenthesis in SQL".into(),
        ));
    }
}

fn is_locking_clause(tokens: &[SqlToken], for_idx: usize) -> bool {
    matches!(
        tokens.get(for_idx + 1),
        Some(SqlToken::Word(next))
            if matches!(next.as_str(), "UPDATE" | "SHARE" | "KEY" | "NO")
    )
}

fn is_count_star(tokens: &[SqlToken], star_idx: usize) -> bool {
    let Some(prev2) = star_idx.checked_sub(2).and_then(|i| tokens.get(i)) else {
        return false;
    };
    let Some(prev1) = star_idx.checked_sub(1).and_then(|i| tokens.get(i)) else {
        return false;
    };
    let next1 = tokens.get(star_idx + 1);
    matches!(prev2, SqlToken::Word(w) if w == "COUNT")
        && matches!(prev1, SqlToken::LParen)
        && matches!(next1, Some(SqlToken::RParen))
}

fn extract_outer_limit(
    tokens: &[SqlToken],
    max_rows: RowBudget,
    violations: &mut Vec<ActionViolation>,
) -> Option<u32> {
    let mut depth: usize = 0;
    let mut found: Option<u32> = None;

    for (idx, tok) in tokens.iter().enumerate() {
        match tok {
            SqlToken::LParen => depth += 1,
            SqlToken::RParen => depth = depth.saturating_sub(1),
            SqlToken::Word(w) if depth == 0 => {
                if matches!(w.as_str(), "UNION" | "INTERSECT" | "EXCEPT") {
                    found = None;
                } else if let Some(parsed) = parse_clause_limit(tokens, idx, w) {
                    if found.is_some() {
                        violations.push(ActionViolation::SqlSyntaxError("duplicate row limit".into()));
                        return None;
                    }
                    found = parsed;
                }
            }
            SqlToken::Word(_)
            | SqlToken::Number(_)
            | SqlToken::QuotedIdent
            | SqlToken::StringLiteral
            | SqlToken::Comma
            | SqlToken::Dot
            | SqlToken::Star
            | SqlToken::Semicolon
            | SqlToken::Other => {}
        }
    }

    match found {
        None | Some(0) => {
            violations.push(ActionViolation::RowBudgetMissing);
            None
        }
        Some(n) if n > max_rows.get() => {
            violations.push(ActionViolation::RowBudgetExceeded {
                requested: n,
                max_allowed: max_rows.get(),
            });
            None
        }
        Some(n) => Some(n),
    }
}

fn parse_clause_limit(tokens: &[SqlToken], idx: usize, word: &str) -> Option<Option<u32>> {
    if word == "LIMIT" {
        Some(parse_strict_limit(tokens, idx))
    } else if word == "TOP" && is_after_outer_select(tokens, idx) {
        Some(parse_top_number(tokens, idx))
    } else if word == "FETCH" {
        Some(parse_fetch_number(tokens, idx))
    } else {
        None
    }
}

fn parse_limit_number(tok: Option<&SqlToken>) -> Option<u32> {
    if let Some(SqlToken::Number(digits)) = tok {
        digits.parse::<u32>().ok()
    } else {
        None
    }
}

fn parse_strict_limit(tokens: &[SqlToken], limit_idx: usize) -> Option<u32> {
    let n = parse_limit_number(tokens.get(limit_idx + 1))?;
    // Reject arithmetic expressions such as `LIMIT 500 + 1` or `LIMIT 1, 9999`.
    let trailing_ok = match tokens.get(limit_idx + 2) {
        None | Some(SqlToken::Semicolon) | Some(SqlToken::RParen) => true,
        Some(SqlToken::Word(w)) if w == "OFFSET" => {
            parse_limit_number(tokens.get(limit_idx + 3)).is_some()
                && matches!(
                    tokens.get(limit_idx + 4),
                    None | Some(SqlToken::Semicolon) | Some(SqlToken::RParen)
                )
        }
        Some(_) => false,
    };
    trailing_ok.then_some(n)
}

fn is_after_outer_select(tokens: &[SqlToken], top_idx: usize) -> bool {
    let prev1 = top_idx.checked_sub(1).and_then(|i| tokens.get(i));
    let prev2 = top_idx.checked_sub(2).and_then(|i| tokens.get(i));
    matches!(prev1, Some(SqlToken::Word(w)) if w == "SELECT")
        || (matches!(prev1, Some(SqlToken::Word(w)) if w == "DISTINCT")
            && matches!(prev2, Some(SqlToken::Word(w)) if w == "SELECT"))
}

fn parse_top_number(tokens: &[SqlToken], top_idx: usize) -> Option<u32> {
    if let Some(SqlToken::Number(digits)) = tokens.get(top_idx + 1) {
        return digits.parse::<u32>().ok();
    }
    if matches!(tokens.get(top_idx + 1), Some(SqlToken::LParen))
        && matches!(tokens.get(top_idx + 3), Some(SqlToken::RParen))
    {
        return parse_limit_number(tokens.get(top_idx + 2));
    }
    None
}

fn parse_fetch_number(tokens: &[SqlToken], fetch_idx: usize) -> Option<u32> {
    let is_first_or_next = matches!(
        tokens.get(fetch_idx + 1),
        Some(SqlToken::Word(w)) if w == "FIRST" || w == "NEXT"
    );
    let is_rows = matches!(
        tokens.get(fetch_idx + 3),
        Some(SqlToken::Word(w)) if w == "ROW" || w == "ROWS"
    );
    if is_first_or_next && is_rows {
        parse_limit_number(tokens.get(fetch_idx + 2))
    } else {
        None
    }
}
