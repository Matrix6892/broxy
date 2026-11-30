//! PostgreSQL `CREATE SCHEMA` / `DROP SCHEMA` identifier and `RoleSpec` rules
//! matching PostgreSQL 18 `ColId` (`RESERVED_KEYWORDS | TYPE_FUNC_NAME_KEYWORDS`)
//! and `RoleSpec` (`RESERVED_KEYWORDS \ {CURRENT_ROLE, CURRENT_USER, SESSION_USER} | {NONE}`).

use super::super::{Parsed, Parser, TokenKind, lexer::QuotedIdentKind};

const PG_RESERVED: &[&str] = &[
    "ALL", "ANALYSE", "ANALYZE", "AND", "ANY", "ARRAY", "AS", "ASC", "ASYMMETRIC", "BOTH",
    "CASE", "CAST", "CHECK", "COLLATE", "COLUMN", "CONSTRAINT", "CREATE", "CURRENT_CATALOG",
    "CURRENT_DATE", "CURRENT_ROLE", "CURRENT_TIME", "CURRENT_TIMESTAMP", "CURRENT_USER",
    "DEFAULT", "DEFERRABLE", "DESC", "DISTINCT", "DO", "ELSE", "END", "EXCEPT", "FALSE",
    "FETCH", "FOR", "FOREIGN", "FROM", "GRANT", "GROUP", "HAVING", "IN", "INITIALLY",
    "INTERSECT", "INTO", "LATERAL", "LEADING", "LIMIT", "LOCALTIME", "LOCALTIMESTAMP", "NOT",
    "NULL", "OFFSET", "ON", "ONLY", "OR", "ORDER", "PLACING", "PRIMARY", "REFERENCES",
    "RETURNING", "SELECT", "SESSION_USER", "SOME", "SYMMETRIC", "SYSTEM_USER", "TABLE", "THEN",
    "TO", "TRAILING", "TRUE", "UNION", "UNIQUE", "USER", "USING", "VARIADIC", "WHEN", "WHERE",
    "WINDOW", "WITH",
];

const PG_TYPE_FUNC_NAME: &[&str] = &[
    "AUTHORIZATION", "BINARY", "COLLATION", "CONCURRENTLY", "CROSS", "CURRENT_SCHEMA", "FREEZE",
    "FULL", "ILIKE", "INNER", "IS", "ISNULL", "JOIN", "LEFT", "LIKE", "NATURAL", "NOTNULL",
    "OUTER", "OVERLAPS", "RIGHT", "SIMILAR", "TABLESAMPLE", "VERBOSE",
];

impl Parser {
    pub(super) fn create_schema(&mut self) -> Parsed {
        if self.spelling(0) == "IF" && self.spelling(1) == "NOT" {
            self.if_not_exists()?;
        }
        if self.eat("AUTHORIZATION") {
            return self.role_spec();
        }
        self.schema_ident()?;
        self.clause("AUTHORIZATION", Self::role_spec)
    }

    pub(super) fn schema_ident(&mut self) -> Parsed {
        match self.peek() {
            Some(TokenKind::QuotedIdent(QuotedIdentKind::DoubleQuoted {
                is_empty: false, ..
            })) => {
                self.step();
                Ok(())
            }
            Some(TokenKind::Word(word))
                if !PG_RESERVED.contains(&word.as_str())
                    && !PG_TYPE_FUNC_NAME.contains(&word.as_str()) =>
            {
                self.step();
                Ok(())
            }
            _ => self.error("schema identifier"),
        }
    }

    fn role_spec(&mut self) -> Parsed {
        match self.peek() {
            Some(TokenKind::QuotedIdent(QuotedIdentKind::DoubleQuoted {
                is_empty: false,
                is_lowercase_none: false,
            })) => {
                self.step();
                Ok(())
            }
            Some(TokenKind::Word(word))
                if matches!(word.as_str(), "CURRENT_ROLE" | "CURRENT_USER" | "SESSION_USER")
                    || (word.as_str() != "NONE" && !PG_RESERVED.contains(&word.as_str())) =>
            {
                self.step();
                Ok(())
            }
            _ => self.error("role specification"),
        }
    }
}
