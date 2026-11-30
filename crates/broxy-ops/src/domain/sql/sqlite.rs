use super::lexer::{NumberKind, Punctuation};
use super::{Parsed, Parser, TokenKind};

// SQLite's "nm" accepts identifiers, quoted names and fallback keywords, including
// LEFT/FULL/etc. Only these structural keywords cannot stand for an unquoted name.
const RESERVED_NAMES: &[&str] = &[
    "ADD",
    "ALL",
    "ALTER",
    "AND",
    "AS",
    "AUTOINCREMENT",
    "BETWEEN",
    "CASE",
    "CHECK",
    "COLLATE",
    "COMMIT",
    "CONSTRAINT",
    "CREATE",
    "DEFAULT",
    "DEFERRABLE",
    "DELETE",
    "DISTINCT",
    "DROP",
    "ELSE",
    "ESCAPE",
    "EXCEPT",
    "EXISTS",
    "FOREIGN",
    "FROM",
    "GROUP",
    "HAVING",
    "IN",
    "INDEX",
    "INSERT",
    "INTERSECT",
    "INTO",
    "IS",
    "ISNULL",
    "JOIN",
    "LIMIT",
    "NOT",
    "NOTHING",
    "NOTNULL",
    "NULL",
    "ON",
    "OR",
    "ORDER",
    "PRIMARY",
    "REFERENCES",
    "RETURNING",
    "SELECT",
    "SET",
    "TABLE",
    "THEN",
    "TO",
    "TRANSACTION",
    "UNION",
    "UNIQUE",
    "UPDATE",
    "USING",
    "VALUES",
    "WHEN",
    "WHERE",
];

impl Parser {
    pub(super) fn pragma(&mut self) -> Parsed {
        self.need("PRAGMA")?;
        self.sqlite_qualified_name()?;
        if self.eat("=") {
            return self.pragma_value();
        }
        if self.spelling(0) == "(" {
            self.parens(Self::pragma_value)?;
        }
        Ok(())
    }

    fn pragma_value(&mut self) -> Parsed {
        if self.any(&["ON", "DELETE", "DEFAULT"]) {
            return Ok(());
        }
        if self.any(&["+", "-"]) || matches!(self.peek(), Some(TokenKind::Number(_))) {
            // SQLite accepts digit separators in expressions but not in PRAGMA's signed-number.
            if !matches!(self.peek(), Some(TokenKind::Number(NumberKind::Plain))) {
                return self.error("numeric PRAGMA value");
            }
            self.step();
            return Ok(());
        }
        self.sqlite_name()
    }

    pub(super) fn create_virtual_table(&mut self) -> Parsed {
        self.need("TABLE")?;
        self.if_not_exists()?;
        self.sqlite_qualified_name()?;
        self.need("USING")?;
        self.sqlite_name()?;
        if self.spelling(0) == "(" {
            self.parens(Self::module_arguments)?;
        }
        Ok(())
    }

    fn module_arguments(&mut self) -> Parsed {
        // The module interprets the arguments. SQLite only balances parentheses here.
        while self.peek().is_some() && self.spelling(0) != ")" {
            if self.spelling(0) == "(" {
                self.parens(Self::module_arguments)?;
            } else {
                self.step();
            }
        }
        Ok(())
    }

    fn sqlite_name(&mut self) -> Parsed {
        match self.peek() {
            Some(TokenKind::Word(word)) if !RESERVED_NAMES.contains(&word.as_str()) => (),
            Some(
                TokenKind::QuotedIdent(_)
                | TokenKind::SingleQuotedString
                | TokenKind::Punctuation(Punctuation::EmptyBrackets),
            ) => (),
            _ => return self.error("SQLite name"),
        }
        self.step();
        Ok(())
    }

    fn sqlite_qualified_name(&mut self) -> Parsed {
        self.sqlite_name()?;
        self.clause(".", Self::sqlite_name)
    }
}
