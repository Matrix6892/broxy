//! Syntax-only recognizer for the SQLite/PostgreSQL core. The lexer owns
//! statement boundaries; a semicolon terminates a grammar production only
//! where that production permits one (including trigger bodies).
mod ddl;
mod dml;
mod expr;
mod lexer;
mod query;
mod sqlite;
mod stmt;

use lexer::{Token, TokenKind};

type Parsed = Result<(), String>;
type Rule = fn(&mut Parser) -> Parsed;

/// Validate one or more complete statements without connecting to a database.
pub fn validate_sql(input: &str) -> Parsed {
    let mut parser = Parser {
        tokens: lexer::lex(input)?.into_iter(),
        eof: input.len(),
        depth: 0,
    };
    while parser.eat(";") {}
    if parser.peek().is_none() {
        return parser.error("SQL statement");
    }
    loop {
        parser.statement()?;
        if parser.peek().is_none() {
            return Ok(());
        }
        parser.need(";")?;
        while parser.eat(";") {}
        if parser.peek().is_none() {
            return Ok(());
        }
    }
}

struct Parser {
    tokens: std::vec::IntoIter<Token>,
    eof: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<&TokenKind> {
        self.tokens.as_slice().first().map(|t| &t.kind)
    }

    fn spelling(&self, ahead: usize) -> &str {
        self.tokens
            .as_slice()
            .get(ahead)
            .map_or("", |t| t.kind.spelling())
    }

    fn step(&mut self) {
        self.tokens.next();
    }

    fn eat(&mut self, spelling: &str) -> bool {
        if self.spelling(0) != spelling {
            return false;
        }
        self.step();
        true
    }

    fn any(&mut self, words: &[&str]) -> bool {
        if !words.contains(&self.spelling(0)) {
            return false;
        }
        self.step();
        true
    }

    fn error<T>(&self, expected: &str) -> Result<T, String> {
        let offset = self
            .tokens
            .as_slice()
            .first()
            .map_or(self.eof, |t| t.offset);
        Err(format!("expected {expected} at byte {offset}"))
    }

    fn need(&mut self, word: &str) -> Parsed {
        if self.eat(word) {
            Ok(())
        } else {
            self.error(word)
        }
    }

    fn one_of(&mut self, words: &[&str]) -> Parsed {
        if self.any(words) {
            Ok(())
        } else {
            self.error(&words.join(" or "))
        }
    }

    fn is_ident(&self) -> bool {
        match self.peek() {
            Some(
                TokenKind::QuotedIdent(_)
                | TokenKind::Punctuation(lexer::Punctuation::EmptyBrackets),
            ) => true,
            Some(TokenKind::Word(word)) => !RESERVED.contains(&word.as_str()),
            Some(
                TokenKind::SingleQuotedString
                | TokenKind::DollarString
                | TokenKind::TypedString
                | TokenKind::Number(_)
                | TokenKind::Placeholder
                | TokenKind::Operator(_)
                | TokenKind::Punctuation(_),
            )
            | None => false,
        }
    }

    fn ident(&mut self) -> Parsed {
        if !self.is_ident() {
            return self.error("identifier");
        }
        self.step();
        Ok(())
    }

    fn name(&mut self) -> Parsed {
        self.ident()?;
        while self.eat(".") {
            self.ident()?;
        }
        Ok(())
    }

    fn alias(&mut self) -> Parsed {
        if self.eat("AS") {
            return self.as_label();
        }
        if self.is_ident() {
            self.step();
        }
        Ok(())
    }

    fn as_label(&mut self) -> Parsed {
        const AS_LABELS: &[&str] = &[
            "LEFT", "RIGHT", "INNER", "OUTER", "FULL", "CROSS", "NATURAL", "JOIN", "LIKE",
            "ILIKE", "GLOB", "REGEXP", "MATCH", "ISNULL", "NOTNULL",
        ];
        if self.is_ident()
            || matches!(self.peek(), Some(TokenKind::Word(w)) if AS_LABELS.contains(&w.as_str()))
        {
            self.step();
            return Ok(());
        }
        self.error("identifier")
    }

    fn table_alias(&mut self) -> Result<bool, String> {
        if self.eat("AS") {
            self.ident()?;
            return Ok(true);
        }
        if self.is_ident() {
            self.step();
            return Ok(true);
        }
        Ok(false)
    }

    fn list(&mut self, item: Rule) -> Parsed {
        item(self)?;
        while self.eat(",") {
            item(self)?;
        }
        Ok(())
    }

    fn nested(&mut self, body: impl FnOnce(&mut Self) -> Parsed) -> Parsed {
        // Bound native stack usage for both prefix operators and nested statements.
        if self.depth == 64 {
            return self.error("shallower SQL nesting (limit 64)");
        }
        self.depth += 1;
        let result = body(self);
        self.depth -= 1;
        result
    }

    fn parens(&mut self, body: impl FnOnce(&mut Self) -> Parsed) -> Parsed {
        self.need("(")?;
        self.nested(body)?;
        self.need(")")
    }

    fn columns(&mut self) -> Parsed {
        self.parens(|p| p.list(Self::ident))
    }

    fn optional_columns(&mut self) -> Parsed {
        if self.spelling(0) == "(" {
            self.columns()?;
        }
        Ok(())
    }

    fn clause(&mut self, keyword: &str, body: Rule) -> Parsed {
        if self.eat(keyword) {
            body(self)?;
        }
        Ok(())
    }
}

// Structural words terminate expressions and implicit aliases. QuotedIdent
// bypasses this table everywhere, including names following AS and a dot.
const RESERVED: &[&str] = &[
    "ALL",
    "ALTER",
    "AND",
    "AS",
    "ASC",
    "ATTACH",
    "BEGIN",
    "BETWEEN",
    "BY",
    "CASE",
    "CAST",
    "CHECK",
    "COLLATE",
    "COMMIT",
    "CONFLICT",
    "CONSTRAINT",
    "CREATE",
    "CROSS",
    "CURRENT_DATE",
    "CURRENT_TIME",
    "CURRENT_TIMESTAMP",
    "DEFAULT",
    "DELETE",
    "DESC",
    "DETACH",
    "DISTINCT",
    "DO",
    "DROP",
    "ELSE",
    "END",
    "ESCAPE",
    "EXCEPT",
    "EXCLUDE",
    "EXISTS",
    "EXPLAIN",
    "FALSE",
    "FETCH",
    "FILTER",
    "FOLLOWING",
    "FOR",
    "FOREIGN",
    "FROM",
    "FULL",
    "GENERATED",
    "GLOB",
    "GROUP",
    "GROUPS",
    "HAVING",
    "ILIKE",
    "IN",
    "INDEX",
    "INNER",
    "INSERT",
    "INTERSECT",
    "INTO",
    "IS",
    "ISNULL",
    "JOIN",
    "LEFT",
    "LIKE",
    "LIMIT",
    "MATCH",
    "NATURAL",
    "NOT",
    "NOTNULL",
    "NULL",
    "NULLS",
    "OFFSET",
    "ON",
    "OR",
    "ORDER",
    "OUTER",
    "OVER",
    "PARTITION",
    "PRECEDING",
    "PRIMARY",
    "RANGE",
    "REFERENCES",
    "REGEXP",
    "RELEASE",
    "RESET",
    "RETURNING",
    "RIGHT",
    "ROLLBACK",
    "ROWS",
    "SAVEPOINT",
    "SELECT",
    "SET",
    "SHOW",
    "TABLE",
    "THEN",
    "TO",
    "TRANSACTION",
    "TRIGGER",
    "TRUE",
    "TRUNCATE",
    "UNION",
    "UNIQUE",
    "UPDATE",
    "USING",
    "VACUUM",
    "VALUES",
    "VIEW",
    "WHEN",
    "WHERE",
    "WINDOW",
    "WITH",
    "WITHOUT",
];
