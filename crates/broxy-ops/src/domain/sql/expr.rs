//! Precedence climbing. Each infix production consumes its required operands.
use super::{Parsed, Parser, TokenKind};

#[derive(Clone, Copy)]
enum Infix {
    Binary,
    Is,
    Between,
    In,
    Pattern,
    Cast,
    Collate,
    NullTest,
}

fn infix(word: &str, following: &str) -> Option<(u8, Infix)> {
    let op = match (word, following) {
        ("OR", _) => (1, Infix::Binary),
        ("AND", _) => (2, Infix::Binary),
        ("ISNULL" | "NOTNULL", _) | ("NOT", "NULL") => (4, Infix::NullTest),
        ("IN", _) | ("NOT", "IN") => (5, Infix::In),
        ("LIKE" | "ILIKE" | "GLOB" | "MATCH" | "REGEXP", _)
        | ("NOT", "LIKE" | "ILIKE" | "GLOB" | "MATCH" | "REGEXP") => (5, Infix::Pattern),
        ("BETWEEN", _) | ("NOT", "BETWEEN") => (6, Infix::Between),
        ("IS", _) => (7, Infix::Is),
        ("=" | "==" | "!=" | "<>" | "@>" | "<@", _) => (7, Infix::Binary),
        ("<" | "<=" | ">" | ">=", _) => (8, Infix::Binary),
        ("&" | "|" | "<<" | ">>", _) => (9, Infix::Binary),
        ("+" | "-", _) => (10, Infix::Binary),
        ("*" | "/" | "%", _) => (11, Infix::Binary),
        ("||" | "->" | "->>", _) => (12, Infix::Binary),
        ("COLLATE", _) => (13, Infix::Collate),
        ("::", _) => (15, Infix::Cast),
        _ => return None,
    };
    Some(op)
}

impl Parser {
    pub(super) fn expr(&mut self) -> Parsed {
        self.precedence(1)
    }

    fn precedence(&mut self, minimum: u8) -> Parsed {
        self.nested(|p| p.expression_level(minimum))
    }

    fn expression_level(&mut self, minimum: u8) -> Parsed {
        self.primary()?;
        self.expression_tail(minimum)
    }

    fn expression_tail(&mut self, minimum: u8) -> Parsed {
        while let Some((level, op)) = infix(self.spelling(0), self.spelling(1)) {
            if level < minimum {
                break;
            }
            self.eat("NOT");
            self.step();
            match op {
                Infix::Binary => self.precedence(level + 1)?,
                Infix::Cast => self.type_name()?,
                Infix::Collate => self.name()?,
                Infix::NullTest => (),
                Infix::Is => {
                    self.eat("NOT");
                    if self.eat("DISTINCT") {
                        self.need("FROM")?;
                    }
                    self.precedence(level + 1)?;
                }
                Infix::Between => {
                    self.precedence(3)?;
                    self.need("AND")?;
                    self.precedence(level + 1)?;
                }
                Infix::In => self.parens(Self::in_list)?,
                Infix::Pattern => {
                    self.precedence(level + 1)?;
                    if self.eat("ESCAPE") {
                        self.precedence(9)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn primary(&mut self) -> Parsed {
        if self.any(&["+", "-", "~"]) {
            return self.precedence(14);
        }
        if self.eat("NOT") {
            return self.precedence(3);
        }
        if self.literal() {
            return Ok(());
        }
        match self.spelling(0) {
            "(" => self.parens(Self::row_or_query),
            "EXISTS" => {
                self.step();
                self.parens(Self::query)
            }
            "CAST" => {
                self.step();
                self.parens(|p| {
                    p.expr()?;
                    p.need("AS")?;
                    p.type_name()
                })
            }
            "CASE" => self.case_expr(),
            _ => self.named_expr(),
        }
    }

    pub(super) fn literal(&mut self) -> bool {
        if matches!(
            self.peek(),
            Some(
                TokenKind::Number(_)
                    | TokenKind::TypedString
                    | TokenKind::SingleQuotedString
                    | TokenKind::DollarString
                    | TokenKind::Placeholder
            )
        ) {
            self.step();
            return true;
        }
        self.any(&[
            "NULL",
            "TRUE",
            "FALSE",
            "CURRENT_TIMESTAMP",
            "CURRENT_TIME",
            "CURRENT_DATE",
        ])
    }

    fn row_or_query(&mut self) -> Parsed {
        if self.starts_query() {
            self.query()
        } else {
            self.list(Self::expr)
        }
    }

    fn in_list(&mut self) -> Parsed {
        if self.spelling(0) == ")" {
            Ok(())
        } else {
            self.row_or_query()
        }
    }

    fn case_expr(&mut self) -> Parsed {
        self.need("CASE")?;
        if self.spelling(0) != "WHEN" {
            self.expr()?;
        }
        self.need("WHEN")?;
        loop {
            self.expr()?;
            self.need("THEN")?;
            self.expr()?;
            if !self.eat("WHEN") {
                break;
            }
        }
        self.clause("ELSE", Self::expr)?;
        self.need("END")
    }

    fn named_expr(&mut self) -> Parsed {
        self.ident()?;
        while self.eat(".") {
            if self.eat("*") {
                return Ok(());
            }
            self.ident()?;
        }
        if self.spelling(0) != "(" {
            return Ok(());
        }
        self.parens(Self::arguments)?;
        if self.eat("FILTER") {
            self.parens(|p| {
                p.need("WHERE")?;
                p.expr()
            })?;
        }
        if self.eat("OVER") {
            if self.spelling(0) == "(" {
                self.parens(Self::window)?;
            } else {
                self.ident()?;
            }
        }
        Ok(())
    }

    fn arguments(&mut self) -> Parsed {
        if self.spelling(0) == ")" || self.eat("*") {
            return Ok(());
        }
        self.any(&["DISTINCT", "ALL"]);
        self.list(Self::expr)?;
        self.order_by().map(|_| ())
    }

    pub(super) fn window(&mut self) -> Parsed {
        if self.is_ident() {
            self.ident()?;
        }
        if self.eat("PARTITION") {
            self.need("BY")?;
            self.list(Self::expr)?;
        }
        self.order_by()?;
        if self.any(&["ROWS", "RANGE", "GROUPS"]) {
            if self.eat("BETWEEN") {
                self.frame_bound()?;
                self.need("AND")?;
            }
            self.frame_bound()?;
            if self.eat("EXCLUDE") {
                if self.eat("CURRENT") {
                    self.need("ROW")?;
                } else if self.eat("NO") {
                    self.need("OTHERS")?;
                } else {
                    self.one_of(&["GROUP", "TIES"])?;
                }
            }
        }
        Ok(())
    }

    fn frame_bound(&mut self) -> Parsed {
        if self.eat("CURRENT") {
            return self.need("ROW");
        }
        if !self.eat("UNBOUNDED") {
            self.expr()?;
        }
        self.one_of(&["PRECEDING", "FOLLOWING"])
    }

    pub(super) fn type_name(&mut self) -> Parsed {
        self.name()?;
        self.any(&["PRECISION", "VARYING"]);
        self.type_parameters()?;
        if self.any(&["WITH", "WITHOUT"]) {
            self.need("TIME")?;
            self.need("ZONE")?;
        }
        while self.eat("[]") {}
        Ok(())
    }

    pub(super) fn type_parameters(&mut self) -> Parsed {
        if self.spelling(0) == "(" {
            self.parens(|p| {
                p.signed_number()?;
                if p.eat(",") {
                    p.signed_number()?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    pub(super) fn signed_number(&mut self) -> Parsed {
        self.any(&["+", "-"]);
        if !matches!(self.peek(), Some(TokenKind::Number(_))) {
            return self.error("numeric literal");
        }
        self.step();
        Ok(())
    }

    pub(super) fn offset_count(&mut self) -> Parsed {
        self.nested(|p| {
            // OFFSET accepts a full expression; the ROW(S) suffix belongs only to a
            // simple value (including signed numbers and parenthesized expressions).
            match p.spelling(0) {
                "+" | "-"
                    if matches!(
                        p.tokens.as_slice().get(1).map(|t| &t.kind),
                        Some(TokenKind::Number(_))
                    ) =>
                {
                    p.signed_number()?;
                }
                "+" | "-" | "NOT" | "~" => return p.expression_level(1),
                _ => p.primary()?,
            }
            if p.any(&["ROW", "ROWS"]) {
                Ok(())
            } else {
                p.expression_tail(1)
            }
        })
    }

    pub(super) fn order_term(&mut self) -> Parsed {
        self.expr()?;
        self.any(&["ASC", "DESC"]);
        if self.eat("NULLS") {
            self.one_of(&["FIRST", "LAST"])?;
        }
        Ok(())
    }
}
