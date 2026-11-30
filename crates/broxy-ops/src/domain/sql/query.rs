use super::{Parsed, Parser};

pub(super) enum QueryOrder {
    Unspecified,
    Ordered,
}

enum FetchClause {
    None,
    Only,
    WithTies,
}

enum JoinKind {
    Natural,
    Qualified,
}

impl JoinKind {
    fn constraint(self, parser: &mut Parser) -> Parsed {
        match self {
            Self::Natural => Ok(()),
            Self::Qualified if parser.eat("ON") => parser.expr(),
            Self::Qualified => parser.clause("USING", Parser::columns),
        }
    }
}

impl Parser {
    pub(super) fn starts_query(&self) -> bool {
        matches!(self.spelling(0), "SELECT" | "VALUES" | "WITH")
    }

    pub(super) fn query(&mut self) -> Parsed {
        self.with_clause()?;
        self.compound()
    }

    pub(super) fn data_statement(&mut self) -> Parsed {
        self.with_clause()?;
        match self.spelling(0) {
            "INSERT" | "REPLACE" => self.insert(),
            "UPDATE" => self.update(),
            "DELETE" => self.delete(),
            _ => self.compound(),
        }
    }

    fn with_clause(&mut self) -> Parsed {
        if self.eat("WITH") {
            self.eat("RECURSIVE");
            self.list(Self::cte)?;
        }
        Ok(())
    }

    fn cte(&mut self) -> Parsed {
        self.ident()?;
        self.optional_columns()?;
        self.need("AS")?;
        if self.eat("NOT") {
            self.need("MATERIALIZED")?;
        } else {
            self.eat("MATERIALIZED");
        }
        self.parens(Self::data_statement)
    }

    fn compound(&mut self) -> Parsed {
        self.query_term()?;
        while self.any(&["UNION", "INTERSECT", "EXCEPT"]) {
            self.any(&["ALL", "DISTINCT"]);
            self.query_term()?;
        }
        let order = self.order_by()?;
        let fetch = self.row_limit(order)?;
        if self.eat("FOR") {
            self.one_of(&["UPDATE", "SHARE"])?;
            if self.eat("OF") {
                self.list(Self::name)?;
            }
            if !self.eat("NOWAIT") && self.eat("SKIP") {
                self.need("LOCKED")?;
                if matches!(fetch, FetchClause::WithTies) {
                    return self.error("row lock compatible with FETCH WITH TIES");
                }
            }
        }
        Ok(())
    }

    pub(super) fn order_by(&mut self) -> Result<QueryOrder, String> {
        if !self.eat("ORDER") {
            return Ok(QueryOrder::Unspecified);
        }
        self.need("BY")?;
        self.list(Self::order_term)?;
        Ok(QueryOrder::Ordered)
    }

    fn row_limit(&mut self, order: QueryOrder) -> Result<FetchClause, String> {
        if self.eat("LIMIT") {
            if !self.eat("ALL") {
                self.expr()?;
                if self.eat(",") {
                    self.expr()?;
                    return Ok(FetchClause::None);
                }
            }
            self.clause("OFFSET", Self::offset_count)?;
            return Ok(FetchClause::None);
        }
        if self.eat("OFFSET") {
            self.offset_count()?;
            if self.eat("FETCH") {
                return self.fetch(order);
            }
            return Ok(FetchClause::None);
        }
        if self.eat("FETCH") {
            let fetch = self.fetch(order)?;
            self.clause("OFFSET", Self::offset_count)?;
            return Ok(fetch);
        }
        Ok(FetchClause::None)
    }

    fn fetch(&mut self, order: QueryOrder) -> Result<FetchClause, String> {
        self.one_of(&["FIRST", "NEXT"])?;
        match (self.spelling(0), self.spelling(1)) {
            // The count itself may be an identifier spelled ROW or ROWS.
            ("ROW" | "ROWS", "ROW" | "ROWS") => self.step(),
            ("ROW" | "ROWS", _) => (),
            ("+" | "-", _) => self.signed_number()?,
            ("NOT" | "~" | "ONLY", _) => return self.error("FETCH count or ROW(S)"),
            _ => self.primary()?,
        }
        self.one_of(&["ROW", "ROWS"])?;
        if self.eat("ONLY") {
            return Ok(FetchClause::Only);
        }
        self.need("WITH")?;
        if matches!(order, QueryOrder::Unspecified) {
            return self.error("ORDER BY for FETCH WITH TIES");
        }
        self.need("TIES")?;
        Ok(FetchClause::WithTies)
    }

    fn query_term(&mut self) -> Parsed {
        if self.eat("VALUES") {
            return self.list(Self::tuple);
        }
        if self.spelling(0) == "(" {
            return self.parens(Self::query);
        }
        self.need("SELECT")?;
        if self.eat("DISTINCT") {
            if self.eat("ON") {
                self.tuple()?;
            }
        } else {
            self.eat("ALL");
        }
        self.projections()?;
        self.clause("FROM", Self::table_refs)?;
        self.clause("WHERE", Self::expr)?;
        if self.eat("GROUP") {
            self.need("BY")?;
            self.list(Self::expr)?;
        }
        self.clause("HAVING", Self::expr)?;
        if self.eat("WINDOW") {
            self.list(Self::named_window)?;
        }
        Ok(())
    }

    fn named_window(&mut self) -> Parsed {
        self.ident()?;
        self.need("AS")?;
        self.parens(Self::window)
    }

    fn tuple(&mut self) -> Parsed {
        self.parens(|p| p.list(Self::expr))
    }

    pub(super) fn projections(&mut self) -> Parsed {
        self.list(Self::projection)
    }

    fn projection(&mut self) -> Parsed {
        if self.eat("*") {
            return Ok(());
        }
        self.expr()?;
        self.alias()
    }

    pub(super) fn table_refs(&mut self) -> Parsed {
        self.list(Self::joined_table)
    }

    fn joined_table(&mut self) -> Parsed {
        self.table_factor()?;
        while matches!(
            self.spelling(0),
            "JOIN" | "NATURAL" | "INNER" | "LEFT" | "RIGHT" | "FULL" | "CROSS"
        ) {
            let kind = if self.eat("NATURAL") {
                JoinKind::Natural
            } else {
                JoinKind::Qualified
            };
            if self.any(&["LEFT", "RIGHT", "FULL"]) {
                self.eat("OUTER");
            } else {
                self.any(&["INNER", "CROSS"]);
            }
            self.need("JOIN")?;
            self.table_factor()?;
            kind.constraint(self)?;
        }
        Ok(())
    }

    fn table_factor(&mut self) -> Parsed {
        self.eat("LATERAL");
        if self.spelling(0) == "(" {
            self.parens(|p| {
                if p.starts_query() {
                    p.query()
                } else {
                    p.table_refs()
                }
            })?;
        } else {
            self.name()?;
            if self.spelling(0) == "(" {
                self.parens(|p| {
                    if p.spelling(0) == ")" {
                        Ok(())
                    } else {
                        p.list(Self::expr)
                    }
                })?;
            }
        }
        if self.table_alias()? {
            self.optional_columns()?;
        }
        Ok(())
    }
}
