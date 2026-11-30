use super::{Parsed, Parser};

impl Parser {
    pub(super) fn conflict_action(&mut self) -> Parsed {
        self.one_of(&["ABORT", "FAIL", "IGNORE", "REPLACE", "ROLLBACK"])
    }

    fn target(&mut self) -> Parsed {
        self.name()?;
        self.table_alias().map(|_| ())
    }

    pub(super) fn insert(&mut self) -> Parsed {
        if !self.eat("REPLACE") {
            self.need("INSERT")?;
            self.clause("OR", Self::conflict_action)?;
        }
        self.need("INTO")?;
        self.target()?;
        self.optional_columns()?;
        if self.eat("DEFAULT") {
            self.need("VALUES")?;
        } else {
            self.query()?;
        }
        while self.eat("ON") {
            self.upsert()?;
        }
        self.clause("RETURNING", Self::projections)
    }

    fn upsert(&mut self) -> Parsed {
        self.need("CONFLICT")?;
        if self.spelling(0) == "(" {
            self.parens(|p| p.list(Self::order_term))?;
            self.clause("WHERE", Self::expr)?;
        } else if self.eat("ON") {
            self.need("CONSTRAINT")?;
            self.ident()?;
        }
        self.need("DO")?;
        if self.eat("NOTHING") {
            return Ok(());
        }
        self.need("UPDATE")?;
        self.assignments()?;
        self.clause("WHERE", Self::expr)
    }

    pub(super) fn assignments(&mut self) -> Parsed {
        self.need("SET")?;
        self.list(Self::assignment)
    }

    fn assignment(&mut self) -> Parsed {
        if self.spelling(0) == "(" {
            self.columns()?;
        } else {
            self.name()?;
        }
        self.need("=")?;
        if self.eat("DEFAULT") {
            Ok(())
        } else {
            self.expr()
        }
    }

    pub(super) fn update(&mut self) -> Parsed {
        self.need("UPDATE")?;
        self.clause("OR", Self::conflict_action)?;
        self.target()?;
        self.assignments()?;
        self.clause("FROM", Self::table_refs)?;
        self.clause("WHERE", Self::expr)?;
        self.clause("RETURNING", Self::projections)
    }

    pub(super) fn delete(&mut self) -> Parsed {
        self.need("DELETE")?;
        self.need("FROM")?;
        self.target()?;
        self.clause("USING", Self::table_refs)?;
        self.clause("WHERE", Self::expr)?;
        self.clause("RETURNING", Self::projections)
    }
}
