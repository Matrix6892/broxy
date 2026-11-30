use super::{Parsed, Parser};

impl Parser {
    pub(super) fn create_trigger(&mut self) -> Parsed {
        self.if_not_exists()?;
        self.name()?;
        if self.eat("INSTEAD") {
            self.need("OF")?;
        } else {
            self.any(&["BEFORE", "AFTER"]);
        }
        self.trigger_event()?;
        while self.eat("OR") {
            self.trigger_event()?;
        }
        self.need("ON")?;
        self.name()?;
        if self.eat("FOR") {
            self.eat("EACH");
            self.one_of(&["ROW", "STATEMENT"])?;
        }
        self.clause("WHEN", Self::expr)?;
        if self.eat("EXECUTE") {
            self.one_of(&["FUNCTION", "PROCEDURE"])?;
            self.name()?;
            return self.parens(|p| {
                if p.spelling(0) == ")" {
                    Ok(())
                } else {
                    p.list(Self::expr)
                }
            });
        }
        self.need("BEGIN")?;
        loop {
            self.data_statement()?;
            self.need(";")?;
            if self.eat("END") {
                return Ok(());
            }
        }
    }

    fn trigger_event(&mut self) -> Parsed {
        if self.eat("UPDATE") {
            if self.eat("OF") {
                self.list(Self::ident)?;
            }
            Ok(())
        } else {
            self.one_of(&["INSERT", "DELETE", "TRUNCATE"])
        }
    }
}
