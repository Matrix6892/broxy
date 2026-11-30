use super::{Parsed, Parser};

impl Parser {
    pub(super) fn statement(&mut self) -> Parsed {
        self.nested(Self::statement_body)
    }

    fn statement_body(&mut self) -> Parsed {
        match self.spelling(0) {
            "SELECT" | "WITH" | "VALUES" | "INSERT" | "REPLACE" | "UPDATE" | "DELETE" => {
                self.data_statement()
            }
            "CREATE" => self.create(),
            "ALTER" => self.alter(),
            "DROP" => self.drop_object(),
            "EXPLAIN" => self.explain(),
            "BEGIN" | "COMMIT" | "END" | "ROLLBACK" | "SAVEPOINT" | "RELEASE" => self.transaction(),
            "PRAGMA" => self.pragma(),
            "VACUUM" | "ANALYZE" => self.maintain(),
            "ATTACH" | "DETACH" => self.attach(),
            "SET" | "SHOW" | "RESET" => self.setting(),
            "TRUNCATE" => self.truncate(),
            "GRANT" | "REVOKE" => self.privileges(),
            "MERGE" => self.merge(),
            _ => self.error("a supported SQL statement"),
        }
    }

    fn transaction(&mut self) -> Parsed {
        if self.eat("SAVEPOINT") {
            return self.ident();
        }
        if self.eat("RELEASE") {
            self.eat("SAVEPOINT");
            return self.ident();
        }
        if self.eat("BEGIN") {
            self.any(&["DEFERRED", "IMMEDIATE", "EXCLUSIVE"]);
        } else if self.eat("ROLLBACK") {
            self.any(&["TRANSACTION", "WORK"]);
            if self.eat("TO") {
                self.eat("SAVEPOINT");
                self.ident()?;
            }
            return Ok(());
        } else {
            self.one_of(&["COMMIT", "END"])?;
        }
        self.any(&["TRANSACTION", "WORK"]);
        Ok(())
    }

    fn explain(&mut self) -> Parsed {
        self.need("EXPLAIN")?;
        if self.spelling(0) == "(" {
            self.parens(|p| p.list(Self::explain_option))?;
        } else {
            self.any(&["ANALYZE", "ANALYSE"]);
            self.eat("VERBOSE");
        }
        if self.eat("QUERY") {
            self.need("PLAN")?;
        }
        self.statement()
    }

    fn explain_option(&mut self) -> Parsed {
        if self.eat("FORMAT") {
            return self.one_of(&["TEXT", "XML", "JSON", "YAML"]);
        }
        if self.eat("SERIALIZE") {
            return self.one_of(&["NONE", "TEXT", "BINARY"]);
        }
        self.one_of(&[
            "ANALYZE",
            "ANALYSE",
            "VERBOSE",
            "COSTS",
            "SETTINGS",
            "GENERIC_PLAN",
            "BUFFERS",
            "WAL",
            "TIMING",
            "SUMMARY",
            "MEMORY",
        ])?;
        self.any(&["TRUE", "FALSE", "ON", "OFF", "YES", "NO"]);
        Ok(())
    }

    fn maintain(&mut self) -> Parsed {
        let vacuum = self.eat("VACUUM");
        if !vacuum {
            self.need("ANALYZE")?;
        }
        if self.is_ident() {
            self.name()?;
        }
        if vacuum && self.eat("INTO") {
            self.expr()?;
        }
        Ok(())
    }

    fn attach(&mut self) -> Parsed {
        if self.eat("DETACH") {
            self.eat("DATABASE");
            return self.ident();
        }
        self.need("ATTACH")?;
        self.eat("DATABASE");
        self.expr()?;
        self.need("AS")?;
        self.ident()
    }

    fn setting(&mut self) -> Parsed {
        if self.any(&["SHOW", "RESET"]) {
            return if self.eat("ALL") { Ok(()) } else { self.name() };
        }
        self.need("SET")?;
        self.any(&["LOCAL", "SESSION"]);
        self.name()?;
        self.one_of(&["=", "TO"])?;
        self.list(Self::setting_value)
    }

    fn setting_value(&mut self) -> Parsed {
        if self.any(&["ON", "OFF", "DEFAULT"]) {
            Ok(())
        } else {
            self.expr()
        }
    }

    fn truncate(&mut self) -> Parsed {
        self.need("TRUNCATE")?;
        self.eat("TABLE");
        self.list(Self::name)?;
        if self.any(&["RESTART", "CONTINUE"]) {
            self.need("IDENTITY")?;
        }
        self.any(&["CASCADE", "RESTRICT"]);
        Ok(())
    }

    fn privileges(&mut self) -> Parsed {
        let grant = self.eat("GRANT");
        if !grant {
            self.need("REVOKE")?;
        }
        self.list(Self::privilege)?;
        self.need("ON")?;
        self.any(&["TABLE", "SEQUENCE", "SCHEMA", "DATABASE"]);
        self.list(Self::name)?;
        self.need(if grant { "TO" } else { "FROM" })?;
        self.list(Self::ident)?;
        if grant && self.eat("WITH") {
            self.need("GRANT")?;
            self.need("OPTION")?;
        }
        if !grant {
            self.any(&["CASCADE", "RESTRICT"]);
        }
        Ok(())
    }

    fn privilege(&mut self) -> Parsed {
        if self.eat("ALL") {
            self.eat("PRIVILEGES");
            return Ok(());
        }
        self.one_of(&[
            "SELECT",
            "UPDATE",
            "INSERT",
            "DELETE",
            "TRUNCATE",
            "REFERENCES",
            "TRIGGER",
            "USAGE",
            "CREATE",
            "CONNECT",
            "TEMPORARY",
        ])?;
        self.optional_columns()
    }

    fn merge(&mut self) -> Parsed {
        self.need("MERGE")?;
        self.need("INTO")?;
        self.name()?;
        self.table_alias()?;
        self.need("USING")?;
        self.table_refs()?;
        self.need("ON")?;
        self.expr()?;
        self.need("WHEN")?;
        loop {
            if self.eat("NOT") {
                self.need("MATCHED")?;
                self.clause("AND", Self::expr)?;
                self.need("THEN")?;
                self.need("INSERT")?;
                self.optional_columns()?;
                self.need("VALUES")?;
                self.parens(|p| p.list(Self::expr))?;
            } else {
                self.need("MATCHED")?;
                self.clause("AND", Self::expr)?;
                self.need("THEN")?;
                if !self.eat("DELETE") {
                    self.need("UPDATE")?;
                    self.assignments()?;
                }
            }
            if !self.eat("WHEN") {
                break;
            }
        }
        self.clause("RETURNING", Self::projections)
    }
}
