mod schema;
mod trigger;

use super::{Parsed, Parser};

impl Parser {
    pub(super) fn if_not_exists(&mut self) -> Parsed {
        if self.eat("IF") {
            self.need("NOT")?;
            self.need("EXISTS")?;
        }
        Ok(())
    }

    fn if_exists(&mut self) -> Parsed {
        if self.eat("IF") {
            self.need("EXISTS")?;
        }
        Ok(())
    }

    pub(super) fn create(&mut self) -> Parsed {
        self.need("CREATE")?;
        if self.eat("SCHEMA") {
            return self.create_schema();
        }
        if self.eat("VIRTUAL") {
            return self.create_virtual_table();
        }
        self.any(&["TEMP", "TEMPORARY"]);
        if self.eat("UNIQUE") {
            self.need("INDEX")?;
            return self.create_index();
        }
        if self.eat("MATERIALIZED") {
            self.need("VIEW")?;
            return self.create_view();
        }
        match self.spelling(0) {
            "TABLE" => {
                self.step();
                self.create_table()
            }
            "INDEX" => {
                self.step();
                self.create_index()
            }
            "VIEW" => {
                self.step();
                self.create_view()
            }
            "TRIGGER" => {
                self.step();
                self.create_trigger()
            }
            _ => self.error("TABLE, INDEX, VIEW or TRIGGER"),
        }
    }

    fn create_table(&mut self) -> Parsed {
        self.if_not_exists()?;
        self.name()?;
        if self.eat("AS") {
            return self.query();
        }
        self.parens(|p| p.list(Self::table_item))?;
        if matches!(self.spelling(0), "WITHOUT" | "STRICT") {
            self.list(Self::table_option)?;
        }
        Ok(())
    }

    fn table_option(&mut self) -> Parsed {
        if self.eat("STRICT") {
            return Ok(());
        }
        self.need("WITHOUT")?;
        self.need("ROWID")
    }

    fn create_index(&mut self) -> Parsed {
        self.if_not_exists()?;
        self.name()?;
        self.need("ON")?;
        self.name()?;
        self.parens(|p| p.list(Self::order_term))?;
        self.clause("WHERE", Self::expr)
    }

    fn create_view(&mut self) -> Parsed {
        self.if_not_exists()?;
        self.name()?;
        self.optional_columns()?;
        self.need("AS")?;
        self.query()
    }

    fn table_item(&mut self) -> Parsed {
        if matches!(
            self.spelling(0),
            "CONSTRAINT" | "PRIMARY" | "UNIQUE" | "FOREIGN" | "CHECK"
        ) {
            self.clause("CONSTRAINT", Self::ident)?;
            return self.table_constraint();
        }
        self.column()
    }

    fn table_constraint(&mut self) -> Parsed {
        if self.eat("FOREIGN") {
            self.need("KEY")?;
            self.columns()?;
            self.need("REFERENCES")?;
            return self.references();
        }
        if self.eat("CHECK") {
            self.parens(Self::expr)?;
        } else {
            if self.eat("PRIMARY") {
                self.need("KEY")?;
            } else {
                self.need("UNIQUE")?;
            }
            self.parens(|p| p.list(Self::order_term))?;
        }
        self.on_conflict()
    }

    fn column(&mut self) -> Parsed {
        self.ident()?;
        // SQLite type names may contain several words. Constraint introducers
        // are structural words, so they cannot disappear into the type.
        while self.is_ident() {
            self.ident()?;
        }
        self.type_parameters()?;
        while self.eat("[]") {}
        while matches!(
            self.spelling(0),
            "CONSTRAINT"
                | "PRIMARY"
                | "NOT"
                | "NULL"
                | "UNIQUE"
                | "CHECK"
                | "DEFAULT"
                | "COLLATE"
                | "REFERENCES"
                | "GENERATED"
                | "AS"
        ) {
            self.clause("CONSTRAINT", Self::ident)?;
            self.column_constraint()?;
        }
        Ok(())
    }

    fn column_constraint(&mut self) -> Parsed {
        if self.eat("PRIMARY") {
            self.need("KEY")?;
            self.any(&["ASC", "DESC"]);
            self.on_conflict()?;
            self.eat("AUTOINCREMENT");
            return Ok(());
        }
        if self.eat("NOT") {
            self.need("NULL")?;
            return self.on_conflict();
        }
        if self.any(&["NULL", "UNIQUE"]) {
            return self.on_conflict();
        }
        if self.eat("REFERENCES") {
            return self.references();
        }
        if self.eat("CHECK") {
            return self.parens(Self::expr);
        }
        if self.eat("COLLATE") {
            return self.name();
        }
        if self.eat("DEFAULT") {
            return self.expr();
        }
        if self.eat("GENERATED") {
            self.need("ALWAYS")?;
        }
        self.need("AS")?;
        self.parens(Self::expr)?;
        self.any(&["STORED", "VIRTUAL"]);
        Ok(())
    }

    fn on_conflict(&mut self) -> Parsed {
        if self.eat("ON") {
            self.need("CONFLICT")?;
            self.conflict_action()?;
        }
        Ok(())
    }

    fn references(&mut self) -> Parsed {
        self.name()?;
        self.optional_columns()?;
        while self.eat("ON") {
            self.one_of(&["UPDATE", "DELETE"])?;
            if self.eat("SET") {
                self.one_of(&["NULL", "DEFAULT"])?;
            } else if self.eat("NO") {
                self.need("ACTION")?;
            } else {
                self.one_of(&["CASCADE", "RESTRICT"])?;
            }
        }
        self.clause("MATCH", Self::ident)?;
        if self.spelling(0) == "NOT" && self.spelling(1) == "DEFERRABLE" {
            self.step();
        }
        if self.eat("DEFERRABLE") && self.eat("INITIALLY") {
            self.one_of(&["DEFERRED", "IMMEDIATE"])?;
        }
        Ok(())
    }

    pub(super) fn drop_object(&mut self) -> Parsed {
        self.need("DROP")?;
        if self.eat("SCHEMA") {
            if self.spelling(0) == "IF" && self.spelling(1) == "EXISTS" {
                self.if_exists()?;
            }
            self.list(Self::schema_ident)?;
            self.any(&["CASCADE", "RESTRICT"]);
            return Ok(());
        }
        self.object_kind()?;
        self.eat("CONCURRENTLY");
        self.if_exists()?;
        self.list(Self::name)?;
        self.any(&["CASCADE", "RESTRICT"]);
        Ok(())
    }

    fn object_kind(&mut self) -> Parsed {
        if self.eat("MATERIALIZED") {
            return self.need("VIEW");
        }
        self.one_of(&[
            "TABLE", "INDEX", "VIEW", "TRIGGER", "SCHEMA", "DATABASE", "SEQUENCE", "TYPE", "ROLE",
            "DOMAIN",
        ])
    }

    pub(super) fn alter(&mut self) -> Parsed {
        self.need("ALTER")?;
        self.object_kind()?;
        self.if_exists()?;
        self.name()?;
        self.list(Self::alter_action)
    }

    fn alter_action(&mut self) -> Parsed {
        if self.eat("RENAME") {
            if !self.eat("TO") {
                self.eat("COLUMN");
                self.ident()?;
                self.need("TO")?;
            }
            return self.ident();
        }
        if self.eat("ADD") {
            self.eat("COLUMN");
            self.if_not_exists()?;
            return self.table_item();
        }
        if self.eat("DROP") {
            self.any(&["COLUMN", "CONSTRAINT"]);
            self.if_exists()?;
            self.ident()?;
            self.any(&["CASCADE", "RESTRICT"]);
            return Ok(());
        }
        self.need("ALTER")?;
        self.eat("COLUMN");
        self.ident()?;
        if self.eat("TYPE") {
            self.type_name()?;
            return self.clause("USING", Self::expr);
        }
        if self.eat("SET") {
            if self.eat("DEFAULT") {
                return self.expr();
            }
        } else {
            self.need("DROP")?;
            if self.eat("DEFAULT") {
                return Ok(());
            }
        }
        self.need("NOT")?;
        self.need("NULL")
    }
}
