use broxy_ops::{FormatKind, ValidationReport, validate_syntax};
use proptest::prelude::*;
use proptest::test_runner::RngSeed;

fn valid(format: FormatKind, input: &str) -> Result<(), String> {
    match validate_syntax(format, input) {
        ValidationReport::Valid { .. } => Ok(()),
        ValidationReport::Invalid { error, .. } => Err(format!("{input:?}: {error}")),
    }
}

fn exprs() -> impl Strategy<Value = String> {
    let atom = prop::sample::select(vec![
        "0",
        "2.5e-2",
        "'a''b'",
        "?",
        "?12",
        "$1",
        ":name",
        "@name",
        "NULL",
        "TRUE",
        "CURRENT_TIMESTAMP",
        "\"from\"",
    ]);
    atom.prop_map(str::to_owned)
        .prop_recursive(4, 48, 3, |inner| {
            prop_oneof![
                (
                    inner.clone(),
                    prop::sample::select(vec![
                        "+", "*", "/", "=", "<>", "||", "AND", "IS NOT", "->>", "@>"
                    ]),
                    inner.clone()
                )
                    .prop_map(|(a, op, b)| format!("({a} {op} {b})")),
                (inner.clone(), inner.clone())
                    .prop_map(|(a, b)| format!("CASE WHEN {a} THEN {b} ELSE 0 END")),
                (inner.clone(), inner.clone())
                    .prop_map(|(a, b)| format!("abs({a}) BETWEEN {b} AND 10")),
                inner.prop_map(|e| format!("CAST(({e}) AS numeric(12, 2))")),
            ]
        })
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: gate_cases(320), rng_seed: RngSeed::Fixed(0x53514c), ..ProptestConfig::default() })]
    #[test]
    fn generated_productions_and_broken_operands(e in exprs(), name in "[a-z][a-z0-9_]{0,7}", tag in "[A-Za-z_][A-Za-z0-9_]{0,6}", dialect in 0..9u8) {
        let id = format!("\"{name}\"");
        let sql = match dialect {
            0 => format!("WITH x AS (WITH y AS (SELECT {e} AS v) SELECT v FROM y) SELECT x.v AS \"from\" FROM x LEFT JOIN x AS z ON z.v = x.v"),
            1 => format!("SAVEPOINT {id}; ROLLBACK TO SAVEPOINT {id}; RELEASE SAVEPOINT {id}"),
            2 => format!("INSERT INTO {id} (a) VALUES ({e}), (2) ON CONFLICT (a) DO UPDATE SET a=excluded.a RETURNING a"),
            3 => format!("CREATE TABLE {id}(id INTEGER PRIMARY KEY, a DECIMAL(9,2) NOT NULL CHECK (a >= 0), UNIQUE (a,id))"),
            4 => format!("SELECT ${tag}$a;b /* ' ; -- \" ${tag}$ AS \"select\", $$;$$"),
            5 => format!("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) SELECT {e}"),
            6 => format!("UPDATE {id} SET a = {e} FROM t WHERE t.id = {id}.id RETURNING *"),
            7 => format!("DELETE FROM {id} USING t WHERE t.id = {id}.id RETURNING *"),
            _ => format!("SELECT {e} AS \"table\" UNION ALL VALUES (1) ORDER BY 1 LIMIT 3 OFFSET 1"),
        };
        valid(FormatKind::Sql, &sql).map_err(TestCaseError::fail)?;
        for bad in [format!("SELECT {e} +"), format!("INSERT INTO VALUES ({e})"), format!("CREATE TABLE {id}"),
                    format!("SELECT ({e}"), format!("SELECT ${tag}$unfinished;"), format!("SELECT {e} AS \"{name}"), format!("SELECT {e} /* nested /* hi */")] {
            prop_assert!(!validate_syntax(FormatKind::Sql,&bad).is_valid(), "accepted {bad}");
        }
    }
}

#[test]
fn sql_grammar_boundaries() {
    for sql in [
        "SELECT 1 AS \"from\"; SELECT \"select\" FROM \"where\"",
        "SELECT $$a;b$$, $x$a;$$'--$x$, $0, ?1, [from], \u{60}select\u{60}",
        "SELECT /* a /* b */ c */ -2.3e+4, NOT ~1, COUNT(DISTINCT t.a) FILTER (WHERE t.a > 1) OVER (PARTITION BY k ORDER BY t.a ROWS BETWEEN 2 PRECEDING AND CURRENT ROW) FROM t",
        "SELECT CASE x WHEN 1 THEN (SELECT 2) ELSE 0 END, EXISTS (SELECT 1), t.* FROM t",
        "SELECT j->'k'->>0, x::numeric(5,2) FROM t WHERE j @> '{}' AND a NOT ILIKE 'p%'",
        "SELECT 1 WHERE x NOT IN (SELECT id FROM t) AND x NOT BETWEEN 2 AND 4",
        "WITH RECURSIVE t(n) AS (VALUES (1) UNION ALL SELECT n+1 FROM t WHERE n<10) SELECT * FROM t",
        "SELECT a.* FROM a FULL OUTER JOIN b USING (k) CROSS JOIN c GROUP BY k HAVING count(*) > 2 ORDER BY k DESC NULLS LAST FOR SHARE",
        "CREATE UNIQUE INDEX IF NOT EXISTS ix ON t (a DESC, (b+c)) WHERE b IS NOT NULL",
        "CREATE TABLE IF NOT EXISTS copy AS SELECT * FROM t; CREATE VIEW v(a) AS VALUES (1)",
        "CREATE TABLE child(id INT REFERENCES parent(id) ON DELETE CASCADE, CONSTRAINT pk PRIMARY KEY(id)) WITHOUT ROWID, STRICT",
        "CREATE TRIGGER tr AFTER UPDATE OF x ON t FOR EACH ROW WHEN NEW.x > OLD.x BEGIN INSERT INTO log VALUES (NEW.x); UPDATE t SET y=1; END;",
        "BEGIN IMMEDIATE TRANSACTION; SAVEPOINT s; ROLLBACK TRANSACTION TO s; RELEASE s; END TRANSACTION",
        "EXPLAIN QUERY PLAN SELECT 1; EXPLAIN (ANALYZE true, BUFFERS, FORMAT JSON) SELECT 1",
        "INSERT OR REPLACE INTO t DEFAULT VALUES RETURNING *; UPDATE OR IGNORE t SET v=1,w=2",
        "ALTER TABLE t RENAME COLUMN old TO new; DROP VIEW IF EXISTS v CASCADE",
        "PRAGMA foreign_keys = ON; VACUUM main; ANALYZE t; ATTACH DATABASE 'a' AS other; DETACH DATABASE other",
        "SET search_path TO public; SHOW search_path; RESET ALL; TRUNCATE TABLE a,b",
    ] {
        valid(FormatKind::Sql, sql).expect("valid production");
    }
    for sql in [
        "SELECT 1 +",
        "INSERT INTO VALUES",
        "CREATE TABLE t",
        "SELECT $$; $tag$",
        "SELECT 1 WHERE 2 AND",
        "SELECT f(1,)",
        "SELECT CASE WHEN 1 THEN END",
        "SELECT 1 FROM a JOIN b USING ()",
        "EXPLAIN (ANALYZE,) SELECT 1",
        "CREATE TABLE t (id INT,)",
        "WITH x AS () SELECT 1",
        "INSERT INTO t(a) VALUES",
        "SAVEPOINT",
        "RELEASE SAVEPOINT",
        "ROLLBACK TO",
        "SELECT 'a' garbage junk",
        "SELECT x BETWEEN 2 AND",
        "SELECT 1::",
        "SELECT 1 /*outer /* inner */",
    ] {
        assert!(
            !validate_syntax(FormatKind::Sql, sql).is_valid(),
            "accepted {sql}"
        );
    }
}

#[test]
fn yaml_streams_and_key_equality() {
    for doc in [
        "",
        "  \n\n",
        "# stream\n",
        "---\na: 1\n---\na: 2\n",
        "[{a: 1}, {a: 2}]",
        "{1: a, '1': b}",
        "{true: a, 'true': b}",
        "a: &cycle [*cycle]",
        "{!one a: 1, !two a: 2}",
        "{1.0000000000000000001: a, 1.0000000000000000002: b}",
        "{TrUe: a, true: b}",
    ] {
        valid(FormatKind::Yaml, doc).expect("unique mapping keys");
    }
    for doc in [
        "a: 1\na: 2\n",
        "---\n- inside: {x: 1, x: 2}",
        "{abc: 1, 'abc': 2}",
        "{1: a, 0x1: b}",
        "{true: a, !!bool 'True': b}",
        "{1.20: a, .12e1: b}",
        "{&anchor a: one, *anchor : two}",
        "? [a, b]\n: 1\n? [a, b]\n: 2\n",
        "? {a: 1, b: 2}\n: first\n? {b: 2, a: 1}\n: second\n",
        "data: &a [x, y]\nmap: {*a : 1, [x, y]: 2}",
        "x: &loop [*loop]\ny: {*loop : 1, *loop : 2}",
    ] {
        let err = valid(FormatKind::Yaml, doc).expect_err("duplicate keys");
        assert!(
            err.contains("duplicate") && err.contains("line") && err.contains("column"),
            "{err}"
        );
    }
}

fn yaml_document(path: &[bool], value: &str, duplicate: bool, alias: bool, block: bool) -> String {
    let first = if alias { "&key k" } else { "k" };
    let second = if alias { "*key " } else { "'k'" };
    let mut node = if duplicate {
        format!("{{{first}: {value}, {second}: 2}}")
    } else {
        format!("{{{first}: {value}, other: 2}}")
    };
    for map in path {
        node = if *map {
            format!("{{sibling: {{k: 0}}, nested: {node}}}")
        } else {
            format!("[{{k: 0}}, {node}]")
        };
    }
    if block {
        format!("---\nk: 1\n---\nouter:\n  - {node}\n")
    } else {
        format!("---\n{node}\n")
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: gate_cases(256), rng_seed: RngSeed::Fixed(0x59414d4c), ..ProptestConfig::default() })]
    #[test]
    fn mapping_uniqueness_is_local_to_each_generated_node(path in prop::collection::vec(any::<bool>(), 0..10),
        value in "[a-z][a-z0-9]{0,12}", alias in any::<bool>(), block in any::<bool>(),
        prefix in prop::sample::select(vec!["", "\n\n", "# comment only\n"])) {
        valid(FormatKind::Yaml,prefix).map_err(TestCaseError::fail)?;
        valid(FormatKind::Yaml,&format!("{prefix}{}", yaml_document(&path,&value,false,alias,block))).map_err(TestCaseError::fail)?;
        let invalid = yaml_document(&path,&value,true,alias,block);
        let error = valid(FormatKind::Yaml,&invalid).expect_err("injected duplicate");
        prop_assert!(error.contains("duplicate"), "{error}");
    }
}

#[test]
fn lexical_errors_point_to_the_opening_token() {
    for input in [
        "SELECT $tag$unterminated",
        "SELECT 'open",
        "SELECT \"open",
        "SELECT [open",
        "SELECT /* outer /* inner */",
    ] {
        let ValidationReport::Invalid { error, .. } = validate_syntax(FormatKind::Sql, input)
        else {
            panic!("accepted {input}")
        };
        assert!(
            error.contains("unterminated") && error.contains("byte 7"),
            "{error}"
        );
    }
    assert!(!validate_syntax(FormatKind::Sql, "SELECT 'a\0b'").is_valid());
    let deep = format!("SELECT {}1{}", "(".repeat(5000), ")".repeat(5000));
    assert!(!validate_syntax(FormatKind::Sql, &deep).is_valid());
}

#[test]
fn yaml_diagnostic_identifies_only_the_second_key() {
    let doc = "π: first\nπ: private-value\n";
    let ValidationReport::Invalid { error, .. } = validate_syntax(FormatKind::Yaml, doc) else {
        panic!("duplicate")
    };
    assert!(
        error.contains("π") && error.contains("line 2 column 1"),
        "{error}"
    );
    assert!(!error.contains("private-value"));
}
