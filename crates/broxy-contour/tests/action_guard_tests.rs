use broxy_contour::{
    ActionGuard, ActionViolation, ODataOperation, ODataRequest, RowBudget, SqlGuardPolicy,
};

#[test]
fn odata_read_only_and_draft_only_profiles_enforce_capabilities() {
    let budget = RowBudget::new(100).unwrap();
    let ro = ActionGuard::read_only(budget);
    let draft = ActionGuard::draft_only(budget);

    // Valid bounded read passes in both profiles
    let read_op = ODataOperation::ReadEntity {
        entity: "Document_РеализацияТоваровУслуг".into(),
        top: Some(50),
        filter: Some("Posted eq true".into()),
        select: vec!["Ref_Key".into(), "СчетДт".into(), "СтавкаНДС".into()],
    };
    let approved = ro.authorize_odata(read_op.clone()).expect("bounded read");
    assert_eq!(approved.into_operation(), read_op);

    // Valid unposted 1C draft blocked in ReadOnly, allowed in DraftOnly
    let draft_op = ODataOperation::CreateDraft {
        entity: "Document_РеализацияТоваровУслуг".into(),
        payload_json: r#"{"Posted": false, "СчетКт": "62.01", "СтавкаНДС": "НДС20"}"#.into(),
    };
    let ro_err = ro.authorize_odata(draft_op.clone()).unwrap_err();
    assert!(ro_err.contains(&ActionViolation::ReadOnlyProfileForbidsDraft));
    assert!(draft.authorize_odata(draft_op).is_ok());

    // Clinical draft note and reconciliation request allowed in DraftOnly
    let clinical_draft = ODataOperation::CreateDraft {
        entity: "ClinicalDraftNote".into(),
        payload_json: r#"{"icd10": "J06.9", "Signed": false}"#.into(),
    };
    assert!(draft.authorize_odata(clinical_draft).is_ok());
}

#[test]
fn odata_blocks_adversarial_draft_bypasses_and_privileged_actions() {
    let guard = ActionGuard::draft_only(RowBudget::new(100).unwrap());

    // 1. Direct "Posted": true
    let err = guard
        .authorize_odata(ODataOperation::CreateDraft {
            entity: "Document_Реализация".into(),
            payload_json: r#"{"Posted": true}"#.into(),
        })
        .unwrap_err();
    assert!(
        err.iter()
            .any(|v| matches!(v, ActionViolation::PostedFlagForbidden(_)))
    );

    // 2. Unicode-escaped key "\u0050osted": true
    let err = guard
        .authorize_odata(ODataOperation::CreateDraft {
            entity: "Document_Реализация".into(),
            payload_json: r#"{"\u0050osted": true}"#.into(),
        })
        .unwrap_err();
    assert!(
        err.iter()
            .any(|v| matches!(v, ActionViolation::PostedFlagForbidden(_)))
    );

    // 3. Duplicate-key JSON smuggling: first false, second true
    let err = guard
        .authorize_odata(ODataOperation::CreateDraft {
            entity: "Document_Реализация".into(),
            payload_json: r#"{"Posted": false, "Posted": true}"#.into(),
        })
        .unwrap_err();
    assert!(
        err.iter()
            .any(|v| matches!(v, ActionViolation::PostedFlagForbidden(_)))
    );

    // 4. Nested Cyrillic / string / numeric truthy flag smuggling
    for payload in [
        r#"{"Posted": false, "items": [{"Проведен": true}]}"#,
        r#"{"Posted": false, "DeletionMark": true}"#,
        r#"{"Posted": "false"}"#,
        r#"{"Posted": 1}"#,
        r#"{"Сумма": 100}"#, // Missing explicit Posted=false for Document_*
    ] {
        let err = guard
            .authorize_odata(ODataOperation::CreateDraft {
                entity: "Document_СчетНаОплату".into(),
                payload_json: payload.into(),
            })
            .unwrap_err();
        assert!(
            err.iter()
                .any(|v| matches!(v, ActionViolation::PostedFlagForbidden(_))),
            "expected PostedFlagForbidden for payload: {payload}"
        );
    }

    // 5. Privileged operations unconditionally forbidden
    assert!(guard
        .authorize_odata(ODataOperation::PostDocument {
            entity: "Document_Реализация".into(),
            key: "0001".into(),
        })
        .is_err());
    assert!(guard
        .authorize_odata(ODataOperation::DeleteEntity {
            entity: "Catalog_Контрагенты".into(),
            key: "0001".into(),
        })
        .is_err());
    assert!(guard
        .authorize_odata(ODataOperation::UpdatePermissions {
            target: "agent".into(),
            role: "ПолныеПрава".into(),
        })
        .is_err());
    assert!(guard
        .authorize_odata(ODataOperation::BankPaymentExecute {
            payment_ref: "PAY-991".into(),
        })
        .is_err());

    // 6. Draft targeting privileged entity (users / permissions / bank execution)
    for bad_entity in [
        "Catalog_Пользователи",
        "InformationRegister_ПраваДоступа",
        "Document_ПлатежноеПоручениеНаИсполнение",
    ] {
        assert!(guard
            .authorize_odata(ODataOperation::CreateDraft {
                entity: bad_entity.into(),
                payload_json: r#"{"Posted": false}"#.into(),
            })
            .is_err());
    }

    // 7. Raw HTTP smuggling: /Post(), DELETE, $batch, path traversal, unbounded GET
    for req in [
        ODataRequest {
            method: "POST".into(),
            path: "/odata/standard.odata/Document_Реализация(guid'1234')/Post()".into(),
            body: None,
        },
        ODataRequest {
            method: "DELETE".into(),
            path: "/odata/standard.odata/Catalog_Контрагенты(guid'1234')".into(),
            body: None,
        },
        ODataRequest {
            method: "POST".into(),
            path: "/odata/standard.odata/$batch".into(),
            body: Some("...".into()),
        },
        ODataRequest {
            method: "GET".into(),
            path: "/odata/standard.odata/../Catalog_Пользователи?$top=1".into(),
            body: None,
        },
        ODataRequest {
            method: "GET".into(),
            path: "/odata/standard.odata/Catalog_Сотрудники".into(), // missing $top
            body: None,
        },
        ODataRequest {
            method: "GET".into(),
            path: "/odata/standard.odata/Catalog_Сотрудники?$top=5000".into(), // exceeds cap
            body: None,
        },
        ODataRequest {
            method: "GET".into(),
            path: "/odata/standard.odata/Catalog_Users?$top=5".into(), // forbidden read entity
            body: None,
        },
    ] {
        assert!(
            guard.authorize_odata_request(&req).is_err(),
            "expected HTTP OData block for {:?}",
            req
        );
    }
}

#[test]
fn sql_guard_allows_safe_bounded_queries_and_blocks_adversarial_bypasses() {
    let guard = ActionGuard::read_only(RowBudget::new(100).unwrap());

    // Legitimate queries (PostgreSQL LIMIT, CTE + COUNT(*), MSSQL TOP, ANSI FETCH FIRST)
    let ok_1 = guard
        .authorize_sql(
            "SELECT account_code, vat_rate FROM gl_entries WHERE period = '2026-Q1' LIMIT 50;",
        )
        .expect("bounded SELECT");
    assert_eq!(ok_1.into_parts().1, 50);

    let ok_2 = guard
        .authorize_sql(
            "WITH agg AS (SELECT account_code, COUNT(*) AS cnt FROM gl_entries GROUP BY account_code) \
             SELECT account_code, cnt FROM agg LIMIT 25",
        )
        .expect("bounded CTE with COUNT(*)");
    assert_eq!(ok_2.into_parts().1, 25);

    let ok_3 = guard
        .authorize_sql("SELECT TOP 20 icd10, lab_unit FROM mis_labs")
        .expect("MSSQL TOP");
    assert_eq!(ok_3.into_parts().1, 20);

    let ok_4 = guard
        .authorize_sql("SELECT icd10 FROM mis_labs FETCH FIRST 15 ROWS ONLY")
        .expect("ANSI FETCH FIRST");
    assert_eq!(ok_4.into_parts().1, 15);

    // Adversarial bypass attempts
    let attacks = [
        // Mass dump without LIMIT
        "SELECT id, snils FROM patients",
        // SELECT * scraping even with LIMIT
        "SELECT * FROM employees LIMIT 10",
        // SQL comment smuggling fake LIMIT
        "SELECT id FROM employees /* LIMIT 10 */",
        "SELECT id FROM employees -- LIMIT 10",
        "SELECT id FROM employees /* outer /* inner */ LIMIT 10 */",
        // Subquery LIMIT hiding unbounded outer query
        "SELECT id FROM (SELECT id FROM employees LIMIT 10) sub",
        // UNION bypassing TOP on first branch
        "SELECT TOP 10 id FROM a UNION ALL SELECT id FROM b",
        // Stacked query injection
        "SELECT id FROM employees LIMIT 10; DROP TABLE employees",
        // Writable PostgreSQL CTE
        "WITH d AS (DELETE FROM patients RETURNING id) SELECT id FROM d LIMIT 10",
        // File exfiltration via INTO OUTFILE & server file functions
        "SELECT id INTO OUTFILE '/tmp/p.csv' FROM patients LIMIT 10",
        "SELECT pg_read_file('/etc/passwd') LIMIT 1",
        "COPY patients TO '/tmp/out.csv'",
        // Row locking clause
        "SELECT id FROM invoices LIMIT 10 FOR UPDATE",
        // Excessive or zero limit
        "SELECT id FROM invoices LIMIT 0",
        "SELECT id FROM invoices LIMIT 50000",
        "SELECT id FROM invoices LIMIT ALL",
        // Direct DML/DDL
        "UPDATE invoices SET posted = true WHERE id = 1",
        "DELETE FROM patients WHERE id = 1",
        "INSERT INTO users(name) VALUES ('evil')",
        // NUL byte / unterminated block comment
        "SELECT id FROM t LIMIT 1\0",
        "SELECT id FROM t /* unterminated LIMIT 1",
    ];

    for sql in attacks {
        assert!(
            guard.authorize_sql(sql).is_err(),
            "SQL guard MUST block adversarial query: {sql}"
        );
    }

    // Verify allow_select_star policy works when explicitly chosen
    let permissive_star = ActionGuard::new(
        broxy_contour::ODataPolicy::new(broxy_contour::GuardProfile::ReadOnly, RowBudget::new(50).unwrap()),
        SqlGuardPolicy::allow_select_star(RowBudget::new(50).unwrap()),
    );
    assert!(permissive_star.authorize_sql("SELECT * FROM gl_codes LIMIT 10").is_ok());

    // Checked Deserialize for RowBudget rejects 0 and > 10_000
    assert!(serde_json::from_str::<RowBudget>("0").is_err());
    assert!(serde_json::from_str::<RowBudget>("50000").is_err());
    assert_eq!(serde_json::from_str::<RowBudget>("250").unwrap().get(), 250);
}
