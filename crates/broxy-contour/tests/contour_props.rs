use broxy_contour::{
    ActionGuard, Kopecks, LedgerEntry, ReconcileConfig, RowBudget, VatRate, reconcile_ledgers,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn kopecks_display_and_parse_round_trip(raw in -100_000_000_000i64..=100_000_000_000i64) {
        let k = Kopecks::new(raw);
        let formatted = k.to_string();
        let reparsed = Kopecks::from_rubles_str(&formatted).expect("round-trip parse");
        prop_assert_eq!(reparsed, k);
    }

    #[test]
    fn sql_guard_never_approves_destructive_keywords(
        keyword in prop_oneof!["DROP", "DELETE", "UPDATE", "INSERT", "TRUNCATE", "COPY", "ALTER"],
        comment in "[a-zA-Z0-9_ ]{0,20}",
        limit in 1u32..50u32,
    ) {
        let guard = ActionGuard::read_only(RowBudget::new(100).unwrap());
        let query = format!("/* {comment} */ SELECT id FROM t; {keyword} TABLE t LIMIT {limit}");
        prop_assert!(guard.authorize_sql(&query).is_err());

        let cte_query = format!(
            "WITH x AS ({keyword} FROM t) SELECT id FROM x /* {comment} */ LIMIT {limit}"
        );
        prop_assert!(guard.authorize_sql(&cte_query).is_err());
    }

    #[test]
    fn identical_ledgers_reconcile_with_zero_delta_and_zero_name_leak(
        amounts in prop::collection::vec(100i64..5_000_000i64, 1..25),
        salt in any::<u64>(),
    ) {
        let secret_name = "ООО СекретныйКонтрагент ИНН 7799887766";
        let entries: Vec<LedgerEntry> = amounts
            .iter()
            .enumerate()
            .map(|(idx, &amt)| {
                let gross = Kopecks::new(amt);
                let vat = VatRate::Vat20.expected_inclusive_vat(gross).unwrap();
                LedgerEntry::new(
                    secret_name,
                    format!("DOC-{idx:04}"),
                    i32::try_from(idx + 1).unwrap(),
                    "60.01",
                    gross,
                    VatRate::Vat20,
                    vat,
                )
                .unwrap()
            })
            .collect();

        let cfg = ReconcileConfig::new(salt, 32, 1).unwrap();
        let digest = reconcile_ledgers(&entries, &entries, cfg).unwrap();
        prop_assert_eq!(digest.net_delta_kopecks, 0);
        prop_assert_eq!(digest.total_anomalies, 0);
        prop_assert_eq!(digest.matched_rows, entries.len());

        let json = serde_json::to_string(&digest).unwrap();
        prop_assert!(!json.contains("СекретныйКонтрагент"));
        prop_assert!(!json.contains("7799887766"));
    }
}
