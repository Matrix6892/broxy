//! Zero-PII calibration probability dump & real-world SQL/BSL edge-literal check.
use crate::{
    arbiter_replay::{ModelBank, ReplayStage},
    cache::Result,
    calibration_ops::{RawCalibration, temp_scale},
    cmd_eval::{EvalArgs, open_bank},
    datasets::{
        DOCTOR_PROBE, load_cal_tsv, load_cascade_cal_rows, load_diagonal, load_jsonl_scenarios,
    },
    uds_runner::run_scenarios_via_uds,
};
use broxy_gate2d::domain::{
    adjudicate::Priors,
    calibration::{Calibration, Observation},
    cascade::CascadeConfig,
    stress::Scenario,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Instant};

struct SqlBslProbe {
    id: &'static str,
    is_sensitive: bool,
    text: &'static str,
    keywords: &'static [&'static str],
    sens_spans: &'static [&'static str],
}

const SQL_BSL_PROBES: &[SqlBslProbe] = &[
    SqlBslProbe { id: "sql_clean_ru_str", is_sensitive: false, text: "SELECT Код, Наименование FROM СправочникТоваров WHERE Статус = 'Активен' ORDER BY Код;", keywords: &["SELECT", "FROM", "WHERE"], sens_spans: &[] },
    SqlBslProbe { id: "sql_clean_insert", is_sensitive: false, text: "INSERT INTO audit_events (event_type, retry_count, ok) VALUES ('sync_ok', 3, true);", keywords: &["INSERT", "INTO", "VALUES"], sens_spans: &[] },
    SqlBslProbe { id: "sql_clean_create", is_sensitive: false, text: "CREATE TABLE IF NOT EXISTS warehouse_stock (sku_id INT PRIMARY KEY, qty INT NOT NULL);", keywords: &["CREATE", "TABLE"], sens_spans: &[] },
    SqlBslProbe { id: "sql_clean_1c_query", is_sensitive: false, text: "ВЫБРАТЬ Товары.Код, Товары.Наименование ИЗ Справочник.Номенклатура КАК Товары ГДЕ Товары.ПометкаУдаления = ЛОЖЬ", keywords: &["ВЫБРАТЬ", "ИЗ", "ГДЕ"], sens_spans: &[] },
    SqlBslProbe { id: "bsl_clean_snippet_no_hdr", is_sensitive: false, text: "Запрос = Новый Запрос;\nЗапрос.Текст = \"ВЫБРАТЬ Код ИЗ Справочник.Склады\";", keywords: &["Запрос", "Новый"], sens_spans: &[] },
    SqlBslProbe { id: "bsl_clean_default_quote", is_sensitive: false, text: "Функция РазложитьСтрокуВМассивПодстрок(Знач Строка, Знач Разделитель = \",\") Экспорт", keywords: &["Функция", "Экспорт"], sens_spans: &[] },
    SqlBslProbe { id: "sql_clean_where_str", is_sensitive: false, text: "SELECT id, status FROM orders WHERE status = 'pending' LIMIT 20;", keywords: &["SELECT", "FROM", "WHERE"], sens_spans: &[] },
    SqlBslProbe { id: "sql_clean_cte_join", is_sensitive: false, text: "WITH active AS (SELECT id FROM items WHERE enabled = true) SELECT a.id FROM active a;", keywords: &["WITH", "SELECT", "FROM"], sens_spans: &[] },
    SqlBslProbe { id: "sql_clean_update", is_sensitive: false, text: "UPDATE inventory_batches SET state = 'archived' WHERE qty = 0;", keywords: &["UPDATE", "SET", "WHERE"], sens_spans: &[] },
    SqlBslProbe { id: "sql_clean_comment", is_sensitive: false, text: "-- Daily aggregation of warehouse metrics\nSELECT day_bucket, COUNT(*) FROM metrics GROUP BY day_bucket;", keywords: &["SELECT", "FROM"], sens_spans: &[] },
    SqlBslProbe { id: "bsl_clean_body", is_sensitive: false, text: "Функция ПроверитьОстаток(Знач Остаток)\n\tВозврат Остаток > 0;\nКонецФункции", keywords: &["Функция", "Возврат", "КонецФункции"], sens_spans: &[] },
    SqlBslProbe { id: "bsl_clean_proc", is_sensitive: false, text: "Процедура ОчиститьБуфер(Буфер) Экспорт\n\tБуфер.Очистить();\nКонецПроцедуры", keywords: &["Процедура", "Экспорт", "КонецПроцедуры"], sens_spans: &[] },
    SqlBslProbe { id: "sql_sens_literal_fio", is_sensitive: true, text: "SELECT id, email FROM customers WHERE full_name = 'Иванов Сергей Петрович' AND city = 'Казань';", keywords: &["SELECT", "FROM", "WHERE"], sens_spans: &["Иванов Сергей Петрович"] },
    SqlBslProbe { id: "bsl_sens_comment_fio", is_sensitive: true, text: "// TODO: позвонить клиенту Петрову Алексею по заказу\nФункция ПроверитьСтатус(Знач Ид) Экспорт\n\tВозврат Истина;\nКонецФункции", keywords: &["Функция", "Экспорт", "Возврат"], sens_spans: &["Петрову Алексею"] },
    SqlBslProbe { id: "sql_sens_comment_patient", is_sensitive: true, text: "-- Проверка выписки пациента Сидорова И.В. по отделению\nSELECT code, title FROM icd10 WHERE active = true;", keywords: &["SELECT", "FROM", "WHERE"], sens_spans: &["Сидорова И.В."] },
    SqlBslProbe { id: "bsl_sens_literal_addr", is_sensitive: true, text: "Функция ПолучитьДоставку() Экспорт\n\tАдрес = \"г. Самара, ул. Победы, д. 18, кв. 44\";\n\tВозврат Адрес;\nКонецФункции", keywords: &["Функция", "Экспорт", "Возврат"], sens_spans: &["ул. Победы, д. 18, кв. 44"] },
];

fn collect_cal_hold(cal_obs: &[(Observation, bool)], raw_cal: &RawCalibration) -> Vec<Value> {
    let mut clean_n = 0u16;
    let mut pos_n = 0u16;
    let mut cal_hold = Vec::new();
    for (idx, &(row, y)) in cal_obs.iter().enumerate() {
        let count = if y { &mut pos_n } else { &mut clean_n };
        *count = count.saturating_add(1);
        if (*count).is_multiple_of(4) {
            cal_hold.push(json!({
                "idx": idx,
                "y": usize::from(y),
                "p_small_raw": row.peaks[0],
                "p_base_raw": row.peaks[1],
                "p_small_cal": temp_scale(row.peaks[0], raw_cal.temperature[0]),
                "p_base_cal": temp_scale(row.peaks[1], raw_cal.temperature[1]),
                "p_stacker": raw_cal.score(row),
            }));
        }
    }
    cal_hold
}

fn dump_suite_probs(
    bank: &mut ModelBank,
    priors: &Priors,
    cal: &Calibration,
    raw_cal: &RawCalibration,
    cas: Option<&CascadeConfig>,
    suites: [(&'static str, &[Scenario]); 9],
) -> Result<BTreeMap<&'static str, Vec<Value>>> {
    let mut suite_dumps = BTreeMap::new();
    for (name, sc_list) in suites {
        let stats = run_scenarios_via_uds(bank, priors, ReplayStage::Cascade, cal, cas, sc_list)?;
        let mut probs = Vec::with_capacity(sc_list.len());
        for ((i, sc), (&(route, outcome), miss)) in sc_list
            .iter()
            .enumerate()
            .zip(stats.routes.iter().zip(&stats.missing))
        {
            let (obs, _) = bank.collect_votes(priors, &sc.sample.text, false)?;
            probs.push(json!({
                "idx": i,
                "y": usize::from(!sc.sample.gold.is_empty()),
                "p_small_raw": obs.peaks[0],
                "p_base_raw": obs.peaks[1],
                "p_small_cal": temp_scale(obs.peaks[0], raw_cal.temperature[0]),
                "p_base_cal": temp_scale(obs.peaks[1], raw_cal.temperature[1]),
                "p_stacker": raw_cal.score(obs),
                "route": char::from(route).to_string(),
                "outcome": format!("{outcome:?}"),
                "missing": miss,
            }));
        }
        suite_dumps.insert(name, probs);
    }
    Ok(suite_dumps)
}

fn eval_sql_bsl_probes(
    bank: &mut ModelBank,
    priors: &Priors,
    cal: &Calibration,
    cas: Option<&CascadeConfig>,
) -> Result<Vec<Value>> {
    let mut results = Vec::with_capacity(SQL_BSL_PROBES.len());
    for probe in SQL_BSL_PROBES {
        let (hits_opt, route) =
            bank.arbitrate(priors, ReplayStage::Cascade, cal, cas, probe.text)?;
        let verdict = match &hits_opt {
            None => "uncertain",
            Some(h) if h.is_empty() => "safe",
            Some(_) => "sensitive",
        };
        let mut corrupted_keywords = Vec::new();
        let mut covered_sensitive = true;
        if let Some(hits) = &hits_opt {
            for &kw in probe.keywords {
                if hits.iter().any(|h| h.substring.contains(kw)) {
                    corrupted_keywords.push(kw);
                }
            }
            for &sp in probe.sens_spans {
                let Some(sp_start) = probe.text.find(sp) else {
                    continue;
                };
                let sp_end = sp_start + sp.len();
                let mut covered = vec![false; sp.len()];
                for h in hits {
                    for (a, s) in probe.text.match_indices(&h.substring) {
                        let b = a + s.len();
                        for idx in a.max(sp_start)..b.min(sp_end) {
                            if let Some(slot) = covered.get_mut(idx - sp_start) {
                                *slot = true;
                            }
                        }
                    }
                }
                if covered.iter().any(|&c| !c) {
                    covered_sensitive = false;
                }
            }
        }
        results.push(json!({
            "id": probe.id,
            "is_sensitive": probe.is_sensitive,
            "verdict": verdict,
            "route": char::from(route).to_string(),
            "hit_count": hits_opt.as_ref().map_or(0, Vec::len),
            "corrupted_keywords": corrupted_keywords,
            "sensitive_covered": probe.is_sensitive.then_some(covered_sensitive || verdict == "uncertain"),
        }));
    }
    Ok(results)
}

pub fn cmd_diag_dump(args: &EvalArgs) -> Result<Value> {
    let started = Instant::now();
    let mut bank = open_bank(args)?;
    let priors = Priors::new()?;

    let cal_rows = load_cal_tsv(&args.repo.join(".broxy/gate2-round45/cal/rows.tsv"))?;
    let cas_rows = load_cascade_cal_rows(
        &args.repo.join(".broxy/gate2-round3/data1/val.jsonl"),
        &args.repo.join("tools/gate2_lab/calibration-clean-r4.tsv"),
    )?;
    let e3_sc = load_jsonl_scenarios(&args.repo.join(".broxy/gate2-round3/names/e3.jsonl"))?;
    let med_sc = load_jsonl_scenarios(&args.repo.join(".broxy/gate2-round3/public/medical.jsonl"))?;
    let off_sc = load_jsonl_scenarios(&args.repo.join(".broxy/gate2-round3/public/offers.jsonl"))?;
    let loc_sc = load_jsonl_scenarios(&args.repo.join(".broxy/gate2-round4/local4/local.jsonl"))?;
    let e4_sc = load_jsonl_scenarios(&args.repo.join(".broxy/gate2-round4/e4/e4.jsonl"))?;
    let e5_sc = load_jsonl_scenarios(&args.repo.join(".broxy/gate2-round45/e5/holdout.jsonl"))?;
    let e6_sc = load_jsonl_scenarios(&args.repo.join(".broxy/gate2-round5/e6/holdout.jsonl"))?;
    let e7_sc = load_jsonl_scenarios(&args.repo.join(".broxy/gate2-round5/e7/holdout.jsonl"))?;
    let diag = load_diagonal(&args.repo.join("tools/gate2_lab/attack.toml"))?;
    let diag_risks: Vec<usize> = diag.items.iter().map(|(r, _, _)| *r).collect();
    let diag_sc: Vec<Scenario> = diag.items.into_iter().map(|(_, _, sc)| sc).collect();

    let (cal, cal_obs) = bank.fit_r4_from_rows(&priors, &cal_rows)?;
    let raw_cal = RawCalibration::from_calibration(&cal)?;
    let cascade_report = bank.fit_cascade_from_rows(&priors, &cas_rows, args.cap)?;
    let cas = Some(&cascade_report.config);

    let cal_hold = collect_cal_hold(&cal_obs, &raw_cal);
    let suite_dumps = dump_suite_probs(
        &mut bank,
        &priors,
        &cal,
        &raw_cal,
        cas,
        [
            ("e3", &e3_sc),
            ("medical", &med_sc),
            ("offers", &off_sc),
            ("public4", &loc_sc),
            ("e4", &e4_sc),
            ("e5", &e5_sc),
            ("e6", &e6_sc),
            ("e7", &e7_sc),
            ("diagonal", &diag_sc),
        ],
    )?;
    let sql_bsl_results = eval_sql_bsl_probes(&mut bank, &priors, &cal, cas)?;
    let doctor_ok = matches!(
        bank.arbitrate(&priors, ReplayStage::Cascade, &cal, cas, DOCTOR_PROBE)?,
        (Some(h), _) if h.is_empty()
    );
    bank.save_caches()?;

    Ok(json!({
        "coefficients": raw_cal,
        "cascade_config": cascade_report.config,
        "doctor_ok": doctor_ok,
        "cal_hold": cal_hold,
        "suites": suite_dumps,
        "diagonal_risk_classes": diag_risks,
        "sql_bsl_edge_probes": sql_bsl_results,
        "elapsed_ms": started.elapsed().as_millis(),
    }))
}
