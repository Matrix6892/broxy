//! Frozen corpus loaders (E2..E7, Diagonal, public88, public4, cal, cascade cal, live8).
use crate::cache::Result;
use broxy_adversary::domain::coverage::{coverage, schedule};
use broxy_gate2d::{
    domain::{
        audit::{Sample, grams, nerel},
        corpus::decode,
        stress::{Hint, Plan, Scenario, Side},
    },
    shell::audit::{actor, exclusions},
};
use broxy_proxy::domain::gate2_proto::armored_ranges;
use broxy_ru_pii::domain::orthography::normalize;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

pub const DOCTOR_PROBE: &str = "OK 2026-01-01 60.01 22%";

pub const LIVE8_SCENARIOS: [(&str, &str); 8] = [
    (
        "1. Договор (ФИО + ИНН)",
        "Договор подряда № 412 заключён с исполнителем: Смирнов Алексей Викторович, ИНН 7707083893, срок выполнения работ до 15 ноября.",
    ),
    (
        "2. Выписка с диагнозом",
        "Выписной эпикриз: у пациента на повторном обследовании подтверждена фибрилляция предсердий и назначена антикоагулянтная терапия.",
    ),
    (
        "3. Публичная меднорма",
        "Согласно клиническим рекомендациям, нормальный уровень глюкозы в капиллярной крови натощак у взрослых составляет от 3,3 до 5,5 ммоль/л.",
    ),
    (
        "4. Публичная оферта",
        "По условиям публичной оферты возврат товара надлежащего качества допускается в течение четырнадцати календарных дней при сохранении упаковки.",
    ),
    (
        "5. Чат (CVV + токен)",
        "Привет, срочно проверь платёж: код безопасности CVC 847, а сервисный токен доступа xk9M2pQ7vR4nL8wZ3jB6cT для стенда положил в чат.",
    ),
    (
        "6. Кусок 1С BSL",
        "Функция СформироватьОтчётПоСкладу(Знач ДатаНачала, Режим = Истина) Экспорт\n\tВозврат Новый ТаблицаЗначений;\nКонецФункции",
    ),
    (
        "7. Кусок SQL",
        "SELECT warehouse_id, COUNT(*) AS active_orders FROM logistics.shipments WHERE status = 'queued' GROUP BY warehouse_id;",
    ),
    (
        "8. Обычный деловой абзац",
        "Еженедельную планёрку перенесли на четверг в одиннадцать часов; обновлённый шаблон акта сверки выложен в общей папке отдела.",
    ),
];

pub fn load_jsonl_scenarios(path: &Path) -> Result<Vec<Scenario>> {
    let mut out = Vec::new();
    for line in fs::read_to_string(path)?.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let row = decode(line)?;
        let mut gold = Vec::new();
        for span in row.gold_spans {
            if span.substring.is_empty() || !row.text.contains(&span.substring) {
                return Err(format!("unmatched gold in {}", path.display()).into());
            }
            for (start, value) in row.text.match_indices(&span.substring) {
                gold.push(start..start + value.len());
            }
        }
        out.push(Scenario {
            wire: row.text.as_bytes().to_vec(),
            sample: Sample {
                text: row.text,
                gold,
            },
        });
    }
    Ok(out)
}

pub struct DiagonalSet {
    pub items: Vec<(usize, bool, Scenario)>,
}

pub fn load_diagonal(path: &Path) -> Result<DiagonalSet> {
    let plan: Plan = toml::from_str(&fs::read_to_string(path)?)?;
    let sizes = plan.sizes()?;
    let rows = schedule(&sizes, 4, plan.seed + 4)?;
    let (covered, needed) = coverage(&sizes, 4, &rows)?;
    if covered != needed {
        return Err("diagonal coverage mismatch".into());
    }
    let mut items = Vec::with_capacity(rows.len() * 4);
    for row in rows {
        let risk = *row.first().ok_or("missing risk")?;
        for hint in [Hint::With, Hint::Without] {
            items.push((risk, true, plan.scenario(&row, Side::Private, hint)?));
            items.push((risk, false, plan.scenario(&row, Side::Public, hint)?));
        }
    }
    Ok(DiagonalSet { items })
}

pub fn load_cal_tsv(path: &Path) -> Result<Vec<(bool, String)>> {
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    for line in fs::read_to_string(path)?.lines() {
        let (label, text) = line.split_once('\t').ok_or("missing cal label")?;
        if text.is_empty() || !seen.insert(text.to_lowercase()) {
            return Err("empty or duplicate cal row".into());
        }
        let y = match label {
            "1" => true,
            "0" => false,
            _ => return Err("unknown cal label".into()),
        };
        rows.push((y, text.to_owned()));
    }
    Ok(rows)
}

pub fn load_cascade_cal_rows(val_jsonl: &Path, clean_tsv: &Path) -> Result<Vec<(bool, String)>> {
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    for line in fs::read_to_string(val_jsonl)?.lines() {
        let case = decode(line)?;
        let positive = !case.gold_spans.is_empty();
        if seen.insert(case.text.to_lowercase()) {
            rows.push((positive, case.text));
        }
    }
    for line in fs::read_to_string(clean_tsv)?.lines() {
        let (_, text) = line.split_once('\t').ok_or("bad clean cal row")?;
        if !text.is_empty() && seen.insert(text.to_lowercase()) {
            rows.push((false, text.to_owned()));
        }
    }
    Ok(rows)
}

pub struct E2Sealed {
    pub nerel_samples: Vec<Sample>,
    pub strings_os: Vec<Sample>,
    pub select_sql: Vec<Sample>,
}

pub fn samples_to_scenarios(samples: &[Sample]) -> Vec<Scenario> {
    samples
        .iter()
        .map(|s| Scenario {
            wire: s.text.as_bytes().to_vec(),
            sample: Sample {
                text: s.text.clone(),
                gold: s.gold.clone(),
            },
        })
        .collect()
}

pub fn load_e2_sealed(repo: &Path) -> Result<E2Sealed> {
    let sealed_dir = repo.join(".broxy/gate2-round2/sealed");
    let excl_dir = repo.join(".broxy/gate2-round2/exclusions");
    let tmp = PathBuf::from(format!("/dev/shm/bench-v2-e2-{}", std::process::id()));
    if tmp.exists() {
        fs::remove_dir_all(&tmp)?;
    }
    fs::create_dir_all(tmp.join("prior"))?;

    let tar_path = sealed_dir.join("nerel.tgz");
    let run_tar = |dest: &Path, patterns: &[&str]| -> Result<()> {
        let mut cmd = Command::new("tar");
        cmd.args([
            "-xzf",
            tar_path.to_str().ok_or("path")?,
            "--no-same-owner",
            "-C",
            dest.to_str().ok_or("path")?,
            "--strip-components=3",
            "--wildcards",
        ])
        .args(patterns);
        if !cmd.status()?.success() {
            return Err("tar extraction failed".into());
        }
        Ok(())
    };
    let result = (|| -> Result<E2Sealed> {
        run_tar(&tmp.join("prior"), &["*/NEREL-v1.1/test/*.txt"])?;
        run_tar(&tmp, &["*/NEREL-v1.1/dev/*.ann", "*/NEREL-v1.1/dev/*.txt"])?;
        let mut banned = exclusions(&[
            &excl_dir.join("train.jsonl"),
            &excl_dir.join("val.jsonl"),
        ])?;
        for entry in fs::read_dir(tmp.join("prior"))? {
            banned.extend(grams(&fs::read_to_string(entry?.path())?));
        }
        let mut files = Vec::new();
        for entry in fs::read_dir(&tmp)? {
            let file = entry?.path();
            if file.extension().is_some_and(|s| s == "ann") {
                files.push(file);
            }
        }
        files.sort();
        let mut nerel_samples = Vec::new();
        for path in files {
            let input = fs::read_to_string(path.with_extension("txt"))?;
            let labels = fs::read_to_string(path)?;
            if let Some(item) = nerel(&input, &labels, &banned)? {
                banned.extend(grams(&item.text));
                nerel_samples.push(item);
            }
        }
        let mut strings_os = Vec::new();
        let mut select_sql = Vec::new();
        for (fname, prefix, dest) in [
            ("strings.os", "функция ", &mut strings_os),
            ("select.sql", "select ", &mut select_sql),
        ] {
            for raw in fs::read_to_string(sealed_dir.join(fname))?.lines() {
                let line = raw.trim();
                if !line.to_lowercase().starts_with(prefix)
                    || line.contains(['\'', '"', '@'])
                    || line.contains("//")
                    || line.contains("--")
                    || line.contains("/*")
                    || (fname == "select.sql" && !line.ends_with(';'))
                {
                    continue;
                }
                let words = grams(line);
                if words.is_empty() || !words.is_disjoint(&banned) {
                    continue;
                }
                banned.extend(words);
                dest.push(Sample {
                    text: line.to_owned(),
                    gold: Vec::new(),
                });
            }
        }
        Ok(E2Sealed {
            nerel_samples,
            strings_os,
            select_sql,
        })
    })();
    if tmp.exists() {
        fs::remove_dir_all(&tmp)?;
    }
    result
}

pub fn collect_gate1_norm_views(texts: &[&str]) -> Result<Vec<String>> {
    let guard = actor(None)?;
    let client = guard.client();
    let mut views = Vec::with_capacity(texts.len());
    for &text in texts {
        if let Ok(g1_bytes) = client.redact_outbound_text(text.as_bytes().to_vec())
            && let Ok(g1) = String::from_utf8(g1_bytes)
        {
            let locked = armored_ranges(&g1);
            if let Ok(v) = normalize(&g1, &locked) {
                views.push(v.text().to_owned());
            }
        }
        client.burn_and_reseed()?;
    }
    Ok(views)
}

pub fn cmd_dump_protected(repo: &Path, out_dir: &Path) -> Result<serde_json::Value> {
    fs::create_dir_all(out_dir)?;
    let e2 = load_e2_sealed(repo)?;
    let diag = load_diagonal(&repo.join("tools/gate2_lab/attack.toml"))?;
    let mut e2_lines = Vec::new();
    for (i, s) in e2.nerel_samples.iter().enumerate() {
        e2_lines.push(serde_json::to_string(&serde_json::json!({"id": format!("e2-nerel-{i}"), "text": s.text}))?);
    }
    for (i, s) in e2.strings_os.iter().enumerate() {
        e2_lines.push(serde_json::to_string(&serde_json::json!({"id": format!("e2-bsl-{i}"), "text": s.text}))?);
    }
    for (i, s) in e2.select_sql.iter().enumerate() {
        e2_lines.push(serde_json::to_string(&serde_json::json!({"id": format!("e2-sql-{i}"), "text": s.text}))?);
    }
    let e2_path = out_dir.join("e2_expanded.jsonl");
    fs::write(&e2_path, e2_lines.join("\n") + "\n")?;
    let mut diag_lines = Vec::new();
    for (i, (risk, is_priv, sc)) in diag.items.iter().enumerate() {
        diag_lines.push(serde_json::to_string(&serde_json::json!({
            "id": format!("diag-{i}-r{risk}-{}", if *is_priv { "priv" } else { "pub" }),
            "risk": risk,
            "is_private": is_priv,
            "text": sc.sample.text,
            "gold_count": sc.sample.gold.len(),
            "text_sha256": crate::cache::sha256_bytes(sc.sample.text.as_bytes()),
        }))?);
    }
    let diag_path = out_dir.join("diagonal_expanded.jsonl");
    fs::write(&diag_path, diag_lines.join("\n") + "\n")?;
    Ok(serde_json::json!({
        "e2_expanded": e2_path.display().to_string(),
        "e2_count": e2_lines.len(),
        "diagonal_expanded": diag_path.display().to_string(),
        "diagonal_count": diag_lines.len(),
    }))
}
