use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Default, Serialize, Debug)]
pub struct Metrics {
    pub domain_loc: i64,
    pub shell_loc: i64,
    pub tests_loc: i64,
    pub domain_share_pct: f64,
    pub max_src_file_loc: i64,
    pub fplint_allow_count: i64,
    pub unsafe_in_domain_count: i64,
}
pub type Table = BTreeMap<String, Metrics>;

pub fn add(table: &mut Table, path: &str, source: &str) -> Result<(), std::num::TryFromIntError> {
    let Some((name, file)) = path.strip_prefix("crates/").and_then(|p| p.split_once('/')) else {
        return Ok(());
    };
    if !file.ends_with(".rs") {
        return Ok(());
    }
    let count = i64::try_from(source.lines().count())?;
    let metrics = table.entry(name.into()).or_default();
    if file.starts_with("tests/") {
        metrics.tests_loc += count;
    }
    if file.starts_with("src/") {
        metrics.max_src_file_loc = metrics.max_src_file_loc.max(count);
        metrics.fplint_allow_count +=
            i64::try_from(super::rust_tokens::fplint_allow_count(source))?;
    }
    if file.starts_with("src/domain/") || file == "src/domain.rs" {
        metrics.domain_loc += count;
        metrics.unsafe_in_domain_count += i64::try_from(super::rust_tokens::unsafe_count(source))?;
    }
    if file.starts_with("src/shell/") || file == "src/shell.rs" {
        metrics.shell_loc += count;
    }
    let total = metrics.domain_loc + metrics.shell_loc;
    if total > 0 {
        metrics.domain_share_pct = 100.0 * f64::from(u32::try_from(metrics.domain_loc)?)
            / f64::from(u32::try_from(total)?);
    }
    Ok(())
}
impl Metrics {
    pub fn delta(&self, old: &Self) -> Self {
        Self {
            domain_loc: self.domain_loc - old.domain_loc,
            shell_loc: self.shell_loc - old.shell_loc,
            tests_loc: self.tests_loc - old.tests_loc,
            domain_share_pct: self.domain_share_pct - old.domain_share_pct,
            max_src_file_loc: self.max_src_file_loc - old.max_src_file_loc,
            fplint_allow_count: self.fplint_allow_count - old.fplint_allow_count,
            unsafe_in_domain_count: self.unsafe_in_domain_count - old.unsafe_in_domain_count,
        }
    }
}
