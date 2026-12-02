use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Fail,
    Skipped,
}
#[derive(Serialize)]
pub struct Layer<D> {
    pub status: Status,
    pub elapsed_ms: u128,
    pub details: D,
}
#[derive(Serialize)]
pub struct Report<D> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleanup_error: Option<String>,
    pub schema_version: u8,
    pub verdict: &'static str,
    pub git_head: String,
    pub profile: String,
    pub seed: u64,
    pub cases: u32,
    pub layers: BTreeMap<char, Layer<D>>,
}
impl<D> Report<D> {
    pub fn passed(&self) -> bool {
        self.cleanup_error.is_none()
            && !self.layers.is_empty()
            && self.layers.values().any(|l| l.status == Status::Pass)
            && self.layers.values().all(|l| l.status != Status::Fail)
    }
}
