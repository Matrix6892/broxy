//! Independent reader for the original efficiency1 daily format.
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyDay {
    pub operations: BTreeMap<String, Value>,
    #[serde(default)]
    pub retry_reasons: BTreeMap<String, BTreeMap<String, u64>>,
    #[serde(default)]
    pub drill_reasons: BTreeMap<String, BTreeMap<String, u64>>,
    pub child: BTreeMap<String, u64>,
    pub stage: BTreeMap<String, u64>,
    pub delivery: BTreeMap<String, u64>,
    pub measurement: BTreeMap<String, u64>,
    pub purpose: BTreeMap<String, Value>,
    pub reason: BTreeMap<String, Value>,
    pub mode_switch: BTreeMap<String, Value>,
    pub log_purpose: BTreeMap<String, Value>,
    pub log_drill: BTreeMap<String, Value>,
    pub steps: BTreeMap<String, u64>,
    pub raw_input: Value,
    pub raw_output: Value,
    pub failed_before_spawn: u64,
    pub failed_after_spawn: u64,
    pub child_zero_and_output_failed: u64,
    pub capture_abort_requested: u64,
    pub late_flush_failed: u64,
}
