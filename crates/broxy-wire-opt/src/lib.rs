//! Wave 2B empirical prompt-caching, append-only aliasing, and 5-arm wire encoding benchmark.

pub mod domain;

pub use domain::alias_types::{AliasBinding, AliasKind, CanonicalRef, MicroToken};
pub use domain::arms::{ArmId, ArmMetrics, ArmReport, RenderedTurn, evaluate_all, evaluate_arm, render_arm};
pub use domain::cache_alias::{AppendOnlyAliaser, SYSTEM_PROMPT_PRIMER};
pub use domain::entropy::{EntropyLoad, estimate_entropy_load};
pub use domain::error::WireOptError;
pub use domain::naive_alias::NaiveRenumberingAliaser;
pub use domain::tokenizer::{
    CacheComparison, PrefixCacheMetrics, TokenizationProfile, TurnCacheStat,
    common_byte_prefix_len, common_token_prefix_len, compute_prefix_cache_metrics,
    estimate_tokens, tokenize_calibrated,
};
pub use domain::workloads::{
    EntityRole, InvoiceRow, LabSample, OracleQuestion, WorkloadBundle, WorkloadId, build_workloads,
};
pub use domain::workloads_hash::{HashPair, first_diff_pos};
pub use domain::workloads_oracle::oracle_questions;
