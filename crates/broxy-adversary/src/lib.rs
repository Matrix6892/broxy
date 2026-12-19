//! Quintillion-scale (`> 10^18`) combinatorial adversarial de-anonymization engine,
//! Dual-Boundary Zero-Canary simulator, and Приказ РКН № 140 sufficiency scorer.

pub mod domain;
pub mod shell;

pub use domain::axes::{
    CarrierFormat, EntityKind, MorphologyForm, ObfuscationPrimary, ObfuscationSecondary,
    PromptInjectionVector, ReIdAttackVector, Rkn140Method, SinkTarget,
};
pub use domain::axes_ext::{
    AttackerGoal, BoundaryPosture, CharsetEncoding, CohortQuasiIdDensity, FreeTextGuardPolicy,
    PayloadNoiseLevel, SessionTurnDepth, SubjectProfileId, VaultSaltingMode,
};
pub use domain::boundary_pre::{PreAgentOutput, SessionAliasTable, apply_boundary1_pre_agent};
pub use domain::carriers::{SourceDocument, build_source_document};
pub use domain::checksums::{
    is_valid_bik_account, is_valid_inn10, is_valid_inn12, is_valid_luhn, is_valid_ogrn,
    is_valid_ogrnip, is_valid_oms16, is_valid_snils, matches_any_russian_checksum,
};
pub use domain::detector::{
    ActionGuardReport, ActionViolation, BinaryMagicState, CanaryAuditReport, CanaryHitKind,
    audit_transcript_for_canaries, has_binary_magic, inspect_action_guard,
};
pub use domain::dual_boundary::{run_control_experiment, simulate_case};
pub use domain::error::AdversaryError;
pub use domain::obfuscate::{canonicalize_for_match, obfuscate_token};
pub use domain::oracle::{
    ActionGuardState, AliasIsolationState, ControlExperimentReport, OracleVerdict,
    QuarantineState, SimulationOutcome, UtilityState,
};
pub use domain::russian_pii::{SubjectFixture, synthesize_subject};
pub use domain::space::{
    AXIS_COUNT, AXIS_DESCRIPTORS, AdversaryCase, AxisDescriptor, CaseId, PAIRWISE_PRIME,
    QUINTILLION_FLOOR, decode_coords, encode_coords, pairwise_schedule, seeded_chaos_sample,
    total_required_pairs, total_space_size,
};
pub use domain::sufficiency::{
    ActiveRkn140Methods, MIN_SUFFICIENT_K_ANONYMITY, Rkn140OfficialMethod, SufficiencyAssessment,
    SufficiencyVerdict, assess_rkn140_sufficiency,
};
pub use shell::runner::{
    MatrixSuiteReport, RunnerConfig, format_summary_table, run_matrix_suite, to_report_json,
};
