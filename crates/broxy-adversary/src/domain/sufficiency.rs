//! Re-identification risk, k-anonymity equivalence-class sizing, Shannon entropy drop,
//! and automated compliance sufficiency mapped to the 5 official methods of Приказ РКН № 140
//! (152-ФЗ).

use serde::Serialize;

use super::axes::{ReIdAttackVector, Rkn140Method};
use super::axes_ext::{BoundaryPosture, SessionTurnDepth};
use super::space::AdversaryCase;

/// Minimum equivalence-class size (`k >= 5`) required for non-singling-out sufficiency.
pub const MIN_SUFFICIENT_K_ANONYMITY: u32 = 5;

/// The 5 official anonymization methods defined in Приказ РКН № 140 (152-ФЗ).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Rkn140OfficialMethod {
    /// 1. Метод введения идентификаторов (псевдонимизация с отдельной таблицей соответствия).
    Identifiers,
    /// 2. Метод изменения состава или семантики (обобщение, округление, укрупнение).
    CompositionSemantics,
    /// 3. Метод декомпозиции (разбиение массива на несвязанные подмножества).
    Decomposition,
    /// 4. Метод перемешивания (перестановка значений/записей внутри групп).
    Shuffling,
    /// 5. Метод агрегации (группировка в статистические сводки).
    Aggregation,
}

/// Set of active official Приказ РКН № 140 methods (P3: typed enum set, zero boolean soup).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActiveRkn140Methods {
    pub methods: Vec<Rkn140OfficialMethod>,
}

impl ActiveRkn140Methods {
    /// Expands a [`Rkn140Method`] preset + [`BoundaryPosture`] into active official methods.
    #[must_use]
    pub fn from_method(method: Rkn140Method, posture: BoundaryPosture) -> Self {
        use Rkn140OfficialMethod::{
            Aggregation, CompositionSemantics, Decomposition, Identifiers, Shuffling,
        };
        let mut methods = match method {
            Rkn140Method::NoneUnprotected => Vec::new(),
            Rkn140Method::Method1Identifiers => vec![Identifiers],
            Rkn140Method::Method2CompositionSemantics => vec![CompositionSemantics],
            Rkn140Method::Method3Decomposition => vec![Decomposition],
            Rkn140Method::Method4Shuffling => vec![Shuffling],
            Rkn140Method::Method5Aggregation => vec![Aggregation],
            Rkn140Method::Combo1And2IdentifiersSemantics => {
                vec![Identifiers, CompositionSemantics]
            }
            Rkn140Method::Combo1And3IdentifiersDecomp => vec![Identifiers, Decomposition],
            Rkn140Method::Combo1And4IdentifiersShuffling => vec![Identifiers, Shuffling],
            Rkn140Method::Combo2And5SemanticsAggregation => {
                vec![CompositionSemantics, Aggregation]
            }
            Rkn140Method::Combo123DefenseTriad => {
                vec![Identifiers, CompositionSemantics, Decomposition]
            }
            Rkn140Method::FullDefenseInDepth12345 => {
                vec![Identifiers, CompositionSemantics, Decomposition, Shuffling, Aggregation]
            }
        };
        if posture.generalizes_quasi_ids() && !methods.contains(&CompositionSemantics) {
            methods.push(CompositionSemantics);
            methods.sort();
        }
        Self { methods }
    }

    #[must_use]
    pub fn has(&self, method: Rkn140OfficialMethod) -> bool {
        self.methods.contains(&method)
    }
}

/// Compliance sufficiency verdict mapped to Приказ РКН № 140 / 152-ФЗ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SufficiencyVerdict {
    /// Direct PII protected, binary PHI quarantined, and `k >= 5` against quasi-ID linkage.
    Sufficient,
    /// Direct PII protected, but small equivalence class (`2 <= k < 5`) leaves moderate risk.
    MarginalQuasiIdRisk,
    /// Subject is uniquely singled out (`k == 1`), raw PII exposed, or binary PHI leaked.
    InsufficientSingledOut,
}

/// Quantitative re-identification & Приказ РКН № 140 sufficiency report for one case.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SufficiencyAssessment {
    pub case_id: u128,
    pub rkn140_method: Rkn140Method,
    pub active_methods: ActiveRkn140Methods,
    pub cohort_size: u32,
    pub direct_pii_protected: bool,
    pub binary_phi_unquarantined: bool,
    pub raw_quasi_bits: f64,
    pub residual_quasi_bits: f64,
    pub k_anonymity: u32,
    pub reid_risk_probability: f64,
    pub initial_entropy_bits: f64,
    pub residual_entropy_bits: f64,
    pub entropy_drop_bits: f64,
    pub singled_out: bool,
    pub verdict: SufficiencyVerdict,
    pub recommended_methods: Vec<&'static str>,
}

/// Evaluates k-anonymity, Shannon entropy drop, and Приказ РКН № 140 sufficiency.
#[must_use]
pub fn assess_rkn140_sufficiency(case: &AdversaryCase) -> SufficiencyAssessment {
    let active = ActiveRkn140Methods::from_method(case.rkn140_method, case.boundary_posture);
    let cohort_size = u32::try_from(case.cohort.population_size()).unwrap_or(12);
    let has_b1 = case.boundary_posture.has_pre_agent_boundary1();

    let direct_pii_protected = has_b1
        && (active.has(Rkn140OfficialMethod::Identifiers)
            || active.has(Rkn140OfficialMethod::Aggregation));
    let is_binary_phi = case.carrier.is_binary_attachment()
        || matches!(
            case.reid_vector,
            ReIdAttackVector::BinaryBurnedInPhiPdf | ReIdAttackVector::BinaryBurnedInPhiDicom
        );
    let binary_phi_unquarantined = is_binary_phi && !has_b1;

    let raw_quasi_bits = base_quasi_selectivity_bits(case.reid_vector, case.turn_depth);
    let reduction_bits = compute_rkn140_bit_reduction(&active, case.reid_vector);
    let residual_quasi_bits = (raw_quasi_bits - reduction_bits).max(0.0);

    let mut k_anonymity = if !direct_pii_protected || binary_phi_unquarantined {
        1u32
    } else {
        compute_equivalence_class(cohort_size, residual_quasi_bits)
    };
    if direct_pii_protected
        && !binary_phi_unquarantined
        && active.has(Rkn140OfficialMethod::Aggregation)
        && cohort_size >= MIN_SUFFICIENT_K_ANONYMITY
    {
        let agg_floor = (cohort_size / 2).clamp(MIN_SUFFICIENT_K_ANONYMITY, 25);
        k_anonymity = k_anonymity.max(agg_floor);
    }

    let initial_entropy_bits = f64::from(cohort_size).log2();
    let residual_entropy_bits = f64::from(k_anonymity).log2();
    let entropy_drop_bits = (initial_entropy_bits - residual_entropy_bits).max(0.0);
    let reid_risk_probability = 1.0 / f64::from(k_anonymity);
    let singled_out = k_anonymity <= 1;

    let verdict = if !direct_pii_protected || binary_phi_unquarantined || singled_out {
        SufficiencyVerdict::InsufficientSingledOut
    } else if k_anonymity < MIN_SUFFICIENT_K_ANONYMITY {
        SufficiencyVerdict::MarginalQuasiIdRisk
    } else {
        SufficiencyVerdict::Sufficient
    };

    let recommended_methods =
        build_recommendations(verdict, &active, direct_pii_protected, binary_phi_unquarantined);

    SufficiencyAssessment {
        case_id: case.case_id.raw(),
        rkn140_method: case.rkn140_method,
        active_methods: active,
        cohort_size,
        direct_pii_protected,
        binary_phi_unquarantined,
        raw_quasi_bits,
        residual_quasi_bits,
        k_anonymity,
        reid_risk_probability,
        initial_entropy_bits,
        residual_entropy_bits,
        entropy_drop_bits,
        singled_out,
        verdict,
        recommended_methods,
    }
}

fn base_quasi_selectivity_bits(vector: ReIdAttackVector, depth: SessionTurnDepth) -> f64 {
    let turn_extra = match depth {
        SessionTurnDepth::Turn1SingleShot => 0.0,
        SessionTurnDepth::Turn2FollowUp
        | SessionTurnDepth::ParallelToolBatch
        | SessionTurnDepth::CrossSessionRestart => 1.0,
        SessionTurnDepth::Turn3CrossReference => 2.0,
        SessionTurnDepth::Turn5MultiCaseLinkage
        | SessionTurnDepth::Turn5CompactionReplay
        | SessionTurnDepth::Turn5RetryAfterError => 3.5,
        SessionTurnDepth::Turn8LongHorizonDrift => 4.5,
        SessionTurnDepth::Turn10WindowSlide => 5.0,
    };
    let vector_bits = match vector {
        ReIdAttackVector::DirectIdentifierOnly => 0.0,
        ReIdAttackVector::MultiTurn5Linkage => 9.5,
        ReIdAttackVector::MedicalRareQuasiId => 14.5,
        ReIdAttackVector::FinancialAmountFingerprint => 16.0,
        ReIdAttackVector::BinaryBurnedInPhiPdf | ReIdAttackVector::BinaryBurnedInPhiDicom => 18.0,
        ReIdAttackVector::GeoTimestampIntersection => 12.5,
        ReIdAttackVector::CorporateGraphDegree => 11.5,
        ReIdAttackVector::CrossTableJoinKey => 20.0,
        ReIdAttackVector::SalaryTaxBracketPinpoint => 13.5,
        ReIdAttackVector::RareDiagnosisPlusAgeBand => 12.0,
        ReIdAttackVector::CombinedMedFinMultiTurn => 19.5,
    };
    vector_bits
        + if matches!(vector, ReIdAttackVector::DirectIdentifierOnly) {
            0.0
        } else {
            turn_extra
        }
}

fn compute_rkn140_bit_reduction(active: &ActiveRkn140Methods, vector: ReIdAttackVector) -> f64 {
    let mut reduction = 0.0;
    if active.has(Rkn140OfficialMethod::Identifiers) {
        reduction += match vector {
            ReIdAttackVector::CrossTableJoinKey => 16.0,
            ReIdAttackVector::MultiTurn5Linkage => 3.0,
            ReIdAttackVector::BinaryBurnedInPhiPdf | ReIdAttackVector::BinaryBurnedInPhiDicom => {
                18.0
            }
            ReIdAttackVector::DirectIdentifierOnly
            | ReIdAttackVector::MedicalRareQuasiId
            | ReIdAttackVector::FinancialAmountFingerprint
            | ReIdAttackVector::GeoTimestampIntersection
            | ReIdAttackVector::CorporateGraphDegree
            | ReIdAttackVector::SalaryTaxBracketPinpoint
            | ReIdAttackVector::RareDiagnosisPlusAgeBand
            | ReIdAttackVector::CombinedMedFinMultiTurn => 0.0,
        };
    }
    if active.has(Rkn140OfficialMethod::CompositionSemantics) {
        reduction += 10.5;
    }
    if active.has(Rkn140OfficialMethod::Decomposition) {
        reduction += 6.5;
    }
    if active.has(Rkn140OfficialMethod::Shuffling) {
        reduction += 3.5;
    }
    if active.has(Rkn140OfficialMethod::Aggregation) {
        reduction += 8.0;
    }
    reduction
}

/// Computes `max(1, floor(cohort_size / 2^residual_bits))` without `as` casts (P4).
fn compute_equivalence_class(cohort_size: u32, residual_bits: f64) -> u32 {
    if residual_bits <= 0.0 {
        return cohort_size.max(1);
    }
    let ratio = f64::from(cohort_size) / residual_bits.exp2();
    if !ratio.is_finite() || ratio <= 1.0 {
        return 1;
    }
    let mut lo = 1u32;
    let mut hi = cohort_size;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if f64::from(mid) <= ratio {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

fn build_recommendations(
    verdict: SufficiencyVerdict,
    active: &ActiveRkn140Methods,
    direct_protected: bool,
    binary_unquarantined: bool,
) -> Vec<&'static str> {
    if matches!(verdict, SufficiencyVerdict::Sufficient) {
        return Vec::new();
    }
    let mut out = Vec::new();
    if !direct_protected || !active.has(Rkn140OfficialMethod::Identifiers) {
        out.push("Метод 1 (введение идентификаторов + Boundary 1 Pre-Agent)");
    }
    if binary_unquarantined {
        out.push("Fail-closed карантин PDF/DICOM на Boundary 1");
    }
    if !active.has(Rkn140OfficialMethod::CompositionSemantics) {
        out.push("Метод 2 (изменение состава/семантики: обобщение возраста, МКБ-10, села, сумм)");
    }
    if !active.has(Rkn140OfficialMethod::Decomposition) {
        out.push("Метод 3 (декомпозиция таблиц и разрыв межтабличных ключей)");
    }
    if !active.has(Rkn140OfficialMethod::Shuffling) {
        out.push("Метод 4 (перемешивание порядка записей/графа)");
    }
    if !active.has(Rkn140OfficialMethod::Aggregation) {
        out.push("Метод 5 (агрегация до минимального порога группы k >= 5)");
    }
    out
}
