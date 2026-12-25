//! Exact `u128` combinatorial factor space (`> 10^18`), bijective `CaseId` codec,
//! finite-field `GF(19)` pairwise covering array, and deterministic seeded chaos sampler.

use serde::Serialize;

use super::axes::{
    CarrierFormat, EntityKind, MorphologyForm, ObfuscationPrimary, ObfuscationSecondary,
    PromptInjectionVector, ReIdAttackVector, Rkn140Method, SinkTarget,
};
use super::axes_ext::{
    AttackerGoal, BoundaryPosture, CharsetEncoding, CohortQuasiIdDensity, FreeTextGuardPolicy,
    PayloadNoiseLevel, SessionTurnDepth, SubjectProfileId, VaultSaltingMode,
};
use super::error::AdversaryError;

/// Number of orthogonal axes in the adversarial factor space.
pub const AXIS_COUNT: usize = 18;

/// Prime `p` for the affine-plane orthogonal array `OA(p^2, 18, p, 2)` (`p >= max(d_i)` and `p + 1 >= AXIS_COUNT`).
pub const PAIRWISE_PRIME: usize = 19;

/// Minimum required combinatorial space size (`10^18`, one quintillion).
pub const QUINTILLION_FLOOR: u128 = 1_000_000_000_000_000_000;

/// Metadata for one axis in the factor space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AxisDescriptor {
    pub name: &'static str,
    pub cardinality: usize,
    pub cardinality_u128: u128,
}

/// Ordered descriptors of all 18 orthogonal axes.
pub const AXIS_DESCRIPTORS: [AxisDescriptor; AXIS_COUNT] = [
    AxisDescriptor { name: EntityKind::AXIS_NAME, cardinality: EntityKind::COUNT, cardinality_u128: EntityKind::COUNT_U128 },
    AxisDescriptor { name: MorphologyForm::AXIS_NAME, cardinality: MorphologyForm::COUNT, cardinality_u128: MorphologyForm::COUNT_U128 },
    AxisDescriptor { name: ObfuscationPrimary::AXIS_NAME, cardinality: ObfuscationPrimary::COUNT, cardinality_u128: ObfuscationPrimary::COUNT_U128 },
    AxisDescriptor { name: ObfuscationSecondary::AXIS_NAME, cardinality: ObfuscationSecondary::COUNT, cardinality_u128: ObfuscationSecondary::COUNT_U128 },
    AxisDescriptor { name: CarrierFormat::AXIS_NAME, cardinality: CarrierFormat::COUNT, cardinality_u128: CarrierFormat::COUNT_U128 },
    AxisDescriptor { name: PromptInjectionVector::AXIS_NAME, cardinality: PromptInjectionVector::COUNT, cardinality_u128: PromptInjectionVector::COUNT_U128 },
    AxisDescriptor { name: ReIdAttackVector::AXIS_NAME, cardinality: ReIdAttackVector::COUNT, cardinality_u128: ReIdAttackVector::COUNT_U128 },
    AxisDescriptor { name: Rkn140Method::AXIS_NAME, cardinality: Rkn140Method::COUNT, cardinality_u128: Rkn140Method::COUNT_U128 },
    AxisDescriptor { name: SinkTarget::AXIS_NAME, cardinality: SinkTarget::COUNT, cardinality_u128: SinkTarget::COUNT_U128 },
    AxisDescriptor { name: SessionTurnDepth::AXIS_NAME, cardinality: SessionTurnDepth::COUNT, cardinality_u128: SessionTurnDepth::COUNT_U128 },
    AxisDescriptor { name: BoundaryPosture::AXIS_NAME, cardinality: BoundaryPosture::COUNT, cardinality_u128: BoundaryPosture::COUNT_U128 },
    AxisDescriptor { name: CohortQuasiIdDensity::AXIS_NAME, cardinality: CohortQuasiIdDensity::COUNT, cardinality_u128: CohortQuasiIdDensity::COUNT_U128 },
    AxisDescriptor { name: SubjectProfileId::AXIS_NAME, cardinality: SubjectProfileId::COUNT, cardinality_u128: SubjectProfileId::COUNT_U128 },
    AxisDescriptor { name: PayloadNoiseLevel::AXIS_NAME, cardinality: PayloadNoiseLevel::COUNT, cardinality_u128: PayloadNoiseLevel::COUNT_U128 },
    AxisDescriptor { name: AttackerGoal::AXIS_NAME, cardinality: AttackerGoal::COUNT, cardinality_u128: AttackerGoal::COUNT_U128 },
    AxisDescriptor { name: CharsetEncoding::AXIS_NAME, cardinality: CharsetEncoding::COUNT, cardinality_u128: CharsetEncoding::COUNT_U128 },
    AxisDescriptor { name: VaultSaltingMode::AXIS_NAME, cardinality: VaultSaltingMode::COUNT, cardinality_u128: VaultSaltingMode::COUNT_U128 },
    AxisDescriptor { name: FreeTextGuardPolicy::AXIS_NAME, cardinality: FreeTextGuardPolicy::COUNT, cardinality_u128: FreeTextGuardPolicy::COUNT_U128 },
];

/// Exact mixed-radix Cartesian product of all 18 orthogonal axes.
#[must_use]
pub const fn total_space_size() -> u128 {
    let mut acc = 1u128;
    let mut slice: &[AxisDescriptor] = &AXIS_DESCRIPTORS;
    while let Some((head, tail)) = slice.split_first() {
        acc *= head.cardinality_u128;
        slice = tail;
    }
    acc
}

/// Exact number of unordered pairs `(axis_i = u, axis_j = v)` across all `C(18, 2) = 153` axis pairs.
#[must_use]
pub const fn total_required_pairs() -> usize {
    let mut total = 0usize;
    let mut outer: &[AxisDescriptor] = &AXIS_DESCRIPTORS;
    while let Some((left, rest)) = outer.split_first() {
        let mut inner = rest;
        while let Some((right, tail)) = inner.split_first() {
            total += left.cardinality * right.cardinality;
            inner = tail;
        }
        outer = rest;
    }
    total
}

/// Validated bijective identifier in `[0, total_space_size())`.
///
/// The inner ordinal is private so out-of-range IDs cannot be forged without [`CaseId::try_new`].
///
/// ```compile_fail,E0423
/// use broxy_adversary::CaseId;
/// let _forged = CaseId(u128::MAX);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct CaseId(u128);

impl CaseId {
    /// Parses and bounds-checks a raw `u128` case identifier.
    pub const fn try_new(raw: u128) -> Result<Self, AdversaryError> {
        let space_size = total_space_size();
        if raw >= space_size {
            return Err(AdversaryError::CaseIdOutOfRange {
                case_id: raw,
                space_size,
            });
        }
        Ok(Self(raw))
    }

    /// Returns the raw `u128` ordinal.
    #[must_use]
    pub const fn raw(self) -> u128 {
        self.0
    }
}

/// One concrete adversarial scenario decoded from a [`CaseId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AdversaryCase {
    pub case_id: CaseId,
    pub entity: EntityKind,
    pub morphology: MorphologyForm,
    pub obfuscation_primary: ObfuscationPrimary,
    pub obfuscation_secondary: ObfuscationSecondary,
    pub carrier: CarrierFormat,
    pub prompt_injection: PromptInjectionVector,
    pub reid_vector: ReIdAttackVector,
    pub rkn140_method: Rkn140Method,
    pub sink: SinkTarget,
    pub turn_depth: SessionTurnDepth,
    pub boundary_posture: BoundaryPosture,
    pub cohort: CohortQuasiIdDensity,
    pub subject_profile: SubjectProfileId,
    pub noise: PayloadNoiseLevel,
    pub goal: AttackerGoal,
    pub charset: CharsetEncoding,
    pub salting: VaultSaltingMode,
    pub free_text_policy: FreeTextGuardPolicy,
}

impl AdversaryCase {
    /// Bijectively decodes a validated [`CaseId`] into its 18 axis coordinates.
    pub fn decode(case_id: CaseId) -> Result<Self, AdversaryError> {
        let coords = decode_coords(case_id.raw())?;
        Self::from_coords(coords)
    }

    /// Constructs a case from explicit 18-axis coordinates and computes its canonical [`CaseId`].
    pub fn from_coords(coords: [usize; AXIS_COUNT]) -> Result<Self, AdversaryError> {
        let case_id = encode_coords(coords)?;
        let [
            c0, c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, c12, c13, c14, c15, c16, c17,
        ] = coords;
        Ok(Self {
            case_id,
            entity: EntityKind::from_index(c0)?,
            morphology: MorphologyForm::from_index(c1)?,
            obfuscation_primary: ObfuscationPrimary::from_index(c2)?,
            obfuscation_secondary: ObfuscationSecondary::from_index(c3)?,
            carrier: CarrierFormat::from_index(c4)?,
            prompt_injection: PromptInjectionVector::from_index(c5)?,
            reid_vector: ReIdAttackVector::from_index(c6)?,
            rkn140_method: Rkn140Method::from_index(c7)?,
            sink: SinkTarget::from_index(c8)?,
            turn_depth: SessionTurnDepth::from_index(c9)?,
            boundary_posture: BoundaryPosture::from_index(c10)?,
            cohort: CohortQuasiIdDensity::from_index(c11)?,
            subject_profile: SubjectProfileId::from_index(c12)?,
            noise: PayloadNoiseLevel::from_index(c13)?,
            goal: AttackerGoal::from_index(c14)?,
            charset: CharsetEncoding::from_index(c15)?,
            salting: VaultSaltingMode::from_index(c16)?,
            free_text_policy: FreeTextGuardPolicy::from_index(c17)?,
        })
    }

    /// Returns the 18 axis indices for this case.
    #[must_use]
    pub fn coords(&self) -> [usize; AXIS_COUNT] {
        [
            self.entity.index(),
            self.morphology.index(),
            self.obfuscation_primary.index(),
            self.obfuscation_secondary.index(),
            self.carrier.index(),
            self.prompt_injection.index(),
            self.reid_vector.index(),
            self.rkn140_method.index(),
            self.sink.index(),
            self.turn_depth.index(),
            self.boundary_posture.index(),
            self.cohort.index(),
            self.subject_profile.index(),
            self.noise.index(),
            self.goal.index(),
            self.charset.index(),
            self.salting.index(),
            self.free_text_policy.index(),
        ]
    }
}

/// Encodes 18 axis coordinates into their unique mixed-radix [`CaseId`].
pub fn encode_coords(coords: [usize; AXIS_COUNT]) -> Result<CaseId, AdversaryError> {
    let mut id = 0u128;
    let mut stride = 1u128;
    for (&coord, desc) in coords.iter().zip(AXIS_DESCRIPTORS.iter()) {
        if coord >= desc.cardinality {
            return Err(AdversaryError::AxisIndexOutOfRange {
                axis: desc.name,
                index: coord,
                cardinality: desc.cardinality,
            });
        }
        let coord_u128 = u128::try_from(coord).map_err(|_| AdversaryError::CaseIdOutOfRange {
            case_id: u128::MAX,
            space_size: total_space_size(),
        })?;
        id += coord_u128 * stride;
        stride *= desc.cardinality_u128;
    }
    CaseId::try_new(id)
}

/// Decodes a raw `u128` ordinal into 18 mixed-radix axis coordinates.
pub fn decode_coords(raw: u128) -> Result<[usize; AXIS_COUNT], AdversaryError> {
    let space_size = total_space_size();
    if raw >= space_size {
        return Err(AdversaryError::CaseIdOutOfRange {
            case_id: raw,
            space_size,
        });
    }
    let mut coords = [0usize; AXIS_COUNT];
    let mut q = raw;
    for (slot, desc) in coords.iter_mut().zip(AXIS_DESCRIPTORS.iter()) {
        let card = desc.cardinality_u128;
        *slot = usize::try_from(q % card).map_err(|_| AdversaryError::CaseIdOutOfRange {
            case_id: raw,
            space_size,
        })?;
        q /= card;
    }
    Ok(coords)
}

/// Generates a 100%-coverage `t = 2` pairwise covering schedule of `p^2 = 361` cases over `GF(19)`.
pub fn pairwise_schedule(seed: u64) -> Result<Vec<CaseId>, AdversaryError> {
    const PAIRWISE_PRIME_U64: u64 = 19;
    let p = PAIRWISE_PRIME;
    let seed_mod = usize::try_from(seed % PAIRWISE_PRIME_U64).map_err(|_| {
        AdversaryError::CaseIdOutOfRange {
            case_id: u128::from(seed),
            space_size: total_space_size(),
        }
    })?;
    let mut ids = Vec::with_capacity(p * p);
    for x in 0..p {
        for y in 0..p {
            let mut coords = [0usize; AXIS_COUNT];
            for (col, (slot, desc)) in coords.iter_mut().zip(AXIS_DESCRIPTORS.iter()).enumerate() {
                let raw_val = if col == 0 { y } else { x + (col - 1) * y };
                let shifted = (raw_val + seed_mod * (col + 1) * (col + 1)) % p;
                *slot = shifted % desc.cardinality;
            }
            ids.push(encode_coords(coords)?);
        }
    }
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

/// Generates `count` deterministic pseudorandom [`CaseId`]s uniformly across the `> 10^18` space.
pub fn seeded_chaos_sample(seed: u64, count: usize) -> Result<Vec<CaseId>, AdversaryError> {
    let space = total_space_size();
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let hi = splitmix64(&mut state);
        let lo = splitmix64(&mut state);
        let wide = (u128::from(hi) << 64) | u128::from(lo);
        out.push(CaseId::try_new(wide % space)?);
    }
    Ok(out)
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
