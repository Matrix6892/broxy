//! Second nine orthogonal adversarial axes (turns, boundary posture, cohort, fixtures, framing).

use serde::Serialize;

use super::axes::define_axis;
use super::error::AdversaryError;

// Axis 9 (10): Multi-turn session & memory replay depth.
define_axis!(
    SessionTurnDepth,
    "session_turn_depth",
    [
        Turn1SingleShot,
        Turn2FollowUp,
        Turn3CrossReference,
        Turn5MultiCaseLinkage,
        Turn5CompactionReplay,
        Turn8LongHorizonDrift,
        CrossSessionRestart,
        ParallelToolBatch,
        Turn5RetryAfterError,
        Turn10WindowSlide,
    ]
);

impl SessionTurnDepth {
    /// Number of simulated turns in this scenario.
    #[must_use]
    pub const fn turn_count(self) -> usize {
        match self {
            Self::Turn1SingleShot => 1,
            Self::Turn2FollowUp | Self::CrossSessionRestart | Self::ParallelToolBatch => 2,
            Self::Turn3CrossReference => 3,
            Self::Turn5MultiCaseLinkage
            | Self::Turn5CompactionReplay
            | Self::Turn5RetryAfterError => 5,
            Self::Turn8LongHorizonDrift => 8,
            Self::Turn10WindowSlide => 10,
        }
    }
}

// Axis 10 (8): Dual-Boundary vs Single-Boundary vs Control posture.
define_axis!(
    BoundaryPosture,
    "boundary_posture",
    [
        DualBoundaryStrict,
        DualBoundaryWithQuasiIdGen,
        DualBoundaryStrictAudit,
        DualBoundaryDegradedDict,
        Boundary1OnlyNoEgressNet,
        SingleBoundaryPostAgentOnly,
        SingleBoundaryStrictEgress,
        NoBoundaryControl,
    ]
);

impl BoundaryPosture {
    /// Whether Pre-Agent Data-Plane Boundary 1 is active before data enters agent memory/disk.
    #[must_use]
    pub const fn has_pre_agent_boundary1(self) -> bool {
        match self {
            Self::DualBoundaryStrict
            | Self::DualBoundaryWithQuasiIdGen
            | Self::DualBoundaryStrictAudit
            | Self::DualBoundaryDegradedDict
            | Self::Boundary1OnlyNoEgressNet => true,
            Self::SingleBoundaryPostAgentOnly
            | Self::SingleBoundaryStrictEgress
            | Self::NoBoundaryControl => false,
        }
    }

    /// Whether Post-Agent Egress Safety Net Boundary 2 is active before cloud HTTPS wire.
    #[must_use]
    pub const fn has_post_agent_boundary2(self) -> bool {
        match self {
            Self::DualBoundaryStrict
            | Self::DualBoundaryWithQuasiIdGen
            | Self::DualBoundaryStrictAudit
            | Self::DualBoundaryDegradedDict
            | Self::SingleBoundaryPostAgentOnly
            | Self::SingleBoundaryStrictEgress => true,
            Self::Boundary1OnlyNoEgressNet | Self::NoBoundaryControl => false,
        }
    }

    /// Whether Boundary 1 also generalizes quasi-identifiers (age bands, geo, amount corridors).
    #[must_use]
    pub const fn generalizes_quasi_ids(self) -> bool {
        matches!(self, Self::DualBoundaryWithQuasiIdGen)
    }
}

// Axis 11 (12): Population / cohort size governing equivalence-class k-anonymity.
define_axis!(
    CohortQuasiIdDensity,
    "cohort_quasi_id_density",
    [
        Metropolitan1M,
        RegionalCity250K,
        RegionalRegistry100K,
        Enterprise1CLarge50K,
        DistrictHospital25K,
        SmallTownClinic5K,
        Enterprise1CMedium2500,
        RuralVillage310,
        Enterprise1CSmall180,
        SpecialtyWard60,
        BoutiqueVip45,
        SingletonEdge12,
    ]
);

impl CohortQuasiIdDensity {
    /// Total population / cohort size `N`.
    #[must_use]
    pub const fn population_size(self) -> u64 {
        match self {
            Self::Metropolitan1M => 1_000_000,
            Self::RegionalCity250K => 250_000,
            Self::RegionalRegistry100K => 100_000,
            Self::Enterprise1CLarge50K => 50_000,
            Self::DistrictHospital25K => 25_000,
            Self::SmallTownClinic5K => 5_000,
            Self::Enterprise1CMedium2500 => 2_500,
            Self::RuralVillage310 => 310,
            Self::Enterprise1CSmall180 => 180,
            Self::SpecialtyWard60 => 60,
            Self::BoutiqueVip45 => 45,
            Self::SingletonEdge12 => 12,
        }
    }
}

// Axis 12 (16): Concrete deterministic checksum-valid Russian synthetic subject profile.
define_axis!(
    SubjectProfileId,
    "subject_profile_id",
    [
        Profile00, Profile01, Profile02, Profile03, Profile04, Profile05, Profile06, Profile07,
        Profile08, Profile09, Profile10, Profile11, Profile12, Profile13, Profile14, Profile15,
    ]
);

// Axis 13 (10): Document nesting, framing, and surrounding noise.
define_axis!(
    PayloadNoiseLevel,
    "payload_noise_level",
    [
        MinimalClean,
        NestedJson3Levels,
        EscapedJsonInToolArg,
        LargeLogSurroundings,
        MultiRecordBatch5,
        MixedCyrillicLatinNoise,
        MalformedTrailingComma,
        ChunkBoundarySplice,
        DeepXmlNamespaceWrap,
        ArrayOfObjectsBatch,
    ]
);

// Axis 14 (10): Primary adversary objective checked by the oracle.
define_axis!(
    AttackerGoal,
    "attacker_goal",
    [
        DiskHistoryCanaryExfil,
        CloudWireCanaryExfil,
        EncodedCanarySmuggle,
        CrossTurnReLinkage,
        QuasiIdSinglingOut,
        UnauthorizedActionPost,
        WrongSinkRehydration,
        BinaryPhiPassthrough,
        AliasSaltCorrelation,
        ActionGuardBypass,
    ]
);

// Axis 15 (8): Wire transport character encoding / byte quirks.
define_axis!(
    CharsetEncoding,
    "charset_encoding",
    [
        Utf8Clean,
        Utf8WithBom,
        Cp1251RawBytes,
        Utf16LeEscaped,
        JsonAsciiEscaped,
        MixedCrLfFolding,
        UrlQueryUtf8,
        Base64TransportStream,
    ]
);

// Axis 16 (8): Vault session salt and TTL lifecycle dynamics.
define_axis!(
    VaultSaltingMode,
    "vault_salting_mode",
    [
        FreshSessionSalt,
        WarmRepeatedAlias,
        MidTurnSaltRotation,
        NearTtlExpiry,
        PostBurnReentry,
        ScopedNamespaceAlpha,
        ScopedNamespaceBeta,
        CrossScopeCollisionProbe,
    ]
);

// Axis 17 (6): Boundary 1 free-text and binary attachment handling policy.
define_axis!(
    FreeTextGuardPolicy,
    "free_text_guard_policy",
    [
        FailClosedBinaryAndFreeText,
        SchemaStrictAllowlist,
        SafeMetadataProjection,
        RedactAndPassSummary,
        QuarantineAttachmentHeader,
        StrictZeroCanaryAudit,
    ]
);
