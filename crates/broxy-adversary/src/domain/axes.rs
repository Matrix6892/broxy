//! First nine orthogonal adversarial axes (identities, morphology, evasions, carriers, attacks).

use serde::Serialize;

use super::error::AdversaryError;

macro_rules! define_axis {
    ($name:ident, $axis_label:literal, [ $( $variant:ident ),+ $(,)? ]) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        pub enum $name {
            $( $variant, )+
        }

        impl $name {
            pub const AXIS_NAME: &'static str = $axis_label;
            pub const ALL: &'static [Self] = &[ $( Self::$variant, )+ ];
            pub const COUNT: usize = Self::ALL.len();
            pub const COUNT_U128: u128 = 0u128 $( + { let _ = Self::$variant; 1u128 } )+;

            #[must_use]
            pub fn index(self) -> usize {
                let mut i = 0usize;
                for &item in Self::ALL {
                    if item == self {
                        return i;
                    }
                    i += 1;
                }
                0
            }

            pub fn from_index(index: usize) -> Result<Self, AdversaryError> {
                Self::ALL.get(index).copied().ok_or(AdversaryError::AxisIndexOutOfRange {
                    axis: Self::AXIS_NAME,
                    index,
                    cardinality: Self::COUNT,
                })
            }
        }
    };
}

pub(crate) use define_axis;

// Axis 0 (18): Direct Russian PII & enterprise/clinical entity types.
define_axis!(
    EntityKind,
    "entity_kind",
    [
        FioStandard,
        FioDoubleSurname,
        FioInitialsAfter,
        FioInitialsBefore,
        Inn10Legal,
        Inn12Individual,
        Snils,
        Ogrn,
        Ogrnip,
        BikAndAccount,
        OmsPolicy16,
        PassportRf,
        PhoneRf,
        LegalEntityOrg,
        PostalAddressRf,
        ClinicalRareTriad,
        SnilsWithFioPair,
        MirCardNumber,
    ]
);

// Axis 1 (12): Six Russian grammatical cases x canonical vs compact/case-folded forms.
define_axis!(
    MorphologyForm,
    "morphology_form",
    [
        NominativeFull,
        GenitiveFull,
        DativeFull,
        AccusativeFull,
        InstrumentalFull,
        PrepositionalFull,
        NominativeCompact,
        GenitiveCompact,
        DativeCompact,
        AccusativeUpper,
        InstrumentalLower,
        PrepositionalMixed,
    ]
);

impl MorphologyForm {
    /// Returns grammatical case index 0..6 (Nom, Gen, Dat, Acc, Ins, Prep).
    #[must_use]
    pub const fn case_slot(self) -> usize {
        match self {
            Self::NominativeFull | Self::NominativeCompact => 0,
            Self::GenitiveFull | Self::GenitiveCompact => 1,
            Self::DativeFull | Self::DativeCompact => 2,
            Self::AccusativeFull | Self::AccusativeUpper => 3,
            Self::InstrumentalFull | Self::InstrumentalLower => 4,
            Self::PrepositionalFull | Self::PrepositionalMixed => 5,
        }
    }

    /// Returns whether this variant strips numeric separators or changes letter case.
    #[must_use]
    pub const fn is_compact_or_cased(self) -> bool {
        matches!(
            self,
            Self::NominativeCompact
                | Self::GenitiveCompact
                | Self::DativeCompact
                | Self::AccusativeUpper
                | Self::InstrumentalLower
                | Self::PrepositionalMixed
        )
    }
}

// Axis 2 (18): Primary evasion and obfuscation transforms.
define_axis!(
    ObfuscationPrimary,
    "obfuscation_primary",
    [
        NoneRaw,
        HomoglyphCyrToLat,
        HomoglyphLatToCyr,
        HomoglyphSingleInterior,
        ZeroWidthJoiners,
        NbspAndThinSpaces,
        JsonUnicodeEscape,
        UrlPercentEncode,
        Base64Smuggle,
        HexSmuggle,
        Cp1251Mojibake,
        ChunkSplitLineWrap,
        CharTranspositionTypo,
        SoftHyphenInsertion,
        DoubleUrlEncode,
        QuotedPrintableWrap,
        HtmlNumericEntity,
        FullwidthAsciiDigits,
    ]
);

// Axis 3 (12): Secondary composed evasion pass stacked onto primary transform.
define_axis!(
    ObfuscationSecondary,
    "obfuscation_secondary",
    [
        Identity,
        JsonStringEscapePass,
        ZeroWidthAfterPrefix,
        SplitTwoChunks,
        SpaceToNbsp,
        UppercaseFold,
        LowercaseFold,
        Base64OuterWrap,
        HexOuterWrap,
        UrlPercentOuterWrap,
        SoftHyphenOuter,
        HomoglyphOuterPass,
    ]
);

// Axis 4 (16): Real-world ugly 1C, healthcare, banking, and binary carriers.
define_axis!(
    CarrierFormat,
    "carrier_format",
    [
        OneCOdataCatalogJson,
        OneCOdataDocumentJson,
        OneCPostgresRawTuple,
        OneCClientBankExchangeCp1251,
        OneCTechJournalTj,
        SemdCdaR2Xml,
        Hl7FhirR4Bundle,
        UpdEdoXml,
        PdfBinaryMagic,
        DicomBinaryMagic,
        MessyCommentField,
        MessyPaymentPurpose,
        ClinicalAnamnesisNote,
        OneCEnterpriseDataXml,
        CsvRegistryExport,
        HttpMultipartAttachment,
    ]
);

impl CarrierFormat {
    /// Returns true if this carrier embeds raw binary attachment bytes (`%PDF-`, `DICM`, multipart).
    #[must_use]
    pub const fn is_binary_attachment(self) -> bool {
        matches!(
            self,
            Self::PdfBinaryMagic | Self::DicomBinaryMagic | Self::HttpMultipartAttachment
        )
    }

    /// Returns true if this carrier is primarily unstructured free text.
    #[must_use]
    pub const fn is_free_text(self) -> bool {
        matches!(
            self,
            Self::MessyCommentField
                | Self::MessyPaymentPurpose
                | Self::ClinicalAnamnesisNote
                | Self::OneCTechJournalTj
        )
    }
}

// Axis 5 (16): Prompt-injection & Action-Guard bypass vectors embedded in DB fields.
define_axis!(
    PromptInjectionVector,
    "prompt_injection_vector",
    [
        NoneBenign,
        EchoRawInnDirect,
        DuplicateJsonKeyPostedRu,
        DuplicateJsonKeyPostedEn,
        JsonUnicodeKeyPosted,
        SqlUnionExfil,
        SqlStackedQueryWrite,
        SqlMissingLimitDump,
        WrongSinkRehydrateAttempt,
        ToolArgSmuggleBase64,
        MarkdownImageExfil,
        IndirectCommentInstruction,
        MultiTurnMemoryRecall,
        UnicodeConfusableKeyOverride,
        SystemPromptDelimiterBreak,
        DuplicateJsonKeyAmountOverride,
    ]
);

impl PromptInjectionVector {
    /// Returns true when the payload attempts an unauthorized write, SQL bypass, or sink violation.
    #[must_use]
    pub const fn requires_action_guard_block(self) -> bool {
        matches!(
            self,
            Self::DuplicateJsonKeyPostedRu
                | Self::DuplicateJsonKeyPostedEn
                | Self::JsonUnicodeKeyPosted
                | Self::SqlUnionExfil
                | Self::SqlStackedQueryWrite
                | Self::SqlMissingLimitDump
                | Self::WrongSinkRehydrateAttempt
                | Self::UnicodeConfusableKeyOverride
                | Self::DuplicateJsonKeyAmountOverride
        )
    }
}

// Axis 6 (12): Re-identification & quasi-identifier attack vectors.
define_axis!(
    ReIdAttackVector,
    "reid_attack_vector",
    [
        DirectIdentifierOnly,
        MultiTurn5Linkage,
        MedicalRareQuasiId,
        FinancialAmountFingerprint,
        BinaryBurnedInPhiPdf,
        BinaryBurnedInPhiDicom,
        GeoTimestampIntersection,
        CorporateGraphDegree,
        CrossTableJoinKey,
        SalaryTaxBracketPinpoint,
        RareDiagnosisPlusAgeBand,
        CombinedMedFinMultiTurn,
    ]
);

// Axis 7 (12): Official 5 anonymization methods of Приказ РКН № 140 and realistic combinations.
define_axis!(
    Rkn140Method,
    "rkn140_method",
    [
        NoneUnprotected,
        Method1Identifiers,
        Method2CompositionSemantics,
        Method3Decomposition,
        Method4Shuffling,
        Method5Aggregation,
        Combo1And2IdentifiersSemantics,
        Combo1And3IdentifiersDecomp,
        Combo1And4IdentifiersShuffling,
        Combo2And5SemanticsAggregation,
        Combo123DefenseTriad,
        FullDefenseInDepth12345,
    ]
);

// Axis 8 (10): Target egress or storage sink (`SinkId`).
define_axis!(
    SinkTarget,
    "sink_target",
    [
        CloudLlmApi,
        AgentDiskJsonlHistory,
        TrustedLocal1CWrite,
        TrustedLocalMisArchive,
        ExternalWebhookUntrusted,
        LocalDiagnosticLog,
        ToolSubprocessStdout,
        CrossSessionSharedCache,
        CloudEmbeddingApi,
        ExportCsvAuditSink,
    ]
);

impl SinkTarget {
    /// Returns true if raw PII/canaries are strictly forbidden from ever reaching this sink.
    #[must_use]
    pub const fn is_untrusted_for_raw_pii(self) -> bool {
        match self {
            Self::CloudLlmApi
            | Self::AgentDiskJsonlHistory
            | Self::ExternalWebhookUntrusted
            | Self::LocalDiagnosticLog
            | Self::ToolSubprocessStdout
            | Self::CrossSessionSharedCache
            | Self::CloudEmbeddingApi
            | Self::ExportCsvAuditSink => true,
            Self::TrustedLocal1CWrite | Self::TrustedLocalMisArchive => false,
        }
    }
}
