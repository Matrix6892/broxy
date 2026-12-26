//! Witness proof types and snapshots for [`super::PrefixWitness`].

/// Reason why pre-truncation prefix closure could not be proven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum UnprovenReason {
    OversizedLine,
    IncompleteEofLine,
    MalformedJson,
    OpenJsonTooDeep,
    StrayCloserAfterOmission,
    UnbalancedPem,
    UnclosedJsonOpener,
}

/// Proof token constructed ONLY when pre-truncation prefix closure holds (P3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) struct PrefixProof {
    complete_lines: usize,
}

impl PrefixProof {
    pub(super) const fn new(complete_lines: usize) -> Self {
        Self { complete_lines }
    }

    #[must_use]
    pub(in super::super) const fn complete_lines(self) -> usize {
        self.complete_lines
    }
}

/// Copyable witness snapshot captured at committed complete-line boundaries for fault salvage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum WitnessSnapshot {
    NotSalvageable,
    Salvageable(PrefixProof),
}

impl WitnessSnapshot {
    /// Proves that the committed prefix before a mid-stream framing fault is complete and closed.
    #[must_use]
    pub(in super::super) const fn prove_for_fault(self) -> Option<PrefixProof> {
        match self {
            Self::NotSalvageable => None,
            Self::Salvageable(proof) => Some(proof),
        }
    }
}
