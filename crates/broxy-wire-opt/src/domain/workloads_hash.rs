//! Hash & 1C `Ref_Key` UUID workload dataset (reproduces the founder's screenshot pathology).

use serde::{Deserialize, Serialize};

/// Deterministic artifact pair reproducing the 64-char SHA-256 and UUID cognitive pathology.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashPair {
    pub artifact: String,
    pub prod_sha256: String,
    pub stage_sha256: String,
    pub backup_sha256: String,
    pub hotfix_sha256: String,
    pub prod_ref_key: String,
    pub stage_ref_key: String,
    pub retry_ref_key: String,
}

/// Finds the first differing character position (`0`-indexed) between two identifiers.
#[must_use]
pub fn first_diff_pos(a: &str, b: &str) -> Option<(usize, char, char)> {
    for (idx, (ca, cb)) in a.chars().zip(b.chars()).enumerate() {
        if ca != cb {
            return Some((idx, ca, cb));
        }
    }
    None
}

/// Builds the 6 realistic SHA-256 / UUID comparison pairs starting with the founder's prefix.
#[must_use]
pub fn build_hash_pairs() -> Vec<HashPair> {
    let base = "d7b9209a1725087d5e3840c4b16f92a3c8d4e1f05a7b2c3d4e5f6a7b8c9d0e12";
    let base_stage_diff = "d7b9209a1725087d5e3940c4b16f92a3c8d4e1f05a7b2c3d4e5f6a7b8c9d0e12";
    let h2 = "a4c18f029b73e5d1406c8a9f3e2b1d0c7f5a6b8e9d0c1a2b3c4d5e6f7a8b9c01";
    let h3 = "9f8e7d6c5b4a39281726354453627180a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let h3_bk = "9f8e7d6c5b4a39281726354453627180a1b2c3d4e5f60718293a4b5c6d7e8f91";
    let h4 = "3c7b5a1e9d2f4086b1c3e5a7d9f02468ace013579bdf246813579ace02468bdf";
    let h4_st = "3c7b5a1e9d2f4086b1c3e5a7d9f02468ace013579bdf246813579ace02468bef";
    let h5 = "51f0a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f";
    let h6 = "e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0011";
    let h6_hf = "e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0022";
    vec![
        HashPair {
            artifact: "api-gateway".to_string(),
            prod_sha256: base.to_string(),
            stage_sha256: base_stage_diff.to_string(),
            backup_sha256: base.to_string(),
            hotfix_sha256: base_stage_diff.to_string(),
            prod_ref_key: "550e8400-e29b-41d4-a716-446655440001".to_string(),
            stage_ref_key: "550e8400-e29b-41d4-a716-446655440001".to_string(),
            retry_ref_key: "550e8400-e29b-41d4-a716-446655440009".to_string(),
        },
        HashPair {
            artifact: "billing-worker".to_string(),
            prod_sha256: h2.to_string(),
            stage_sha256: h2.to_string(),
            backup_sha256: h2.to_string(),
            hotfix_sha256: h2.to_string(),
            prod_ref_key: "6ba7b810-9dad-11d1-80b4-00c04fd430c8".to_string(),
            stage_ref_key: "6ba7b810-9dad-11d1-80b4-00c04fd430c8".to_string(),
            retry_ref_key: "6ba7b810-9dad-11d1-80b4-00c04fd430c8".to_string(),
        },
        HashPair {
            artifact: "onec-sync".to_string(),
            prod_sha256: h3.to_string(),
            stage_sha256: h3.to_string(),
            backup_sha256: h3_bk.to_string(),
            hotfix_sha256: h3.to_string(),
            prod_ref_key: "7c9e6679-7425-40de-944b-e07fc1f90ae7".to_string(),
            stage_ref_key: "7c9e6679-7425-40de-944b-e07fc1f90ae7".to_string(),
            retry_ref_key: "7c9e6679-7425-40de-944b-e07fc1f90ae7".to_string(),
        },
        HashPair {
            artifact: "fhir-adapter".to_string(),
            prod_sha256: h4.to_string(),
            stage_sha256: h4_st.to_string(),
            backup_sha256: h4.to_string(),
            hotfix_sha256: h4.to_string(),
            prod_ref_key: "123e4567-e89b-12d3-a456-426614174000".to_string(),
            stage_ref_key: "123e4567-e89b-12d3-a456-426614174001".to_string(),
            retry_ref_key: "123e4567-e89b-12d3-a456-426614174000".to_string(),
        },
        HashPair {
            artifact: "audit-agent".to_string(),
            prod_sha256: h5.to_string(),
            stage_sha256: h5.to_string(),
            backup_sha256: h5.to_string(),
            hotfix_sha256: h5.to_string(),
            prod_ref_key: "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d".to_string(),
            stage_ref_key: "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d".to_string(),
            retry_ref_key: "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d".to_string(),
        },
        HashPair {
            artifact: "release-manifest".to_string(),
            prod_sha256: h6.to_string(),
            stage_sha256: h6.to_string(),
            backup_sha256: h6.to_string(),
            hotfix_sha256: h6_hf.to_string(),
            prod_ref_key: "f47ac10b-58cc-4372-a567-0e02b2c3d479".to_string(),
            stage_ref_key: "f47ac10b-58cc-4372-a567-0e02b2c3d479".to_string(),
            retry_ref_key: "f47ac10b-58cc-4372-a567-0e02b2c3d479".to_string(),
        },
    ]
}
