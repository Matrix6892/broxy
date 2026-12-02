use broxy_ops::{DiffKind, DigestDifference, compare_bytes, verify_sha256_bytes};
use broxy_vault::domain::salt::encode_lower_hex;
use proptest::prelude::*;
use sha2::{Digest, Sha256};

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(ProptestConfig::default().cases)))]
    #[test]
    fn coordinates_follow_msb_first(prefix in proptest::collection::vec(any::<u8>(), 0..128), bit in 0u8..8, digest_bit in 0usize..256) {
        let mut left = prefix.clone();
        left.push(0);
        let mut right = prefix.clone();
        right.push(0x80 >> bit);
        let pos = prefix.len();
        prop_assert_eq!(compare_bytes(&left,&right).diff_kind(), Some(DiffKind::Byte {
            byte_index: pos, bit_in_byte: bit, global_bit: pos * 8 + usize::from(bit)
        }));
        prop_assert_eq!(compare_bytes(&prefix,&left).diff_kind(), Some(DiffKind::LengthOnly {common_prefix_bytes: pos}));
        prop_assert_eq!(compare_bytes(&right,&right).diff_kind(), None);
        let mut digest: [u8;32] = Sha256::digest(&prefix).into();
        digest[digest_bit / 8] ^= 0x80 >> (digest_bit % 8);
        let actual = verify_sha256_bytes(&prefix, &encode_lower_hex(&digest).to_uppercase())?;
        prop_assert_eq!(actual.digest_difference(), Some(DigestDifference {
            first_diff_hex_char: digest_bit / 4, first_diff_digest_byte: digest_bit / 8,
            first_diff_bit_in_byte: u8::try_from(digest_bit % 8)?, first_diff_digest_bit: digest_bit
        }));
    }
}
