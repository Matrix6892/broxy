//! Byte-exact equality and 1-bit-sensitive SHA-256 verification (INV-4).

use broxy_vault::domain::salt::encode_lower_hex;
use sha2::{Digest, Sha256};

use super::error::OpsError;

/// Exact byte-level equality verdict with first differing byte and bit index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EqVerdict {
    Equal {
        len: usize,
    },
    Different {
        len_a: usize,
        len_b: usize,
        first_diff_byte: usize,
        first_diff_bit: u32,
        byte_a: Option<u8>,
        byte_b: Option<u8>,
    },
}

impl EqVerdict {
    /// Returns true if both byte slices were identical.
    #[must_use]
    pub const fn is_equal(&self) -> bool {
        matches!(self, Self::Equal { .. })
    }
}

/// SHA-256 verification verdict catching any 1-bit flip in 1 call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashVerdict {
    Match {
        sha256: String,
    },
    Mismatch {
        expected: String,
        actual: String,
        first_diff_hex_char: usize,
        first_diff_bit: usize,
    },
}

impl HashVerdict {
    /// Returns true if computed SHA-256 matched expected digest exactly.
    #[must_use]
    pub const fn is_match(&self) -> bool {
        matches!(self, Self::Match { .. })
    }
}

/// Compares `a` and `b` byte-for-byte, identifying the exact first differing byte and bit.
#[must_use]
pub fn compare_bytes(a: &[u8], b: &[u8]) -> EqVerdict {
    let min_len = a.len().min(b.len());
    for (idx, (&ba, &bb)) in a.iter().zip(b).enumerate() {
        if ba != bb {
            let xor = ba ^ bb;
            let bit_in_byte = xor.leading_zeros();
            return EqVerdict::Different {
                len_a: a.len(),
                len_b: b.len(),
                first_diff_byte: idx,
                first_diff_bit: bit_in_byte,
                byte_a: Some(ba),
                byte_b: Some(bb),
            };
        }
    }
    if a.len() == b.len() {
        EqVerdict::Equal { len: a.len() }
    } else {
        EqVerdict::Different {
            len_a: a.len(),
            len_b: b.len(),
            first_diff_byte: min_len,
            first_diff_bit: 0,
            byte_a: a.get(min_len).copied(),
            byte_b: b.get(min_len).copied(),
        }
    }
}

/// Computes lowercase hex SHA-256 of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    encode_lower_hex(&digest)
}

/// Verifies `data` against a 64-character hex `expected_hex` SHA-256 digest.
pub fn verify_sha256_bytes(data: &[u8], expected_hex: &str) -> Result<HashVerdict, OpsError> {
    let expected = decode_sha256_hex(expected_hex)?;
    Ok(verify_sha256_digest(Sha256::digest(data).into(), expected))
}

pub(crate) fn verify_sha256_digest(actual_raw: [u8; 32], expected_bytes: [u8; 32]) -> HashVerdict {
    let actual_hex = encode_lower_hex(&actual_raw);

    if actual_raw == expected_bytes {
        return HashVerdict::Match { sha256: actual_hex };
    }

    let first_diff_bit = first_differing_bit(&expected_bytes, &actual_raw);
    let first_diff_hex_char = first_diff_bit / 4;
    HashVerdict::Mismatch {
        expected: encode_lower_hex(&expected_bytes),
        actual: actual_hex,
        first_diff_hex_char,
        first_diff_bit,
    }
}

pub(crate) fn decode_sha256_hex(raw: &str) -> Result<[u8; 32], OpsError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(OpsError::InvalidSha256(trimmed.to_string()));
    }
    let (pairs, _) = trimmed.as_bytes().as_chunks::<2>();
    let mut out = [0u8; 32];
    for (slot, &[hi, lo]) in out.iter_mut().zip(pairs) {
        let hi = hex_nibble(hi).ok_or_else(|| OpsError::InvalidSha256(trimmed.to_string()))?;
        let lo = hex_nibble(lo).ok_or_else(|| OpsError::InvalidSha256(trimmed.to_string()))?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn first_differing_bit(a: &[u8; 32], b: &[u8; 32]) -> usize {
    for (idx, (left, right)) in a.iter().zip(b).enumerate() {
        let xor = left ^ right;
        if xor != 0 {
            let lead = usize::try_from(xor.leading_zeros()).unwrap_or(0);
            return idx * 8 + lead;
        }
    }
    256
}

/// Bit positions are zero-based and counted most-significant bit first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffKind {
    Byte {
        byte_index: usize,
        bit_in_byte: u8,
        global_bit: usize,
    },
    /// The byte offset fits the platform, but its bit offset exceeds usize::MAX.
    WideByte {
        byte_index: usize,
        bit_in_byte: u8,
        global_bit: u128,
    },
    LengthOnly {
        common_prefix_bytes: usize,
    },
}

impl EqVerdict {
    pub fn diff_kind(&self) -> Option<DiffKind> {
        self.diff_kind_at(0)
    }

    /// Translate a comparison of one chunk to the coordinates of the whole input.
    pub(crate) fn diff_kind_at(&self, offset: usize) -> Option<DiffKind> {
        let Self::Different {
            first_diff_byte,
            first_diff_bit,
            byte_a,
            byte_b,
            ..
        } = self
        else {
            return None;
        };
        let byte_index = offset.checked_add(*first_diff_byte)?;
        if byte_a.is_none() || byte_b.is_none() {
            return Some(DiffKind::LengthOnly {
                common_prefix_bytes: byte_index,
            });
        }
        if *first_diff_bit >= 8 {
            return None;
        }
        let bit_in_byte = u8::try_from(*first_diff_bit).ok()?;
        let global_bit = u128::try_from(byte_index).ok()? * 8 + u128::from(bit_in_byte);
        Some(match usize::try_from(global_bit) {
            Ok(global_bit) => DiffKind::Byte {
                byte_index,
                bit_in_byte,
                global_bit,
            },
            Err(_) => DiffKind::WideByte {
                byte_index,
                bit_in_byte,
                global_bit,
            },
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DigestDifference {
    pub first_diff_hex_char: usize,
    pub first_diff_digest_byte: usize,
    pub first_diff_bit_in_byte: u8,
    pub first_diff_digest_bit: usize,
}

impl HashVerdict {
    pub fn digest_difference(&self) -> Option<DigestDifference> {
        let Self::Mismatch {
            first_diff_hex_char,
            first_diff_bit,
            ..
        } = self
        else {
            return None;
        };
        if *first_diff_bit >= 256 || *first_diff_hex_char != first_diff_bit / 4 {
            return None;
        }
        Some(DigestDifference {
            first_diff_hex_char: *first_diff_hex_char,
            first_diff_digest_byte: first_diff_bit / 8,
            first_diff_bit_in_byte: u8::try_from(first_diff_bit % 8).ok()?,
            first_diff_digest_bit: *first_diff_bit,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_coordinates_cross_the_global_bit_limit() {
        let base = usize::MAX / 8;
        let index = base + 1;
        assert_eq!(
            compare_bytes(b"ab", b"ac").diff_kind_at(base),
            Some(DiffKind::WideByte {
                byte_index: index,
                bit_in_byte: 7,
                global_bit: u128::try_from(index).expect("usize fits") * 8 + 7,
            })
        );
    }
}
