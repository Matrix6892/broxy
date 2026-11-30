//! Maximal ASCII byte runs long enough to contain a candidate.
use std::ops::Range;

/// Every qualifying run starting at or after the cursor must cover the probe byte or
/// start beyond it. A delimiter at the probe therefore skips an entire short-field window.
pub(super) fn candidates(
    bytes: &[u8],
    minimum: usize,
    accepts: impl Fn(u8) -> bool,
) -> impl Iterator<Item = Range<usize>> {
    let minimum = minimum.max(1);
    let mut at = 0usize;
    std::iter::from_fn(move || {
        loop {
            let probe = at.checked_add(minimum - 1)?;
            let &byte = bytes.get(probe)?;
            if !accepts(byte) {
                at = probe + 1;
                continue;
            }
            let before = bytes.get(at..probe)?;
            let start = before
                .iter()
                .rposition(|&b| !accepts(b))
                .map_or(at, |i| at + i + 1);
            let after = bytes.get(probe + 1..)?;
            let end = after
                .iter()
                .position(|&b| !accepts(b))
                .map_or(bytes.len(), |i| probe + 1 + i);
            at = end.saturating_add(1);
            if end - start >= minimum {
                return Some(start..end);
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn probes_match_a_bytewise_oracle(groups in proptest::collection::vec(0usize..100,0..50),
            min in 0usize..129) {
            let mut bytes = Vec::new();
            let mut expected = Vec::new();
            for len in groups {
                let start = bytes.len();
                bytes.extend(std::iter::repeat_n(b'x',len));
                if len >= min.max(1) { expected.push(start..bytes.len()); }
                bytes.push(b' ');
            }
            bytes.pop();
            let result:Vec<_> = candidates(&bytes,min,|b|b==b'x').collect();
            prop_assert_eq!(result,expected);
        }
    }
}
