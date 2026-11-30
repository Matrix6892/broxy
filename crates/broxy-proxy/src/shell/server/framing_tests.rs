use super::{BodyPlan, framing::collect};
use crate::ProxyError;
use proptest::prelude::*;
use std::io::{self, Read};

struct Partitioned {
    wire: io::Cursor<Vec<u8>>,
    sizes: std::iter::Cycle<std::vec::IntoIter<usize>>,
}

impl Read for Partitioned {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let count = dst.len().min(self.sizes.next().unwrap_or(1));
        self.wire.read(&mut dst[..count])
    }
}

proptest! {
    #[test]
    fn framed_bytes_follow_wire_contract(
        body in prop::collection::vec(any::<u8>(), 0..128),
        tail in prop::collection::vec(any::<u8>(), 1..15),
        ahead in 0usize..150, sizes in prop::collection::vec(1usize..24, 1..8),
    ) {
        let len = body.len();
        for limit in [len, len.saturating_sub(1), len + 1] {
            for plan in [BodyPlan::Empty, BodyPlan::Fixed(u64::try_from(len)?), BodyPlan::Chunked, BodyPlan::UntilEof] {
                let mut wire = Vec::new();
                match plan {
                    BodyPlan::Empty => (),
                    BodyPlan::Fixed(_) | BodyPlan::UntilEof => wire.extend(&body),
                    BodyPlan::Chunked => {
                        for part in body.chunks(7) {
                            wire.extend(format!("{:x}\r\n", part.len()).bytes());
                            wire.extend(part);
                            wire.extend(b"\r\n");
                        }
                        wire.extend(b"0\r\n\r\n");
                    }
                }
                for truncate in [false, true] {
                    let mut input = wire.clone();
                    if truncate {
                        input.pop();
                    } else if plan != BodyPlan::UntilEof {
                        input.extend(&tail);
                    }
                    let expected = match plan {
                        BodyPlan::Empty => Ok(Vec::new()),
                        BodyPlan::UntilEof if input.len() <= limit => Ok(input.clone()),
                        BodyPlan::Fixed(_) | BodyPlan::Chunked if len > limit => Err(ProxyError::BodyTooLarge {limit}),
                        BodyPlan::Fixed(_) if truncate && len > 0 => Err(ProxyError::InvalidHttp("truncated fixed-length HTTP body".into())),
                        BodyPlan::Chunked if truncate => Err(ProxyError::InvalidHttp("truncated chunked HTTP body: missing terminal 0-length chunk".into())),
                        BodyPlan::UntilEof => Err(ProxyError::BodyTooLarge {limit}),
                        BodyPlan::Fixed(_) | BodyPlan::Chunked => Ok(body.clone()),
                    };
                    let split = ahead.min(input.len());
                    let mut reader = Partitioned {wire: io::Cursor::new(input[split..].to_vec()), sizes: sizes.clone().into_iter().cycle()};
                    prop_assert_eq!(collect(plan, input[..split].to_vec(), &mut reader, limit), expected);
                }
            }
        }
    }
}
