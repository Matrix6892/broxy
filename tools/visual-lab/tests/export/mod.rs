use super::write_pgm;
use crate::{Result, domain::PAPER};

#[test]
fn binary_pgm_preserves_arbitrary_bytes_in_row_order() -> Result<()> {
    let mut page = PAPER;
    page[0][0] = 0;
    page[1][0] = 10;
    page[63][191] = 128;
    let mut bytes = Vec::new();
    write_pgm(&mut bytes, &page)?;
    let header = b"P5\n192 64\n255\n";
    assert!(bytes.starts_with(header));
    let body = bytes.strip_prefix(header).ok_or(crate::Failure::Export)?;
    assert_eq!(body.len(), 192 * 64);
    assert_eq!(
        [0, 1, 192, 12287].map(|i| body.get(i).copied()),
        [0, 255, 10, 128].map(Some)
    );
    Ok(())
}
