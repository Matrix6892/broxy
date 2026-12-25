use super::Page;

pub const DIGITS: [[u8; 7]; 10] = [
    [14, 17, 19, 21, 25, 17, 14],
    [4, 12, 4, 4, 4, 4, 31],
    [14, 17, 1, 2, 4, 8, 31],
    [30, 1, 1, 14, 1, 1, 30],
    [2, 6, 10, 18, 31, 2, 2],
    [31, 16, 16, 30, 1, 1, 30],
    [14, 16, 16, 30, 17, 17, 14],
    [31, 1, 2, 4, 8, 8, 8],
    [14, 17, 17, 14, 17, 17, 14],
    [14, 17, 17, 15, 1, 1, 14],
];

pub fn draw(page: &mut Page, x: usize, y: usize, glyph: &[u8; 7], ink: u8) -> crate::Result<()> {
    for (row, bits) in glyph.iter().enumerate() {
        for col in 0..5 {
            if *bits & (16_u8 >> col) != 0 {
                let left = x + col * 2;
                let top = y + row * 2;
                for line in page.get_mut(top..top + 2).ok_or(crate::Failure::Oracle)? {
                    line.get_mut(left..left + 2)
                        .ok_or(crate::Failure::Oracle)?
                        .fill(ink);
                }
            }
        }
    }
    Ok(())
}
