use super::{
    LABEL, Page, font,
    scan::{Bounds, HEIGHT, Reading, WIDTH, read},
};
use crate::{Failure, Result};
use broxy_vault::Zeroizing;

pub fn encode(page: &Page, reading: &Reading) -> Result<Zeroizing<Vec<u8>>> {
    let (x, y) = reading.bounds.origin();
    let mut record = Zeroizing::new(Vec::with_capacity(14 + WIDTH * HEIGHT));
    for field in [x, y, WIDTH, HEIGHT] {
        record.push(u8::try_from(field).map_err(|_| Failure::Restore)?);
    }
    record.extend_from_slice(reading.text.as_bytes());
    for row in page.get(y..y + HEIGHT).ok_or(Failure::Restore)? {
        record.extend_from_slice(row.get(x..x + WIDTH).ok_or(Failure::Restore)?);
    }
    Ok(record)
}
pub fn cover(page: &mut Page, bounds: &Bounds) -> Result<()> {
    let (x, y) = bounds.origin();
    bounds.wipe(page, 0)?;
    let left = x + (WIDTH - 38) / 2;
    font::draw(page, left, y, &[14, 17, 23, 21, 23, 16, 14], 255)?;
    font::draw(page, left + 14, y, &[14, 17, 17, 17, 17, 17, 14], 255)?;
    font::draw(page, left + 28, y, &font::DIGITS[1], 255)
}
pub fn restore(page: &mut Page, bytes: &[u8], reply: &str) -> Result<Zeroizing<String>> {
    // Only the exact synthetic response grammar can redeem this local record.
    if reply.strip_prefix("OK ") != Some(LABEL) {
        return Err(Failure::Reply);
    }
    let [left, top, width, height, data @ ..] = bytes else {
        return Err(Failure::Restore);
    };
    if bytes.len() != 14 + WIDTH * HEIGHT
        || usize::from(*width) != WIDTH
        || usize::from(*height) != HEIGHT
    {
        return Err(Failure::Restore);
    }
    let (number, pixels) = data.split_at_checked(10).ok_or(Failure::Restore)?;
    let (x, y) = (usize::from(*left), usize::from(*top));
    let bounds = Bounds::new(x, y)?;
    let mut candidate = super::PAPER;
    cover(&mut candidate, &bounds)?;
    if *page != candidate {
        return Err(Failure::Restore);
    }
    for (row, patch) in candidate
        .get_mut(y..y + HEIGHT)
        .ok_or(Failure::Restore)?
        .iter_mut()
        .zip(pixels.as_chunks::<WIDTH>().0)
    {
        row.get_mut(x..x + WIDTH)
            .ok_or(Failure::Restore)?
            .copy_from_slice(patch);
    }
    let verified = read(&candidate)?;
    let text = std::str::from_utf8(number).map_err(|_| Failure::Restore)?;
    if verified.text != text || verified.bounds != bounds {
        return Err(Failure::Restore);
    }
    *page = candidate;
    Ok(Zeroizing::new(reply.replacen(LABEL, text, 1)))
}
