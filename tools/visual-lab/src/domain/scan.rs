use super::{H, Page, W, font::DIGITS};
use crate::{Failure, Result};
use broxy_ru_pii::is_valid_inn_10;

pub const WIDTH: usize = 118;
pub const HEIGHT: usize = 14;

#[derive(PartialEq, Eq)]
pub struct Bounds {
    x: usize,
    y: usize,
}

impl Bounds {
    pub fn new(x: usize, y: usize) -> Result<Self> {
        if x > W - WIDTH || !(40..=H - HEIGHT).contains(&y) {
            return Err(Failure::Ocr);
        }
        Ok(Self { x, y })
    }
    pub fn origin(&self) -> (usize, usize) {
        (self.x, self.y)
    }
    pub fn wipe(&self, page: &mut Page, color: u8) -> Result<()> {
        for row in page.get_mut(self.y..self.y + HEIGHT).ok_or(Failure::Ocr)? {
            row.get_mut(self.x..self.x + WIDTH)
                .ok_or(Failure::Ocr)?
                .fill(color);
        }
        Ok(())
    }
}

pub struct Reading {
    pub bounds: Bounds,
    pub text: String,
}
fn locate(page: &Page) -> Result<Bounds> {
    // Only the line band is known. Recover all four edges from the pixels.
    let (mut left, mut top, mut right, mut bottom) = (W, H, 0, 0);
    for (y, row) in page.iter().enumerate().skip(40) {
        for (x, value) in row.iter().enumerate() {
            if *value != 255 {
                left = left.min(x);
                top = top.min(y);
                right = right.max(x + 1);
                bottom = bottom.max(y + 1);
            }
        }
    }
    if right != left + WIDTH || bottom != top + HEIGHT {
        return Err(Failure::Ocr);
    }
    Bounds::new(left, top)
}
fn digit(page: &Page, x: usize, y: usize) -> Result<char> {
    let mut bits = [0_u8; 7];
    for (i, row) in bits.iter_mut().enumerate() {
        let top = y + 2 * i;
        for col in 0..5 {
            let left = x + col * 2;
            let line = page.get(top).ok_or(Failure::Ocr)?;
            let cell = *line.get(left).ok_or(Failure::Ocr)?;
            if !matches!(cell, 0 | 255)
                || line.get(left + 1) != Some(&cell)
                || page.get(top + 1).and_then(|next| next.get(left..left + 2))
                    != Some([cell; 2].as_slice())
            {
                return Err(Failure::Ocr);
            }
            *row = (*row << 1) | u8::from(cell == 0);
        }
    }
    let mut found = DIGITS
        .iter()
        .enumerate()
        .filter(|(_, template)| **template == bits);
    let (number, _) = found.next().ok_or(Failure::Ocr)?;
    if found.next().is_some() {
        return Err(Failure::Ocr);
    }
    let n = u8::try_from(number).map_err(|_| Failure::Ocr)?;
    Ok(char::from(b'0' + n))
}
pub fn read(page: &Page) -> Result<Reading> {
    let bounds = locate(page)?;
    let (x, y) = bounds.origin();
    let mut text = String::with_capacity(10);
    for i in 0..10 {
        let start = x + i * 12;
        if i > 0
            && page
                .get(y..y + HEIGHT)
                .ok_or(Failure::Ocr)?
                .iter()
                .any(|row| row.get(start - 2..start) != Some([255; 2].as_slice()))
        {
            return Err(Failure::Ocr);
        }
        text.push(digit(page, start, y)?);
    }
    if !is_valid_inn_10(&text) {
        return Err(Failure::Ocr);
    }
    Ok(Reading { bounds, text })
}
pub fn pixels(page: &Page) -> usize {
    page.as_flattened().iter().filter(|v| **v != 255).count()
}
pub fn tiles(page: &Page) -> usize {
    let mut flagged = 0;
    for rows in page.as_chunks::<8>().0 {
        let mut ink = [0_usize; W / 8];
        for row in rows {
            for (count, pixels) in ink.iter_mut().zip(row.as_chunks::<8>().0) {
                *count += pixels.iter().filter(|v| **v < 224).count();
            }
        }
        flagged += ink.iter().filter(|n| **n >= 4).count();
    }
    flagged
}
