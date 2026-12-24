use super::{PAPER, Page, font};
use crate::{Failure, Result};
use broxy_ru_pii::domain::checksum::tax::compute_inn_10_check;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Invoice,
    Diagram,
    Stamp,
    Scribble,
    Photo,
    Matrix,
    Blur,
    Speck,
}
pub const CASES: [Family; 8] = [
    Family::Invoice,
    Family::Diagram,
    Family::Stamp,
    Family::Scribble,
    Family::Photo,
    Family::Matrix,
    Family::Blur,
    Family::Speck,
];

pub struct Sample {
    pub page: Page,
    pub text: String,
    pub x: usize,
    pub y: usize,
}

pub fn generate(family: Family, index: u8) -> Result<Sample> {
    // Synthetic prefix. No data source or external document reader.
    let prefix = [9, 9, index / 100, (index / 10) % 10, index % 10, 3, 4, 5, 6];
    let check = compute_inn_10_check(&prefix);
    let n = usize::from(index);
    let (x, y) = (5 + (n * 17) % 64, 42 + (n * 3) % 8);
    let mut page = PAPER;
    let mut text = String::with_capacity(10);
    for (position, d) in prefix.into_iter().chain([check]).enumerate() {
        text.push(char::from(b'0' + d));
        font::draw(
            &mut page,
            x + 12 * position,
            y,
            font::DIGITS.get(usize::from(d)).ok_or(Failure::Oracle)?,
            0,
        )?;
    }
    decorate(&mut page, family, n)?;
    Ok(Sample { page, text, x, y })
}
fn decorate(page: &mut Page, family: Family, index: usize) -> Result<()> {
    // The lower band holds the invoice field. Upper marks are independent of its checksum.
    let left = 4 + (index * 29) % 108;
    match family {
        Family::Invoice => {}
        Family::Speck => {
            *page
                .get_mut(17)
                .and_then(|row| row.get_mut(left))
                .ok_or(Failure::Oracle)? = 254
        }
        Family::Blur => blur(page)?,
        Family::Diagram => {
            for (i, height) in [8, 22, 15, 29].into_iter().enumerate() {
                let start = left + i * 10;
                for row in page.get_mut(34 - height..34).ok_or(Failure::Oracle)? {
                    row.get_mut(start..start + 7)
                        .ok_or(Failure::Oracle)?
                        .fill(60);
                }
            }
        }
        Family::Stamp => {
            for (y, row) in page.iter_mut().take(38).enumerate() {
                for x in 0_usize..37 {
                    let r2 = x.abs_diff(18).pow(2) + y.abs_diff(18).pow(2);
                    if (225..=289).contains(&r2) || (100..=121).contains(&r2) {
                        *row.get_mut(left + x).ok_or(Failure::Oracle)? = 40;
                    }
                }
            }
        }
        Family::Scribble => {
            for x in 0_usize..75 {
                let y = 5 + (x * 5 % 34_usize).abs_diff(17) + (75 - x) / 8;
                for row in page.get_mut(y..y + 4).ok_or(Failure::Oracle)? {
                    *row.get_mut(left + x).ok_or(Failure::Oracle)? = 33;
                }
            }
        }
        Family::Photo => photo(page, left, index)?,
        Family::Matrix => matrix(page, left, index)?,
    }
    Ok(())
}
fn blur(page: &mut Page) -> Result<()> {
    let source = *page;
    for (y, rows) in source.windows(3).enumerate() {
        for x in 1..super::W - 1 {
            let mut sum = 0_u16;
            for row in rows {
                sum += row
                    .get(x - 1..=x + 1)
                    .ok_or(Failure::Oracle)?
                    .iter()
                    .copied()
                    .map(u16::from)
                    .sum::<u16>();
            }
            *page
                .get_mut(y + 1)
                .and_then(|row| row.get_mut(x))
                .ok_or(Failure::Oracle)? = u8::try_from(sum / 9).map_err(|_| Failure::Oracle)?;
        }
    }
    Ok(())
}

fn photo(page: &mut Page, left: usize, index: usize) -> Result<()> {
    // Procedural landscape with a sun, skyline, gradient and grain.
    for (y, row) in page
        .get_mut(2..38)
        .ok_or(Failure::Oracle)?
        .iter_mut()
        .enumerate()
    {
        for x in 0_usize..60 {
            let noise = (x * 17 + y * 31 + index) % 13;
            let shade = if x.abs_diff(45).pow(2) + y.abs_diff(9).pow(2) < 30 {
                242
            } else if y > 13 + x.abs_diff(22) / 2 {
                48 + y
            } else {
                125 + y * 3
            };
            *row.get_mut(left + x).ok_or(Failure::Oracle)? =
                u8::try_from(shade + noise).map_err(|_| Failure::Oracle)?;
        }
    }
    Ok(())
}
fn matrix(page: &mut Page, left: usize, index: usize) -> Result<()> {
    for y in 0_usize..17 {
        for x in 0_usize..17 {
            let corner = (!(5..12).contains(&x) && y < 5) || (x < 5 && y >= 12);
            let dark = if corner {
                let d = (x % 12_usize).abs_diff(2).max((y % 12_usize).abs_diff(2));
                d != 1
            } else {
                (x * 17 + y * 29 + x * y + index) % 7 < 3
            };
            if dark {
                let start = left + 2 * x;
                for line in page.get_mut(2 + y * 2..4 + y * 2).ok_or(Failure::Oracle)? {
                    line.get_mut(start..start + 2)
                        .ok_or(Failure::Oracle)?
                        .fill(0);
                }
            }
        }
    }
    Ok(())
}
