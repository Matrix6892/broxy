//! 2D (horizontal + vertical) 1:1:3:1:1 QR finder-square detector for fail-closed corrupt-QR guard.

use super::DecodedBarcode;
use crate::domain::image_buf::{Rect, RgbImageBuf};

/// Scans pixels outside decoded barcode / excluded boxes for 2D 1:1:3:1:1 QR finder squares.
/// If a finder square exists where decoding failed, fails closed.
#[must_use]
pub fn detect_unreadable_qr_patterns(
    img: &RgbImageBuf,
    decoded: &[DecodedBarcode],
    excluded: &[Rect],
) -> Vec<Rect> {
    let luma = img.to_luma();
    let Ok(w) = usize::try_from(img.width) else {
        return Vec::new();
    };
    let Ok(h) = usize::try_from(img.height) else {
        return Vec::new();
    };
    let mut hits: Vec<(u32, u32)> = Vec::new();
    for y in (0..h).step_by(3) {
        let Some(row) = luma.get(y * w..(y + 1) * w) else {
            continue;
        };
        scan_row_finder_runs(row, &luma, w, h, y, &mut hits);
    }
    let mut clusters: Vec<Rect> = Vec::new();
    for (hx, hy) in hits {
        if decoded.iter().any(|b| point_in_rect(hx, hy, b.bbox))
            || excluded.iter().any(|r| point_in_rect(hx, hy, *r))
        {
            continue;
        }
        let Ok(candidate) = Rect::new(hx.saturating_sub(28), hy.saturating_sub(28), 56, 56) else {
            continue;
        };
        if let Some(existing) = clusters.iter_mut().find(|r| r.iou(candidate) > 0.05) {
            *existing = existing.union(candidate);
        } else {
            clusters.push(candidate);
        }
    }
    clusters
        .into_iter()
        .filter(|r| has_square_high_freq_density(&luma, w, h, *r))
        .collect()
}

fn scan_row_finder_runs(
    row: &[u8],
    luma: &[u8],
    w: usize,
    h: usize,
    y: usize,
    out: &mut Vec<(u32, u32)>,
) {
    let mut runs: [(bool, usize, usize); 5] = [(false, 0, 0); 5];
    let mut count = 0_usize;
    let mut x = 0_usize;
    while x < row.len() {
        let dark = row.get(x).copied().unwrap_or(255) < 128;
        let start = x;
        while x < row.len() && (row.get(x).copied().unwrap_or(255) < 128) == dark {
            x += 1;
        }
        let len = x - start;
        if count < 5 {
            if let Some(slot) = runs.get_mut(count) {
                *slot = (dark, start, len);
            }
            count += 1;
        } else {
            runs.rotate_left(1);
            runs[4] = (dark, start, len);
        }
        if count == 5 && is_finder_ratio(&runs) {
            let cx = runs[2].1 + runs[2].2 / 2;
            let unit = (runs[0].2 + runs[1].2 + runs[2].2 + runs[3].2 + runs[4].2) / 7;
            if vertical_finder_matches(luma, w, h, cx, y, unit)
                && let (Ok(cx32), Ok(cy32)) = (u32::try_from(cx), u32::try_from(y))
            {
                out.push((cx32, cy32));
            }
        }
    }
}

fn vertical_finder_matches(
    luma: &[u8],
    w: usize,
    h: usize,
    cx: usize,
    cy: usize,
    unit: usize,
) -> bool {
    let dark_at = |yy: usize| luma.get(yy * w + cx).copied().unwrap_or(255) < 128;
    if !dark_at(cy) {
        return false;
    }
    let mut top = cy;
    while top > 0 && dark_at(top - 1) && cy - top < unit * 4 {
        top -= 1;
    }
    let mut bot = cy;
    while bot + 1 < h && dark_at(bot + 1) && bot - cy < unit * 4 {
        bot += 1;
    }
    let center_run = bot - top + 1;
    let mut up_white = 0_usize;
    let mut y = top;
    while y > 0 && !dark_at(y - 1) && up_white < unit * 3 {
        y -= 1;
        up_white += 1;
    }
    let mut up_dark = 0_usize;
    while y > 0 && dark_at(y - 1) && up_dark < unit * 3 {
        y -= 1;
        up_dark += 1;
    }
    let mut dn_white = 0_usize;
    let mut y2 = bot + 1;
    while y2 < h && !dark_at(y2) && dn_white < unit * 3 {
        y2 += 1;
        dn_white += 1;
    }
    let mut dn_dark = 0_usize;
    while y2 < h && dark_at(y2) && dn_dark < unit * 3 {
        y2 += 1;
        dn_dark += 1;
    }
    let v_runs = [
        (true, 0, up_dark),
        (false, 0, up_white),
        (true, 0, center_run),
        (false, 0, dn_white),
        (true, 0, dn_dark),
    ];
    is_finder_ratio(&v_runs)
}

fn is_finder_ratio(runs: &[(bool, usize, usize); 5]) -> bool {
    if !(runs[0].0 && !runs[1].0 && runs[2].0 && !runs[3].0 && runs[4].0) {
        return false;
    }
    let total = runs[0].2 + runs[1].2 + runs[2].2 + runs[3].2 + runs[4].2;
    if !(14..=280).contains(&total) {
        return false;
    }
    let unit = total / 7;
    if unit < 2 {
        return false;
    }
    let ok1 = |v: usize| v.abs_diff(unit) <= (unit / 2).max(1);
    let ok3 = |v: usize| v.abs_diff(unit * 3) <= (unit * 3 / 4).max(2);
    ok1(runs[0].2) && ok1(runs[1].2) && ok3(runs[2].2) && ok1(runs[3].2) && ok1(runs[4].2)
}

fn point_in_rect(x: u32, y: u32, r: Rect) -> bool {
    let pad = 24_u32;
    x >= r.x.saturating_sub(pad)
        && x <= r.right().saturating_add(pad)
        && y >= r.y.saturating_sub(pad)
        && y <= r.bottom().saturating_add(pad)
}

fn has_square_high_freq_density(luma: &[u8], w: usize, h: usize, rect: Rect) -> bool {
    let Ok(x0) = usize::try_from(rect.x) else {
        return false;
    };
    let Ok(y0) = usize::try_from(rect.y) else {
        return false;
    };
    let x1 = usize::try_from(rect.right()).unwrap_or(w).min(w);
    let y1 = usize::try_from(rect.bottom()).unwrap_or(h).min(h);
    let mut transitions = 0_usize;
    let mut dark = 0_usize;
    let mut total = 0_usize;
    for y in y0..y1 {
        let mut prev_dark = false;
        for x in x0..x1 {
            let is_dark = luma.get(y * w + x).copied().unwrap_or(255) < 128;
            if x > x0 && is_dark != prev_dark {
                transitions += 1;
            }
            if is_dark {
                dark += 1;
            }
            total += 1;
            prev_dark = is_dark;
        }
    }
    total >= 400 && dark * 10 >= total * 2 && dark * 10 <= total * 8 && transitions * 20 >= total
}
