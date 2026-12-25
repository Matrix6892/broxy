use crate::{
    Failure, Result,
    domain::{
        PAPER,
        fixtures::{CASES, Family, generate},
        patch, scan,
    },
};

#[test]
fn varied_locations_and_exact_answers() -> Result<()> {
    for i in 0..32 {
        let sample = generate(Family::Invoice, i)?;
        let reading = scan::read(&sample.page)?;
        assert_eq!(reading.bounds.origin(), (sample.x, sample.y));
        assert!(reading.text == sample.text);
    }
    Ok(())
}

#[test]
fn noise_is_never_forgiven() -> Result<()> {
    let mut page = generate(Family::Invoice, 0)?.page;
    assert!(scan::read(&PAPER).is_err());
    assert!(scan::read(&generate(Family::Blur, 0)?.page).is_err());
    let (x, y) = scan::read(&page)?.bounds.origin();
    *page
        .get_mut(y + 1)
        .and_then(|row| row.get_mut(x + 3))
        .ok_or(Failure::Oracle)? = 254;
    assert!(scan::read(&page).is_err());
    assert!(scan::Bounds::new(usize::MAX, 50).is_err());
    Ok(())
}

#[test]
fn residuals_and_tile_blind_spot() -> Result<()> {
    for family in CASES {
        let mut page = generate(family, 1)?.page;
        if let Ok(reading) = scan::read(&page) {
            reading.bounds.wipe(&mut page, 255)?;
        }
        assert_eq!(scan::pixels(&page) > 0, family != Family::Invoice);
        assert_eq!(
            scan::tiles(&page) > 0,
            !matches!(family, Family::Invoice | Family::Speck)
        );
    }
    Ok(())
}

#[test]
fn patch_is_complete_and_rejects_bad_records() -> Result<()> {
    let sample = generate(Family::Invoice, 2)?;
    let reading = scan::read(&sample.page)?;
    let bytes = patch::encode(&sample.page, &reading)?;
    let mut masked = sample.page;
    patch::cover(&mut masked, &reading.bounds)?;
    let mut control = PAPER;
    patch::cover(&mut control, &reading.bounds)?;
    assert!(masked == control && masked != sample.page);
    assert!(scan::read(&masked).is_err());
    for len in [0, 3, 14, bytes.len() - 1] {
        assert!(
            patch::restore(
                &mut masked,
                bytes.get(..len).ok_or(Failure::Oracle)?,
                "OK @O1"
            )
            .is_err()
        );
    }
    for offset in [0, 1, 2, 3, 4, 14] {
        let mut corrupt = bytes.to_vec();
        *corrupt.get_mut(offset).ok_or(Failure::Oracle)? ^= 1;
        assert!(patch::restore(&mut masked, &corrupt, "OK @O1").is_err());
        assert!(masked == control);
    }
    let reply = patch::restore(&mut masked, &bytes, "OK @O1")?;
    assert!(*reply == format!("OK {}", sample.text));
    assert!(masked == sample.page);
    Ok(())
}

// Independent bitmap, constructed without the renderer, digit table or generator.
// The rightmost glyph is the check digit. A complete but wrong digit must fail.
#[test]
fn hand_drawn_reference_and_wrong_checksum() -> Result<()> {
    let rows = [
        "..#.. .###. ####. ...#. ##### .###. ##### .###. .###. ...#.",
        ".##.. #...# ....# ..##. #.... #.... ....# #...# #...# ..##.",
        "..#.. ....# ....# .#.#. #.... #.... ...#. #...# #...# .#.#.",
        "..#.. ...#. .###. #..#. ####. ####. ..#.. .###. .#### #..#.",
        "..#.. ..#.. ....# ##### ....# #...# .#... #...# ....# #####",
        "..#.. .#... ....# ...#. ....# #...# .#... #...# ....# ...#.",
        "##### ##### ####. ...#. ####. .###. .#... .###. .###. ...#.",
    ];
    let mut page = PAPER;
    for (i, row) in rows.iter().enumerate() {
        for (j, byte) in row.bytes().enumerate() {
            if byte == b'#' {
                for line in page
                    .get_mut(50 + i * 2..52 + i * 2)
                    .ok_or(Failure::Oracle)?
                {
                    line.get_mut(74 + j * 2..76 + j * 2)
                        .ok_or(Failure::Oracle)?
                        .fill(0);
                }
            }
        }
    }
    let reading = scan::read(&page)?;
    assert_eq!(reading.bounds.origin(), (74, 50));
    assert!(
        reading
            .text
            .bytes()
            .map(|b| b - b'0')
            .eq([1, 2, 3, 4, 5, 6, 7, 8, 9, 4])
    );
    for line in page.get_mut(50..).ok_or(Failure::Oracle)? {
        line.copy_within(74..84, 182);
    }
    assert!(scan::read(&page).is_err());
    Ok(())
}

#[test]
fn exact_mask_including_white_label_and_black_gaps() -> Result<()> {
    let sample = generate(Family::Invoice, 0)?;
    let reading = scan::read(&sample.page)?;
    let mut page = sample.page;
    patch::cover(&mut page, &reading.bounds)?;
    let glyphs = [
        ".###.  .###.  ..#..",
        "#...#  #...#  .##..",
        "#.###  #...#  ..#..",
        "#.#.#  #...#  ..#..",
        "#.###  #...#  ..#..",
        "#....  #...#  ..#..",
        ".###.  .###.  #####",
    ];
    for (dy, row) in page
        .get(sample.y..sample.y + 14)
        .ok_or(Failure::Oracle)?
        .iter()
        .enumerate()
    {
        for (dx, pixel) in row
            .get(sample.x..sample.x + 118)
            .ok_or(Failure::Oracle)?
            .iter()
            .enumerate()
        {
            let white = (40..78).contains(&dx)
                && glyphs
                    .get(dy / 2)
                    .and_then(|g| g.as_bytes().get((dx - 40) / 2))
                    == Some(&b'#');
            assert_eq!(*pixel, if white { 255 } else { 0 });
        }
    }
    Ok(())
}
