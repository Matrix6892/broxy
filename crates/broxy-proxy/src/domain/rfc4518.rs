//! Scoped ASCII-target RFC 4518 §§2.2–2.6.1 string preparation (Unicode 15.1.0).
//! Exact for matching any UTF-8 DN against Broxy's pure-ASCII leaf CNs (`[a-z0-9 .-]+`):
//! covers all 1,390 Unicode 15.1.0 NFKC+casefold-to-ASCII scalars, RFC 4518 §2.2 mapped-to-nothing
//! (`Cc`/`Cf`/formatters including `U+180E`) and mapped-to-space (`Z*`/ASCII whitespace/`U+0085`),
//! plus all 962,189 §2.4 prohibited scalars (complete Unicode 15.1.0 `Cn` unassigned, `Co` private-use,
//! non-characters, `U+0340..=U+0341`, and `U+FFFD`).
//! Non-ASCII-to-non-ASCII canonical composition (e.g. `é` vs `e`+`U+0301`) is out of scope
//! because Broxy never issues non-ASCII leaf CNs and NFKC cannot synthesize ASCII scalars.

/// Contiguous linear runs `(start_cp, end_cp, ascii_base)` where `cp -> ascii_base + (cp - start_cp)`.
const LINEAR_RUNS: &[(u32, u32, u8)] = &[
    (0x1d33, 0x1d3a, b'g'), (0x2074, 0x2079, b'4'), (0x2080, 0x2089, b'0'), (0x2096, 0x2099, b'k'),
    (0x2119, 0x211b, b'p'), (0x2460, 0x2468, b'1'), (0x24b6, 0x24cf, b'a'), (0x24d0, 0x24e9, b'a'),
    (0x1d400, 0x1d419, b'a'), (0x1d41a, 0x1d433, b'a'), (0x1d434, 0x1d44d, b'a'), (0x1d44e, 0x1d454, b'a'),
    (0x1d456, 0x1d467, b'i'), (0x1d468, 0x1d481, b'a'), (0x1d482, 0x1d49b, b'a'), (0x1d4a9, 0x1d4ac, b'n'),
    (0x1d4ae, 0x1d4b5, b's'), (0x1d4b6, 0x1d4b9, b'a'), (0x1d4bd, 0x1d4c3, b'h'), (0x1d4c5, 0x1d4cf, b'p'),
    (0x1d4d0, 0x1d4e9, b'a'), (0x1d4ea, 0x1d503, b'a'), (0x1d507, 0x1d50a, b'd'), (0x1d50d, 0x1d514, b'j'),
    (0x1d516, 0x1d51c, b's'), (0x1d51e, 0x1d537, b'a'), (0x1d53b, 0x1d53e, b'd'), (0x1d540, 0x1d544, b'i'),
    (0x1d54a, 0x1d550, b's'), (0x1d552, 0x1d56b, b'a'), (0x1d56c, 0x1d585, b'a'), (0x1d586, 0x1d59f, b'a'),
    (0x1d5a0, 0x1d5b9, b'a'), (0x1d5ba, 0x1d5d3, b'a'), (0x1d5d4, 0x1d5ed, b'a'), (0x1d5ee, 0x1d607, b'a'),
    (0x1d608, 0x1d621, b'a'), (0x1d622, 0x1d63b, b'a'), (0x1d63c, 0x1d655, b'a'), (0x1d656, 0x1d66f, b'a'),
    (0x1d670, 0x1d689, b'a'), (0x1d68a, 0x1d6a3, b'a'), (0x1d7ce, 0x1d7d7, b'0'), (0x1d7d8, 0x1d7e1, b'0'),
    (0x1d7e2, 0x1d7eb, b'0'), (0x1d7ec, 0x1d7f5, b'0'), (0x1d7f6, 0x1d7ff, b'0'), (0x1f130, 0x1f149, b'a'),
    (0x1fbf0, 0x1fbf9, b'0'),
];

/// Sorted single-byte Unicode 15.1 NFKC+casefold-to-ASCII mappings.
const SINGLE_ASCII: &[(u32, u8)] = &[
    (0x00aa, b'a'), (0x00b2, b'2'), (0x00b3, b'3'), (0x00b9, b'1'), (0x00ba, b'o'),
    (0x017f, b's'), (0x02b0, b'h'), (0x02b2, b'j'), (0x02b3, b'r'), (0x02b7, b'w'), (0x02b8, b'y'),
    (0x02e1, b'l'), (0x02e2, b's'), (0x02e3, b'x'), (0x037e, b';'), (0x1d2c, b'a'), (0x1d2e, b'b'),
    (0x1d30, b'd'), (0x1d31, b'e'), (0x1d3c, b'o'), (0x1d3e, b'p'), (0x1d3f, b'r'), (0x1d40, b't'),
    (0x1d41, b'u'), (0x1d42, b'w'), (0x1d43, b'a'), (0x1d47, b'b'), (0x1d48, b'd'), (0x1d49, b'e'),
    (0x1d4d, b'g'), (0x1d4f, b'k'), (0x1d50, b'm'), (0x1d52, b'o'), (0x1d56, b'p'), (0x1d57, b't'),
    (0x1d58, b'u'), (0x1d5b, b'v'), (0x1d62, b'i'), (0x1d63, b'r'), (0x1d64, b'u'), (0x1d65, b'v'),
    (0x1d9c, b'c'), (0x1da0, b'f'), (0x1dbb, b'z'), (0x1fef, b'`'), (0x2024, b'.'), (0x2070, b'0'),
    (0x2071, b'i'), (0x207a, b'+'), (0x207c, b'='), (0x207d, b'('), (0x207e, b')'), (0x207f, b'n'),
    (0x208a, b'+'), (0x208c, b'='), (0x208d, b'('), (0x208e, b')'), (0x2090, b'a'), (0x2091, b'e'),
    (0x2092, b'o'), (0x2093, b'x'), (0x2095, b'h'), (0x209a, b'p'), (0x209b, b's'), (0x209c, b't'),
    (0x2102, b'c'), (0x210a, b'g'), (0x210b, b'h'), (0x210c, b'h'), (0x210d, b'h'), (0x210e, b'h'),
    (0x2110, b'i'), (0x2111, b'i'), (0x2112, b'l'), (0x2113, b'l'), (0x2115, b'n'), (0x211c, b'r'),
    (0x211d, b'r'), (0x2124, b'z'), (0x2128, b'z'), (0x212a, b'k'), (0x212c, b'b'), (0x212d, b'c'),
    (0x212f, b'e'), (0x2130, b'e'), (0x2131, b'f'), (0x2133, b'm'), (0x2134, b'o'), (0x2139, b'i'),
    (0x2145, b'd'), (0x2146, b'd'), (0x2147, b'e'), (0x2148, b'i'), (0x2149, b'j'), (0x2160, b'i'),
    (0x2164, b'v'), (0x2169, b'x'), (0x216c, b'l'), (0x216d, b'c'), (0x216e, b'd'), (0x216f, b'm'),
    (0x2170, b'i'), (0x2174, b'v'), (0x2179, b'x'), (0x217c, b'l'), (0x217d, b'c'), (0x217e, b'd'),
    (0x217f, b'm'), (0x24ea, b'0'), (0x2c7c, b'j'), (0x2c7d, b'v'), (0xa7f2, b'c'), (0xa7f3, b'f'),
    (0xa7f4, b'q'), (0xfb29, b'+'), (0xfe10, b','), (0xfe13, b':'), (0xfe14, b';'), (0xfe15, b'!'),
    (0xfe16, b'?'), (0xfe33, b'_'), (0xfe34, b'_'), (0xfe35, b'('), (0xfe36, b')'), (0xfe37, b'{'),
    (0xfe38, b'}'), (0xfe47, b'['), (0xfe48, b']'), (0xfe4d, b'_'), (0xfe4e, b'_'), (0xfe4f, b'_'),
    (0xfe50, b','), (0xfe52, b'.'), (0xfe54, b';'), (0xfe55, b':'), (0xfe56, b'?'), (0xfe57, b'!'),
    (0xfe59, b'('), (0xfe5a, b')'), (0xfe5b, b'{'), (0xfe5c, b'}'), (0xfe5f, b'#'), (0xfe60, b'&'),
    (0xfe61, b'*'), (0xfe62, b'+'), (0xfe63, b'-'), (0xfe64, b'<'), (0xfe65, b'>'), (0xfe66, b'='),
    (0xfe68, b'\\'), (0xfe69, b'$'), (0xfe6a, b'%'), (0xfe6b, b'@'), (0x107a5, b'q'), (0x1d49c, b'a'),
    (0x1d49e, b'c'), (0x1d49f, b'd'), (0x1d4a2, b'g'), (0x1d4a5, b'j'), (0x1d4a6, b'k'), (0x1d4bb, b'f'),
    (0x1d504, b'a'), (0x1d505, b'b'), (0x1d538, b'a'), (0x1d539, b'b'), (0x1d546, b'o'), (0x1f12b, b'c'),
    (0x1f12c, b'r'),
];

/// Sorted multi-byte Unicode NFKC+casefold mappings (`ß`, `ﬃ`, Roman numerals, squared/parenthesized units, etc.).
const MULTI_ASCII: &[(u32, &str)] = &[
    (0x00df, "ss"), (0x0132, "ij"), (0x0133, "ij"), (0x01c7, "lj"), (0x01c8, "lj"),
    (0x01c9, "lj"), (0x01ca, "nj"), (0x01cb, "nj"), (0x01cc, "nj"), (0x01f1, "dz"),
    (0x01f2, "dz"), (0x01f3, "dz"), (0x1e9e, "ss"), (0x2025, ".."), (0x2026, "..."),
    (0x203c, "!!"), (0x2047, "??"), (0x2048, "?!"), (0x2049, "!?"), (0x20a8, "rs"),
    (0x2100, "a/c"), (0x2101, "a/s"), (0x2105, "c/o"), (0x2106, "c/u"), (0x2116, "no"),
    (0x2120, "sm"), (0x2121, "tel"), (0x2122, "tm"), (0x213b, "fax"), (0x2161, "ii"),
    (0x2162, "iii"), (0x2163, "iv"), (0x2165, "vi"), (0x2166, "vii"), (0x2167, "viii"),
    (0x2168, "ix"), (0x216a, "xi"), (0x216b, "xii"), (0x2171, "ii"), (0x2172, "iii"),
    (0x2173, "iv"), (0x2175, "vi"), (0x2176, "vii"), (0x2177, "viii"), (0x2178, "ix"),
    (0x217a, "xi"), (0x217b, "xii"), (0x2469, "10"), (0x246a, "11"), (0x246b, "12"),
    (0x246c, "13"), (0x246d, "14"), (0x246e, "15"), (0x246f, "16"), (0x2470, "17"),
    (0x2471, "18"), (0x2472, "19"), (0x2473, "20"), (0x2474, "(1)"), (0x2475, "(2)"),
    (0x2476, "(3)"), (0x2477, "(4)"), (0x2478, "(5)"), (0x2479, "(6)"), (0x247a, "(7)"),
    (0x247b, "(8)"), (0x247c, "(9)"), (0x247d, "(10)"), (0x247e, "(11)"), (0x247f, "(12)"),
    (0x2480, "(13)"), (0x2481, "(14)"), (0x2482, "(15)"), (0x2483, "(16)"), (0x2484, "(17)"),
    (0x2485, "(18)"), (0x2486, "(19)"), (0x2487, "(20)"), (0x2488, "1."), (0x2489, "2."),
    (0x248a, "3."), (0x248b, "4."), (0x248c, "5."), (0x248d, "6."), (0x248e, "7."),
    (0x248f, "8."), (0x2490, "9."), (0x2491, "10."), (0x2492, "11."), (0x2493, "12."),
    (0x2494, "13."), (0x2495, "14."), (0x2496, "15."), (0x2497, "16."), (0x2498, "17."),
    (0x2499, "18."), (0x249a, "19."), (0x249b, "20."), (0x249c, "(a)"), (0x249d, "(b)"),
    (0x249e, "(c)"), (0x249f, "(d)"), (0x24a0, "(e)"), (0x24a1, "(f)"), (0x24a2, "(g)"),
    (0x24a3, "(h)"), (0x24a4, "(i)"), (0x24a5, "(j)"), (0x24a6, "(k)"), (0x24a7, "(l)"),
    (0x24a8, "(m)"), (0x24a9, "(n)"), (0x24aa, "(o)"), (0x24ab, "(p)"), (0x24ac, "(q)"),
    (0x24ad, "(r)"), (0x24ae, "(s)"), (0x24af, "(t)"), (0x24b0, "(u)"), (0x24b1, "(v)"),
    (0x24b2, "(w)"), (0x24b3, "(x)"), (0x24b4, "(y)"), (0x24b5, "(z)"), (0x2a74, "::="),
    (0x2a75, "=="), (0x2a76, "==="), (0x3250, "pte"), (0x3251, "21"), (0x3252, "22"),
    (0x3253, "23"), (0x3254, "24"), (0x3255, "25"), (0x3256, "26"), (0x3257, "27"),
    (0x3258, "28"), (0x3259, "29"), (0x325a, "30"), (0x325b, "31"), (0x325c, "32"),
    (0x325d, "33"), (0x325e, "34"), (0x325f, "35"), (0x32b1, "36"), (0x32b2, "37"),
    (0x32b3, "38"), (0x32b4, "39"), (0x32b5, "40"), (0x32b6, "41"), (0x32b7, "42"),
    (0x32b8, "43"), (0x32b9, "44"), (0x32ba, "45"), (0x32bb, "46"), (0x32bc, "47"),
    (0x32bd, "48"), (0x32be, "49"), (0x32bf, "50"), (0x32cc, "hg"), (0x32cd, "erg"),
    (0x32ce, "ev"), (0x32cf, "ltd"), (0x3371, "hpa"), (0x3372, "da"), (0x3373, "au"),
    (0x3374, "bar"), (0x3375, "ov"), (0x3376, "pc"), (0x3377, "dm"), (0x3378, "dm2"),
    (0x3379, "dm3"), (0x337a, "iu"), (0x3380, "pa"), (0x3381, "na"), (0x3383, "ma"),
    (0x3384, "ka"), (0x3385, "kb"), (0x3386, "mb"), (0x3387, "gb"), (0x3388, "cal"),
    (0x3389, "kcal"), (0x338a, "pf"), (0x338b, "nf"), (0x338e, "mg"), (0x338f, "kg"),
    (0x3390, "hz"), (0x3391, "khz"), (0x3392, "mhz"), (0x3393, "ghz"), (0x3394, "thz"),
    (0x3396, "ml"), (0x3397, "dl"), (0x3398, "kl"), (0x3399, "fm"), (0x339a, "nm"),
    (0x339c, "mm"), (0x339d, "cm"), (0x339e, "km"), (0x339f, "mm2"), (0x33a0, "cm2"),
    (0x33a1, "m2"), (0x33a2, "km2"), (0x33a3, "mm3"), (0x33a4, "cm3"), (0x33a5, "m3"),
    (0x33a6, "km3"), (0x33a9, "pa"), (0x33aa, "kpa"), (0x33ab, "mpa"), (0x33ac, "gpa"),
    (0x33ad, "rad"), (0x33b0, "ps"), (0x33b1, "ns"), (0x33b3, "ms"), (0x33b4, "pv"),
    (0x33b5, "nv"), (0x33b7, "mv"), (0x33b8, "kv"), (0x33b9, "mv"), (0x33ba, "pw"),
    (0x33bb, "nw"), (0x33bd, "mw"), (0x33be, "kw"), (0x33bf, "mw"), (0x33c2, "a.m."),
    (0x33c3, "bq"), (0x33c4, "cc"), (0x33c5, "cd"), (0x33c7, "co."), (0x33c8, "db"),
    (0x33c9, "gy"), (0x33ca, "ha"), (0x33cb, "hp"), (0x33cc, "in"), (0x33cd, "kk"),
    (0x33ce, "km"), (0x33cf, "kt"), (0x33d0, "lm"), (0x33d1, "ln"), (0x33d2, "log"),
    (0x33d3, "lx"), (0x33d4, "mb"), (0x33d5, "mil"), (0x33d6, "mol"), (0x33d7, "ph"),
    (0x33d8, "p.m."), (0x33d9, "ppm"), (0x33da, "pr"), (0x33db, "sr"), (0x33dc, "sv"),
    (0x33dd, "wb"), (0x33ff, "gal"), (0xfb00, "ff"), (0xfb01, "fi"), (0xfb02, "fl"),
    (0xfb03, "ffi"), (0xfb04, "ffl"), (0xfb05, "st"), (0xfb06, "st"), (0xfe19, "..."),
    (0xfe30, ".."), (0x1f100, "0."), (0x1f101, "0,"), (0x1f102, "1,"), (0x1f103, "2,"),
    (0x1f104, "3,"), (0x1f105, "4,"), (0x1f106, "5,"), (0x1f107, "6,"), (0x1f108, "7,"),
    (0x1f109, "8,"), (0x1f10a, "9,"), (0x1f110, "(a)"), (0x1f111, "(b)"), (0x1f112, "(c)"),
    (0x1f113, "(d)"), (0x1f114, "(e)"), (0x1f115, "(f)"), (0x1f116, "(g)"), (0x1f117, "(h)"),
    (0x1f118, "(i)"), (0x1f119, "(j)"), (0x1f11a, "(k)"), (0x1f11b, "(l)"), (0x1f11c, "(m)"),
    (0x1f11d, "(n)"), (0x1f11e, "(o)"), (0x1f11f, "(p)"), (0x1f120, "(q)"), (0x1f121, "(r)"),
    (0x1f122, "(s)"), (0x1f123, "(t)"), (0x1f124, "(u)"), (0x1f125, "(v)"), (0x1f126, "(w)"),
    (0x1f127, "(x)"), (0x1f128, "(y)"), (0x1f129, "(z)"), (0x1f12d, "cd"), (0x1f12e, "wz"),
    (0x1f14a, "hv"), (0x1f14b, "mv"), (0x1f14c, "sd"), (0x1f14d, "ss"), (0x1f14e, "ppv"),
    (0x1f14f, "wc"), (0x1f16a, "mc"), (0x1f16b, "md"), (0x1f16c, "mr"), (0x1f190, "dj"),
];

fn is_mapped_to_nothing(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{0008}' | '\u{000e}'..='\u{001f}' | '\u{007f}'..='\u{0084}' | '\u{0086}'..='\u{009f}'
            | '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}' | '\u{070f}'
            | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{1806}' | '\u{180b}'..='\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{fff9}'..='\u{fffc}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0001}' | '\u{e0020}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}'
    )
}

fn is_mapped_to_space(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '\u{0009}'..='\u{000d}' | '\u{0085}' | '\u{00a0}')
}

fn lookup_ascii_byte(cp: u32) -> Option<u8> {
    if (0xff01..=0xff5e).contains(&cp) {
        return u8::try_from(cp - 0xfee0).ok().map(|b| b.to_ascii_lowercase());
    }
    if let Ok(idx) = SINGLE_ASCII.binary_search_by_key(&cp, |&(k, _)| k) {
        return SINGLE_ASCII.get(idx).map(|&(_, b)| b);
    }
    for &(start, end, base) in LINEAR_RUNS {
        if (start..=end).contains(&cp) {
            let offset = u8::try_from(cp - start).ok()?;
            return base.checked_add(offset);
        }
    }
    None
}

/// Scoped ASCII-target RFC 4518 §§2.2–2.6.1 preparation (Unicode 15.1); returns `None` on §2.4 prohibited output.
pub(crate) fn prepare_rfc4518(s: &str) -> Option<String> {
    let mut mapped = String::with_capacity(s.len());
    let mut saw_space = false;
    for ch in s.chars() {
        if is_mapped_to_nothing(ch) {
            continue;
        }
        if super::unicode_prohibited::is_prohibited_unicode_15_1(ch) {
            return None;
        }
        if is_mapped_to_space(ch) {
            saw_space = true;
            mapped.push(' ');
            continue;
        }
        if ch.is_ascii() {
            mapped.push(ch.to_ascii_lowercase());
            continue;
        }
        let cp = u32::from(ch);
        if let Some(byte) = lookup_ascii_byte(cp) {
            mapped.push(char::from(byte));
        } else if let Ok(idx) = MULTI_ASCII.binary_search_by_key(&cp, |&(k, _)| k)
            && let Some(&(_, text)) = MULTI_ASCII.get(idx)
        {
            saw_space |= text.contains(' ');
            mapped.push_str(text);
        } else {
            mapped.extend(ch.to_lowercase());
        }
    }
    let collapsed = mapped.split(' ').filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" ");
    Some(if collapsed.is_empty() && saw_space { " ".into() } else { collapsed })
}
