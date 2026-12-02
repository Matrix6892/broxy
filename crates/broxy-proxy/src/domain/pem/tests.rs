use super::*;
use crate::domain::cert_der::{
    probe_dns_name_for_ca, strip_directory_name_constraints_inner, validate_ca_root_der,
};
use crate::domain::der::parse_x509_time;
use crate::domain::ec_point::{decompress_p256_point, parse_p256_pkcs8, validate_ec_public_key};
use crate::domain::rfc4518::prepare_rfc4518;
use crate::domain::t61::decode_t61_string;

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if let Ok(short) = u8::try_from(body.len()) && short < 128 {
        out.push(short);
    } else {
        let raw = body.len().to_be_bytes();
        let bytes: Vec<u8> = raw.into_iter().skip_while(|&b| b == 0).collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap_or(0));
        out.extend(bytes);
    }
    out.extend_from_slice(body);
    out
}

/// Genuine NIST P-256 base point G (FIPS 186-4 / SEC 2) — satisfies y^2 == x^3 - 3x + b (mod p).
fn valid_p256_spki() -> Vec<u8> {
    const P256_G: [u8; 65] = [
        0x04,
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
        0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
        0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
        0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
    ];
    let alg = tlv(0x30, &[tlv(6, &[42, 134, 72, 206, 61, 2, 1]), tlv(6, &[42, 134, 72, 206, 61, 3, 1, 7])].concat());
    let mut pt = vec![0x00];
    pt.extend_from_slice(&P256_G);
    tlv(0x30, &[alg, tlv(3, &pt)].concat())
}

fn synth_cert(issuer: Vec<u8>, validity: Vec<u8>, spki: Vec<u8>, exts: Vec<Vec<u8>>) -> Vec<u8> {
    let alg = tlv(0x30, &tlv(6, &[42, 134, 72, 206, 61, 4, 3, 2]));
    let mut tbs_parts = vec![
        tlv(0xa0, &tlv(2, &[2])),
        tlv(2, &[1]),
        alg.clone(),
        issuer.clone(),
        validity,
        issuer,
        spki,
    ];
    if !exts.is_empty() {
        tbs_parts.push(tlv(0xa3, &tlv(0x30, &exts.concat())));
    }
    let tbs = tlv(0x30, &tbs_parts.concat());
    tlv(0x30, &[tbs, alg, tlv(3, &[0, 1, 2])].concat())
}

#[test]
fn single_pass_pem_and_full_x509_der_checks() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Pre-1970 calendar-valid dates work; impossible dates (Feb 31, non-leap Feb 29) fail.
    let (t1969, _) = parse_x509_time(&tlv(23, b"690101000000Z")).ok_or("1969 failed")?;
    assert!(t1969 < 0);
    assert!(parse_x509_time(&tlv(23, b"260231000000Z")).is_none());
    assert!(parse_x509_time(&tlv(23, b"240229000000Z")).is_some());
    assert!(parse_x509_time(&tlv(23, b"250229000000Z")).is_none());

    // 2. CR-only & trailing-HTAB PEM parse cleanly; canonicalize_roots_pem emits LF-only PEM.
    let ca = crate::CaAuthority::generate()?;
    let lf_pem = ca.certificate_pem()?;
    let cr_only: Vec<u8> = lf_pem.iter().map(|&b| if b == b'\n' { b'\r' } else { b }).collect();
    assert_eq!(parse_single_certificate_pem(&cr_only)?, ca.certificate());
    let canonical = canonicalize_roots_pem(&cr_only)?;
    assert!(!canonical.contains(&b'\r') && canonical == lf_pem);
    let tabbed = String::from_utf8(lf_pem.clone())?
        .replace("-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\t \n")
        .replace("-----END CERTIFICATE-----\n", "-----END CERTIFICATE-----\t\n");
    assert_eq!(parse_single_certificate_pem(tabbed.as_bytes())?, ca.certificate());
    assert!(verify_trust_bundle_pem(&cr_only, ca.certificate().as_ref(), false).is_err());

    // 3. CR-hidden rogue label and TRUSTED CERTIFICATE rejected.
    let mut cr_rogue = lf_pem.clone();
    cr_rogue.extend_from_slice(b"\r-----BEGIN UNKNOWN-----\rAAAA\r-----END UNKNOWN-----\r");
    assert!(verify_trust_bundle_pem(&cr_rogue, ca.certificate().as_ref(), false).is_err());
    let trusted = String::from_utf8(lf_pem)?.replace("CERTIFICATE", "TRUSTED CERTIFICATE");
    assert!(verify_roots_pem(trusted.as_bytes()).is_err());

    let dn = tlv(0x30, &tlv(0x31, &tlv(0x30, &[tlv(6, &[85, 4, 3]), tlv(12, b"Test Root")].concat())));
    let ok_val = tlv(0x30, &[tlv(23, b"690101000000Z"), tlv(23, b"370101000000Z")].concat());
    let bc_ok = tlv(0x30, &[tlv(6, &[85, 29, 19]), tlv(1, &[255]), tlv(4, &tlv(0x30, &tlv(1, &[255])))].concat());

    // 4. Curve-aware EC public-key checks: reject off-curve [0x11; 64] & wrong width; accept & decompress compressed G.
    let p256_oid = &[42, 134, 72, 206, 61, 3, 1, 7];
    let mut off_curve = vec![0x04];
    off_curve.extend_from_slice(&[0x11; 64]);
    assert!(validate_ec_public_key(p256_oid, &off_curve).is_err());
    assert!(validate_ec_public_key(p256_oid, &[0x04, 1, 2, 3]).is_err());
    let compressed_g: [u8; 33] = [
        0x03,
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
        0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
    ];
    validate_ec_public_key(p256_oid, &compressed_g)?;
    let decompressed = decompress_p256_point(&compressed_g)?;
    assert_eq!(&decompressed[..], valid_p256_spki().get(26..91).ok_or("spki slice")?);
    let mut even_g = compressed_g;
    even_g[0] = 0x02;
    assert_ne!(decompress_p256_point(&even_g)?, decompressed);

    // 5. Rejects: Feb 31 validity, missing curve OID, negative/trailing pathLen, explicit FALSE defaults,
    //    all-zero/non-minimal KeyUsage, bad GeneralName/distances, constructed universal primitives, bad leap second,
    //    duplicate OID, bad PrintableString, unsorted RDN.
    let bad_val = tlv(0x30, &[tlv(23, b"260231000000Z"), tlv(23, b"350101000000Z")].concat());
    assert!(validate_x509_der(&synth_cert(dn.clone(), bad_val, valid_p256_spki(), vec![])).is_err());
    let missing_curve = tlv(0x30, &[tlv(0x30, &tlv(6, &[42, 134, 72, 206, 61, 2, 1])), tlv(3, &[0, 4, 1, 2])].concat());
    assert!(validate_x509_der(&synth_cert(dn.clone(), ok_val.clone(), missing_curve, vec![bc_ok.clone()])).is_err());
    let bc_neg = tlv(0x30, &[tlv(6, &[85, 29, 19]), tlv(1, &[255]), tlv(4, &tlv(0x30, &[tlv(1, &[255]), tlv(2, &[0xff])].concat()))].concat());
    let bc_false = tlv(0x30, &[tlv(6, &[85, 29, 19]), tlv(4, &tlv(0x30, &tlv(1, &[0])))].concat());
    let crit_false = tlv(0x30, &[tlv(6, &[85, 29, 19]), tlv(1, &[0]), tlv(4, &tlv(0x30, &tlv(1, &[255])))].concat());
    let ku_zero = tlv(0x30, &[tlv(6, &[85, 29, 15]), tlv(4, &tlv(3, &[0, 0]))].concat());
    let ku_nonmin = tlv(0x30, &[tlv(6, &[85, 29, 15]), tlv(4, &tlv(3, &[1, 4]))].concat());
    let nc_ext = |gn: Vec<u8>| tlv(0x30, &[tlv(6, &[85, 29, 30]), tlv(4, &tlv(0x30, &tlv(0xa0, &tlv(0x30, &gn))))].concat());
    let nc_bad_tag = nc_ext(tlv(0x99, b"x"));
    let nc_with_min = nc_ext([tlv(0x82, b"a.test"), tlv(0x80, &[1])].concat());
    let nc_bad_mail = nc_ext(tlv(0x81, b"bad space@example.com"));
    let nc_bad_uri = nc_ext(tlv(0x86, b"https://example.com"));
    let nc_bad_uri_ip = nc_ext(tlv(0x86, b"192.0.2.1"));
    let nc_bad_x400 = nc_ext(tlv(0xa3, &tlv(0x05, &[])));
    let nc_bad_x400_ext_ovf = nc_ext(tlv(0xa3, &[tlv(0x30, &[]), tlv(0x31, &tlv(0x30, &[tlv(0x80, &[1, 0, 0, 0, 0]), tlv(0xa1, &tlv(0x13, b"x"))].concat()))].concat()));
    let nc_bad_x400_ext_type = nc_ext(tlv(0xa3, &[tlv(0x30, &[]), tlv(0x31, &tlv(0x30, &[tlv(0x80, &[1]), tlv(0xa1, &tlv(0x02, &[1]))].concat()))].concat()));
    let nc_bad_x400_t4 = nc_ext(tlv(0xa3, &[tlv(0x30, &[]), tlv(0x31, &tlv(0x30, &[tlv(0x80, &[4]), tlv(0xa1, &tlv(0x13, b"x"))].concat()))].concat()));
    let nc_bad_edi = nc_ext(tlv(0xa5, &tlv(0xa1, &tlv(0x02, &[1]))));
    let nc_bad_t61_esc = nc_ext(tlv(0xa5, &tlv(0xa1, &tlv(0x14, &[0x1b]))));
    let nc_bad_ip_mask = nc_ext(tlv(0x87, &[192, 0, 2, 0, 255, 0, 255, 0]));
    let ext_constructed_time = tlv(0x30, &[tlv(6, &[42, 3, 4, 8]), tlv(4, &tlv(0x38, &tlv(0x04, b"20260101000000Z")))].concat());
    let ext_bad_leap = tlv(0x30, &[tlv(6, &[42, 3, 4, 9]), tlv(4, &tlv(24, b"20161231120060Z"))].concat());
    let ext_bad_leap_day = tlv(0x30, &[tlv(6, &[42, 3, 4, 10]), tlv(4, &tlv(24, b"20161230235960Z"))].concat());
    let ext_bad_leap_yr = tlv(0x30, &[tlv(6, &[42, 3, 4, 11]), tlv(4, &tlv(24, b"20251231235960Z"))].concat());
    for bad_ext in [
        bc_neg, bc_false, crit_false, ku_zero, ku_nonmin, nc_bad_tag, nc_with_min, nc_bad_mail,
        nc_bad_uri, nc_bad_uri_ip, nc_bad_x400, nc_bad_x400_ext_ovf, nc_bad_x400_ext_type,
        nc_bad_x400_t4, nc_bad_edi, nc_bad_t61_esc, nc_bad_ip_mask, ext_constructed_time,
        ext_bad_leap, ext_bad_leap_day, ext_bad_leap_yr,
    ] {
        assert!(validate_x509_der(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bad_ext])).is_err());
    }
    assert!(validate_x509_der(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), bc_ok.clone()])).is_err());
    let bad_printable = tlv(0x30, &tlv(0x31, &tlv(0x30, &[tlv(6, &[85, 4, 3]), tlv(0x13, b"bad@char")].concat())));
    assert!(validate_x509_der(&synth_cert(bad_printable, ok_val.clone(), valid_p256_spki(), vec![])).is_err());
    let unsorted_rdn = tlv(0x30, &tlv(0x31, &[
        tlv(0x30, &[tlv(6, &[85, 4, 6]), tlv(0x13, b"US")].concat()),
        tlv(0x30, &[tlv(6, &[85, 4, 3]), tlv(12, b"A")].concat()),
    ].concat()));
    assert!(validate_x509_der(&synth_cert(unsorted_rdn, ok_val.clone(), valid_p256_spki(), vec![])).is_err());

    // 6. Accepts: 2.16304.1, 2.25.9223372036854775808, high tag 31, discriminating tag-ordered SET (0xa0 before 0x81),
    //    fractional & UTC leap-second GeneralizedTime, and valid GeneralName choices (mail/URI/X.400/EDI).
    let ext_hi_oid = tlv(0x30, &[tlv(6, &[0x81, 0x80, 0x00, 0x01]), tlv(4, &[0x9f, 0x1f, 0x01, 0x41])].concat());
    let ext_uuid_oid = tlv(0x30, &[
        tlv(6, &[0x69, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00]),
        tlv(4, &tlv(0x31, &[tlv(0xa0, &tlv(0x02, &[1])), tlv(0x81, b"a")].concat())),
    ].concat());
    let ext_frac_time = tlv(0x30, &[tlv(6, &[42, 3, 4, 5]), tlv(4, &tlv(24, b"20260101120000.5Z"))].concat());
    let ext_leap_time = tlv(0x30, &[tlv(6, &[42, 3, 4, 6]), tlv(4, &tlv(24, b"20161231235960Z"))].concat());
    let x400_ok = tlv(0xa3, &[
        tlv(0x30, &[tlv(0x61, &tlv(0x13, b"US")), tlv(0x62, &tlv(0x13, b"admd")), tlv(0xa5, &tlv(0x80, b"Doe"))].concat()),
        tlv(0x31, &[
            tlv(0x30, &[tlv(0x80, &[1]), tlv(0xa1, &tlv(0x13, b"Common"))].concat()),
            tlv(0x30, &[tlv(0x80, &[4]), tlv(0xa1, &tlv(0x31, &tlv(0x80, b"caf\xc2e")))].concat()),
        ].concat()),
    ].concat());
    let edi_ok = tlv(0xa5, &[tlv(0xa0, &tlv(0x0c, b"Assigner")), tlv(0xa1, &tlv(0x14, b"caf\xc2e"))].concat());
    assert_eq!(crate::domain::t61::decode_t61_string(b"caf\xc2e").as_deref(), Some("caf\u{00e9}"));
    let nc_all_ok = tlv(0x30, &[tlv(6, &[85, 29, 30]), tlv(4, &tlv(0x30, &tlv(0xa1, &[
        tlv(0x30, &tlv(0x81, b"root@example.com")),
        tlv(0x30, &tlv(0x81, b"\"\"@example.test")),
        tlv(0x30, &tlv(0x81, b"ops@[192.0.2.1]")),
        tlv(0x30, &tlv(0x86, b".example.com")),
        tlv(0x30, &x400_ok),
        tlv(0x30, &edi_ok),
    ].concat())))].concat());
    validate_ca_root_der(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![
        bc_ok.clone(), ext_hi_oid, ext_uuid_oid, ext_frac_time, ext_leap_time, nc_all_ok,
    ]), 1_750_000_000)?;

    // 7. NameConstraints probe: 251-char permitted suffix with all 36 1-char labels + p0..p9 excluded -> fits 2-char "aa".
    let long_suffix = format!(".{}.{}.{}.{}", "a".repeat(62), "b".repeat(62), "c".repeat(62), "d".repeat(61));
    assert_eq!(long_suffix.len(), 251);
    let mut long_excl: Vec<Vec<u8>> = ('a'..='z').chain('0'..='9').map(|c| tlv(0x30, &tlv(0x82, format!("{c}{long_suffix}").as_bytes()))).collect();
    long_excl.extend((0..10).map(|n| tlv(0x30, &tlv(0x82, format!("p{n}{long_suffix}").as_bytes()))));
    let nc_long = tlv(0x30, &[tlv(6, &[85, 29, 30]), tlv(4, &tlv(0x30, &[
        tlv(0xa0, &tlv(0x30, &tlv(0x82, long_suffix.as_bytes()))),
        tlv(0xa1, &long_excl.concat()),
    ].concat()))].concat());
    let host_long = probe_dns_name_for_ca(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), nc_long])).ok_or("long probe failed")?;
    assert_eq!(host_long, format!("aa{long_suffix}"));

    // 8. DirectoryName constraints: unrelated O= exclusion passes & strips cleanly; O= permitted rejects; CN=broxy.invalid skips to a.invalid.
    let org_dn = tlv(0x30, &tlv(0x31, &tlv(0x30, &[tlv(6, &[85, 4, 10]), tlv(12, b"Unrelated")].concat())));
    let cn_dn = tlv(0x30, &tlv(0x31, &tlv(0x30, &[tlv(6, &[85, 4, 3]), tlv(12, b"broxy.invalid")].concat())));
    let nc_excl_org = tlv(0x30, &[tlv(6, &[85, 29, 30]), tlv(4, &tlv(0x30, &tlv(0xa1, &tlv(0x30, &tlv(0xa4, &org_dn)))))].concat());
    assert_eq!(probe_dns_name_for_ca(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), nc_excl_org])).as_deref(), Some("broxy.invalid"));
    assert!(strip_directory_name_constraints_inner(&tlv(0xa1, &tlv(0x30, &tlv(0xa4, &org_dn)))).is_none());
    let nc_perm_org = tlv(0x30, &[tlv(6, &[85, 29, 30]), tlv(4, &tlv(0x30, &tlv(0xa0, &tlv(0x30, &tlv(0xa4, &org_dn)))))].concat());
    assert!(probe_dns_name_for_ca(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), nc_perm_org])).is_none());
    let nc_excl_cn = tlv(0x30, &[tlv(6, &[85, 29, 30]), tlv(4, &tlv(0x30, &tlv(0xa1, &tlv(0x30, &tlv(0xa4, &cn_dn)))))].concat());
    assert_eq!(probe_dns_name_for_ca(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), nc_excl_cn])).as_deref(), Some("a.invalid"));
    let tab_cn = tlv(0x30, &tlv(0x31, &tlv(0x30, &[tlv(6, &[85, 4, 3]), tlv(12, b"\tBroxy.Invalid\t")].concat())));
    let nc_perm_tab = tlv(0x30, &[tlv(6, &[85, 29, 30]), tlv(4, &tlv(0x30, &tlv(0xa0, &tlv(0x30, &tlv(0xa4, &tab_cn)))))].concat());
    assert_eq!(probe_dns_name_for_ca(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), nc_perm_tab])).as_deref(), Some("broxy.invalid"));
    let long_cn = tlv(0x30, &tlv(0x31, &tlv(0x30, &[tlv(6, &[85, 4, 3]), tlv(12, b"Broxy TLS endpoint")].concat())));
    let nc_perm_long = tlv(0x30, &[tlv(6, &[85, 29, 30]), tlv(4, &tlv(0x30, &tlv(0xa0, &tlv(0x30, &tlv(0xa4, &long_cn)))))].concat());
    let long_probe = probe_dns_name_for_ca(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), nc_perm_long])).ok_or("long CN probe failed")?;
    assert!(long_probe.len() > 64 && long_probe.len() <= 253);

    let all_excl: Vec<Vec<u8>> = ["invalid", "test", "org", "net", "com", "local", "example"]
        .into_iter()
        .map(|t| tlv(0x30, &tlv(0x82, t.as_bytes())))
        .collect();
    let nc_all_excl = tlv(0x30, &[tlv(6, &[85, 29, 30]), tlv(4, &tlv(0x30, &tlv(0xa1, &all_excl.concat())))].concat());
    let host_synth = probe_dns_name_for_ca(&synth_cert(dn, ok_val, valid_p256_spki(), vec![bc_ok, nc_all_excl])).ok_or("pigeonhole probe failed")?;
    assert!(!["invalid", "test", "org", "net", "com", "local", "example"].iter().any(|t| host_synth.ends_with(t)));
    Ok(())
}

#[test]
fn round22_rfc4518_two_sided_dn_pkcs8_x400_t61_and_smtp() -> Result<(), Box<dyn std::error::Error>> {
    let dn = tlv(0x30, &tlv(0x31, &tlv(0x30, &[tlv(6, &[85, 4, 3]), tlv(12, b"Test Root")].concat())));
    let ok_val = tlv(0x30, &[tlv(23, b"690101000000Z"), tlv(23, b"370101000000Z")].concat());
    let bc_ok = tlv(0x30, &[tlv(6, &[85, 29, 19]), tlv(1, &[255]), tlv(4, &tlv(0x30, &tlv(1, &[255])))].concat());
    let cn_dn = |s: &str| tlv(0x30, &tlv(0x31, &tlv(0x30, &[tlv(6, &[85, 4, 3]), tlv(12, s.as_bytes())].concat())));
    let nc_with = |body: &[u8]| tlv(0x30, &[tlv(6, &[85, 29, 30]), tlv(4, &tlv(0x30, body))].concat());

    // 1. Two-sided DN contract: non-ASCII & CSI TeletexString permitted CNs are rejected (preventing
    //    OpenSSL error 47), while equivalent non-ASCII/NFKC/control excluded CNs exclude under RFC 4518.
    assert_eq!(prepare_rfc4518("o\u{fb03}ce").as_deref(), Some("office"));
    assert_eq!(prepare_rfc4518("bro\u{180e}xy.invalid").as_deref(), Some("broxy.invalid"));
    assert_eq!(prepare_rfc4518("broxy.\u{0130}nvalid").as_deref(), Some("broxy.i\u{0307}nvalid"));
    assert!(["bro\u{fffd}xy.invalid", "bro\u{2065}xy.invalid", "bro\u{0378}xy.invalid", "bro\u{0379}xy.invalid"].into_iter().all(|s| prepare_rfc4518(s).is_none()));
    for non_ascii in [
        "bro\u{00ad}xy.invalid", "\u{00a0}Broxy.Invalid\u{00a0}", "\u{0085}Broxy.Invalid",
        "\u{2003}Broxy.Invalid", "bro\u{200e}xy.invalid", "\u{ff22}roxy.Invalid",
        "\u{24d1}roxy.invalid", "bro\u{0080}xy.invalid", "bro\u{180e}xy.invalid",
        "bro\u{2064}xy.invalid", "bro\u{2066}xy.invalid",
    ] {
        let perm = nc_with(&tlv(0xa0, &tlv(0x30, &tlv(0xa4, &cn_dn(non_ascii)))));
        assert!(probe_dns_name_for_ca(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), perm])).is_none());
        let excl = nc_with(&tlv(0xa1, &tlv(0x30, &tlv(0xa4, &cn_dn(non_ascii)))));
        assert_eq!(probe_dns_name_for_ca(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), excl])).as_deref(), Some("a.invalid"));
    }
    let combo_dotted_i = nc_with(&[tlv(0xa0, &tlv(0x30, &tlv(0xa4, &cn_dn("broxy.invalid")))), tlv(0xa1, &tlv(0x30, &tlv(0xa4, &cn_dn("broxy.\u{0130}nvalid"))))].concat());
    assert_eq!(probe_dns_name_for_ca(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), combo_dotted_i])).as_deref(), Some("broxy.invalid"));
    for undef in ["bro\u{2065}xy.invalid", "bro\u{fffd}xy.invalid", "bro\u{0378}xy.invalid", "bro\u{0379}xy.invalid"] {
        let excl_only = nc_with(&tlv(0xa1, &tlv(0x30, &tlv(0xa4, &cn_dn(undef)))));
        let combo = nc_with(&[tlv(0xa0, &tlv(0x30, &tlv(0xa4, &cn_dn("broxy.invalid")))), tlv(0xa1, &tlv(0x30, &tlv(0xa4, &cn_dn(undef))))].concat());
        assert!(probe_dns_name_for_ca(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), excl_only])).is_none());
        assert!(probe_dns_name_for_ca(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), combo])).is_none());
    }
    let t61_cn = |bytes: &[u8]| tlv(0x30, &tlv(0x31, &tlv(0x30, &[tlv(6, &[85, 4, 3]), tlv(0x14, bytes)].concat())));
    let t61_csi = [0x9bu8, 0x31, 0x20, 0x41].into_iter().chain(*b"Broxy.Invalid").collect::<Vec<_>>();
    assert!(probe_dns_name_for_ca(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), nc_with(&tlv(0xa0, &tlv(0x30, &tlv(0xa4, &t61_cn(&t61_csi)))))])).is_none());
    assert_eq!(probe_dns_name_for_ca(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), nc_with(&tlv(0xa0, &tlv(0x30, &tlv(0xa4, &t61_cn(b"Broxy.Invalid")))))])).as_deref(), Some("broxy.invalid"));
    assert_eq!(probe_dns_name_for_ca(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), nc_with(&tlv(0xa1, &tlv(0x30, &tlv(0xa4, &t61_cn(&t61_csi)))))])).as_deref(), Some("a.invalid"));
    let perm_eszett = nc_with(&tlv(0xa0, &tlv(0x30, &tlv(0xa4, &cn_dn("stra\u{00df}e.invalid")))));
    assert!(probe_dns_name_for_ca(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), perm_eszett])).is_none());
    for (dom, excl_cn) in [(b"strasse.invalid".as_slice(), "stra\u{00df}e.invalid"), (b"office.invalid", "o\u{fb03}ce.invalid")] {
        let nc = nc_with(&[tlv(0xa0, &tlv(0x30, &tlv(0x82, dom))), tlv(0xa1, &tlv(0x30, &tlv(0xa4, &cn_dn(excl_cn))))].concat());
        let p = probe_dns_name_for_ca(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), nc])).ok_or("excl fallback")?;
        assert_ne!(p.as_bytes(), dom);
    }

    // 2. Unusable CN=123 candidate skipped in either order so CN=Broxy TLS endpoint succeeds.
    for pair in [["123", "Broxy TLS endpoint"], ["Broxy TLS endpoint", "123"]] {
        let subs: Vec<u8> = pair.into_iter().flat_map(|s| tlv(0x30, &tlv(0xa4, &cn_dn(s)))).collect();
        let host = probe_dns_name_for_ca(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), nc_with(&tlv(0xa0, &subs))])).ok_or("CN=123 fallback failed")?;
        assert!(host.len() > 64 && host.len() <= 253);
    }

    // 3. RFC 5958 §2 PKCS#8 outer version/publicKey invariant, Attributes SET ordering & strict DER values.
    let alg = tlv(0x30, &[tlv(6, &[42, 134, 72, 206, 61, 2, 1]), tlv(6, &[42, 134, 72, 206, 61, 3, 1, 7])].concat());
    let inner_ec = tlv(0x30, &[tlv(2, &[1]), tlv(4, &[1u8; 32])].concat());
    let pub_g = valid_p256_spki().get(26..91).ok_or("spki")?.to_vec();
    let mut pub_bits = vec![0x00];
    pub_bits.extend_from_slice(&pub_g);
    let attr_a = tlv(0x30, &[tlv(6, &[42, 134, 72, 134, 247, 13, 1, 9, 20]), tlv(0x31, &tlv(12, b"a"))].concat());
    let attr_b = tlv(0x30, &[tlv(6, &[42, 134, 72, 134, 247, 13, 1, 9, 21]), tlv(0x31, &tlv(12, b"b"))].concat());
    let attr_rev_vals = tlv(0x30, &[tlv(6, &[42, 134, 72, 134, 247, 13, 1, 9, 20]), tlv(0x31, &[tlv(12, b"b"), tlv(12, b"a")].concat())].concat());
    let attr_with = |raw: &[u8]| tlv(0x30, &[tlv(6, &[42, 134, 72, 134, 247, 13, 1, 9, 20]), tlv(0x31, raw)].concat());
    for bad_pkcs8 in [
        tlv(0x30, &[tlv(2, &[1]), alg.clone(), tlv(4, &inner_ec)].concat()),
        tlv(0x30, &[tlv(2, &[0]), alg.clone(), tlv(4, &inner_ec), tlv(0x81, &pub_bits)].concat()),
        tlv(0x30, &[tlv(2, &[0]), alg.clone(), tlv(4, &inner_ec), tlv(0xa0, &tlv(2, &[1]))].concat()),
        tlv(0x30, &[tlv(2, &[0]), alg.clone(), tlv(4, &inner_ec), tlv(0xa0, &[attr_b, attr_a.clone()].concat())].concat()),
        tlv(0x30, &[tlv(2, &[0]), alg.clone(), tlv(4, &inner_ec), tlv(0xa0, &attr_rev_vals)].concat()),
        tlv(0x30, &[tlv(2, &[0]), alg.clone(), tlv(4, &inner_ec), tlv(0xa0, &attr_with(&[0x00, 0x00]))].concat()),
        tlv(0x30, &[tlv(2, &[0]), alg.clone(), tlv(4, &inner_ec), tlv(0xa0, &attr_with(&[0x0a, 0x00]))].concat()),
    ] {
        assert!(parse_p256_pkcs8(&bad_pkcs8).is_err());
    }
    for bad_real in [
        &[0x09u8, 0x01, 0x44][..], &[0x09, 0x03, 0x80, 0x00, 0x02], &[0x09, 0x03, 0x80, 0x00, 0x00],
        &[0x09, 0x04, 0x80, 0x00, 0x00, 0x01], &[0x09, 0x03, 0x84, 0x00, 0x01], &[0x09, 0x03, 0x90, 0x00, 0x01],
        &[0x09, 0x04, 0x81, 0x00, 0x01, 0x01], &[0x09, 0x04, 0x83, 0x01, 0x01, 0x01], &[0x09, 0x02, 0x01, b'1'],
        b"\x09\x04\x03abc", b"\x09\x05\x031.E0", b"\x09\x07\x0310.E+0", b"\x09\x07\x031.2E+0", b"\x09\x06\x030.E+0",
    ] {
        let p = tlv(0x30, &[tlv(2, &[0]), alg.clone(), tlv(4, &inner_ec), tlv(0xa0, &attr_with(bad_real))].concat());
        assert!(parse_p256_pkcs8(&p).is_err());
    }
    for ok_real in [
        &[0x09u8, 0x00][..], &[0x09, 0x01, 0x40], &[0x09, 0x03, 0x80, 0x01, 0x01],
        &[0x09, 0x03, 0xc0, 0x01, 0x01], b"\x09\x06\x031.E+0", b"\x09\x09\x03-123.E-2",
    ] {
        let p = tlv(0x30, &[tlv(2, &[0]), alg.clone(), tlv(4, &inner_ec), tlv(0xa0, &attr_with(ok_real))].concat());
        parse_p256_pkcs8(&p)?;
    }
    parse_p256_pkcs8(&tlv(0x30, &[tlv(2, &[0]), alg, tlv(4, &inner_ec), tlv(0xa0, &attr_a)].concat()))?;

    // 4. X.400 type 22/23, type-4 surname 40/41 é, type-2 common-name 64/65 é, T.61 tables/CSI, SMTP Snum.
    let x400_ext = |id: u8, val: Vec<u8>| nc_with(&tlv(0xa1, &tlv(0x30, &tlv(0xa3, &[
        tlv(0x30, &[]), tlv(0x31, &tlv(0x30, &[tlv(0x80, &[id]), tlv(0xa1, &val)].concat())),
    ].concat()))));
    let psap_ok = x400_ext(22, vec![0xa0, 0x07, 0xa3, 0x05, 0x31, 0x03, 0x04, 0x01, 0x01]);
    let psap_bad = x400_ext(22, vec![0xa0, 0x05, 0xa3, 0x03, 0x04, 0x01, 0x01]);
    let term_zero = x400_ext(23, tlv(0x02, &[0]));
    let term_256 = x400_ext(23, tlv(0x02, &[1, 0]));
    let term_257 = x400_ext(23, tlv(0x02, &[1, 1]));
    let t61_40_ok = x400_ext(4, tlv(0x31, &tlv(0x80, &[0xc2u8, b'e'].repeat(40))));
    let t61_41_bad = x400_ext(4, tlv(0x31, &tlv(0x80, &[0xc2u8, b'e'].repeat(41))));
    let t61_64_ok = x400_ext(2, tlv(0x14, &[0xc2u8, b'e'].repeat(64)));
    let t61_65_bad = x400_ext(2, tlv(0x14, &[0xc2u8, b'e'].repeat(65)));
    let smtp_ok = nc_with(&tlv(0xa1, &tlv(0x30, &tlv(0x81, b"ops@[192.000.002.001]"))));
    let smtp_bad = nc_with(&tlv(0xa1, &tlv(0x30, &tlv(0x81, b"ops@[256.0.0.1]"))));
    let smtp_4dig = nc_with(&tlv(0xa1, &tlv(0x30, &tlv(0x81, b"ops@[0001.0.0.1]"))));
    for good in [psap_ok, term_zero, term_256, t61_40_ok, t61_64_ok, smtp_ok] {
        validate_ca_root_der(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), good]), 1_750_000_000)?;
    }
    for bad in [psap_bad, term_257, t61_41_bad, t61_65_bad, smtp_bad, smtp_4dig] {
        assert!(validate_x509_der(&synth_cert(dn.clone(), ok_val.clone(), valid_p256_spki(), vec![bc_ok.clone(), bad])).is_err());
    }
    assert_eq!(decode_t61_string(&[0xf5, 0xa4, 0xa6, 0xa8, 0xcb, b'g']).as_deref(), Some("\u{0131}$#\u{00a4}\u{0123}"));
    assert_eq!(decode_t61_string(&[0x9b, 0x31, 0x20, 0x41, b'x']).as_deref(), Some("x"));
    for bad_t61 in [
        &[0x23u8][..], &[0x24], &[0x5c], &[0x5e], &[0x60], &[0x7b], &[0x7d], &[0x7e],
        &[0x1b, 0x5b], &[0x9b, 0x20, 0x31, 0x41],
    ] {
        assert!(decode_t61_string(bad_t61).is_none());
    }
    Ok(())
}
