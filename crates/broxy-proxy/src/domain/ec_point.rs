//! SEC 1 §2.3.4 exact elliptic-curve public-key point validation for NIST P-256, P-384, and P-521.

use super::der::{
    crypto_error, expect_tag, read_der_tlv, validate_algorithm_id, validate_bit_string,
    validate_der_tree, validate_oid, validate_set_ordering,
};
use crate::ProxyError;
use zeroize::Zeroizing;

const EC_PUBLIC_KEY_OID: &[u8] = &[42, 134, 72, 206, 61, 2, 1];
const P256_OID: &[u8] = &[42, 134, 72, 206, 61, 3, 1, 7];
const P384_OID: &[u8] = &[43, 129, 4, 0, 34];
const P521_OID: &[u8] = &[43, 129, 4, 0, 35];

type Big = [u64; 9];

const ZERO: Big = [0; 9];
const ONE: Big = [1, 0, 0, 0, 0, 0, 0, 0, 0];
const THREE: Big = [3, 0, 0, 0, 0, 0, 0, 0, 0];

struct Curve {
    coord_len: usize,
    bits: usize,
    p: Big,
    b: Big,
    sqrt_exp: Big,
}

const P256: Curve = Curve {
    coord_len: 32,
    bits: 256,
    p: [0xffff_ffff_ffff_ffff, 0x0000_0000_ffff_ffff, 0, 0xffff_ffff_0000_0001, 0, 0, 0, 0, 0],
    b: [0x3bce_3c3e_27d2_604b, 0x651d_06b0_cc53_b0f6, 0xb3eb_bd55_7698_86bc, 0x5ac6_35d8_aa3a_93e7, 0, 0, 0, 0, 0],
    sqrt_exp: [0, 0x4000_0000, 0x4000_0000_0000_0000, 0x3fff_ffff_c000_0000, 0, 0, 0, 0, 0],
};

const P384: Curve = Curve {
    coord_len: 48,
    bits: 384,
    p: [0x0000_0000_ffff_ffff, 0xffff_ffff_0000_0000, 0xffff_ffff_ffff_fffe, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0, 0, 0],
    b: [0x2a85_c8ed_d3ec_2aef, 0xc656_398d_8a2e_d19d, 0x0314_088f_5013_875a, 0x181d_9c6e_fe81_4112, 0x988e_056b_e3f8_2d19, 0xb331_2fa7_e23e_e7e4, 0, 0, 0],
    sqrt_exp: [0x4000_0000, 0xbfff_ffff_c000_0000, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff, 0x3fff_ffff_ffff_ffff, 0, 0, 0],
};

const P521: Curve = Curve {
    coord_len: 66,
    bits: 521,
    p: [u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, 0x1ff],
    b: [0xef45_1fd4_6b50_3f00, 0x3573_df88_3d2c_34f1, 0x1652_c0bd_3bb1_bf07, 0x5619_3951_ec7e_937b, 0xb8b4_8991_8ef1_09e1, 0xa2da_725b_99b3_15f3, 0x929a_21a0_b685_40ee, 0x953e_b961_8e1c_9a1f, 0x51],
    sqrt_exp: [0, 0, 0, 0, 0, 0, 0, 0, 0x80],
};

fn ge(a: &Big, b: &Big) -> bool {
    for i in (0..9).rev() {
        let ai = a.get(i).copied().unwrap_or(0);
        let bi = b.get(i).copied().unwrap_or(0);
        if ai != bi {
            return ai > bi;
        }
    }
    true
}

fn raw_add(a: &Big, b: &Big) -> Big {
    let mut out = ZERO;
    let mut carry: u128 = 0;
    for i in 0..9 {
        let sum = u128::from(a.get(i).copied().unwrap_or(0))
            + u128::from(b.get(i).copied().unwrap_or(0))
            + carry;
        if let Some(slot) = out.get_mut(i) {
            *slot = u64::try_from(sum & u128::from(u64::MAX)).unwrap_or(0);
        }
        carry = sum >> 64;
    }
    out
}

fn raw_sub(a: &Big, b: &Big) -> Big {
    let mut out = ZERO;
    let mut borrow: u64 = 0;
    for i in 0..9 {
        let ai = a.get(i).copied().unwrap_or(0);
        let bi = b.get(i).copied().unwrap_or(0);
        let (d1, b1) = ai.overflowing_sub(bi);
        let (d2, b2) = d1.overflowing_sub(borrow);
        if let Some(slot) = out.get_mut(i) {
            *slot = d2;
        }
        borrow = u64::from(b1 || b2);
    }
    out
}

fn add_mod(a: &Big, b: &Big, p: &Big) -> Big {
    let s = raw_add(a, b);
    if ge(&s, p) { raw_sub(&s, p) } else { s }
}

fn sub_mod(a: &Big, b: &Big, p: &Big) -> Big {
    if ge(a, b) {
        raw_sub(a, b)
    } else {
        raw_sub(&raw_add(a, p), b)
    }
}

fn bit_at(a: &Big, bit: usize) -> bool {
    let limb = a.get(bit / 64).copied().unwrap_or(0);
    (limb >> (bit % 64)) & 1 != 0
}

fn mul_mod(a: &Big, b: &Big, p: &Big, bits: usize) -> Big {
    let mut acc = ZERO;
    let mut cur = *a;
    for i in 0..bits {
        if bit_at(b, i) {
            acc = add_mod(&acc, &cur, p);
        }
        cur = add_mod(&cur, &cur, p);
    }
    acc
}

fn pow_mod(base: &Big, exp: &Big, p: &Big, bits: usize) -> Big {
    let mut res = ONE;
    let mut cur = *base;
    for i in 0..bits {
        if bit_at(exp, i) {
            res = mul_mod(&res, &cur, p, bits);
        }
        cur = mul_mod(&cur, &cur, p, bits);
    }
    res
}

fn from_be_bytes_lt(bytes: &[u8], p: &Big) -> Result<Big, ProxyError> {
    let mut out = ZERO;
    for (idx, &byte) in bytes.iter().rev().enumerate() {
        let limb_idx = idx / 8;
        let shift = (idx % 8) * 8;
        if let Some(slot) = out.get_mut(limb_idx) {
            *slot |= u64::from(byte) << shift;
        } else if byte != 0 {
            return Err(crypto_error());
        }
    }
    if ge(&out, p) {
        return Err(crypto_error());
    }
    Ok(out)
}

fn to_be_bytes(a: &Big, out: &mut [u8]) {
    for (idx, byte) in out.iter_mut().rev().enumerate() {
        let limb = a.get(idx / 8).copied().unwrap_or(0);
        *byte = u8::try_from((limb >> ((idx % 8) * 8)) & 0xff).unwrap_or(0);
    }
}

fn curve_rhs(curve: &Curve, x: &Big) -> Big {
    let x2 = mul_mod(x, x, &curve.p, curve.bits);
    let x3 = mul_mod(&x2, x, &curve.p, curve.bits);
    let three_x = mul_mod(&THREE, x, &curve.p, curve.bits);
    add_mod(&sub_mod(&x3, &three_x, &curve.p), &curve.b, &curve.p)
}

fn validate_curve_point(curve: &Curve, key_bytes: &[u8]) -> Result<(), ProxyError> {
    let (&prefix, coords) = key_bytes.split_first().ok_or_else(crypto_error)?;
    match prefix {
        0x04 => {
            if coords.len() != curve.coord_len * 2 {
                return Err(crypto_error());
            }
            let (xb, yb) = coords.split_at_checked(curve.coord_len).ok_or_else(crypto_error)?;
            let x = from_be_bytes_lt(xb, &curve.p)?;
            let y = from_be_bytes_lt(yb, &curve.p)?;
            if mul_mod(&y, &y, &curve.p, curve.bits) != curve_rhs(curve, &x) {
                return Err(crypto_error());
            }
            Ok(())
        }
        0x02 | 0x03 => {
            if coords.len() != curve.coord_len {
                return Err(crypto_error());
            }
            let x = from_be_bytes_lt(coords, &curve.p)?;
            let rhs = curve_rhs(curve, &x);
            let y = pow_mod(&rhs, &curve.sqrt_exp, &curve.p, curve.bits);
            if mul_mod(&y, &y, &curve.p, curve.bits) != rhs || (y == ZERO && prefix == 0x03) {
                return Err(crypto_error());
            }
            Ok(())
        }
        _ => Err(crypto_error()),
    }
}

/// Validate and normalize a NIST P-256 point (`0x04`, `0x02`, or `0x03`) into its canonical 65-byte uncompressed form.
pub(crate) fn decompress_p256_point(key_bytes: &[u8]) -> Result<[u8; 65], ProxyError> {
    validate_curve_point(&P256, key_bytes)?;
    let (&prefix, coords) = key_bytes.split_first().ok_or_else(crypto_error)?;
    if prefix == 0x04 {
        return <[u8; 65]>::try_from(key_bytes).map_err(|_| crypto_error());
    }
    let x = from_be_bytes_lt(coords, &P256.p)?;
    let rhs = curve_rhs(&P256, &x);
    let mut y = pow_mod(&rhs, &P256.sqrt_exp, &P256.p, P256.bits);
    let want_odd = prefix == 0x03;
    if y != ZERO && bit_at(&y, 0) != want_odd {
        y = sub_mod(&P256.p, &y, &P256.p);
    }
    let mut out = [0u8; 65];
    if let Some(first) = out.first_mut() {
        *first = 0x04;
    }
    if let Some(x_dst) = out.get_mut(1..33) {
        x_dst.copy_from_slice(coords);
    }
    if let Some(y_dst) = out.get_mut(33..65) {
        to_be_bytes(&y, y_dst);
    }
    Ok(out)
}

/// Validate an EC public key point against its named curve per SEC 1 §2.3.4 & RFC 5480 §2.1.1.
pub(crate) fn validate_ec_public_key(curve_oid: &[u8], key_bytes: &[u8]) -> Result<(), ProxyError> {
    if curve_oid == P256_OID {
        validate_curve_point(&P256, key_bytes)
    } else if curve_oid == P384_OID {
        validate_curve_point(&P384, key_bytes)
    } else if curve_oid == P521_OID {
        validate_curve_point(&P521, key_bytes)
    } else {
        let (&prefix, coords) = key_bytes.split_first().ok_or_else(crypto_error)?;
        match prefix {
            0x04 if coords.len() >= 32 && coords.len() % 2 == 0 => Ok(()),
            0x02 | 0x03 if coords.len() >= 16 => Ok(()),
            _ => Err(crypto_error()),
        }
    }
}

pub(crate) struct P256Pkcs8Key {
    pub(crate) scalar: Zeroizing<[u8; 32]>,
    pub(crate) embedded_public: Option<[u8; 65]>,
}

fn parse_ec_private_key(priv_octets: &[u8]) -> Result<P256Pkcs8Key, ProxyError> {
    let (ec_seq, ec_tail) = expect_tag(priv_octets, 0x30).ok_or_else(crypto_error)?;
    let (ec_ver, ec_rest) = expect_tag(ec_seq, 0x02).ok_or_else(crypto_error)?;
    if !ec_tail.is_empty() || ec_ver != [0x01] {
        return Err(crypto_error());
    }
    let (scalar_slice, mut ec_rest) = expect_tag(ec_rest, 0x04).ok_or_else(crypto_error)?;
    let scalar = Zeroizing::new(<[u8; 32]>::try_from(scalar_slice).map_err(|_| crypto_error())?);
    if let Some((p_wrap, next)) = expect_tag(ec_rest, 0xa0) {
        let (inner_curve, inner_tail) = expect_tag(p_wrap, 0x06).ok_or_else(crypto_error)?;
        if inner_curve != P256_OID || !inner_tail.is_empty() {
            return Err(crypto_error());
        }
        ec_rest = next;
    }
    let embedded_public = if let Some((pk_wrap, next)) = expect_tag(ec_rest, 0xa1) {
        let (bits, pk_tail) = expect_tag(pk_wrap, 0x03).ok_or_else(crypto_error)?;
        validate_bit_string(bits)?;
        let (&unused, key_bytes) = bits.split_first().ok_or_else(crypto_error)?;
        if !pk_tail.is_empty() || unused != 0 {
            return Err(crypto_error());
        }
        ec_rest = next;
        Some(decompress_p256_point(key_bytes)?)
    } else {
        None
    };
    ec_rest
        .is_empty()
        .then_some(P256Pkcs8Key { scalar, embedded_public })
        .ok_or_else(crypto_error)
}

fn validate_pkcs8_attributes(mut attrs: &[u8]) -> Result<(), ProxyError> {
    validate_set_ordering(attrs)?;
    while !attrs.is_empty() {
        let (attr, rest) = expect_tag(attrs, 0x30).ok_or_else(crypto_error)?;
        attrs = rest;
        let (oid, after_oid) = expect_tag(attr, 0x06).ok_or_else(crypto_error)?;
        validate_oid(oid)?;
        let (mut vals, tail) = expect_tag(after_oid, 0x31).ok_or_else(crypto_error)?;
        if !tail.is_empty() || vals.is_empty() {
            return Err(crypto_error());
        }
        validate_set_ordering(vals)?;
        while !vals.is_empty() {
            let (_, _, next) = read_der_tlv(vals).ok_or_else(crypto_error)?;
            let len = vals.len().checked_sub(next.len()).ok_or_else(crypto_error)?;
            validate_der_tree(vals.get(..len).ok_or_else(crypto_error)?, 0)?;
            vals = next;
        }
    }
    Ok(())
}

/// Parse an RFC 5958 / RFC 5915 P-256 PKCS#8 private key, accepting uncompressed, compressed
/// (`0x02`/`0x03`), or omitted optional `[1] publicKey` fields while enforcing RFC 5958 §2
/// version/publicKey and `Attributes` schemas.
pub(crate) fn parse_p256_pkcs8(pkcs8: &[u8]) -> Result<P256Pkcs8Key, ProxyError> {
    let (seq, outer_tail) = expect_tag(pkcs8, 0x30).ok_or_else(crypto_error)?;
    let (ver, rest) = expect_tag(seq, 0x02).ok_or_else(crypto_error)?;
    if !outer_tail.is_empty() || (ver != [0x00] && ver != [0x01]) {
        return Err(crypto_error());
    }
    let (alg, rest) = expect_tag(rest, 0x30).ok_or_else(crypto_error)?;
    let (oid, params) = validate_algorithm_id(alg)?;
    let (curve_oid, curve_tail) = params.and_then(|p| expect_tag(p, 0x06)).ok_or_else(crypto_error)?;
    if oid != EC_PUBLIC_KEY_OID || curve_oid != P256_OID || !curve_tail.is_empty() {
        return Err(crypto_error());
    }
    let (priv_octets, mut rest) = expect_tag(rest, 0x04).ok_or_else(crypto_error)?;
    if let Some((attrs, next)) = expect_tag(rest, 0xa0) {
        validate_pkcs8_attributes(attrs)?;
        rest = next;
    }
    let outer_pub = if let Some((bits, next)) = expect_tag(rest, 0x81) {
        validate_bit_string(bits)?;
        let (&unused, key_bytes) = bits.split_first().ok_or_else(crypto_error)?;
        if unused != 0 { return Err(crypto_error()); }
        rest = next;
        Some(decompress_p256_point(key_bytes)?)
    } else {
        None
    };
    if !rest.is_empty() || (ver == [0x01]) != outer_pub.is_some() {
        return Err(crypto_error());
    }
    let inner = parse_ec_private_key(priv_octets)?;
    let embedded_public = match (outer_pub, inner.embedded_public) {
        (Some(a), Some(b)) if a != b => return Err(crypto_error()),
        (Some(a), _) | (None, Some(a)) => Some(a),
        (None, None) => None,
    };
    Ok(P256Pkcs8Key { scalar: inner.scalar, embedded_public })
}
