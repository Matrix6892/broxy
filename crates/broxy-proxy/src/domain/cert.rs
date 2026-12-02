//! DER for the two certificate profiles issued by the local proxy.
use super::mitm::valid_dns;
use crate::ProxyError;
use core::net::IpAddr;

const ROOT_CN: &str = "Broxy Local Root CA";
const ECDSA_SHA256: &[u8] = &[42, 134, 72, 206, 61, 4, 3, 2];
const EC_PUBLIC_KEY: &[u8] = &[42, 134, 72, 206, 61, 2, 1];
const P256: &[u8] = &[42, 134, 72, 206, 61, 3, 1, 7];

fn tlv(tag: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = bytes.len();
    if let Ok(short) = u8::try_from(len)
        && short < 128
    {
        out.push(short);
    } else {
        let full = len.to_be_bytes();
        let encoded = full.iter().skip_while(|&&b| b == 0);
        // usize contributes at most size_of::<usize>() length octets.
        let count = encoded.clone().fold(0x80u8, |count, _| count + 1);
        out.push(count);
        out.extend(encoded);
    }
    out.extend_from_slice(bytes);
    out
}
fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}
fn bits(bytes: &[u8]) -> Vec<u8> {
    let mut value = vec![0];
    value.extend_from_slice(bytes);
    tlv(3, &value)
}
fn alg() -> Vec<u8> {
    seq(&[tlv(6, ECDSA_SHA256)])
}
fn name(cn: &str) -> Vec<u8> {
    seq(&[tlv(
        0x31,
        &seq(&[tlv(6, &[85, 4, 3]), tlv(12, cn.as_bytes())]),
    )])
}
fn ext(id: u8, critical: bool, value: Vec<u8>) -> Vec<u8> {
    let mut parts = vec![tlv(6, &[85, 29, id])];
    if critical {
        parts.push(tlv(1, &[255]));
    }
    parts.push(tlv(4, &value));
    seq(&parts)
}
// Civil date from a Unix day using the 400-year Gregorian cycle.
fn time(seconds: u64) -> Result<Vec<u8>, ProxyError> {
    if seconds > 253_402_300_799 {
        return Err(ProxyError::Io("certificate date out of range".into()));
    }
    let z = seconds / 86400 + 719468;
    let day = z % 146097;
    let y = (day - day / 1460 + day / 36524 - day / 146096) / 365;
    let doy = day - (365 * y + y / 4 - y / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + z / 146097 * 400 + u64::from(m <= 2);
    let tail = format!(
        "{m:02}{d:02}{:02}{:02}{:02}Z",
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60
    );
    if year < 2050 {
        Ok(tlv(23, format!("{:02}{tail}", year % 100).as_bytes()))
    } else {
        Ok(tlv(24, format!("{year:04}{tail}").as_bytes()))
    }
}

pub(crate) enum Subject {
    Root,
    Leaf(String),
}
pub(crate) struct CertificateFields {
    pub issuer_der: Option<Vec<u8>>,
    pub subject: Subject,
    pub public_key: Vec<u8>,
    pub authority_id: Option<Vec<u8>>,
    pub serial: [u8; 16],
    pub start: u64,
    pub end: u64,
}
fn san(host: &str) -> Result<Vec<u8>, ProxyError> {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => Ok(tlv(0x87, &ip.octets())),
        Ok(IpAddr::V6(ip)) => Ok(tlv(0x87, &ip.octets())),
        Err(_) if valid_dns(host) => Ok(tlv(0x82, host.as_bytes())),
        Err(_) => Err(ProxyError::InvalidHttp(
            "invalid certificate hostname".into(),
        )),
    }
}
impl CertificateFields {
    pub fn tbs(&self) -> Result<Vec<u8>, ProxyError> {
        let (cn, mut extensions) = match &self.subject {
            Subject::Root => (
                ROOT_CN,
                vec![
                    ext(19, true, seq(&[tlv(1, &[255]), tlv(2, &[0])])),
                    ext(15, true, tlv(3, &[1, 6])),
                ],
            ),
            Subject::Leaf(host) => (
                if host.len() <= 64 {
                    host.as_str()
                } else {
                    "Broxy TLS endpoint"
                },
                vec![
                    ext(19, true, seq(&[])),
                    ext(15, true, tlv(3, &[7, 128])),
                    ext(37, false, seq(&[tlv(6, &[43, 6, 1, 5, 5, 7, 3, 1])])),
                    ext(17, false, seq(&[san(host)?])),
                ],
            ),
        };
        if let Some(id) = &self.authority_id {
            match &self.subject {
                Subject::Root => extensions.push(ext(14, false, tlv(4, id))),
                Subject::Leaf(_) => extensions.push(ext(35, false, seq(&[tlv(0x80, id)]))),
            }
        }
        let spki = seq(&[
            seq(&[tlv(6, EC_PUBLIC_KEY), tlv(6, P256)]),
            bits(&self.public_key),
        ]);
        let mut serial = self.serial;
        // Positive 16-octet integer with no redundant sign bits.
        let [first, ..] = &mut serial;
        *first = (*first & 0x7f).max(1);
        let issuer = self
            .issuer_der
            .clone()
            .unwrap_or_else(|| name(ROOT_CN));
        Ok(seq(&[
            tlv(0xa0, &tlv(2, &[2])),
            tlv(2, &serial),
            alg(),
            issuer,
            seq(&[time(self.start)?, time(self.end)?]),
            name(cn),
            spki,
            tlv(0xa3, &seq(&extensions)),
        ]))
    }
}
pub(crate) fn signed(tbs: Vec<u8>, signature: &[u8]) -> Vec<u8> {
    seq(&[tbs, alg(), bits(signature)])
}
