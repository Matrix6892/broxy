//! Pure Bitwarden v2 cryptography (PBKDF2/Argon2id, HKDF-Expand without Extract,
//! AES-256-CBC PKCS#7 + constant-time HMAC-SHA256) and WAL AES-256-GCM AEAD.

use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    digest::{SHA256, digest},
    hkdf::{HKDF_SHA256, KeyType, Prk},
    hmac::{self, HMAC_SHA256},
    pbkdf2::{self, PBKDF2_HMAC_SHA256},
};
use std::{fmt, num::NonZeroU32};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

/// Minimum PBKDF2 iteration count accepted by Bitwarden importer.
pub const MIN_PBKDF2_ITERATIONS: u32 = 100_000;
/// Maximum PBKDF2 iteration count accepted (anti-DoS bound).
pub const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;
/// Minimum Argon2id memory in MiB.
pub const MIN_ARGON2_MEMORY_MIB: u32 = 16;
/// Maximum Argon2id memory in MiB (anti-DoS bound <= 2048 MiB).
pub const MAX_ARGON2_MEMORY_MIB: u32 = 2048;
/// Minimum Argon2id iterations.
pub const MIN_ARGON2_ITERATIONS: u32 = 1;
/// Maximum Argon2id iterations (anti-DoS bound).
pub const MAX_ARGON2_ITERATIONS: u32 = 16;
/// Minimum Argon2id parallelism.
pub const MIN_ARGON2_PARALLELISM: u32 = 1;
/// Maximum Argon2id parallelism (anti-DoS bound).
pub const MAX_ARGON2_PARALLELISM: u32 = 16;
/// Maximum salt byte length.
pub const MAX_SALT_BYTES: usize = 256;

/// Cryptographic errors across Bitwarden v2 and WAL AEAD layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    KdfParamOutOfBounds,
    KdfFailed,
    HkdfFailed,
    MalformedEncString,
    MacMismatch,
    DecryptFailed,
    EncryptFailed,
    AeadAuthFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::KdfParamOutOfBounds => "KDF parameter outside safe bounds",
            Self::KdfFailed => "KDF execution failed",
            Self::HkdfFailed => "HKDF-Expand failed",
            Self::MalformedEncString => "malformed Bitwarden EncString type 2",
            Self::MacMismatch => "constant-time HMAC verification failed",
            Self::DecryptFailed => "AES-256-CBC PKCS#7 decryption failed",
            Self::EncryptFailed => "AES-256-CBC PKCS#7 encryption failed",
            Self::AeadAuthFailed => "AEAD authentication or decryption failed",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for CryptoError {}

/// Validated Bitwarden KDF configuration (DoS-bounded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfParams {
    Pbkdf2Sha256 {
        iterations: NonZeroU32,
    },
    Argon2id {
        iterations: u32,
        memory_mib: u32,
        parallelism: u32,
    },
}

impl KdfParams {
    /// Validates and constructs PBKDF2-HMAC-SHA256 parameters within anti-DoS bounds.
    pub fn pbkdf2(iterations: u32) -> Result<Self, CryptoError> {
        if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iterations) {
            return Err(CryptoError::KdfParamOutOfBounds);
        }
        let nz = NonZeroU32::new(iterations).ok_or(CryptoError::KdfParamOutOfBounds)?;
        Ok(Self::Pbkdf2Sha256 { iterations: nz })
    }

    /// Validates and constructs Argon2id parameters within anti-DoS bounds (`memory_mib <= 2048`).
    pub fn argon2id(
        iterations: u32,
        memory_mib: u32,
        parallelism: u32,
    ) -> Result<Self, CryptoError> {
        let iter_ok = (MIN_ARGON2_ITERATIONS..=MAX_ARGON2_ITERATIONS).contains(&iterations);
        let mem_ok = (MIN_ARGON2_MEMORY_MIB..=MAX_ARGON2_MEMORY_MIB).contains(&memory_mib);
        let par_ok = (MIN_ARGON2_PARALLELISM..=MAX_ARGON2_PARALLELISM).contains(&parallelism);
        if !iter_ok || !mem_ok || !par_ok {
            return Err(CryptoError::KdfParamOutOfBounds);
        }
        Ok(Self::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        })
    }
}

/// Stretched symmetric encryption and MAC keys derived via HKDF-Expand (strictly NO Extract).
pub struct StretchedKey {
    pub enc_key: Zeroizing<[u8; 32]>,
    pub mac_key: Zeroizing<[u8; 32]>,
}

/// Parsed Bitwarden type-2 EncString (`2.<b64_iv>|<b64_ct>|<b64_mac>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncString {
    pub iv: [u8; 16],
    pub ciphertext: Vec<u8>,
    pub mac: [u8; 32],
}

impl EncString {
    /// Parses a Bitwarden EncString, strictly requiring type `2` (AES-256-CBC + HMAC-SHA256).
    pub fn parse(raw: &str) -> Result<Self, CryptoError> {
        let body = raw
            .strip_prefix("2.")
            .ok_or(CryptoError::MalformedEncString)?;
        let mut parts = body.split('|');
        let iv_b64 = parts.next().ok_or(CryptoError::MalformedEncString)?;
        let ct_b64 = parts.next().ok_or(CryptoError::MalformedEncString)?;
        let mac_b64 = parts.next().ok_or(CryptoError::MalformedEncString)?;
        if parts.next().is_some() {
            return Err(CryptoError::MalformedEncString);
        }
        let iv_vec = B64
            .decode(iv_b64)
            .map_err(|_| CryptoError::MalformedEncString)?;
        let ciphertext = B64
            .decode(ct_b64)
            .map_err(|_| CryptoError::MalformedEncString)?;
        let mac_vec = B64
            .decode(mac_b64)
            .map_err(|_| CryptoError::MalformedEncString)?;
        let iv: [u8; 16] = iv_vec
            .try_into()
            .map_err(|_| CryptoError::MalformedEncString)?;
        let mac: [u8; 32] = mac_vec
            .try_into()
            .map_err(|_| CryptoError::MalformedEncString)?;
        if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
            return Err(CryptoError::MalformedEncString);
        }
        Ok(Self {
            iv,
            ciphertext,
            mac,
        })
    }

    /// Formats this EncString as authentic `2.<b64_iv>|<b64_ct>|<b64_mac>`.
    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "2.{}|{}|{}",
            B64.encode(self.iv),
            B64.encode(&self.ciphertext),
            B64.encode(self.mac)
        )
    }
}

/// Derives the 32-byte Bitwarden Master Key using PBKDF2-HMAC-SHA256 or Argon2id.
pub fn derive_master_key(
    password: &[u8],
    salt: &str,
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if salt.is_empty() || salt.len() > MAX_SALT_BYTES {
        return Err(CryptoError::KdfParamOutOfBounds);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    match params {
        KdfParams::Pbkdf2Sha256 { iterations } => {
            pbkdf2::derive(
                PBKDF2_HMAC_SHA256,
                iterations,
                salt.as_bytes(),
                password,
                out.as_mut(),
            );
        }
        KdfParams::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => {
            let salt_hash = digest(&SHA256, salt.as_bytes());
            let m_kib = memory_mib
                .checked_mul(1024)
                .ok_or(CryptoError::KdfParamOutOfBounds)?;
            let a2_params = argon2::Params::new(m_kib, iterations, parallelism, Some(32))
                .map_err(|_| CryptoError::KdfParamOutOfBounds)?;
            let argon = argon2::Argon2::new(
                argon2::Algorithm::Argon2id,
                argon2::Version::V0x13,
                a2_params,
            );
            argon
                .hash_password_into(password, salt_hash.as_ref(), out.as_mut())
                .map_err(|_| CryptoError::KdfFailed)?;
        }
    }
    Ok(out)
}

struct KeyLen32;
impl KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

/// Bitwarden `stretchKey`: RFC 5869 HKDF-Expand strictly WITHOUT Extract (`info = b"enc"`, `b"mac"`).
pub fn stretch_key(master_key: &[u8; 32]) -> Result<StretchedKey, CryptoError> {
    let prk = Prk::new_less_safe(HKDF_SHA256, master_key);
    let mut enc_key = Zeroizing::new([0u8; 32]);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    prk.expand(&[b"enc"], KeyLen32)
        .map_err(|_| CryptoError::HkdfFailed)?
        .fill(enc_key.as_mut())
        .map_err(|_| CryptoError::HkdfFailed)?;
    prk.expand(&[b"mac"], KeyLen32)
        .map_err(|_| CryptoError::HkdfFailed)?
        .fill(mac_key.as_mut())
        .map_err(|_| CryptoError::HkdfFailed)?;
    Ok(StretchedKey { enc_key, mac_key })
}

/// Computes `HMAC-SHA256(mac_key, iv || ciphertext)` and compares in constant time.
pub fn verify_enc_string_mac(enc: &EncString, mac_key: &[u8; 32]) -> Result<(), CryptoError> {
    let key = hmac::Key::new(HMAC_SHA256, mac_key);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(&enc.iv);
    ctx.update(&enc.ciphertext);
    let tag = ctx.sign();
    if bool::from(tag.as_ref().ct_eq(&enc.mac)) {
        Ok(())
    } else {
        Err(CryptoError::MacMismatch)
    }
}

/// Encrypts `plaintext` with AES-256-CBC PKCS#7 and authenticates `iv || ciphertext` with HMAC-SHA256.
pub fn encrypt_enc_string(
    plaintext: &[u8],
    iv: [u8; 16],
    keys: &StretchedKey,
) -> Result<EncString, CryptoError> {
    let pad_len = 16 - (plaintext.len() % 16);
    let total_len = plaintext
        .len()
        .checked_add(pad_len)
        .ok_or(CryptoError::EncryptFailed)?;
    let mut buf = Zeroizing::new(vec![0u8; total_len]);
    let prefix = buf
        .get_mut(..plaintext.len())
        .ok_or(CryptoError::EncryptFailed)?;
    prefix.copy_from_slice(plaintext);
    let ct_slice = Aes256CbcEnc::new(&(*keys.enc_key).into(), &iv.into())
        .encrypt_padded::<Pkcs7>(&mut buf, plaintext.len())
        .map_err(|_| CryptoError::EncryptFailed)?;
    let ciphertext = ct_slice.to_vec();
    let hmac_key = hmac::Key::new(HMAC_SHA256, keys.mac_key.as_slice());
    let mut ctx = hmac::Context::with_key(&hmac_key);
    ctx.update(&iv);
    ctx.update(&ciphertext);
    let tag = ctx.sign();
    let mac: [u8; 32] = tag
        .as_ref()
        .try_into()
        .map_err(|_| CryptoError::EncryptFailed)?;
    Ok(EncString {
        iv,
        ciphertext,
        mac,
    })
}

/// Verifies constant-time HMAC BEFORE decrypting `EncString` into a `Zeroizing<Vec<u8>>`.
pub fn decrypt_enc_string(
    enc: &EncString,
    keys: &StretchedKey,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    verify_enc_string_mac(enc, &keys.mac_key)?;
    let mut buf = Zeroizing::new(enc.ciphertext.clone());
    let plain_len = Aes256CbcDec::new(&(*keys.enc_key).into(), &enc.iv.into())
        .decrypt_padded::<Pkcs7>(&mut buf)
        .map_err(|_| CryptoError::DecryptFailed)?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

/// Seals `plaintext` with AES-256-GCM bound to `aad` and caller-supplied 12-byte `nonce`.
pub fn seal_aead(
    key: &[u8; 32],
    nonce: [u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| CryptoError::AeadAuthFailed)?;
    let aead_key = LessSafeKey::new(unbound);
    let mut in_out = Zeroizing::new(plaintext.to_vec());
    aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut *in_out,
        )
        .map_err(|_| CryptoError::AeadAuthFailed)?;
    Ok(in_out.to_vec())
}

/// Opens AES-256-GCM ciphertext verifying `aad` and authentication tag in constant time.
pub fn open_aead(
    key: &[u8; 32],
    nonce: [u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| CryptoError::AeadAuthFailed)?;
    let aead_key = LessSafeKey::new(unbound);
    let mut in_out = Zeroizing::new(ciphertext_and_tag.to_vec());
    let plain_len = aead_key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut in_out,
        )
        .map_err(|_| CryptoError::AeadAuthFailed)?
        .len();
    in_out.truncate(plain_len);
    Ok(in_out)
}
