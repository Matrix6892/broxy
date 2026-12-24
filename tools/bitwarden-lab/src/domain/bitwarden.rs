//! Bitwarden `passwordProtected` JSON v2 schema, strict envelope validation,
//! zeroizing decrypted payload structures, and authentic synthetic export builder.

use crate::domain::crypto::{
    CryptoError, EncString, KdfParams, decrypt_enc_string, derive_master_key, encrypt_enc_string,
    stretch_key, verify_enc_string_mac,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Maximum accepted raw Bitwarden JSON export size (16 MiB).
pub const MAX_EXPORT_BYTES: usize = 16 * 1024 * 1024;

/// Controls whether unencrypted plaintext JSON exports are permitted (default: Reject).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaintextPolicy {
    Reject,
    AllowExplicitOptIn,
}

/// Errors returned while parsing, validating, or decrypting a Bitwarden export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportError {
    InputTooLarge,
    MalformedJson,
    AccountRestricted,
    PlaintextRejected,
    UnsupportedKdfType,
    KdfParamOutOfBounds,
    InvalidValidationEncString,
    InvalidPasswordOrMac,
    InvalidDataEncString,
    Crypto(CryptoError),
}

impl fmt::Display for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge => f.write_str("export exceeds maximum allowed byte size"),
            Self::MalformedJson => f.write_str("malformed Bitwarden JSON"),
            Self::AccountRestricted => {
                f.write_str("account-restricted export (passwordProtected=false) rejected")
            }
            Self::PlaintextRejected => {
                f.write_str("unencrypted plaintext Bitwarden export rejected without opt-in")
            }
            Self::UnsupportedKdfType => f.write_str("unsupported Bitwarden kdfType"),
            Self::KdfParamOutOfBounds => f.write_str("KDF parameters outside anti-DoS bounds"),
            Self::InvalidValidationEncString => {
                f.write_str("missing or malformed encKeyValidation_DO_NOT_EDIT")
            }
            Self::InvalidPasswordOrMac => {
                f.write_str("wrong password or MAC failure on encKeyValidation_DO_NOT_EDIT")
            }
            Self::InvalidDataEncString => f.write_str("missing or malformed encrypted data field"),
            Self::Crypto(err) => write!(f, "crypto error: {err}"),
        }
    }
}

impl std::error::Error for ExportError {}

/// Bitwarden `passwordProtected` JSON v2 outer envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BitwardenEnvelope {
    pub encrypted: bool,
    #[serde(default)]
    pub password_protected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_iterations: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_memory: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_parallelism: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_type: Option<u8>,
    #[serde(
        default,
        rename = "encKeyValidation_DO_NOT_EDIT",
        skip_serializing_if = "Option::is_none"
    )]
    pub enc_key_validation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

/// Decrypted Bitwarden inner vault payload whose secret fields zeroize automatically on drop.
#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct InnerVaultPayload {
    #[serde(default)]
    #[zeroize(skip)]
    pub encrypted: bool,
    #[serde(default)]
    pub folders: Vec<InnerFolder>,
    #[serde(default)]
    pub items: Vec<InnerItem>,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct InnerFolder {
    pub id: String,
    pub name: String,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct InnerItem {
    pub id: String,
    #[serde(rename = "type")]
    #[zeroize(skip)]
    pub item_type: u8,
    #[serde(default)]
    pub folder_id: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub revision_date: Option<String>,
    #[serde(default)]
    pub password_history: Option<Vec<InnerPasswordHistory>>,
    #[serde(default)]
    pub login: Option<InnerLogin>,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct InnerPasswordHistory {
    pub last_used_date: String,
    pub password: String,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct InnerLogin {
    #[serde(default)]
    pub uris: Vec<InnerUri>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub totp: Option<String>,
    #[serde(default)]
    pub password_revision_date: Option<String>,
}

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct InnerUri {
    #[serde(default)]
    pub uri: Option<String>,
}

/// Builds an authentic Bitwarden `passwordProtected` JSON v2 export using caller-supplied IVs.
pub fn build_encrypted_export(
    payload: &InnerVaultPayload,
    master_password: &[u8],
    salt: &str,
    kdf: KdfParams,
    validation_uuid: &str,
    validation_iv: [u8; 16],
    data_iv: [u8; 16],
) -> Result<Vec<u8>, ExportError> {
    let master_key = derive_master_key(master_password, salt, kdf).map_err(ExportError::Crypto)?;
    let stretched = stretch_key(&master_key).map_err(ExportError::Crypto)?;
    let val_enc = encrypt_enc_string(validation_uuid.as_bytes(), validation_iv, &stretched)
        .map_err(ExportError::Crypto)?;
    let plain_json =
        Zeroizing::new(serde_json::to_vec(payload).map_err(|_| ExportError::MalformedJson)?);
    let data_enc =
        encrypt_enc_string(&plain_json, data_iv, &stretched).map_err(ExportError::Crypto)?;
    let (kdf_type, kdf_iterations, kdf_memory, kdf_parallelism) = match kdf {
        KdfParams::Pbkdf2Sha256 { iterations } => (0u8, iterations.get(), None, None),
        KdfParams::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => (1u8, iterations, Some(memory_mib), Some(parallelism)),
    };
    let envelope = BitwardenEnvelope {
        encrypted: true,
        password_protected: true,
        salt: Some(salt.to_owned()),
        kdf_iterations: Some(kdf_iterations),
        kdf_memory,
        kdf_parallelism,
        kdf_type: Some(kdf_type),
        enc_key_validation: Some(val_enc.encode()),
        data: Some(data_enc.encode()),
    };
    serde_json::to_vec(&envelope).map_err(|_| ExportError::MalformedJson)
}

/// Validates and decrypts a Bitwarden JSON export into `Zeroizing<Vec<u8>>`.
/// Constant-time verifies `encKeyValidation_DO_NOT_EDIT` BEFORE touching or parsing `data`.
pub fn decrypt_export_bytes(
    raw_json: &[u8],
    master_password: &[u8],
    plaintext_policy: PlaintextPolicy,
) -> Result<Zeroizing<Vec<u8>>, ExportError> {
    if raw_json.len() > MAX_EXPORT_BYTES {
        return Err(ExportError::InputTooLarge);
    }
    let env: BitwardenEnvelope =
        serde_json::from_slice(raw_json).map_err(|_| ExportError::MalformedJson)?;
    if !env.encrypted {
        return match plaintext_policy {
            PlaintextPolicy::Reject => Err(ExportError::PlaintextRejected),
            PlaintextPolicy::AllowExplicitOptIn => Ok(Zeroizing::new(raw_json.to_vec())),
        };
    }
    if !env.password_protected {
        return Err(ExportError::AccountRestricted);
    }
    let kdf = extract_kdf_params(&env)?;
    let salt = env
        .salt
        .as_deref()
        .ok_or(ExportError::KdfParamOutOfBounds)?;
    let val_raw = env
        .enc_key_validation
        .as_deref()
        .ok_or(ExportError::InvalidValidationEncString)?;
    let val_enc = EncString::parse(val_raw).map_err(|_| ExportError::InvalidValidationEncString)?;
    let master_key = derive_master_key(master_password, salt, kdf).map_err(map_kdf_err)?;
    let stretched = stretch_key(&master_key).map_err(ExportError::Crypto)?;

    // Constant-time MAC verification on encKeyValidation_DO_NOT_EDIT BEFORE inspecting `data`.
    verify_enc_string_mac(&val_enc, &stretched.mac_key)
        .map_err(|_| ExportError::InvalidPasswordOrMac)?;
    let _val_plain =
        decrypt_enc_string(&val_enc, &stretched).map_err(|_| ExportError::InvalidPasswordOrMac)?;

    let data_raw = env
        .data
        .as_deref()
        .ok_or(ExportError::InvalidDataEncString)?;
    let data_enc = EncString::parse(data_raw).map_err(|_| ExportError::InvalidDataEncString)?;
    decrypt_enc_string(&data_enc, &stretched).map_err(ExportError::Crypto)
}

fn extract_kdf_params(env: &BitwardenEnvelope) -> Result<KdfParams, ExportError> {
    let kdf_type = env.kdf_type.ok_or(ExportError::UnsupportedKdfType)?;
    let iterations = env.kdf_iterations.ok_or(ExportError::KdfParamOutOfBounds)?;
    match kdf_type {
        0 => KdfParams::pbkdf2(iterations).map_err(|_| ExportError::KdfParamOutOfBounds),
        1 => {
            let mem = env.kdf_memory.ok_or(ExportError::KdfParamOutOfBounds)?;
            let par = env
                .kdf_parallelism
                .ok_or(ExportError::KdfParamOutOfBounds)?;
            KdfParams::argon2id(iterations, mem, par).map_err(|_| ExportError::KdfParamOutOfBounds)
        }
        _ => Err(ExportError::UnsupportedKdfType),
    }
}

fn map_kdf_err(err: CryptoError) -> ExportError {
    match err {
        CryptoError::KdfParamOutOfBounds => ExportError::KdfParamOutOfBounds,
        CryptoError::KdfFailed
        | CryptoError::HkdfFailed
        | CryptoError::MalformedEncString
        | CryptoError::MacMismatch
        | CryptoError::DecryptFailed
        | CryptoError::EncryptFailed
        | CryptoError::AeadAuthFailed => ExportError::Crypto(err),
    }
}
