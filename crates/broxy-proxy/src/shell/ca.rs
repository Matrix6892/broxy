use std::collections::VecDeque;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::{
    ProxyError,
    domain::cert::{CertificateFields, Subject, signed},
};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject};
use zeroize::Zeroizing;

pub const CA_CERT_FILENAME: &str = "root.pem";
const KEY_FILE: &str = "root-key.pem";
fn crypto_error() -> ProxyError {
    ProxyError::Io("certificate or private key operation failed".into())
}
fn io_err(err: std::io::Error) -> ProxyError {
    ProxyError::Io(err.to_string())
}
fn key_bytes() -> Result<Zeroizing<Vec<u8>>, ProxyError> {
    let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .map_err(|_| crypto_error())?;
    Ok(Zeroizing::new(der.as_ref().to_vec()))
}
fn key(bytes: &[u8]) -> Result<EcdsaKeyPair, ProxyError> {
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, bytes, &SystemRandom::new())
        .map_err(|_| crypto_error())
}
fn issue(
    subject: Subject,
    public: &[u8],
    issuer: &EcdsaKeyPair,
    days: u64,
) -> Result<CertificateDer<'static>, ProxyError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| crypto_error())?
        .as_secs();
    let id = digest::digest(&digest::SHA256, issuer.public_key().as_ref());
    let mut serial = [0; 16];
    SystemRandom::new()
        .fill(&mut serial)
        .map_err(|_| crypto_error())?;
    let fields = CertificateFields {
        subject,
        public_key: public.to_vec(),
        authority_id: id.as_ref().get(..20).ok_or_else(crypto_error)?.to_vec(),
        serial,
        start: now.saturating_sub(300),
        end: now + days * 86400,
    };
    let tbs = fields.tbs()?;
    let signature = issuer
        .sign(&SystemRandom::new(), &tbs)
        .map_err(|_| crypto_error())?;
    Ok(signed(tbs, signature.as_ref()).into())
}

/// Local trust anchor. The PKCS#8 bytes have a single zeroizing owner.
pub struct CaAuthority {
    fingerprint: [u8; 32],
    cert: CertificateDer<'static>,
    pkcs8: Zeroizing<Vec<u8>>,
}
impl fmt::Debug for CaAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CaAuthority([redacted])")
    }
}
impl CaAuthority {
    pub fn generate() -> Result<Self, ProxyError> {
        Self::from_key(key_bytes()?)
    }
    fn from_key(pkcs8: Zeroizing<Vec<u8>>) -> Result<Self, ProxyError> {
        let pair = key(&pkcs8)?;
        let cert = issue(Subject::Root, pair.public_key().as_ref(), &pair, 3650)?;
        Self::assemble(pkcs8, cert)
    }
    fn assemble(
        pkcs8: Zeroizing<Vec<u8>>,
        cert: CertificateDer<'static>,
    ) -> Result<Self, ProxyError> {
        let digest = digest::digest(&digest::SHA256, cert.as_ref());
        let fingerprint = digest.as_ref().try_into().map_err(|_| crypto_error())?;
        Ok(Self {
            pkcs8,
            cert,
            fingerprint,
        })
    }
    pub fn certificate(&self) -> CertificateDer<'static> {
        self.cert.clone()
    }

    /// Initialize or reload a private CA directory. A directory lock serializes publishers.
    pub fn load_or_create(dir: &Path) -> Result<Self, ProxyError> {
        match DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(io_err(e)),
        }
        let lock = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(dir)
            .map_err(io_err)?;
        if lock.metadata().map_err(io_err)?.permissions().mode() & 0o777 != 0o700 {
            return Err(crypto_error());
        }
        lock.lock().map_err(io_err)?;
        let cert_path = dir.join(CA_CERT_FILENAME);
        let key_path = dir.join(KEY_FILE);
        if !key_path.try_exists().map_err(io_err)? {
            if cert_path.try_exists().map_err(io_err)? {
                return Err(crypto_error());
            }
            publish(&key_path, "PRIVATE KEY", &key_bytes()?)?;
        }
        let mut input = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(key_path)
            .map_err(io_err)?;
        let metadata = input.metadata().map_err(io_err)?;
        if !metadata.is_file()
            || metadata.permissions().mode() & 0o777 != 0o600
            || metadata.len() > 4096
        {
            return Err(crypto_error());
        }
        let mut pem = Zeroizing::new(Vec::with_capacity(4096));
        input.read_to_end(&mut pem).map_err(io_err)?;
        let parsed =
            Zeroizing::new(PrivatePkcs8KeyDer::from_pem_slice(&pem).map_err(|_| crypto_error())?);
        let pkcs8 = Zeroizing::new(parsed.secret_pkcs8_der().to_vec());
        if !cert_path.try_exists().map_err(io_err)? {
            let authority = Self::from_key(pkcs8)?;
            publish(&cert_path, "CERTIFICATE", authority.cert.as_ref())?;
            lock.sync_all().map_err(io_err)?;
            return Ok(authority);
        }
        let cert = CertificateDer::from_pem_file(cert_path).map_err(|_| crypto_error())?;
        certified_key(cert.clone(), &pkcs8)?;
        Self::assemble(pkcs8, cert)
    }
}
// Publish a complete PEM by rename while holding the CA directory lock.
fn publish(path: &Path, label: &str, der: &[u8]) -> Result<(), ProxyError> {
    let tmp = path.with_extension("pending");
    // A previous publisher can leave this reserved staging name only before rename.
    // The caller holds the directory lock, so it cannot belong to a live publisher.
    match fs::remove_file(&tmp) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(io_err(e)),
    }
    let mut file = OpenOptions::new()
        .mode(0o600)
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(io_err)?;
    let result = write_pem(&mut file, label, der)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        let _removed = fs::remove_file(tmp);
    }
    result.map_err(io_err)
}
fn write_pem(file: &mut File, label: &str, der: &[u8]) -> std::io::Result<()> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let symbol = |index: usize| {
        ALPHABET.get(index).copied().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid base64 digit")
        })
    };
    writeln!(file, "-----BEGIN {label}-----")?;
    for row in der.chunks(48) {
        let mut line = Zeroizing::new(Vec::with_capacity(65));
        for triplet in row.chunks(3) {
            let Some(&first) = triplet.first() else {
                continue;
            };
            let a = usize::from(first);
            let b = usize::from(triplet.get(1).copied().unwrap_or(0));
            let c = usize::from(triplet.get(2).copied().unwrap_or(0));
            line.push(symbol(a >> 2)?);
            line.push(symbol((a & 3) << 4 | b >> 4)?);
            line.push(if triplet.len() > 1 {
                symbol((b & 15) << 2 | c >> 6)?
            } else {
                b'='
            });
            line.push(if triplet.len() > 2 {
                symbol(c & 63)?
            } else {
                b'='
            });
        }
        line.push(b'\n');
        file.write_all(&line)?;
    }
    writeln!(file, "-----END {label}-----")
}
fn certified_key(
    cert: CertificateDer<'static>,
    pkcs8: &[u8],
) -> Result<rustls::sign::CertifiedKey, ProxyError> {
    let key = rustls::crypto::ring::sign::any_ecdsa_type(&PrivatePkcs8KeyDer::from(pkcs8).into())
        .map_err(|_| crypto_error())?;
    let certified = rustls::sign::CertifiedKey::new(vec![cert], key);
    certified.keys_match().map_err(|_| crypto_error())?;
    Ok(certified)
}
fn server_config(cert: CertificateDer<'static>, pkcs8: &[u8]) -> Result<ServerConfig, ProxyError> {
    let resolver = rustls::sign::SingleCertAndKey::from(certified_key(cert, pkcs8)?);
    Ok(ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver)))
}

/// One bounded least-recently-used cache per HTTP worker.
#[derive(Default)]
pub struct CaSigner {
    issuer: Option<[u8; 32]>,
    cache: VecDeque<(String, Instant, Arc<ServerConfig>)>,
}
impl CaSigner {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn config_for(
        &mut self,
        authority: &CaAuthority,
        host: &str,
    ) -> Result<Arc<ServerConfig>, ProxyError> {
        if self.issuer != Some(authority.fingerprint) {
            self.cache.clear();
            self.issuer = Some(authority.fingerprint);
        }
        if let Some(index) = self
            .cache
            .iter()
            .position(|(name, _, _)| name.eq_ignore_ascii_case(host))
            && let Some(entry) = self.cache.remove(index)
            && entry.1.elapsed() < Duration::from_secs(6 * 86400)
        {
            let config = Arc::clone(&entry.2);
            self.cache.push_front(entry);
            return Ok(config);
        }
        let bytes = key_bytes()?;
        let leaf = key(&bytes)?;
        let cert = issue(
            Subject::Leaf(host.into()),
            leaf.public_key().as_ref(),
            &key(&authority.pkcs8)?,
            7,
        )?;
        let config = Arc::new(server_config(cert, &bytes)?);
        if self.cache.len() >= 256 {
            self.cache.pop_back();
        }
        self.cache
            .push_front((host.to_owned(), Instant::now(), Arc::clone(&config)));
        Ok(config)
    }
}
