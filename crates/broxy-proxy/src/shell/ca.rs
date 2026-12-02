use std::{
    collections::VecDeque, fmt,
    fs::File,
    path::Path, sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    ProxyError,
    domain::{
        cert::{CertificateFields, Subject, signed},
        cert_der::{
            extract_p256_public_key_uncompressed, extract_subject_key_id, probe_dns_name_for_ca,
            strip_directory_name_constraints_inner, uncompressed_p256_spki_inner,
            validate_ca_root_der,
        },
        ec_point::parse_p256_pkcs8,
        pem::encode_pem,
    },
    shell::ca_dir::{self, entry_exists, publish, read_certificate, read_private_key},
};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use rustls::{
    RootCertStore, ServerConfig,
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
};
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use zeroize::Zeroizing;

pub const CA_CERT_FILENAME: &str = "root.pem";
pub(super) const KEY_FILE: &str = "root-key.pem";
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
fn key_from_parts(scalar: &[u8; 32], public: &[u8; 65]) -> Result<EcdsaKeyPair, ProxyError> {
    EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        scalar,
        public,
        &SystemRandom::new(),
    )
    .map_err(|_| crypto_error())
}
fn issue(
    subject: Subject,
    issuer_der: Option<Vec<u8>>,
    authority_id: Option<Vec<u8>>,
    public: &[u8],
    issuer: &EcdsaKeyPair,
    days: u64,
) -> Result<CertificateDer<'static>, ProxyError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| crypto_error())?
        .as_secs();
    let mut serial = [0; 16];
    SystemRandom::new()
        .fill(&mut serial)
        .map_err(|_| crypto_error())?;
    let fields = CertificateFields {
        issuer_der,
        subject,
        public_key: public.to_vec(),
        authority_id,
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

/// Local trust anchor. The private scalar has a single zeroizing owner.
pub struct CaAuthority {
    fingerprint: [u8; 32],
    cert: CertificateDer<'static>,
    issuer_der: Vec<u8>,
    authority_id: Option<Vec<u8>>,
    scalar: Zeroizing<[u8; 32]>,
    public_uncompressed: [u8; 65],
}
impl fmt::Debug for CaAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CaAuthority([redacted])")
    }
}
impl CaAuthority {
    pub fn generate() -> Result<Self, ProxyError> {
        let pkcs8 = key_bytes()?;
        let parsed = parse_p256_pkcs8(&pkcs8)?;
        let public = parsed.embedded_public.ok_or_else(crypto_error)?;
        Self::from_parts(parsed.scalar, public)
    }
    fn from_parts(scalar: Zeroizing<[u8; 32]>, public: [u8; 65]) -> Result<Self, ProxyError> {
        let pair = key_from_parts(&scalar, &public)?;
        let id = digest::digest(&digest::SHA256, pair.public_key().as_ref());
        let ski = id.as_ref().get(..20).ok_or_else(crypto_error)?.to_vec();
        let cert = issue(Subject::Root, None, Some(ski), pair.public_key().as_ref(), &pair, 3650)?;
        let (authority, _roots) = Self::assemble(scalar, public, cert)?;
        Ok(authority)
    }
    fn assemble(
        scalar: Zeroizing<[u8; 32]>,
        public_uncompressed: [u8; 65],
        cert: CertificateDer<'static>,
    ) -> Result<(Self, RootCertStore), ProxyError> {
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).map_err(|_| crypto_error())?;
        let issuer_der = roots.subjects().into_iter().next().ok_or_else(crypto_error)?.as_ref().to_vec();
        let authority_id = extract_subject_key_id(cert.as_ref());
        let fingerprint = digest::digest(&digest::SHA256, cert.as_ref())
            .as_ref()
            .try_into()
            .map_err(|_| crypto_error())?;
        Ok((Self { scalar, public_uncompressed, cert, issuer_der, authority_id, fingerprint }, roots))
    }
    fn assemble_verified(
        scalar: Zeroizing<[u8; 32]>,
        public_uncompressed: [u8; 65],
        cert: CertificateDer<'static>,
    ) -> Result<Self, ProxyError> {
        let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| crypto_error())?.as_secs();
        validate_ca_root_der(cert.as_ref(), i64::try_from(secs).map_err(|_| crypto_error())?)?;
        let (authority, roots) = Self::assemble(scalar, public_uncompressed, cert)?;
        verify_can_issue(&authority, roots)?;
        Ok(authority)
    }
    fn load_verified_pair(pkcs8: &[u8], cert: CertificateDer<'static>) -> Result<Self, ProxyError> {
        let cert_pub = extract_p256_public_key_uncompressed(cert.as_ref())?;
        let parsed = parse_p256_pkcs8(pkcs8)?;
        if let Some(emb) = parsed.embedded_public
            && emb != cert_pub
        {
            return Err(crypto_error());
        }
        let _signing_key = key_from_parts(&parsed.scalar, &cert_pub)?;
        Self::assemble_verified(parsed.scalar, cert_pub, cert)
    }
    pub fn certificate(&self) -> CertificateDer<'static> { self.cert.clone() }
    /// Canonical single-certificate PEM encoding of the validated root CA certificate.
    pub fn certificate_pem(&self) -> Result<Vec<u8>, ProxyError> { encode_pem("CERTIFICATE", self.cert.as_ref()) }

    /// Initialize or reload a private `0700` CA directory (`O_NOFOLLOW` final component;
    /// on Linux all child operations execute via `/proc/self/fd/<lock>` while locked).
    pub fn load_or_create(dir: &Path) -> Result<Self, ProxyError> {
        let lock = ca_dir::create_and_lock(dir)?;
        let base = ca_dir::locked_dir_path(&lock, dir);
        let authority = Self::load_or_create_in_locked(&lock, &base)?;
        drop(lock);
        Ok(authority)
    }

    /// Read-only verification and load of an existing private `0700` CA directory:
    /// validates `0700` dir, `0600` P-256 PKCS#8 PEM (uncompressed, compressed, or omitted
    /// `[1] publicKey`), strict single-section X.509 PEM, RFC 5280 §6.1.4(n) v3 CA constraints,
    /// validity window, key/cert match, and `NameConstraints`-aware leaf issuance.
    pub fn load_existing(dir: &Path) -> Result<Self, ProxyError> {
        let lock = ca_dir::open_and_lock_existing(dir)?;
        let base = ca_dir::locked_dir_path(&lock, dir);
        let pkcs8 = read_private_key(&base.join(KEY_FILE))?;
        let cert = read_certificate(&base.join(CA_CERT_FILENAME))?;
        let authority = Self::load_verified_pair(&pkcs8, cert)?;
        drop(lock);
        Ok(authority)
    }

    pub(super) fn load_or_create_in_locked(lock: &File, base: &Path) -> Result<Self, ProxyError> {
        let cert_path = base.join(CA_CERT_FILENAME);
        let key_path = base.join(KEY_FILE);
        if !entry_exists(&key_path)? {
            if entry_exists(&cert_path)? {
                return Err(crypto_error());
            }
            publish(&key_path, "PRIVATE KEY", &key_bytes()?)?;
        }
        let pkcs8 = read_private_key(&key_path)?;
        if !entry_exists(&cert_path)? {
            let parsed = parse_p256_pkcs8(&pkcs8)?;
            let public = parsed.embedded_public.ok_or_else(crypto_error)?;
            let authority = Self::from_parts(parsed.scalar, public)?;
            publish(&cert_path, "CERTIFICATE", authority.cert.as_ref())?;
            lock.sync_all().map_err(io_err)?;
            return Ok(authority);
        }
        let cert = read_certificate(&cert_path)?;
        Self::load_verified_pair(&pkcs8, cert)
    }
}
fn verify_can_issue(authority: &CaAuthority, mut roots: RootCertStore) -> Result<(), ProxyError> {
    let probe_host = probe_dns_name_for_ca(authority.cert.as_ref()).ok_or_else(crypto_error)?;
    if let Some(anchor) = roots.roots.first_mut() {
        anchor.subject_public_key_info =
            uncompressed_p256_spki_inner(&authority.public_uncompressed).into();
        anchor.name_constraints = anchor
            .name_constraints
            .as_ref()
            .and_then(|nc| strip_directory_name_constraints_inner(nc.as_ref()))
            .map(Into::into);
    }
    let verifier = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .map_err(|_| crypto_error())?;
    let leaf_bytes = key_bytes()?;
    let leaf_key = key(&leaf_bytes)?;
    let leaf_cert = issue(
        Subject::Leaf(probe_host.clone()),
        Some(authority.issuer_der.clone()),
        authority.authority_id.clone(),
        leaf_key.public_key().as_ref(),
        &key_from_parts(&authority.scalar, &authority.public_uncompressed)?,
        1,
    )?;
    let name = ServerName::try_from(probe_host).map_err(|_| crypto_error())?;
    verifier
        .verify_server_cert(&leaf_cert, &[], &name, &[], UnixTime::now())
        .map_err(|_| crypto_error())?;
    Ok(())
}
fn server_config(cert: CertificateDer<'static>, pkcs8: &[u8]) -> Result<ServerConfig, ProxyError> {
    let key = rustls::crypto::ring::sign::any_ecdsa_type(&PrivatePkcs8KeyDer::from(pkcs8).into())
        .map_err(|_| crypto_error())?;
    let certified = rustls::sign::CertifiedKey::new(vec![cert], key);
    certified.keys_match().map_err(|_| crypto_error())?;
    let resolver = rustls::sign::SingleCertAndKey::from(certified);
    Ok(ServerConfig::builder().with_no_client_auth().with_cert_resolver(Arc::new(resolver)))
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
            Some(authority.issuer_der.clone()),
            authority.authority_id.clone(),
            leaf.public_key().as_ref(),
            &key_from_parts(&authority.scalar, &authority.public_uncompressed)?,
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
