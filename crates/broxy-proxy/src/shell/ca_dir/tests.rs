use super::{create_and_lock, dir_fd_is_empty, locked_dir_path, repair_unreadable_created_dir};
use crate::shell::ca::{CA_CERT_FILENAME, CaAuthority, KEY_FILE};
use std::fs::{self, DirBuilder, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn create_dir_700(path: &Path) -> std::io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

struct ScratchDir {
    root: PathBuf,
    restricted: Vec<PathBuf>,
}
impl ScratchDir {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        for _ in 0..64 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("broxy-cadir-{tag}-{}-{seq}", std::process::id()));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
                    return Ok(Self {
                        root: path,
                        restricted: Vec::new(),
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err("could not allocate exclusive scratch directory".into())
    }
    fn track_restricted(&mut self, path: PathBuf) {
        self.restricted.push(path);
    }
}
impl Drop for ScratchDir {
    fn drop(&mut self) {
        for path in self.restricted.iter().rev() {
            let _res = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
        }
        let _res = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn dir_fd_emptiness_tracks_open_fd_after_pathname_swap() -> Result<(), Box<dyn std::error::Error>> {
    let mut scratch = ScratchDir::new("swap")?;
    let orig = scratch.root.join("orig");
    let moved = scratch.root.join("moved");
    let other = scratch.root.join("other");
    create_dir_700(&orig)?;
    fs::write(orig.join("file.pem"), b"foreign")?;
    scratch.track_restricted(orig.clone());
    fs::set_permissions(&orig, fs::Permissions::from_mode(0o500))?;
    create_dir_700(&other)?;
    let fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(&orig)?;
    scratch.track_restricted(moved.clone());
    fs::rename(&orig, &moved)?;
    fs::rename(&other, &orig)?;
    assert!(!dir_fd_is_empty(&fd)?);
    Ok(())
}

#[test]
fn unreadable_repair_rejects_nonempty_dir_and_restores_mode()
-> Result<(), Box<dyn std::error::Error>> {
    let mut scratch = ScratchDir::new("nonempty")?;
    let dir = scratch.root.join("ca");
    create_dir_700(&dir)?;
    fs::write(dir.join("a.pem"), b"a")?;
    fs::set_permissions(dir.join("a.pem"), fs::Permissions::from_mode(0o600))?;
    fs::write(dir.join("b.pem"), b"b")?;
    scratch.track_restricted(dir.clone());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000))?;
    let open_dir = || {
        // Intermediate mode must be 0500 (never 0700) so concurrent loaders reject it.
        assert_eq!(
            fs::symlink_metadata(&dir)?.permissions().mode() & 0o7777,
            0o500
        );
        assert!(create_and_lock(&dir).is_err());
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(&dir)
    };
    assert!(repair_unreadable_created_dir(&dir, 0o0700, open_dir).is_err());
    assert_eq!(
        fs::symlink_metadata(&dir)?.permissions().mode() & 0o7777,
        0o000
    );
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    assert_eq!(fs::read(dir.join("a.pem"))?, b"a");
    Ok(())
}

#[test]
fn unreadable_repair_rejects_inode_swap_and_restores_mode()
-> Result<(), Box<dyn std::error::Error>> {
    let mut scratch = ScratchDir::new("ino")?;
    let dir = scratch.root.join("ca");
    let decoy = scratch.root.join("decoy");
    create_dir_700(&dir)?;
    create_dir_700(&decoy)?;
    scratch.track_restricted(dir.clone());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000))?;
    let open_decoy = || {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(&decoy)
    };
    assert!(repair_unreadable_created_dir(&dir, 0o0700, open_decoy).is_err());
    assert_eq!(
        fs::symlink_metadata(&dir)?.permissions().mode() & 0o7777,
        0o000
    );
    Ok(())
}

#[test]
fn pem_publication_and_reload_stay_in_locked_dir_after_rename()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = ScratchDir::new("lockfd")?;
    let orig = scratch.root.join("ca");
    let moved = scratch.root.join("ca_moved");
    let decoy = scratch.root.join("decoy");
    create_dir_700(&decoy)?;
    let lock = create_and_lock(&orig)?;
    fs::rename(&orig, &moved)?;
    fs::rename(&decoy, &orig)?;
    let locked_path = locked_dir_path(&lock, &orig);
    let first = CaAuthority::load_or_create_in_locked(&lock, &locked_path)?;
    let second = CaAuthority::load_or_create_in_locked(&lock, &locked_path)?;
    drop(lock);
    assert_eq!(first.certificate(), second.certificate());
    assert!(moved.join(KEY_FILE).is_file() && moved.join(CA_CERT_FILENAME).is_file());
    assert!(fs::read_dir(&orig)?.next().is_none());
    Ok(())
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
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

fn build_self_signed_ec_ca(
    alg: &'static ring::signature::EcdsaSigningAlgorithm,
    curve_oid: &[u8],
    sig_oid: &[u8],
    cn: &str,
    is_ca: bool,
    not_after_utc: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    use ring::{rand::SystemRandom, signature::{EcdsaKeyPair, KeyPair}};
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).map_err(|_| "ec keygen failed")?;
    let pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).map_err(|_| "ec parse failed")?;
    let sig_alg = der_tlv(0x30, &der_tlv(6, sig_oid));
    let dn = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &[der_tlv(6, &[85, 4, 3]), der_tlv(12, cn.as_bytes())].concat())));
    let mut pub_bits = vec![0];
    pub_bits.extend_from_slice(pair.public_key().as_ref());
    let spki = der_tlv(0x30, &[
        der_tlv(0x30, &[der_tlv(6, &[42, 134, 72, 206, 61, 2, 1]), der_tlv(6, curve_oid)].concat()),
        der_tlv(3, &pub_bits),
    ].concat());
    let validity = der_tlv(0x30, &[der_tlv(23, b"200101000000Z"), der_tlv(23, not_after_utc)].concat());
    let bc_inner = if is_ca { der_tlv(0x30, &der_tlv(1, &[255])) } else { der_tlv(0x30, &[]) };
    let bc = der_tlv(0x30, &[der_tlv(6, &[85, 29, 19]), der_tlv(1, &[255]), der_tlv(4, &bc_inner)].concat());
    let ski = der_tlv(0x30, &[der_tlv(6, &[85, 29, 14]), der_tlv(4, &der_tlv(4, &[0x11; 20]))].concat());
    let tbs = der_tlv(0x30, &[
        der_tlv(0xa0, &der_tlv(2, &[2])), der_tlv(2, &[1]), sig_alg.clone(),
        dn.clone(), validity, dn, spki, der_tlv(0xa3, &der_tlv(0x30, &[bc, ski].concat())),
    ].concat());
    let sig = pair.sign(&rng, &tbs).map_err(|_| "ec sign failed")?;
    let mut sig_bits = vec![0];
    sig_bits.extend_from_slice(sig.as_ref());
    let cert_der = der_tlv(0x30, &[tbs, sig_alg, der_tlv(3, &sig_bits)].concat());
    Ok((
        crate::domain::pem::encode_pem("PRIVATE KEY", pkcs8.as_ref())?,
        crate::domain::pem::encode_pem("CERTIFICATE", &cert_der)?,
    ))
}

#[test]
fn load_existing_rejects_p384_ca_and_accepts_p256_for_signer()
-> Result<(), Box<dyn std::error::Error>> {
    use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection};
    use rustls_pki_types::ServerName;
    use std::sync::Arc;

    let scratch = ScratchDir::new("ca-curves")?;
    // 1. Deterministic pure-Rust P-384 CA (no openssl binary required): rejected by BOTH load_existing and load_or_create.
    let p384_dir = scratch.root.join("p384");
    create_dir_700(&p384_dir)?;
    let (p384_key, p384_cert) = build_self_signed_ec_ca(
        &ring::signature::ECDSA_P384_SHA384_ASN1_SIGNING,
        &[43, 129, 4, 0, 34],
        &[42, 134, 72, 206, 61, 4, 3, 3],
        "P384 Test CA",
        true,
        b"491231235959Z",
    )?;
    fs::write(p384_dir.join(KEY_FILE), &p384_key)?;
    fs::set_permissions(p384_dir.join(KEY_FILE), fs::Permissions::from_mode(0o600))?;
    fs::write(p384_dir.join(CA_CERT_FILENAME), &p384_cert)?;
    fs::set_permissions(p384_dir.join(CA_CERT_FILENAME), fs::Permissions::from_mode(0o600))?;
    assert!(CaAuthority::load_existing(&p384_dir).is_err(), "load_existing must reject P-384");
    assert!(CaAuthority::load_or_create(&p384_dir).is_err(), "load_or_create must reject P-384");

    // 2. Custom-subject P-256 CA completes an in-memory rustls TLS handshake with CaSigner.
    let custom_dir = scratch.root.join("custom_p256");
    create_dir_700(&custom_dir)?;
    let (c_key, c_cert) = build_self_signed_ec_ca(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &[42, 134, 72, 206, 61, 3, 1, 7],
        &[42, 134, 72, 206, 61, 4, 3, 2],
        "Custom Corp External Root CA",
        true,
        b"491231235959Z",
    )?;
    fs::write(custom_dir.join(KEY_FILE), &c_key)?;
    fs::set_permissions(custom_dir.join(KEY_FILE), fs::Permissions::from_mode(0o600))?;
    fs::write(custom_dir.join(CA_CERT_FILENAME), &c_cert)?;
    fs::set_permissions(custom_dir.join(CA_CERT_FILENAME), fs::Permissions::from_mode(0o600))?;
    let ca = CaAuthority::load_existing(&custom_dir)?;
    let mut signer = crate::CaSigner::new();
    let server_cfg = signer.config_for(&ca, "example.test")?;
    let mut roots = RootCertStore::empty();
    roots.add(ca.certificate())?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let mut client = ClientConnection::new(client_cfg, ServerName::try_from("example.test")?)?;
    let mut server = ServerConnection::new(server_cfg)?;
    let mut buf = Vec::new();
    for _ in 0..8 {
        buf.clear();
        client.write_tls(&mut buf)?;
        if !buf.is_empty() {
            server.read_tls(&mut buf.as_slice())?;
            server.process_new_packets()?;
        }
        buf.clear();
        server.write_tls(&mut buf)?;
        if !buf.is_empty() {
            client.read_tls(&mut buf.as_slice())?;
            client.process_new_packets()?;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking(), "TLS handshake must succeed for custom-subject CA");

    // 3. Multi-cert and truncated-PEM root.pem rejected by both load_existing and load_or_create.
    let mut multi = c_cert.clone();
    multi.extend_from_slice(&c_cert);
    fs::write(custom_dir.join(CA_CERT_FILENAME), &multi)?;
    assert!(CaAuthority::load_existing(&custom_dir).is_err());
    assert!(CaAuthority::load_or_create(&custom_dir).is_err());
    let mut trunc = c_cert.clone();
    trunc.extend_from_slice(b"-----BEGIN CERTIFICATE-----\nAAAA\n");
    fs::write(custom_dir.join(CA_CERT_FILENAME), &trunc)?;
    assert!(CaAuthority::load_existing(&custom_dir).is_err());
    assert!(CaAuthority::load_or_create(&custom_dir).is_err());

    // 4. Trust bundle validator rejects invalid X.509 DER and accepts controlled multi-cert bundles.
    let second_ca = CaAuthority::generate()?;
    let mut bundle = ca.certificate_pem()?;
    bundle.extend_from_slice(&second_ca.certificate_pem()?);
    crate::verify_roots_pem(&bundle)?;
    crate::verify_trust_bundle_pem(&bundle, ca.certificate().as_ref(), false)?;
    let mut bad_der = ca.certificate_pem()?;
    bad_der.extend_from_slice(b"-----BEGIN CERTIFICATE-----\nbm90LXg1MDk=\n-----END CERTIFICATE-----\n");
    assert!(crate::verify_trust_bundle_pem(&bad_der, ca.certificate().as_ref(), false).is_err());
    assert!(crate::verify_trust_bundle_pem(&ca.certificate_pem()?, ca.certificate().as_ref(), true).is_ok());

    // 5. Rejects v3 non-CA (CA:FALSE) and expired P-256 certificates at load time.
    for (label, is_ca, not_after) in [("non_ca", false, b"491231235959Z".as_slice()), ("expired", true, b"210101000000Z".as_slice())] {
        let dir = scratch.root.join(label);
        create_dir_700(&dir)?;
        let (k, c) = build_self_signed_ec_ca(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &[42, 134, 72, 206, 61, 3, 1, 7],
            &[42, 134, 72, 206, 61, 4, 3, 2],
            "Invalid Root",
            is_ca,
            not_after,
        )?;
        fs::write(dir.join(KEY_FILE), &k)?;
        fs::set_permissions(dir.join(KEY_FILE), fs::Permissions::from_mode(0o600))?;
        fs::write(dir.join(CA_CERT_FILENAME), &c)?;
        fs::set_permissions(dir.join(CA_CERT_FILENAME), fs::Permissions::from_mode(0o600))?;
        assert!(CaAuthority::load_existing(&dir).is_err(), "{label} must be rejected");
    }
    Ok(())
}
