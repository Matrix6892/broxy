use broxy_proxy::{CA_CERT_FILENAME, CaAuthority, CaSigner};
use proptest::prelude::*;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection};
use rustls_pki_types::ServerName;
use std::{
    fs,
    io::Cursor,
    net::{Ipv4Addr, Ipv6Addr},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    sync::Arc,
    time::Instant,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
fn handshake(ca: &CaAuthority, host: String) -> TestResult<Vec<u8>> {
    let mut roots = RootCertStore::empty();
    roots.add(ca.certificate())?;
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut signer = CaSigner::new();
    let mut server = ServerConnection::new(signer.config_for(ca, &host)?)?;
    let mut client = ClientConnection::new(Arc::new(config), ServerName::try_from(host)?)?;
    for _ in 0..8 {
        let mut buf = Vec::new();
        client.write_tls(&mut buf)?;
        server.read_tls(&mut Cursor::new(buf))?;
        server.process_new_packets()?;
        let mut buf = Vec::new();
        server.write_tls(&mut buf)?;
        client.read_tls(&mut Cursor::new(buf))?;
        client.process_new_packets()?;
        if !client.is_handshaking() && !server.is_handshaking() {
            let leaf = client
                .peer_certificates()
                .and_then(|chain| chain.first())
                .ok_or("missing leaf")?;
            return Ok(leaf.to_vec());
        }
    }
    Err("handshake did not finish".into())
}
proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    fn dns_and_ip_leaf_identity(label in "[a-z][a-z0-9]{0,50}",v4 in any::<u32>(),v6 in any::<u128>()){
        let ca=CaAuthority::generate()?;
        for name in [format!("{label}.{label}.example.test"),Ipv4Addr::from(v4).to_string(),Ipv6Addr::from(v6).to_string()] {
            prop_assert!(handshake(&ca,name).is_ok());
        }
    }
}
#[test]
fn private_reload_and_openssl() -> TestResult {
    let guard = ExclusiveTempDir::new("broxy-1b-ca")?;
    let dir = guard.0.join("ca");
    let ca = CaAuthority::load_or_create(&dir)?;
    let again = CaAuthority::load_or_create(&dir)?;
    assert_eq!(ca.certificate(), again.certificate());
    assert_eq!(fs::metadata(&dir)?.permissions().mode() & 0o777, 0o700);
    assert_eq!(
        fs::metadata(dir.join("root-key.pem"))?.permissions().mode() & 0o777,
        0o600
    );
    let cert = dir.join(CA_CERT_FILENAME);
    let result = std::process::Command::new("openssl")
        .args(["x509", "-noout", "-text", "-in"])
        .arg(&cert)
        .output();
    match result {
        Ok(output) => {
            assert!(output.status.success());
            assert!(String::from_utf8(output.stdout)?.contains("CA:TRUE, pathlen:0"));
            let der = dir.join("leaf.der");
            fs::write(&der, handshake(&ca, "fixture.test".into())?)?;
            ensure_owner_rw(&der)?;
            let output = std::process::Command::new("openssl")
                .args(["x509", "-noout", "-text", "-inform", "DER", "-in"])
                .arg(&der)
                .output()?;
            assert!(output.status.success());
            let text = String::from_utf8(output.stdout)?;
            assert!(text.contains("DNS:fixture.test"));
            assert!(text.contains("TLS Web Server Authentication"));
            fs::remove_file(der)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    fs::set_permissions(dir.join("root-key.pem"), fs::Permissions::from_mode(0o644))?;
    assert!(CaAuthority::load_or_create(&dir).is_err());
    Ok(())
}
#[test]
fn timing_sample() -> TestResult {
    let ca = CaAuthority::generate()?;
    let mut signer = CaSigner::new();
    let policy = broxy_proxy::ToolGuardPolicy::default();
    let envelope=br#"{"choices":[{"message":{"tool_calls":[{"function":{"name":"bash","arguments":"{\"command\":\"pwd\"}"}}]}}]}"#;
    let mut fresh = Vec::new();
    let mut hits = Vec::new();
    let mut guards = Vec::new();
    for i in 0..256 {
        let name = format!("fixture{i}.example.test");
        let now = Instant::now();
        let first = signer.config_for(&ca, &name)?;
        fresh.push(now.elapsed());
        let now = Instant::now();
        let cached = signer.config_for(&ca, &name)?;
        hits.push(now.elapsed());
        assert!(Arc::ptr_eq(&first, &cached));
        let now = Instant::now();
        let filtered = policy.filter_json(envelope.to_vec())?;
        guards.push(now.elapsed());
        assert_eq!(filtered, envelope);
    }
    for (label, mut times) in [("leaf", fresh), ("hit", hits), ("JSON firewall", guards)] {
        times.sort();
        println!("{label} n=256 median={:?} p99={:?}", times[128], times[253]);
    }
    Ok(())
}

fn ensure_owner_rw(path: &std::path::Path) -> Result<(), std::io::Error> {
    if (fs::metadata(path)?.permissions().mode() & 0o600) != 0o600 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

struct ExclusiveTempDir(std::path::PathBuf);
impl ExclusiveTempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let base = std::env::temp_dir();
        for _ in 0..1024 {
            let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = base.join(format!("{prefix}-{}-{n}", std::process::id()));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    if (fs::metadata(&path)?.permissions().mode() & 0o777) != 0o700 {
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
                    }
                    return Ok(Self(path));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "temp dir exhausted"))
    }
}
impl Drop for ExclusiveTempDir {
    fn drop(&mut self) {
        if let Ok(meta) = fs::metadata(&self.0)
            && (meta.permissions().mode() & 0o777) != 0o700
        {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn strip_ec_pkcs8_public_key(pkcs8_der: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    // Re-wrap inner ECPrivateKey without optional [1] publicKey (RFC 5915 §3) into PKCS#8 v1.
    let raw_idx = pkcs8_der
        .windows(4)
        .position(|w| w == [0x02, 0x01, 0x01, 0x04])
        .ok_or("ECPrivateKey marker not found")?;
    let scalar_len = usize::from(*pkcs8_der.get(raw_idx + 4).ok_or("missing len")?);
    let scalar = pkcs8_der
        .get(raw_idx + 5..raw_idx + 5 + scalar_len)
        .ok_or("missing scalar")?;
    let mut ec = vec![0x30, u8::try_from(5 + scalar.len())?, 0x02, 0x01, 0x01, 0x04, u8::try_from(scalar.len())?];
    ec.extend_from_slice(scalar);
    let mut body = vec![
        0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 42, 134, 72, 206, 61, 2, 1,
        0x06, 0x08, 42, 134, 72, 206, 61, 3, 1, 7, 0x04, u8::try_from(ec.len())?,
    ];
    body.extend_from_slice(&ec);
    let mut out = vec![0x30, u8::try_from(body.len())?];
    out.extend_from_slice(&body);
    Ok(out)
}

struct DerTlv<'a> {
    tag: u8,
    full: &'a [u8],
    body: &'a [u8],
    tail: &'a [u8],
}

fn der_next(input: &[u8]) -> TestResult<DerTlv<'_>> {
    let (&tag, rest) = input.split_first().ok_or("truncated DER tag")?;
    let (&lb, rest) = rest.split_first().ok_or("truncated DER len")?;
    let (len, body_and_tail) = if lb < 0x80 {
        (usize::from(lb), rest)
    } else {
        let n = usize::from(lb & 0x7f);
        let (len_bytes, after_len) = rest.split_at_checked(n).ok_or("truncated DER len bytes")?;
        if n == 0 || n > 4 {
            return Err("invalid DER length".into());
        }
        let mut v: usize = 0;
        for &b in len_bytes {
            v = v.checked_mul(256).and_then(|x| x.checked_add(usize::from(b))).ok_or("len overflow")?;
        }
        (v, after_len)
    };
    let (body, tail) = body_and_tail.split_at_checked(len).ok_or("truncated DER value")?;
    let total = input.len().checked_sub(tail.len()).ok_or("length underflow")?;
    Ok(DerTlv { tag, full: input.get(..total).ok_or("slice out of bounds")?, body, tail })
}

fn extract_tbs_spki(cert_der: &[u8]) -> TestResult<&[u8]> {
    let cert = der_next(cert_der)?;
    if cert.tag != 0x30 || !cert.tail.is_empty() {
        return Err("invalid Certificate SEQUENCE".into());
    }
    let tbs = der_next(cert.body)?;
    if tbs.tag != 0x30 {
        return Err("invalid TBSCertificate SEQUENCE".into());
    }
    let mut cur = tbs.body;
    if cur.first() == Some(&0xa0) {
        cur = der_next(cur)?.tail;
    }
    for expected in [0x02u8, 0x30, 0x30, 0x30, 0x30] {
        let field = der_next(cur)?;
        if field.tag != expected {
            return Err(format!("unexpected TBSCertificate field tag {:#x}", field.tag).into());
        }
        cur = field.tail;
    }
    let spki = der_next(cur)?;
    if spki.tag != 0x30 {
        return Err("invalid subjectPublicKeyInfo SEQUENCE".into());
    }
    Ok(spki.full)
}

#[test]
fn load_existing_supports_compressed_p256_and_directory_name_exclusion() -> TestResult {
    let guard = ExclusiveTempDir::new("broxy-r21-ca")?;
    let dir = &guard.0;
    assert_eq!(fs::metadata(dir)?.permissions().mode() & 0o777, 0o700);
    let ec = dir.join("ec.pem");
    let key = dir.join("root-key.pem");
    let key_der = dir.join("root-key.der");
    let key_nopub_der = dir.join("root-key-nopub.der");
    let pub_comp = dir.join("pub-comp.pem");
    let csr = dir.join("req.csr");
    let cert = dir.join(CA_CERT_FILENAME);
    let cfg = dir.join("ca.cnf");
    let run_ssl = |args: &[&str]| -> Result<std::process::Output, std::io::Error> {
        std::process::Command::new("openssl").args(args).output()
    };
    let Ok(out) = run_ssl(&["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", &ec.to_string_lossy()]) else {
        return Ok(());
    };
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    ensure_owner_rw(&ec)?;
    for (args, out_file) in [
        (&["pkcs8", "-topk8", "-nocrypt", "-in", &ec.to_string_lossy(), "-out", &key.to_string_lossy()][..], &key),
        (&["ec", "-in", &ec.to_string_lossy(), "-pubout", "-conv_form", "compressed", "-out", &pub_comp.to_string_lossy()][..], &pub_comp),
        (&["req", "-new", "-key", &key.to_string_lossy(), "-subj", "/CN=Compressed Excluded Root", "-out", &csr.to_string_lossy()][..], &csr),
    ] {
        let res = run_ssl(args)?;
        assert!(res.status.success(), "{}", String::from_utf8_lossy(&res.stderr));
        ensure_owner_rw(out_file)?;
    }
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
    fs::write(&cfg, concat!(
        "[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n",
        "nameConstraints=critical,excluded;dirName:excl_dn\n[excl_dn]\nO=Unrelated\n"
    ))?;
    ensure_owner_rw(&cfg)?;
    let sign = run_ssl(&[
        "x509", "-req", "-in", &csr.to_string_lossy(), "-signkey", &key.to_string_lossy(),
        "-force_pubkey", &pub_comp.to_string_lossy(), "-extfile", &cfg.to_string_lossy(),
        "-extensions", "v3", "-days", "30", "-out", &cert.to_string_lossy(),
    ])?;
    assert!(sign.status.success(), "{}", String::from_utf8_lossy(&sign.stderr));
    ensure_owner_rw(&cert)?;
    // Verify exact TBSCertificate.subjectPublicKeyInfo encodes a 33-byte compressed P-256 point (0x02 or 0x03).
    let cert_der = run_ssl(&["x509", "-in", &cert.to_string_lossy(), "-outform", "DER"])?;
    assert!(cert_der.status.success());
    const COMP_P256_SPKI_PREFIX: &[u8] = &[
        0x30, 0x39, 0x30, 0x13, 0x06, 0x07, 42, 134, 72, 206, 61, 2, 1,
        0x06, 0x08, 42, 134, 72, 206, 61, 3, 1, 7, 0x03, 0x22, 0x00,
    ];
    let spki = extract_tbs_spki(&cert_der.stdout)?;
    assert_eq!(spki.len(), 59, "expected 59-byte compressed P-256 SPKI");
    assert!(spki.starts_with(COMP_P256_SPKI_PREFIX), "unexpected SPKI header");
    assert!(matches!(spki.get(COMP_P256_SPKI_PREFIX.len()), Some(0x02 | 0x03)));

    // 1. Uncompressed PKCS#8 + compressed P-256 cert + excluded O=Unrelated.
    assert!(!CaAuthority::load_existing(dir)?.certificate().as_ref().is_empty());

    // 2. Compressed PKCS#8 (`openssl pkey -ec_conv_form compressed`) + same compressed cert.
    let comp_pkcs8 = run_ssl(&["pkey", "-in", &ec.to_string_lossy(), "-ec_conv_form", "compressed", "-out", &key.to_string_lossy()])?;
    assert!(comp_pkcs8.status.success(), "{}", String::from_utf8_lossy(&comp_pkcs8.stderr));
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
    assert!(!CaAuthority::load_existing(dir)?.certificate().as_ref().is_empty());

    // 3. PKCS#8 omitting optional RFC 5915 `[1] publicKey` + same compressed cert.
    let to_der = run_ssl(&["pkey", "-in", &key.to_string_lossy(), "-outform", "DER", "-out", &key_der.to_string_lossy()])?;
    assert!(to_der.status.success());
    ensure_owner_rw(&key_der)?;
    let nopub = strip_ec_pkcs8_public_key(&fs::read(&key_der)?)?;
    assert_eq!(nopub.len(), 67, "expected RFC 5915 PKCS#8 without [1] publicKey");
    fs::write(&key_nopub_der, &nopub)?;
    ensure_owner_rw(&key_nopub_der)?;
    let b64 = run_ssl(&["base64", "-e", "-in", &key_nopub_der.to_string_lossy()])?;
    assert!(b64.status.success());
    let nopub_pem = format!("-----BEGIN PRIVATE KEY-----\n{}-----END PRIVATE KEY-----\n", String::from_utf8(b64.stdout)?);
    fs::write(&key, nopub_pem)?;
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
    assert!(run_ssl(&["pkey", "-in", &key.to_string_lossy(), "-check", "-noout"])?.status.success());
    assert!(!CaAuthority::load_existing(dir)?.certificate().as_ref().is_empty());

    // 4. Permitted CN=Broxy TLS endpoint (long-host CN profile) succeeds.
    fs::write(&cfg, concat!(
        "[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n",
        "nameConstraints=critical,permitted;dirName:perm_dn\n[perm_dn]\nCN=Broxy TLS endpoint\n"
    ))?;
    let sign_long = run_ssl(&[
        "x509", "-req", "-in", &csr.to_string_lossy(), "-signkey", &key.to_string_lossy(),
        "-force_pubkey", &pub_comp.to_string_lossy(), "-extfile", &cfg.to_string_lossy(),
        "-extensions", "v3", "-days", "30", "-out", &cert.to_string_lossy(),
    ])?;
    assert!(sign_long.status.success(), "{}", String::from_utf8_lossy(&sign_long.stderr));
    assert!(!CaAuthority::load_existing(dir)?.certificate().as_ref().is_empty());

    // 5. Permitted directoryName O=CorpOnly cannot match Broxy's CN=<host> leaves and must be rejected.
    fs::write(&cfg, concat!(
        "[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n",
        "nameConstraints=critical,permitted;dirName:perm_dn\n[perm_dn]\nO=CorpOnly\n"
    ))?;
    let sign2 = run_ssl(&[
        "x509", "-req", "-in", &csr.to_string_lossy(), "-signkey", &key.to_string_lossy(),
        "-force_pubkey", &pub_comp.to_string_lossy(), "-extfile", &cfg.to_string_lossy(),
        "-extensions", "v3", "-days", "30", "-out", &cert.to_string_lossy(),
    ])?;
    assert!(sign2.status.success(), "{}", String::from_utf8_lossy(&sign2.stderr));
    assert!(CaAuthority::load_existing(dir).is_err());
    Ok(())
}
