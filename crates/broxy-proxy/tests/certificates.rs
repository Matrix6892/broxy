use broxy_proxy::{CA_CERT_FILENAME, CaAuthority, CaSigner};
use proptest::prelude::*;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection};
use rustls_pki_types::ServerName;
use std::{
    fs,
    io::Cursor,
    net::{Ipv4Addr, Ipv6Addr},
    os::unix::fs::PermissionsExt,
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
    let dir = std::env::temp_dir().join(format!("broxy-1b-ca-{}", std::process::id()));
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
    fs::remove_file(cert)?;
    fs::remove_file(dir.join("root-key.pem"))?;
    fs::remove_dir(dir)?;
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
