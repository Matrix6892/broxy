//! Installation plans use target-machine absolute paths, including during staging.
use super::args::Level;
use std::path::{Path, PathBuf};

pub const RULES: &str = r#"table inet broxy_egress {
    chain output {
        type filter hook output priority 0; policy accept;
        oifname "lo" accept
        meta skuid "broxy" accept
        udp dport 53 accept
        tcp dport 53 accept
        tcp dport { 80, 443 } reject
        udp dport 443 reject
    }
}
"#;
pub const COMPARISON:&str="Action | Level 2 (user) | Level 3 (administrator)
Trust | explicit client bundle | add system CA anchor and refresh system trust
Policy | user can edit policy | root owns /etc/broxy/broxy.toml
Service | user systemd unit (Linux) or manual proxy (macOS) | dedicated broxy account, private key, 64 MiB memlock limit
Egress | applications may ignore proxy variables | host-wide TCP 80/443 and UDP 443 rejected except loopback or daemon UID
Scope | watched, proxy-aware TLS clients | DNS, other ports and configured pass-through remain available";
const SYSTEM_SERVICE: &str = r#"[Unit]
Description=Broxy policy proxy
After=network.target
[Service]
User=broxy
Group=broxy
RuntimeDirectory=broxy
RuntimeDirectoryMode=0700
LoadCredential="root.pem:/etc/broxy/ca/root.pem"
LoadCredential="root-key.pem:/etc/broxy/ca/root-key.pem"
ExecStartPre=/usr/bin/install -d -m 0700 /run/broxy/ca
ExecStartPre=/usr/bin/install -m 0600 %d/root.pem /run/broxy/ca/root.pem
ExecStartPre=/usr/bin/install -m 0600 %d/root-key.pem /run/broxy/ca/root-key.pem
ExecStart=/usr/local/bin/broxy proxy --config /etc/broxy/broxy.toml
LimitMEMLOCK=67108864
UMask=0077
CapabilityBoundingSet=CAP_IPC_LOCK
AmbientCapabilities=CAP_IPC_LOCK
NoNewPrivileges=yes
Restart=on-failure
[Install]
WantedBy=multi-user.target
"#;
const EGRESS_SERVICE: &str = r#"[Unit]
Description=Apply Broxy web egress restrictions
Requires=broxy-proxy.service
After=broxy-proxy.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=nft -f /etc/broxy/broxy-egress.nft
ExecStop=nft delete table inet broxy_egress
[Install]
WantedBy=multi-user.target
"#;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    Debian,
    RedHat,
    Suse,
}
impl Trust {
    pub fn detect(id: &str) -> Result<Self, String> {
        for word in id.split_whitespace() {
            match word {
                "debian" | "ubuntu" => return Ok(Self::Debian),
                "fedora" | "rhel" | "centos" | "rocky" | "almalinux" => return Ok(Self::RedHat),
                "suse" | "opensuse" | "opensuse-leap" | "opensuse-tumbleweed" | "sles" => {
                    return Ok(Self::Suse);
                }
                _ => (),
            }
        }
        Err(format!("unknown CA trust layout: {id}"))
    }
    pub const fn anchor(self) -> &'static str {
        match self {
            Self::Debian => "/usr/local/share/ca-certificates/broxy-root-ca.crt",
            Self::RedHat => "/etc/pki/ca-trust/source/anchors/broxy-root-ca.crt",
            Self::Suse => "/etc/pki/trust/anchors/broxy-root-ca.crt",
        }
    }
    pub const fn refresh(self) -> &'static str {
        match self {
            Self::RedHat => "update-ca-trust",
            Self::Debian | Self::Suse => "update-ca-certificates",
        }
    }
}
pub enum Contents {
    Text(String),
    Binary,
    Certificate,
    TrustBundle,
    ExistingPolicy,
}
pub struct Artifact {
    pub path: PathBuf,
    pub mode: u32,
    pub contents: Contents,
}
impl Artifact {
    fn new(path: impl Into<PathBuf>, mode: u32, contents: Contents) -> Self {
        Self {
            path: path.into(),
            mode,
            contents,
        }
    }
}
pub struct Layout {
    pub level: Level,
    pub config: PathBuf,
    pub ca: PathBuf,
    pub files: Vec<Artifact>,
    pub trust: Option<Trust>,
}
pub struct Level2Plan;
impl Level2Plan {
    pub fn generate(
        config: &Path,
        ca: &Path,
        exe: &Path,
        listen: core::net::SocketAddr,
        existing: bool,
    ) -> Result<Layout, String> {
        // Restrict interpolated paths to literal systemd and POSIX shell characters.
        // Only validate `exe` on Linux where it is interpolated into `ExecStart="..."`.
        for path in [config, ca] {
            valid_path(path)?;
        }
        if cfg!(target_os = "linux") {
            valid_path(exe)?;
        }
        let bundle = config.join("trust-bundle.pem");
        let mut env = format!(
            "export HTTP_PROXY='http://{listen}'\nexport HTTPS_PROXY='http://{listen}'\nexport NO_PROXY='localhost,127.0.0.1,::1'\n"
        );
        env.push_str("export http_proxy=\"$HTTP_PROXY\" https_proxy=\"$HTTPS_PROXY\" no_proxy=\"$NO_PROXY\"\n");
        for name in [
            "SSL_CERT_FILE",
            "NODE_EXTRA_CA_CERTS",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
        ] {
            env.push_str(&format!("export {name}='{}'\n", bundle.display()));
        }
        let policy = config.join("broxy.toml");
        let text = format!(
            "profile = \"strict\"\n[proxy.mitm]\nca_dir = \"{}\"\n",
            ca.display()
        );
        let policy_contents = if existing {
            Contents::ExistingPolicy
        } else {
            Contents::Text(text)
        };
        let mut files = vec![
            Artifact::new(policy.clone(), 0o600, policy_contents),
            Artifact::new(bundle, 0o600, Contents::TrustBundle),
            Artifact::new(config.join("env.sh"), 0o600, Contents::Text(env)),
        ];
        if cfg!(target_os = "linux") {
            let unit = format!(
                "[Unit]\nDescription=Broxy user proxy\n[Service]\nExecStart=\"{}\" proxy --config \"{}\"\nUMask=0077\nRestart=on-failure\n[Install]\nWantedBy=default.target\n",
                exe.display(),
                policy.display()
            );
            let user_units = config
                .parent()
                .ok_or("missing config parent")?
                .join("systemd/user");
            files.push(Artifact::new(
                user_units.join("broxy-proxy.service"),
                0o644,
                Contents::Text(unit),
            ));
        }
        Ok(Layout {
            level: Level::User,
            config: config.into(),
            ca: ca.into(),
            trust: None,
            files,
        })
    }
}
pub fn valid_path(path: &Path) -> Result<(), String> {
    if path.is_absolute()
        && !path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        && path.to_str().is_some_and(|s| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" /._-()+@".contains(&b))
        })
    {
        Ok(())
    } else {
        Err(format!("unsupported installation path {}", path.display()))
    }
}
pub struct Level3HardenedPlan;
impl Level3HardenedPlan {
    pub fn generate(trust: Trust, ca: &Path) -> Result<Layout, String> {
        valid_path(ca)?;
        let policy = "profile = \"strict\"\n[proxy]\nipc_socket = \"/run/broxy/broxy.sock\"\n[proxy.mitm]\nca_dir = \"/run/broxy/ca\"\n";
        Ok(Layout {
            level: Level::Hardened,
            ca: ca.into(),
            config: "/etc/broxy".into(),
            trust: Some(trust),
            files: vec![
                Artifact::new(
                    "/etc/broxy/broxy.toml",
                    0o644,
                    Contents::Text(policy.into()),
                ),
                Artifact::new("/usr/local/bin/broxy", 0o755, Contents::Binary),
                Artifact::new(
                    "/etc/systemd/system/broxy-proxy.service",
                    0o644,
                    Contents::Text(
                        SYSTEM_SERVICE.replace("/etc/broxy/ca/", &format!("{}/", ca.display())),
                    ),
                ),
                Artifact::new(
                    "/etc/systemd/system/broxy-egress.service",
                    0o644,
                    Contents::Text(EGRESS_SERVICE.into()),
                ),
                Artifact::new(
                    "/etc/broxy/broxy-egress.nft",
                    0o644,
                    Contents::Text(RULES.into()),
                ),
                Artifact::new(trust.anchor(), 0o644, Contents::Certificate),
            ],
        })
    }
}

#[cfg(test)]
mod properties {
    use super::*;
    use proptest::prelude::*;
    proptest! {
        #[test]
        fn distro_identity_and_egress_order(prefix in "[a-z]{0,10}", family in 0..3usize) {
            let (id,expected,anchor,refresh) = [
                ("ubuntu",Trust::Debian,"/usr/local/share/ca-certificates/","update-ca-certificates"),
                ("rhel",Trust::RedHat,"/etc/pki/ca-trust/source/anchors/","update-ca-trust"),
                ("opensuse",Trust::Suse,"/etc/pki/trust/anchors/","update-ca-certificates"),
            ][family];
            let distro=Trust::detect(&format!("derivative-{prefix} {id}")).map_err(TestCaseError::fail)?;
            prop_assert_eq!(distro,expected);
            prop_assert!(distro.anchor().starts_with(anchor));
            prop_assert_eq!(distro.refresh(),refresh);
            let plan=Level3HardenedPlan::generate(distro,Path::new("/etc/broxy/ca")).map_err(TestCaseError::fail)?;
            let rules=plan.files.iter().find(|f|f.path.ends_with("broxy-egress.nft")).ok_or_else(||TestCaseError::fail("missing rules"))?;
            let Contents::Text(text)=&rules.contents else {return Err(TestCaseError::fail("not text"))};
            let lines:Vec<_>=text.lines().map(str::trim).collect();
            let expected=["table inet broxy_egress {","chain output {","type filter hook output priority 0; policy accept;",
                          r#"oifname "lo" accept"#,r#"meta skuid "broxy" accept"#,"udp dport 53 accept","tcp dport 53 accept",
                          "tcp dport { 80, 443 } reject","udp dport 443 reject","}","}"];
            prop_assert_eq!(lines,expected);
        }
    }
}
