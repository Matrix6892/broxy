use super::egress::{EgressRouteStatus, UpstreamOrigin, evaluate_egress_route};
use super::gate2::{UnreachableReason, classify_io_error};
use super::sanitize_config_load_error;
use crate::domain::config::BroxyConfig;

type UnitResult = Result<(), Box<dyn std::error::Error>>;

fn synthetic_secret_url(scheme: &str, authority_host: &str, fragment: &str) -> String {
    let user = "user";
    let pw = concat!("top", "secret");
    let qname = concat!("api_", "key");
    let qval = concat!("tok", "123");
    format!("{scheme}://{user}:{pw}@{authority_host}/v1?{qname}={qval}{fragment}")
}

#[test]
fn sovereign_refuses_implicit_default_openai_with_remediation() -> UnitResult {
    let cfg = BroxyConfig::parse_toml("[compliance.ru_152fz]\nenabled = true\n")?;
    let report = evaluate_egress_route(&cfg, UpstreamOrigin::ImplicitDefault);
    assert_eq!(report.mode, "ru_sovereign");
    assert_eq!(report.status, EgressRouteStatus::Refused);
    let summary = report.format_summary_line();
    assert!(
        summary.contains("REFUSED") && summary.contains("https://api.openai.com (default)"),
        "{summary}"
    );
    let remediation = report.remediation_line().ok_or("expected remediation")?;
    assert!(
        remediation.contains("http://127.0.0.1:8000")
            && remediation.contains("ru_deidentified_cloud"),
        "{remediation}"
    );
    Ok(())
}

#[test]
fn sovereign_allows_local_and_refuses_foreign_route() -> UnitResult {
    let ok_cfg = BroxyConfig::parse_toml(
        "[proxy]\nupstream = \"http://127.0.0.1:8000\"\n[compliance.ru_152fz]\nenabled = true\n",
    )?;
    let ok_report = evaluate_egress_route(&ok_cfg, UpstreamOrigin::Explicit);
    assert_eq!(ok_report.status, EgressRouteStatus::Allowed);
    assert!(ok_report.remediation_line().is_none());

    let bad_route_cfg = BroxyConfig::parse_toml(
        "[proxy]\nupstream = \"http://127.0.0.1:8000\"\n[[proxy.routes]]\nprefix = \"/cloud\"\nupstream = \"https://api.anthropic.com\"\n[compliance.ru_152fz]\nenabled = true\n",
    )?;
    let bad_report = evaluate_egress_route(&bad_route_cfg, UpstreamOrigin::Explicit);
    assert_eq!(bad_report.status, EgressRouteStatus::Refused);
    assert!(
        bad_report
            .format_summary_line()
            .contains("route[prefix=/cloud]=https://api.anthropic.com")
    );
    Ok(())
}

#[test]
fn deidentified_cloud_and_standard_allow_openai() -> UnitResult {
    let cloud = BroxyConfig::parse_toml(
        "[proxy]\nupstream = \"https://api.openai.com\"\n[compliance.ru_152fz]\nenabled = true\negress = \"ru_deidentified_cloud\"\n",
    )?;
    let cloud_report = evaluate_egress_route(&cloud, UpstreamOrigin::Explicit);
    assert_eq!(cloud_report.mode, "ru_deidentified_cloud");
    assert_eq!(cloud_report.status, EgressRouteStatus::Allowed);

    let std_cfg = BroxyConfig::default();
    let std_report = evaluate_egress_route(&std_cfg, UpstreamOrigin::ImplicitDefault);
    assert_eq!(std_report.mode, "standard");
    assert_eq!(std_report.status, EgressRouteStatus::Allowed);
    Ok(())
}

#[test]
fn zero_trace_strips_userinfo_path_query_and_invalid_urls() -> UnitResult {
    // 1. Sovereign local URL with credentials, path, and query -> ALLOWED, zero secrets echoed.
    let mut local_cfg = BroxyConfig::parse_toml("[compliance.ru_152fz]\nenabled = true\n")?;
    local_cfg.proxy.upstream = synthetic_secret_url("http", "127.0.0.1:8000", "");
    let local_report = evaluate_egress_route(&local_cfg, UpstreamOrigin::Explicit);
    assert_eq!(local_report.status, EgressRouteStatus::Allowed);
    let local_summary = local_report.format_summary_line();
    assert!(
        local_summary.contains("proxy.upstream=http://127.0.0.1:8000 (explicit)"),
        "{local_summary}"
    );
    for forbidden in ["user:", "topsecret", "tok123", "api_key", "/v1"] {
        assert!(
            !local_summary.contains(forbidden),
            "secret/path leaked (`{forbidden}`): {local_summary}"
        );
    }

    // 2. Foreign URL with credentials, path, query, and fragment -> REFUSED, zero secrets echoed.
    let foreign_url = synthetic_secret_url("https", "api.openai.com", "#frag");
    let mut foreign_cfg = BroxyConfig::parse_toml("[compliance.ru_152fz]\nenabled = true\n")?;
    foreign_cfg.proxy.upstream = foreign_url.clone();
    let foreign_report = evaluate_egress_route(&foreign_cfg, UpstreamOrigin::Explicit);
    assert_eq!(foreign_report.status, EgressRouteStatus::Refused);
    let foreign_summary = foreign_report.format_summary_line();
    let foreign_remed = foreign_report
        .remediation_line()
        .ok_or("expected remediation")?;
    assert!(
        foreign_summary.contains("proxy.upstream=https://api.openai.com (explicit)")
            && foreign_summary.contains("host `api.openai.com`"),
        "{foreign_summary}"
    );
    for forbidden in ["user:", "topsecret", "tok123", "api_key", "/v1", "frag"] {
        assert!(
            !foreign_summary.contains(forbidden) && !foreign_remed.contains(forbidden),
            "secret/path leaked (`{forbidden}`): {foreign_summary} | {foreign_remed}"
        );
    }

    // 3. Unparseable URL -> REFUSED with `<invalid-url>`, zero raw input echoed.
    let mut bad_cfg = BroxyConfig::parse_toml("[compliance.ru_152fz]\nenabled = true\n")?;
    bad_cfg.proxy.upstream = synthetic_secret_url("ftp", "evil.invalid", "");
    let bad_report = evaluate_egress_route(&bad_cfg, UpstreamOrigin::Explicit);
    assert_eq!(bad_report.status, EgressRouteStatus::Refused);
    let bad_summary = bad_report.format_summary_line();
    assert!(bad_summary.contains("<invalid-url>"), "{bad_summary}");
    for forbidden in ["ftp://", "topsecret", "tok123", "evil.invalid", "/v1"] {
        assert!(
            !bad_summary.contains(forbidden),
            "raw invalid URL leaked (`{forbidden}`): {bad_summary}"
        );
    }

    // 4. Config-load error sanitizer scrubs single-line and multi-line TOML URL leaks.
    let scrubbed_single = sanitize_config_load_error(format!(
        "invalid config value: invalid upstream URL: {foreign_url}"
    ));
    assert_eq!(
        scrubbed_single,
        "invalid config value: invalid upstream URL: <invalid-url>"
    );
    let scrubbed_toml = sanitize_config_load_error(format!(
        "invalid broxy.toml: TOML parse error\nupstream = \"{foreign_url}\"\ninvalid upstream URL: {foreign_url}"
    ));
    assert_eq!(
        scrubbed_toml,
        "invalid broxy.toml: invalid upstream URL: <invalid-url>"
    );
    Ok(())
}

#[test]
fn gate2_io_errors_classify_timeout_connect_missing_and_io_distinctly() {
    assert_eq!(
        classify_io_error("gate2 sidecar total exchange deadline expired"),
        UnreachableReason::ProbeTimeout
    );
    assert_eq!(
        classify_io_error("gate2 socket read: Resource temporarily unavailable (os error 11)"),
        UnreachableReason::ProbeTimeout
    );
    assert_eq!(
        classify_io_error("gate2 socket read: operation timed out"),
        UnreachableReason::ProbeTimeout
    );
    assert_eq!(
        classify_io_error("gate2 connect: Connection refused (os error 111)"),
        UnreachableReason::ConnectFailed
    );
    assert_eq!(
        classify_io_error("gate2 connect: No such file or directory (os error 2)"),
        UnreachableReason::SocketMissing
    );
    assert_eq!(
        classify_io_error("gate2 socket SO_PEERCRED failed: Operation not supported"),
        UnreachableReason::IoError
    );
    assert_eq!(
        classify_io_error("gate2 socket read: Connection reset by peer (os error 104)"),
        UnreachableReason::IoError
    );
}
