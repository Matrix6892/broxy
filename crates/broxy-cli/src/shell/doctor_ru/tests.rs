use super::egress::{EgressRouteStatus, TargetDecision, UpstreamOrigin, evaluate_egress_route};
use super::gate2::{UnreachableReason, classify_io_error};
use super::sanitize_config_load_error;
use crate::domain::config::BroxyConfig;

type UnitResult = Result<(), Box<dyn std::error::Error>>;

fn synthetic_secret_url(scheme: &str, authority_host: &str, suffix: &str) -> String {
    let user = "user";
    let pw = concat!("top", "secret");
    format!("{scheme}://{user}:{pw}@{authority_host}{suffix}")
}

fn synthetic_query_suffix(fragment: &str) -> String {
    let qname = concat!("api_", "key");
    let qval = concat!("tok", "123");
    format!("/v1?{qname}={qval}{fragment}")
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
fn runtime_parity_refuses_query_on_authority_and_userinfo_without_leaking() -> UnitResult {
    // 1. `http://localhost?example=1`: runtime `ParsedUpstream::parse` keeps `?example=1` in host,
    //    so `ru_sovereign` REFUSES it at runtime — doctor MUST also REFUSE and never print `example=1`.
    let mut query_cfg = BroxyConfig::parse_toml("[compliance.ru_152fz]\nenabled = true\n")?;
    query_cfg.proxy.upstream = "http://localhost?example=1".to_owned();
    let query_report = evaluate_egress_route(&query_cfg, UpstreamOrigin::Explicit);
    assert_eq!(query_report.status, EgressRouteStatus::Refused);
    let query_summary = query_report.format_summary_line();
    assert!(
        query_summary.contains("REFUSED")
            && query_summary.contains("proxy.upstream=http://localhost (explicit)"),
        "{query_summary}"
    );
    assert!(
        !query_summary.contains("example=1"),
        "query string leaked into doctor output: {query_summary}"
    );

    // 2. `http://user:topsecret@127.0.0.1:8000`: runtime `ParsedUpstream::parse` keeps `user:topsecret@`
    //    in host, so `ru_sovereign` REFUSES it at runtime — doctor MUST also REFUSE and never print `topsecret`.
    let mut userinfo_cfg = BroxyConfig::parse_toml("[compliance.ru_152fz]\nenabled = true\n")?;
    userinfo_cfg.proxy.upstream = synthetic_secret_url("http", "127.0.0.1:8000", "");
    let userinfo_report = evaluate_egress_route(&userinfo_cfg, UpstreamOrigin::Explicit);
    assert_eq!(userinfo_report.status, EgressRouteStatus::Refused);
    let userinfo_summary = userinfo_report.format_summary_line();
    assert!(
        userinfo_summary.contains("REFUSED")
            && userinfo_summary.contains("proxy.upstream=http://127.0.0.1:8000 (explicit)"),
        "{userinfo_summary}"
    );
    for forbidden in ["user:", "topsecret", "@"] {
        assert!(
            !userinfo_summary.contains(forbidden),
            "userinfo leaked (`{forbidden}`): {userinfo_summary}"
        );
    }

    // 3. Local URL with `/v1` path + query parameter: runtime `ParsedUpstream::parse` splits at `/`,
    //    so host is `127.0.0.1` -> ALLOWED at runtime AND doctor, while stripping path & query.
    let mut local_cfg = BroxyConfig::parse_toml("[compliance.ru_152fz]\nenabled = true\n")?;
    local_cfg.proxy.upstream = format!("http://127.0.0.1:8000{}", synthetic_query_suffix(""));
    let local_report = evaluate_egress_route(&local_cfg, UpstreamOrigin::Explicit);
    assert_eq!(local_report.status, EgressRouteStatus::Allowed);
    let local_summary = local_report.format_summary_line();
    assert!(
        local_summary.contains("proxy.upstream=http://127.0.0.1:8000 (explicit)"),
        "{local_summary}"
    );
    for forbidden in ["tok123", "api_key", "/v1"] {
        assert!(
            !local_summary.contains(forbidden),
            "path/query leaked (`{forbidden}`): {local_summary}"
        );
    }

    // 4. Foreign URL with userinfo + path + query + fragment (no explicit port): runtime `ParsedUpstream::parse`
    //    returns Err -> `InvalidUpstream` (REFUSED), display strips userinfo, path, query, and fragment.
    let foreign_url = synthetic_secret_url("https", "api.openai.com", &synthetic_query_suffix("#frag"));
    let mut foreign_cfg = BroxyConfig::parse_toml("[compliance.ru_152fz]\nenabled = true\n")?;
    foreign_cfg.proxy.upstream = foreign_url;
    let foreign_report = evaluate_egress_route(&foreign_cfg, UpstreamOrigin::Explicit);
    assert_eq!(foreign_report.status, EgressRouteStatus::Refused);
    assert!(matches!(
        foreign_report.targets.first().map(|t| &t.decision),
        Some(TargetDecision::InvalidUpstream)
    ));
    let foreign_summary = foreign_report.format_summary_line();
    for forbidden in ["user:", "topsecret", "tok123", "api_key", "/v1", "frag"] {
        assert!(
            !foreign_summary.contains(forbidden),
            "secret/path leaked (`{forbidden}`): {foreign_summary}"
        );
    }

    // 5. Unparseable URL -> `InvalidUpstream` with `<invalid-url>`, zero raw input echoed.
    let mut bad_cfg = BroxyConfig::parse_toml("[compliance.ru_152fz]\nenabled = true\n")?;
    bad_cfg.proxy.upstream =
        synthetic_secret_url("ftp", "evil.invalid", &synthetic_query_suffix(""));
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
    Ok(())
}

#[test]
fn config_load_sanitizer_never_echoes_raw_toml_or_unknown_errors() {
    let canary_url = synthetic_secret_url("https", "api.openai.com", &synthetic_query_suffix(""));
    let cases = [
        format!(
            "invalid broxy.toml: TOML parse error at line 2\n  | upstream = \"{canary_url}\n  | ^^\ninvalid basic string"
        ),
        format!("invalid config value: invalid upstream URL: {canary_url}"),
        format!("unexpected raw parser diagnostic containing {canary_url}"),
        "read /etc/missing.toml: No such file or directory (os error 2)".to_owned(),
        "read /etc/secret.toml: Permission denied (os error 13)".to_owned(),
    ];
    for raw in &cases {
        let out = sanitize_config_load_error(raw);
        for forbidden in ["topsecret", "tok123", "api_key", "/v1", "api.openai.com"] {
            assert!(
                !out.contains(forbidden),
                "sanitizer leaked `{forbidden}`: {out}"
            );
        }
    }
    assert_eq!(
        sanitize_config_load_error(&cases[0]),
        "invalid broxy.toml: TOML syntax or schema error (raw config text omitted)"
    );
    assert_eq!(
        sanitize_config_load_error(&cases[1]),
        "invalid config value: invalid upstream URL (<invalid-url>)"
    );
    assert_eq!(
        sanitize_config_load_error(&cases[3]),
        "failed to load config: file not found"
    );
    assert_eq!(
        sanitize_config_load_error(&cases[4]),
        "failed to load config: permission denied"
    );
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
