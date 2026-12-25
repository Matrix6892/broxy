use super::super::BroxyConfig;
use super::*;

#[test]
fn defaults_are_sovereign_strict_drop_and_wire_micro_tokens_when_enabled() -> Result<(), ConfigError>
{
    let cfg = BroxyConfig::parse_toml("[compliance.ru_152fz]\nenabled = true\n")?;
    let ru = &cfg.compliance.ru_152fz;
    assert!(ru.enabled.is_on());
    assert_eq!(ru.egress, RuEgressMode::RuSovereign);
    assert_eq!(ru.free_text, FreeTextPolicy::StrictDrop);
    assert!(ru.wire_micro_tokens.is_on());
    assert!(ru.draft_only_guard.is_on());
    assert!(!ru.acknowledge_free_text_leak_liability.is_on());
    Ok(())
}

#[test]
fn admin_one_line_unlock_enables_deidentified_cloud() -> Result<(), ConfigError> {
    let cfg = BroxyConfig::parse_toml(
        "[compliance.ru_152fz]\nenabled = true\negress = \"ru_deidentified_cloud\"\n",
    )?;
    assert_eq!(
        cfg.compliance.ru_152fz.egress,
        RuEgressMode::RuDeidentifiedCloud
    );
    assert_eq!(
        cfg.compliance.ru_152fz.to_proxy_egress(),
        broxy_proxy::RuEgressPolicy::RuDeidentifiedCloud
    );
    Ok(())
}

#[test]
fn free_text_3b_fails_closed_without_explicit_liability_ack_and_suggests_gate2() {
    let err = BroxyConfig::parse_toml(
        "[compliance.ru_152fz]\nenabled = true\nfree_text = \"allow_after_gate1\"\n",
    )
    .expect_err("must reject 3B without explicit liability acknowledgement");
    let msg = err.to_string();
    assert!(
        msg.contains("acknowledge_free_text_leak_liability = true"),
        "{msg}"
    );
    assert!(msg.contains("Gate 2"), "{msg}");
    assert!(msg.contains("152-ФЗ"), "{msg}");
}

#[test]
fn free_text_3b_succeeds_with_explicit_liability_ack() -> Result<(), ConfigError> {
    let cfg = BroxyConfig::parse_toml(
        "[compliance.ru_152fz]\nenabled = true\nfree_text = \"allow_after_gate1\"\nacknowledge_free_text_leak_liability = true\n",
    )?;
    assert_eq!(
        cfg.compliance.ru_152fz.free_text,
        FreeTextPolicy::AllowAfterGate1
    );
    assert!(
        cfg.compliance
            .ru_152fz
            .acknowledge_free_text_leak_liability
            .is_on()
    );
    Ok(())
}

#[test]
fn armored_lock_blocks_every_ru_152fz_downgrade() -> Result<(), ConfigError> {
    let owner = BroxyConfig::parse_toml(
        "[compliance.ru_152fz]\nenabled = true\negress = \"ru_sovereign\"\nfree_text = \"strict_drop\"\nsovereign_allow_hosts = [\"vllm.corp\"]\n",
    )?;

    let disable = BroxyConfig::parse_toml("[compliance.ru_152fz]\nenabled = false\n")?;
    assert!(owner.verify_no_downgrade(&disable).is_err());

    let foreign = BroxyConfig::parse_toml(
        "[compliance.ru_152fz]\nenabled = true\negress = \"ru_deidentified_cloud\"\nsovereign_allow_hosts = [\"api.openai.com\"]\n",
    )?;
    assert!(owner.verify_no_downgrade(&foreign).is_err());

    let weak_free_text = BroxyConfig::parse_toml(
        "[compliance.ru_152fz]\nenabled = true\nfree_text = \"allow_after_gate1\"\nacknowledge_free_text_leak_liability = true\n",
    )?;
    assert!(owner.verify_no_downgrade(&weak_free_text).is_err());

    let merged = owner.merge_overlay_tightening(&foreign);
    assert!(merged.compliance.ru_152fz.enabled.is_on());
    assert_eq!(merged.compliance.ru_152fz.egress, RuEgressMode::RuSovereign);
    assert_eq!(
        merged.compliance.ru_152fz.free_text,
        FreeTextPolicy::StrictDrop
    );
    assert_eq!(
        merged.compliance.ru_152fz.sovereign_allow_hosts,
        vec!["vllm.corp"]
    );
    assert!(owner.verify_no_downgrade(&merged).is_ok());

    let merged_ft = owner.merge_overlay_tightening(&weak_free_text);
    assert_eq!(
        merged_ft.compliance.ru_152fz.free_text,
        FreeTextPolicy::StrictDrop
    );
    assert!(owner.verify_no_downgrade(&merged_ft).is_ok());

    // Opt-in visual_socket defaults to disabled (BLOCK_BINARY) and cannot be injected by overlay.
    assert!(owner.compliance.ru_152fz.visual_socket.is_empty());
    let inject_visual = BroxyConfig::parse_toml(
        "[compliance.ru_152fz]\nenabled = true\nvisual_socket = \"/tmp/visual.sock\"\nvisual_timeout_ms = 5000\n",
    )?;
    assert_eq!(
        inject_visual.compliance.ru_152fz.visual_socket,
        "/tmp/visual.sock"
    );
    assert_eq!(inject_visual.compliance.ru_152fz.visual_timeout_ms, 5000);
    assert!(owner.verify_no_downgrade(&inject_visual).is_err());
    let merged_vis = owner.merge_overlay_tightening(&inject_visual);
    assert!(merged_vis.compliance.ru_152fz.visual_socket.is_empty());
    Ok(())
}
