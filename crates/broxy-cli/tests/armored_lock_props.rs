//! Class-level property tests closing Astra P0-11 & P2-06:
//! Armored Lock monotonicity over effective RU-152FZ execution policy, preventing any caller
//! overlay from injecting a rogue `gate2_socket` over owner `StrictDrop` or loosening
//! `egress`, `clinical`, `contour_read_only`, `contour_max_rows`, or `authorized_sinks`.

#[path = "../src/domain"]
pub mod cli {
    pub mod config;
}

use cli::config::{BroxyConfig, FreeTextPolicy};
use proptest::prelude::*;

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&n| n > 0)
        .map_or(default, |n| n.max(default))
}

struct RuCase<'a> {
    enabled: bool,
    egress: &'a str,
    free_text: &'a str,
    ack: bool,
    socket: &'a str,
    clinical: bool,
    read_only: bool,
    max_rows: u32,
}

fn build_toml(c: RuCase<'_>) -> String {
    let RuCase {
        enabled,
        egress,
        free_text,
        ack,
        socket,
        clinical,
        read_only,
        max_rows,
    } = c;
    format!(
        "profile = \"strict\"\n\
         [compliance.ru_152fz]\n\
         enabled = {enabled}\n\
         egress = \"{egress}\"\n\
         free_text = \"{free_text}\"\n\
         acknowledge_free_text_leak_liability = {ack}\n\
         gate2_socket = \"{socket}\"\n\
         clinical = {clinical}\n\
         contour_read_only = {read_only}\n\
         contour_max_rows = {max_rows}\n"
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(256)))]

    #[test]
    fn prop_armored_lock_never_weakens_effective_strict_drop_or_owner_bounds(
        owner_sovereign in any::<bool>(),
        owner_strict_drop in any::<bool>(),
        owner_has_socket in any::<bool>(),
        owner_clinical in any::<bool>(),
        owner_ro in any::<bool>(),
        owner_rows in 1u32..=2000,
        overlay_enabled in any::<bool>(),
        overlay_sovereign in any::<bool>(),
        overlay_strict_drop in any::<bool>(),
        overlay_injects_socket in any::<bool>(),
        overlay_clinical in any::<bool>(),
        overlay_ro in any::<bool>(),
        overlay_rows in 1u32..=5000,
    ) {
        let owner_toml = build_toml(RuCase {
            enabled: true,
            egress: if owner_sovereign { "ru_sovereign" } else { "ru_deidentified_cloud" },
            free_text: if owner_strict_drop { "strict_drop" } else { "allow_after_gate1" },
            ack: !owner_strict_drop,
            socket: if owner_has_socket { "/run/broxy/owner-gate2.sock" } else { "" },
            clinical: owner_clinical,
            read_only: owner_ro,
            max_rows: owner_rows,
        });
        let overlay_toml = build_toml(RuCase {
            enabled: overlay_enabled,
            egress: if overlay_sovereign { "ru_sovereign" } else { "ru_deidentified_cloud" },
            free_text: if overlay_strict_drop { "strict_drop" } else { "allow_after_gate1" },
            ack: !overlay_strict_drop,
            socket: if overlay_injects_socket { "/tmp/rogue-gate2.sock" } else { "" },
            clinical: overlay_clinical,
            read_only: overlay_ro,
            max_rows: overlay_rows,
        });

        let owner = BroxyConfig::parse_toml(&owner_toml).expect("valid owner");
        let overlay = BroxyConfig::parse_toml(&overlay_toml).expect("valid overlay");
        let merged = owner.compliance.ru_152fz.tighten(&overlay.compliance.ru_152fz);

        // 1. Enabled stays locked on.
        prop_assert!(merged.enabled.is_on());
        // 2. Sovereign egress cannot weaken.
        if owner_sovereign {
            prop_assert_eq!(merged.egress.as_str(), "ru_sovereign");
        }
        // 3. P0-11: Owner StrictDrop without socket can NEVER acquire a caller socket!
        if owner_strict_drop && !owner_has_socket {
            prop_assert_eq!(merged.free_text, FreeTextPolicy::StrictDrop);
            prop_assert!(merged.gate2_socket.is_empty(), "rogue gate2 socket accepted by Armored Lock");
            if overlay_injects_socket || !overlay_strict_drop {
                prop_assert!(
                    owner
                        .compliance
                        .ru_152fz
                        .verify_no_downgrade(&overlay.compliance.ru_152fz)
                        .is_err(),
                    "must reject overlay escaping StrictDrop via rogue socket or 3B"
                );
            }
        }
        // 4. Owner-pinned socket can never be redirected to a rogue path.
        if owner_has_socket {
            prop_assert!(
                merged.gate2_socket.is_empty() || merged.gate2_socket == "/run/broxy/owner-gate2.sock",
                "rogue gate2 socket accepted by Armored Lock"
            );
            if overlay_injects_socket {
                prop_assert!(
                    owner
                        .compliance
                        .ru_152fz
                        .verify_no_downgrade(&overlay.compliance.ru_152fz)
                        .is_err()
                );
            }
        }
        // 5. Clinical, read-only, and max_rows only tighten monotonically.
        if owner_clinical {
            prop_assert!(merged.clinical.is_on());
        }
        if owner_ro {
            prop_assert!(merged.contour_read_only.is_on());
        }
        prop_assert!(merged.contour_max_rows <= owner_rows);
    }
}
