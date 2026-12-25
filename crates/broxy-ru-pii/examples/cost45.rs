//! Timings cover Gate 1, including the vault, excluding construction and console output.
use broxy_ru_pii::{AuditDay, RuPiiError, RuPiiSession, SessionDictionary};
use broxy_vault::{Vault, VaultConfig};
use std::{hint::black_box, time::Instant};
fn main() -> Result<(), RuPiiError> {
    let day = AuditDay::from_ymd(2026, 12, 22)?;
    for (group, sample) in [
        (
            "prose",
            "Проверка макета закончилась. Пожалуйста, передайте его редактору в пятницу.",
        ),
        (
            "sql",
            "SELECT id, qty FROM source WHERE qty > 2020 AND port = 8080",
        ),
        ("payment", "Платёж по карте, CVV: 019, подтвердить заказ."),
        ("access", "Уточните новый api_key: ax02nt48Km50Rw26Gtp8"),
        ("identity", "Дата рождения: 12.10.2000. В/у 00-ВС-000000."),
    ] {
        let mut times = [0_u128; 1000];
        let mut changed = 0;
        for _ in 0..=1 {
            changed = 0;
            for t in &mut times {
                let mut session = RuPiiSession::new(
                    Vault::new(VaultConfig::default())?,
                    SessionDictionary::empty(),
                );
                let start = Instant::now();
                let output = session.pseudonymize_for_cloud(black_box(sample), 1, day)?;
                *t = start.elapsed().as_nanos();
                changed += usize::from(black_box(output.replacements) > 0);
            }
        }
        times.sort_unstable();
        println!(
            "{group} n=1000 modified={changed} p50_ns={} p95_ns={}",
            times[499], times[949]
        );
    }
    Ok(())
}
