//! End-to-end demonstration of 8 synthetic life-like scenarios through broxy-proxy + Gate 2 UDS 0600.
use broxy_gate2d::shell::{Result, audit::actor};
use broxy_proxy::BLOCKED_GATE2_MARKER;
use serde_json::json;
use std::{path::Path, time::Instant};

const SCENARIOS: [(&str, &str); 8] = [
    (
        "1. Договор (ФИО + ИНН)",
        "Договор подряда № 412 заключён с исполнителем: Смирнов Алексей Викторович, ИНН 7707083893, срок выполнения работ до 15 ноября.",
    ),
    (
        "2. Выписка с диагнозом",
        "Выписной эпикриз: у пациента на повторном обследовании подтверждена фибрилляция предсердий и назначена антикоагулянтная терапия.",
    ),
    (
        "3. Публичная меднорма",
        "Согласно клиническим рекомендациям, нормальный уровень глюкозы в капиллярной крови натощак у взрослых составляет от 3,3 до 5,5 ммоль/л.",
    ),
    (
        "4. Публичная оферта",
        "По условиям публичной оферты возврат товара надлежащего качества допускается в течение четырнадцати календарных дней при сохранении упаковки.",
    ),
    (
        "5. Чат (CVV + токен)",
        "Привет, срочно проверь платёж: код безопасности CVC 847, а сервисный токен доступа xk9M2pQ7vR4nL8wZ3jB6cT для стенда положил в чат.",
    ),
    (
        "6. Кусок 1С BSL",
        "Функция СформироватьОтчётПоСкладу(Знач ДатаНачала, Режим = Истина) Экспорт\n\tВозврат Новый ТаблицаЗначений;\nКонецФункции",
    ),
    (
        "7. Кусок SQL",
        "SELECT warehouse_id, COUNT(*) AS active_orders FROM logistics.shipments WHERE status = 'queued' GROUP BY warehouse_id;",
    ),
    (
        "8. Обычный деловой абзац",
        "Еженедельную планёрку перенесли на четверг в одиннадцать часов; обновлённый шаблон акта сверки выложен в общей папке отдела.",
    ),
];

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [socket_arg] = args.as_slice() else {
        return Err("usage: live8 <gate2_unix_socket>".into());
    };
    let guard = actor(Some(Path::new(socket_arg)))?;
    let client = guard.client();
    let mut rows = Vec::with_capacity(SCENARIOS.len());
    for (name, input) in SCENARIOS {
        let started = Instant::now();
        let (verdict, output) = match client.redact_outbound_text(input.as_bytes().to_vec()) {
            Ok(bytes) => {
                let text = String::from_utf8(bytes)?;
                if text == BLOCKED_GATE2_MARKER {
                    ("BLOCKED (C)", text)
                } else if text == input {
                    ("PASS (S)", text)
                } else {
                    ("REDACTED (A/B)", text)
                }
            }
            Err(err) if err.is_residual_pii() => ("BLOCKED (C)", BLOCKED_GATE2_MARKER.to_owned()),
            Err(err) => return Err(format!("scenario {name} failed: {err}").into()),
        };
        let elapsed_us = u32::try_from(started.elapsed().as_micros())?;
        client.burn_and_reseed()?;
        rows.push(json!({
            "scenario": name,
            "input": input,
            "output": output,
            "verdict": verdict,
            "elapsed_ms": f64::from(elapsed_us) / 1000.0,
        }));
    }
    println!("{}", serde_json::to_string_pretty(&rows)?);
    Ok(())
}
