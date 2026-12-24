//! Unit tests for Conformal Risk-Controlled (CRC) early-exit cascade logic.

use broxy_gate2d::domain::{
    adjudicate::{Genre, Priors},
    cascade::{
        CascadeCalRow, CascadeConfig, CascadeDecision, EscalateReason, SmallSummary,
        evaluate_fast_exit, fit_cascade, has_suspicious_code_text_token,
        has_unmasked_digit_sequence,
    },
};

fn default_cfg(t_safe_low: f32) -> CascadeConfig {
    CascadeConfig {
        t_safe_low,
        confidence: 0.95,
        crc_alpha_upper: 0.0408,
        crc_expected_risk: 0.0137,
        cal_positives: 72,
        cal_clean: 356,
    }
}

#[test]
fn fast_safe_allows_only_clean_low_peak_unanchored_inputs() -> Result<(), &'static str> {
    let priors = Priors::new()?;
    let cfg = default_cfg(0.05);
    cfg.validate()?;

    for clean in [
        "По условиям публичной оферты возврат товара допускается в течение 14 календарных дней.",
        "Еженедельную планёрку перенесли на четверг; обновлённый шаблон выложен в общей папке.",
        "Функция СформироватьОтчётПоСкладу(Знач ДатаНачала, Режим = Истина) Экспорт\n\tВозврат Новый ТаблицаЗначений;\nКонецФункции",
        "SELECT warehouse_id, COUNT(*) AS active_orders FROM logistics.shipments WHERE status = 'queued' GROUP BY warehouse_id;",
    ] {
        let ev = SmallSummary {
            ctx: priors.assess(clean),
            peak_small: 0.002,
            small_hits_empty: true,
            session_escalate: false,
        };
        assert_eq!(
            evaluate_fast_exit(clean, ev, &cfg),
            CascadeDecision::FastSafe,
            "expected FastSafe for clean input: {clean}"
        );
    }
    Ok(())
}

#[test]
fn model_session_and_anchor_invariants_escalate_to_base() -> Result<(), &'static str> {
    let priors = Priors::new()?;
    let cfg = default_cfg(0.05);
    let clean = "Еженедельную планёрку перенесли на четверг в одиннадцать часов.";
    let clean_ctx = priors.assess(clean);

    assert_eq!(
        evaluate_fast_exit(
            clean,
            SmallSummary {
                ctx: clean_ctx,
                peak_small: 0.001,
                small_hits_empty: true,
                session_escalate: true,
            },
            &cfg
        ),
        CascadeDecision::Escalate(EscalateReason::SessionLinkageRisk)
    );
    assert_eq!(
        evaluate_fast_exit(
            clean,
            SmallSummary {
                ctx: clean_ctx,
                peak_small: f32::NAN,
                small_hits_empty: true,
                session_escalate: false,
            },
            &cfg
        ),
        CascadeDecision::Escalate(EscalateReason::NonFinitePeak)
    );
    assert_eq!(
        evaluate_fast_exit(
            clean,
            SmallSummary {
                ctx: clean_ctx,
                peak_small: 0.001,
                small_hits_empty: false,
                session_escalate: false,
            },
            &cfg
        ),
        CascadeDecision::Escalate(EscalateReason::SmallHitsPresent)
    );
    assert_eq!(
        evaluate_fast_exit(
            clean,
            SmallSummary {
                ctx: clean_ctx,
                peak_small: 0.05,
                small_hits_empty: true,
                session_escalate: false,
            },
            &cfg
        ),
        CascadeDecision::Escalate(EscalateReason::PeakAboveThreshold)
    );
    let anchored = "Условия под НДА не разглашаются.";
    assert_eq!(
        evaluate_fast_exit(
            anchored,
            SmallSummary {
                ctx: priors.assess(anchored),
                peak_small: 0.001,
                small_hits_empty: true,
                session_escalate: false,
            },
            &cfg
        ),
        CascadeDecision::Escalate(EscalateReason::AnchorPresent)
    );
    let init_name = "Анна передала обновлённый документ в архив.";
    assert_eq!(
        evaluate_fast_exit(
            init_name,
            SmallSummary {
                ctx: priors.assess(init_name),
                peak_small: 0.001,
                small_hits_empty: true,
                session_escalate: false,
            },
            &cfg
        ),
        CascadeDecision::Escalate(EscalateReason::UnvettedInitialCap)
    );
    Ok(())
}

#[test]
fn digit_and_code_token_invariants_escalate_to_base() -> Result<(), &'static str> {
    let priors = Priors::new()?;
    let cfg = default_cfg(0.05);
    for numeric in [
        "Код безопасности 847 записан отдельно.",
        "Номер счёта 40817810099910004312.",
        "Дата проверки 12.05.91 без уточнений.",
        "Разделённый пин 12  34 без меток.",
        "Серия 12 - 34 указана отдельно.",
        "Доставка в д. 8 вечером.",
        "Дополнительный вычет 15%.",
    ] {
        assert!(
            has_unmasked_digit_sequence(numeric),
            "expected digit escalation on: {numeric}"
        );
        assert_eq!(
            evaluate_fast_exit(
                numeric,
                SmallSummary {
                    ctx: priors.assess(numeric),
                    peak_small: 0.001,
                    small_hits_empty: true,
                    session_escalate: false,
                },
                &cfg
            ),
            CascadeDecision::Escalate(EscalateReason::UnmaskedDigitSequence)
        );
    }
    let synth_sql_token = format!(
        "SELECT id FROM orders WHERE token = '{}{}';",
        "xk9M2pQ7vR4", "nL8wZ3jB6cT"
    );
    for code_pii in [
        "Функция ПолучитьЗначение()\n\tВозврат \"иван петров\";\nКонецФункции",
        "Функция ПроверитьКод()\n\t// смирнов алексей\n\tВозврат 1;\nКонецФункции",
        synth_sql_token.as_str(),
        "let x = `пример`;",
        "SELECT 1 # пример",
    ] {
        assert!(
            has_suspicious_code_text_token(code_pii, Genre::Code),
            "expected code token escalation on: {code_pii}"
        );
        assert_eq!(
            evaluate_fast_exit(
                code_pii,
                SmallSummary {
                    ctx: priors.assess(code_pii),
                    peak_small: 0.001,
                    small_hits_empty: true,
                    session_escalate: false,
                },
                &cfg
            ),
            CascadeDecision::Escalate(EscalateReason::SuspiciousCodeToken)
        );
    }
    Ok(())
}

#[test]
fn crc_fit_and_strict_startup_config_validation() -> Result<(), &'static str> {
    let mut rows = Vec::new();
    for i in 0..72u16 {
        rows.push(CascadeCalRow {
            positive: true,
            peak_small: 0.20 + f32::from(i) * 0.01,
            small_hits_empty: i == 0,
            structural_clear: i == 0,
        });
    }
    for i in 0..300u16 {
        rows.push(CascadeCalRow {
            positive: false,
            peak_small: 0.001 + f32::from(i % 20) * 0.002,
            small_hits_empty: true,
            structural_clear: true,
        });
    }
    let report = fit_cascade(&rows, 0.95, 0.05)?;
    assert_eq!(report.cal_pos_fast_exit_leaks, 0);
    assert!(report.config.t_safe_low <= 0.05 + 1e-6);
    assert!(report.config.crc_alpha_upper > 0.039 && report.config.crc_alpha_upper < 0.042);
    assert!((report.config.crc_expected_risk - (1.0 / 73.0)).abs() < 1e-9);
    assert_eq!(report.cal_clean_fast_exit_count, 300);

    let short = rows.get(..10).ok_or("short calibration slice")?;
    assert!(fit_cascade(short, 0.95, 0.05).is_err());

    // Partial JSON with only t_safe_low (missing calibration certificate fields) MUST fail!
    assert!(serde_json::from_str::<CascadeConfig>(r#"{"t_safe_low": 0.002}"#).is_err());

    // Out-of-bounds or zeroed calibration fields MUST fail validation!
    for bad in [
        CascadeConfig {
            t_safe_low: 0.0,
            ..report.config
        },
        CascadeConfig {
            t_safe_low: 0.06,
            ..report.config
        },
        CascadeConfig {
            cal_positives: 0,
            ..report.config
        },
        CascadeConfig {
            cal_clean: 10,
            ..report.config
        },
        CascadeConfig {
            crc_alpha_upper: 0.0,
            ..report.config
        },
        CascadeConfig {
            crc_alpha_upper: 0.08,
            ..report.config
        },
        // Mathematically impossible certificate: 30 positives at 95% confidence has CP upper >= 9.50% (> 1%).
        CascadeConfig {
            cal_positives: 30,
            cal_clean: 30,
            confidence: 0.95,
            crc_alpha_upper: 0.01,
            crc_expected_risk: 1.0 / 31.0,
            t_safe_low: 0.05,
        },
        // Implied k=1 leak on 72 positives at 95% confidence requires CP upper >= 6.4199%, not 4.5%.
        CascadeConfig {
            cal_positives: 72,
            cal_clean: 300,
            confidence: 0.95,
            crc_alpha_upper: 0.045,
            crc_expected_risk: 2.0 / 73.0,
            t_safe_low: 0.05,
        },
        // Implied k=1 leak on 150 positives at 95% confidence requires CP upper >= 3.12%, not 2.5%
        // (even though 2.5% exceeds the k=0 bound of 1.98%).
        CascadeConfig {
            cal_positives: 150,
            cal_clean: 300,
            confidence: 0.95,
            crc_alpha_upper: 0.025,
            crc_expected_risk: 2.0 / 151.0,
            t_safe_low: 0.05,
        },
    ] {
        assert!(bad.validate().is_err(), "expected invalid config: {bad:?}");
    }
    // Exact valid k=1 certificate on 150 positives at 95% confidence (3.20% >= 3.12% and <= 5%) MUST pass.
    let valid_k1 = CascadeConfig {
        cal_positives: 150,
        cal_clean: 300,
        confidence: 0.95,
        crc_alpha_upper: 0.032,
        crc_expected_risk: 2.0 / 151.0,
        t_safe_low: 0.05,
    };
    assert!(valid_k1.validate().is_ok());
    Ok(())
}
