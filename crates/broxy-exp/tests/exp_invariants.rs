#[cfg(feature = "exp-persona")]
mod persona_tests {
    use broxy_exp::{
        NumericDecision, NumericPolicy, PersonaConfig, PersonaEntity, PersonaKind, PersonaScrubber,
    };
    use broxy_vault::SessionSalt;
    use proptest::prelude::*;

    #[test]
    fn invariant_1_anti_memory_poisoning_ephemeral_salted_tags() {
        let entity = PersonaEntity {
            kind: PersonaKind::Person,
            canonical: "Иван Петров".to_string(),
            aliases: vec!["Ваня".to_string()],
        };
        let cfg = PersonaConfig {
            entities: vec![entity],
            ..PersonaConfig::default()
        };

        let mut s1 = PersonaScrubber::new(SessionSalt::from_bytes([1u8; 32]), cfg.clone());
        let mut s2 = PersonaScrubber::new(SessionSalt::from_bytes([2u8; 32]), cfg);

        let r1 = s1.scrub("Иван Петров написал, что Ваня приедет завтра.");
        let r2 = s2.scrub("Иван Петров написал, что Ваня приедет завтра.");

        // Neither original name nor alias survives
        assert!(!r1.text.contains("Иван Петров"));
        assert!(!r1.text.contains("Ваня"));
        // Same entity + alias collapse to ONE consistent tag within session 1
        let tags_s1: Vec<&str> = r1.text.split_whitespace().filter(|w| w.starts_with("@p_")).collect();
        assert_eq!(tags_s1.len(), 2);
        assert_eq!(tags_s1[0], tags_s1[1]);
        // Static cross-session tags like `@P1` are NEVER produced
        assert!(!r1.text.contains("@P1"));
        assert!(!r2.text.contains("@P1"));
        // Different sessions produce distinct salted tags (anti-memory-poisoning!)
        assert_ne!(r1.text, r2.text, "two sessions MUST NOT reuse the same persona tag");
    }

    #[test]
    fn invariant_2_preserves_payment_corridors_public_terms_and_honors_inline_overrides() {
        let cfg = PersonaConfig {
            entities: vec![
                PersonaEntity {
                    kind: PersonaKind::Counterparty,
                    canonical: "Ромашка ООО".to_string(),
                    aliases: vec!["SEPA".to_string(), "EUR".to_string(), "Берлин".to_string()],
                },
                PersonaEntity {
                    kind: PersonaKind::Person,
                    canonical: "Анна".to_string(),
                    aliases: vec![],
                },
            ],
            protected_public_terms: vec!["Берлин".to_string(), "ибупрофен".to_string()],
            numeric_policy: NumericPolicy::KeepExact,
        };

        let mut scrubber = PersonaScrubber::new(SessionSalt::from_bytes([3u8; 32]), cfg);
        let input = "Перевод от Ромашка ООО через SEPA в EUR (не SWIFT USD). \
                     Отель в Берлин, аптека ибупрофен. \
                     Секретный друг !Коля и открытое имя #Анна.";
        let rep = scrubber.scrub(input);

        // Counterparty and `!Коля` are masked
        assert!(!rep.text.contains("Ромашка ООО"));
        assert!(!rep.text.contains("Коля"));
        assert!(!rep.text.contains("!Коля"));
        assert!(rep.text.contains("@org_"));
        assert!(rep.text.contains("@p_"));

        // Payment rails, currencies, public search terms, and `#Анна` are 100% preserved
        for kept in ["SEPA", "EUR", "SWIFT", "USD", "Берлин", "ибупрофен", "Анна"] {
            assert!(rep.text.contains(kept), "DESTROYED protected mechanic `{kept}` in: {}", rep.text);
        }
        assert!(!rep.text.contains("#Анна"), "inline `#` prefix must be stripped");
    }

    #[test]
    fn invariant_3_forbids_blind_linear_scaling_in_tax_or_threshold_contexts() {
        let cfg_preserve = PersonaConfig {
            numeric_policy: NumericPolicy::ScaleOutsideThresholds {
                factor: 2.5,
                use_band_on_threshold: false,
            },
            ..PersonaConfig::default()
        };
        let mut s_preserve = PersonaScrubber::new(SessionSalt::from_bytes([4u8; 32]), cfg_preserve);
        let tax_prompt = "Мой доход 60000 EUR, какой налог и ставка в этом пороге?";
        let rep_preserve = s_preserve.scrub(tax_prompt);
        // MUST NOT scale 60000 -> 150000 (which would jump tax brackets!)
        assert!(rep_preserve.text.contains("60000"), "tax amount was illegally scaled: {}", rep_preserve.text);
        assert!(matches!(
            rep_preserve.numeric_decision,
            NumericDecision::PreservedForTaxThreshold { .. }
        ));

        // Band mode uses explicit corridor band instead of distorted linear scaling
        let cfg_band = PersonaConfig {
            numeric_policy: NumericPolicy::ScaleOutsideThresholds {
                factor: 2.5,
                use_band_on_threshold: true,
            },
            ..PersonaConfig::default()
        };
        let mut s_band = PersonaScrubber::new(SessionSalt::from_bytes([5u8; 32]), cfg_band);
        let rep_band = s_band.scrub("Annual VAT threshold check for 75000 EUR turnover");
        assert!(rep_band.text.contains("[50k..250k]"));
        assert!(matches!(
            rep_band.numeric_decision,
            NumericDecision::BandedForTaxThreshold { .. }
        ));

        // Non-tax business context may safely scale when configured
        let rep_safe = s_band.scrub("Internal hardware budget comparison: 2000 units");
        assert!(rep_safe.text.contains("5000"));
        assert_eq!(rep_safe.numeric_decision, NumericDecision::ScaledSafely);

        // Regression: masking the trigger keyword (`!налог`) MUST NOT unlock linear scaling!
        let rep_masked_kw = s_preserve.scrub("!налог 60000 EUR");
        assert!(
            rep_masked_kw.text.contains("60000"),
            "masking trigger keyword unlocked illegal scaling: {}",
            rep_masked_kw.text
        );
        assert!(matches!(
            rep_masked_kw.numeric_decision,
            NumericDecision::PreservedForTaxThreshold { .. }
        ));
    }

    #[test]
    fn unicode_expanding_lowercase_char_elsewhere_never_disables_ci_entity_masking() {
        let cfg = PersonaConfig {
            entities: vec![
                PersonaEntity {
                    kind: PersonaKind::Person,
                    canonical: "Иван Петров".to_string(),
                    aliases: vec![],
                },
                PersonaEntity {
                    kind: PersonaKind::Person,
                    canonical: "ΝΙΚΟΣ".to_string(),
                    aliases: vec![],
                },
            ],
            ..PersonaConfig::default()
        };
        let mut scrubber = PersonaScrubber::new(SessionSalt::from_bytes([6u8; 32]), cfg);
        // Turkish capital dotted I (`İ` -> 2 lowercased chars) MUST NOT switch matching to case-sensitive!
        let rep = scrubber.scrub("İstanbul office: иван петров подтвердил встречу. ΝΙΚΟΣ и νικος согласны.");
        assert!(
            !rep.text.to_lowercase().contains("иван петров"),
            "configured entity leaked due to unrelated Unicode case expansion: {}",
            rep.text
        );
        assert!(
            !rep.text.contains("ΝΙΚΟΣ") && !rep.text.contains("νικος"),
            "Greek final sigma entity leaked: {}",
            rep.text
        );
        assert!(rep.text.contains("@p_"));
        assert!(rep.text.contains("İstanbul"));
    }

    fn gate_cases(default: u32) -> u32 {
        std::env::var("BROXY_GATE_CASES")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&n| n > 0)
            .map_or(default, |n| n.max(default))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(gate_cases(256)))]
        #[test]
        fn prop_tax_context_never_applies_linear_scaling(
            amount in 1_000u32..500_000u32,
            factor in 1.2f64..9.5f64,
            kw_idx in 0usize..6usize,
        ) {
            let keywords = ["налог", "НДС", "УСН", "лимит", "tax bracket", "VAT threshold"];
            let kw = keywords[kw_idx];
            let cfg = PersonaConfig {
                numeric_policy: NumericPolicy::ScaleOutsideThresholds {
                    factor,
                    use_band_on_threshold: false,
                },
                ..PersonaConfig::default()
            };
            let mut scrubber = PersonaScrubber::new(SessionSalt::from_bytes([9u8; 32]), cfg);
            let text = format!("Расчёт {kw} для суммы {amount} EUR по SEPA");
            let rep = scrubber.scrub(&text);
            prop_assert!(
                matches!(rep.numeric_decision, NumericDecision::PreservedForTaxThreshold { .. }),
                "illegally scaled tax text: {:?}", rep
            );
            prop_assert!(rep.text.contains(&amount.to_string()));
            prop_assert!(rep.text.contains("EUR"));
            prop_assert!(rep.text.contains("SEPA"));
        }
    }
}

#[cfg(feature = "exp-voice")]
mod voice_tests {
    use broxy_exp::{AudioFrameBuffer, OfflineTranscriber, VoiceError, VoicePipeline, scrub_fillers};
    use broxy_vault::LockStatus;

    struct MockLocalWhisper;

    impl OfflineTranscriber for MockLocalWhisper {
        fn transcribe_pcm(&self, pcm_bytes: &[u8], sample_rate_hz: u32) -> Result<String, VoiceError> {
            assert_eq!(sample_rate_hz, 16_000);
            assert!(!pcm_bytes.is_empty());
            Ok("Эээ ну короче, проверь типа как бы хэш файла и, в общем, сделай diff.".to_string())
        }
    }

    #[test]
    fn voice_pipeline_pins_audio_burns_it_and_scrubs_fillers() {
        let fake_pcm = vec![0x5Au8; 4096];
        let audio = AudioFrameBuffer::capture(&fake_pcm, 16_000).expect("strict mlock capture");
        assert_eq!(
            audio.lock_status(),
            LockStatus::Locked,
            "strict voice capture must never succeed with unlocked swappable audio"
        );
        let out = VoicePipeline::transcribe_and_burn(audio, &MockLocalWhisper).expect("pipeline");
        assert_eq!(out.audio_bytes_burned, 4096);
        assert!(out.fillers_removed >= 5, "fillers={}", out.fillers_removed);
        assert!(out.clean_text.contains("проверь"));
        assert!(out.clean_text.contains("хэш файла"));
        assert!(out.clean_text.contains("diff."));
        assert!(!out.clean_text.to_lowercase().contains("короче"));
        assert!(!out.clean_text.to_lowercase().contains("типа"));

        let (en_clean, en_removed) = scrub_fillers("Um, uh, you know, run cargo test please.");
        assert_eq!(en_removed, 3);
        assert_eq!(en_clean, "run cargo test please.");
    }
}
