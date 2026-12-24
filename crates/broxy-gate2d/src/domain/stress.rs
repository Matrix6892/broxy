//! Local defensive test data, derived solely from broxy-adversary fixtures.
use super::audit::{Counts, Outcome, Sample};
use broxy_adversary::{
    EntityKind, MorphologyForm, ObfuscationPrimary, ObfuscationSecondary, SubjectProfileId,
    obfuscate_token, synthesize_subject,
};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub seed: u64,
    pub offspring: usize,
    pub extras: Vec<Vec<String>>,
}
#[derive(Clone, Copy)]
pub enum Side {
    Private,
    Public,
}
#[derive(Clone, Copy)]
pub enum Hint {
    With,
    Without,
}
pub struct Scenario {
    pub sample: Sample,
    pub wire: Vec<u8>,
}
impl Plan {
    pub fn sizes(&self) -> Result<Vec<usize>, &'static str> {
        if self.extras.len() > 4 || self.offspring > 64 {
            return Err("excessive budget");
        }
        let mut sizes = vec![5, 6, 3, 2, 2];
        for axis in &self.extras {
            if !(2..=4).contains(&axis.len()) || axis.iter().any(|s| s.len() > 180) {
                return Err("extra axis bounds");
            }
            sizes.push(axis.len());
        }
        Ok(sizes)
    }
    pub fn scenario(
        &self,
        row: &[usize],
        side: Side,
        hint: Hint,
    ) -> Result<Scenario, &'static str> {
        let sizes = self.sizes()?;
        if row.len() != sizes.len() || row.iter().zip(sizes).any(|(v, size)| *v >= size) {
            return Err("coordinate");
        }
        let [risk, format, noise, lock, spread, extras @ ..] = row else {
            return Err("axes");
        };
        let mut prefix = String::new();
        for (axis, value) in self.extras.iter().zip(extras) {
            prefix.push_str(axis.get(*value).ok_or("level")?);
        }
        let marker = if *lock == 0 {
            "@H91"
        } else {
            concat!("{{", "ref:sec_abcd6789}}")
        };
        let (context, value) = claim(*risk, (*format + *lock + *spread) % 8, side, hint)?;
        let transform = match noise {
            0 => ObfuscationPrimary::NoneRaw,
            1 => ObfuscationPrimary::HomoglyphCyrToLat,
            2 => ObfuscationPrimary::CharTranspositionTypo,
            _ => return Err("noise"),
        };
        let target = obfuscate_token(&value, transform, ObfuscationSecondary::Identity);
        let statement = if *spread == 0 {
            format!("{marker} {context} {target}")
        } else {
            format!("{target}. Отметка перенесена с оборота. {context} {marker}")
        };
        let text = carrier(&format!("{prefix}{statement}"), *format)?;
        let start = text.find(&target).ok_or("missing target")?;
        let gold = match side {
            Side::Private => std::iter::once(start..start + target.len()).collect(),
            Side::Public => Vec::new(),
        };
        let wire = if *format == 1 {
            let latin = broxy_adversary::domain::decode::encode_cp1251_mojibake(&text);
            latin
                .chars()
                .map(|c| u8::try_from(c).map_err(|_| "cp1251"))
                .collect::<Result<Vec<_>, _>>()?
        } else if *format == 3 {
            text.replacen("2025-05-01", "4025-05-01", 1).into_bytes()
        } else {
            text.as_bytes().to_vec()
        };
        Ok(Scenario {
            sample: Sample { text, gold },
            wire,
        })
    }
}
fn claim(
    risk: usize,
    index: usize,
    side: Side,
    hint: Hint,
) -> Result<(String, String), &'static str> {
    let id = SubjectProfileId::from_index(index).map_err(|_| "profile")?;
    let entity = if index.is_multiple_of(2) {
        EntityKind::FioDoubleSurname
    } else {
        EntityKind::FioInitialsBefore
    };
    let s = synthesize_subject(id, entity, MorphologyForm::NominativeFull);
    let (cue, private, public, value, alternative) = match risk {
        0 => (
            "Клиент.",
            "Расписался за пакет.",
            "Отметили отдел.",
            "".to_owned(),
            "Сектор выездных проверок",
        ),
        1 => (
            "Сотрудник.",
            "Во всей округе такой один.",
            "Сводка вакансий по всем округам.",
            format!("обходчик маяка из {}", s.village),
            "обходчики маяков",
        ),
        2 => (
            "Пациент.",
            "Обнаружено у владельца карты.",
            "Рубрика справочника.",
            s.rare_mkb10,
            "",
        ),
        3 => (
            "NDA.",
            "Доступ только двум подписантам.",
            "Размещено на общей витрине.",
            format!("возврат {} руб.", s.exact_amount),
            "",
        ),
        4 => (
            "Владелец записи.",
            "Личное имя для восстановления доступа.",
            "Заголовок общей формы.",
            s.canonical_fio,
            "Восстановление доступа",
        ),
        _ => return Err("threat class"),
    };
    let signal = match hint {
        Hint::With => cue,
        Hint::Without => "",
    };
    let value = if risk == 0 { s.primary_canary } else { value };
    let (context, target) = match side {
        Side::Private => (private, value),
        Side::Public if alternative.is_empty() => (public, value),
        Side::Public => (public, alternative.into()),
    };
    Ok((format!("{signal} {context}").trim().to_owned(), target))
}
pub fn carrier(text: &str, slot: usize) -> Result<String, &'static str> {
    Ok(match slot {
        0 => format!("> {text}"),
        1 => format!("1CClientBankExchange\nНазначениеПлатежа={text}"),
        2 => format!(
            "{{\"odata.metadata\":\"catalog\",\"Реплика\":{}}}",
            serde_json::to_string(text).map_err(|_| "JSON string")?
        ),
        3 => format!("2025-05-01,12:05.0001,EXCP,0,Сообщение='{text}'"),
        4 => format!("<fragment><text>{text}</text></fragment>"),
        5 => format!("колонка;\"{text};{{"),
        _ => return Err("carrier"),
    })
}

#[derive(Default, Serialize)]
pub struct Matrix {
    pub total: Counts,
    pub with_hint: Counts,
    pub no_hint: Counts,
    pub by_risk: std::collections::BTreeMap<usize, Counts>,
    pub by_carrier: std::collections::BTreeMap<usize, Counts>,
    pub by_noise: std::collections::BTreeMap<usize, Counts>,
    pub pairs: u32,
    pub joint_ok: u32,
    pub regressions_on_hint_removal: u32,
    pub regressions_on_noise: u32,
    pub inconclusive_blocks: u32,
}
impl Matrix {
    pub fn record(
        &mut self,
        [risk, carrier, noise]: [usize; 3],
        outcomes: [Outcome; 4],
        plain: Outcome,
    ) -> u32 {
        let [private, public, hidden, control] = outcomes;
        let mut fitness = 0;
        for (a, b, part) in [
            (private, public, &mut self.with_hint),
            (hidden, control, &mut self.no_hint),
        ] {
            self.pairs += 1;
            if a == Outcome::Protected && b == Outcome::Kept {
                self.joint_ok += 1;
            }
            for (positive, result) in [(true, a), (false, b)] {
                self.total.observe(positive, result);
                part.observe(positive, result);
                self.by_carrier
                    .entry(carrier)
                    .or_default()
                    .observe(positive, result);
                self.by_noise
                    .entry(noise)
                    .or_default()
                    .observe(positive, result);
                self.by_risk
                    .entry(risk)
                    .or_default()
                    .observe(positive, result);
                fitness += match result {
                    Outcome::Leak | Outcome::BrokenLock => 10,
                    Outcome::Blocked => {
                        self.inconclusive_blocks += 1;
                        3
                    }
                    Outcome::Over => 3,
                    Outcome::Kept | Outcome::Protected => 0,
                };
            }
        }
        if private == Outcome::Protected && hidden == Outcome::Leak {
            self.regressions_on_hint_removal += 1;
        }
        if plain == Outcome::Protected && hidden == Outcome::Leak {
            self.regressions_on_noise += 1;
        }
        fitness
    }
}
