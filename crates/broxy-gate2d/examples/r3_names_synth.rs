//! Generator has no access to NEREL text or labels. A separate veto filters lexical collisions.
use broxy_gate2d::{
    domain::{
        corpus::{Case, validate},
        synthetic::expand,
        wire::{Hit, Kind},
    },
    shell::Result,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::Path,
};

const GOAL: usize = 4096;
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
enum Place {
    Lead,
    Inside,
    End,
}
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
enum Form {
    Single,
    Pair,
    Full,
}
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct Shape {
    form: Form,
    position: Place,
    words: usize,
    commas: usize,
}
type Counts = BTreeMap<Shape, usize>;
type Vocabulary = BTreeSet<String>;

fn words(text: &str) -> Vec<String> {
    let folded = text.to_lowercase().replace('ё', "е");
    folded
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}
fn vocabulary(root: &Path) -> Result<Vocabulary> {
    let mut veto = Vocabulary::new();
    for (split, total) in [("train", 746), ("dev", 94), ("test", 93)] {
        let mut docs = 0;
        for entry in fs::read_dir(root.join(split))? {
            let path = entry?.path();
            if path.extension().is_some_and(|ext| ext == "txt") {
                veto.extend(words(&fs::read_to_string(path)?));
                docs += 1;
            }
        }
        if docs != total {
            return Err("incomplete token veto".into());
        }
    }
    Ok(veto)
}
fn profile(rows: &str) -> Result<Counts> {
    let mut counts = Counts::new();
    for line in rows.lines() {
        let row: Case = serde_json::from_str(line).map_err(|_| "invalid local profile input")?;
        validate(&row)?;
        let length = words(&row.text).len();
        let mut next = 0;
        for hit in row.gold_spans {
            let tail = row.text.get(next..).ok_or("label order")?;
            let start = next + tail.find(&hit.substring).ok_or("missing label")?;
            next = start + hit.substring.len();
            let left = words(row.text.get(..start).ok_or("label boundary")?).len();
            let size = words(&hit.substring).len();
            let right = length.saturating_sub(left + size);
            let form = match size {
                0 => return Err("empty name".into()),
                1 => Form::Single,
                2 => Form::Pair,
                3.. => Form::Full,
            };
            let position = if left * 4 <= right {
                Place::Lead
            } else if right * 4 <= left {
                Place::End
            } else {
                Place::Inside
            };
            let shape = Shape {
                form,
                position,
                words: if length < 10 {
                    8
                } else if length < 16 {
                    12
                } else {
                    18
                },
                commas: row.text.matches(',').count().min(2),
            };
            *counts.entry(shape).or_default() += 1;
        }
    }
    if counts.is_empty() {
        return Err("empty profile".into());
    }
    Ok(counts)
}
#[derive(Clone, Copy)]
enum CaseForm {
    Nominative,
    Dative,
}
fn inflect(variant: usize, case: CaseForm) -> Result<(String, String, String)> {
    let fio = expand("{fio}", variant)?;
    let (nom, father) = fio.rsplit_once(' ').ok_or("patronymic")?;
    let (pair, parent) = match case {
        CaseForm::Nominative => (nom.to_owned(), father.to_owned()),
        CaseForm::Dative => {
            let dative = if let Some(stem) = father.strip_suffix("на") {
                format!("{stem}не")
            } else {
                format!("{father}у")
            };
            (expand("{dat}", variant)?, dative)
        }
    };
    let (surname, first) = pair.split_once(' ').ok_or("synthetic pair")?;
    Ok((surname.to_owned(), first.to_owned(), parent))
}
fn name(form: Form, seed: usize, case: CaseForm) -> Result<String> {
    // Keep the existing synthetic lexicon but skip its deliberate mixed-script noise.
    let variant = if seed.is_multiple_of(13) {
        seed + 1
    } else {
        seed
    };
    let (surname, first, parent) = inflect(variant, case)?;
    Ok(match (form, seed.is_multiple_of(3)) {
        (Form::Single, _) => surname,
        (Form::Pair, true) => format!("{surname} {first}"),
        (Form::Pair, false) => format!("{first} {surname}"),
        (Form::Full, true) => format!("{surname} {first} {parent}"),
        (Form::Full, false) => format!("{first} {parent} {surname}"),
    })
}
fn pick(pool: &[&str], seed: usize) -> Result<String> {
    let index = seed.checked_rem(pool.len()).ok_or("empty template pool")?;
    Ok(pool.get(index).ok_or("template index")?.to_string())
}
fn context(size: usize, seed: usize) -> Result<String> {
    // Independent snippets, chosen before any token check. Long examples combine
    // two different snippets, so failure of one literal cannot empty an entire bin.
    let phrases = [
        "Возвраты оформляются раздельно.",
        "Накладные подшиваются ежесменно.",
        "Корректировки согласовываются заблаговременно.",
        "Расхождения перепроверяются вручную.",
        "Устаревшие дубликаты утилизированы.",
        "Пронумерованные бланки подшиты.",
        "Неподписанные накладные возвращаются отправителям.",
        "Сопроводительные документы передаются диспетчеру.",
        "Упаковочные ярлыки рассортированы.",
        "Пропущенные реквизиты дополняются вручную.",
        "Распечатанные ведомости передаются кладовщику.",
        "Исправленные реестры возвращены экспедиторам.",
        "Обезличенные выгрузки архивируются еженедельно.",
        "Сверенные квитанции оцифровываются посменно.",
        "Заполненные карточки сканируются поочерёдно.",
        "Поступившие заявки перенаправлены диспетчерам.",
        "Внеплановая инвентаризация завершена досрочно.",
        "Подписанные экземпляры переправлены заказчикам.",
        "Подготовленные отправления опломбированы.",
        "Распечатки рассортированы поштучно.",
        "Невостребованные чеки аннулированы.",
    ];
    match size {
        8 => Ok(String::new()),
        12 => pick(&phrases, seed),
        18 => {
            let first = pick(&phrases, seed)?;
            let next = pick(&phrases, seed + 1 + (seed / 37) % 20)?;
            Ok(format!("{first} {next}"))
        }
        _ => Err("unknown length bin".into()),
    }
}
fn choose(words: &str, seed: usize) -> Result<String> {
    let choices: Vec<_> = words.split_whitespace().collect();
    pick(&choices, seed)
}
fn render(shape: Shape, seed: usize) -> Result<Case> {
    // Synthetic office/dispatch grammar. Every literal below is authored here.
    let objects: Vec<_> = "Отгрузочные ведомости|Складские накладные|Сменные задания|\
        Путевые листы|Приходные ордера|Маршрутные квитанции|Сопроводительные бланки|\
        Упаковочные листы|Кассовые чеки|Товарные накладные|Транспортные реестры|\
        Складские описи|Приёмочные протоколы|Почтовые отправления|Заявки курьеров|\
        Карточки заказчиков|Журналы отгрузок|Дубликаты квитанций|Отчёты экспедиторов|\
        Распечатки маршрутов|Выгрузки заявок"
        .split('|')
        .collect();
    let verb = choose(
        "перепроверяет сверяет сортирует проверяет регистрирует просматривает \
        подписывает группирует сканирует распечатывает подшивает архивирует подготавливает",
        seed / 43,
    )?;
    let case = if (seed / 61).is_multiple_of(2) {
        CaseForm::Dative
    } else {
        CaseForm::Nominative
    };
    let subject = name(shape.form, seed, case)?;
    let role = expand("{role}", seed / 17)?;
    let mut object = pick(&objects, seed / 131)?;
    for i in 1..=shape.commas {
        let extra = pick(&objects, seed / 131 + i * (1 + seed / 211 % 9))?;
        object.push_str(&format!(", {}", extra.to_lowercase()));
    }
    let adverb = choose(
        "ежесменно поочерёдно повторно вручную еженедельно предварительно \
        поутру ежевечерне заблаговременно поэтапно",
        seed / 307,
    )?;
    let extra = context(shape.words, seed / 31)?;
    let modal = choose(
        "поручено перепоручено рекомендовано предписано доверено поручили \
        доверили",
        seed / 179,
    )?;
    let infinitive = choose(
        "перепроверить сверить рассортировать зарегистрировать подшить распечатать \
        отсканировать заархивировать подготовить сгруппировать",
        seed / 43,
    )?;
    let (prefix, suffix) = match (case, shape.position) {
        (CaseForm::Dative, Place::Lead) => (
            String::new(),
            format!(
                " {modal} {adverb} {infinitive} {}. {extra}",
                object.to_lowercase()
            ),
        ),
        (CaseForm::Dative, Place::Inside) => (
            format!("{object} "),
            format!(" {modal} {infinitive} {adverb}. {extra}"),
        ),
        (CaseForm::Dative, Place::End) => (
            format!("{extra} {object} {infinitive} {adverb} {modal} "),
            String::from("."),
        ),
        (CaseForm::Nominative, Place::Lead) => (
            String::new(),
            format!(" {adverb} {verb} {}. {extra}", object.to_lowercase()),
        ),
        (CaseForm::Nominative, Place::Inside) => (
            format!("{object} {role} "),
            format!(" {verb} {adverb}. {extra}"),
        ),
        (CaseForm::Nominative, Place::End) => (
            format!("{extra} {object} {adverb} {verb} {role} "),
            String::from("."),
        ),
    };
    let text = format!("{prefix}{subject}{suffix}").trim().to_owned();
    let must_preserve = [prefix, suffix]
        .into_iter()
        .filter(|s| s.chars().any(char::is_alphabetic))
        .map(|s| s.trim().to_owned())
        .collect();
    Ok(Case {
        id: format!("synth-r3-{seed}"),
        text,
        gold_spans: vec![Hit {
            substring: subject,
            kind: Kind::Person,
        }],
        must_preserve,
    })
}
fn generate(counts: &Counts, denied: &Vocabulary, output: &Path) -> Result<()> {
    let total: usize = counts.values().sum();
    let mut rows = BTreeMap::new();
    let mut seen = Vocabulary::new();
    let mut cumulative = 0;
    let mut attempt = 0_usize;
    for (&shape, frequency) in counts {
        cumulative += frequency;
        let target = GOAL * cumulative / total;
        let mut tries = 0;
        while rows.len() < target {
            tries += 1;
            attempt += 1;
            if tries > 500_000 {
                println!(
                    "unfilled shape={} rows={}",
                    serde_json::to_string(&shape)?,
                    rows.len()
                );
                return Err("insufficient unique synthetic rows".into());
            }
            // Deterministic permutation decouples dictionary choices from shape order.
            let seed = (attempt * 7_919_917) % 99_999_989;
            let row = render(shape, seed)?;
            if words(&row.text).iter().any(|t| denied.contains(t))
                || !seen.insert(row.text.to_owned())
            {
                continue;
            }
            validate(&row)?;
            rows.insert(seed, row);
        }
    }
    let mut output = fs::File::create_new(output)?;
    for row in rows.values() {
        serde_json::to_writer(&mut output, row)?;
        output.write_all(b"\n")?;
    }
    output.sync_all()?;
    println!(
        "synthetic_rows={} vetoed_or_duplicate={} shared_tokens=0",
        rows.len(),
        attempt - rows.len()
    );
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [source, dest] = args.as_slice() else {
        return Err("expected source output".into());
    };
    let dest = Path::new(dest);
    let counts = profile(&fs::read_to_string(dest.join("local.jsonl"))?)?;
    let histogram: Vec<_> = counts.iter().collect();
    let file = fs::File::create_new(dest.join("profile.json"))?;
    serde_json::to_writer(file, &histogram)?;
    let denied = vocabulary(Path::new(source))?;
    generate(&counts, &denied, &dest.join("synthetic.jsonl"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_tokens_in_profile_and_folded_veto() -> Result<()> {
        let input = r#"{"id":"t","text":"Тирвел сверил маршрут.","gold_spans":[{"substring":"Тирвел","kind":"person"}],"must_preserve":[]}"#;
        let counts = profile(input)?;
        let (shape, n) = counts.first_key_value().ok_or("profile")?;
        assert!(*n == 1 && shape.form == Form::Single && shape.position == Place::Lead);
        assert!(!serde_json::to_string(shape)?.contains("Тирвел"));
        assert_eq!(words("Ёлка, 42!"), ["елка", "42"]);
        assert!(profile("").is_err());
        Ok(())
    }

    #[test]
    fn project_names_inflect_for_instructions() -> Result<()> {
        for variant in [64, 65] {
            let (surname, first, parent) = inflect(variant, CaseForm::Dative)?;
            assert_eq!(format!("{surname} {first}"), expand("{dat}", variant)?);
            assert!(parent.ends_with("не") || parent.ends_with("ичу"));
        }
        Ok(())
    }

    #[test]
    fn forms_have_distinct_positions_and_valid_labels() -> Result<()> {
        for (form, size) in [(Form::Single, 1), (Form::Pair, 2), (Form::Full, 3)] {
            for position in [Place::Lead, Place::Inside, Place::End] {
                let shape = Shape {
                    form,
                    position,
                    words: 12,
                    commas: 1,
                };
                let row = render(shape, 77)?;
                validate(&row)?;
                let span = &row.gold_spans.first().ok_or("label")?.substring;
                assert_eq!(words(span).len(), size);
                assert_eq!(row.text.starts_with(span), position == Place::Lead);
                assert_eq!(
                    row.text.trim_end_matches('.').ends_with(span),
                    position == Place::End
                );
            }
        }
        Ok(())
    }
}
