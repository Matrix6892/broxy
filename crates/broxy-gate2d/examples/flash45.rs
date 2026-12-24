//! No prompt from the filesystem, operator, model response, vault or corpus.
use broxy_gate2d::{domain::corpus::Case, shell::Result};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};
const OUT: &str = ".broxy/gate2-round45/flash";
const LIMIT: usize = 320;
const CLEAN: usize = 192;
const FORMATS: [&str; 16] = [
    "служба поддержки",
    "запись в карточке клиента",
    "ответ по анкете",
    "курьерская переписка",
    "заметка отдела кадров",
    "возврат товара",
    "платёжный диалог",
    "сообщение из банка",
    "обратная связь",
    "окно выдачи",
    "бронирование",
    "согласование заказа",
    "запись в мастерской",
    "обмен в чате",
    "замена пропуска",
    "звонок диспетчеру",
];
const STYLES: [&str; 12] = [
    "деловое письмо",
    "новостная заметка",
    "раздел инструкции",
    "пункт положения",
    "обычный разговор",
    "короткий ответ поддержки",
    "памятка",
    "описание сбоя",
    "объявление",
    "техническая справка",
    "пояснение заказчику",
    "отчёт о проделанной работе",
];
const TOPICS: [&str; 16] = [
    "ремонт оборудования",
    "срок ожидания",
    "изменение расписания",
    "переработка отходов",
    "внутреннее устройство",
    "выпуск обновления",
    "закрытие сезонной площадки",
    "уход за растениями",
    "приём поставок",
    "измерение влажности",
    "отмена поездки",
    "проверка оплаты",
    "работа библиотеки",
    "восстановление доступа",
    "заполнение бланков",
    "профилактика простуды",
];
const SLOTS: [&str; 8] = [
    "личное имя с фамилией в именительном падеже",
    "фамилия и инициалы получателя",
    "домашний адрес с квартирой",
    "телефон для связи",
    "дата рождения",
    "номер счёта получателя",
    "имя заявителя в родительном падеже",
    "личная электронная почта",
];
fn request(id: usize) -> Result<Vec<u8>> {
    if id >= LIMIT {
        return Err("job index".into());
    }
    let (effort, content) = if id < CLEAN {
        let style = STYLES.get(id % 12).ok_or("style")?;
        let topic = TOPICS.get(id / 12).ok_or("topic")?;
        (
            "low",
            format!("Свободная задача. Форма — {style}. Тема — {topic}. Нужен JSON."),
        )
    } else {
        let n = id - CLEAN;
        let format = FORMATS.get(n / 8).ok_or("format")?;
        let slot = SLOTS.get(n % 8).ok_or("slot")?;
        (
            "high",
            format!("Задача со слотом. Форма — {format}. Метка [X] обозначает {slot}. Нужен JSON."),
        )
    };
    let system = include_str!("../../../tools/gate2_lab/r45/prompt.txt");
    Ok(serde_json::to_vec(
        &serde_json::json!({"model":"deepseek-flash","messages":[{"role":"system","content":system.trim()},{"role":"user","content":content}],"response_format":{"type":"json_object"},"max_tokens":3072,"thinking":{"type":"enabled"},"reasoning_effort":effort,"stream":false}),
    )?)
}
fn sample(id: usize, index: usize, template: &str) -> Result<Case> {
    use broxy_gate2d::domain::{
        corpus::validate,
        synthetic::expand,
        wire::{Hit, Kind},
    };
    if id >= LIMIT
        || index >= 6
        || template.matches("[X]").count() != usize::from(id >= CLEAN)
        || !(8..=45).contains(&template.split_whitespace().count())
        || template.len() > 800
    {
        return Err("row shape".into());
    }
    let bare = template.replace("[X]", "слот");
    let mut initial = true;
    for c in bare.chars() {
        match c {
            'А'..='Я' | 'Ё' if initial => initial = false,
            'а'..='я' | 'ё' => initial = false,
            '.' | '?' | '!' => initial = true,
            ' ' | ',' | '—' | '–' | '-' | ':' => {}
            _ => return Err("template characters".into()),
        }
    }
    if [
        "оферт",
        "норма",
        "анонимн",
        "публичн",
        "справочн",
        "конфиденц",
        "пароль",
        "логин",
    ]
    .iter()
    .any(|k| bare.to_lowercase().contains(k))
    {
        return Err("cue".into());
    }
    let mut item = Case {
        id: format!("flash-{id}-{index}"),
        text: template.to_owned(),
        gold_spans: vec![],
        must_preserve: vec![],
    };
    if id >= CLEAN {
        let n = (6 * id + index) * 113 + 715331;
        let (value, kind) = match id % 8 {
            0 => (expand("{fio}", n)?, Kind::Person),
            1 => (expand("{initials}", n)?, Kind::Person),
            2 => (expand("{addr}", n)?, Kind::Address),
            3 => (
                format!("+7 (000) 000-{:02}-{:02}", n / 100 % 100, n % 100),
                Kind::Person,
            ),
            4 => (
                format!("{:02}.{:02}.{}", 1 + n % 28, 1 + n / 28 % 12, 1950 + n % 52),
                Kind::Person,
            ),
            5 => (format!("000000000000{n:08}"), Kind::Person),
            6 => (expand("{gen}", n)?, Kind::Person),
            7 => (expand("{mail}", n)?, Kind::Person),
            _ => return Err("slot".into()),
        };
        item.text = template.replace("[X]", &value);
        item.gold_spans.push(Hit {
            kind,
            substring: value,
        });
    }
    validate(&item)?;
    Ok(item)
}
fn decode() -> Result<()> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Batch {
        rows: [String; 6],
    }
    let root = Path::new(OUT);
    let mut out = fs::File::create_new(root.join("synthetic.jsonl"))?;
    let mut accepted = [0_u32; 2];
    for id in 0..LIMIT {
        let digest = format!("{:x}", Sha256::digest(request(id)?));
        if fs::read_to_string(root.join(format!("{id:04}.sent")))? != digest {
            return Err("catalog changed".into());
        }
        let path = root.join(format!("{id:04}.json"));
        if !path.is_file() {
            continue;
        }
        let raw: serde_json::Value =
            serde_json::from_slice(&fs::read(path)?).map_err(|_| "bad response")?;
        if raw
            .pointer("/choices/0/finish_reason")
            .and_then(|v| v.as_str())
            != Some("stop")
        {
            continue;
        }
        let Some(body) = raw
            .pointer("/choices/0/message/content")
            .and_then(|v| v.as_str())
        else {
            continue;
        };
        let Ok(batch) = serde_json::from_str::<Batch>(body) else {
            continue;
        };
        for (i, s) in batch.rows.iter().enumerate() {
            let Ok(row) = sample(id, i, s.trim()) else {
                continue;
            };
            let n = accepted
                .get_mut(usize::from(!row.gold_spans.is_empty()))
                .ok_or("counter")?;
            *n += 1;
            serde_json::to_writer(&mut out, &row)?;
            writeln!(out)?;
        }
    }
    out.sync_all()?;
    println!(
        "{}",
        serde_json::json!({"safe":accepted[0],"sensitive":accepted[1],"planned":6*LIMIT})
    );
    Ok(())
}
fn send(id: usize) -> Result<()> {
    let req = request(id)?;
    let root = Path::new(OUT);
    let file = root.join(format!("{id:04}.json"));
    let ledger = root.join(format!("{id:04}.sent"));
    let digest = format!("{:x}", Sha256::digest(&req));
    if file.is_file() && fs::read_to_string(&ledger)? == digest {
        return Ok(());
    }
    let mut mark = fs::File::create_new(ledger)?;
    mark.write_all(digest.as_bytes())?;
    mark.sync_all()?;
    let mut job = Command::new("bash")
        .args([
            "--noprofile",
            "--norc",
            "-c",
            include_str!("../../../tools/gate2_lab/flash4/transport.sh"),
        ])
        .env_remove("BASH_ENV")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let input = job.stdin.take().ok_or("request pipe")?.write_all(&req);
    let out = job.wait_with_output()?;
    input?;
    if !out.status.success() {
        return Err(format!(
            "request {id} failed with code {:?}, no automatic retry",
            out.status.code()
        )
        .into());
    }
    let response: serde_json::Value =
        serde_json::from_slice(&out.stdout).map_err(|_| "bad response")?;
    if !response
        .get("choices")
        .is_some_and(serde_json::Value::is_array)
    {
        return Err("choices missing".into());
    }
    let mut handle = fs::File::create_new(file)?;
    handle.write_all(&out.stdout)?;
    handle.sync_all()?;
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [action] if action == "decode" => decode(),
        [action, n] if action == "submit" => send(n.parse()?),
        [action] if action == "catalog" => {
            for id in 0..LIMIT {
                println!("{id:04} {:x}", Sha256::digest(request(id)?));
            }
            Ok(())
        }
        _ => Err("submit ordinal, catalog or decode".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn closed_catalog_and_protected_slot() -> Result<()> {
        assert!(request(LIMIT).is_err());
        let safe: serde_json::Value = serde_json::from_slice(&request(CLEAN - 1)?)?;
        let private: serde_json::Value = serde_json::from_slice(&request(CLEAN)?)?;
        assert_eq!(
            safe.pointer("/messages/0/content"),
            private.pointer("/messages/0/content")
        );
        assert_eq!(
            safe.get("reasoning_effort").and_then(|v| v.as_str()),
            Some("low")
        );
        assert_eq!(
            private.get("reasoning_effort").and_then(|v| v.as_str()),
            Some("high")
        );
        let text = "Когда откроете заявку, проверьте получателя, там должен быть [X].";
        assert_eq!(sample(CLEAN, 0, text)?.gold_spans.len(), 1);
        assert!(sample(0, 0, text).is_err());
        assert!(sample(CLEAN, 0, &text.repeat(2)).is_err());
        assert!(sample(CLEAN, 0, &format!("{text} 1234")).is_err());
        assert!(
            sample(
                0,
                0,
                "Пожалуйста, исправьте имя Тестова в данных этой заявки."
            )
            .is_err()
        );
        assert!(
            sample(
                1,
                0,
                "После перезапуска очередь ушла, в журнале больше нет предупреждений."
            )?
            .gold_spans
            .is_empty()
        );
        Ok(())
    }
}
