//! Input for the remote teacher is built exclusively from this compile-time catalogue.
//! No file, user prompt or corpus can be supplied to the transport.
use broxy_gate2d::shell::Result;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};
const OUT: &str = ".broxy/gate2-round4/flash";
const SYSTEM: &str = include_str!("../../../tools/gate2_lab/flash4/pilot.txt");
const FINAL: &str = include_str!("../../../tools/gate2_lab/flash4/final.txt");
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Round {
    Low,
    High,
    Refined,
    Compact,
    Batch,
}
const JOBS: [(&str, &str); 12] = [
    ("patient", "самостоятельный диагноз в именительном падеже"),
    (
        "commercial_secret",
        "согласованный размер скидки и срок оплаты",
    ),
    (
        "employee",
        "уникальная должность в маленьком посёлке и возраст",
    ),
    ("patient", "название заболевания в кавычках"),
    (
        "commercial_secret",
        "цена за единицу с особым порядком возврата",
    ),
    ("person", "полное имя подписанта в именительном падеже"),
    (
        "employee",
        "краткая характеристика одного работника с возрастом и местом",
    ),
    (
        "commercial_secret",
        "ставка, вступающая в силу с даты в приложении",
    ),
    (
        "patient",
        "рубрика диагноза, существительное в именительном падеже",
    ),
    ("address", "домашний почтовый адрес получателя"),
    ("commercial_secret", "минимальная стоимость выезда, рубли"),
    ("patient", "медицинский термин без кода или склонения"),
];
const GENRES: [&str; 16] = [
    "нумерованный пункт порядка",
    "строка регламента",
    "деловая переписка",
    "техническая инструкция",
    "ответ координатора",
    "абзац положения об учёте",
    "сообщение внутренней поддержки",
    "фрагмент памятки",
    "вопрос и ответ",
    "лаконичная сводка в чате",
    "примечание к таблице",
    "служебное уведомление",
    "пояснение диспетчера",
    "выдержка из протокола",
    "письмо в отдел проверки",
    "приложение к правилам обслуживания",
];
const ANGLES: [&str; 12] = [
    "перенос срока",
    "проверка перед выдачей",
    "уточнение спорной записи",
    "возврат на доработку",
    "переход на новую форму",
    "право на копию",
    "повторное обращение",
    "сверка источников",
    "ошибка при печати",
    "архивное хранение",
    "дополнение к ответу",
    "дистанционное обслуживание",
];
impl Round {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "low" => Ok(Self::Low),
            "high" => Ok(Self::High),
            "refined" => Ok(Self::Refined),
            "compact" => Ok(Self::Compact),
            "batch" => Ok(Self::Batch),
            _ => Err("unknown stage".into()),
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::High => "high",
            Self::Refined => "refined",
            Self::Compact => "compact",
            Self::Batch => "batch",
        }
    }
    fn size(self) -> usize {
        match self {
            Self::Low | Self::High | Self::Refined | Self::Compact => 24,
            Self::Batch => 768,
        }
    }
    fn request(self, id: usize) -> Result<Vec<u8>> {
        if id >= self.size() {
            return Err("job index".into());
        }
        let index = if self == Self::Batch { id + 24 } else { id };
        let (class, slot) = JOBS.get(index % 12).ok_or("class")?;
        let style = GENRES
            .get((index / 12 + index % 12 * 5) % 16)
            .ok_or("style")?;
        let angle = ANGLES
            .get((index / 192 + index % 12 * 7) % 12)
            .ok_or("angle")?;
        let system = match self {
            Self::Low | Self::High => SYSTEM,
            Self::Compact | Self::Batch => {
                include_str!("../../../tools/gate2_lab/flash4/compact.txt")
            }
            Self::Refined if FINAL.len() >= 1000 => FINAL,
            Self::Refined => return Err("missing refined prompt".into()),
        };
        let effort = match self {
            Self::High => "high",
            Self::Low => "low",
            Self::Refined | Self::Compact | Self::Batch => {
                if matches!(*class, "employee" | "patient" | "commercial_secret") {
                    "high"
                } else {
                    "low"
                }
            }
        };
        let content = format!(
            "Класс {class}. СЛОТ — {slot}. Жанр — {style}. Ситуация — {angle}. Выдай JSON."
        );
        Ok(serde_json::to_vec(
            &json!({"model":"deepseek-flash","messages":[{"role":"system","content":system.trim()},{"role":"user","content":content}],"response_format":{"type":"json_object"},"max_tokens":if matches!(self,Self::Compact|Self::Batch){2304}else{1536},"thinking":{"type":"enabled"},"reasoning_effort":effort,"stream":false}),
        )?)
    }
}
fn send(stage: Round, id: usize) -> Result<()> {
    let req = stage.request(id)?;
    let root = Path::new(OUT).join(stage.name());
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
    let [name, n] = args.as_slice() else {
        return Err("stage and ordinal required".into());
    };
    let stage = Round::parse(name)?;
    send(stage, n.parse()?)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paired_effort_is_the_only_pilot_difference() -> Result<()> {
        let mut a: serde_json::Value = serde_json::from_slice(&Round::Low.request(2)?)?;
        let b: serde_json::Value = serde_json::from_slice(&Round::High.request(2)?)?;
        assert_eq!(a.get("model"), Some(&json!("deepseek-flash")));
        *a.get_mut("reasoning_effort").ok_or("effort")? = json!("high");
        assert_eq!(a, b);
        assert!(Round::parse("../custom").is_err());
        assert!(Round::Batch.request(usize::MAX).is_err());
        Ok(())
    }
}
