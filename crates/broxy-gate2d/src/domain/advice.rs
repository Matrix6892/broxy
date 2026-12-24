//! A local model may only select wording from an action-specific vocabulary.
use super::vault::{Action, Suggestion};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Advice {
    pub folder: String,
    pub tag: String,
    pub comment: String,
    pub comparison: String,
}
#[derive(Serialize)]
pub struct Options {
    pub folders: Vec<String>,
    pub tags: Vec<String>,
    pub comments: Vec<String>,
    pub comparisons: Vec<String>,
}
pub fn options(item: &Suggestion) -> Options {
    let (folder, tag, reminder) = match item.action {
        Action::Keep => (
            "Проверено",
            "без изменений",
            "Оставьте запись до очередной проверки.",
        ),
        Action::HumanReview => (
            "Ручная проверка",
            "нужен владелец",
            "Согласуйте любые изменения с владельцем.",
        ),
        Action::CheckSite => (
            "Проверить сайт",
            "проверить адрес",
            "До сверки адреса не вводите пароль.",
        ),
        Action::PreparePending => (
            "К замене",
            "подготовить замену",
            "Сохраните прежний доступ до подтверждения замены.",
        ),
    };
    let comparisons = if item.duplicates + item.related > 0 {
        vec![
            "Сверьте владельца и способ входа. Сохраните обе записи.".into(),
            "Сравните домены и даты изменения вручную. Не объединяйте автоматически.".into(),
        ]
    } else {
        vec!["Совпадений в переданной группе нет.".into()]
    };
    Options {
        folders: vec![
            format!("{}/{folder}", item.folder),
            format!("{folder}/{}", item.folder),
        ],
        tags: vec![tag.into(), format!("{} · {tag}", item.folder)],
        comments: vec![item.note.into(), format!("{} {reminder}", item.note)],
        comparisons,
    }
}
impl Options {
    pub fn check(&self, output: &str) -> Result<Advice, &'static str> {
        let item: Advice = serde_json::from_str(output).map_err(|_| "invalid suggestion")?;
        if !self.folders.contains(&item.folder)
            || !self.tags.contains(&item.tag)
            || !self.comments.contains(&item.comment)
            || !self.comparisons.contains(&item.comparison)
        {
            return Err("advice outside policy");
        }
        Ok(item)
    }
}
