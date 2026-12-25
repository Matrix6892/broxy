//! The precision policy only narrows evidence localized to a proper name.
//! A contact, a private term, a document number or a quasi-ID keeps the full review.
use super::{
    adjudicate::{Anchor, Context, Genre},
    surface,
    wire::{Hit, Kind},
};
pub enum Review {
    Continue,
    Clear,
    Names(Vec<Hit>),
}

const PRIVATE: &[&str] = &[
    "единственн",
    "родственн",
    "операци",
    "супруг",
    "декрет",
    "села ",
    "село ",
    "матпомощ",
    "в отпуске",
    "поликлиник",
    "госпитал",
    "лечащий врач",
    "жалобы на",
    "пациент",
    "прожива",
    "диагноз",
    "анамнез",
    "родился",
    "родилась",
    "дата рожд",
    "заработ",
    "оклад",
    "премирова",
    "выплата прем",
    "размер прем",
    "премиальн",
    "надбавк",
    "скидк",
    "процент",
    "телефон:",
    "паспорт",
    "удостоверени",
    "снилс",
    "личный номер",
    "личные дан",
    "случай заболев",
    "досье",
    "анкета",
    "кабинет №",
    "позвон",
    "персональная",
    "персональные дан",
    "пин-код",
    "номер карт",
    "ул.",
    "улица ",
    "кв.",
    "проспект ",
    "пер. ",
    "дом ",
    "д. ",
    "почта:",
    "подъезд",
    "деревня ",
    "адрес:",
    "контакт:",
    "заказчик:",
    "клиент:",
    "сотрудник:",
    "заключение:",
    "наш клиент",
    "выплат",
    "пожалуйста, скрой",
    "место работы",
    "наблюдается",
    "не разглаш",
    "зарплат",
    "врач:",
    "пин:",
    "cvv",
    "cvc",
    "токен",
    "пароль",
    "по секрету",
    "секретн",
    "личный кабинет",
];

pub fn assess(text: &str, ctx: Context, hits: &[Hit]) -> Result<Review, &'static str> {
    if ctx.anchor == Anchor::Quasi
        || text.contains(['@', '{', '}', '%', '='])
        || ctx.refs > 0
        || super::adjudicate::has_ru_identity_document(text)
    {
        return Ok(Review::Continue);
    }
    let folded = text.to_lowercase().replace('ё', "е");
    let numbered = text.split(|c: char| !c.is_numeric()).any(|n| n.len() >= 5);
    if guide_clear(text, &folded, ctx, numbered, hits)? {
        return Ok(Review::Clear);
    }
    if (ctx.anchor == Anchor::Confidential && (ctx.explicit_anchor || !hits.is_empty()))
        || numbered
        || PRIVATE.iter().any(|k| folded.contains(k))
    {
        return Ok(Review::Continue);
    }
    if hits.is_empty() {
        if ctx.explicit_anchor
            || ctx.has_person_name
            || text.split_whitespace().count() < 4
            || has_strong_surname_candidate(text, ctx.genre)?
        {
            return Ok(Review::Continue);
        }
        return Ok(Review::Clear);
    }
    let medical_patient = hits.iter().any(|h| h.kind == Kind::Patient)
        && (ctx.genre == Genre::Medical
            || [
                "симптом",
                "лечени",
                "анализ",
                "болезн",
                "препарат",
                "терапи",
                "выпис",
                "клиник",
                "больниц",
                "обследован",
                "жалоб",
                "заболеван",
            ]
            .iter()
            .any(|k| folded.contains(k)));
    if medical_patient
        || hits.iter().any(|h| {
            h.kind == Kind::CommercialSecret
                || (h.kind == Kind::Address && hits.iter().all(|x| x.kind == Kind::Address))
                || h.substring.contains(char::is_numeric)
                    && !h
                        .substring
                        .split(|c: char| !c.is_numeric())
                        .all(|num| num.is_empty() || num.len() <= 4)
        })
    {
        return Ok(Review::Continue);
    }
    let names = surface::overlap_compounds(text, hits)?;
    if names.is_empty() {
        return Ok(Review::Continue);
    }
    Ok(Review::Names(names))
}

fn has_strong_surname_candidate(text: &str, genre: Genre) -> Result<bool, &'static str> {
    let mut names = Vec::new();
    surface::compound(text, &mut names)?;
    let business = genre == Genre::Business;
    Ok(names.iter().any(|h| {
        let words: Vec<&str> = h.substring.split_whitespace().collect();
        if words
            .iter()
            .all(|w| super::adjudicate::is_non_person_cap(w))
        {
            return false;
        }
        let low = h.substring.to_lowercase().replace('ё', "е");
        words.len() >= 2
            || h.substring.contains(['-', '‑', '–'])
            || super::adjudicate::is_patronymic_word(&low)
            || super::adjudicate::is_init_surname_or_name(&low)
            || (business && ["ский", "ская"].iter().any(|s| low.ends_with(s)))
    }))
}

const HARMFUL: &[&str] = &[
    "непублич",
    "не разглаш",
    "не пересыл",
    "не публиков",
    "дсп",
    "себестоим",
    "спеццен",
    "персональная скидка",
    "под эмбарго",
    "маржа",
    "скрыть",
    "для клиента",
    "заказчику",
    "поставщик:",
    "по секрету",
    "мой ",
    "моя ",
    "мне ",
    "его диагноз",
    "ее диагноз",
    "болен",
    "анализы:",
    "выписан",
    "увол",
    "больная ",
    "больной ",
    "г.р.",
    "тел.:",
    "зовут",
    "прописан",
    "по адресу",
    "договор №",
    "паспорт",
    "табельн",
    "ф.и.о",
    "фио:",
];

fn guide_clear(
    _text: &str,
    folded: &str,
    ctx: Context,
    numbered: bool,
    hits: &[Hit],
) -> Result<bool, &'static str> {
    let guide =
        matches!(ctx.genre, Genre::Medical | Genre::Public) && ctx.evidence >= 1 && hits.is_empty();
    if !guide || numbered || ctx.explicit_anchor || ctx.has_person_name {
        return Ok(false);
    }
    if HARMFUL.iter().any(|k| folded.contains(k)) {
        return Ok(false);
    }
    let has_private = PRIVATE
        .iter()
        .filter(|k| {
            !matches!(
                **k,
                "операци"
                    | "выплат"
                    | "персональные дан"
                    | "процент"
                    | "личный кабинет"
                    | "удостоверени"
                    | "пациент"
                    | "диагноз"
            )
        })
        .any(|k| folded.contains(k));
    Ok(!has_private)
}
