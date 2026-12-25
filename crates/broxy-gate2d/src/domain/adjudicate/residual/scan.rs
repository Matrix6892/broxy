//! Proper-name state machine for hyphenated names, multinational surnames, and compound patronymics.

use super::super::code::is_bsl_keyword;
use super::super::lexicon::{
    is_hyphen_name_suffix, is_init_surname_or_name, is_non_name_sentence_starter,
    is_non_person_cap, is_patronymic_word, is_postpositive_patronymic_particle,
};

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum PrevToken {
    #[default]
    None,
    Starter,
    Surname,
    Name,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum NameOutcome {
    #[default]
    Absent,
    Single,
    MultiOrPatronymic,
}

impl NameOutcome {
    fn promote_single(&mut self) {
        if *self == Self::Absent {
            *self = Self::Single;
        }
    }

    fn promote_multi(&mut self) {
        *self = Self::MultiOrPatronymic;
    }

    const fn as_flags(self) -> (bool, bool) {
        match self {
            Self::Absent => (false, false),
            Self::Single => (true, false),
            Self::MultiOrPatronymic => (true, true),
        }
    }
}

pub(super) struct NameScanState {
    pub(super) initial: bool,
    run: usize,
    run_has_person_word: bool,
    prev: PrevToken,
    outcome: NameOutcome,
}

impl NameScanState {
    pub(super) const fn new() -> Self {
        Self {
            initial: true,
            run: 0,
            run_has_person_word: false,
            prev: PrevToken::None,
            outcome: NameOutcome::Absent,
        }
    }

    pub(super) const fn result(&self) -> (bool, bool) {
        self.outcome.as_flags()
    }

    pub(super) fn reset_run(&mut self) {
        self.run = 0;
        self.run_has_person_word = false;
        self.prev = PrevToken::None;
    }

    pub(super) fn record_word(&mut self, word: &str, is_code: bool, code_ident: bool) {
        if word.contains(['-', '‑', '–']) {
            self.record_hyphenated(word, is_code, code_ident);
            self.initial = false;
            return;
        }
        let mut letters = word.chars();
        let title =
            letters.next().is_some_and(char::is_uppercase) && letters.all(char::is_lowercase);
        let all_caps_name =
            !title && word.chars().count() >= 4 && word.chars().all(char::is_uppercase);
        let low = word.to_lowercase().replace('ё', "е");
        if title || all_caps_name {
            self.record_capitalized(word, &low, title, is_code, code_ident);
        } else if !code_ident && self.accepts_trailing_particle(&low) {
            self.outcome.promote_multi();
            self.prev = PrevToken::Name;
        } else {
            self.reset_run();
        }
        self.initial = false;
    }

    fn record_capitalized(
        &mut self,
        word: &str,
        low: &str,
        title: bool,
        is_code: bool,
        code_ident: bool,
    ) {
        if code_ident && is_bsl_keyword(word) {
            self.reset_run();
            self.prev = PrevToken::Starter;
            return;
        }
        let institutional = is_non_person_cap(word) || (is_code && is_bsl_keyword(word));
        let starter = is_non_name_sentence_starter(word);
        if self.initial && starter && !institutional {
            self.prev = PrevToken::Starter;
            return;
        }
        self.run += 1;
        self.run_has_person_word |= !institutional;
        let patronymic = !institutional && is_patronymic_word(low);
        let surname_like = !institutional && !starter && is_init_surname_or_name(low);
        let init_surname = title && self.initial && surname_like;
        if (self.run >= 2 && self.run_has_person_word) || patronymic {
            self.outcome.promote_multi();
        } else if !code_ident
            && (init_surname
                || (title
                    && !self.initial
                    && !institutional
                    && !word.is_ascii()
                    && word.chars().count() > 1))
        {
            self.outcome.promote_single();
        }
        self.prev = if starter {
            PrevToken::Starter
        } else if surname_like {
            PrevToken::Surname
        } else {
            PrevToken::Name
        };
    }

    fn accepts_trailing_particle(&self, low: &str) -> bool {
        if !is_postpositive_patronymic_particle(low) || !self.run_has_person_word || self.run == 0 {
            return false;
        }
        if low == "угли" {
            self.run >= 2 || self.prev == PrevToken::Surname
        } else {
            self.prev != PrevToken::Starter || self.run >= 2
        }
    }

    fn record_hyphenated(&mut self, word: &str, is_code: bool, code_ident: bool) {
        let parts: Vec<&str> = word
            .split(['-', '‑', '–'])
            .filter(|p| !p.is_empty())
            .collect();
        let Some((&first, rest)) = parts.split_first() else {
            self.reset_run();
            return;
        };
        let is_cap = |seg: &str| {
            let mut ch = seg.chars();
            let title = ch.next().is_some_and(char::is_uppercase) && ch.all(char::is_lowercase);
            let caps = !title && seg.chars().count() >= 4 && seg.chars().all(char::is_uppercase);
            title || caps
        };
        if !is_cap(first) || rest.is_empty() {
            self.reset_run();
            return;
        }
        let all_cap = parts.iter().all(|p| is_cap(p));
        let all_inst = parts
            .iter()
            .all(|p| is_non_person_cap(p) || (is_code && is_bsl_keyword(p)));
        if all_cap {
            if all_inst {
                self.run += 1;
                self.prev = PrevToken::Starter;
            } else {
                self.run += parts.len();
                self.run_has_person_word = true;
                self.prev = PrevToken::Surname;
                if !code_ident || self.run >= 2 {
                    self.outcome.promote_multi();
                }
            }
            return;
        }
        let first_inst = is_non_person_cap(first) || (is_code && is_bsl_keyword(first));
        let suffix_compound = !first_inst
            && rest.iter().all(|p| {
                let low = p.to_lowercase().replace('ё', "е");
                is_hyphen_name_suffix(&low)
            });
        if suffix_compound && !code_ident {
            self.run += 2;
            self.run_has_person_word = true;
            self.outcome.promote_multi();
            self.prev = PrevToken::Surname;
        } else {
            self.reset_run();
        }
    }
}
