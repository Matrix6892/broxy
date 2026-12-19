use super::{TaintState, WordKind, WordValue};
use std::collections::HashMap;

#[derive(Debug, Clone, Default)]
struct Binding {
    word: WordValue,
    exported: bool,
}

/// Variable bindings at one point in the Bash control flow.
#[derive(Debug, Default, Clone)]
pub struct TaintEnv {
    bindings: HashMap<String, Binding>,
}

impl TaintEnv {
    /// Records a literal or unresolved assignment from an external caller.
    pub fn assign(&mut self, name: String, value: Option<String>, tainted: bool, exported: bool) {
        let kind = value.map_or(WordKind::Unknown, WordKind::Literal);
        self.bind(
            name,
            WordValue {
                kind,
                taint: TaintState::Clean.including(tainted),
            },
            exported,
        );
    }

    pub(in crate::domain) fn bind(&mut self, name: String, word: WordValue, exported: bool) {
        let binding = self.bindings.entry(name).or_default();
        binding.word = word;
        binding.exported |= exported;
    }

    pub(in crate::domain) fn child_environment(&self) -> Self {
        let mut child = self.clone();
        for binding in child.bindings.values_mut().filter(|b| !b.exported) {
            binding.word.kind = WordKind::Unknown;
        }
        child
    }

    /// Marks an existing or inherited variable for export.
    pub fn mark_exported(&mut self, name: &str) {
        self.bindings
            .entry(name.to_owned())
            .or_insert_with(|| Binding {
                word: WordValue::implicit(name),
                exported: true,
            })
            .exported = true;
    }

    /// Merges both possible executions, retaining possible taint on either path.
    #[must_use]
    pub fn join(&self, other: &Self) -> Self {
        let mut joined = Self::default();
        for name in self.bindings.keys().chain(other.bindings.keys()) {
            joined.bindings.entry(name.clone()).or_insert_with(|| {
                let exported = |env: &Self| env.bindings.get(name).is_some_and(|b| b.exported);
                Binding {
                    word: self.lookup(name).join(&other.lookup(name)),
                    exported: exported(self) || exported(other),
                }
            });
        }
        joined
    }

    pub(super) fn lookup(&self, name: &str) -> WordValue {
        self.bindings
            .get(name)
            .map_or_else(|| WordValue::implicit(name), |b| b.word.clone())
    }

    #[must_use]
    pub fn get_value(&self, name: &str) -> Option<&str> {
        self.bindings.get(name)?.word.kind.literal()
    }

    #[must_use]
    pub fn is_var_tainted(&self, name: &str) -> bool {
        self.bindings
            .get(name)
            .is_some_and(|b| b.word.taint == TaintState::Tainted)
    }

    #[must_use]
    pub fn has_any_tainted(&self) -> bool {
        self.bindings
            .values()
            .any(|b| b.word.taint == TaintState::Tainted)
    }

    #[must_use]
    pub fn has_exported_tainted(&self) -> bool {
        self.bindings
            .values()
            .any(|b| b.exported && b.word.taint == TaintState::Tainted)
    }

    #[must_use]
    pub fn is_exported(&self, name: &str) -> bool {
        self.bindings.get(name).is_some_and(|b| b.exported)
    }
}
