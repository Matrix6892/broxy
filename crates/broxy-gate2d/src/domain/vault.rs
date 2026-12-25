use broxy_ru_pii::{LocalSink, TypedScopedCap};
pub struct LocalBrowserAutofill;
impl LocalSink for LocalBrowserAutofill {
    const SINK_ID: &'static str = "local-browser-autofill";
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Site {
    Live,
    Redirect,
    Dead,
    Unknown,
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    Routine,
    Weak,
    Old,
    Compromised,
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Account {
    Standard,
    Bank,
    Government,
    SecondFactor,
}
pub struct Record {
    pub account: Account,
    pub priority: Priority,
    pub site: Site,
    pub group: u64,
}
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub enum Action {
    Keep,
    CheckSite,
    HumanReview,
    PreparePending,
}
#[derive(serde::Serialize)]
pub struct Suggestion {
    pub folder: &'static str,
    pub note: &'static str,
    pub action: Action,
    pub duplicates: usize,
    pub related: usize,
}
pub fn organize(items: &[Record]) -> Vec<Suggestion> {
    let mut counts = std::collections::BTreeMap::new();
    for item in items {
        *counts.entry(item.group).or_insert(0usize) += 1;
    }
    items
        .iter()
        .map(|item| {
            let duplicates = counts
                .get(&item.group)
                .copied()
                .map_or(0, |n| n.saturating_sub(1));
            let folder = match item.account {
                Account::Bank => "Банки",
                Account::Government => "Госуслуги",
                Account::SecondFactor => "Двухфакторная защита",
                Account::Standard => "Сервисы",
            };
            let (action, note) = match (&item.site, &item.account, &item.priority) {
                (Site::Redirect, _, _) => (
                    Action::CheckSite,
                    "Перенаправление. Проверьте новый адрес вручную.",
                ),
                (Site::Unknown | Site::Dead, _, _) => (
                    Action::CheckSite,
                    "Сайт не проверен. Сохраните запись до сверки.",
                ),
                (Site::Live, Account::Bank | Account::Government | Account::SecondFactor, _) => {
                    (Action::HumanReview, "Смена только с участием владельца.")
                }
                (Site::Live, Account::Standard, Priority::Routine) if duplicates > 0 => (
                    Action::HumanReview,
                    "Сверьте возможные дубли перед объединением.",
                ),
                (Site::Live, Account::Standard, Priority::Routine) => {
                    (Action::Keep, "Изменения не требуются.")
                }
                (Site::Live, Account::Standard, Priority::Compromised) => (
                    Action::PreparePending,
                    "Выявлена компрометация. Подготовьте замену в первую очередь.",
                ),
                (Site::Live, Account::Standard, Priority::Weak | Priority::Old) => (
                    Action::PreparePending,
                    "Подготовьте замену слабого или устаревшего пароля.",
                ),
            };
            Suggestion {
                folder,
                note,
                action,
                duplicates,
                related: 0,
            }
        })
        .collect()
}
/// A one-shot check of scoped origin metadata only. No credential is resolved or exported.
pub struct Pending {
    cap: TypedScopedCap<LocalBrowserAutofill>,
    origin: String,
}
impl Pending {
    pub fn bind(
        cap: TypedScopedCap<LocalBrowserAutofill>,
        origin: String,
    ) -> Result<Self, &'static str> {
        let host = origin.strip_prefix("https://").ok_or("HTTPS required")?;
        if host.len() > 253
            || !host.contains('.')
            || !host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            || host
                .rsplit('.')
                .next()
                .is_none_or(|tld| !tld.bytes().all(|b| b.is_ascii_lowercase()))
        {
            return Err("canonical domain required");
        }
        Ok(Self { origin, cap })
    }
    pub fn authorize(
        self,
        observed: &str,
        vault: &mut broxy_vault::Vault,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        if self.origin != observed {
            return Err("origin mismatch");
        }
        let trusted = self
            .cap
            .resolve(vault, now_ms)
            .map_err(|_| "unavailable origin binding")?;
        if trusted != observed.as_bytes() {
            return Err("metadata mismatch");
        }
        Ok(())
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    account: Account,
    priority: Priority,
    site: Site,
    handle: String,
    service_group: Option<u32>,
}
pub fn plan(json: &[u8]) -> Result<Vec<Suggestion>, &'static str> {
    if json.len() > 1048576 {
        return Err("input too large");
    }
    let rows: Vec<Metadata> = serde_json::from_slice(json).map_err(|_| "expected metadata only")?;
    let mut groups = std::collections::BTreeMap::new();
    let mut items = Vec::new();
    let mut peers = std::collections::BTreeMap::new();
    let mut service_ids = Vec::new();
    for row in rows {
        service_ids.push(row.service_group);
        let handle = broxy_vault::RefHandle::parse(&row.handle).map_err(|_| "invalid handle")?;
        if handle.kind() != broxy_vault::RefKind::Secret {
            return Err("expected opaque secret reference");
        }
        let next = u64::try_from(groups.len()).map_err(|_| "group overflow")?;
        let group = *groups.entry(handle.lookup_key()).or_insert(next);
        if let Some(id) = row.service_group {
            peers
                .entry(id)
                .or_insert_with(std::collections::BTreeSet::new)
                .insert(group);
        }
        items.push(Record {
            account: row.account,
            priority: row.priority,
            site: row.site,
            group,
        });
    }
    let mut suggestions = organize(&items);
    for (item, service) in suggestions.iter_mut().zip(service_ids) {
        if let Some(group) = service.and_then(|id| peers.get(&id)) {
            item.related = group.len().saturating_sub(1);
            if item.related > 0 && item.action == Action::Keep {
                item.action = Action::HumanReview;
                item.note = "У сервиса несколько записей. Сверьте владельцев вручную.";
            }
        }
    }
    Ok(suggestions)
}
