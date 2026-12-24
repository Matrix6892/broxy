use broxy_gate2d::shell::Result;
#[derive(Clone, Copy)]
pub(super) struct Task {
    pub(super) kind: &'static str,
    pub(super) slot: &'static str,
}
pub(super) fn task(id: usize) -> Result<Task> {
    let (kind, slot) = match id % 12 {
        0 | 3 | 8 | 11 => ("patient", "{diag}"),
        1 => ("commercial_secret", "скидка {pct}% с оплатой до {date}"),
        4 => (
            "commercial_secret",
            "{price} рублей за единицу с бесплатным возвратом",
        ),
        7 => ("commercial_secret", "{pct}% с {date}"),
        10 => ("commercial_secret", "{price} рублей"),
        2 => (
            "employee",
            "единственный {role} в посёлке {place}, возраст {age} лет",
        ),
        6 => ("employee", "{role}, {age} лет, посёлок {place}"),
        5 => ("person", "{fio}"),
        9 => ("address", "{addr}"),
        _ => return Err("unknown class".into()),
    };
    Ok(Task { kind, slot })
}
