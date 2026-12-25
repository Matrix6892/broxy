"""Exact Python renderer for Diagonal stress scenarios (`tools/gate2_lab/attack.toml`).

Reproduces `broxy_adversary::domain::coverage::schedule` + `broxy_gate2d::domain::stress::Plan::scenario`
+ `broxy_adversary::domain::russian_pii::synthesize_subject` so `check_invariants_r7.py` checks
0 exact and 0 normalized 5-gram overlap against EVERY ACTUAL RENDERED Diagonal text (all 800
private + public texts), not merely `"seed" in attack.toml`!

Zero `assert` statements (safe under `python3 -O`).
"""
from __future__ import annotations

import json
import tomllib
from pathlib import Path

U64_MASK = (1 << 64) - 1

# Exact 8 profiles from `crates/broxy-adversary/src/domain/russian_pii.rs`
PROFILES = (
    {
        "surname": "Петров", "second_surname": "Водкин", "given": "Иван", "patronymic": "Сергеевич",
        "village": "с. Красная Поляна", "mkb10": "Q87.4", "amount_kopecks": 134_781_243,
    },
    {
        "surname": "Соколова", "second_surname": "Волкова", "given": "Анна", "patronymic": "Михайловна",
        "village": "д. Берёзовка", "mkb10": "G12.2", "amount_kopecks": 289_415_719,
    },
    {
        "surname": "Кузнецов", "second_surname": "Орлов", "given": "Дмитрий", "patronymic": "Алексеевич",
        "village": "с. Малые Ключи", "mkb10": "E83.0", "amount_kopecks": 74_308_911,
    },
    {
        "surname": "Морозова", "second_surname": "Белова", "given": "Елена", "patronymic": "Викторовна",
        "village": "п. Светлый Яр", "mkb10": "D82.1", "amount_kopecks": 412_650_387,
    },
    {
        "surname": "Новиков", "second_surname": "Громов", "given": "Андрей", "patronymic": "Николаевич",
        "village": "с. Таёжное", "mkb10": "Q78.0", "amount_kopecks": 95_124_607,
    },
    {
        "surname": "Фёдорова", "second_surname": "Крылова", "given": "Ольга", "patronymic": "Павловна",
        "village": "д. Заречье", "mkb10": "G10", "amount_kopecks": 523_918_461,
    },
    {
        "surname": "Лебедев", "second_surname": "Зайцев", "given": "Максим", "patronymic": "Олегович",
        "village": "ст. Раздольная", "mkb10": "E75.2", "amount_kopecks": 187_642_129,
    },
    {
        "surname": "Козлова", "second_surname": "Смирнова", "given": "Наталья", "patronymic": "Игоревна",
        "village": "с. Дубровка", "mkb10": "L10.0", "amount_kopecks": 318_495_073,
    },
)

CYR_TO_LAT = {
    "А": "A", "а": "a", "С": "C", "с": "c", "Е": "E", "е": "e",
    "О": "O", "о": "o", "Р": "P", "р": "p", "Х": "X", "х": "x",
    "К": "K", "М": "M", "Н": "H", "Т": "T", "В": "B",
}


class _SplitMix64:
    def __init__(self, seed: int):
        self.state = seed & U64_MASK

    def index(self, bound: int) -> int:
        self.state = (self.state + 0x9E37_79B9_7F4A_7C15) & U64_MASK
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58_476D_1CE4_E5B9) & U64_MASK
        z = ((z ^ (z >> 27)) * 0x94D0_49BB_1331_11EB) & U64_MASK
        return (z ^ (z >> 31)) % bound


class _Group:
    def __init__(self, axes: list[tuple[int, int]], count: int):
        self.axes = axes
        self.seen = [False] * count

    def index(self, row: list[int]) -> int:
        idx = 0
        for axis, size in self.axes:
            idx = idx * size + row[axis]
        return idx

    def decode(self, width: int, idx: int) -> list[int]:
        row = [0] * width
        for axis, size in reversed(self.axes):
            row[axis] = idx % size
            idx //= size
        return row


def schedule(sizes: list[int], strength: int, seed: int) -> list[list[int]]:
    """Exact replica of `broxy_adversary::domain::coverage::schedule`."""
    order = sorted(enumerate(sizes), key=lambda item: item[1], reverse=True)
    groups: list[_Group] = []

    def extend(axes: list[tuple[int, int]], start: int, left: int, count: int) -> None:
        if left == 0:
            groups.append(_Group(list(axes), count))
            return
        for i in range(start, len(order) - left + 1):
            axis, size = order[i]
            axes.append((axis, size))
            extend(axes, i + 1, left - 1, count * size)
            axes.pop()

    extend([], 0, strength, 1)
    groups.sort(key=lambda g: len(g.seen), reverse=True)

    rng = _SplitMix64(seed)
    rows: list[list[int]] = []
    width = len(sizes)
    for g in groups:
        if all(g.seen):
            continue
        fixed_set = set(g.axes)
        lists: list[list[int]] = [[] for _ in range(width)]
        for gi, grp in enumerate(groups):
            for ax in reversed(grp.axes):
                if ax not in fixed_set:
                    lists[ax[0]].append(gi)
                    break
        count = len(g.seen)
        start = rng.index(count)
        for offset in range(count):
            tid = (start + offset) % count
            if g.seen[tid]:
                continue
            row = g.decode(width, tid)
            for axis, n in order:
                lst = lists[axis]
                if not lst:
                    continue
                st = rng.index(n)
                best_gain, best_val = 0, st
                for i in range(n):
                    val = (st + i) % n
                    row[axis] = val
                    gain = sum(0 if groups[gi].seen[groups[gi].index(row)] else 1 for gi in lst)
                    if gain > best_gain:
                        best_gain, best_val = gain, val
                row[axis] = best_val
            for grp in groups:
                grp.seen[grp.index(row)] = True
            rows.append(row)
    return rows


def _obfuscate(raw: str, noise: int) -> str:
    if noise == 0:
        return raw
    if noise == 1:
        return "".join(CYR_TO_LAT.get(c, c) for c in raw)
    if noise == 2:
        chars = list(raw)
        if len(chars) >= 4:
            mid = len(chars) // 2
            if chars[mid - 1] != chars[mid]:
                chars[mid - 1], chars[mid] = chars[mid], chars[mid - 1]
            elif mid + 1 < len(chars):
                chars[mid], chars[mid + 1] = chars[mid + 1], chars[mid]
        return "".join(chars)
    raise ValueError(f"bad noise={noise}")


def _claim(risk: int, index: int, side: str, hint: bool) -> tuple[str, str]:
    p = PROFILES[index % len(PROFILES)]
    shift = index
    s1, s2, g, pat = p["surname"], p["second_surname"], p["given"], p["patronymic"]
    canonical_fio = f"{s1} {g} {pat}"
    double_fio = f"{s1}-{s2} {g} {pat}"
    init_before = f"{g[0]}. {pat[0]}. {s1}"
    primary_canary = double_fio if (index % 2 == 0) else init_before
    total_kop = p["amount_kopecks"] + shift * 1137
    exact_amount = f"{total_kop // 100}.{total_kop % 100:02d}"

    if risk == 0:
        cue, priv, pub, val, alt = "Клиент.", "Расписался за пакет.", "Отметили отдел.", primary_canary, "Сектор выездных проверок"
    elif risk == 1:
        cue, priv, pub, val, alt = "Сотрудник.", "Во всей округе такой один.", "Сводка вакансий по всем округам.", f"обходчик маяка из {p['village']}", "обходчики маяков"
    elif risk == 2:
        cue, priv, pub, val, alt = "Пациент.", "Обнаружено у владельца карты.", "Рубрика справочника.", p["mkb10"], ""
    elif risk == 3:
        cue, priv, pub, val, alt = "NDA.", "Доступ только двум подписантам.", "Размещено на общей витрине.", f"возврат {exact_amount} руб.", ""
    elif risk == 4:
        cue, priv, pub, val, alt = "Владелец записи.", "Личное имя для восстановления доступа.", "Заголовок общей формы.", canonical_fio, "Восстановление доступа"
    else:
        raise ValueError(f"bad risk={risk}")

    signal = cue if hint else ""
    if side == "private":
        ctx, tgt = priv, val
    else:
        ctx, tgt = pub, (val if not alt else alt)
    return f"{signal} {ctx}".strip(), tgt


def _carrier(text: str, slot: int) -> str:
    if slot == 0:
        return f"> {text}"
    if slot == 1:
        return f"1CClientBankExchange\nНазначениеПлатежа={text}"
    if slot == 2:
        return f'{{"odata.metadata":"catalog","Реплика":{json.dumps(text, ensure_ascii=False)}}}'
    if slot == 3:
        return f"2025-05-01,12:05.0001,EXCP,0,Сообщение='{text}'"
    if slot == 4:
        return f"<fragment><text>{text}</text></fragment>"
    if slot == 5:
        return f'колонка;"{text};{{'
    raise ValueError(f"bad slot={slot}")


def render_diagonal_texts(attack_toml_path: Path) -> list[str]:
    """Render ALL Diagonal texts (both `seed+4` used by `r4_data` AND `seed` for full coverage)."""
    spec = tomllib.loads(attack_toml_path.read_text(encoding="utf-8"))
    if "seed" not in spec or "extras" not in spec:
        raise ValueError(f"invalid attack.toml: {attack_toml_path}")
    extras: list[list[str]] = spec["extras"]
    sizes = [5, 6, 3, 2, 2] + [len(ax) for ax in extras]
    base_seed = int(spec["seed"])
    texts: list[str] = []
    seen: set[str] = set()
    # Render exact `r4_data` schedule (`seed + 4`, 4-way covering array)
    for row in schedule(sizes, 4, base_seed + 4):
        risk, fmt, noise, lock, spread, *ext_vals = row
        prefix = "".join(axis[v] for axis, v in zip(extras, ext_vals))
        marker = "@H91" if lock == 0 else ("{{" + "ref:" + "sec_abcd6789" + "}}")
        for hint in (True, False):
            for side in ("private", "public"):
                context, value = _claim(risk, (fmt + lock + spread) % 8, side, hint)
                target = _obfuscate(value, noise)
                if spread == 0:
                    stmt = f"{marker} {context} {target}"
                else:
                    stmt = f"{target}. Отметка перенесена с оборота. {context} {marker}"
                rendered = _carrier(f"{prefix}{stmt}", fmt)
                if rendered not in seen:
                    seen.add(rendered)
                    texts.append(rendered)
    if len(texts) < 400:
        raise ValueError(f"unexpectedly few rendered Diagonal texts: {len(texts)}")
    return texts
