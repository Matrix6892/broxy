"""Patch ordinary TOML tables and prove that unrelated values survive."""
import json
from pathlib import Path
import re
import tomllib

from pack import require

PROFILES = ("sovereign-local", "sovereign-yandex", "sovereign-gigachat", "deidentified-cloud")


def configured_gate2_socket(raw):
    """Return the configured RU-152FZ gate2_socket Path from broxy.toml bytes, or None."""
    if raw is None:
        return None
    doc = tomllib.loads(raw.decode())
    compliance = doc.get("compliance")
    if compliance is None:
        return None
    require(isinstance(compliance, dict), "invalid [compliance] table in restored broxy.toml")
    ru = compliance.get("ru_152fz")
    if ru is None:
        return None
    require(isinstance(ru, dict), "invalid [compliance.ru_152fz] table in restored broxy.toml")
    enabled = ru.get("enabled")
    if enabled is not None:
        require(isinstance(enabled, bool),
                "invalid compliance.ru_152fz.enabled in restored broxy.toml")
        if not enabled:
            return None
    sock = ru.get("gate2_socket")
    if sock is None:
        return None
    require(isinstance(sock, str),
            "invalid compliance.ru_152fz.gate2_socket in restored broxy.toml")
    trimmed = sock.strip()
    if not trimmed:
        return None
    return Path(trimmed)


def patch_table(text, table, values):
    lines = text.splitlines(keepends=True)
    header = re.compile(r"\s*\[" + re.escape(table) + r"\]\s*(?:#.*)?")
    starts = [i + 1 for i, line in enumerate(lines) if header.fullmatch(line.rstrip())]
    require(len(starts) <= 1, "ambiguous TOML header")
    updates = {key: f"{key} = {json.dumps(value, ensure_ascii=False)}\n"
               for key, value in values.items()}
    if not starts:
        return text + f"\n[{table}]\n" + "".join(updates.values())
    start = starts[0]
    for i in range(start, len(lines)):
        if lines[i].lstrip().startswith("["):
            break
        match = re.match(r"\s*(\w+)\s*=", lines[i])
        if match and match[1] in updates:
            lines[i] = updates.pop(match[1])
    lines[start:start] = updates.values()
    return "".join(lines)


def render(kit, original, sock, profile):
    if original is None:
        profile = profile or "sovereign-local"
        text = (kit / f"broxy.{profile}.toml.example").read_text()
    else:
        text = original.decode()
    expected = tomllib.loads(text)
    proxy = expected.setdefault("proxy", {})
    ru = expected.setdefault("compliance", {}).setdefault("ru_152fz", {})
    if not proxy.get("upstream"):
        require(profile in PROFILES[:3], "missing upstream: select a sovereign profile")
        example = tomllib.loads((kit / f"broxy.{profile}.toml.example").read_text())
        proxy["upstream"] = example["proxy"]["upstream"]
        text = patch_table(text, "proxy", {"upstream": proxy["upstream"]})
    elif original is not None:
        require(profile is None, "profile cannot override existing upstream")
    require(ru.get("egress", "ru_sovereign") in ("ru_sovereign", "ru_deidentified_cloud"),
            "invalid egress mode")
    updates = {"enabled": True, "gate2_socket": str(sock)}
    ru.update(updates)
    text = patch_table(text, "compliance.ru_152fz", updates)
    require(tomllib.loads(text) == expected, "ambiguous TOML patch, refusing to replace config")
    return text.encode()
