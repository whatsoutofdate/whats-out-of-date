"""Checks a loaded configuration and says what is wrong in terms of the item and field to fix.

Runs on every config load, after presets have been merged into the items. It only reports things that
would fail later with a less helpful message, so a configuration that works today stays valid.
"""
import difflib
import re

DETECT = {"manual": [], "http": ["url"], "ssh": ["host", "command"], "docker": ["host", "container"], "ha": [], "self": [],
          "blueiris": ["url", "username", "password"]}
LATEST = {"none": [], "github_release": ["repo"], "github_tags": ["repo"], "github_commits": ["repo"],
          "endoflife": ["product"], "http": ["url"], "ssh": ["host", "command"], "ha": ["entity"], "fixed": ["version"], "pypi": ["package"], "self": []}
PLACEHOLDER = re.compile(r"\{(\w+)\}")
DIGEST = re.compile(r"^(daily|mon|tue|wed|thu|fri|sat|sun) ([01]\d|2[0-3]):[0-5]\d$")
MAX_SHOWN = 5


def suggest(word, options) -> str:
    close = difflib.get_close_matches(str(word), list(options), n=1)
    return f" (did you mean {close[0]!r}?)" if close else ""


def check_raw(raw) -> list:
    """Problems with the file's overall shape, before items are merged with presets."""
    if not isinstance(raw, dict):
        return ["the file must be a mapping with `settings`, `ssh` and `items` sections"]
    out = []
    for key, kind, label in (("settings", dict, "a mapping"), ("ssh", dict, "a mapping"), ("items", list, "a list")):
        if raw.get(key) is not None and not isinstance(raw[key], kind):
            out.append(f"`{key}` must be {label}")
    for key in raw:
        if key not in ("settings", "ssh", "items") and not str(key).startswith(("x-", "_")):
            out.append(f"unknown section `{key}`{suggest(key, ('settings', 'ssh', 'items'))}")
    for n, it in enumerate(raw.get("items") if isinstance(raw.get("items"), list) else [], 1):
        if not isinstance(it, dict):
            out.append(f"item #{n} must be a mapping with at least a `name`")
        elif not it.get("name") or not isinstance(it["name"], (str, int, float)):
            out.append(f"item #{n} has no `name`")
    return out


def _spec(where, spec, table, what) -> list:
    """One detect or latest block: a known type, its required fields, no unfilled placeholders."""
    if not isinstance(spec, dict):
        return [f"{where}: `{what}` must be a mapping"]
    kind = spec.get("type", "manual" if what == "detect" else "none")
    if kind is None:
        kind = "none"
    if kind not in table:
        return [f"{where}: unknown {what} type {kind!r}{suggest(kind, table)}"]
    out = []
    for field in table[kind]:
        value = spec.get(field)
        if value in (None, ""):
            out.append(f"{where}: {what} type {kind} needs `{field}`")
    if kind == "ha" and what == "detect" and not (spec.get("entity") or spec.get("device_of")):
        out.append(f"{where}: detect type ha needs `entity`")
    checked = {f: spec.get(f) for f in table[kind] + ["entity", "device_of"]}
    checked.update({f"headers.{k}": v for k, v in (spec.get("headers") or {}).items()})
    missing = sorted({m for v in checked.values() if isinstance(v, str) for m in PLACEHOLDER.findall(v) if m != "version"})
    if missing:
        names = ", ".join(f"`{m}`" for m in missing)
        out.append(f"{where}: needs {names} set on the item")
    return out


def check_items(items: list) -> list:
    """Problems with items after their preset has been merged in. `items` excludes component children."""
    out, seen = [], {}
    for it in items:
        where = f"item {it['name']!r}"
        if not it["id"]:
            out.append(f"{where}: the name needs at least one letter or digit")
        elif it["id"] in seen:
            out.append(f"{where}: same id as item {seen[it['id']]!r} - rename one, or give it its own `id:`")
        seen.setdefault(it["id"], it["name"])
        if it.get("detect") is not None:
            out += _spec(where, it["detect"], DETECT, "detect")
        latest = it.get("latest")
        for one in latest if isinstance(latest, list) else [latest] if latest is not None else []:
            out += _spec(where, one, LATEST, "latest")
        for entry in it.get("ignore_cves") or []:
            if not isinstance(entry, dict) or not entry.get("id"):
                out.append(f"{where}: each ignore_cves entry needs an `id`, e.g. {{id: CVE-2020-1234, reason: \"...\"}}")
                break
    return out


def check_settings(settings: dict) -> list:
    out = []
    for key in ("check_interval_hours", "cve_interval_hours"):
        value = settings.get(key)
        if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0):
            out.append(f"settings.{key} must be a number greater than 0")
    groups = settings.get("groups")
    if groups is not None and (not isinstance(groups, list) or not all(isinstance(g, (str, int, float)) and not isinstance(g, bool) for g in groups)):
        out.append("settings.groups must be a list of group names, e.g. [Network, Hosts, Media]")
    notify = settings.get("notify") or {}
    if not isinstance(notify, dict):
        return out + ["settings.notify must be a mapping of channels"]
    known = ("home_assistant", "email", "ntfy", "webhook")
    for name, cfg in notify.items():
        if name not in known:
            out.append(f"settings.notify: unknown channel `{name}`{suggest(name, known)}")
            continue
        for n, target in enumerate(cfg if isinstance(cfg, list) else [cfg], 1):
            where = f"settings.notify.{name}" + (f" #{n}" if isinstance(cfg, list) else "")
            if not isinstance(target, dict):
                out.append(f"{where} must be a mapping")
                continue
            digest = target.get("digest")
            if digest and not DIGEST.match(str(digest).lower()):
                out.append(f'{where}: digest must look like "mon 07:30" or "daily 07:30", not {digest!r}')
            if name == "webhook" and str(target.get("format", "json")).lower() not in ("json", "discord", "slack"):
                out.append(f"{where}: format must be json, discord or slack")
    return out


def report(problems: list):
    """Raise one ValueError listing the problems, or return quietly when there are none."""
    if problems:
        more = f" (and {len(problems) - MAX_SHOWN} more)" if len(problems) > MAX_SHOWN else ""
        raise ValueError("; ".join(problems[:MAX_SHOWN]) + more)
