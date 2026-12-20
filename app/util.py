"""Small helpers: version parsing/comparison, JSON paths, env substitution."""
import os
import re
from datetime import datetime, timezone

_NUM = re.compile(r"\d+(?:\.\d+)*")
_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
_TOKEN = re.compile(r"([^.\[\]]+)|\[([^\]]+)\]")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def vnorm(raw) -> str:
    """Numeric core of a version string: 'v10.6.109+atag-1' -> '10.6.109'."""
    if raw is None:
        return ""
    m = _NUM.search(str(raw))
    return m.group(0) if m else ""


def clean(raw) -> str:
    """Display form: drop a leading 'v' and '+build' metadata ('v10.6.109+atag-1' -> '10.6.109')."""
    s = str(raw or "").strip()
    if re.match(r"v\d", s):
        s = s[1:]
    return s.split("+", 1)[0]


def vtuple(raw) -> tuple:
    n = vnorm(raw)
    return tuple(int(p) for p in n.split(".")) if n else ()


def compare(current, latest):
    """Return (state, level). state: ok | outdated | unknown."""
    c, l = vtuple(current), vtuple(latest)
    if not c or not l:
        return "unknown", ""
    if c >= l:
        return "ok", ""
    for i, (a, b) in enumerate(zip(c, l)):
        if a != b:
            return "outdated", ("major", "minor")[i] if i < 2 else "patch"
    return "outdated", "patch"  # latest has extra trailing components


def jpath(data, path):
    """Walk 'a.b[2].c' or 'a.list[key=value].c' through parsed JSON."""
    if isinstance(path, (list, tuple)):
        for key in path:
            data = data[key]
        return data
    for name, sel in _TOKEN.findall(str(path)):
        if name:
            data = data[name]
        elif "=" in sel:
            k, v = sel.split("=", 1)
            data = next(el for el in data if str(el.get(k)) == v)
        else:
            data = data[int(sel)]
    return data


def env_subst(obj):
    """Replace ${VAR} / ${VAR:-default} in every string of a parsed YAML tree."""
    if isinstance(obj, str):
        return _ENV.sub(lambda m: os.environ.get(m.group(1), m.group(2) or ""), obj)
    if isinstance(obj, list):
        return [env_subst(x) for x in obj]
    if isinstance(obj, dict):
        return {k: env_subst(v) for k, v in obj.items()}
    return obj


def fill(obj, values: dict):
    """Replace {name} placeholders (used by presets) without touching other braces."""
    if isinstance(obj, str):
        return re.sub(r"\{(\w+)\}", lambda m: str(values[m.group(1)]) if m.group(1) in values else m.group(0), obj)
    if isinstance(obj, list):
        return [fill(x, values) for x in obj]
    if isinstance(obj, dict):
        return {k: fill(v, values) for k, v in obj.items()}
    return obj


def to_date(value) -> str:
    """Normalise epoch seconds or ISO-ish strings to YYYY-MM-DD ('' if unknown)."""
    if value in (None, ""):
        return ""
    if isinstance(value, (int, float)) or str(value).isdigit():
        return datetime.fromtimestamp(int(value), timezone.utc).strftime("%Y-%m-%d")
    m = re.match(r"\d{4}-\d{2}-\d{2}", str(value))
    if m:
        return m.group(0)
    for fmt in ("%d %B %Y", "%B %d, %Y", "%d %b %Y", "%b %d, %Y"):  # '18 December 2026', 'December 18, 2026'
        try:
            return datetime.strptime(str(value).strip(), fmt).strftime("%Y-%m-%d")
        except ValueError:
            pass
    return ""
