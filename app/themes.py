"""Themes: the colours of the pages, and nothing else.

A theme is one YAML file with a name, whether it is a light or a dark one, and a colour for each part
of the page. The ones that come with What's Out of Date are in the `themes` folder of the image; your
own go in `config/themes/`. A theme's id is its file name without `.yaml`.

Density, text size and font are deliberately not part of a theme. They would be a separate kind of
file with a setting of its own, so that any theme can be combined with any of them.
"""
import glob
import logging
import os
import re

import yaml

log = logging.getLogger("wood")

BUILTIN_DIR = os.environ.get("WOOD_THEMES") or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "themes")
FOLDER = "themes"                       # inside the config folder
LIGHT, DARK = "light-default", "dark-default"

# Every colour a theme can set, with what it is used for. The pages use these names as --name.
COLOURS = {
    "bg": "the page behind everything",
    "panel": "cards, tables and the menu",
    "line": "borders and dividing lines",
    "text": "ordinary text",
    "muted": "less important text",
    "chip": "the background of a status pill, and of a row under the pointer",
    "accent": "the main button and the selected menu entry",
    "ok": "up to date, supported",
    "info": "an update is available",
    "warn": "worth a look",
    "bad": "end of life, CVEs, errors",
    "maint": "maintenance mode",
}
# The config editor's colours for YAML. A theme may set them; one that does not gets the status colour beside it.
EDITOR = {"y-key": "info", "y-str": "ok", "y-num": "warn", "y-var": "maint", "y-anchor": "bad"}
MODES = ("light", "dark")
# Only this shape is ever written into the page's style sheet, so a theme cannot carry anything but colours.
COLOUR = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")
ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,60}$")
MAX_NAME = 60
MAX_BYTES = 16 * 1024      # a theme is a name and twelve colours; the ones that come with WOOD are about 1 KB


def theme_id(file_name: str) -> str:
    return re.sub(r"\.ya?ml$", "", os.path.basename(file_name), flags=re.I).casefold()


def parse(text, ident: str = "") -> dict:
    """A theme from the text of its file: {name, mode, colors}. Raises ValueError saying what is wrong."""
    if isinstance(text, str):
        # checked before anything reads the text as YAML, so an oversized or binary file is never parsed
        if len(text.encode("utf-8", "replace")) > MAX_BYTES:
            raise ValueError(f"too big for a theme file: the limit is {MAX_BYTES // 1024} KB")
        if any(ord(ch) < 32 and ch not in "\t\n\r" for ch in text):
            raise ValueError("not a theme file: it holds characters that are not text")
    try:
        # safe_load builds only plain values (text, numbers, lists, maps); it cannot run or load anything
        data = yaml.safe_load(text) if isinstance(text, str) else text
    except yaml.YAMLError as e:
        raise ValueError(f"not valid YAML: {str(e).splitlines()[0]}") from None
    if not isinstance(data, dict):
        raise ValueError("a theme file needs name:, mode: and colors:")
    unknown = sorted(str(k) for k in data if k not in ("name", "mode", "colors"))
    if unknown:
        raise ValueError(f"unknown setting {unknown[0]!r}: a theme file has name, mode and colors")
    name = data.get("name", ident)
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > MAX_NAME or "\n" in name:
        raise ValueError(f"name must be a line of text of at most {MAX_NAME} characters")
    mode = data.get("mode")
    if mode not in MODES:
        raise ValueError("mode must be light or dark: it tells the browser how to draw scroll bars and form fields")
    colours = data.get("colors")
    if not isinstance(colours, dict):
        raise ValueError("colors must be a list of colour names, each with a colour")
    out = {}
    for key, value in colours.items():
        if key not in COLOURS and key not in EDITOR:
            raise ValueError(f"unknown colour {key!r}. The colours are: {', '.join(list(COLOURS) + list(EDITOR))}")
        if value is None:
            raise ValueError(f"{key} has no colour. Put the colour in quotes, as \"#1c2330\": without them, "
                             "everything after the # is read as a comment")
        if not isinstance(value, str) or not COLOUR.match(value.strip()):
            raise ValueError(f"{key}: {value!r} is not a colour. Write it as # and 3, 4, 6 or 8 hex digits, in quotes: \"#1c2330\"")
        out[str(key)] = value.strip().lower()
    return {"name": name.strip(), "mode": mode, "colors": out}


def problem(text) -> str:
    """What is wrong with a theme file's text, or '' when it can be used."""
    try:
        parse(text, "theme")
        return ""
    except ValueError as e:
        return str(e)


def _read(folder: str, source: str, found: dict, problems: list):
    for path in sorted(glob.glob(os.path.join(folder, "*.yaml")) + glob.glob(os.path.join(folder, "*.yml"))):
        ident = theme_id(path)
        if not ID.match(ident):
            problems.append(f"{FOLDER}/{os.path.basename(path)}: the file name may hold only letters, digits, dots, dashes and underscores")
            continue
        try:
            if os.path.getsize(path) > MAX_BYTES:
                raise ValueError(f"too big for a theme file: the limit is {MAX_BYTES // 1024} KB")
            with open(path, encoding="utf-8") as f:
                text = f.read(MAX_BYTES + 1)
            theme = parse(text, ident)
        except (OSError, ValueError) as e:
            problems.append(f"{FOLDER}/{os.path.basename(path)}: {e}")
            continue
        found[ident] = {**theme, "id": ident, "source": source, "path": path}


def load(config_folder: str = "") -> tuple:
    """({id: theme}, problems). The themes that come with WOOD, then your own; one of your own with the
    same file name replaces the one that came with it. A file that cannot be used is left out and
    named in the problems, so a mistake in a theme never stops the pages from loading."""
    found, problems = {}, []
    _read(BUILTIN_DIR, "builtin", found, [])
    if config_folder:
        _read(os.path.join(config_folder, FOLDER), "custom", found, problems)
    return found, problems


def find(wanted, themes: dict):
    """The theme with this id or this name (capitals do not matter), or None."""
    if not isinstance(wanted, str) or not wanted.strip():
        return None
    key = wanted.strip().casefold()
    if key in themes:
        return themes[key]
    return next((t for t in themes.values() if t["name"].casefold() == key), None)


def suggest(wanted: str, themes: dict) -> str:
    import difflib
    names = list(themes) + [t["name"] for t in themes.values()]
    close = difflib.get_close_matches(str(wanted), names, n=1, cutoff=0.6)
    return f" (did you mean {close[0]!r}?)" if close else ""


def colours(theme: dict, themes: dict) -> dict:
    """Every colour of a theme. One it leaves out comes from the default theme of the same mode."""
    base = (themes.get(DARK if theme["mode"] == "dark" else LIGHT) or {}).get("colors", {})
    out = {key: theme["colors"].get(key) or base.get(key) or FALLBACK[theme["mode"]][key] for key in COLOURS}
    for key, like in EDITOR.items():
        out[key] = theme["colors"].get(key) or out[like]
    return out


# Used only if the default theme files themselves are missing or damaged.
FALLBACK = {
    "light": {"bg": "#f4f5f7", "panel": "#ffffff", "line": "#e1e4ea", "text": "#1c2330", "muted": "#667085", "chip": "#eef0f4",
              "accent": "#1c2330", "ok": "#1f8a5b", "info": "#2563b8", "warn": "#b7690f", "bad": "#c2372d", "maint": "#7a3fc4"},
    "dark": {"bg": "#12151b", "panel": "#1a1f28", "line": "#2a313d", "text": "#e6e9ef", "muted": "#8b95a7", "chip": "#242b36",
             "accent": "#e6e9ef", "ok": "#4cc38a", "info": "#6ea8f7", "warn": "#e5a04a", "bad": "#f0776c", "maint": "#b794f6"},
}


def _rules(theme: dict, themes: dict) -> str:
    return "".join(f"--{key}:{value};" for key, value in colours(theme, themes).items())


def _default(mode: str, themes: dict) -> dict:
    return themes.get(DARK if mode == "dark" else LIGHT) or {"mode": mode, "colors": FALLBACK[mode]}


def css(theme, themes: dict) -> str:
    """The style sheet every page loads. With no theme chosen it is the default one, light or dark to
    match the device, exactly as the pages looked before there were themes."""
    if theme:
        return f":root{{color-scheme:{theme['mode']};{_rules(theme, themes)}}}\n"
    return (f":root{{color-scheme:light dark;{_rules(_default('light', themes), themes)}}}\n"
            f"@media (prefers-color-scheme:dark){{:root{{{_rules(_default('dark', themes), themes)}}}}}\n")


def text(name: str, mode: str, colors: dict, first: list) -> str:
    """The text of a theme file with these colours. `first` is the comment lines at its top. The parts
    are checked before they are written, so nothing but a name, a mode and colours can end up in it."""
    parse({"name": name, "mode": mode, "colors": colors})
    lines = [*first,
             "# A colour is written in quotes, because without them everything after the # is a comment.",
             "# mode is light or dark: it tells the browser how to draw scroll bars and form fields.",
             f"name: {yaml.safe_dump(name, default_style=chr(34)).strip()}",
             f"mode: {mode}",
             "colors:"]
    width = max(len(k) for k in COLOURS)
    for key, what in COLOURS.items():
        if key in colors:
            lines.append(f"  {key + ':':<{width + 1}} \"{colors[key].lower()}\"   # {what}")
    return "\n".join(lines) + "\n"


def starter(name: str, themes: dict) -> str:
    """The text of a new theme file: a copy of the default light theme, to change from there."""
    return text(name, "light", colours(_default("light", themes), themes),
                [f"# {name}'s own theme. It starts as a copy of the default light theme.",
                 "# Change its colours under Theme in the menu, then pick it there."])


def same_colours(theme: dict, themes: dict) -> bool:
    """True while a theme still looks exactly like the default light one, as a new user's file does."""
    return theme["mode"] == "light" and colours(theme, themes) == colours(_default("light", themes), themes)
