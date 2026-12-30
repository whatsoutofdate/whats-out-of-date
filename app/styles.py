"""Styles: how big the text is, how much room there is around things, and the font. Nothing else.

A style is one YAML file with a name and up to three settings. The ones that come with What's Out of
Date are in the `styles` folder of the image; your own go in `config/styles/`. A style's id is its file
name without `.yaml`.

Colours are deliberately not part of a style. They are a theme, chosen separately, so that any theme can
be combined with any style.
"""
import glob
import os
import re

import yaml

BUILTIN_DIR = os.environ.get("WOOD_STYLES") or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "styles")
FOLDER = "styles"                       # inside the config folder
DEFAULT = "normal"

# The fonts a style can name. Only these lists ever reach the page, never text from a file, and every
# one is a font the device already has: nothing is downloaded.
FONTS = {
    "system": ("the device's own font", 'system-ui,-apple-system,"Segoe UI",Roboto,sans-serif'),
    "readable": ("wide, open letters", 'Verdana,"DejaVu Sans",Tahoma,Geneva,sans-serif'),
    "serif": ("a book font", 'Charter,"Bitstream Charter",Cambria,Georgia,"Times New Roman",serif'),
    "mono": ("every letter the same width", 'ui-monospace,SFMono-Regular,Menlo,Consolas,"DejaVu Sans Mono",monospace'),
}
# The two sizes, as a percentage of the normal one, with the range a style may use.
SIZES = {
    "text": ("how big the text is", 80, 150),
    "spacing": ("how much room there is around rows, cards and menu entries", 50, 175),
}
ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,60}$")
MAX_NAME = 60
MAX_BYTES = 4 * 1024       # a style is a name and three settings; the ones that come with WOOD are under 1 KB


def style_id(file_name: str) -> str:
    return re.sub(r"\.ya?ml$", "", os.path.basename(file_name), flags=re.I).casefold()


def parse(text, ident: str = "") -> dict:
    """A style from the text of its file: {name, text, spacing, font}. Raises ValueError saying what is wrong."""
    if isinstance(text, str):
        # checked before anything reads the text as YAML, so an oversized or binary file is never parsed
        if len(text.encode("utf-8", "replace")) > MAX_BYTES:
            raise ValueError(f"too big for a style file: the limit is {MAX_BYTES // 1024} KB")
        if any(ord(ch) < 32 and ch not in "\t\n\r" for ch in text):
            raise ValueError("not a style file: it holds characters that are not text")
    try:
        # safe_load builds only plain values (text, numbers, lists, maps); it cannot run or load anything
        data = yaml.safe_load(text) if isinstance(text, str) else text
    except yaml.YAMLError as e:
        raise ValueError(f"not valid YAML: {str(e).splitlines()[0]}") from None
    if not isinstance(data, dict):
        raise ValueError("a style file needs name:, and any of text:, spacing: and font:")
    unknown = sorted(str(k) for k in data if k not in ("name", "font", *SIZES))
    if unknown:
        raise ValueError(f"unknown setting {unknown[0]!r}: a style file has name, text, spacing and font")
    name = data.get("name", ident)
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > MAX_NAME or "\n" in name:
        raise ValueError(f"name must be a line of text of at most {MAX_NAME} characters")
    out = {"name": name.strip()}
    for key, (what, low, high) in SIZES.items():
        value = data.get(key, 100)
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ValueError(f"{key} must be a whole number from {low} to {high}: {what}, as a percentage of the normal size")
        out[key] = value
    font = data.get("font", "system")
    if not isinstance(font, str) or font not in FONTS:
        raise ValueError(f"font must be one of: {', '.join(FONTS)}")
    out["font"] = font
    return out


def problem(text) -> str:
    """What is wrong with a style file's text, or '' when it can be used."""
    try:
        parse(text, "style")
        return ""
    except ValueError as e:
        return str(e)


def _read(folder: str, source: str, found: dict, problems: list):
    for path in sorted(glob.glob(os.path.join(folder, "*.yaml")) + glob.glob(os.path.join(folder, "*.yml"))):
        ident = style_id(path)
        if not ID.match(ident):
            problems.append(f"{FOLDER}/{os.path.basename(path)}: the file name may hold only letters, digits, dots, dashes and underscores")
            continue
        try:
            if os.path.getsize(path) > MAX_BYTES:
                raise ValueError(f"too big for a style file: the limit is {MAX_BYTES // 1024} KB")
            with open(path, encoding="utf-8") as f:
                style = parse(f.read(MAX_BYTES + 1), ident)
        except (OSError, ValueError) as e:
            problems.append(f"{FOLDER}/{os.path.basename(path)}: {e}")
            continue
        found[ident] = {**style, "id": ident, "source": source, "path": path}


def load(config_folder: str = "") -> tuple:
    """({id: style}, problems). The styles that come with WOOD, then your own; one of your own with the
    same file name replaces the one that came with it. A file that cannot be used is left out and
    named in the problems, so a mistake in a style never stops the pages from loading."""
    found, problems = {}, []
    _read(BUILTIN_DIR, "builtin", found, [])
    if config_folder:
        _read(os.path.join(config_folder, FOLDER), "custom", found, problems)
    return found, problems


def find(wanted, styles: dict):
    """The style with this id or this name (capitals do not matter), or None."""
    if not isinstance(wanted, str) or not wanted.strip():
        return None
    key = wanted.strip().casefold()
    if key in styles:
        return styles[key]
    return next((s for s in styles.values() if s["name"].casefold() == key), None)


def suggest(wanted: str, styles: dict) -> str:
    import difflib
    names = list(styles) + [s["name"] for s in styles.values()]
    close = difflib.get_close_matches(str(wanted), names, n=1, cutoff=0.6)
    return f" (did you mean {close[0]!r}?)" if close else ""


def css(style) -> str:
    """The second style sheet every page loads, beside the colours. With no style chosen it sets the
    normal sizes and the device's own font, exactly as the pages looked before there were styles.
    Only two numbers in a fixed range and one of the font lists above are ever written into it."""
    style = style or {}
    text = min(max(int(style.get("text", 100)), SIZES["text"][1]), SIZES["text"][2])
    spacing = min(max(int(style.get("spacing", 100)), SIZES["spacing"][1]), SIZES["spacing"][2])
    font = FONTS.get(style.get("font"), FONTS["system"])[1]
    return f":root{{--fs:{text / 100:g};--pad:{spacing / 100:g};--font:{font}}}\n"
