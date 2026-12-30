"""Styles: text size, spacing and font files, the default for everyone, and a choice per user."""
import re
from pathlib import Path

import pytest

from app import styles
from tests.test_web import H, signed_in, web  # noqa: F401  (web is a fixture)

ROOT = Path(__file__).resolve().parent.parent
BUILTIN = ROOT / "styles"
NORMAL = ':root{--fs:1;--pad:1;--font:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}\n'
GOOD = 'name: "Mine"\ntext: 120\nspacing: 80\nfont: serif\n'


def test_every_style_that_comes_with_wood_loads_and_they_differ():
    known, problems = styles.load("")
    assert problems == [] and len(known) == len(list(BUILTIN.glob("*.yaml"))) >= 8
    assert len({s["name"].casefold() for s in known.values()}) == len(known)
    assert len({(s["text"], s["spacing"], s["font"]) for s in known.values()}) == len(known)      # no two look the same
    assert {s["font"] for s in known.values()} == set(styles.FONTS)                              # every font is offered by one
    for path in BUILTIN.glob("*.yaml"):
        assert path.read_text(encoding="utf-8").startswith("# "), path.name                       # each says what it is


def test_with_no_style_the_pages_look_as_they_always_did():
    known, _ = styles.load("")
    assert styles.css(None) == NORMAL == styles.css(known["normal"])
    # and a page that never gets the sheet falls back to the same sizes and font
    for page in ("index.html", "settings.html", "login.html"):
        html = (ROOT / "app" / "static" / page).read_text(encoding="utf-8")
        assert '<link rel="stylesheet" href="style.css">' in html
        assert 'font:calc(14px*var(--fs,1))/1.45 var(--font,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif)' in html
        assert not re.search(r"font-size:\d+(\.\d+)?px", html), page                              # every text size follows the style


@pytest.mark.parametrize("text, wrong", [
    ("", "needs name"), ("- a\n", "needs name"), ("name: [\n", "not valid YAML"),
    ('name: ""\n', "name must be"), ("name: X\ncolors: {}\n", "unknown setting 'colors'"),
    ("name: X\ntext: 79\n", "text must be a whole number from 80 to 150"), ("name: X\ntext: 151\n", "from 80 to 150"),
    ("name: X\ntext: 110.5\n", "whole number"), ("name: X\ntext: true\n", "whole number"), ('name: X\ntext: "120"\n', "whole number"),
    ("name: X\nspacing: 49\n", "from 50 to 175"), ("name: X\nspacing: 1e9\n", "whole number"),
    ("name: X\nfont: Comic Sans\n", "font must be one of: system, readable, serif, mono"),
    ("name: X\nfont: [serif]\n", "font must be one of"),
    ('name: X\nfont: "serif;}body{display:none}"\n', "font must be one of"),
    ("name: X\n" + "# pad\n" * 2000, "too big for a style file"), ("name: X\x00\n", "not text"),
])
def test_what_is_wrong_with_a_style_file_is_said(text, wrong):
    with pytest.raises(ValueError, match=re.escape(wrong)):
        styles.parse(text)


def test_only_numbers_in_range_and_a_listed_font_ever_reach_the_sheet():
    assert styles.parse(GOOD) == {"name": "Mine", "text": 120, "spacing": 80, "font": "serif"}
    assert styles.parse("name: Plain\n") == {"name": "Plain", "text": 100, "spacing": 100, "font": "system"}
    assert styles.css(styles.parse(GOOD)) == ':root{--fs:1.2;--pad:0.8;--font:' + styles.FONTS["serif"][1] + '}\n'
    # even a style that never went through parse() cannot put anything else in it
    sheet = styles.css({"text": 100000, "spacing": -5, "font": "x;}*{display:none}"})
    assert sheet == ':root{--fs:1.5;--pad:0.5;--font:' + styles.FONTS["system"][1] + '}\n'
    for _, stack in styles.FONTS.values():
        assert re.fullmatch(r'[A-Za-z0-9 ,"-]+', stack)                                           # a font list holds names only
        assert "url" not in stack.lower()                                                         # nothing is downloaded


def test_your_own_styles_load_and_a_broken_one_is_named_not_fatal(tmp_path):
    folder = tmp_path / "styles"
    folder.mkdir()
    (folder / "mine.yaml").write_text(GOOD)
    (folder / "compact.yaml").write_text('name: "Compact"\nspacing: 50\n')                        # replaces the one that came with WOOD
    (folder / "broken.yaml").write_text("name: X\ntext: 500\n")
    (folder / "big.yaml").write_text("name: X\n" + "#" * 5000)
    known, problems = styles.load(str(tmp_path))
    assert known["mine"]["source"] == "custom" and known["compact"]["spacing"] == 50 and "broken" not in known and "big" not in known
    assert sorted(p.split(":")[0] for p in problems) == ["styles/big.yaml", "styles/broken.yaml"]
    assert styles.find("MINE", known)["id"] == "mine" and styles.find("large text", known)["id"] == "large-text"
    assert styles.find("", known) is None and styles.find(5, known) is None
    assert styles.suggest("compat", known) == " (did you mean 'compact'?)"


def test_the_default_for_everyone_and_a_choice_of_your_own(web, tmp_path):
    main, client, pw = web()
    anyone, admin = client(), signed_in(client, "admin", pw)
    assert anyone.get("/style.css").text == NORMAL                                                # the login page gets it too
    assert anyone.get("/style.css?style=dense").text == NORMAL                                    # but may not ask for one by name
    assert anyone.get("/api/styles").status_code == 401

    listed = admin.get("/api/styles").json()
    assert listed["styles"][0]["id"] == "normal" and listed["mine"] == listed["default"] == "" and listed["can_choose"]
    assert set(listed["fonts"]) == set(styles.FONTS) and len(listed["styles"]) >= 8
    assert admin.get("/style.css?style=dense").text == ":root{--fs:0.9;--pad:0.55;--font:" + styles.FONTS["system"][1] + "}\n"
    assert admin.get("/style.css?style=no-such").text == NORMAL

    assert admin.post("/api/users", headers=H, json={"name": "Sam", "role": "viewer", "password": "Sams-password-1"}).status_code == 200
    sam = signed_in(client, "Sam", "Sams-password-1")
    assert sam.put("/api/me/style", headers=H, json={"style": "Large Text"}).json() == {"ok": True, "style": "large-text"}
    assert "--fs:1.15" in sam.get("/style.css").text and admin.get("/style.css").text == NORMAL == anyone.get("/style.css").text
    assert sam.get("/api/styles").json()["mine"] == "large-text"
    assert sam.put("/api/me/style", headers=H, json={"style": "no-such"}).status_code == 400
    assert "--fs:1.15" in sam.get("/style.css").text

    # the default for everyone: one line in config.yaml, set with a button by an admin
    config = tmp_path / "config" / "config.yaml"
    text = "# my notes\nsettings:\n  theme: Dark Red   # colours\n  check_interval_hours: 6\n\nitems:\n  - {name: Thing, preset: manual}\n"
    assert admin.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": text}).status_code == 200
    assert admin.put("/api/config/style", headers=H, json={"style": "compact"}).json() == {"ok": True, "style": "compact", "error": ""}
    assert config.read_text() == text.replace("settings:\n", "settings:\n  style: Compact\n")     # one line added, the theme line untouched
    assert "--pad:0.6" in anyone.get("/style.css").text and "--pad:0.6" in admin.get("/style.css").text
    assert "--fs:1.15" in sam.get("/style.css").text                                             # a choice of your own wins
    assert sam.get("/style.css?style=default").text == anyone.get("/style.css").text
    assert sam.put("/api/me/style", headers=H, json={"style": ""}).json() == {"ok": True, "style": ""}
    assert "--pad:0.6" in sam.get("/style.css").text
    assert admin.put("/api/config/style", headers=H, json={"style": "Roomy"}).status_code == 200
    assert config.read_text() == text.replace("settings:\n", "settings:\n  style: Roomy\n")       # replaced, not added twice
    assert admin.put("/api/config/style", headers=H, json={"style": ""}).status_code == 200
    assert config.read_text() == text and anyone.get("/style.css").text == NORMAL

    assert admin.put("/api/config/style", headers=H, json={"style": "no-such"}).status_code == 400
    assert sam.put("/api/config/style", headers=H, json={"style": "compact"}).status_code == 403  # admins only
    assert anyone.put("/api/config/style", headers=H, json={"style": "compact"}).status_code == 401
    assert config.read_text() == text
    with pytest.raises(ValueError, match="only settings.theme and settings.style"):
        main.configfiles.set_setting(text, "ssh", "x")


def test_a_style_named_in_the_config_must_exist_and_style_files_are_checked_when_saved(web, tmp_path):
    main, client, pw = web()
    admin = signed_in(client, "admin", pw)
    base = "items:\n  - {name: Thing, preset: manual}\n"
    bad = admin.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": "settings:\n  style: Compat\n" + base})
    assert bad.status_code == 422 and "there is no style 'Compat' (did you mean 'Compact'?)" in bad.text
    bad = admin.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": "settings:\n  style: 5\n" + base})
    assert bad.status_code == 422 and "settings.style" in bad.text

    refused = admin.put("/api/config/file", headers=H, json={"name": "styles/mine.yaml", "text": "name: Mine\ntext: 900\n"})
    assert refused.status_code == 422 and "from 80 to 150" in refused.text
    assert admin.put("/api/config/file", headers=H, json={"name": "styles/mine.yaml", "text": GOOD}).status_code == 200
    assert (tmp_path / "config" / "styles" / "mine.yaml").read_text() == GOOD
    assert "mine" in {s["id"] for s in admin.get("/api/styles").json()["styles"]}
    assert admin.put("/api/me/style", headers=H, json={"style": "mine"}).status_code == 200
    assert admin.get("/style.css").text == ':root{--fs:1.2;--pad:0.8;--font:' + styles.FONTS["serif"][1] + '}\n'
    # the file is deleted while someone still uses it: they fall back to the default, nothing breaks
    assert admin.delete("/api/config/file?name=styles/mine.yaml", headers=H).status_code == 200
    assert admin.get("/style.css").text == NORMAL
