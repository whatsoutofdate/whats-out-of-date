"""Themes: colour files, the default for everyone, a choice per user, and a file per user."""
import itertools
import re
from pathlib import Path

import pytest

from app import themes
from tests.test_web import H, signed_in, web  # noqa: F401  (web is a fixture)

ROOT = Path(__file__).resolve().parent.parent
BUILTIN = ROOT / "themes"
STATUS = ["ok", "info", "warn", "bad", "maint"]
FAMILIES = ["default", "solarized", "high-contrast", "colour-blind-red-green", "colour-blind-blue-yellow",
            "blue", "green", "red", "purple", "amber", "octarine"]
GOOD = 'name: "Mine"\nmode: dark\ncolors:\n  bg: "#101010"\n  text: "#fafafa"\n'


# ---------------------------------------------------------------- colour arithmetic, for the checks below
def _rgb(colour):
    return tuple(int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5))


def _linear(v):
    return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4


def contrast(a, b):
    """The WCAG contrast ratio of two colours, from 1 (the same) to 21 (black on white)."""
    la, lb = sorted((sum(w * _linear(v) for w, v in zip((0.2126, 0.7152, 0.0722), _rgb(c))) for c in (a, b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


SEEN_AS = {  # how a colour looks with each kind of colour blindness (Machado, Oliveira and Fernandes, 2009)
    "normal": ((1, 0, 0), (0, 1, 0), (0, 0, 1)),
    "protan": ((0.152286, 1.052583, -0.204868), (0.114503, 0.786281, 0.099216), (-0.003882, -0.048116, 1.051998)),
    "deutan": ((0.367322, 0.860646, -0.227968), (0.280085, 0.672501, 0.047413), (-0.011820, 0.042940, 0.968881)),
    "tritan": ((1.255528, -0.076749, -0.178779), (-0.078411, 0.930809, 0.147602), (0.004733, 0.691367, 0.303900)),
}


def _lab(colour, sight):
    r, g, b = (_linear(v) for v in _rgb(colour))
    m = SEEN_AS[sight]
    r, g, b = (max(0.0, min(1.0, m[i][0] * r + m[i][1] * g + m[i][2] * b)) for i in range(3))
    x, y, z = (0.4124 * r + 0.3576 * g + 0.1805 * b) / 0.95047, 0.2126 * r + 0.7152 * g + 0.0722 * b, (0.0193 * r + 0.1192 * g + 0.9505 * b) / 1.08883
    f = lambda t: t ** (1 / 3) if t > 0.008856 else 7.787 * t + 16 / 116   # noqa: E731
    return 116 * f(y) - 16, 500 * (f(x) - f(y)), 200 * (f(y) - f(z))


def apart(a, b, sight="normal"):
    """How different two colours look: 0 is the same, about 2 is just noticeable, 100 is black and white."""
    return sum((p - q) ** 2 for p, q in zip(_lab(a, sight), _lab(b, sight))) ** 0.5


# ---------------------------------------------------------------- the themes that come with WOOD
def builtin():
    known, problems = themes.load("")
    assert problems == []
    return known


def test_every_theme_comes_as_a_light_and_a_dark_file():
    known = builtin()
    assert sorted(known) == sorted(f"{mode}-{family}" for family in FAMILIES for mode in ("light", "dark"))
    for ident, theme in known.items():
        mode = ident.split("-")[0]
        assert theme["mode"] == mode and theme["name"].startswith(mode.title() + " ") and theme["source"] == "builtin"
        assert set(theme["colors"]) == set(themes.COLOURS), ident           # each one sets every colour itself
        assert "\r" not in (BUILTIN / f"{ident}.yaml").read_text(encoding="utf-8")
    # searching for a colour finds its light and its dark theme, and no other colour's
    assert sorted(t["name"] for t in known.values() if "amber" in t["name"].lower()) == ["Dark Amber", "Light Amber"]
    assert sorted(t["name"] for t in known.values() if "octarine" in t["name"].lower()) == ["Dark Octarine", "Light Octarine"]


def test_the_default_themes_are_the_colours_the_pages_always_had():
    known = builtin()
    assert known["light-default"]["colors"] == themes.FALLBACK["light"]
    assert known["dark-default"]["colors"] == themes.FALLBACK["dark"]


@pytest.mark.parametrize("ident", [f"{mode}-{family}" for family in FAMILIES for mode in ("light", "dark")])
def test_a_theme_that_comes_with_wood_can_be_read(ident):
    c = builtin()[ident]["colors"]
    # the light default keeps its original colours, two of which are a little under the mark the others meet
    status = 3.6 if ident == "light-default" else 7.0 if "high-contrast" in ident else 4.5
    body = 4.3 if ident == "light-default" else 4.5
    assert contrast(c["text"], c["bg"]) >= 7 and contrast(c["text"], c["panel"]) >= 7
    for back in ("bg", "panel", "chip"):
        assert contrast(c["muted"], c[back]) >= body, f"muted on {back}"
    for name in STATUS:
        for back in ("panel", "chip"):
            assert contrast(c[name], c[back]) >= status, f"{name} on {back}"
    assert contrast(c["bg"], c["accent"]) >= 4.5                    # the main button: page colour written on the accent
    assert contrast(c["panel"], c["bad"]) >= 4.3                    # the solid red pill
    for a, b in itertools.combinations(STATUS, 2):
        assert apart(c[a], c[b]) >= 19, f"{a} and {b} look alike"


@pytest.mark.parametrize("ident, sights", [
    ("light-colour-blind-red-green", ("protan", "deutan")), ("dark-colour-blind-red-green", ("protan", "deutan")),
    ("light-colour-blind-blue-yellow", ("tritan",)), ("dark-colour-blind-blue-yellow", ("tritan",)),
])
def test_the_colour_blind_themes_keep_the_status_colours_apart(ident, sights):
    c = builtin()[ident]["colors"]
    for sight in sights:
        for a, b in itertools.combinations(STATUS, 2):
            assert apart(c[a], c[b], sight) >= 22, f"{a} and {b} look alike with {sight} sight"


# ---------------------------------------------------------------- reading a theme file
def test_a_theme_file_is_a_name_a_mode_and_colours():
    theme = themes.parse(GOOD, "mine")
    assert theme == {"name": "Mine", "mode": "dark", "colors": {"bg": "#101010", "text": "#fafafa"}}
    full = themes.colours(theme, builtin())
    assert full["bg"] == "#101010" and full["panel"] == themes.FALLBACK["dark"]["panel"]     # what it leaves out comes from the default
    assert full["y-key"] == full["info"] and full["y-var"] == full["maint"]                  # the editor's colours follow the status ones
    assert themes.parse('mode: light\ncolors: {bg: "#FFF"}\n', "plain")["name"] == "plain"   # no name: the file's name
    # nothing says two colours must differ: to someone, maintenance mode may be as good as fine
    same = themes.parse('name: Calm\nmode: light\ncolors: {ok: "#1f8a5b", maint: "#1f8a5b", bad: "#1f8a5b"}\n')
    assert len(set(same["colors"].values())) == 1


@pytest.mark.parametrize("text, says", [
    ("name: X\nmode: dark\ncolors:\n  bg: #101010\n", "Put the colour in quotes"),
    ('name: X\nmode: dark\ncolors: {bg: "red"}\n', "is not a colour"),
    ('name: X\nmode: dark\ncolors: {bg: "#12"}\n', "is not a colour"),
    ('name: X\nmode: dark\ncolors: {bg: "#fff;} body{display:none"}\n', "is not a colour"),
    ('name: X\nmode: dark\ncolors: {bg: "url(http://example.org/x)"}\n', "is not a colour"),
    ('name: X\nmode: dark\ncolors: {background: "#fff"}\n', "unknown colour 'background'"),
    ('name: X\nmode: dim\ncolors: {bg: "#fff"}\n', "mode must be light or dark"),
    ('name: X\ncolors: {bg: "#fff"}\n', "mode must be light or dark"),
    ('name: X\nmode: dark\n', "colors must be"),
    ('name: X\nmode: dark\ncolors: {bg: "#fff"}\nfont: Comic Sans\n', "unknown setting 'font'"),
    ('name: ""\nmode: dark\ncolors: {bg: "#fff"}\n', "name must be"),
    ("- a\n- b\n", "needs name:"),
    ("name: [unclosed\n", "not valid YAML"),
])
def test_a_theme_file_that_cannot_be_used_says_why(text, says):
    assert says in themes.problem(text)


def test_a_file_that_is_not_a_theme_is_refused_before_it_is_read_as_yaml(monkeypatch):
    def never(*a, **k):
        raise AssertionError("the text was handed to the YAML reader")
    monkeypatch.setattr(themes.yaml, "safe_load", never)
    big = GOOD + "# " + "x" * themes.MAX_BYTES + "\n"
    assert "too big for a theme file: the limit is 16 KB" in themes.problem(big)
    assert "not text" in themes.problem("PK\x03\x04\x00\x00binary")
    assert "not text" in themes.problem(GOOD + "\x00")


def test_yaml_tricks_in_a_theme_file_get_nowhere():
    # a tag that asks for a Python object is not built, only refused
    assert "not valid YAML" in themes.problem('name: !!python/object/apply:os.system ["echo hi"]\nmode: dark\ncolors: {bg: "#fff"}\n')
    # aliases that would unfold into millions of values stay a few references, and are not colours
    bomb = "a: &a [x, x, x, x, x, x, x, x]\n" + "".join(f"{c}: &{c} [*{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}, *{p}]\n" for p, c in zip("abcdefg", "bcdefgh"))
    assert "unknown setting" in themes.problem(bomb + 'name: X\nmode: dark\ncolors: {bg: "#fff"}\n')
    assert "is not a colour" in themes.problem("name: X\nmode: dark\ncolors: {bg: [1, 2]}\n")


def test_only_colours_ever_reach_the_style_sheet():
    known = builtin()
    default = themes.css(None, known)
    assert default.count(":root{") == 2 and "@media (prefers-color-scheme:dark)" in default and "color-scheme:light dark" in default
    assert "--bg:#f4f5f7;" in default and "--bg:#12151b;" in default
    for theme in known.values():
        sheet = themes.css(theme, known)
        assert re.fullmatch(r":root\{color-scheme:(light|dark);(--[a-z-]+:#[0-9a-f]{3,8};)+\}\n", sheet), theme["id"]
        assert sheet.count("--") == len(themes.COLOURS) + len(themes.EDITOR)


def test_the_pages_take_their_colours_from_the_one_sheet():
    for page in ("index.html", "settings.html", "login.html"):
        text = (ROOT / "app" / "static" / page).read_text(encoding="utf-8")
        assert '<link rel="stylesheet" href="theme.css">' in text
        assert "--bg:" not in text and "prefers-color-scheme" not in text, page


# ---------------------------------------------------------------- in the running app
def test_the_default_for_everyone_and_a_choice_of_your_own(web, tmp_path):
    main, client, pw = web()
    anyone, admin = client(), signed_in(client, "admin", pw)
    sheet = anyone.get("/theme.css")                                 # the login page needs it, so no login is asked for
    assert sheet.status_code == 200 and sheet.headers["content-type"].startswith("text/css") and "prefers-color-scheme" in sheet.text
    assert admin.post("/api/users", headers=H, json={"name": "Sam", "role": "viewer", "password": "Sams-password-1"}).status_code == 200
    sam = signed_in(client, "Sam", "Sams-password-1")

    # an admin sets the default for everyone, by name or by file name
    for value in ("Dark Red", "dark-red", "DARK RED"):
        text = f"settings:\n  theme: {value}\nitems:\n  - {{name: Thing, preset: manual}}\n"
        assert admin.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": text}).status_code == 200
        assert "color-scheme:dark;" in anyone.get("/theme.css").text
    red = main.themes.css(main.engine.themes()[0]["dark-red"], main.engine.themes()[0])
    assert anyone.get("/theme.css").text == sam.get("/theme.css").text == red
    r = admin.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": text.replace("DARK RED", "Dark Rod")})
    assert r.status_code == 422 and "there is no theme 'Dark Rod' (did you mean 'Dark Red'?)" in r.json()["detail"]

    # a user's own choice applies to them alone, and only while they are signed in
    assert sam.put("/api/me/theme", headers=H, json={"theme": "Light Octarine"}).json() == {"ok": True, "theme": "light-octarine"}
    assert "color-scheme:light;" in sam.get("/theme.css").text
    assert anyone.get("/theme.css").text == admin.get("/theme.css").text == red
    listed = sam.get("/api/themes").json()
    assert listed["mine"] == "light-octarine" and listed["default"] == "dark-red" and listed["can_choose"] and listed["problems"] == []
    assert sam.post("/api/logout", headers=H).status_code == 200
    assert sam.get("/theme.css").text == red                         # signed out: the default again
    sam = signed_in(client, "Sam", "Sams-password-1")
    assert "color-scheme:light;" in sam.get("/theme.css").text       # and it is back at the next sign-in
    assert "theme: light-octarine" in (tmp_path / "data" / "users" / "sam.yaml").read_text()

    assert sam.put("/api/me/theme", headers=H, json={"theme": "no-such"}).status_code == 400
    assert sam.put("/api/me/theme", headers=H, json={"theme": ""}).json()["theme"] == ""
    assert sam.get("/theme.css").text == red
    assert not (tmp_path / "data" / "users" / "sam.yaml").exists()   # nothing chosen, nothing kept


def test_the_chooser_can_ask_for_the_sheet_of_any_theme(web):
    main, client, pw = web()
    anyone, admin = client(), signed_in(client, "admin", pw)
    known = main.engine.themes()[0]
    assert admin.put("/api/me/theme", headers=H, json={"theme": "dark-red"}).status_code == 200
    assert admin.get("/theme.css?theme=light-octarine").text == main.themes.css(known["light-octarine"], known)
    assert admin.get("/theme.css?theme=Light-Octarine").text == main.themes.css(known["light-octarine"], known)
    assert "prefers-color-scheme" in admin.get("/theme.css?theme=default").text        # the default, not their own choice
    assert admin.get("/theme.css?theme=no-such").text == admin.get("/theme.css").text == main.themes.css(known["dark-red"], known)
    assert "color-scheme:dark;" in admin.get("/theme.css").text                         # asking changes nothing
    assert "prefers-color-scheme" in anyone.get("/theme.css?theme=light-octarine").text  # not signed in: the default only
    # the dashboard takes the theme to paint itself in from its address, for the chooser's picture
    page = (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")
    assert '"theme.css?theme=" + encodeURIComponent(theme)' in page and 'get("preview")' in page


def test_an_admin_sets_the_default_for_everyone_with_a_button(web, tmp_path):
    main, client, pw = web()
    anyone, admin = client(), signed_in(client, "admin", pw)
    config = tmp_path / "config" / "config.yaml"
    text = "# my notes\nsettings:\n  # how often\n  check_interval_hours: 6   # hours\n\nitems:\n  - {name: Thing, preset: manual}\n"
    assert admin.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": text}).status_code == 200
    assert admin.post("/api/users", headers=H, json={"name": "Sam", "role": "viewer", "password": "Sams-password-1"}).status_code == 200
    sam = signed_in(client, "Sam", "Sams-password-1")

    assert admin.put("/api/config/theme", headers=H, json={"theme": "dark-red"}).json() == {"ok": True, "default": "dark-red"}
    assert config.read_text() == text.replace("settings:\n", "settings:\n  theme: Dark Red\n")          # one line added, nothing else touched
    assert "color-scheme:dark;" in anyone.get("/theme.css").text and admin.get("/api/themes").json()["default"] == "dark-red"
    assert admin.put("/api/config/theme", headers=H, json={"theme": "Light Octarine"}).status_code == 200
    assert config.read_text() == text.replace("settings:\n", "settings:\n  theme: Light Octarine\n")    # the line is replaced, not added twice
    assert admin.put("/api/config/theme", headers=H, json={"theme": ""}).json() == {"ok": True, "default": ""}
    assert config.read_text() == text and "prefers-color-scheme" in anyone.get("/theme.css").text

    assert admin.put("/api/config/theme", headers=H, json={"theme": "no-such"}).status_code == 400
    assert sam.put("/api/config/theme", headers=H, json={"theme": "dark-red"}).status_code == 403            # admins only
    assert anyone.put("/api/config/theme", headers=H, json={"theme": "dark-red"}).status_code == 401
    assert config.read_text() == text

    # a file with no settings section gets one; settings written on one line are left for a person to sort out
    assert main.configfiles.set_theme("items: []\n", "Dark Red") == "settings:\n  theme: Dark Red\n\nitems: []\n"
    assert main.configfiles.set_theme("items: []\n", "") == "items: []\n"
    assert main.configfiles.set_theme("settings:\n    cve_interval_hours: 4\n", "Dark Red") == "settings:\n    theme: Dark Red\n    cve_interval_hours: 4\n"
    with pytest.raises(ValueError, match="written on one line"):
        main.configfiles.set_theme("settings: {check_interval_hours: 6}\n", "Dark Red")


def test_an_api_key_or_no_login_has_no_theme_of_its_own(web):
    main, client, pw = web()
    admin = signed_in(client, "admin", pw)
    key = admin.post("/api/keys", headers=H, json={"name": "homer", "role": "admin"}).json()["token"]
    r = client().put("/api/me/theme", headers={"Authorization": f"Bearer {key}"}, json={"theme": "dark-red"})
    assert r.status_code == 400 and "settings.theme" in r.json()["detail"]
    main, client, _ = web(WOOD_AUTH="off")
    c = client()
    assert c.put("/api/me/theme", headers=H, json={"theme": "dark-red"}).status_code == 400
    listed = c.get("/api/themes").json()
    assert listed["can_choose"] is False and len(listed["themes"]) == 22
    names = [t["name"] for t in listed["themes"]]
    assert names[:2] == ["Light Default", "Dark Default"]
    assert names.index("Dark Red") == names.index("Light Red") + 1  # a colour's two themes sit together


def test_each_user_who_is_not_an_admin_gets_a_theme_file(web, tmp_path):
    main, client, pw = web()
    admin = signed_in(client, "admin", pw)
    folder = tmp_path / "config" / "themes"
    assert not folder.exists()
    assert admin.post("/api/users", headers=H, json={"name": "User1", "role": "viewer", "password": "User1-password"}).status_code == 200
    assert admin.post("/api/users", headers=H, json={"name": "Boss", "role": "admin", "password": "Boss-password-1"}).status_code == 200
    assert [f.name for f in folder.iterdir()] == ["user1.yaml"]      # an admin needs none: they can add any theme
    text = (folder / "user1.yaml").read_text(encoding="utf-8")
    assert themes.problem(text) == "" and 'name: "User1"' in text and "mode: light" in text
    user1 = signed_in(client, "User1", "User1-password")
    mine = next(t for t in user1.get("/api/themes").json()["themes"] if t["id"] == "user1")
    assert mine["source"] == "user" and mine["owner"] == "User1" and mine["untouched"] is True

    # the owner's file is never overwritten, and once changed it is a theme like any other
    changed = text.replace('"#f4f5f7"', '"#ffe8f0"')
    assert admin.put("/api/config/file", headers=H, json={"name": "themes/user1.yaml", "text": changed}).status_code == 200
    assert admin.patch("/api/users/Boss", headers=H, json={"role": "viewer"}).status_code == 200      # no longer an admin: gets a file
    assert sorted(f.name for f in folder.iterdir()) == ["boss.yaml", "user1.yaml"]
    assert (folder / "user1.yaml").read_text(encoding="utf-8") == changed
    mine = next(t for t in admin.get("/api/themes").json()["themes"] if t["id"] == "user1")
    assert mine["untouched"] is False and mine["colors"]["bg"] == "#ffe8f0"
    assert admin.put("/api/me/theme", headers=H, json={"theme": "user1"}).status_code == 200          # anyone may pick it
    assert "--bg:#ffe8f0;" in admin.get("/theme.css").text

    # a user who signed up before there were themes gets a file when the app next starts
    (folder / "boss.yaml").unlink()
    main, client, _ = web()
    assert (folder / "boss.yaml").exists() and (folder / "user1.yaml").read_text(encoding="utf-8") == changed


def test_a_user_changes_their_own_theme_and_an_admin_any_that_was_added(web, tmp_path):
    main, client, pw = web()
    admin = signed_in(client, "admin", pw)
    for name in ("User1", "User2"):
        assert admin.post("/api/users", headers=H, json={"name": name, "role": "viewer", "password": name + "-password"}).status_code == 200
    user1 = signed_in(client, "User1", "User1-password")
    listed = {t["id"]: t for t in user1.get("/api/themes").json()["themes"]}
    assert listed["user1"]["can_edit"] is True and listed["user2"]["can_edit"] is False and listed["dark-red"]["can_edit"] is False
    assert user1.get("/api/themes").json()["colours"]["maint"] == "maintenance mode"

    grey = {key: "#%s" % (format(i, "x") * 6) for i, key in enumerate(themes.COLOURS)}
    assert user1.put("/api/themes/user1", headers=H, json={"mode": "dark", "colors": grey}).status_code == 200
    text = (tmp_path / "config" / "themes" / "user1.yaml").read_text(encoding="utf-8")
    assert themes.parse(text) == {"name": "User1", "mode": "dark", "colors": grey}          # the name stays; all else is new
    assert user1.put("/api/me/theme", headers=H, json={"theme": "user1"}).status_code == 200
    assert "color-scheme:dark;--bg:#000000;" in user1.get("/theme.css").text

    # only your own, never one that came with WOOD, and nothing but colours
    r = user1.put("/api/themes/user2", headers=H, json={"mode": "dark", "colors": grey})
    assert r.status_code == 403 and "only your own theme" in r.json()["detail"]
    r = user1.put("/api/themes/dark-red", headers=H, json={"mode": "dark", "colors": grey})
    assert r.status_code == 400 and "cannot be changed" in r.json()["detail"]
    assert user1.put("/api/themes/no-such", headers=H, json={"mode": "dark", "colors": grey}).status_code == 404
    for bad, says in (({**grey, "bg": '#fff"\nname: "Hacked'}, "is not a colour"), ({**grey, "font": "#ffffff"}, "unknown colour"),
                      ({**grey, "bg": "red"}, "is not a colour")):
        r = user1.put("/api/themes/user1", headers=H, json={"mode": "dark", "colors": bad})
        assert r.status_code == 422 and says in r.json()["detail"]
    r = user1.put("/api/themes/user1", headers=H, json={"mode": "dim", "colors": grey})
    assert r.status_code == 422 and "mode must be light or dark" in r.json()["detail"]
    assert (tmp_path / "config" / "themes" / "user1.yaml").read_text(encoding="utf-8") == text
    assert user1.put("/api/config/file", headers=H, json={"name": "themes/user1.yaml", "text": text}).status_code == 403   # still no config editor

    # an admin may change any theme that is a file here
    assert admin.put("/api/config/file", headers=H, json={"name": "themes/mine.yaml", "text": GOOD}).status_code == 200
    listed = {t["id"]: t for t in admin.get("/api/themes").json()["themes"]}
    assert listed["mine"]["can_edit"] and listed["user2"]["can_edit"] and not listed["light-default"]["can_edit"]
    assert admin.put("/api/themes/mine", headers=H, json={"mode": "light", "colors": {"bg": "#FFFFFF"}}).status_code == 200
    assert themes.parse((tmp_path / "config" / "themes" / "mine.yaml").read_text(encoding="utf-8")) == {"name": "Mine", "mode": "light", "colors": {"bg": "#ffffff"}}
    assert admin.put("/api/themes/user2", headers=H, json={"mode": "dark", "colors": grey}).status_code == 200


def test_earlier_versions_of_a_theme_are_kept_and_can_be_brought_back(web, tmp_path, monkeypatch):
    main, client, pw = web()
    admin = signed_in(client, "admin", pw)
    for name in ("User1", "User2"):
        assert admin.post("/api/users", headers=H, json={"name": name, "role": "viewer", "password": name + "-password"}).status_code == 200
    text = "settings:\n  theme_versions: 3\nitems:\n  - {name: Thing, preset: manual}\n"
    assert admin.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": text}).status_code == 200
    for wrong in ("0", "21", "many", "true", "2.5"):
        r = admin.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": text.replace("3", wrong)})
        assert r.status_code == 422 and "settings.theme_versions must be a whole number from 1 to 20" in r.json()["detail"]
    user1 = signed_in(client, "User1", "User1-password")
    clock = iter(f"20261229-2331{n:02d}" for n in range(60))
    monkeypatch.setattr(main.configfiles.time, "strftime", lambda fmt: next(clock))
    shade = lambda n: {"bg": "#%02x%02x%02x" % (n, n, n)}                                  # noqa: E731
    backups = tmp_path / "data" / "config-backups"

    assert user1.get("/api/themes/user1/versions").json() == {"versions": [], "limit": 3}
    for n in (1, 2, 3):
        assert user1.put("/api/themes/user1", headers=H, json={"mode": "dark", "colors": shade(n)}).json() == {"ok": True, "changed": True}
    assert user1.put("/api/themes/user1", headers=H, json={"mode": "dark", "colors": shade(3)}).json() == {"ok": True, "changed": False}
    listed = user1.get("/api/themes/user1/versions").json()["versions"]                    # saving the same again keeps nothing
    assert [v["saved"] for v in listed] == ["2026-12-29 23:31:02", "2026-12-29 23:31:01", "2026-12-29 23:31:00"]
    assert [(v["mode"], v["colors"]["bg"]) for v in listed] == [("dark", "#020202"), ("dark", "#010101"), ("light", "#f4f5f7")]
    assert listed[0]["colors"]["panel"] == themes.FALLBACK["dark"]["panel"]                 # filled in, ready for the editor

    # the list is full: the oldest goes only when the person has said so
    r = user1.put("/api/themes/user1", headers=H, json={"mode": "dark", "colors": shade(4)})
    assert r.status_code == 409 and "3 earlier versions of this theme are kept" in r.json()["detail"]
    assert len(list(backups.glob("themes__user1.yaml.*"))) == 3 and '"#030303"' in (tmp_path / "config" / "themes" / "user1.yaml").read_text()
    assert user1.put("/api/themes/user1", headers=H, json={"mode": "dark", "colors": shade(4), "drop_oldest": True}).status_code == 200
    listed = user1.get("/api/themes/user1/versions").json()["versions"]
    assert [v["colors"]["bg"] for v in listed] == ["#030303", "#020202", "#010101"]         # the light one, the oldest, is gone

    # going back is saving an earlier version's colours again
    old = listed[2]
    assert user1.put("/api/themes/user1", headers=H, json={"mode": old["mode"], "colors": old["colors"], "drop_oldest": True}).status_code == 200
    assert "--bg:#010101;" in user1.get("/theme.css?theme=user1").text

    # only for a theme you may change; a version that cannot be read is not offered
    assert user1.get("/api/themes/user2/versions").status_code == 403
    assert user1.get("/api/themes/dark-red/versions").status_code == 404
    assert admin.get("/api/themes/user1/versions").status_code == 200
    (backups / "themes__user1.yaml.20270101-000000").write_text("not: a theme\n")
    (backups / "themes__user1.yaml.old").write_text(GOOD)
    assert len(user1.get("/api/themes/user1/versions").json()["versions"]) == 3

    # the config editor keeps the same number, and deleting a theme deletes its versions
    assert admin.put("/api/config/file", headers=H, json={"name": "themes/mine.yaml", "text": GOOD}).status_code == 200
    for n in range(5):
        assert admin.put("/api/config/file", headers=H, json={"name": "themes/mine.yaml", "text": GOOD.replace("#101010", "#10101%d" % n)}).status_code == 200
    assert len(list(backups.glob("themes__mine.yaml.*"))) == 3
    assert admin.delete("/api/config/file?name=themes/mine.yaml", headers=H).status_code == 200
    assert list(backups.glob("themes__mine.yaml.*")) == [] and len(list(backups.glob("themes__user1.yaml.2026*"))) == 3


def test_theme_files_are_checked_when_saved_and_a_broken_one_harms_nothing(web, tmp_path):
    main, client, pw = web()
    admin = signed_in(client, "admin", pw)
    r = admin.put("/api/config/file", headers=H, json={"name": "themes/mine.yaml", "text": GOOD.replace('"#101010"', "#101010")})
    assert r.status_code == 422 and "Put the colour in quotes" in r.json()["detail"]
    assert admin.post("/api/config/validate", headers=H, json={"name": "themes/mine.yaml", "text": GOOD.replace("dark", "dusk")}).json()["ok"] is False
    assert admin.put("/api/config/file", headers=H, json={"name": "themes/mine.yaml", "text": GOOD}).status_code == 200
    assert "themes/mine.yaml" in admin.get("/api/config").json()["files"]
    mine = next(t for t in admin.get("/api/themes").json()["themes"] if t["id"] == "mine")
    assert mine["source"] == "custom" and mine["name"] == "Mine" and mine["colors"]["bg"] == "#101010"

    # the default for everyone can be one of your own, and then its file cannot be deleted from under it
    text = "settings:\n  theme: Mine\nitems:\n  - {name: Thing, preset: manual}\n"
    assert admin.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": text}).status_code == 200
    assert "--bg:#101010;" in client().get("/theme.css").text
    r = admin.delete("/api/config/file?name=themes/mine.yaml", headers=H)
    assert r.status_code == 422 and "there is no theme 'Mine'" in r.json()["detail"]

    # an upload goes through the same door: too big, or not a theme, is refused and nothing is written
    big = GOOD + "# " + "x" * 20000 + "\n"
    r = admin.put("/api/config/file", headers=H, json={"name": "themes/big.yaml", "text": big})
    assert r.status_code == 422 and "too big for a theme file" in r.json()["detail"]
    r = admin.put("/api/config/file", headers=H, json={"name": "themes/notes.yaml", "text": "settings:\n  check_interval_hours: 6\n"})
    assert r.status_code == 422 and "unknown setting 'settings'" in r.json()["detail"]
    assert admin.put("/api/config/file", headers=H, json={"name": "themes/../escape.yaml", "text": GOOD}).status_code in (400, 422)
    assert sorted(f.name for f in (tmp_path / "config" / "themes").iterdir()) == ["mine.yaml"]
    (tmp_path / "config" / "themes" / "huge.yaml").write_text(big)
    assert "themes/huge.yaml: too big for a theme file" in " ".join(admin.get("/api/themes").json()["problems"])
    (tmp_path / "config" / "themes" / "huge.yaml").unlink()

    # a file damaged by hand is left out and named; the pages keep working
    (tmp_path / "config" / "themes" / "mine.yaml").write_text("name: Mine\nmode: dark\ncolors: {bg: nonsense}\n")
    assert "prefers-color-scheme" in client().get("/theme.css").text
    listed = admin.get("/api/themes").json()
    assert all(t["id"] != "mine" for t in listed["themes"]) and "themes/mine.yaml: bg: 'nonsense' is not a colour" in listed["problems"][0]
    assert any("themes/mine.yaml" in hint for hint in admin.get("/api/config").json()["hints"])

    # one of your own with the file name of one that came with WOOD replaces it
    (tmp_path / "config" / "themes" / "mine.yaml").unlink()
    (tmp_path / "config" / "themes" / "dark-red.yaml").write_text(GOOD.replace("Mine", "Dark Red"))
    red = next(t for t in admin.get("/api/themes").json()["themes"] if t["id"] == "dark-red")
    assert red["source"] == "custom" and red["colors"]["bg"] == "#101010"


def test_a_theme_can_be_downloaded_as_its_file(web):
    main, client, pw = web()
    admin = signed_in(client, "admin", pw)
    r = admin.get("/api/themes/light-octarine/download")
    assert r.status_code == 200 and r.headers["content-disposition"] == 'attachment; filename="light-octarine.yaml"'
    assert r.text == (BUILTIN / "light-octarine.yaml").read_text(encoding="utf-8") and themes.problem(r.text) == ""
    assert admin.get("/api/themes/no-such/download").status_code == 404
    assert admin.get("/api/themes/..%2Fconfig/download").status_code == 404
    assert client().get("/api/themes/light-octarine/download").status_code == 401      # the list of themes needs a login
