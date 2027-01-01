"""HTTP API + dashboard."""
import logging
import ipaddress
import json
import os
import re
import shutil
import threading
from contextlib import asynccontextmanager
from typing import Optional

import yaml
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel

from . import auth as authmod
from . import configfiles, notify, sources, sshkeys, styles, themes, validate, vuln
from .auth import Auth
from .engine import Engine, short
from .util import env_names

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("wood")
HERE = os.path.dirname(__file__)
engine = Engine(os.environ.get("WOOD_CONFIG", "/config/config.yaml"), os.environ.get("WOOD_DATA", "/data"))
auth = Auth(engine.data_dir, os.environ.get("WOOD_AUTH", ""))  # see auth.py: generated password unless WOOD_AUTH says otherwise
engine.people = lambda: [] if auth.off else auth.users()      # who may be sent their own e-mail
files = configfiles.Files(engine.config_path, engine.data_dir)
OPEN_PATHS = {"/healthz", "/badge.svg", "/login", "/api/login", "/theme.css", "/style.css"}
# Read-only status for a Homer card or a Home Assistant sensor. They name every tracked item, so they
# need a login or an API key too, unless WOOD_PUBLIC_STATUS=true.
STATUS_PATHS = {"/api/containers", "/api/v1/checks/", "/api/summary"}
PUBLIC_STATUS = os.environ.get("WOOD_PUBLIC_STATUS", "").strip().lower() in ("1", "true", "yes", "on")
if PUBLIC_STATUS:
    OPEN_PATHS |= STATUS_PATHS
PAGES = {"/", "/settings"}
# What a viewer may do besides read: start checks, sign out, change their own password, order and theme.
# A viewer may also save a theme, but the route lets them save only the one that is their own.
VIEWER_MAY = re.compile(r"^/api/(check|items/[^/]+/check|logout|me/password|me/order|me/theme|me/style|themes/[^/]+)$")
ADMIN_ONLY_READS = ("/api/users", "/api/keys", "/api/config", "/api/secrets")


@asynccontextmanager
async def lifespan(app):
    if os.environ.get("WOOD_SCHEDULER", "1") == "1":
        threading.Thread(target=engine.run_forever, daemon=True).start()
    yield


app = FastAPI(title="What's Out of Date", lifespan=lifespan, docs_url=None, redoc_url=None)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET"], allow_headers=["*"])


def _networks(text: str) -> list:
    """WOOD_TRUSTED_PROXIES: comma or space separated addresses or networks, e.g. '192.168.0.5, 172.16.0.0/12'."""
    out = []
    for part in text.replace(",", " ").split():
        try:
            out.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            log.error("WOOD_TRUSTED_PROXIES: %r is not an address or network, ignored", part)
    return out


TRUSTED_PROXIES = _networks(os.environ.get("WOOD_TRUSTED_PROXIES", ""))


def _trusted(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr.strip())
    except ValueError:
        return False
    return any(ip.version == net.version and ip in net for net in TRUSTED_PROXIES)


def _client(request: Request) -> str:
    """The visitor's address, used for the login lockout. X-Forwarded-For is believed only when the
    connection comes from a proxy named in WOOD_TRUSTED_PROXIES; anyone else could simply make it up.
    Reading from the right, the first address that is not one of those proxies is the visitor."""
    peer = request.client.host if request.client else ""
    if not TRUSTED_PROXIES or not _trusted(peer):
        return peer
    for addr in reversed(request.headers.get("x-forwarded-for", "").split(",")):
        addr = addr.strip()
        if addr and not _trusted(addr):
            try:
                return str(ipaddress.ip_address(addr))
            except ValueError:
                return peer
    return peer


@app.middleware("http")
async def gate(request: Request, call_next):
    """Every request passes here: who is it, and may they do this?"""
    path, method = request.url.path, request.method
    request.state.who = None
    if path in OPEN_PATHS or method == "OPTIONS" or (method == "GET" and path.startswith("/install/")):
        return await call_next(request)
    status, who = auth.identify(request.headers.get("authorization", ""), request.headers.get("x-api-key", ""),
                                request.cookies.get(authmod.COOKIE, ""), _client(request))
    if status == 429:
        return Response("Too many wrong attempts. Wait a minute and try again.", status_code=429,
                        headers={"Retry-After": "60"})
    if status != 200:
        if method == "GET" and path in PAGES:
            return RedirectResponse("login", status_code=303)
        return JSONResponse({"detail": "Sign in, or send an API key as 'Authorization: Bearer <key>'."}, status_code=401)
    if who.via == "session" and method not in ("GET", "HEAD") and request.headers.get("x-wood") != "1":
        # a browser session only acts on requests made by its own pages, which add this header;
        # another site cannot, so it cannot use a signed-in browser to change things
        return JSONResponse({"detail": "Missing X-Wood header."}, status_code=403)
    if not who.admin:
        reading = method in ("GET", "HEAD") and not path.startswith(ADMIN_ONLY_READS)
        if not reading and not VIEWER_MAY.match(path):
            return JSONResponse({"detail": "This needs an admin account or an admin API key."}, status_code=403)
    request.state.who = who
    return await call_next(request)


def _page(name: str):
    return FileResponse(os.path.join(HERE, "static", name), headers={"Cache-Control": "no-cache"})


def _bad(e: Exception, status: int = 400):
    return HTTPException(status, str(e))


@app.get("/")
def index():
    return _page("index.html")


@app.get("/menu.js")
def menu_script():
    """The left-hand menu the dashboard and settings pages share."""
    return FileResponse(os.path.join(HERE, "static", "menu.js"), media_type="text/javascript", headers={"Cache-Control": "no-cache"})


@app.get("/theme.css")
def theme_sheet(request: Request, theme: str = ""):
    """The colours every page loads. Anyone may fetch it, the login page included, so it works out for
    itself who is asking: a signed-in user gets the theme they chose, everyone else the default one.
    ?theme=<file name> gives that theme instead, for the preview in the theme chooser; ?theme=default
    gives the default for everyone. Only someone who may see the list of themes can ask for one."""
    who, asked = None, theme.strip().lower()
    authorization, cookie = request.headers.get("authorization", ""), request.cookies.get(authmod.COOKIE, "")
    if not auth.off and (cookie or authorization.lower().startswith("basic ")):
        who = auth.identify(authorization, "", cookie, _client(request))[1]
    theme, known = _theme_for(who)
    if asked and (auth.off or who):
        if asked == "default":
            theme = themes.find(engine.settings.get("theme"), known)
        elif asked in known:
            theme = known[asked]
    return Response(themes.css(theme, known), media_type="text/css", headers={"Cache-Control": "no-store"})


@app.get("/style.css")
def style_sheet(request: Request, style: str = ""):
    """Text size, spacing and font: the second sheet every page loads, beside the colours. It works the
    same way as /theme.css: a signed-in user gets the style they chose, everyone else the default one,
    and ?style=<file name> (or ?style=default) is for the preview in the chooser."""
    who, asked = None, style.strip().lower()
    authorization, cookie = request.headers.get("authorization", ""), request.cookies.get(authmod.COOKIE, "")
    if not auth.off and (cookie or authorization.lower().startswith("basic ")):
        who = auth.identify(authorization, "", cookie, _client(request))[1]
    style, known = _style_for(who)
    if asked and (auth.off or who):
        if asked == "default":
            style = styles.find(engine.settings.get("style"), known)
        elif asked in known:
            style = known[asked]
    return Response(styles.css(style), media_type="text/css", headers={"Cache-Control": "no-store"})


@app.get("/login")
def login_page():
    return _page("login.html")


@app.get("/settings")
def settings_page():
    return _page("settings.html")


# ------------------------------------------------------------------ signing in
class Login(BaseModel):
    user: str
    password: str


def _set_session(request: Request, response: Response, name: str):
    secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "") == "https"
    response.set_cookie(authmod.COOKIE, auth.session_for(name), max_age=authmod.SESSION_DAYS * 86400,
                        httponly=True, samesite="strict", secure=secure, path="/")


@app.post("/api/login")
def login(body: Login, request: Request):
    if auth.off:
        return {"ok": True}
    status, who = auth.login(body.user.strip(), body.password, _client(request))
    if status == 429:
        raise HTTPException(429, "Too many wrong attempts. Wait a minute and try again.")
    if not who:
        raise HTTPException(401, "Wrong user name or password.")
    response = JSONResponse({"ok": True, "name": who.name, "role": who.role})
    _set_session(request, response, who.name)
    return response


@app.post("/api/logout")
def logout():
    response = JSONResponse({"ok": True})
    response.delete_cookie(authmod.COOKIE, path="/")
    return response


@app.get("/api/me")
def me(request: Request):
    who = request.state.who
    stored = any(u["name"].casefold() == who.name.casefold() and not u["fixed"] for u in auth.users())
    return {"name": who.name, "role": who.role, "via": who.via, "login": not auth.off,
            "can_change_password": who.via in ("session", "basic") and stored, "public_status": PUBLIC_STATUS,
            "own_view": _has_view(who), "own_order": bool(_view(request).get("groups")),
            "hidden": sorted(engine.hidden_groups(_view(request)))}


def _has_view(who) -> bool:
    """A signed-in person has a view of their own. An API key, or everyone when login is off, does not."""
    return bool(who and who.via in ("session", "basic") and who.name)


def _view(request: Request) -> dict:
    who = request.state.who
    return configfiles.load_view(engine.data_dir, who.name) if _has_view(who) else {}


def _theme_for(who) -> tuple:
    """(the theme this person sees, every theme). Their own choice if they are signed in and made one,
    otherwise the default set in config.yaml; None means the built-in default, which follows the device."""
    known, _ = engine.themes()
    mine = configfiles.load_view(engine.data_dir, who.name).get("theme") if _has_view(who) else None
    return themes.find(mine, known) or themes.find(engine.settings.get("theme"), known), known


def _style_for(who) -> tuple:
    """(the style this person sees, every style): their own choice, else the default in config.yaml."""
    known, _ = engine.styles()
    mine = configfiles.load_view(engine.data_dir, who.name).get("style") if _has_view(who) else None
    return styles.find(mine, known) or styles.find(engine.settings.get("style"), known), known


@app.get("/api/styles")
def list_styles(request: Request):
    who = request.state.who
    known, problems = engine.styles()
    out = [{"id": s["id"], "name": s["name"], "source": s["source"], "text": s["text"], "spacing": s["spacing"], "font": s["font"]}
           for s in known.values()]
    # the ones that come with WOOD first, the plain one at the top, then smallest and tightest first
    out.sort(key=lambda s: (s["source"] != "builtin", s["id"] != styles.DEFAULT, s["text"], s["spacing"], s["name"].casefold()))
    mine = styles.find(_view(request).get("style"), known)
    default = styles.find(engine.settings.get("style"), known)
    return {"styles": out, "mine": mine["id"] if mine else "", "default": default["id"] if default else "",
            "can_choose": _has_view(who), "problems": problems if who.admin else [],
            "fonts": {key: what for key, (what, _) in styles.FONTS.items()}}


class StyleChoice(BaseModel):
    style: str = ""


@app.put("/api/me/style")
def my_style(body: StyleChoice, request: Request):
    """The signed-in user's own style. An empty name goes back to the default."""
    who = request.state.who
    if not _has_view(who):
        raise HTTPException(400, "Only a signed-in user can choose a style of their own. The default for everyone is "
                                 "settings.style in config.yaml.")
    known, _ = engine.styles()
    chosen = styles.find(body.style, known)
    if body.style.strip() and not chosen:
        raise HTTPException(400, f"There is no style {body.style!r}.")
    view = _view(request)
    view["style"] = chosen["id"] if chosen else None
    configfiles.save_view(engine.data_dir, who.name, view)
    return {"ok": True, "style": chosen["id"] if chosen else ""}


def _family(theme: dict) -> tuple:
    """Sort key that keeps Light Red beside Dark Red, with the themes that come with WOOD first."""
    words = theme["name"].split()
    rest = " ".join(words[1:]) if len(words) > 1 and words[0].lower() in ("light", "dark") else theme["name"]
    return ({"builtin": 0, "custom": 1, "user": 2}[theme["source"]], rest.casefold() != "default", rest.casefold(), theme["mode"] != "light")


@app.get("/api/themes")
def list_themes(request: Request):
    who = request.state.who
    known, problems = engine.themes()
    owners = {} if auth.off else {u["name"].casefold(): u["name"] for u in auth.users() if u["role"] != "admin"}
    out, can_write = [], files.writable()
    for t in known.values():
        owner = owners.get(t["id"], "") if t["source"] == "custom" else ""
        out.append({"id": t["id"], "name": t["name"], "mode": t["mode"], "source": "user" if owner else t["source"],
                    "owner": owner, "untouched": bool(owner) and themes.same_colours(t, known),
                    "can_edit": can_write and _may_change(who, t), "colors": themes.colours(t, known)})
    out.sort(key=_family)
    mine = themes.find(_view(request).get("theme"), known)
    default = themes.find(engine.settings.get("theme"), known)
    return {"themes": out, "mine": mine["id"] if mine else "", "default": default["id"] if default else "",
            "can_choose": _has_view(who), "problems": problems if who.admin else [], "colours": themes.COLOURS}


def _may_change(who, theme: dict) -> bool:
    """An admin may change any theme that is a file in the config folder. Anyone else may change only
    the one that carries their own user name. The themes that come with WOOD are never changed."""
    if theme["source"] != "custom":
        return False
    return bool(who.admin or (_has_view(who) and who.name.casefold() == theme["id"]))


class ThemeEdit(BaseModel):
    mode: str
    colors: dict[str, str]
    drop_oldest: bool = False       # the list of earlier versions is full, and the oldest may go


def _versions_kept() -> int:
    """How many earlier versions of a theme are kept: settings.theme_versions, 10 unless set."""
    kept = engine.settings.get("theme_versions")
    return kept if isinstance(kept, int) and not isinstance(kept, bool) and 1 <= kept <= 20 else 10


def _theme_file(theme: dict) -> str:
    return f"{themes.FOLDER}/{os.path.basename(theme['path'])}"


@app.get("/api/themes/{ident}/versions")
def theme_versions(ident: str, request: Request):
    """The earlier saved versions of a theme, newest first, for whoever may change it. Each is the theme
    as it was until the moment in `saved`, when a save replaced it."""
    known, _ = engine.themes()
    theme = known.get(ident.lower())
    if not theme or theme["source"] != "custom":
        raise HTTPException(404, "There is no such theme that can be changed.")
    if not _may_change(request.state.who, theme):
        raise HTTPException(403, "You can see the earlier versions of your own theme only.")
    out = []
    for stamp, path in files.versions(_theme_file(theme)):
        try:
            if os.path.getsize(path) > themes.MAX_BYTES:
                continue
            with open(path, encoding="utf-8") as f:
                old = themes.parse(f.read(), theme["id"])
        except (OSError, ValueError):
            continue                                    # a version that cannot be used is not offered
        when = f"{stamp[:4]}-{stamp[4:6]}-{stamp[6:8]} {stamp[9:11]}:{stamp[11:13]}:{stamp[13:15]}"
        out.append({"saved": when, "mode": old["mode"], "colors": themes.colours(old, known)})
    return {"versions": out, "limit": _versions_kept()}


@app.put("/api/themes/{ident}")
def save_theme(ident: str, body: ThemeEdit, request: Request):
    """Save a theme's mode and colours from the editor on the Theme page. Its name stays as it is."""
    who = request.state.who
    known, _ = engine.themes()
    theme = known.get(ident.lower())
    if not theme:
        raise HTTPException(404, "There is no such theme.")
    if theme["source"] != "custom":
        raise HTTPException(400, f"{theme['name']} comes with What's Out of Date and cannot be changed. Download it and "
                                 "add it as a new theme file to change a copy.")
    if not _may_change(who, theme):
        raise HTTPException(403, "You can change only your own theme.")
    if not files.writable():
        raise HTTPException(400, "The config folder is read-only, so themes cannot be changed from here.")
    name, kept = _theme_file(theme), _versions_kept()
    try:
        text = themes.text(theme["name"], body.mode, body.colors,
                           [f"# {theme['name']}. Last changed with the editor under Theme in the menu."])
        wanted = themes.parse(text)
        if wanted["mode"] == theme["mode"] and wanted["colors"] == theme["colors"]:
            return {"ok": True, "changed": False}       # nothing new: do not spend a version on it
        problem = _problem(name, text)
        if problem:
            raise HTTPException(422, problem)
        # Saving keeps what is there now as an earlier version. When the list is full the oldest has to
        # go, and that is only done when the person has said so.
        if len(files.versions(name)) >= kept and not body.drop_oldest:
            raise HTTPException(409, f"{kept} earlier versions of this theme are kept, and the list is full. "
                                     "Saving will delete the oldest one.")
        files.write(name, text)
        files.keep_versions(name, kept)
    except ValueError as e:
        raise HTTPException(422, str(e))
    engine.load_config()
    return {"ok": True, "changed": True}


class ThemeChoice(BaseModel):
    theme: str = ""


@app.put("/api/me/theme")
def my_theme(body: ThemeChoice, request: Request):
    """The signed-in user's own theme. An empty name goes back to the default."""
    who = request.state.who
    if not _has_view(who):
        raise HTTPException(400, "Only a signed-in user can choose a theme of their own. The default for everyone is "
                                 "settings.theme in config.yaml.")
    known, _ = engine.themes()
    chosen = themes.find(body.theme, known)
    if body.theme.strip() and not chosen:
        raise HTTPException(400, f"There is no theme {body.theme!r}.")
    view = _view(request)
    view["theme"] = chosen["id"] if chosen else None
    configfiles.save_view(engine.data_dir, who.name, view)
    return {"ok": True, "theme": chosen["id"] if chosen else ""}


@app.get("/api/themes/{ident}/download")
def theme_download(ident: str):
    """A theme as its YAML file, to share or to rename and add as a theme of your own."""
    known, _ = engine.themes()
    theme = known.get(ident.casefold())
    if not theme:
        raise HTTPException(404, "No such theme.")
    with open(theme["path"], encoding="utf-8") as f:
        text = f.read()
    return Response(text, media_type="text/yaml; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="{theme["id"]}.yaml"', "Cache-Control": "no-store"})


def _user_theme_files():
    """Every user who is not an admin has a theme file of their own, config/themes/<name>.yaml, made
    here when it is missing. It starts as a copy of the default light theme. An admin needs none:
    they can add a theme under any name."""
    if auth.off or not files.writable():
        return
    known, _ = engine.themes()
    for user in auth.users():
        ident = user["name"].casefold()
        if user["role"] == "admin" or ident in known:
            continue
        name = f"{themes.FOLDER}/{ident}.yaml"
        if any(os.path.exists(os.path.join(files.folder, themes.FOLDER, ident + ext)) for ext in (".yaml", ".yml")):
            continue                                    # there, but it cannot be read: the hints say why
        try:
            files.write(name, themes.starter(user["name"], known))
        except (ValueError, OSError) as e:
            log.warning("themes: could not make %s: %s", name, short(e))


_user_theme_files()


@app.get("/api/generate-password")
def generate_password():
    """A fresh random password, for the forms that ask for one. It is made here so every place uses the
    same generator; nothing is stored, and the reply must not be cached."""
    return JSONResponse({"password": authmod.generate()}, headers={"Cache-Control": "no-store"})


class NewPassword(BaseModel):
    current: str
    new: str


@app.post("/api/me/password")
def change_my_password(body: NewPassword, request: Request):
    who = request.state.who
    if who.via not in ("session", "basic"):
        raise HTTPException(400, "Only a signed-in user can change a password.")
    if not auth.verify(who.name, body.current):
        auth.failed(_client(request))
        raise HTTPException(403, "The current password is wrong.")
    try:
        auth.set_password(who.name, body.new)
    except ValueError as e:
        raise _bad(e)
    response = JSONResponse({"ok": True})
    _set_session(request, response, who.name)     # the old session ended with the old password
    return response


# ------------------------------------------------------------------ users and API keys (admin)
class Details(BaseModel):
    """What is kept about a person besides how they sign in. Each is optional: left out, it is not changed."""
    first: Optional[str] = None
    last: Optional[str] = None
    email: Optional[str] = None
    digest: Optional[bool] = None       # send this person the digest at their own address
    alerts: Optional[bool] = None       # send this person alerts at their own address

    def given(self) -> dict:
        return {k: getattr(self, k) for k in ("first", "last", "email", "digest", "alerts") if getattr(self, k) is not None}


class NewUser(Details):
    name: str
    role: str = "viewer"
    password: Optional[str] = None      # left out: one is generated and returned once


class UserChange(Details):
    role: Optional[str] = None
    password: Optional[str] = None
    generate: bool = False              # true: replace the password with a generated one


@app.get("/api/users")
def list_users():
    return auth.users()


@app.post("/api/users")
def add_user(body: NewUser):
    try:
        password = auth.add_user(body.name.strip(), body.role, body.password or None)
    except ValueError as e:
        raise _bad(e)
    if body.given():
        try:
            auth.set_profile(body.name.strip(), **body.given())
        except ValueError as e:         # the account exists; only its details were refused
            raise _bad(ValueError(f"{body.name.strip()} was added, but: {e}"))
    _user_theme_files()
    return {"name": body.name.strip(), "role": body.role, "password": None if body.password else password}


@app.patch("/api/users/{name}")
def change_user(name: str, body: UserChange):
    out = {"ok": True}
    try:
        if body.given():
            auth.set_profile(name, **body.given())
        if body.role:
            auth.set_role(name, body.role)
        if body.password or body.generate:
            password = auth.set_password(name, body.password or None)
            if not body.password:
                out["password"] = password
    except ValueError as e:
        raise _bad(e)
    _user_theme_files()
    return out


@app.delete("/api/users/{name}")
def delete_user(name: str):
    try:
        auth.delete_user(name)
        configfiles.save_view(engine.data_dir, name, {})
    except ValueError as e:
        raise _bad(e)
    return {"ok": True}


class NewKey(BaseModel):
    name: str
    role: str = "viewer"


@app.get("/api/keys")
def list_keys():
    return auth.keys()


@app.post("/api/keys")
def add_key(body: NewKey):
    try:
        return auth.add_key(body.name, body.role)      # includes the token, this once
    except ValueError as e:
        raise _bad(e)


@app.delete("/api/keys/{key_id}")
def delete_key(key_id: str):
    try:
        auth.delete_key(key_id)
    except ValueError as e:
        raise _bad(e, 404)
    return {"ok": True}


# ------------------------------------------------------------------ configuration files and secrets (admin)
class FileText(BaseModel):
    name: str
    text: str


def _problem(name: str, text) -> str:
    """Load the whole configuration with this one file replaced; '' when it is valid."""
    folder, candidate = files.candidate(name, text)
    try:
        if name.startswith(themes.FOLDER + "/") and text is not None:
            wrong = themes.problem(text)
            if wrong:
                return wrong
        if name.startswith(styles.FOLDER + "/") and text is not None:
            wrong = styles.problem(text)
            if wrong:
                return wrong
        return engine.problem_with(candidate)
    finally:
        shutil.rmtree(folder, ignore_errors=True)


@app.get("/api/config")
def config_files():
    return {"files": files.names(), "main": files.main, "writable": files.writable(), "error": engine.config_error,
            "hints": engine.config_hints()}


@app.get("/api/config/file")
def config_file(name: str):
    try:
        return {"name": name, "text": files.read(name)}
    except ValueError as e:
        raise _bad(e)


@app.get("/api/config/ssh-key")
def ssh_public_key():
    """The public key to put on hosts that are read over SSH. The private key never leaves the server."""
    try:
        return {"key": sshkeys.describe(sshkeys.current_path(engine.ssh_cfg, sources.KEY_FILE))["public"]}
    except ValueError as e:
        raise HTTPException(404, str(e))


# The files a host needs to set itself up, handed out without a login so that `curl` on the host can
# fetch them. Each is public anyway: the scripts are the ones in the project's repository, and a public
# key is made to be given out. The names are a fixed list; nothing a caller sends picks a path.
INSTALL_FILES = ("wood-setup.sh", "install-linux-host.sh", "install-proxmox-node.sh", "uninstall.sh",
                 "wood-gate", "wood-probe", "wood-host-probe", "wood-probe.conf")
INSTALL_DIR = os.path.join(os.path.dirname(HERE), "host-scripts")


@app.get("/install/{name}")
def install_file(name: str):
    if name == "key.pub":
        try:
            key = sshkeys.describe(sshkeys.current_path(engine.ssh_cfg, sources.KEY_FILE))["public"]
        except ValueError:
            raise HTTPException(404, "This server has no SSH key yet. Create one under Settings > Configuration.")
        return Response(key + "\n", media_type="text/plain", headers={"Cache-Control": "no-store"})
    if name not in INSTALL_FILES:
        raise HTTPException(404, "No such file.")
    path = os.path.join(INSTALL_DIR, name)
    if not os.path.isfile(path):
        raise HTTPException(404, "This copy of What's Out of Date was built without the host scripts.")
    return FileResponse(path, media_type="text/plain", headers={"Cache-Control": "no-store"})


@app.get("/api/config/ssh")
def ssh_status():
    """The SSH key in use, a replaced key that is still kept, and which of them each host accepts."""
    return JSONResponse(engine.ssh_status(), headers={"Cache-Control": "no-store"})


class NewKeyPair(BaseModel):
    kind: str = "ed25519"
    replace: bool = False      # must be set to replace a key that exists; the old one is kept and still works


@app.post("/api/config/ssh/key")
def ssh_new_key(body: NewKeyPair):
    """Make the SSH key, or replace it. A replaced key is kept as the old key until every host has
    accepted the new one, so nothing stops working in between."""
    try:
        if body.replace:
            sshkeys.replace(engine.ssh_cfg, sources.KEY_FILE, body.kind)
        else:
            sshkeys.create(engine.ssh_cfg, sources.KEY_FILE, body.kind)
    except ValueError as e:
        raise _bad(e, 409)
    return engine.ssh_status()


@app.delete("/api/config/ssh/old-key")
def ssh_remove_old():
    """Delete the replaced key now. Any host that has not been given the new key stops being readable."""
    if not sshkeys.remove_old(engine.ssh_cfg, sources.KEY_FILE):
        raise HTTPException(404, "There is no old key.")
    return engine.ssh_status()


@app.post("/api/config/ssh/retry")
def ssh_retry(bg: BackgroundTasks):
    """Offer the new key to every host again at the next check, and start one."""
    seen = engine.ssh_seen()
    for entry in seen.values():
        entry["offered"] = 0
    engine.db.meta_set("ssh_seen", json.dumps(seen))
    if engine.progress["running"]:
        return {"started": False}
    bg.add_task(engine.check)
    return {"started": True}


class GroupOrder(BaseModel):
    group: str
    items: list[str] = []


class Order(BaseModel):
    groups: list[GroupOrder]


class MyView(BaseModel):
    groups: list[GroupOrder] | None = None     # None: use the default order
    hidden: list[str] | None = None            # None: leave the hidden groups as they are


def _named_order(body: Order) -> list:
    """The order a page sent, as (group, [item names]). Items arrive by id and are stored by name, or by id
    when two items share a name."""
    known = {it["id"]: it for it in engine.items if not it.get("parent")}
    names = [str(it["name"]) for it in known.values()]
    groups = []
    for g in body.groups:
        listed = []
        for item_id in g.items:
            it = known.get(item_id)
            if it is None or str(it.get("group", "Other")) != g.group:
                raise HTTPException(409, "The items have changed since this page was loaded. Reload it and try again.")
            listed.append(str(it["name"]) if names.count(str(it["name"])) == 1 else it["id"])
        groups.append((g.group, listed))
    return groups


@app.put("/api/me/order")
def my_order(body: MyView, request: Request):
    """Save the signed-in user's own view: the order of the dashboard and the groups they leave out of
    it. The default in config.yaml is not touched."""
    who = request.state.who
    if not _has_view(who):
        raise HTTPException(400, "Only a signed-in user has a view of their own.")
    view = _view(request)
    view["groups"] = [{g: listed} for g, listed in _named_order(Order(groups=body.groups))] if body.groups is not None else None
    if body.hidden is not None:
        real = {str(it.get("group", "Other")) for it in engine.items}
        view["hidden"] = sorted({g for g in body.hidden if g in real})
    configfiles.save_view(engine.data_dir, who.name, view)
    return {"ok": True}


@app.delete("/api/me/order")
def my_order_reset(request: Request):
    """Go back to the default order."""
    who = request.state.who
    if not _has_view(who):
        raise HTTPException(400, "Only a signed-in user has a view of their own.")
    view = _view(request)
    view.pop("groups", None)
    configfiles.save_view(engine.data_dir, who.name, view)
    return {"ok": True}


@app.put("/api/config/order")
def config_order(body: Order):
    """Save the dashboard's order of groups and items as settings.groups in config.yaml. Items are
    given by id and written by name; nothing else in the file is touched."""
    groups = _named_order(body)
    try:
        old = files.read(files.main)
        text = configfiles.set_group_order(old, groups)
        before, after = yaml.safe_load(old) or {}, yaml.safe_load(text) or {}
        before_settings, after_settings = dict(before.get("settings") or {}), dict(after.get("settings") or {})
        before_settings.pop("groups", None)
        wanted = after_settings.pop("groups", None)
        rest = lambda doc: {k: v for k, v in doc.items() if k != "settings"}   # noqa: E731
        if before_settings != after_settings or rest(before) != rest(after) \
                or validate.group_order(wanted) != ([g for g, _ in groups], dict(groups)):
            raise ValueError("the order could not be written without changing something else in config.yaml: edit `settings.groups` by hand")
    except yaml.YAMLError as e:
        raise HTTPException(400, f"config.yaml could not be read: {e}")
    except ValueError as e:
        raise _bad(e)
    problem = _problem(files.main, text)
    if problem:
        raise HTTPException(422, problem)
    try:
        files.write(files.main, text)
    except ValueError as e:
        raise _bad(e)
    engine.load_config()
    return {"ok": True, "error": engine.config_error}


def _default_text(setting: str, name: str) -> str:
    """config.yaml's text with settings.<setting> set to this name, after checking that nothing else in
    the file changed. `setting` is a word from the code: theme or style."""
    try:
        old = files.read(files.main)
        text = configfiles.set_setting(old, setting, name)
        before, after = yaml.safe_load(old) or {}, yaml.safe_load(text) or {}
        before_settings, after_settings = dict(before.get("settings") or {}), dict(after.get("settings") or {})
        before_settings.pop(setting, None)
        wanted = after_settings.pop(setting, None)
        rest = lambda doc: {k: v for k, v in doc.items() if k != "settings"}   # noqa: E731
        if before_settings != after_settings or rest(before) != rest(after) or (wanted or "") != name:
            raise ValueError(f"the {setting} could not be written without changing something else in config.yaml: set `settings.{setting}` by hand")
    except yaml.YAMLError as e:
        raise HTTPException(400, f"config.yaml could not be read: {e}")
    except ValueError as e:
        raise _bad(e)
    return text


@app.put("/api/config/style")
def config_style(body: StyleChoice):
    """Set the default style for everyone, the login page included, as settings.style in config.yaml.
    An empty name takes the setting out. Admins only."""
    known, _ = engine.styles()
    chosen = styles.find(body.style, known)
    if body.style.strip() and not chosen:
        raise HTTPException(400, "There is no such style.")
    text = _default_text("style", chosen["name"] if chosen else "")
    problem = _problem(files.main, text)
    if problem:
        raise HTTPException(422, problem)
    try:
        files.write(files.main, text)
    except ValueError as e:
        raise _bad(e)
    engine.load_config()
    return {"ok": True, "style": chosen["id"] if chosen else "", "error": engine.config_error}


@app.put("/api/config/theme")
def config_theme(body: ThemeChoice):
    """Set the default theme for everyone, the login page included, as settings.theme in config.yaml.
    An empty name takes the setting out, and the pages follow each device again. Admins only."""
    known, _ = engine.themes()
    chosen = themes.find(body.theme, known)
    if body.theme.strip() and not chosen:
        raise HTTPException(400, "There is no such theme.")
    name = chosen["name"] if chosen else ""
    text = _default_text("theme", name)
    problem = _problem(files.main, text)
    if problem:
        raise HTTPException(422, problem)
    try:
        files.write(files.main, text)
    except ValueError as e:
        raise _bad(e)
    engine.load_config()
    return {"ok": True, "default": chosen["id"] if chosen else ""}


@app.post("/api/config/validate")
def config_validate(body: FileText):
    try:
        problem = _problem(body.name, body.text)
    except ValueError as e:
        raise _bad(e)
    return {"ok": not problem, "error": problem}


@app.put("/api/config/file")
def config_save(body: FileText):
    try:
        problem = _problem(body.name, body.text)
        if problem:
            raise HTTPException(422, problem)
        files.write(body.name, body.text)
        if body.name.startswith(themes.FOLDER + "/"):
            files.keep_versions(body.name, _versions_kept())
    except ValueError as e:
        raise _bad(e)
    engine.load_config()
    return {"ok": True, "error": engine.config_error}


@app.delete("/api/config/file")
def config_delete(name: str):
    try:
        problem = _problem(name, None)
        if problem:
            raise HTTPException(422, "Something still uses this file: " + problem)
        files.write(name, None)
        if name.startswith(themes.FOLDER + "/"):
            files.keep_versions(name, 0)                # a theme that is deleted takes its earlier versions with it
    except ValueError as e:
        raise _bad(e)
    engine.load_config()
    return {"ok": True}


# ---- e-mail: how it is sent, and the Microsoft sign-in. Under /api/config, so only an admin reads it.
def _mail_cfg() -> dict:
    cfg = (engine.settings.get("notify") or {}).get("email")
    return cfg if isinstance(cfg, dict) else {}


@app.get("/api/config/mail")
def mail_status():
    """How e-mail is set up, and whether a Microsoft account is signed in. Never a password or a token."""
    cfg = _mail_cfg()
    via = notify.mail_via(cfg)
    own = sorted(p["name"] for p in engine.people() if p.get("email") and (p["mail"]["digest"] or p["mail"]["alerts"]))
    out = {"via": via, "set_up": bool(cfg), "has_to": bool(cfg.get("to")), "ready": bool(engine.mail_sender()), "people": own,
           "host": str(cfg.get("host") or "") if via == "smtp" else ""}
    if via == "microsoft":
        out["microsoft"] = engine.mail_account.status(cfg)
        out["microsoft"]["has_client_id"] = bool(cfg.get("client_id"))
    return JSONResponse(out, headers={"Cache-Control": "no-store"})


def _microsoft_cfg() -> dict:
    cfg = _mail_cfg()
    if notify.mail_via(cfg) != "microsoft":
        raise HTTPException(409, "The configuration does not say `via: microsoft` under notify.email.")
    return cfg


@app.post("/api/config/mail/microsoft/sign-in")
def mail_sign_in():
    """Start a sign-in: Microsoft gives a short code to type in at its own page."""
    try:
        return engine.mail_account.start(_microsoft_cfg())
    except ValueError as e:
        raise _bad(e, 502 if "Microsoft" in str(e) else 400)


@app.post("/api/config/mail/microsoft/sign-in/check")
def mail_sign_in_check():
    """Has the code been entered yet? The page asks every few seconds while it waits."""
    _microsoft_cfg()
    return engine.mail_account.poll()


@app.delete("/api/config/mail/microsoft")
def mail_sign_out():
    """Forget the Microsoft sign-in. Mail stops until someone signs in again."""
    if not engine.mail_account.forget():
        raise HTTPException(404, "No Microsoft account is signed in.")
    return {"ok": True}


class SecretValue(BaseModel):
    value: str


@app.get("/api/secrets")
def list_secrets():
    """Names only - a value is never sent back. Lists every ${NAME} the configuration refers to."""
    stored = configfiles.load_secrets(engine.data_dir)
    used = []
    for name in files.names():
        used += [n for n in env_names(files.read(name)) if n not in used]
    out = []
    for name in used + [n for n in stored if n not in used]:
        source = "environment" if os.environ.get(name) else "stored" if name in stored else "missing"
        out.append({"name": name, "source": source, "stored": name in stored, "used": name in used})
    return out


@app.put("/api/secrets/{name}")
def set_secret(name: str, body: SecretValue):
    try:
        configfiles.save_secret(engine.data_dir, name, body.value)
    except ValueError as e:
        raise _bad(e)
    engine.load_config()
    return {"ok": True}


@app.delete("/api/secrets/{name}")
def delete_secret(name: str):
    try:
        configfiles.save_secret(engine.data_dir, name, None)
    except ValueError as e:
        raise _bad(e)
    engine.load_config()
    return {"ok": True}


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.get("/api/items")
def items(request: Request, all: bool = False):
    """The items in this user's order, without the groups they chose to hide unless `all` is set. The
    numbers in `summary` are for the rows returned, and `view` says what was left out."""
    view = _view(request)
    rows = engine.list_items(view)
    hidden = engine.hidden_groups(view)
    left_out = [r for r in rows if r["grp"] in hidden]
    shown = rows if all else [r for r in rows if r["grp"] not in hidden]
    return {"summary": engine.summary(shown), "items": shown,
            "view": {"all": all, "total": sum(not r["parent"] for r in rows),
                     "hidden_groups": sorted({r["grp"] for r in left_out}),
                     "hidden_items": sum(not r["parent"] for r in left_out),
                     "hidden_with_cves": sum(not r["parent"] and (r["cve"]["total"] > 0 or any(
                         k["cve"]["total"] > 0 for k in left_out if k["parent"] == r["id"])) for r in left_out)}}


@app.get("/api/items/{item_id}")
def item(item_id: str):
    d = engine.detail(item_id)
    if not d:
        raise HTTPException(404)
    return d


@app.get("/api/summary")
def summary():
    return engine.summary()


@app.post("/api/check")
def check_all(bg: BackgroundTasks, cves: bool = False):
    if engine.progress["running"]:
        return {"started": False}
    bg.add_task(engine.check, None, cves)
    return {"started": True}


@app.post("/api/items/{item_id}/check")
def check_one(item_id: str, bg: BackgroundTasks):
    if not engine.item_cfg(item_id):
        raise HTTPException(404)
    if engine.progress["running"]:
        return {"started": False}
    bg.add_task(engine.check, item_id, True)
    return {"started": True}


class Ignore(BaseModel):
    cve_id: str
    reason: str


def _save_ignores(data: dict):
    text = configfiles.dump_ignores(data)
    problem = _problem(configfiles.IGNORES_FILE, text)
    if problem:
        raise HTTPException(422, problem)
    try:
        files.write(configfiles.IGNORES_FILE, text)
    except ValueError as e:
        raise _bad(e)
    engine.load_config()


@app.post("/api/items/{item_id}/ignores")
def add_ignore(item_id: str, body: Ignore):
    """Dismiss a CVE for one item, with a reason. It is stored in ignores.yaml, next to config.yaml."""
    if not engine.item_cfg(item_id):
        raise HTTPException(404)
    cve, reason = body.cve_id.strip().upper(), " ".join(body.reason.split())
    if not configfiles.ADVISORY_ID.match(cve) or len(cve) > 60:
        raise HTTPException(400, "That does not look like a CVE or advisory id.")
    if not reason or len(reason) > 300:
        raise HTTPException(400, "Give a reason of up to 300 characters, so the ignore can be judged later.")
    if cve in engine.ignored(item_id):
        raise HTTPException(409, f"{cve} is already ignored for this item.")
    try:
        data = configfiles.load_ignores(files.folder)
    except ValueError as e:
        raise _bad(e)
    data.setdefault(item_id, []).append({"id": cve, "reason": reason})
    _save_ignores(data)
    return {"ok": True}


@app.delete("/api/items/{item_id}/component")
def remove_component(item_id: str):
    """Take a component that is not installed off its parent's `components` list, in the file it is
    written in. Only for one the last check found to be not installed: a component that is there is
    taken off by hand, so that one click can never stop something real from being tracked."""
    cfg = engine.item_cfg(item_id)
    if not cfg or not cfg.get("parent") or not cfg.get("component"):
        raise HTTPException(404, "This is not a component.")
    row = engine.db.one("SELECT current, detect_error FROM items WHERE id=?", (item_id,))
    if not row or row["current"] or not str(row["detect_error"] or "").startswith("Not installed"):
        raise HTTPException(409, "Only a component that the last check found to be not installed can be removed here. "
                                 "Take any other out of the item's `components` in the configuration by hand.")
    parent, component = cfg["parent"], cfg["component"]
    try:
        for name in files.names():
            if name == configfiles.IGNORES_FILE or not (name == files.main or name.startswith("items/")):
                continue
            try:
                text = configfiles.cut_component(files.read(name), parent, component)
            except (LookupError, yaml.YAMLError):
                continue
            problem = _problem(name, text)
            if problem:
                raise HTTPException(422, problem)
            files.write(name, text)
            engine.load_config()
            return {"ok": True, "file": name, "parent": parent, "error": engine.config_error}
    except ValueError as e:
        raise _bad(e, 409)
    raise HTTPException(409, f"`{component}` is not in this item's own `components` list, so it comes from its preset "
                             "and cannot be removed here: give the item a `components` list of its own by hand.")


@app.delete("/api/items/{item_id}/ignores/{cve_id}")
def remove_ignore(item_id: str, cve_id: str):
    """Stop ignoring a CVE for one item. An ignore made with the button comes out of ignores.yaml; one
    written by hand is taken out of the file it is in, if that can be done without touching anything else."""
    if not engine.item_cfg(item_id):
        raise HTTPException(404)
    cve = cve_id.strip().upper()
    source = engine.ignore_source(item_id).get(cve)
    if not source:
        raise HTTPException(404, f"{cve} is not ignored for this item.")
    if source == "shipped":
        raise HTTPException(409, "This ignore comes with the app and cannot be removed here.")
    try:
        data = configfiles.load_ignores(files.folder)
        if any(e["id"] == cve for e in data.get(item_id, [])):
            data[item_id] = [e for e in data[item_id] if e["id"] != cve]
            _save_ignores(data)
            return {"ok": True, "file": configfiles.IGNORES_FILE}
        for name in files.names():
            if name == configfiles.IGNORES_FILE or name.startswith("presets/"):
                continue
            try:
                text = configfiles.cut_written_ignore(files.read(name), item_id, cve)
            except LookupError:
                continue
            except yaml.YAMLError:
                continue
            problem = _problem(name, text)
            if problem:
                raise HTTPException(422, problem)
            files.write(name, text)
            engine.load_config()
            return {"ok": True, "file": name}
    except ValueError as e:
        raise _bad(e, 409)
    raise HTTPException(409, "This ignore comes from a preset, so it cannot be removed here: edit the preset's "
                             "`ignore_cves` by hand.")


class Manual(BaseModel):
    version: str


@app.post("/api/items/{item_id}/manual")
def set_manual(item_id: str, body: Manual, bg: BackgroundTasks):
    if not engine.item_cfg(item_id):
        raise HTTPException(404)
    engine.db.update_item(item_id, manual=body.version.strip()[:60])
    bg.add_task(engine.check, item_id, True)
    return {"ok": True}


@app.get("/api/events")
def events(limit: int = 100):
    return engine.db.q("SELECT * FROM events ORDER BY id DESC LIMIT ?", (min(limit, 500),))


@app.get("/api/cpe-search")
def cpe_search(q: str):
    try:
        return vuln.nvd_cpe_search(q, engine.settings.get("nvd_api_key", ""))
    except Exception as e:
        raise HTTPException(502, short(e))


def _my_address(request: Request) -> str:
    who = request.state.who
    mine = auth.user(who.name) if who and who.name and not auth.off else None
    return (mine or {}).get("email", "")


@app.post("/api/test/{channel}")
def test_channel(channel: str, request: Request):
    n = {"home_assistant": engine.channel("home_assistant"), "email": engine.mail_sender()}
    if channel in n and not n[channel]:
        raise HTTPException(400, f"notify.{channel} is not fully configured")
    try:
        if channel == "home_assistant":
            for target in engine.ha_targets():
                notify.ha_notify(target, "What's Out of Date", f"Test notification - {target['service']} works.",
                                 engine.settings.get("base_url", ""))
        elif channel == "email":
            # to the shared address, or to the person pressing the button when there is none
            to = n["email"].get("to") or _my_address(request)
            if not to:
                raise HTTPException(400, "There is no address to send to: set notify.email.to, or give your own user an e-mail address.")
            notify.send_email({**n["email"], "to": to}, "What's Out of Date test", "Test message - this channel works.",
                              account=engine.mail_account)
        elif channel in ("ntfy", "webhook"):
            targets = engine.targets(channel)
            if not targets:
                raise HTTPException(400, f"notify.{channel} is not configured")
            for target in targets:
                getattr(notify, channel)(target, "What's Out of Date", "Test notification - this channel works.",
                                         engine.settings.get("base_url", ""))
        elif channel == "digest":
            engine.send_digest()
        elif channel == "digest-email":        # the button on the E-mail settings page: this channel only
            if not engine.mail_sender():
                raise HTTPException(400, "notify.email is not fully configured")
            # to the shared address, and to the person pressing the button if they are sent their own
            # digest: nobody else is mailed because an admin wanted to see one
            who = request.state.who
            engine.send_digest("email", keep=True, only={who.name.casefold()} if who and who.name else set())
        else:
            raise HTTPException(404)
    except HTTPException:
        raise
    except KeyError as e:
        raise HTTPException(400, f"notify.{e.args[0]} is not configured")
    except Exception as e:
        raise HTTPException(502, short(e))
    return {"ok": True}


@app.get("/api/containers")
def wud_compatible():
    """Same shape as What's Up Docker's API, so Homer's built-in WUD card shows
    '<tracked> running, <n> update(s)' for What's Out of Date."""
    return JSONResponse([{"id": i["id"], "name": i["name"], "updateAvailable": i["status"] == "outdated"}
                         for i in engine.list_items() if not i["parent"]], headers={"Cache-Control": "no-store"})


@app.get("/api/v1/checks/")
def healthchecks_compatible():
    """Same shape as the Healthchecks API, so Homer's Healthchecks card shows three counters:
    up = everything tracked, grace = updates available, down = items with known CVEs, plus any
    component (PHP, nginx ...) whose CVEs are critical or known to be exploited."""
    everything = engine.list_items()
    items = [i for i in everything if not i["parent"]]
    checks = [{"name": i["name"], "status": "up"} for i in items]
    checks += [{"name": i["name"] + " (update)", "status": "grace"} for i in items if i["status"] == "outdated"]
    checks += [{"name": i["name"] + " (CVE)", "status": "down"} for i in items if i["cve"]["total"]]
    checks += [{"name": i["name"] + " (CVE)", "status": "down"} for i in everything
               if i["parent"] and (i["cve"]["kev"] or i["cve"]["critical"])]
    return JSONResponse({"checks": checks}, headers={"Cache-Control": "no-store"})


@app.get("/badge.svg")
def badge():
    s = engine.summary()
    if s["kev"]:
        text, colour = f"{s['kev']} exploited", "#c0392b"
    elif s["cves"]:
        text, colour = f"{s['cves']} CVEs", "#c2701c"
    elif s["outdated"]:
        text, colour = f"{s['outdated']} updates", "#2f6fbd"
    else:
        text, colour = "up to date", "#2e8b57"
    w = 14 + 7 * len(text)
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="22" role="img" aria-label="{text}">'
           f'<rect width="{w}" height="22" rx="4" fill="{colour}"/><text x="{w / 2}" y="15" fill="#fff" '
           f'font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">{text}</text></svg>')
    return Response(svg, media_type="image/svg+xml", headers={"Cache-Control": "no-store"})
