"""The web app end to end: signing in, roles, API keys, the config editor and secrets."""
import base64
import importlib
import logging
import os
import re

import pytest

from app import auth

H = {"X-Wood": "1"}     # what its own pages send with every request
STATUS = ["/api/summary", "/api/containers", "/api/v1/checks/"]
CONFIG = "settings:\n  check_interval_hours: 6\nitems:\n  - {name: Thing, preset: manual}\n"


def basic(user, pw):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}


@pytest.fixture
def web(tmp_path, monkeypatch, caplog):
    """Start the real app on a temp folder. Returns start(**env) -> (main module, new client factory, admin password)."""
    from fastapi.testclient import TestClient

    def start(**env):
        cfg = tmp_path / "config"
        cfg.mkdir(exist_ok=True)
        if not (cfg / "config.yaml").exists():
            (cfg / "config.yaml").write_text(CONFIG)
        monkeypatch.setenv("WOOD_CONFIG", str(cfg / "config.yaml"))
        monkeypatch.setenv("WOOD_DATA", str(tmp_path / "data"))
        monkeypatch.setenv("WOOD_SCHEDULER", "0")
        for key in ("WOOD_AUTH", "WOOD_PUBLIC_STATUS", "WOOD_TRUSTED_PROXIES", "MY_TOKEN"):
            monkeypatch.delenv(key, raising=False)
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="wood.auth"):
            import app.main as main
            main = importlib.reload(main)
        found = re.search(r"password: (\S+)", caplog.text)
        return main, (lambda: TestClient(main.app, follow_redirects=False)), found.group(1) if found else None
    return start


def signed_in(new_client, user, pw):
    client = new_client()
    r = client.post("/api/login", json={"user": user, "password": pw})
    assert r.status_code == 200, r.text
    return client


# ---------------------------------------------------------------- signing in

def test_nothing_but_the_login_page_is_reachable_signed_out(web):
    _, new, _ = web()
    c = new()
    for url in ("/healthz", "/badge.svg", "/login"):
        assert c.get(url).status_code == 200, url
    for url in ("/", "/settings"):
        r = c.get(url)
        assert r.status_code == 303 and r.headers["location"] == "login", url
    for url in ["/api/items", "/api/events", "/api/me", "/api/users", "/api/keys", "/api/config", "/api/secrets", "/openapi.json"] + STATUS:
        r = c.get(url)
        assert r.status_code == 401 and "www-authenticate" not in r.headers, url
    assert c.post("/api/check", headers=H).status_code == 401
    assert c.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": "items: []"}).status_code == 401


def test_login_page_sets_a_session_cookie_and_logout_clears_it(web):
    _, new, pw = web()
    c = new()
    assert c.post("/api/login", json={"user": "admin", "password": "wrong-password"}).status_code == 401
    r = c.post("/api/login", json={"user": "ADMIN", "password": pw})
    cookie = r.headers["set-cookie"].lower()
    assert r.status_code == 200 and "httponly" in cookie and "samesite=strict" in cookie and pw not in cookie
    assert c.get("/").status_code == 200 and c.get("/settings").status_code == 200
    assert c.get("/api/me").json() == {"name": "admin", "role": "admin", "via": "session", "login": True,
                                       "can_change_password": True, "public_status": False,
                                       "own_view": True, "own_order": False, "hidden": []}
    assert c.post("/api/logout", headers=H).status_code == 200
    assert c.get("/api/items").status_code == 401


def test_the_cookie_is_marked_secure_behind_an_https_proxy(web):
    _, new, pw = web()
    r = new().post("/api/login", json={"user": "admin", "password": pw}, headers={"X-Forwarded-Proto": "https"})
    assert "secure" in r.headers["set-cookie"].lower()


def test_a_browser_session_only_acts_on_requests_from_its_own_pages(web):
    """Another site can make a signed-in browser send a request, but not add this header."""
    _, new, pw = web()
    c = signed_in(new, "admin", pw)
    assert c.post("/api/check").status_code == 403
    assert c.post("/api/users", json={"name": "evil", "role": "admin"}).status_code == 403
    assert c.post("/api/check", headers=H).status_code == 200
    # scripts using a password or a key are not a browser session and need no header
    assert new().post("/api/check", headers=basic("admin", pw)).status_code == 200


def test_lockout_applies_to_the_login_page(web):
    _, new, pw = web()
    c = new()
    for _ in range(auth.MAX_FAILURES):
        assert c.post("/api/login", json={"user": "admin", "password": "nope-nope-nope"}).status_code == 401
    assert c.post("/api/login", json={"user": "admin", "password": pw}).status_code == 429
    assert c.get("/healthz").status_code == 200


def test_changing_your_own_password(web):
    _, new, pw = web()
    c, other = signed_in(new, "admin", pw), signed_in(new, "admin", pw)
    assert c.post("/api/me/password", headers=H, json={"current": "wrong", "new": "A-brand-new-one-1"}).status_code == 403
    assert c.post("/api/me/password", headers=H, json={"current": pw, "new": "short"}).status_code == 400
    assert c.post("/api/me/password", headers=H, json={"current": pw, "new": "A-brand-new-one-1"}).status_code == 200
    assert c.get("/api/items").status_code == 200           # this browser stays signed in
    assert other.get("/api/items").status_code == 401       # the others are signed out
    assert new().post("/api/login", json={"user": "admin", "password": pw}).status_code == 401
    assert new().post("/api/login", json={"user": "admin", "password": "A-brand-new-one-1"}).status_code == 200


# ---------------------------------------------------------------- roles

def test_a_viewer_can_look_and_start_checks_and_nothing_else(web):
    main, new, pw = web()
    admin = signed_in(new, "admin", pw)
    r = admin.post("/api/users", headers=H, json={"name": "Sam", "role": "viewer"})
    viewer_pw = r.json()["password"]
    assert r.status_code == 200 and viewer_pw
    v = signed_in(new, "sam", viewer_pw)
    assert v.get("/api/me").json()["role"] == "viewer"
    for url in ["/", "/settings", "/api/items", "/api/events"] + STATUS:
        assert v.get(url).status_code == 200, url
    assert v.post("/api/check", headers=H).status_code == 200
    for url in ("/api/users", "/api/keys", "/api/config", "/api/secrets", "/api/config/file?name=config.yaml"):
        assert v.get(url).status_code == 403, url
    denied = [("post", "/api/users", {"name": "x", "role": "admin"}), ("patch", "/api/users/sam", {"role": "admin"}),
              ("delete", "/api/users/admin", None), ("post", "/api/keys", {"name": "k", "role": "admin"}),
              ("put", "/api/config/file", {"name": "config.yaml", "text": "items: []"}),
              ("put", "/api/secrets/MY_TOKEN", {"value": "x"}), ("post", "/api/items/thing/manual", {"version": "1"}),
              ("post", "/api/test/ntfy", None)]
    for method, url, body in denied:
        r = v.request(method.upper(), url, headers=H, json=body)
        assert r.status_code == 403, (method, url, r.status_code)
    assert v.post("/api/me/password", headers=H, json={"current": viewer_pw, "new": "Viewer-new-pass-1"}).status_code == 200
    assert [u["role"] for u in main.auth.users()] == ["admin", "viewer"]


def test_managing_users(web):
    main, new, pw = web()
    c = signed_in(new, "admin", pw)
    assert c.post("/api/users", headers=H, json={"name": "kim", "role": "admin", "password": "Chosen-password-1"}).json()["password"] is None
    assert c.post("/api/users", headers=H, json={"name": "KIM", "role": "viewer"}).status_code == 400
    assert c.get("/api/users").json() == [{"name": "admin", "role": "admin", "fixed": False, "first": "", "last": "", "email": "", "mail": {"digest": False, "alerts": False}}, {"name": "kim", "role": "admin", "fixed": False, "first": "", "last": "", "email": "", "mail": {"digest": False, "alerts": False}}]
    assert c.patch("/api/users/Kim", headers=H, json={"role": "viewer"}).status_code == 200
    assert c.patch("/api/users/admin", headers=H, json={"role": "viewer"}).status_code == 400      # the only admin
    assert c.delete("/api/users/admin", headers=H).status_code == 400
    new_pw = c.patch("/api/users/kim", headers=H, json={"generate": True}).json()["password"]
    assert new().post("/api/login", json={"user": "kim", "password": new_pw}).status_code == 200
    assert c.delete("/api/users/kim", headers=H).status_code == 200
    assert c.delete("/api/users/kim", headers=H).status_code == 400
    assert "hash" not in c.get("/api/users").text


def test_api_keys(web):
    _, new, pw = web()
    c = signed_in(new, "admin", pw)
    viewer = c.post("/api/keys", headers=H, json={"name": "HA sensor"}).json()
    admin = c.post("/api/keys", headers=H, json={"name": "agent", "role": "admin"}).json()
    assert viewer["role"] == "viewer" and viewer["token"].startswith("wood_")
    listing = c.get("/api/keys")
    assert viewer["token"] not in listing.text and [k["name"] for k in listing.json()] == ["HA sensor", "agent"]
    k = new()
    bearer = {"Authorization": "Bearer " + viewer["token"]}
    assert k.get("/api/summary", headers=bearer).status_code == 200
    assert k.get("/api/items", headers={"X-API-Key": viewer["token"]}).status_code == 200
    assert k.post("/api/check", headers=bearer).status_code == 200         # no page header needed
    assert k.get("/api/users", headers=bearer).status_code == 403
    assert k.put("/api/secrets/MY_TOKEN", headers=bearer, json={"value": "x"}).status_code == 403
    assert k.get("/api/users", headers={"Authorization": "Bearer " + admin["token"]}).status_code == 200
    assert k.get("/api/me", headers=bearer).json()["can_change_password"] is False
    assert c.delete("/api/keys/" + viewer["id"], headers=H).status_code == 200
    assert k.get("/api/summary", headers=bearer).status_code == 401
    assert c.delete("/api/keys/nope", headers=H).status_code == 404


def test_status_endpoints_open_only_when_asked(web):
    _, new, _ = web(WOOD_PUBLIC_STATUS="true")
    c = new()
    for url in STATUS:
        assert c.get(url).status_code == 200, url
    assert c.get("/api/items").status_code == 401 and c.get("/").status_code == 303


def test_login_off_makes_everything_available(web):
    main, new, pw = web(WOOD_AUTH="off")
    c = new()
    assert pw is None and c.get("/").status_code == 200 and c.get("/api/users").json() == []
    assert c.get("/api/me").json()["login"] is False
    assert c.put("/api/secrets/MY_TOKEN", json={"value": "x"}).status_code == 200


def test_wood_auth_account_can_sign_in_on_the_page_but_not_change_its_password_there(web):
    _, new, pw = web(WOOD_AUTH="boss:Fixed-password-1")
    assert pw is None
    c = signed_in(new, "Boss", "Fixed-password-1")
    assert c.get("/api/me").json()["can_change_password"] is False
    assert c.get("/api/users").json() == [{"name": "boss", "role": "admin", "fixed": True, "first": "", "last": "", "email": "", "mail": {"digest": False, "alerts": False}}]
    assert c.post("/api/me/password", headers=H, json={"current": "Fixed-password-1", "new": "Another-password-1"}).status_code == 400


# ---------------------------------------------------------------- configuration files

def test_reading_checking_and_saving_the_config(web, tmp_path):
    main, new, pw = web()
    c = signed_in(new, "admin", pw)
    assert c.get("/api/config").json() == {"files": ["config.yaml"], "main": "config.yaml", "writable": True, "error": "", "hints": []}
    assert c.get("/api/config/file?name=config.yaml").json()["text"] == CONFIG
    bad = "items:\n  - {name: P, preset: plexx, url: 'http://x'}\n"
    r = c.post("/api/config/validate", headers=H, json={"name": "config.yaml", "text": bad})
    assert r.json()["ok"] is False and "did you mean 'plex'" in r.json()["error"]
    r = c.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": bad})
    assert r.status_code == 422 and "did you mean 'plex'" in r.json()["detail"]
    assert (tmp_path / "config" / "config.yaml").read_text() == CONFIG          # nothing was written
    good = "# my comment survives\nitems:\n  - {name: Thing, preset: manual}\n  - {name: Other, preset: manual}\n"
    assert c.post("/api/config/validate", headers=H, json={"name": "config.yaml", "text": good}).json() == {"ok": True, "error": ""}
    assert c.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": good}).status_code == 200
    assert (tmp_path / "config" / "config.yaml").read_text() == good
    assert [i["name"] for i in main.engine.items] == ["Thing", "Other"]         # in use without a restart
    backups = os.listdir(tmp_path / "data" / "config-backups")
    assert len(backups) == 1 and (tmp_path / "data" / "config-backups" / backups[0]).read_text() == CONFIG


def test_preset_files_can_be_created_used_and_deleted(web, tmp_path):
    main, new, pw = web()
    c = signed_in(new, "admin", pw)
    preset = "myapp:\n  detect: {type: http, url: '{url}/v', json: version}\n"
    assert c.put("/api/config/file", headers=H, json={"name": "presets/mine.yaml", "text": preset}).status_code == 200
    assert c.get("/api/config").json()["files"] == ["config.yaml", "presets/mine.yaml"]
    uses = "items:\n  - {name: App, preset: myapp, url: 'http://x'}\n"
    assert c.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": uses}).status_code == 200
    assert main.engine.items[0]["detect"]["url"] == "http://x/v"
    # a broken preset file, or deleting one still in use, is refused and nothing changes
    assert c.put("/api/config/file", headers=H, json={"name": "presets/mine.yaml", "text": "myapp: [1,\n"}).status_code == 422
    r = c.delete("/api/config/file?name=presets/mine.yaml", headers=H)
    assert r.status_code == 422 and "unknown preset 'myapp'" in r.json()["detail"]
    assert (tmp_path / "config" / "presets" / "mine.yaml").read_text() == preset
    assert c.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": CONFIG}).status_code == 200
    assert c.delete("/api/config/file?name=presets/mine.yaml", headers=H).status_code == 200
    assert c.get("/api/config").json()["files"] == ["config.yaml"]


def test_item_files_can_be_created_used_and_deleted(web, tmp_path):
    main, new, pw = web()
    c = signed_in(new, "admin", pw)
    more = "- {name: Extra, preset: manual}\n"
    assert c.put("/api/config/file", headers=H, json={"name": "items/media.yaml", "text": more}).status_code == 200
    assert c.put("/api/config/file", headers=H, json={"name": "presets/mine.yaml", "text": "myapp: {detect: {type: manual}}\n"}).status_code == 200
    assert c.get("/api/config").json()["files"] == ["config.yaml", "items/media.yaml", "presets/mine.yaml"]
    assert c.get("/api/config/file", params={"name": "items/media.yaml"}).json()["text"] == more
    assert [i["name"] for i in main.engine.items][-1] == "Extra"                 # in use without a restart
    # a broken file, or one that repeats an item, is refused and nothing changes
    for bad in ("- {name: Extra\n", "name: Extra\n", "- {name: Extra, preset: manual}\n- {name: Extra, preset: manual}\n"):
        assert c.put("/api/config/file", headers=H, json={"name": "items/media.yaml", "text": bad}).status_code == 422
    assert (tmp_path / "config" / "items" / "media.yaml").read_text() == more
    assert c.delete("/api/config/file?name=items/media.yaml", headers=H).status_code == 200
    assert "Extra" not in [i["name"] for i in main.engine.items]
    assert not (tmp_path / "config" / "items" / "media.yaml").exists()
    assert any(f.startswith("items__media.yaml.") for f in os.listdir(tmp_path / "data" / "config-backups"))


@pytest.mark.parametrize("name", ["../auth.json", "/etc/passwd", "presets/../../x.yaml", "presets/x.txt", "ssh/id_ed25519",
                                  "presets/.hidden.yaml", "other.yaml", "presets\\x.yaml", "", "items/../config.yaml",
                                  "items/x.txt", "items/.hidden.yaml", "items/sub/x.yaml", "items\\x.yaml", "Items/x.yaml"])
def test_only_config_item_and_preset_files_can_be_read_or_written(web, name):
    _, new, pw = web()
    c = signed_in(new, "admin", pw)
    assert c.get("/api/config/file", params={"name": name}).status_code == 400
    assert c.put("/api/config/file", headers=H, json={"name": name, "text": "a: 1"}).status_code == 400
    assert c.delete("/api/config/file", headers=H, params={"name": name}).status_code == 400


def test_the_main_config_cannot_be_deleted(web):
    _, new, pw = web()
    r = signed_in(new, "admin", pw).delete("/api/config/file?name=config.yaml", headers=H)
    assert r.status_code in (400, 422)


def test_a_read_only_config_folder_gets_a_helpful_message(web, monkeypatch):
    main, new, pw = web()
    c = signed_in(new, "admin", pw)

    def read_only(*args, **kwargs):
        raise OSError(30, "Read-only file system")
    monkeypatch.setattr(main.configfiles.os, "replace", read_only)
    r = c.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": CONFIG})
    assert r.status_code == 400 and "./config:/config:ro" in r.json()["detail"]


# ---------------------------------------------------------------- secrets

def test_secrets_fill_placeholders_and_are_never_sent_back(web, tmp_path):
    main, new, pw = web()
    c = signed_in(new, "admin", pw)
    text = "# ${NAME} in a comment is not a secret\nsettings:\n  github_token: ${MY_TOKEN}   # nor is ${THIS}\n  nvd_api_key: ${OTHER:-fallback}\nitems: []\n"
    assert c.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": text}).status_code == 200
    assert c.get("/api/secrets").json() == [{"name": "MY_TOKEN", "source": "missing", "stored": False, "used": True},
                                            {"name": "OTHER", "source": "missing", "stored": False, "used": True}]
    assert main.engine.settings == {"github_token": "", "nvd_api_key": "fallback"}
    assert c.put("/api/secrets/MY_TOKEN", headers=H, json={"value": "s3cr3t-value"}).status_code == 200
    assert main.engine.settings["github_token"] == "s3cr3t-value"            # in use at once
    listing = c.get("/api/secrets")
    assert "s3cr3t-value" not in listing.text and listing.json()[0] == {"name": "MY_TOKEN", "source": "stored", "stored": True, "used": True}
    assert "s3cr3t-value" not in c.get("/api/config/file?name=config.yaml").text
    assert c.put("/api/secrets/bad-name", headers=H, json={"value": "x"}).status_code == 400
    assert c.delete("/api/secrets/MY_TOKEN", headers=H).status_code == 200
    assert main.engine.settings["github_token"] == ""


def test_the_environment_wins_over_a_saved_secret(web):
    main, new, pw = web()
    c = signed_in(new, "admin", pw)
    c.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": "settings:\n  github_token: ${MY_TOKEN}\nitems: []\n"})
    c.put("/api/secrets/MY_TOKEN", headers=H, json={"value": "saved"})
    os.environ["MY_TOKEN"] = "from-env"
    try:
        main.engine.load_config()
        assert main.engine.settings["github_token"] == "from-env"
        assert c.get("/api/secrets").json()[0]["source"] == "environment"
    finally:
        del os.environ["MY_TOKEN"]


class FakeRequest:
    def __init__(self, peer, forwarded=None):
        self.client = type("C", (), {"host": peer})()
        self.headers = {"x-forwarded-for": forwarded} if forwarded else {}


def test_forwarded_address_is_ignored_unless_the_proxy_is_trusted(web):
    main, _, _ = web()
    assert main._client(FakeRequest("192.168.0.5", "203.0.113.9")) == "192.168.0.5"


def test_behind_a_trusted_proxy_the_visitor_address_is_used(web):
    main, _, _ = web(WOOD_TRUSTED_PROXIES="192.168.0.5, 172.16.0.0/12 not-an-address")
    assert main._client(FakeRequest("192.168.0.5", "203.0.113.9")) == "203.0.113.9"
    assert main._client(FakeRequest("172.18.0.3", "203.0.113.9")) == "203.0.113.9"
    # a visitor can put anything in front of what the proxy adds: only the part the proxy wrote counts
    assert main._client(FakeRequest("192.168.0.5", "10.9.9.9, 198.51.100.7")) == "198.51.100.7"
    # two trusted proxies in a row
    assert main._client(FakeRequest("192.168.0.5", "203.0.113.9, 172.18.0.3")) == "203.0.113.9"
    # not from the proxy at all: the header is made up
    assert main._client(FakeRequest("192.168.0.77", "203.0.113.9")) == "192.168.0.77"
    # nothing usable in the header
    assert main._client(FakeRequest("192.168.0.5")) == "192.168.0.5"
    assert main._client(FakeRequest("192.168.0.5", "garbage")) == "192.168.0.5"


def _write_key(path):
    """A fresh ed25519 key pair in OpenSSH form; returns the public line ssh-keygen would have written."""
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.generate()
    path.write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()))
    return key.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode()


def test_settings_show_the_public_key_and_never_the_private_one(web, tmp_path, monkeypatch):
    from app import sources
    key_file = tmp_path / "id_ed25519"
    monkeypatch.setattr(sources, "KEY_FILE", str(key_file))
    main, client, password = web()
    c = client()
    assert c.post("/api/login", headers=H, json={"user": "admin", "password": password}).status_code == 200
    r = c.get("/api/config/ssh-key", headers=H)
    assert r.status_code == 404 and "there is no SSH key yet" in r.json()["detail"]
    public = _write_key(key_file)
    r = c.get("/api/config/ssh-key", headers=H)
    assert r.json() == {"key": public + " wood"}
    assert "PRIVATE" not in r.text
    key_file.write_text("not a key")
    assert c.get("/api/config/ssh-key", headers=H).status_code == 404
    assert client().get("/api/config/ssh-key", headers=H).status_code == 401      # signed out


ORDER_CONFIG = """# lab
settings:
  check_interval_hours: 6   # keep this comment
items:
  - {name: Router, group: Network, preset: manual}
  - {name: Plex, group: Media, preset: manual}
  - {name: Switch, group: Network, preset: manual}
"""


def test_the_dashboard_order_is_saved_into_config_yaml(web, tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "config.yaml").write_text(ORDER_CONFIG)
    main, client, password = web()
    c = client()
    assert c.post("/api/login", headers=H, json={"user": "admin", "password": password}).status_code == 200
    r = c.put("/api/config/order", headers=H, json={"groups": [{"group": "Media", "items": ["plex"]}, {"group": "Network", "items": ["switch", "router"]}]})
    assert r.status_code == 200, r.text
    text = (tmp_path / "config" / "config.yaml").read_text()
    assert text == ORDER_CONFIG.replace("settings:\n", "settings:\n  groups:\n    - Media: [Plex]\n    - Network: [Switch, Router]\n")
    assert [i["name"] for i in c.get("/api/items", headers=H).json()["items"]] == ["Plex", "Switch", "Router"]
    # saving again replaces the block instead of adding a second one
    r = c.put("/api/config/order", headers=H, json={"groups": [{"group": "Network", "items": ["router", "switch"]}, {"group": "Media", "items": []}]})
    assert r.status_code == 200
    text = (tmp_path / "config" / "config.yaml").read_text()
    assert text.count("groups:") == 1 and "- Network: [Router, Switch]\n    - Media\n" in text
    assert [i["name"] for i in c.get("/api/items", headers=H).json()["items"]] == ["Router", "Switch", "Plex"]


def test_a_stale_or_wrong_order_is_refused_and_the_file_is_untouched(web, tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "config.yaml").write_text(ORDER_CONFIG)
    main, client, password = web()
    c = client()
    assert c.post("/api/login", headers=H, json={"user": "admin", "password": password}).status_code == 200
    for groups in ([{"group": "Network", "items": ["gone"]}], [{"group": "Media", "items": ["router"]}]):
        assert c.put("/api/config/order", headers=H, json={"groups": groups}).status_code == 409
    assert c.put("/api/config/order", headers=H, json={"groups": [{"group": "A", "items": []}, {"group": "A", "items": []}]}).status_code == 400
    assert (tmp_path / "config" / "config.yaml").read_text() == ORDER_CONFIG
    assert client().put("/api/config/order", headers=H, json={"groups": []}).status_code == 401


def test_both_pages_load_the_shared_menu_which_needs_a_login(web):
    main, client, password = web()
    assert client().get("/menu.js").status_code == 401
    c = client()
    assert c.post("/api/login", headers=H, json={"user": "admin", "password": password}).status_code == 200
    r = c.get("/menu.js")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/javascript")
    assert "Reorder dashboard" in r.text
    for url in ("/", "/settings"):
        assert '<script src="menu.js"></script>' in c.get(url).text


def test_ignoring_and_unignoring_a_cve_from_the_dashboard(web, tmp_path):
    main, client, password = web()
    c = client()
    assert c.post("/api/login", headers=H, json={"user": "admin", "password": password}).status_code == 200
    cfg = main.files.config_path
    base = ("items:\n  - name: Wiki\n    preset: manual\n    ignore_cves:\n"
            "      - {id: CVE-2020-1, reason: \"by hand\"}\n  - {name: Shop, preset: manual}\n")
    assert c.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": base}).status_code == 200

    bad = [("nope", {"cve_id": "CVE-2020-2", "reason": "x"}, 404), ("wiki", {"cve_id": "CVE-2020-2", "reason": "  "}, 400),
           ("wiki", {"cve_id": "not an id; rm", "reason": "x"}, 400), ("wiki", {"cve_id": "cve-2020-1", "reason": "x"}, 409)]
    for item, body, status in bad:
        assert c.post(f"/api/items/{item}/ignores", headers=H, json=body).status_code == status
    assert "ignores.yaml" not in c.get("/api/config").json()["files"]

    assert c.post("/api/items/wiki/ignores", headers=H, json={"cve_id": "cve-2020-2", "reason": " not\n used "}).status_code == 200
    assert main.engine.ignored("wiki") == {"CVE-2020-1": "by hand", "CVE-2020-2": "not used"}
    assert main.engine.ignored("shop") == {}
    assert c.get("/api/config").json()["files"] == ["config.yaml", "ignores.yaml"]
    assert open(cfg, encoding="utf-8").read() == base                      # the user's file is untouched

    r = c.delete("/api/items/wiki/ignores/CVE-2020-2", headers=H)
    assert r.status_code == 200 and r.json()["file"] == "ignores.yaml"
    r = c.delete("/api/items/wiki/ignores/cve-2020-1", headers=H)
    assert r.status_code == 200 and r.json()["file"] == "config.yaml"
    assert main.engine.ignored("wiki") == {}
    assert open(cfg, encoding="utf-8").read() == "items:\n  - name: Wiki\n    preset: manual\n  - {name: Shop, preset: manual}\n"
    assert c.delete("/api/items/wiki/ignores/CVE-2020-1", headers=H).status_code == 404


def test_a_viewer_cannot_change_ignores(web):
    main, client, password = web()
    admin = client()
    assert admin.post("/api/login", headers=H, json={"user": "admin", "password": password}).status_code == 200
    assert admin.post("/api/users", headers=H, json={"name": "vera", "password": "a long enough pass", "role": "viewer"}).status_code == 200
    v = client()
    assert v.post("/api/login", headers=H, json={"user": "vera", "password": "a long enough pass"}).status_code == 200
    item = main.engine.items[0]["id"]
    assert v.post(f"/api/items/{item}/ignores", headers=H, json={"cve_id": "CVE-2020-2", "reason": "x"}).status_code == 403
    assert v.delete(f"/api/items/{item}/ignores/CVE-2020-2", headers=H).status_code == 403


# ---------------------------------------------------------------- a user's own order
THREE = ("settings:\n  groups:\n    - Net: [Router, Switch]\n    - Apps\n"
         "items:\n  - {name: Router, group: Net, preset: manual, host: h, container: c, components: [{name: os, cve: false}]}\n"
         "  - {name: Switch, group: Net, preset: manual}\n  - {name: Wiki, group: Apps, preset: manual}\n")


def _ids(client, **kw):
    return [i["id"] for i in client.get("/api/items", **kw).json()["items"]]


def test_each_user_orders_the_dashboard_for_themselves(web, tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "config.yaml").write_text(THREE)
    main, client, password = web()
    admin = signed_in(client, "admin", password)
    assert admin.post("/api/users", headers=H, json={"name": "Vera", "password": "a long enough pass", "role": "viewer"}).status_code == 200
    vera = signed_in(client, "Vera", "a long enough pass")
    default = ["router", "router--os", "switch", "wiki"]
    assert _ids(admin) == _ids(vera) == default

    mine = {"groups": [{"group": "Apps", "items": ["wiki"]}, {"group": "Net", "items": ["switch", "router"]}]}
    assert vera.put("/api/me/order", headers=H, json=mine).status_code == 200            # a viewer may
    assert _ids(vera) == ["wiki", "switch", "router", "router--os"]                      # components follow their item
    assert _ids(admin) == default                                                        # nobody else is affected
    assert vera.get("/api/me").json()["own_order"] is True and admin.get("/api/me").json()["own_order"] is False
    assert (tmp_path / "data" / "users" / "vera.yaml").exists()
    assert (tmp_path / "config" / "config.yaml").read_text() == THREE

    # an item added later is not in her list: it shows, at the end of its group
    added = THREE + "  - {name: Modem, group: Net, preset: manual}\n  - {name: Nas, group: Storage, preset: manual}\n"
    assert admin.put("/api/config/file", headers=H, json={"name": "config.yaml", "text": added}).status_code == 200
    assert _ids(vera) == ["wiki", "switch", "router", "router--os", "modem", "nas"]

    assert vera.put("/api/me/order", headers=H, json={"groups": [{"group": "Apps", "items": ["router"]}]}).status_code == 409
    assert vera.put("/api/config/order", headers=H, json=mine).status_code == 403        # the default stays an admin's

    assert vera.delete("/api/me/order", headers=H).status_code == 200
    assert _ids(vera) == _ids(admin) and vera.get("/api/me").json()["own_order"] is False
    assert not (tmp_path / "data" / "users" / "vera.yaml").exists()


def test_deleting_a_user_removes_their_view_and_a_key_has_none(web, tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "config.yaml").write_text(THREE)
    main, client, password = web()
    admin = signed_in(client, "admin", password)
    assert admin.post("/api/users", headers=H, json={"name": "vera", "password": "a long enough pass", "role": "viewer"}).status_code == 200
    vera = signed_in(client, "vera", "a long enough pass")
    mine = {"groups": [{"group": "Apps", "items": ["wiki"]}, {"group": "Net", "items": ["switch", "router"]}]}
    assert vera.put("/api/me/order", headers=H, json=mine).status_code == 200
    assert admin.delete("/api/users/vera", headers=H).status_code == 200
    assert not (tmp_path / "data" / "users" / "vera.yaml").exists()

    key = admin.post("/api/keys", headers=H, json={"name": "vera", "role": "admin"}).json()["token"]
    bearer = {"Authorization": f"Bearer {key}"}
    assert client().put("/api/me/order", headers=bearer, json=mine).status_code == 400   # a key is not a person
    assert _ids(client(), headers=bearer) == ["router", "router--os", "switch", "wiki"]
    assert client().get("/api/me", headers=bearer).json()["own_view"] is False


def test_with_login_off_there_is_no_personal_order(web, tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "config.yaml").write_text(THREE)
    main, client, _ = web(WOOD_AUTH="off")
    c = client()
    assert c.get("/api/me").json()["own_view"] is False
    assert c.put("/api/me/order", headers=H, json={"groups": []}).status_code == 400
    both = {"groups": [{"group": "Apps", "items": ["wiki"]}, {"group": "Net", "items": ["switch", "router"]}]}
    assert c.put("/api/config/order", headers=H, json=both).status_code == 200            # the default, as before
    assert _ids(c) == ["wiki", "switch", "router", "router--os"]


def test_a_user_can_hide_groups_from_their_own_view_and_always_get_them_back(web, tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "config.yaml").write_text(THREE)
    main, client, password = web()
    admin = signed_in(client, "admin", password)
    assert admin.post("/api/users", headers=H, json={"name": "vera", "password": "a long enough pass", "role": "viewer"}).status_code == 200
    vera = signed_in(client, "vera", "a long enough pass")
    main.engine.db.x("INSERT INTO cves(item_id,cve_id,version,severity,kev) VALUES('router--os','CVE-2020-1','1','HIGH',0)")

    r = vera.put("/api/me/order", headers=H, json={"hidden": ["Net", "No such group"]})
    assert r.status_code == 200
    me = vera.get("/api/me").json()
    assert me["hidden"] == ["Net"] and me["own_order"] is False                 # hiding is not reordering

    got = vera.get("/api/items").json()
    assert [i["id"] for i in got["items"]] == ["wiki"] and got["summary"]["total"] == 1 and got["summary"]["components"] == 0
    assert got["view"] == {"all": False, "total": 3, "hidden_groups": ["Net"], "hidden_items": 2, "hidden_with_cves": 1}
    everything = vera.get("/api/items?all=1").json()                            # one click away, never out of reach
    assert [i["id"] for i in everything["items"]] == ["router", "router--os", "switch", "wiki"]
    assert everything["summary"]["total"] == 3 and everything["view"]["all"] is True
    assert vera.get("/api/items/router").status_code == 200                     # a filter, not a restriction

    assert _ids(admin) == ["router", "router--os", "switch", "wiki"]            # nobody else is affected
    assert admin.get("/api/items").json()["view"]["hidden_items"] == 0
    assert main.engine.summary()["total"] == 3                                  # digests and the status API count everything

    # saving an order keeps the hidden groups unless told otherwise, and resetting the order keeps them too
    order = {"groups": [{"group": "Apps", "items": ["wiki"]}, {"group": "Net", "items": ["switch", "router"]}]}
    assert vera.put("/api/me/order", headers=H, json=order).status_code == 200
    assert vera.get("/api/me").json()["hidden"] == ["Net"] and _ids(vera) == ["wiki"]
    assert vera.delete("/api/me/order", headers=H).status_code == 200
    assert vera.get("/api/me").json() == {**me, "own_order": False}
    assert vera.put("/api/me/order", headers=H, json={"hidden": []}).status_code == 200
    assert _ids(vera) == ["router", "router--os", "switch", "wiki"]
    assert not (tmp_path / "data" / "users" / "vera.yaml").exists()


def test_generated_passwords_are_fresh_uncached_and_accepted(web):
    main, client, password = web()
    assert client().get("/api/generate-password").status_code == 401
    admin = signed_in(client, "admin", password)
    one, two = admin.get("/api/generate-password"), admin.get("/api/generate-password")
    assert one.headers["cache-control"] == "no-store"
    a, b = one.json()["password"], two.json()["password"]
    assert a != b and re.fullmatch(r"([a-z2-9]{4}-){3}[a-z2-9]{4}", a) and len(a) >= auth.MIN_PASSWORD
    # a viewer can get one too, to change their own password with
    assert admin.post("/api/users", headers=H, json={"name": "vera", "password": a, "role": "viewer"}).status_code == 200
    vera = signed_in(client, "vera", a)
    new = vera.get("/api/generate-password").json()["password"]
    assert vera.post("/api/me/password", headers=H, json={"current": a, "new": new}).status_code == 200
    signed_in(client, "vera", new)
    # and it is a usable secret value
    assert admin.put("/api/secrets/SOME_PASSWORD", headers=H, json={"value": b}).status_code == 200
    assert b not in admin.get("/api/secrets").text


# ---------------------------------------------------------------- the SSH key: create, replace, retire
def _ssh_engine(tmp_path, monkeypatch, extra=""):
    """An engine with two items read over SSH from two hosts, and the key folder inside tmp_path."""
    from app import sources
    from app.engine import Engine
    monkeypatch.setattr(sources, "KEY_FILE", str(tmp_path / "ssh" / "id_ed25519"))
    cfg = tmp_path / "config.yaml"
    cfg.write_text("""
ssh:
  user: wood
items:
  - name: Router OS
    detect: {type: ssh, host: router.test, command: "cat /etc/version", user: reader}
  - name: File server OS
    detect: {type: ssh, host: files.test, command: "wood-probe os"}
""" + extra)
    return Engine(str(cfg), str(tmp_path / "data"))


def test_ssh_key_is_created_once_and_replaced_keeping_the_old_one(tmp_path, monkeypatch):
    from app import sources, sshkeys
    legacy = str(tmp_path / "ssh" / "id_ed25519")
    with pytest.raises(ValueError):
        sshkeys.replace({}, legacy, "ed25519")                 # nothing to replace yet
    with pytest.raises(ValueError):
        sshkeys.create({}, legacy, "dsa")                      # not a kind WOOD makes
    path = sshkeys.create({}, legacy, "ed25519")
    assert path.endswith("key") and sshkeys.current_path({}, legacy) == path
    first = sshkeys.describe(path)
    assert first["public"].startswith("ssh-ed25519 ") and first["fingerprint"].startswith("SHA256:")
    with pytest.raises(ValueError):
        sshkeys.create({}, legacy, "ed25519")                  # never over an existing key
    sshkeys.replace({}, legacy, "ed25519")
    assert sshkeys.fingerprint(sshkeys.old_path({}, legacy)) == first["fingerprint"]     # the old key is kept as it was
    assert sshkeys.fingerprint(path) not in ("", first["fingerprint"])
    with pytest.raises(ValueError):
        sshkeys.replace({}, legacy, "ed25519")                 # one replacement at a time
    assert sshkeys.remove_old({}, legacy) and not sshkeys.remove_old({}, legacy)
    monkeypatch.setattr(sources, "KEY_FILE", legacy)
    assert sources.public_key() == sshkeys.describe(path)["public"]


def test_a_key_made_by_hand_is_replaced_in_place(tmp_path):
    from app import sshkeys
    legacy = tmp_path / "ssh" / "id_ed25519"
    legacy.parent.mkdir()
    public = _write_key(legacy)
    (tmp_path / "ssh" / "id_ed25519.pub").write_text(public)
    assert sshkeys.current_path({}, str(legacy)) == str(legacy)
    sshkeys.replace({}, str(legacy), "ed25519")
    assert not legacy.exists() and not (tmp_path / "ssh" / "id_ed25519.pub").exists()
    assert sshkeys.describe(sshkeys.old_path({}, str(legacy)))["public"].split()[1] == public.split()[1]
    assert sshkeys.current_path({}, str(legacy)) == str(tmp_path / "ssh" / "key")


def test_old_key_is_tried_second_marked_on_items_and_retired(tmp_path, monkeypatch):
    import json
    import paramiko
    from app import sources, sshkeys
    e = _ssh_engine(tmp_path, monkeypatch)
    legacy = sources.KEY_FILE
    sshkeys.create(e.ssh_cfg, legacy, "ed25519")
    old_print = sshkeys.fingerprint(sshkeys.current_path(e.ssh_cfg, legacy))
    sshkeys.replace(e.ssh_cfg, legacy, "ed25519")
    new, old = sshkeys.current_path(e.ssh_cfg, legacy), sshkeys.old_path(e.ssh_cfg, legacy)
    accepts = {"router.test": {new, old}, "files.test": {old}}     # the file server has not been given the new key
    tried = []

    class FakeClient:
        def load_host_keys(self, f): pass
        def set_missing_host_key_policy(self, p): pass
        def close(self): pass
        def get_transport(self): return None
        def connect(self, address, username=None, key_filename=None, **kw):
            tried.append((address, username, key_filename))
            if key_filename not in accepts[address]:
                raise paramiko.AuthenticationException("Authentication failed.")
    monkeypatch.setattr(paramiko, "SSHClient", FakeClient)

    seen = {}
    pool = sources.SSHPool(e.ssh_cfg, str(tmp_path), seen)
    pool._client("router.test", "reader")
    pool._client("files.test")
    assert tried == [("router.test", "reader", new), ("files.test", "wood", new), ("files.test", "wood", old)]
    assert seen["wood@files.test"]["fingerprint"] == old_print

    tried.clear()                                   # a host known to need the old key is not offered the new one each time
    sources.SSHPool(e.ssh_cfg, str(tmp_path), seen)._client("files.test")
    assert tried == [("files.test", "wood", old)]

    e.db.meta_set("ssh_seen", json.dumps(seen))
    status = e.ssh_status()
    assert {h["host"]: h["state"] for h in status["hosts"]} == {"router.test": "current", "files.test": "old"}
    assert status["old"]["fingerprint"] == old_print
    rows = {r["name"]: r["old_key"] for r in e.list_items()}
    assert rows == {"Router OS": False, "File server OS": True}
    assert e.summary()["old_key"] == 1
    assert not e.retire_old_key() and os.path.exists(old)          # still needed

    accepts["files.test"].add(new)                  # the user puts the new key on the file server
    seen["wood@files.test"]["offered"] = 0          # ...and the retry time has passed
    tried.clear()
    sources.SSHPool(e.ssh_cfg, str(tmp_path), seen)._client("files.test")
    assert tried == [("files.test", "wood", new)]
    e.db.meta_set("ssh_seen", json.dumps(seen))
    assert e.retire_old_key() and not os.path.exists(old)
    assert not any(r["old_key"] for r in e.list_items())


def test_old_key_stays_while_a_host_has_not_answered(tmp_path, monkeypatch):
    from app import sources, sshkeys
    e = _ssh_engine(tmp_path, monkeypatch)
    sshkeys.create(e.ssh_cfg, sources.KEY_FILE, "ed25519")
    sshkeys.replace(e.ssh_cfg, sources.KEY_FILE, "ed25519")
    assert {h["state"] for h in e.ssh_status()["hosts"]} == {"unknown"}
    assert not e.retire_old_key()
    assert os.path.exists(sshkeys.old_path(e.ssh_cfg, sources.KEY_FILE))
    assert not any(r["old_key"] for r in e.list_items())           # not marked until it is known to be on the old key


def test_ssh_key_endpoints(web, tmp_path, monkeypatch):
    from app import sources
    monkeypatch.setattr(sources, "KEY_FILE", str(tmp_path / "ssh" / "id_ed25519"))
    main, client, password = web()
    c = client()
    assert c.post("/api/login", headers=H, json={"user": "admin", "password": password}).status_code == 200
    r = c.get("/api/config/ssh", headers=H).json()
    assert r["key"] == "" and r["old"] is None and "ed25519" in r["kinds"]
    assert c.post("/api/config/ssh/key", json={"kind": "ed25519", "replace": True}, headers=H).status_code == 409
    r = c.post("/api/config/ssh/key", json={"kind": "ed25519"}, headers=H).json()
    first = r["fingerprint"]
    assert r["key"].startswith("ssh-ed25519 ") and c.get("/api/config/ssh-key", headers=H).json()["key"] == r["key"]
    assert c.post("/api/config/ssh/key", json={"kind": "ed25519"}, headers=H).status_code == 409    # replace not asked for
    r = c.post("/api/config/ssh/key", json={"kind": "ed25519", "replace": True}, headers=H).json()
    assert r["old"]["fingerprint"] == first and r["fingerprint"] != first
    assert c.delete("/api/config/ssh/old-key", headers=H).json()["old"] is None
    assert c.delete("/api/config/ssh/old-key", headers=H).status_code == 404
    assert client().post("/api/config/ssh/key", json={"kind": "ed25519"}, headers=H).status_code == 401
    assert "PRIVATE" not in c.get("/api/config/ssh", headers=H).text
    viewer = client()                                              # a viewer may not make or replace the key
    assert c.post("/api/users", headers=H, json={"name": "vera", "role": "viewer", "password": "a-long-test-password"}).status_code in (200, 201)
    assert viewer.post("/api/login", headers=H, json={"user": "vera", "password": "a-long-test-password"}).status_code == 200
    assert viewer.post("/api/config/ssh/key", json={"kind": "ed25519", "replace": True}, headers=H).status_code == 403
    assert viewer.get("/api/config/ssh", headers=H).status_code == 403


def test_install_files_need_no_login_and_are_a_fixed_list(web, tmp_path, monkeypatch):
    from app import sources
    monkeypatch.setattr(sources, "KEY_FILE", str(tmp_path / "ssh" / "id_ed25519"))
    main, client, password = web()
    c = client()                                                   # never signed in
    r = c.get("/install/wood-setup.sh")
    assert r.status_code == 200 and r.text.startswith("#!/bin/sh") and r.headers["content-type"].startswith("text/plain")
    for name in main.INSTALL_FILES:
        assert c.get(f"/install/{name}").status_code == 200
    for name in ("config.yaml", "..%2Fapp%2Fmain.py", "id_ed25519", "wood-setup.sh.bak", "key"):
        assert c.get(f"/install/{name}").status_code == 404
    assert c.post("/install/wood-setup.sh").status_code in (401, 405)
    assert c.get("/install/key.pub").status_code == 404           # no key yet
    (tmp_path / "ssh").mkdir()
    public = _write_key(tmp_path / "ssh" / "id_ed25519")
    r = c.get("/install/key.pub")
    assert r.text == public + " wood\n" and "PRIVATE" not in r.text
    assert c.get("/api/config/ssh").status_code == 401             # the rest still needs a login
