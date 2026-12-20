"""Login: generated password, case rules, opt-out, lockout, the reset command and the web middleware."""
import base64
import importlib
import json
import logging
import os
import re

import pytest

from app import auth, password
from app.auth import Auth


def basic(user, pw):
    return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()


def first_run(tmp_path, caplog):
    with caplog.at_level(logging.WARNING, logger="patchwatch.auth"):
        a = Auth(str(tmp_path))
    found = re.search(r"password: (\S+)", caplog.text)
    return a, found.group(1) if found else None


def test_first_start_generates_a_password_and_stores_only_its_hash(tmp_path, caplog):
    a, pw = first_run(tmp_path, caplog)
    assert re.fullmatch(r"([a-z2-9]{4}-){3}[a-z2-9]{4}", pw)
    saved = (tmp_path / "auth.json").read_text()
    assert pw not in saved and set(json.loads(saved)) == {"user", "salt", "hash"}
    assert a.check(basic("admin", pw)) == 200


def test_second_start_keeps_the_password_and_prints_nothing(tmp_path, caplog):
    _, pw = first_run(tmp_path, caplog)
    caplog.clear()
    b, again = first_run(tmp_path, caplog)
    assert again is None and b.check(basic("admin", pw)) == 200


def test_two_installs_never_share_a_password(tmp_path, caplog):
    _, one = first_run(tmp_path / "a", caplog)
    caplog.clear()
    _, two = first_run(tmp_path / "b", caplog)
    assert one != two


def test_user_name_ignores_case_but_password_does_not(tmp_path, caplog):
    a, pw = first_run(tmp_path, caplog)
    for user in ("admin", "Admin", "ADMIN", "aDmIn"):
        assert a.check(basic(user, pw)) == 200
    assert a.check(basic("admin", pw.upper())) == 401
    assert a.check(basic("administrator", pw)) == 401
    assert a.check(basic("", pw)) == 401


@pytest.mark.parametrize("header", ["", "Basic", "Basic !!!", "Bearer abc", "Basic " + base64.b64encode(b"nocolon").decode()])
def test_missing_or_malformed_credentials_are_refused(tmp_path, caplog, header):
    a, _ = first_run(tmp_path, caplog)
    assert a.check(header) == 401


def test_there_is_no_way_in_without_a_password_file(tmp_path, caplog):
    a, pw = first_run(tmp_path, caplog)
    os.remove(tmp_path / "auth.json")
    assert a.check(basic("admin", pw)) == 401
    assert a.check(basic("admin", "")) == 401


def test_pw_auth_from_the_environment(tmp_path):
    a = Auth(str(tmp_path), "Sean:S3cret:with:colons")
    assert not (tmp_path / "auth.json").exists()
    assert a.check(basic("sean", "S3cret:with:colons")) == 200
    assert a.check(basic("SEAN", "S3cret:with:colons")) == 200
    assert a.check(basic("sean", "s3cret:with:colons")) == 401
    assert Auth(str(tmp_path), "justapassword").check(basic("Admin", "justapassword")) == 200


@pytest.mark.parametrize("value", ["off", "OFF", "none", " off "])
def test_explicit_opt_out(tmp_path, value):
    a = Auth(str(tmp_path), value)
    assert a.check("") == 200 and not (tmp_path / "auth.json").exists()


def test_an_empty_pw_auth_is_not_an_opt_out(tmp_path, caplog):
    with caplog.at_level(logging.WARNING, logger="patchwatch.auth"):
        a = Auth(str(tmp_path), "")
    assert a.check("") == 401 and (tmp_path / "auth.json").exists()


def test_repeated_wrong_passwords_lock_that_address_out(tmp_path, caplog, monkeypatch):
    a, pw = first_run(tmp_path, caplog)
    now = [1000.0]
    monkeypatch.setattr(auth.time, "time", lambda: now[0])
    for _ in range(auth.MAX_FAILURES):
        assert a.check(basic("admin", "wrong"), "10.0.0.66") == 401
    assert a.check(basic("admin", pw), "10.0.0.66") == 429      # even the right one, while locked
    assert a.check(basic("admin", pw), "10.0.0.7") == 200       # other addresses are unaffected
    now[0] += auth.LOCKOUT + 1
    assert a.check(basic("admin", pw), "10.0.0.66") == 200


def test_asking_for_the_login_prompt_does_not_count_as_a_failure(tmp_path, caplog):
    a, pw = first_run(tmp_path, caplog)
    for _ in range(auth.MAX_FAILURES * 3):
        assert a.check("", "10.0.0.5") == 401
    assert a.check(basic("admin", pw), "10.0.0.5") == 200


def test_reset_command_replaces_the_password_without_a_restart(tmp_path, caplog, capsys, monkeypatch):
    a, old = first_run(tmp_path, caplog)
    assert a.check(basic("admin", old)) == 200
    monkeypatch.setenv("PW_DATA", str(tmp_path))
    monkeypatch.delenv("PW_AUTH", raising=False)
    assert password.main([]) == 0
    new = re.search(r"password: (\S+)", capsys.readouterr().out).group(1)
    assert new != old
    assert a.check(basic("admin", old)) == 401 and a.check(basic("admin", new)) == 200


def test_reset_command_with_a_typed_password(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("PW_DATA", str(tmp_path))
    monkeypatch.delenv("PW_AUTH", raising=False)
    typed = iter(["Correct-Horse-9", "Correct-Horse-9", "short", "Long-enough-1", "Different-one-2"])
    monkeypatch.setattr(password.getpass, "getpass", lambda prompt: next(typed))
    assert password.main(["--set"]) == 0
    assert "Correct-Horse-9" not in capsys.readouterr().out
    a = Auth(str(tmp_path))
    assert a.check(basic("ADMIN", "Correct-Horse-9")) == 200 and a.check(basic("admin", "correct-horse-9")) == 401
    assert password.main(["--set"]) == 1        # too short
    assert password.main(["--set"]) == 1        # the two entries differ
    assert a.check(basic("admin", "Correct-Horse-9")) == 200


def test_reset_command_explains_when_pw_auth_is_in_charge(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("PW_DATA", str(tmp_path))
    monkeypatch.setenv("PW_AUTH", "off")
    assert password.main([]) == 1 and "PW_AUTH" in capsys.readouterr().err
    assert not (tmp_path / "auth.json").exists()


# ---------------------------------------------------------------- the web app

@pytest.fixture
def web(tmp_path, monkeypatch, caplog):
    """The real FastAPI app on a temp data folder. Returns (client factory, password)."""
    from fastapi.testclient import TestClient

    def start(**env):
        (tmp_path / "config.yaml").write_text("items: [{name: Thing, preset: manual}]\n")
        monkeypatch.setenv("PW_CONFIG", str(tmp_path / "config.yaml"))
        monkeypatch.setenv("PW_DATA", str(tmp_path / "data"))
        monkeypatch.setenv("PW_SCHEDULER", "0")
        for key in ("PW_AUTH", "PW_PUBLIC_STATUS"):
            monkeypatch.delenv(key, raising=False)
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="patchwatch.auth"):
            import app.main as main
            main = importlib.reload(main)
        found = re.search(r"password: (\S+)", caplog.text)
        return TestClient(main.app), found.group(1) if found else None
    return start


STATUS = ["/api/summary", "/api/containers", "/api/v1/checks/"]


def test_web_needs_the_login_by_default(web):
    client, pw = web()
    assert client.get("/healthz").status_code == 200 and client.get("/badge.svg").status_code == 200
    for url in ["/", "/api/items", "/api/events"] + STATUS:
        r = client.get(url)
        assert r.status_code == 401 and r.headers["www-authenticate"].startswith("Basic"), url
    assert client.post("/api/check").status_code == 401
    for url in ["/", "/api/items"] + STATUS:
        assert client.get(url, headers={"Authorization": basic("Admin", pw)}).status_code == 200, url
    assert client.get("/api/items", headers={"Authorization": basic("admin", pw + "x")}).status_code == 401


def test_web_status_endpoints_open_only_when_asked(web):
    client, _ = web(PW_PUBLIC_STATUS="true")
    for url in STATUS:
        assert client.get(url).status_code == 200, url
    assert client.get("/api/items").status_code == 401 and client.get("/").status_code == 401


def test_web_opt_out_and_lockout(web):
    client, pw = web(PW_AUTH="off")
    assert pw is None and client.get("/api/items").status_code == 200
    client, pw = web()
    for _ in range(auth.MAX_FAILURES):
        assert client.get("/api/items", headers={"Authorization": basic("admin", "nope")}).status_code == 401
    r = client.get("/api/items", headers={"Authorization": basic("admin", pw)})
    assert r.status_code == 429 and r.headers["retry-after"] == "60"
    assert client.get("/healthz").status_code == 200
