"""Accounts, roles, sessions, API keys, lockout and the reset command."""
import base64
import json
import logging
import os
import re

import pytest

from app import auth, password
from app.auth import Auth


def basic(user, pw):
    return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()


def first_run(tmp_path, caplog, env=""):
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="wood.auth"):
        a = Auth(str(tmp_path), env)
    found = re.search(r"password: (\S+)", caplog.text)
    return a, found.group(1) if found else None


def status(a, **kw):
    return a.identify(**kw)[0]


def test_first_start_creates_admin_with_a_generated_password(tmp_path, caplog):
    a, pw = first_run(tmp_path, caplog)
    assert re.fullmatch(r"([a-z2-9]{4}-){3}[a-z2-9]{4}", pw)
    saved = (tmp_path / "auth.json").read_text()
    assert pw not in saved
    assert a.users() == [{"name": "admin", "role": "admin", "fixed": False, "first": "", "last": "", "email": "", "mail": {"digest": False, "alerts": False}}]
    assert a.identify(authorization=basic("admin", pw))[1].role == "admin"


def test_second_start_keeps_the_password_and_prints_nothing(tmp_path, caplog):
    _, pw = first_run(tmp_path, caplog)
    b, again = first_run(tmp_path, caplog)
    assert again is None and status(b, authorization=basic("admin", pw)) == 200


def test_two_installs_never_share_a_password(tmp_path, caplog):
    _, one = first_run(tmp_path / "a", caplog)
    _, two = first_run(tmp_path / "b", caplog)
    assert one != two


def test_user_name_ignores_case_but_password_does_not(tmp_path, caplog):
    a, pw = first_run(tmp_path, caplog)
    for user in ("admin", "Admin", "ADMIN", "aDmIn"):
        assert status(a, authorization=basic(user, pw)) == 200
        assert a.login(user, pw)[0] == 200
    assert status(a, authorization=basic("admin", pw.upper())) == 401
    assert status(a, authorization=basic("administrator", pw)) == 401
    assert a.login("admin", pw.upper())[0] == 401


@pytest.mark.parametrize("header", ["", "Basic", "Basic !!!", "Bearer abc", "Basic " + base64.b64encode(b"nocolon").decode()])
def test_missing_or_malformed_credentials_are_refused(tmp_path, caplog, header):
    a, _ = first_run(tmp_path, caplog)
    assert status(a, authorization=header) == 401


def test_there_is_no_way_in_without_an_account_file(tmp_path, caplog):
    a, pw = first_run(tmp_path, caplog)
    cookie = a.session_for("admin")
    os.remove(tmp_path / "auth.json")
    assert status(a, authorization=basic("admin", pw)) == 401
    assert status(a, authorization=basic("admin", "")) == 401
    assert status(a, cookie=cookie) == 401


def test_the_single_account_file_of_the_first_release_still_works(tmp_path):
    salt = bytes(16)
    (tmp_path / "auth.json").write_text(json.dumps({"user": "admin", "salt": salt.hex(), "hash": auth._hash("old-password-1", salt)}))
    a = Auth(str(tmp_path))
    assert a.identify(authorization=basic("Admin", "old-password-1"))[1].role == "admin"


def test_wood_auth_adds_a_fixed_admin_and_generates_nothing(tmp_path, caplog):
    a, printed = first_run(tmp_path, caplog, "Sean:S3cret:with:colons")
    assert printed is None and not (tmp_path / "auth.json").exists()
    assert a.identify(authorization=basic("sean", "S3cret:with:colons"))[1].admin
    assert status(a, authorization=basic("SEAN", "s3cret:with:colons")) == 401
    assert a.users()[0] == {"name": "Sean", "role": "admin", "fixed": True, "first": "", "last": "", "email": "", "mail": {"digest": False, "alerts": False}}
    assert status(a, cookie=a.session_for("sean")) == 200       # the login page works for it too
    assert Auth(str(tmp_path), "justapassword").login("Admin", "justapassword")[0] == 200


@pytest.mark.parametrize("value", ["off", "OFF", "none", " off "])
def test_explicit_opt_out_makes_everyone_an_admin(tmp_path, value):
    a = Auth(str(tmp_path), value)
    code, who = a.identify()
    assert code == 200 and who.admin and not (tmp_path / "auth.json").exists()


def test_an_empty_wood_auth_is_not_an_opt_out(tmp_path, caplog):
    a, pw = first_run(tmp_path, caplog, "")
    assert pw and status(a) == 401


def test_repeated_wrong_passwords_lock_that_address_out(tmp_path, caplog, monkeypatch):
    a, pw = first_run(tmp_path, caplog)
    now = [1000.0]
    monkeypatch.setattr(auth.time, "time", lambda: now[0])
    for _ in range(auth.MAX_FAILURES):
        assert status(a, authorization=basic("admin", "wrong"), client="10.0.0.66") == 401
    assert status(a, authorization=basic("admin", pw), client="10.0.0.66") == 429    # even the right one, while locked
    assert a.login("admin", pw, "10.0.0.66")[0] == 429
    assert status(a, authorization=basic("admin", pw), client="10.0.0.7") == 200     # other addresses are unaffected
    now[0] += auth.LOCKOUT + 1
    assert status(a, authorization=basic("admin", pw), client="10.0.0.66") == 200


def test_wrong_api_keys_and_login_attempts_count_towards_the_lockout(tmp_path, caplog):
    a, pw = first_run(tmp_path, caplog)
    for _ in range(auth.MAX_FAILURES // 2):
        a.identify(authorization="Bearer wood_guess", client="c")
        a.login("admin", "guess", "c")
    assert status(a, authorization=basic("admin", pw), client="c") == 429


def test_no_credentials_or_a_stale_cookie_do_not_count_as_failures(tmp_path, caplog):
    a, pw = first_run(tmp_path, caplog)
    for _ in range(auth.MAX_FAILURES * 3):
        assert status(a, client="c") == 401
        assert status(a, cookie="stale.cookie", client="c") == 401
    assert status(a, authorization=basic("admin", pw), client="c") == 200


# ---------------------------------------------------------------- users and roles

def test_adding_users_with_generated_and_chosen_passwords(tmp_path, caplog):
    a, _ = first_run(tmp_path, caplog)
    generated = a.add_user("Sam", "viewer")
    assert a.add_user("kim", "admin", "Chosen-password-1") == "Chosen-password-1"
    assert a.identify(authorization=basic("sam", generated))[1].role == "viewer"
    assert a.identify(authorization=basic("KIM", "Chosen-password-1"))[1].role == "admin"
    assert generated not in (tmp_path / "auth.json").read_text()


@pytest.mark.parametrize("name, role, pw, message", [
    ("ADMIN", "viewer", None, "already exists"),
    ("bad name", "viewer", None, "user name is"),
    ("", "viewer", None, "user name is"),
    ("sam", "owner", None, "role must be"),
    ("sam", "viewer", "short", "at least 10"),
])
def test_bad_new_users_are_refused(tmp_path, caplog, name, role, pw, message):
    a, _ = first_run(tmp_path, caplog)
    with pytest.raises(ValueError, match=message):
        a.add_user(name, role, pw)


def test_the_last_admin_cannot_be_removed_or_demoted(tmp_path, caplog):
    a, _ = first_run(tmp_path, caplog)
    a.add_user("sam", "viewer")
    with pytest.raises(ValueError, match="only admin"):
        a.delete_user("Admin")
    with pytest.raises(ValueError, match="only admin"):
        a.set_role("admin", "viewer")
    a.set_role("sam", "admin")
    a.delete_user("ADMIN")
    assert [u["name"] for u in a.users()] == ["sam"]


def test_sessions_work_and_end_with_the_password_or_the_account(tmp_path, caplog):
    a, pw = first_run(tmp_path, caplog)
    a.add_user("sam", "viewer")
    admin, sam = a.session_for("ADMIN"), a.session_for("sam")
    assert a.identify(cookie=admin)[1] == auth.Identity("admin", "admin", "session")
    assert a.identify(cookie=sam)[1].role == "viewer"
    assert status(a, cookie=admin[:-1] + ("0" if admin[-1] != "0" else "1")) == 401   # tampered
    forged = base64.urlsafe_b64encode(b"sam|9999999999").decode() + "." + admin.split(".")[1]
    assert status(a, cookie=forged) == 401
    a.set_password("admin")
    assert status(a, cookie=admin) == 401 and status(a, cookie=sam) == 200
    a.delete_user("sam")
    assert status(a, cookie=sam) == 401


def test_sessions_expire(tmp_path, caplog, monkeypatch):
    a, _ = first_run(tmp_path, caplog)
    cookie = a.session_for("admin")
    real = auth.time.time
    monkeypatch.setattr(auth.time, "time", lambda: real() + auth.SESSION_DAYS * 86400 + 5)
    assert status(a, cookie=cookie) == 401


def test_a_role_change_applies_to_an_open_session(tmp_path, caplog):
    a, _ = first_run(tmp_path, caplog)
    a.add_user("sam", "admin")
    cookie = a.session_for("sam")
    a.set_role("sam", "viewer")
    assert a.identify(cookie=cookie)[1].role == "viewer"


# ---------------------------------------------------------------- API keys

def test_api_keys_are_shown_once_stored_hashed_and_revocable(tmp_path, caplog):
    a, _ = first_run(tmp_path, caplog)
    made = a.add_key("Home Assistant sensor", "viewer")
    token = made["token"]
    assert token.startswith("wood_") and len(token) > 40 and token not in (tmp_path / "auth.json").read_text()
    assert a.identify(authorization="Bearer " + token)[1] == auth.Identity("Home Assistant sensor", "viewer", "key")
    assert a.identify(api_key=token)[1].via == "key"
    listed = a.keys()
    assert [k["name"] for k in listed] == ["Home Assistant sensor"] and "hash" not in listed[0] and "token" not in listed[0]
    assert listed[0]["last_used"]
    assert a.add_key("agent", "admin")["token"] != token
    a.delete_key(made["id"])
    assert status(a, authorization="Bearer " + token) == 401
    with pytest.raises(ValueError):
        a.add_key("", "viewer")
    with pytest.raises(ValueError):
        a.add_key("x", "root")


# ---------------------------------------------------------------- the reset command

def run_cli(tmp_path, monkeypatch, capsys, args, env=None):
    monkeypatch.setenv("WOOD_DATA", str(tmp_path))
    monkeypatch.delenv("WOOD_AUTH", raising=False)
    if env:
        monkeypatch.setenv("WOOD_AUTH", env)
    code = password.main(args)
    out = capsys.readouterr()
    found = re.search(r"password: (\S+)", out.out)
    return code, found.group(1) if found else None, out


def test_reset_command_replaces_the_password_without_a_restart(tmp_path, caplog, capsys, monkeypatch):
    a, old = first_run(tmp_path, caplog)
    cookie = a.session_for("admin")
    code, new, _ = run_cli(tmp_path, monkeypatch, capsys, [])
    assert code == 0 and new != old
    assert status(a, authorization=basic("admin", old)) == 401 and status(a, authorization=basic("admin", new)) == 200
    assert status(a, cookie=cookie) == 401


def test_reset_command_for_another_user_and_for_a_missing_one(tmp_path, caplog, capsys, monkeypatch):
    a, _ = first_run(tmp_path, caplog)
    a.add_user("Sam", "viewer")
    code, new, _ = run_cli(tmp_path, monkeypatch, capsys, ["--user", "sam"])
    assert code == 0 and a.identify(authorization=basic("sam", new))[1].role == "viewer"
    code, new, _ = run_cli(tmp_path, monkeypatch, capsys, ["--user", "rescue"])
    assert code == 0 and a.identify(authorization=basic("rescue", new))[1].role == "admin"


def test_reset_command_recreates_admin_when_there_is_no_account_file(tmp_path, capsys, monkeypatch):
    code, new, _ = run_cli(tmp_path, monkeypatch, capsys, [])
    assert code == 0 and Auth(str(tmp_path)).login("admin", new)[0] == 200


def test_reset_command_with_a_typed_password(tmp_path, capsys, monkeypatch):
    typed = iter(["Correct-Horse-9", "Correct-Horse-9", "short", "Long-enough-1", "Different-one-2"])
    monkeypatch.setattr(password.getpass, "getpass", lambda prompt: next(typed))
    code, _, out = run_cli(tmp_path, monkeypatch, capsys, ["--set"])
    assert code == 0 and "Correct-Horse-9" not in out.out
    a = Auth(str(tmp_path))
    assert a.login("ADMIN", "Correct-Horse-9")[0] == 200 and a.login("admin", "correct-horse-9")[0] == 401
    assert run_cli(tmp_path, monkeypatch, capsys, ["--set"])[0] == 1        # too short
    assert run_cli(tmp_path, monkeypatch, capsys, ["--set"])[0] == 1        # the two entries differ
    assert a.login("admin", "Correct-Horse-9")[0] == 200


def test_reset_command_explains_when_the_login_is_off(tmp_path, capsys, monkeypatch):
    code, _, out = run_cli(tmp_path, monkeypatch, capsys, [], env="off")
    assert code == 1 and "WOOD_AUTH" in out.err and not (tmp_path / "auth.json").exists()
