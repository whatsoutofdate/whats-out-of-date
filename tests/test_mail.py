"""E-mail from a Microsoft account: the sign-in, keeping the token, and handing a message to Microsoft.
Nothing here touches the network: requests.post is replaced by a stand-in that answers as Microsoft would."""
import base64
import json
import os
import time

import pytest

from app import msmail, notify, validate
from tests.test_web import H, web  # noqa: F401  (web is a fixture)
from tests.test_web import signed_in as log_in

CID = "11111111-2222-3333-4444-555555555555"
CFG = {"via": "microsoft", "client_id": CID, "to": "someone@example.com"}


def id_token(**claims):
    part = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"x.{part}.y"


class Answer:
    def __init__(self, status, body=None):
        self.status_code, self.body = status, body

    def json(self):
        if self.body is None:
            raise ValueError("no body")
        return self.body


class Microsoft:
    """Stands in for requests.post. `answers` are given out in order; every call is recorded."""
    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, url, **kw):
        self.calls.append((url, kw))
        return self.answers.pop(0)


GOOD = {"access_token": "access-1", "refresh_token": "refresh-1", "expires_in": 3600,
        "id_token": id_token(preferred_username="me@outlook.example")}
CODE = {"device_code": "dev-1", "user_code": "ABCD-EFGH", "verification_uri": "https://microsoft.com/devicelogin",
        "expires_in": 900, "interval": 5}


@pytest.fixture
def ms(monkeypatch):
    def use(*answers):
        fake = Microsoft(*answers)
        monkeypatch.setattr(msmail.requests, "post", fake)
        return fake
    return use


def signed_in(tmp_path, ms):
    acct = msmail.Account(str(tmp_path))
    ms(Answer(200, CODE), Answer(200, GOOD))
    acct.start(CFG)
    assert acct.poll()["state"] == "done"
    return acct


# ---------------------------------------------------------------- settings

def test_the_application_id_and_directory_are_checked_before_they_reach_an_address():
    assert msmail.settings(CFG) == (CID, "common")
    assert msmail.settings({**CFG, "tenant": "consumers"})[1] == "consumers"
    assert msmail.settings({**CFG, "tenant": "contoso.onmicrosoft.com"})[1] == "contoso.onmicrosoft.com"
    for bad in ("", "not-an-id", CID + "/x", "../" + CID):
        with pytest.raises(ValueError):
            msmail.settings({**CFG, "client_id": bad})
    for bad in ("a/b", "common/../x", "ten ant", "x?y=1", "#"):
        with pytest.raises(ValueError):
            msmail.settings({**CFG, "tenant": bad})


def test_the_configuration_check_knows_the_two_ways_of_sending():
    def problems(email):
        return validate.check_settings({"notify": {"email": email}})
    assert not problems({"host": "mail.example.com", "to": "a@example.com"})
    assert not problems(CFG)
    assert not problems({"via": "microsoft", "client_id": "", "to": "a@example.com"})     # its secret is not set yet
    assert any("via must be" in p for p in problems({"via": "gmail", "to": "a@example.com"}))
    assert any("client_id" in p for p in problems({**CFG, "client_id": "nope"}))


# ---------------------------------------------------------------- signing in

def test_signing_in_shows_a_code_and_keeps_only_the_renewal_token(tmp_path, ms):
    acct = msmail.Account(str(tmp_path))
    fake = ms(Answer(200, CODE), Answer(400, {"error": "authorization_pending"}), Answer(200, GOOD))
    shown = acct.start(CFG)
    assert shown["user_code"] == "ABCD-EFGH" and shown["verification_uri"] == "https://microsoft.com/devicelogin"
    assert "device_code" not in shown                      # the half that proves who asked stays on the server
    url, kw = fake.calls[0]
    assert url == f"https://login.microsoftonline.com/common/oauth2/v2.0/devicecode"
    assert kw["data"]["client_id"] == CID and "Mail.Send" in kw["data"]["scope"] and "offline_access" in kw["data"]["scope"]
    assert "Mail.Read" not in kw["data"]["scope"]

    assert acct.poll() == {"state": "waiting"}
    assert acct.poll() == {"state": "waiting"} and len(fake.calls) == 2     # too soon: Microsoft is not asked again
    acct.pending["asked"] = 0
    assert acct.poll() == {"state": "done", "account": "me@outlook.example"}
    kept = json.load(open(acct.path))
    assert kept["refresh_token"] == "refresh-1" and kept["account"] == "me@outlook.example"
    assert "access_token" not in kept and "access-1" not in json.dumps(kept)
    status = acct.status(CFG)
    assert status["signed_in"] and status["account"] == "me@outlook.example" and not status["stale"]
    assert "refresh" not in json.dumps(status) and "access-1" not in json.dumps(status)


def test_a_sign_in_page_that_is_not_microsofts_is_never_shown(tmp_path, ms):
    acct = msmail.Account(str(tmp_path))
    ms(Answer(200, {**CODE, "verification_uri": "https://evil.example/login"}))
    assert acct.start(CFG)["verification_uri"] == "https://microsoft.com/devicelogin"
    ms(Answer(200, {**CODE, "verification_uri": "javascript:alert(1)"}))
    assert acct.start(CFG)["verification_uri"] == "https://microsoft.com/devicelogin"


@pytest.mark.parametrize("error,words", [("authorization_declined", "declined"), ("expired_token", "ran out"),
                                         ("invalid_client", "refused")])
def test_a_sign_in_that_fails_says_why_and_keeps_nothing(tmp_path, ms, error, words):
    acct = msmail.Account(str(tmp_path))
    ms(Answer(200, CODE), Answer(400, {"error": error, "error_description": "Something.\r\nTrace ID: 123"}))
    acct.start(CFG)
    r = acct.poll()
    assert r["state"] == "failed" and words in r["detail"] and "Trace" not in r["detail"]
    assert not os.path.exists(acct.path) and acct.pending is None
    assert acct.poll()["state"] == "failed"               # nothing is in progress any more


def test_slow_down_makes_it_wait_longer_and_a_network_blip_keeps_the_code(tmp_path, ms, monkeypatch):
    acct = msmail.Account(str(tmp_path))
    ms(Answer(200, CODE), Answer(400, {"error": "slow_down"}))
    acct.start(CFG)
    assert acct.poll() == {"state": "waiting"} and acct.pending["interval"] == 10

    def down(url, **kw):
        raise msmail.requests.ConnectionError("no route")
    monkeypatch.setattr(msmail.requests, "post", down)
    acct.pending["asked"] = 0
    r = acct.poll()
    assert r["state"] == "waiting" and acct.pending is not None


def test_a_code_that_ran_out_is_dropped_without_asking_microsoft(tmp_path, ms):
    acct = msmail.Account(str(tmp_path))
    fake = ms(Answer(200, CODE))
    acct.start(CFG)
    acct.pending["expires"] = time.time() - 1
    assert acct.poll()["state"] == "failed" and len(fake.calls) == 1
    assert acct.status(CFG)["waiting"] is None


def test_microsoft_refusing_to_start_is_reported(tmp_path, ms):
    acct = msmail.Account(str(tmp_path))
    ms(Answer(400, {"error": "unauthorized_client", "error_description": "The client does not exist."}))
    with pytest.raises(ValueError, match="would not start a sign-in: The client does not exist"):
        acct.start(CFG)


# ---------------------------------------------------------------- sending

def test_a_message_is_handed_to_microsoft_with_the_signed_in_sender(tmp_path, ms):
    acct = signed_in(tmp_path, ms)
    fake = ms(Answer(202))
    notify.send_email({**CFG, "from": "someone-else@example.com"}, "Hello", "Plain text", "<p>Rich</p>", account=acct)
    url, kw = fake.calls[0]
    assert url == "https://graph.microsoft.com/v1.0/me/sendMail"
    assert kw["headers"] == {"Authorization": "Bearer access-1", "Content-Type": "text/plain"}
    sent = base64.b64decode(kw["data"]).decode()
    assert "From: me@outlook.example" in sent and "someone-else" not in sent
    assert "To: someone@example.com" in sent and "Subject: Hello" in sent and "Plain text" in sent
    assert base64.b64encode(b"<p>Rich</p>\n").decode() in sent        # the page travels as base64


def test_a_spent_access_token_is_renewed_and_the_new_renewal_token_kept(tmp_path, ms):
    acct = signed_in(tmp_path, ms)
    acct.access = ("", 0.0)
    fake = ms(Answer(200, {"access_token": "access-2", "refresh_token": "refresh-2", "expires_in": 3600}), Answer(202))
    notify.send_email(CFG, "Hello", "Text", account=acct)
    url, kw = fake.calls[0]
    assert url.endswith("/common/oauth2/v2.0/token")
    assert kw["data"]["grant_type"] == "refresh_token" and kw["data"]["refresh_token"] == "refresh-1"
    assert fake.calls[1][1]["headers"]["Authorization"] == "Bearer access-2"
    assert json.load(open(acct.path))["refresh_token"] == "refresh-2"


def test_an_access_token_withdrawn_early_is_replaced_once(tmp_path, ms):
    acct = signed_in(tmp_path, ms)
    fake = ms(Answer(401, {"error": {"code": "InvalidAuthenticationToken"}}),
              Answer(200, {"access_token": "access-2", "refresh_token": "refresh-2", "expires_in": 3600}), Answer(202))
    acct.send(CFG, _message())
    assert [c[0].rsplit("/", 1)[1] for c in fake.calls] == ["sendMail", "token", "sendMail"]


def _message():
    from email.message import EmailMessage
    m = EmailMessage()
    m["Subject"], m["To"] = "s", "a@example.com"
    m.set_content("t")
    return m


def test_a_refused_message_is_an_error_with_microsofts_reason(tmp_path, ms):
    acct = signed_in(tmp_path, ms)
    ms(Answer(403, {"error": {"code": "ErrorAccessDenied", "message": "Access is denied."}}))
    with pytest.raises(ValueError, match=r"did not accept the message \(HTTP 403\): Access is denied"):
        acct.send(CFG, _message())


def test_a_sign_in_microsoft_no_longer_accepts_asks_for_a_new_one(tmp_path, ms):
    acct = signed_in(tmp_path, ms)
    acct.access = ("", 0.0)
    ms(Answer(400, {"error": "invalid_grant", "error_description": "The refresh token has expired."}))
    with pytest.raises(ValueError, match="no longer accepted.*Sign in again under Settings > Email"):
        acct.send(CFG, _message())


def test_nothing_is_sent_without_a_sign_in_or_for_another_app_registration(tmp_path, ms):
    acct = msmail.Account(str(tmp_path))
    fake = ms()
    with pytest.raises(ValueError, match="No Microsoft account is signed in"):
        notify.send_email(CFG, "s", "t", account=acct)
    with pytest.raises(ValueError, match="no Microsoft account was given"):
        notify.send_email(CFG, "s", "t")
    acct = signed_in(tmp_path, ms)
    acct.access = ("", 0.0)
    other = {**CFG, "client_id": "99999999-2222-3333-4444-555555555555"}
    fake = ms()
    with pytest.raises(ValueError, match="different app registration"):
        acct.send(other, _message())
    assert fake.calls == [] and acct.status(other)["stale"]


def test_signing_out_deletes_the_token(tmp_path, ms):
    acct = signed_in(tmp_path, ms)
    assert acct.forget() and not os.path.exists(acct.path)
    assert not acct.forget() and not acct.status(CFG)["signed_in"]


def test_an_unused_sign_in_is_renewed_after_a_week_and_not_before(tmp_path, ms):
    acct = signed_in(tmp_path, ms)
    fake = ms()
    assert acct.keep_fresh(CFG) is False and fake.calls == []
    kept = acct.load()
    kept["renewed_at"] = "2020-01-01T00:00:00Z"
    acct._save(kept)
    fake = ms(Answer(200, {"access_token": "access-3", "refresh_token": "refresh-3", "expires_in": 3600}))
    assert acct.keep_fresh(CFG) is True
    assert acct.load()["refresh_token"] == "refresh-3" and acct.load()["renewed_at"] > "2026"
    assert msmail.Account(str(tmp_path / "empty")).keep_fresh(CFG) is False


# ---------------------------------------------------------------- the engine and the web app

def test_the_email_channel_counts_as_set_up_either_way(load):
    e = load("""
        settings:
          notify:
            email: {via: microsoft, client_id: 11111111-2222-3333-4444-555555555555, to: a@example.com}
        items: []
    """)
    assert e.channel("email")["via"] == "microsoft"
    e = load("settings:\n  notify:\n    email: {via: microsoft, to: a@example.com}\nitems: []\n")
    assert e.channel("email") is None
    e = load("settings:\n  notify:\n    email: {host: mail.example.com, to: a@example.com}\nitems: []\n")
    assert e.channel("email")["host"] == "mail.example.com"


def test_ordinary_mail_servers_still_work_as_before(monkeypatch):
    seen = {}

    class Server:
        def __init__(self, host, port, **kw):
            seen["where"] = (host, port)
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def starttls(self, **kw): seen["tls"] = True
        def login(self, user, pw): seen["login"] = (user, pw)
        def send_message(self, msg): seen["from"], seen["to"] = msg["From"], msg["To"]

    monkeypatch.setattr(notify.smtplib, "SMTP", Server)
    notify.send_email({"host": "mail.example.com", "username": "u@example.com", "password": "p", "to": "a@example.com"}, "s", "t")
    assert seen == {"where": ("mail.example.com", 587), "tls": True, "login": ("u@example.com", "p"),
                    "from": "u@example.com", "to": "a@example.com"}
    seen.clear()
    notify.send_email({"host": "relay.example.lan", "port": 25, "from": "wood@example.lan", "to": "a@example.com"}, "s", "t")
    assert seen == {"where": ("relay.example.lan", 25), "from": "wood@example.lan", "to": "a@example.com"}


MS_CONFIG = ("settings:\n  notify:\n    email: {via: microsoft, client_id: 11111111-2222-3333-4444-555555555555, "
             "to: a@example.com}\nitems:\n  - {name: Thing, preset: manual}\n")


def test_the_email_page_signs_in_sends_a_test_and_signs_out(web, tmp_path, monkeypatch):
    (tmp_path / "config").mkdir(exist_ok=True)
    (tmp_path / "config" / "config.yaml").write_text(MS_CONFIG)
    main, new, pw = web()
    c = log_in(new, "admin", pw)
    d = c.get("/api/config/mail").json()
    assert d["via"] == "microsoft" and d["ready"] and not d["microsoft"]["signed_in"] and d["microsoft"]["has_client_id"]

    fake = Microsoft(Answer(200, CODE), Answer(200, GOOD), Answer(202), Answer(202))
    monkeypatch.setattr(msmail.requests, "post", fake)
    r = c.post("/api/config/mail/microsoft/sign-in", headers=H)
    assert r.status_code == 200 and r.json()["user_code"] == "ABCD-EFGH" and "device_code" not in r.text
    r = c.post("/api/config/mail/microsoft/sign-in/check", headers=H)
    assert r.json() == {"state": "done", "account": "me@outlook.example"}
    text = c.get("/api/config/mail").text
    assert "me@outlook.example" in text and "refresh-1" not in text and "access-1" not in text

    assert c.post("/api/test/email", headers=H).status_code == 200
    assert fake.calls[-1][0].endswith("/me/sendMail")

    # "Send the digest now": by e-mail only, in the dashboard's layout, and the list of what has happened
    # since the last digest is left for the scheduled one
    import email
    from email import policy
    main.engine.db.x("INSERT INTO events(key,kind,item_id,title,detail,severity,kev,created_at,digested) "
                     "VALUES('k','release','x','Something changed','','',0,'2027-01-01',0)")
    before = len(fake.calls)
    r = c.post("/api/test/digest-email", headers=H)
    assert r.status_code == 200, r.text
    assert len(fake.calls) == before + 1 and fake.calls[-1][0].endswith("/me/sendMail")
    got = email.message_from_bytes(base64.b64decode(fake.calls[-1][1]["data"]), policy=policy.default)
    assert got["Subject"].startswith("What's Out of Date digest:")
    page = got.get_body(("html",)).get_content()
    assert "Something changed" in page and "<!--[if mso]>" in page and 'bgcolor="' in page
    assert main.engine.db.q("SELECT digested FROM events WHERE key='k'")[0]["digested"] == 0

    assert c.delete("/api/config/mail/microsoft", headers=H).status_code == 200
    assert c.delete("/api/config/mail/microsoft", headers=H).status_code == 404
    r = c.post("/api/test/email", headers=H)
    assert r.status_code == 502 and "No Microsoft account is signed in" in r.json()["detail"]


def test_only_an_admin_sees_or_changes_the_email_sign_in(web, tmp_path):
    (tmp_path / "config").mkdir(exist_ok=True)
    (tmp_path / "config" / "config.yaml").write_text(MS_CONFIG)
    main, new, pw = web()
    admin = log_in(new, "admin", pw)
    assert admin.post("/api/users", json={"name": "vera", "role": "viewer", "password": "long-enough-password-1"}, headers=H).status_code == 200
    vera = log_in(new, "vera", "long-enough-password-1")
    assert vera.get("/api/config/mail").status_code == 403
    assert vera.post("/api/config/mail/microsoft/sign-in", headers=H).status_code == 403
    assert vera.delete("/api/config/mail/microsoft", headers=H).status_code == 403
    assert new().get("/api/config/mail").status_code == 401


def test_the_sign_in_endpoints_refuse_when_mail_goes_to_a_mail_server(web):
    main, new, pw = web()
    c = log_in(new, "admin", pw)
    d = c.get("/api/config/mail").json()
    assert d["via"] == "smtp" and not d["set_up"] and "microsoft" not in d
    assert c.post("/api/config/mail/microsoft/sign-in", headers=H).status_code == 409


def test_the_settings_page_has_the_email_section():
    page = open(os.path.join(os.path.dirname(msmail.__file__), "static", "settings.html"), encoding="utf-8").read()
    menu = open(os.path.join(os.path.dirname(msmail.__file__), "static", "menu.js"), encoding="utf-8").read()
    assert 'id="s-mail"' in page and '["mail", "E-mail"]' in menu and "mail: loadMail" in page
    assert "via: microsoft" in page and "smtp.gmail.com" in page


def test_the_message_reaches_microsoft_intact():
    """A long, mostly plain page used to go out "quoted-printable" with bare LF line ends, and arrived
    with stray "=" signs and letters missing."""
    import base64
    import email
    from email import policy
    from email.message import EmailMessage
    page = "<div>" + "<td style=\"padding:12px 14px\">6.5 \u2192 6.7 \u00b7 released</td>" * 300 + "</div>"
    sent = {}

    class Account(msmail.Account):
        def token(self, cfg):
            return "t"

        def sender(self):
            return "me@example.com"

    class Answer:
        status_code = 202

    def post(url, data=None, headers=None, **more):
        sent["body"] = base64.b64decode(data)
        return Answer()

    old, msmail._post = msmail._post, post
    try:
        notify.send_email({"via": "microsoft", "client_id": "x", "to": "you@example.com"}, "s", "plain \u00b7 text", page,
                          account=Account("."))
    finally:
        msmail._post = old
    raw = sent["body"]
    assert b"\n" not in raw.replace(b"\r\n", b"")            # every line ends CR LF
    assert max(len(line) for line in raw.split(b"\r\n")) <= 78
    got = email.message_from_bytes(raw, policy=policy.default)
    html = got.get_body(("html",))
    assert html["Content-Transfer-Encoding"] == "base64"
    assert html.get_content().strip() == page
    assert got.get_body(("plain",)).get_content().strip() == "plain \u00b7 text"
