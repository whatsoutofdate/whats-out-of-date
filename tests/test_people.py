"""A person's details, and e-mail sent to each person at their own address in their own view."""
import json

import pytest

from app import auth as authmod
from app import configfiles, notify, themes
from app.auth import Auth
from tests.test_web import H, web  # noqa: F401  (web is a fixture)
from tests.test_web import signed_in as log_in

CONFIG = """
    settings:
      base_url: http://wood.example.lan
      notify:
        email: {host: mail.example.com, to: shared@example.com, immediate: [cve]}
    items:
      - {name: Router, preset: manual, group: Network}
      - {name: Camera, preset: manual, group: Home}
"""


def person(name, email="", digest=False, alerts=False, first=""):
    return {"name": name, "role": "viewer", "fixed": False, "first": first, "last": "", "email": email,
            "mail": {"digest": digest, "alerts": alerts}}


@pytest.fixture
def outbox(monkeypatch):
    sent = []

    def send(cfg, subject, text, html="", account=None):
        to = cfg["to"] if isinstance(cfg["to"], list) else [cfg["to"]]
        if "broken@example.com" in to:
            raise ValueError("the server refused it")
        sent.append({"to": to, "subject": subject, "text": text, "html": html})
    monkeypatch.setattr(notify, "send_email", send)
    return sent


def news(e, item_id, title, kind="cve", severity="HIGH", kev=0):
    e.db.x("INSERT INTO events(key,kind,item_id,title,detail,severity,kev,created_at,digested) VALUES(?,?,?,?,'',?,?,'2027-01-01',0)",
           (title, kind, item_id, title, severity, kev))
    return {"kind": kind, "title": title, "severity": severity, "kev": kev, "item_id": item_id}


# ---------------------------------------------------------------- the details kept about a person

def test_a_persons_details_are_kept_and_shown_without_the_password(tmp_path):
    a = Auth(str(tmp_path))
    a.add_user("vera", "viewer")
    a.set_profile("vera", first="  Vera ", last="de  Wit", email=" vera@example.com ", digest=True)
    assert a.user("vera") == {"name": "vera", "role": "viewer", "fixed": False, "first": "Vera", "last": "de Wit",
                              "email": "vera@example.com", "mail": {"digest": True, "alerts": False}}
    a.set_profile("VERA", alerts=True)                     # one thing changed, the rest kept
    assert a.user("vera")["mail"] == {"digest": True, "alerts": True} and a.user("vera")["first"] == "Vera"
    assert "salt" not in json.dumps(a.users()) and "hash" not in json.dumps(a.users())
    again = Auth(str(tmp_path))                            # it is in the file, not only in memory
    assert again.user("vera")["email"] == "vera@example.com"


def test_an_account_from_before_there_were_details_reads_as_empty(tmp_path):
    a = Auth(str(tmp_path))
    a.add_user("old", "viewer")
    stored = json.load(open(authmod.path(str(tmp_path))))
    assert all(k not in stored["users"][-1] for k in ("first", "email", "mail"))
    assert a.user("old") == {"name": "old", "role": "viewer", "fixed": False, "first": "", "last": "", "email": "",
                             "mail": {"digest": False, "alerts": False}}


@pytest.mark.parametrize("address", ["not-an-address", "a@b", "two words@example.com", "a@example.com, b@example.com",
                                     "a@example.com\nBcc: b@example.com", "a@example.com\rX: y", "<a@example.com>",
                                     "Vera <a@example.com>", "a@example.com;b@example.com", "x" * 250 + "@example.com"])
def test_an_address_that_could_add_a_header_or_a_second_reader_is_refused(tmp_path, address):
    a = Auth(str(tmp_path))
    a.add_user("vera", "viewer")
    with pytest.raises(ValueError, match="e-mail address"):
        a.set_profile("vera", email=address)
    assert a.user("vera")["email"] == ""


def test_space_around_an_address_is_trimmed_off(tmp_path):
    a = Auth(str(tmp_path))
    a.add_user("vera", "viewer")
    a.set_profile("vera", email="  vera@example.com\n")
    assert a.user("vera")["email"] == "vera@example.com"


def test_details_are_checked(tmp_path):
    a = Auth(str(tmp_path))
    a.add_user("vera", "viewer")
    with pytest.raises(ValueError, match="first name"):
        a.set_profile("vera", first="<b>Vera</b>")
    with pytest.raises(ValueError, match="surname"):
        a.set_profile("vera", last="x" * 61)
    with pytest.raises(ValueError, match="give an e-mail address"):
        a.set_profile("vera", digest=True)
    with pytest.raises(ValueError, match="no user"):
        a.set_profile("nobody", first="No")
    a.set_profile("vera", email="vera@example.com", alerts=True)
    with pytest.raises(ValueError, match="give an e-mail address"):    # taking the address away while mail is on
        a.set_profile("vera", email="")
    a.set_profile("vera", email="", alerts=False)
    assert a.user("vera")["email"] == "" and a.user("vera")["mail"]["alerts"] is False


def test_the_wood_auth_account_keeps_no_details(tmp_path):
    a = Auth(str(tmp_path), "boss:a-long-password")
    assert a.users()[0]["email"] == "" and a.users()[0]["fixed"]
    with pytest.raises(ValueError, match="WOOD_AUTH"):
        a.set_profile("boss", email="boss@example.com")


def test_only_an_admin_changes_details_and_the_page_never_gets_a_hash(web):
    main, new, pw = web()
    c = log_in(new, "admin", pw)
    r = c.post("/api/users", headers=H, json={"name": "vera", "password": "a-long-password", "first": "Vera", "email": "vera@example.com"})
    assert r.status_code == 200
    r = c.patch("/api/users/vera", headers=H, json={"last": "de Wit", "digest": True})
    assert r.status_code == 200
    listed = c.get("/api/users").json()
    assert listed[-1] == {"name": "vera", "role": "viewer", "fixed": False, "first": "Vera", "last": "de Wit",
                          "email": "vera@example.com", "mail": {"digest": True, "alerts": False}}
    assert "hash" not in c.get("/api/users").text and "salt" not in c.get("/api/users").text
    assert c.patch("/api/users/vera", headers=H, json={"email": "nope"}).status_code == 400
    v = log_in(new, "vera", "a-long-password")
    assert v.get("/api/users").status_code == 403
    assert v.patch("/api/users/vera", headers=H, json={"first": "Other"}).status_code == 403
    assert v.patch("/api/users/admin", headers=H, json={"email": "vera@example.com", "alerts": True}).status_code == 403
    assert main.auth.user("admin")["email"] == ""


def test_a_new_user_with_a_bad_address_is_added_and_the_reason_given(web):
    main, new, pw = web()
    c = log_in(new, "admin", pw)
    r = c.post("/api/users", headers=H, json={"name": "kim", "email": "kim at example"})
    assert r.status_code == 400 and "kim was added, but" in r.json()["detail"]
    assert main.auth.user("kim")["email"] == ""


# ---------------------------------------------------------------- each person's own digest

def test_each_person_gets_the_digest_of_their_own_view_in_their_own_theme(load, outbox):
    e = load(CONFIG)
    known, _ = e.themes()
    configfiles.save_view(e.data_dir, "vera", {"hidden": ["Home"], "theme": themes.DARK})
    e.people = lambda: [person("vera", "vera@example.com", digest=True, first="Vera"), person("kim", "kim@example.com"),
                        person("noaddress", "", digest=True)]
    news(e, "router", "CVE-2026-0001 (High) affects Router 1.0")
    news(e, "camera", "CVE-2026-0002 (High) affects Camera 2.0")
    e.send_digest("email")
    assert [m["to"] for m in outbox] == [["shared@example.com"], ["vera@example.com"]]
    shared, vera = outbox
    assert "Camera" in shared["html"] and "CVE-2026-0002" in shared["html"]
    assert "Router" in vera["html"] and "Camera" not in vera["html"] and "CVE-2026-0002" not in vera["html"]
    assert "Camera" not in vera["text"]
    assert "Digest for Vera" in vera["html"] and "Digest for" not in shared["html"]
    dark = themes.colours(known[themes.DARK], known)["bg"]
    assert f'bgcolor="{dark}"' in vera["html"] and f'bgcolor="{dark}"' not in shared["html"]
    assert ">1</div>" in vera["html"]                       # the "tracked" tile counts what she sees
    assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2026-0001"' in vera["html"]


def test_someone_sent_their_own_is_not_also_sent_the_shared_one(load, outbox):
    e = load(CONFIG.replace("to: shared@example.com", "to: [shared@example.com, Vera@Example.com]"))
    e.people = lambda: [person("vera", "vera@example.com", digest=True)]
    e.send_digest("email")
    assert [m["to"] for m in outbox] == [["shared@example.com"], ["vera@example.com"]]


def test_people_are_mailed_when_there_is_no_shared_address(load, outbox):
    e = load(CONFIG.replace("to: shared@example.com, ", ""))
    assert e.channel("email") is None and e.mail_sender()
    e.people = lambda: [person("vera", "vera@example.com", digest=True)]
    e.send_digest("email")
    assert [m["to"] for m in outbox] == [["vera@example.com"]]
    e.people = lambda: []
    with pytest.raises(ValueError, match="no digest channel"):
        e.send_digest("email")


def test_one_bad_address_does_not_stop_the_rest(load, outbox):
    e = load(CONFIG)
    e.people = lambda: [person("bad", "broken@example.com", digest=True), person("vera", "vera@example.com", digest=True)]
    news(e, "router", "Something changed", kind="release")
    e.send_digest("email")
    assert [m["to"] for m in outbox] == [["shared@example.com"], ["vera@example.com"]]
    assert e.db.q("SELECT digested FROM events")[0]["digested"] == 1


def test_a_digest_asked_for_now_goes_to_the_asker_not_to_everyone(load, outbox):
    e = load(CONFIG)
    e.people = lambda: [person("boss", "boss@example.com", digest=True), person("vera", "vera@example.com", digest=True)]
    news(e, "router", "Something changed", kind="release")
    e.send_digest("email", keep=True, only={"boss"})
    assert [m["to"] for m in outbox] == [["shared@example.com"], ["boss@example.com"]]
    assert e.db.q("SELECT digested FROM events")[0]["digested"] == 0


# ---------------------------------------------------------------- each person's own alerts

def test_alerts_go_to_each_person_who_asked_less_what_they_hid(load, outbox):
    e = load(CONFIG)
    e.db.meta_set("baseline_done", "1")
    configfiles.save_view(e.data_dir, "vera", {"hidden": ["Home"]})
    e.people = lambda: [person("vera", "vera@example.com", alerts=True), person("kim", "kim@example.com", alerts=True),
                        person("quiet", "quiet@example.com", digest=True)]
    e._push([news(e, "camera", "CVE-2026-0002 (High) affects Camera 2.0"),
             news(e, "router", "Router 2.0 is available", kind="release", severity="")])
    assert [m["to"] for m in outbox] == [["shared@example.com"], ["kim@example.com"]]      # vera hid the camera's group
    assert "CVE-2026-0002" in outbox[1]["html"] and "Router 2.0" not in outbox[1]["html"]   # immediate: [cve]
    outbox.clear()
    e._push([news(e, "router", "CVE-2026-0003 (High) affects Router 1.0")])
    assert [m["to"] for m in outbox] == [["shared@example.com"], ["vera@example.com"], ["kim@example.com"]]


def test_the_first_inventory_does_not_page_people_for_old_cves(load, outbox):
    e = load(CONFIG)
    e.people = lambda: [person("vera", "vera@example.com", alerts=True)]
    e._push([news(e, "router", "CVE-2020-0001 (High) affects Router 1.0"),
             news(e, "router", "EXPLOITED CVE-2020-0002 in Router 1.0", kev=1)])
    assert [m["to"] for m in outbox] == [["shared@example.com"], ["vera@example.com"]]
    assert "CVE-2020-0002" in outbox[1]["html"] and "CVE-2020-0001" not in outbox[1]["html"]


def test_a_failed_alert_to_one_person_does_not_stop_the_next(load, outbox):
    e = load(CONFIG)
    e.db.meta_set("baseline_done", "1")
    e.people = lambda: [person("bad", "broken@example.com", alerts=True), person("vera", "vera@example.com", alerts=True)]
    e._push([news(e, "router", "CVE-2026-0003 (High) affects Router 1.0")])
    assert [m["to"] for m in outbox] == [["shared@example.com"], ["vera@example.com"]]


# ---------------------------------------------------------------- the buttons on the E-mail page

def test_the_test_mail_goes_to_the_asker_when_there_is_no_shared_address(web, tmp_path, monkeypatch):
    (tmp_path / "config").mkdir(exist_ok=True)
    (tmp_path / "config" / "config.yaml").write_text(
        "settings:\n  notify:\n    email: {host: mail.example.com}\nitems:\n  - {name: Thing, preset: manual}\n")
    main, new, pw = web()
    c = log_in(new, "admin", pw)
    sent = []
    monkeypatch.setattr(notify, "send_email", lambda cfg, subject, text, html="", account=None: sent.append(cfg["to"]))
    d = c.get("/api/config/mail").json()
    assert d["ready"] and not d["has_to"] and d["people"] == []
    r = c.post("/api/test/email", headers=H)
    assert r.status_code == 400 and "no address to send to" in r.json()["detail"]
    main.auth.set_profile("admin", email="boss@example.com", digest=True)
    assert c.get("/api/config/mail").json()["people"] == ["admin"]
    assert c.post("/api/test/email", headers=H).status_code == 200 and sent == ["boss@example.com"]
    main.auth.add_user("vera", "viewer")
    main.auth.set_profile("vera", email="vera@example.com", digest=True)
    assert c.post("/api/test/digest-email", headers=H).status_code == 200
    assert sent == ["boss@example.com", "boss@example.com"]        # vera is not mailed by the button
