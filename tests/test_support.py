"""Support states: supported, maintenance mode and end of life, from endoflife.date and, for the few
components a distro keeps patched after upstream stops, from the package the binary came from.
Upstream answers and probe output are canned: nothing here touches the network."""
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

from app import db, notify, sources, transport

SCRIPTS = Path(__file__).resolve().parent.parent / "host-scripts"


def rel(name, eol_from, is_eol, **more):
    return {"name": name, "eolFrom": eol_from, "isEol": is_eol, "latest": {"name": name}, **more}


def products():
    """endoflife.date as of December 2026, cut down to the fields that matter."""
    return {
        "debian": [
            rel("13", "2030-06-30", False, isEoas=False, eoasFrom="2028-08-09", isMaintained=True),
            rel("12", "2028-06-30", False, isEoas=True, eoasFrom="2026-06-10", isMaintained=True),
            rel("11", "2026-08-31", True, isEoas=True, isMaintained=True, isEoes=False, eoesFrom="2031-06-30"),
            rel("10", "2024-06-30", True, isEoas=True, isMaintained=True, isEoes=False, eoesFrom="2029-06-30"),
        ],
        "ubuntu": [
            rel("24.04", "2029-05-31", False, isEoas=False, isEoes=False, eoesFrom="2036-05-31"),
            rel("20.04", "2025-05-31", True, isEoas=True, isMaintained=True, isEoes=False, eoesFrom="2030-05-31"),
        ],
        "openssl": [
            rel("3.5", "2030-04-08", False),                                   # no isEoas at all
            rel("3.0", "2026-09-07", True, isEoas=None, isMaintained=True),    # paid support goes on
        ],
        "alpine-linux": [rel("3.21", "2026-11-01", False), rel("3.20", "2026-04-01", False, isEoas=None)],
        "nodejs": [rel("22", "2027-04-30", False, isEoas=True), rel("18", "2025-04-30", True, isEoas=True, isMaintained=True)],
        "python": [rel("3.13", "2029-10-31", False, isEoas=False), rel("3.9", "2025-10-31", True, isEoas=True)],
    }


OS_RELEASE = 'PRETTY_NAME="x"\nID={id}\nVERSION_ID="{version}"\n'
ORIGIN = "PACKAGED=yes\nPACKAGE={package}\nSOURCE={package}\nVERSION={version}\nBINARY=/usr/bin/{package}\nOS_VERSION_ID=\"{os_version}\"\nOS_ID={os_id}\n"


def origin(version, os_id="debian", os_version="13", package="openssl"):
    return ORIGIN.format(package=package, version=version, os_id=os_id, os_version=os_version)


class FakeSSH:
    """Answers the commands a check sends. `origin` is the origin probe's answer, or an exception to raise."""

    def __init__(self, origin="", os=("debian", "13"), openssl="3.0.22", node="18.20.4", python="3.9.2"):
        self.cfg, self.sent, self.origin = {}, [], origin
        self.answers = {"openssl version": f"OpenSSL {openssl} 16 Sep 2025", "node --version": f"v{node}",
                        "python3 --version": f"Python {python}",
                        "cat /etc/os-release": OS_RELEASE.format(id=os[0], version=os[1])}

    def run(self, host, command, timeout=30):
        self.sent.append(command)
        if "sh -c" in command or " origin " in command:
            if isinstance(self.origin, Exception):
                raise self.origin
            return self.origin
        return next(text for key, text in self.answers.items() if key in command)

    def probes(self):
        return [c for c in self.sent if "sh -c" in c or " origin " in c]

    def close(self):
        pass


def context(ssh=None, data=None):
    ctx = sources.Ctx({}, {}, ".")
    data = data or products()
    ctx.get_json = lambda url, headers=None: {"result": {"releases": data[url.rsplit("/", 1)[1]]}}
    ctx.ssh = ssh or FakeSSH()
    return ctx


CONFIG = """
    items:
      - name: App
        preset: manual
        version: "1.0"
        host: h
        container: app
        components: [{components}]
    """


def checked(load, components, ssh=None, data=None, engine=None):
    """Load an item with these components, run one check, and return (engine, rows by component, events, ssh)."""
    e = engine or load(CONFIG.format(components=", ".join("{name: %s, cve: false}" % c for c in components)))
    assert e.config_error == ""
    ctx, bucket = context(ssh, data), []
    for item in e.items:
        e.check_item(item, ctx, {}, bucket)
    rows = {r["component"]: r for r in e.list_items() if r["parent"]}
    return e, rows, bucket, ctx.ssh


# ---------------------------------------------------------------- a paid plan the app itself reports

def test_a_plan_reported_by_the_app_is_kept_without_calling_it_maintenance_or_end_of_life(load, monkeypatch):
    e = load("""
        items:
          - {name: Blue Iris, preset: blueiris, url: "http://bi.test:81", username: wood, password: s3cret}
        """)
    assert e.config_error == ""
    item = e.items[0]
    found = {"version": "6.1.9.3", "mode": "version",
             "vendor_latest": {"version": "6.1.9.9", "date": "2026-12-26", "url": "https://example.org/log"},
             "plan": {"until": "2026-12-31", "ended": False, "note": "The plan runs until 2026-12-31."},
             "notes": ["Newest stable release: 6.1.9.1 (2026-12-21)", "News from Blue Iris: <b>hello</b>"]}
    monkeypatch.setattr(sources, "detect", lambda item, row, ctx: dict(found))
    monkeypatch.setattr(sources, "_latest_one", lambda spec, found, ctx: {"version": "6.1.9.5", "date": "2026-12-20", "url": "u"})
    bucket = []
    e.check_item(item, context(), {}, bucket)
    row = e.list_items()[0]
    assert (row["support"], row["support_until"], row["support_note"], row["eol"]) == ("supported", "2026-12-31", "The plan runs until 2026-12-31.", 0)
    assert (row["status"], row["latest"], row["latest_date"]) == ("outdated", "6.1.9.9", "2026-12-26")   # what the app named wins
    assert e.summary()["maintenance"] == 0 and e.summary()["eol"] == 0
    assert row["app_notes"] == "Newest stable release: 6.1.9.1 (2026-12-21)\nNews from Blue Iris: <b>hello</b>"   # kept as text

    found["plan"] = {"until": "2026-12-29", "ended": True, "note": "The plan ended on 2026-12-29."}
    e.check_item(item, context(), {}, bucket)
    row = e.list_items()[0]
    assert (row["support"], row["support_until"], row["support_note"], row["eol"]) == ("", "2026-12-29", "The plan ended on 2026-12-29.", 0)
    assert {kind for kind in (ev["kind"] for ev in bucket)} <= {"release"}          # never an eol or maintenance event

    del found["plan"], found["notes"]                                               # no longer reported: nothing stale is left
    e.check_item(item, context(), {}, bucket)
    row = e.list_items()[0]
    assert (row["support"], row["support_until"], row["support_note"], row["app_notes"]) == ("", "", "", "")


# ---------------------------------------------------------------- endoflife.date alone

@pytest.mark.parametrize("product, version, support, until", [
    ("debian", "13", "supported", "2030-06-30"),
    ("debian", "12", "maintenance", "2028-06-30"),
    ("debian", "11", "eol", "2026-08-31"),      # isEoes false (paid support still runs) is not maintenance
    ("debian", "10", "eol", "2024-06-30"),      # isMaintained true, and still end of life
    ("openssl", "3.0.22", "eol", "2026-09-07"),
    ("openssl", "3.5.1", "supported", "2030-04-08"),         # isEoas missing: not ended
    ("alpine-linux", "3.20.3", "supported", "2026-04-01"),   # isEoas null: not ended
    ("ubuntu", "24.04", "supported", "2029-05-31"),
])
def test_support_comes_from_end_of_life_and_end_of_active_support(product, version, support, until):
    info = sources.eol_info(product, version, context())
    assert (info["support"], info["support_until"]) == (support, until)
    assert info["is_eol"] == (support == "eol")


def test_a_version_outside_every_cycle_has_no_support_state():
    assert "support" not in sources.eol_info("debian", "9", context())


def test_an_os_in_maintenance_mode_is_stored_as_such_and_is_not_end_of_life(load):
    for release, support, eol in (("13", "supported", 0), ("12", "maintenance", 0), ("10", "eol", 1)):
        e, rows, events, _ = checked(load, ["os"], FakeSSH(os=("debian", release)))
        row = rows["os"]
        assert (row["support"], row["eol"], row["cycle"]) == (support, eol, release), release
        assert [ev["kind"] for ev in events if ev["kind"] != "updated"] == (["eol"] if eol else [])
        assert e.summary()["maintenance"] == (support == "maintenance") and e.summary()["eol"] == 0
    assert row["support_until"] == "2024-06-30" and row["support_note"] == ""


# ---------------------------------------------------------------- components a distro maintains

def test_openssl_from_a_debian_12_package_is_in_maintenance_even_when_the_image_says_debian_13(load):
    e, rows, events, ssh = checked(load, ["openssl"], FakeSSH(origin("3.0.22-1~deb12u2", "debian", "13")))
    row = rows["openssl"]
    assert (row["support"], row["support_until"], row["eol"]) == ("maintenance", "2028-06-30", 0)
    assert row["eol_date"] == "2026-09-07" and row["cycle"] == "3.0"     # upstream's own date is kept
    assert row["support_note"] == "Upstream ended 2026-09-07. Security fixes from Debian 12 (package 3.0.22-1~deb12u2)."
    assert events == [] and len(ssh.probes()) == 1
    s = e.summary()
    assert (s["maintenance"], s["eol"], s["components_at_risk"]) == (1, 0, 0)


def test_openssl_from_an_ubuntu_package_follows_the_ubuntu_release(load):
    ssh = FakeSSH(origin("3.0.13-0ubuntu3.5", "ubuntu", "24.04"), openssl="3.0.13")
    row = checked(load, ["openssl"], ssh)[1]["openssl"]
    assert (row["support"], row["support_until"]) == ("maintenance", "2029-05-31")
    assert "Ubuntu 24.04 (package 3.0.13-0ubuntu3.5)" in row["support_note"]


def test_only_the_listed_components_are_ever_asked_where_they_came_from(load):
    ssh = FakeSSH(origin("18.20.4-0ubuntu1", "ubuntu", "24.04", "nodejs"), os=("ubuntu", "24.04"))
    _, rows, events, ssh = checked(load, ["node", "os"], ssh)
    assert (rows["node"]["support"], rows["node"]["eol"]) == ("eol", 1) and rows["os"]["support"] == "supported"
    assert ssh.probes() == [] and [ev["kind"] for ev in events] == ["eol"]
    with pytest.raises(ValueError, match="no origin probe"):
        transport.origin_command("node", "h", None, "app", None, {})


def test_a_supported_branch_is_never_probed(load):
    _, rows, _, ssh = checked(load, ["openssl"], FakeSSH(origin("3.5.1-1"), openssl="3.5.1"))
    assert rows["openssl"]["support"] == "supported" and ssh.probes() == []


@pytest.mark.parametrize("answer", [
    "PACKAGED=no\nBINARY=/usr/local/bin/openssl\nOS_ID=debian\nOS_VERSION_ID=\"12\"\n",   # compiled by hand
    "PACKAGED=no\nBINARY=/usr/bin/openssl\nOS_ID=alpine\nOS_VERSION_ID=3.20.3\n",          # Alpine: no dpkg
    origin("3.0.22-1~deb12u2+rpt1"),            # a third-party rebuild of a Debian package
    origin("3.0.15-1~bpo12+1"),                 # backports and other repositories
    origin("3.0.9-1"),                          # no release in the revision
    origin("3.0.13-0ubuntu3.5", "debian", "12"),   # an Ubuntu package somewhere that is not Ubuntu
    origin("3.0.13-1", "ubuntu", "24.04"),      # on Ubuntu, but not an Ubuntu package
    origin("3.0.2-0ubuntu1.18", "ubuntu", "20.04"),   # the Ubuntu release itself has ended
    origin("3.0.22-1~deb11u3"),                 # so has Debian 11
    origin("3.0.22-1~deb12u2; rm -rf /"),       # not a package version
])
def test_anything_short_of_a_maintained_distro_package_stays_end_of_life(load, answer):
    _, rows, events, ssh = checked(load, ["openssl"], FakeSSH(answer))
    row = rows["openssl"]
    assert (row["support"], row["eol"], row["support_note"], row["detect_error"]) == ("eol", 1, "", "")
    assert [ev["kind"] for ev in events] == ["eol"] and len(ssh.probes()) == 1


@pytest.mark.parametrize("answer", [
    TimeoutError("timed out"), RuntimeError("SSH key not found"),
    "wood-probe: unknown probe\n",              # a host script from before this check existed
    "",
])
def test_a_probe_that_gives_no_answer_leaves_end_of_life_and_is_not_an_error(load, answer):
    _, rows, _, _ = checked(load, ["openssl"], FakeSSH(answer))
    row = rows["openssl"]
    assert (row["support"], row["eol"]) == ("eol", 1)
    assert (row["detect_error"], row["latest_error"], row["current"]) == ("", "", "3.0.22")


def test_one_missed_probe_does_not_undo_what_the_last_one_found(load):
    e, rows, _, _ = checked(load, ["openssl"], FakeSSH(origin("3.0.22-1~deb12u2")))
    _, rows, events, _ = checked(load, ["openssl"], FakeSSH(TimeoutError("timed out")), engine=e)
    assert rows["openssl"]["support"] == "maintenance" and "deb12u2" in rows["openssl"]["support_note"] and events == []
    # a different version is a different question: the old answer is not carried over
    _, rows, events, _ = checked(load, ["openssl"], FakeSSH(TimeoutError("timed out"), openssl="3.0.23"), engine=e)
    assert (rows["openssl"]["support"], rows["openssl"]["support_note"]) == ("eol", "")


def test_stale_support_is_cleared_when_the_version_leaves_every_cycle(load):
    e, rows, _, _ = checked(load, ["openssl"], FakeSSH(origin("3.0.22-1~deb12u2")))
    assert rows["openssl"]["support"] == "maintenance"
    _, rows, _, _ = checked(load, ["openssl"], FakeSSH(openssl="4.1.0"), engine=e)
    row = rows["openssl"]
    assert (row["support"], row["support_until"], row["support_note"], row["eol"], row["cycle"]) == ("", "", "", 0, "")


def test_the_apps_own_components_use_endoflife_only(load):
    e = load("items:\n  - {name: Self, detect: {type: self}, components: [{name: openssl, cve: false}]}\n")
    assert "origin" not in next(i for i in e.items if i.get("parent"))


# ---------------------------------------------------------------- upgrading, events and the digest

def test_an_existing_database_gains_the_columns_and_its_first_run_raises_no_maintenance_event(load, tmp_path):
    (tmp_path / "data").mkdir()
    old = sqlite3.connect(tmp_path / "data" / "wood.db")
    old.executescript(db.SCHEMA)
    for column in ("parent", "component", "label"):
        old.execute(f"ALTER TABLE items ADD COLUMN {column} TEXT DEFAULT ''")
    old.execute("INSERT INTO items(id,name,current,mode,status,eol_date,eol,cycle,parent,component) "
                "VALUES('app--os','App: OS','Debian 12','version','nolatest','2028-06-30',0,'12','app','os')")
    old.commit()
    old.close()
    e, rows, events, _ = checked(load, ["os"], FakeSSH(os=("debian", "12")))
    assert rows["os"]["support"] == "maintenance" and rows["os"]["support_until"] == "2028-06-30"
    assert events == [] and e.db.q("SELECT * FROM events") == []
    assert e.db.q("SELECT * FROM history WHERE item_id='app--os'") == []      # it was the same row all along


def test_maintenance_is_announced_once_when_a_supported_cycle_enters_it(load):
    data = products()
    data["debian"][1]["isEoas"] = False
    e, rows, events, _ = checked(load, ["os"], FakeSSH(os=("debian", "12")), data)
    assert rows["os"]["support"] == "supported" and events == []
    for expected in (["maintenance"], []):
        _, rows, events, _ = checked(load, ["os"], FakeSSH(os=("debian", "12")), engine=e)
        assert [ev["kind"] for ev in events] == expected and rows["os"]["support"] == "maintenance"
    title = e.db.one("SELECT title FROM events WHERE kind='maintenance'")["title"]
    assert title == "App: OS Debian 12 is in maintenance mode (security fixes until 2028-06-30)"


def test_a_component_whose_upstream_ends_while_a_distro_maintains_it_is_announced_as_maintenance_not_eol(load):
    data = products()
    data["openssl"][1].update(isEol=False)
    e, rows, events, ssh = checked(load, ["openssl"], FakeSSH(origin("3.0.22-1~deb12u2")), data)
    assert rows["openssl"]["support"] == "supported" and ssh.probes() == []
    _, rows, events, _ = checked(load, ["openssl"], FakeSSH(origin("3.0.22-1~deb12u2")), engine=e)
    assert [ev["kind"] for ev in events] == ["maintenance"] and rows["openssl"]["eol"] == 0


def test_maintenance_notifications_are_opt_in():
    event = {"kind": "maintenance", "kev": 0, "severity": "", "title": "t"}
    assert not notify.wanted(event, ["kev", "critical", "high", "cve", "release", "updated", "eol"])
    assert not notify.wanted(event, []) and notify.wanted(event, ["eol", "maintenance"])


def test_the_digest_lists_maintenance_apart_from_end_of_life(load):
    e, _, _, _ = checked(load, ["openssl", "os"], FakeSSH(origin("3.0.22-1~deb12u2"), os=("debian", "10")))
    items = e.list_items()
    text, html = notify.digest_bodies(items, {}, [], "")
    assert "Maintenance mode\n  - App: OpenSSL 3.0.22 (security fixes until 2028-06-30) - Upstream ended 2026-09-07." in text
    assert "End of life\n  - App: OS Debian 10 (branch 10 ended 2024-06-30)\n\nMaintenance mode" in text
    assert "<h3 style='margin:16px 0 6px'>Maintenance mode</h3>" in html
    push = notify.digest_push(items, {}).splitlines()
    assert "Maintenance mode: App: OpenSSL 3.0.22" in push
    assert "Components: App: OS Debian 10 (end of life)" in push      # and maintenance alone is not "at risk"


# ---------------------------------------------------------------- the probe itself

def test_the_origin_command_per_way_of_reaching_a_host():
    probe = {"hosts": {"h": {"probe": True}}}
    assert transport.origin_command("openssl", "node1", 104, "", None, {}) == "wood-probe origin 104 - openssl"
    assert transport.origin_command("python", "node1", 104, "web", None, {}) == "wood-probe origin 104 web python"
    assert transport.origin_command("openssl", "h", None, "web", None, probe) == "wood-probe origin web openssl"
    shell = transport.origin_command("python", "h", None, "web", "sudo -n docker", {})
    assert shell == f"sudo -n docker exec web sh -c '{transport.ORIGIN_SCRIPT}' sh python3"
    assert transport.origin_command("openssl", "h", None, "", None, {}).startswith("sh -c '")
    assert "'" not in transport.ORIGIN_SCRIPT       # it sits inside one pair of single quotes
    with pytest.raises(ValueError, match="bad container name"):
        transport.origin_command("openssl", "h", None, "web; id", None, {})


def test_the_gate_lets_the_origin_probe_through_as_it_is():
    """wood-gate allows wood-probe plus up to four plain words, which the longest origin call just fits."""
    command = transport.origin_command("openssl", "node1", 999999999, "a" * 64, None, {})
    assert len(command.split()) == 5 and not set(command) - set("abcdefghijklmnopqrstuvwxyz0123456789_.- ")


def test_the_probe_scripts_carry_the_same_origin_script_as_shell_mode():
    for name in ("wood-probe", "wood-host-probe"):
        assert f"ORIGIN='{transport.ORIGIN_SCRIPT}'\n" in (SCRIPTS / name).read_text(encoding="utf-8"), name


@pytest.mark.skipif(not shutil.which("sh"), reason="needs a POSIX shell")
@pytest.mark.parametrize("script, args, message", [
    ("wood-probe", ["origin", "104", "-", "node"], "unknown component"),
    ("wood-probe", ["origin", "104", "-", "openssl;id"], "unknown component"),
    ("wood-probe", ["origin", "104", "web;id", "openssl"], "bad container name"),
    ("wood-probe", ["origin", "104", "-rf", "openssl"], "bad container name"),
    ("wood-probe", ["origin", "104", "$(id)", "openssl"], "bad container name"),
    ("wood-probe", ["origin", "1o4", "-", "openssl"], "container ID must be numeric"),
    ("wood-probe", ["origin", "104", "-", "openssl", "extra"], "wrong number of arguments"),
    ("wood-probe", ["origin", "104", "-"], "wrong number of arguments"),
    ("wood-host-probe", ["origin", "-", "php"], "unknown component"),
    ("wood-host-probe", ["origin", "web app", "openssl"], "bad container name"),
    ("wood-host-probe", ["origin", "../web", "python"], "bad container name"),
    ("wood-host-probe", ["origin", "-", "openssl", "extra"], "wrong number of arguments"),
    ("wood-host-probe", ["origin", "-"], "wrong number of arguments"),
])
def test_the_probe_scripts_refuse_what_is_not_on_their_list(script, args, message):
    done = subprocess.run([shutil.which("sh"), str(SCRIPTS / script), *args], capture_output=True, text=True, timeout=30)
    assert done.returncode == 2 and done.stdout == "" and done.stderr.strip() == f"wood-probe: {message}"
