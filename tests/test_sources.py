"""Version comparison, value picking and Docker image detection."""
import time
import pytest

from app import sources, util


@pytest.mark.parametrize("current, latest, expected", [
    ("1.2.3", "1.2.3", ("ok", "")),
    ("1.2.3", "1.2.4", ("outdated", "patch")),
    ("1.2.3", "1.3.0", ("outdated", "minor")),
    ("1.2.3", "2.0.0", ("outdated", "major")),
    ("v1.2.3", "1.2.3", ("ok", "")),
])
def test_compare(current, latest, expected):
    assert tuple(util.compare(current, latest)) == expected


def test_jpath_reads_nested_values_and_filters():
    data = {"a": {"b": [{"c": 1}, {"c": 2}]}, "fw": [{"platform": "debian", "version": "9.0"}]}
    assert util.jpath(data, "a.b[1].c") == 2
    assert util.jpath(data, "fw[platform=debian].version") == "9.0"


class FakeSSH:
    def __init__(self, cfg=None):
        self.cfg, self.sent = cfg or {}, []

    def run(self, host, command):
        self.sent.append(command)
        if "image inspect" in command:
            return "nginx@sha256:" + "b" * 64
        tail = "|nginx@sha256:" + "c" * 64 if command.startswith("wood-probe") else ""
        return self.image + "|sha256:" + "a" * 64 + "|" + self.label + tail


class Ctx:
    pass


def detect(spec, image="nginx:latest", label="", ssh_cfg=None):
    ctx = Ctx()
    ctx.ssh = FakeSSH(ssh_cfg)
    ctx.ssh.image, ctx.ssh.label = image, label
    return sources._detect_docker({}, {"type": "docker", **spec}, ctx), ctx.ssh.sent


def test_docker_version_tag_is_the_version():
    found, sent = detect({"host": "h", "container": "web"}, image="nginx:1.27.0")
    assert found == {"version": "1.27.0", "mode": "version", "image": "nginx:1.27.0"}
    assert sent[0].startswith("docker inspect --format ")


def test_docker_label_wins_when_asked_for():
    found, _ = detect({"host": "h", "container": "web", "version_from": "label"}, label="9.9.9")
    assert found["version"] == "9.9.9"


def test_docker_latest_tag_falls_back_to_the_digest():
    found, sent = detect({"host": "h", "container": "web", "docker": "sudo -n /usr/bin/docker"})
    assert found["mode"] == "digest" and found["version"] == "b" * 12
    assert all(c.startswith("sudo -n /usr/bin/docker ") for c in sent) and len(sent) == 2


def test_docker_on_probe_hosts_uses_one_probe_call():
    found, sent = detect({"host": "h", "container": "web"}, ssh_cfg={"hosts": {"h": {"probe": True}}})
    assert sent == ["wood-probe docker-image web"] and found["version"] == "c" * 12
    found, sent = detect({"host": "h", "ctid": 104, "container": "web"})
    assert sent == ["wood-probe docker-image 104 web"]


def test_docker_rejects_odd_container_names():
    with pytest.raises(ValueError, match="bad container name"):
        detect({"host": "h", "container": "web; id"})


def test_probe_command_can_keep_an_older_name_per_host_or_for_all():
    from app.sources import SSHPool
    pool = SSHPool({"probe_command": "patchwatch-probe", "hosts": {"new": {"probe_command": "wood-probe"}}}, ".")
    assert pool._command("old", "wood-probe component 104 - php") == "patchwatch-probe component 104 - php"
    assert pool._command("new", "wood-probe os") == "wood-probe os"
    assert pool._command("old", "cat /etc/os-release") == "cat /etc/os-release"
    assert SSHPool({}, ".")._command("any", "wood-probe os") == "wood-probe os"


def test_data_from_before_the_rename_is_carried_over(tmp_path):
    import sqlite3
    from app.engine import Engine
    sqlite3.connect(tmp_path / "patchwatch.db").execute("create table marker (x)").connection.commit()
    Engine(str(tmp_path / "missing.yaml"), str(tmp_path))
    assert not (tmp_path / "patchwatch.db").exists()
    assert sqlite3.connect(tmp_path / "wood.db").execute("select name from sqlite_master where name='marker'").fetchone()


def test_a_build_ahead_of_the_branch_it_is_compared_with_is_not_behind():
    ctx = Ctx()
    ctx.settings = {}
    answers = {"commits/main": {"sha": "b" * 40, "commit": {"committer": {"date": "2026-12-01T00:00:00Z"}}}}
    ctx.get_json = lambda url, headers=None: next(v for k, v in answers.items() if url.endswith(k))
    spec, found = {"type": "github_commits", "repo": "o/r"}, {"version": "aaaaaaa", "mode": "commit"}
    answers["compare/aaaaaaa...main"] = {"ahead_by": 3}
    assert sources.latest({"latest": spec}, found, ctx)["version"] == "bbbbbbb"
    answers["compare/aaaaaaa...main"] = {"ahead_by": 0}      # e.g. the dev image, which holds all of main and more
    assert sources.latest({"latest": spec}, found, ctx)["version"] == "aaaaaaa"


def test_the_app_reads_its_own_versions_without_any_host(monkeypatch):
    import platform
    from app.sources import detect
    one = lambda what: detect({"detect": {"type": "self", "what": what}}, {}, None)
    assert one("python") == {"version": platform.python_version(), "mode": "version"}
    assert one("PyYAML")["version"][0].isdigit() and one("openssl")["version"][0].isdigit()
    monkeypatch.setenv("WOOD_COMMIT", "4D32B9F0A1B2C3D4E5F60718293A4B5C6D7E8F90")
    assert detect({"detect": {"type": "self"}}, {}, None) == {"version": "4d32b9f", "mode": "commit"}
    for release in ("0.1.0", "v0.1.0"):   # a release image knows its version, and that wins over the commit
        monkeypatch.setenv("WOOD_VERSION", release)
        assert detect({"detect": {"type": "self"}}, {}, None) == {"version": "0.1.0", "mode": "version"}
    monkeypatch.setenv("WOOD_VERSION", "edge")
    assert detect({"detect": {"type": "self"}}, {}, None)["mode"] == "commit"
    monkeypatch.setenv("WOOD_COMMIT", "")
    with pytest.raises(ValueError, match="does not record"):
        detect({"detect": {"type": "self"}}, {}, None)
    with pytest.raises(ValueError, match="not installed"):
        one("no-such-package-here")


# ---------------------------------------------------------------- Blue Iris and pfSense

class FakeBlueIris:
    """Blue Iris's /json endpoint: hands out a session, then accepts md5("user:session:password")."""
    def __init__(self, user="wood", password="s3cret", version="6.1.9.3", reply=None, data=None, updates=None):
        self.user, self.password, self.version, self.reply, self.calls = user, password, version, reply, []
        self.data, self.updates = data or {}, updates       # more of the login reply; the admin's update check

    def post(self, url, json=None, **kw):
        import hashlib
        self.calls.append((url, json))
        body = self.reply
        if body is None:
            good = hashlib.md5(f"{self.user}:abc123:{self.password}".encode()).hexdigest()
            if json == {"cmd": "login"}:
                body = {"result": "fail", "session": "abc123"}
            elif json.get("cmd") == "login" and json.get("response") == good:
                body = {"result": "success", "session": "abc123", "data": {"version": self.version, "admin": False, **self.data}}
            elif json.get("cmd") == "updatecheck":
                if isinstance(self.updates, Exception):
                    raise self.updates
                body = ({"result": "success", "data": self.updates} if self.data.get("admin") and self.updates is not None
                        else {"result": "fail", "data": {"reason": "Access denied"}})
            else:
                body = {"result": "fail" if json.get("cmd") == "login" else "success"}

        class Reply:
            def raise_for_status(self): pass
            def json(self): return body
        return Reply()


BI_SPEC = {"type": "blueiris", "url": "http://bi.test:81/", "username": "wood", "password": "s3cret"}


def test_blueiris_logs_in_reads_the_version_and_logs_out(monkeypatch):
    server = FakeBlueIris()
    monkeypatch.setattr(sources.requests, "post", server.post)
    assert sources.detect({"detect": BI_SPEC}, {}, None) == {"version": "6.1.9.3", "mode": "version"}
    assert [url for url, _ in server.calls] == ["http://bi.test:81/json"] * 3
    assert server.calls[-1][1] == {"cmd": "logout", "session": "abc123"}
    assert "s3cret" not in str(server.calls)      # only the hash of the password is sent


STRFTIME = time.strftime


def bi(monkeypatch, **kw):
    server = FakeBlueIris(**kw)
    monkeypatch.setattr(sources.requests, "post", server.post)
    monkeypatch.setattr(sources.time, "strftime", lambda fmt, *a: STRFTIME(fmt, *a) if a else "2026-12-30")   # today, for the test
    return sources.detect({"detect": BI_SPEC}, {}, None), [body.get("cmd") for _, body in server.calls]


def test_blueiris_plain_user_gets_the_plan_and_the_newer_version_blue_iris_knows_of(monkeypatch):
    found, cmds = bi(monkeypatch, data={"support": "31/12/2026 [Extended]", "newversion": "6.1.9.9"})
    assert cmds == ["login", "login", "logout"]                       # a plain user is not made to ask for what it would be refused
    assert found["vendor_latest"] == {"version": "6.1.9.9", "date": "", "url": "https://blueirissoftware.com/changelog6.pdf"}
    assert found["plan"]["until"] == "2026-12-31" and found["plan"]["ended"] is False and "runs until 2026-12-31" in found["plan"]["note"]
    # nothing newer, an older or a nonsense "newversion", and no plan stated: just the version, as before
    for data in ({}, {"newversion": "6.1.9.3"}, {"newversion": "6.1.9.1"}, {"newversion": None}, {"newversion": "<b>"}, {"support": ""}, {"support": 5}):
        assert bi(monkeypatch, data=data)[0] == {"version": "6.1.9.3", "mode": "version"}


@pytest.mark.parametrize("text, until, ended", [
    ("31/12/2026 [Extended]", "2026-12-31", False), ("1/2/2027", "2027-02-01", False), ("12/31/2026", "2026-12-31", False),
    ("29/12/2026", "2026-12-29", True), ("30/12/2026", "2026-12-30", False), ("never", None, None), ("40/40/2026", None, None),
])
def test_blueiris_maintenance_plan_date(monkeypatch, text, until, ended):
    found, _ = bi(monkeypatch, data={"support": text})
    assert (found.get("plan") or {}).get("until") == until and (found.get("plan") or {}).get("ended") == ended
    if ended:
        assert "ended on 2026-12-29" in found["plan"]["note"]


def test_blueiris_admin_user_also_gets_blue_iris_own_update_check(monkeypatch):
    midnight_nz = 1798196400000                                        # 2026-12-26 00:00 at UTC+13
    updates = {"maintenance_expire": 1798628400000, "newversions": [
        {"version": "6.1.9.8", "date": midnight_nz - 86400000 * 3, "stable": True},
        {"version": "6.1.10.2", "date": midnight_nz, "stable": False}, {"version": "6.1.10.2", "date": midnight_nz, "stable": True},
        {"version": "junk"}, "junk", {"date": 5}]}
    found, cmds = bi(monkeypatch, data={"admin": True, "newversion": "6.1.9.8"}, updates=updates)
    assert cmds == ["login", "login", "updatecheck", "logout"]
    assert found["vendor_latest"] == {"version": "6.1.10.2", "date": "2026-12-26", "url": "https://blueirissoftware.com/changelog6.pdf"}
    assert found["plan"]["until"] == "2026-12-31"                      # no "support" text: the update check's date
    assert found["notes"] == ["Newest stable release: 6.1.10.2 (2026-12-26)"]
    # the stable release and the vendor's news line are what only an administrator is told
    updates = {"news": "2026-11-10  Critical Security Updates\n https://example.org/news/3.pdf " + "x" * 400, "newversions": [
        {"version": "6.1.9.3", "date": midnight_nz, "stable": False}, {"version": "6.1.9.1", "date": midnight_nz - 86400000 * 5, "stable": True},
        {"version": "6.1.8.9", "stable": True}, {"version": "6.1.9.2", "stable": "yes"}]}
    found, _ = bi(monkeypatch, data={"admin": True}, updates=updates)
    assert "vendor_latest" not in found                                # up to date: nothing newer to name
    assert found["notes"][0] == "Newest stable release: 6.1.9.1 (2026-12-21)"
    assert found["notes"][1].startswith("News from Blue Iris: 2026-11-10 Critical Security Updates https://example.org/news/3.pdf x")
    assert len(found["notes"][1]) == len("News from Blue Iris: ") + 300 and "\n" not in found["notes"][1]
    assert "notes" not in bi(monkeypatch, data={"admin": False}, updates=updates)[0]
    # an update check that fails, is refused or says nothing never breaks reading the version
    for updates in (None, {}, {"newversions": "soon"}, {"newversions": []}, RuntimeError("timed out")):
        found, cmds = bi(monkeypatch, data={"admin": True}, updates=updates)
        assert found == {"version": "6.1.9.3", "mode": "version"} and cmds[-1] == "logout"
    found, _ = bi(monkeypatch, data={"admin": True, "newversion": "6.1.9.9"}, updates=RuntimeError("timed out"))
    assert found["vendor_latest"]["version"] == "6.1.9.9"              # what the login said still counts


def test_a_newer_version_named_by_the_app_itself_wins_over_the_listed_sources(monkeypatch):
    listed = {"version": "6.1.9.5", "date": "2026-12-20", "url": "https://example.org/log"}
    monkeypatch.setattr(sources, "_latest_one", lambda spec, found, ctx: dict(listed))
    item = {"latest": [{"type": "http", "url": "https://example.org/log"}]}
    hint = {"version": "6.1.9.9", "date": "", "url": "https://example.org/app"}
    assert sources.latest(item, {"version": "6.1.9.3", "mode": "version"}, None) == listed
    assert sources.latest(item, {"version": "6.1.9.3", "mode": "version", "vendor_latest": hint}, None) == hint
    older = {"version": "6.1.9.4", "date": "", "url": ""}
    assert sources.latest(item, {"version": "6.1.9.3", "mode": "version", "vendor_latest": older}, None) == listed
    assert sources.latest(item, {"version": "6.1.9.3", "mode": "version", "vendor_latest": dict(listed, date="")}, None) == listed   # same: keep the dated one

    def down(spec, found, ctx):
        raise RuntimeError("the change log could not be fetched")
    monkeypatch.setattr(sources, "_latest_one", down)
    assert sources.latest(item, {"version": "6.1.9.3", "mode": "version", "vendor_latest": hint}, None) == hint    # stands in for them
    with pytest.raises(RuntimeError):
        sources.latest(item, {"version": "6.1.9.3", "mode": "version"}, None)


def test_blueiris_wrong_password_says_so_and_still_logs_out(monkeypatch):
    server = FakeBlueIris(password="other")
    monkeypatch.setattr(sources.requests, "post", server.post)
    with pytest.raises(ValueError, match="refused the login"):
        sources.detect({"detect": BI_SPEC}, {}, None)
    assert server.calls[-1][1]["cmd"] == "logout"


@pytest.mark.parametrize("reply, message", [({}, "gave no session"), ([1], "not a Blue Iris web server")])
def test_blueiris_wrong_address_is_explained(monkeypatch, reply, message):
    monkeypatch.setattr(sources.requests, "post", FakeBlueIris(reply=reply).post)
    with pytest.raises(ValueError, match=message):
        sources.detect({"detect": BI_SPEC}, {}, None)


def test_blueiris_preset_needs_the_login_on_the_item(load):
    e = load("""
        items:
          - {name: Blue Iris, preset: blueiris, url: "http://bi.test:81"}
    """)
    assert "needs `password`, `username` set on the item" in e.config_error
    e = load("""
        items:
          - {name: Blue Iris, preset: blueiris, url: "http://bi.test:81", username: wood, password: s3cret}
    """)
    assert e.config_error == ""


def _row(version, released, link=True):
    name = f'<a class="reference internal" href="x.html"><span class="doc">{version}</span></a>' if link else version
    return (f'<tr class="row-even"><td><p>{name}</p></td>\n<td><p><img alt="fa-check" src="../_images/fa-check.png" /></p></td>\n'
            f'<td><p>{released}</p></td>\n<td><p>24.8</p></td>\n</tr>\n')


@pytest.mark.parametrize("preset, version", [("pfsense", "2.9.2"), ("pfsense-plus", "26.07.2")])
def test_pfsense_latest_is_the_newest_released_row_of_its_edition(preset, version):
    from app.presets import load_presets
    page = (_row("26.10", "TBD", link=False) + _row("26.07.2", "2026-11-19") + _row("26.07.1", "2026-11-17")
            + _row("3.0.0", "TBD", link=False) + _row("2.9.2", "2026-11-19") + _row("2.9.1", "2026-11-17"))
    spec = load_presets()[preset]["latest"]
    assert sources._pick(spec, page, None) == version
    import re
    assert re.search(spec["date_regex"], page, re.M | re.S).group(1) == "2026-11-19"


class UserSSH:
    def __init__(self):
        self.calls = []

    def run(self, host, command, **kw):
        self.calls.append((host, command, kw))
        return "2.8.1-RELEASE"


@pytest.mark.parametrize("extra, sent", [({}, {}), ({"user": "{user}"}, {}), ({"user": "wood"}, {"user": "wood"})])
def test_an_ssh_item_can_name_its_own_user(extra, sent):
    ctx = Ctx()
    ctx.ssh = UserSSH()
    spec = {"type": "ssh", "host": "fw.test", "command": "cat /etc/version", "regex": r"([\d.]+)", **extra}
    assert sources.detect({"detect": spec}, {}, ctx)["version"] == "2.8.1"
    assert ctx.ssh.calls == [("fw.test", "cat /etc/version", sent)]


def test_an_odd_ssh_user_name_is_refused():
    ctx = Ctx()
    ctx.ssh = UserSSH()
    with pytest.raises(ValueError, match="not a user name"):
        sources.detect({"detect": {"type": "ssh", "host": "h", "command": "c", "user": "a b;c"}}, {}, ctx)
    assert ctx.ssh.calls == []


def test_ssh_sessions_are_kept_apart_per_user(tmp_path):
    pool = sources.SSHPool({}, str(tmp_path))
    pool.clients[("h", None)], pool.clients[("h", "wood")] = "default", "wood"
    assert pool._client("h") == "default" and pool._client("h", "wood") == "wood"


def test_pfsense_preset_passes_the_items_user(load):
    e = load("""
        items:
          - {name: Firewall, preset: pfsense, host: 192.0.2.1, user: wood}
          - {name: Other, preset: pfsense, host: 192.0.2.2}
    """)
    assert e.config_error == ""
    users = {it["name"]: it["detect"]["user"] for it in e.items}
    assert users == {"Firewall": "wood", "Other": "{user}"}


def test_the_agreed_key_exchange_is_noted(tmp_path, monkeypatch):
    """paramiko clears kex_engine when the exchange is done; the pool's transport keeps its name."""
    import paramiko
    from app import sources, sshkeys
    monkeypatch.setattr(sources, "KEY_FILE", str(tmp_path / "ssh" / "id_ed25519"))
    key = sshkeys.create({}, sources.KEY_FILE, "ed25519")
    made = []

    class FakeTransport:
        remote_version, host_key_type = "SSH-2.0-OpenSSH_10.0", "ssh-ed25519"

    class FakeClient:
        def load_host_keys(self, f): pass
        def set_missing_host_key_policy(self, p): pass
        def get_transport(self): return self.t
        def connect(self, address, transport_factory=None, **kw):
            assert issubclass(transport_factory, paramiko.Transport)
            t = transport_factory.__new__(transport_factory)        # no socket: only the property is under test
            t.kex_engine = paramiko.Transport._kex_info["curve25519-sha256@libssh.org"](t)
            t.kex_engine = None                                     # what paramiko does after the exchange
            t.remote_version = "SSH-2.0-OpenSSH_10.0"
            self.t = t
            made.append(t)
    monkeypatch.setattr(paramiko, "SSHClient", FakeClient)
    seen = {}
    sources.SSHPool({}, str(tmp_path), seen)._client("box.test")
    assert made[0].kex_engine is None
    assert seen["wood@box.test"]["kex"] == "curve25519-sha256@libssh.org"            # its name, not the class KexCurve25519
    assert seen["wood@box.test"]["server"] == "SSH-2.0-OpenSSH_10.0"
    assert seen["wood@box.test"]["fingerprint"] == sshkeys.fingerprint(key)
