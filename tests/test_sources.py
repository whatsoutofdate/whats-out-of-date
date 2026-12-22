"""Version comparison, value picking and Docker image detection."""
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
