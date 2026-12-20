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
        tail = "|nginx@sha256:" + "c" * 64 if command.startswith("patchwatch-probe") else ""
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
    assert sent == ["patchwatch-probe docker-image web"] and found["version"] == "c" * 12
    found, sent = detect({"host": "h", "ctid": 104, "container": "web"})
    assert sent == ["patchwatch-probe docker-image 104 web"]


def test_docker_rejects_odd_container_names():
    with pytest.raises(ValueError, match="bad container name"):
        detect({"host": "h", "container": "web; id"})
