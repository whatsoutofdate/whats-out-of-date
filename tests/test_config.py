"""Config loading: presets, validation messages, and where component commands run."""
import os

import pytest

from app.presets import load_presets

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def commands(engine):
    return {i["name"]: i["detect"]["command"] for i in engine.items if i.get("parent")}


def test_example_config_loads():
    from app.engine import Engine
    import tempfile
    e = Engine(os.path.join(ROOT, "config", "config.example.yaml"), tempfile.mkdtemp())
    assert e.config_error == ""
    assert [i["name"] for i in e.items if not i.get("parent")] == ["What's Out of Date"]
    kids = {i["component"]: i for i in e.items if i.get("parent")}
    assert set(kids) == {"python", "openssl", "os", "fastapi", "uvicorn", "requests", "paramiko", "PyYAML", "pypdf"}
    assert kids["python"]["detect"] == {"type": "self", "what": "python"} and kids["python"]["latest"]["product"] == "python"
    assert kids["PyYAML"]["cve"] == [{"osv": {"ecosystem": "PyPI", "name": "pyyaml"}}]
    assert kids["PyYAML"]["latest"] == {"type": "pypi", "package": "PyYAML"}


def test_builtin_presets_are_complete():
    presets = load_presets()
    assert {"plex", "docker", "manual", "proxmox-probe", "pihole-docker-probe"} <= set(presets)
    assert all("extends" not in p for p in presets.values())
    # extends keeps the parent's other blocks
    assert presets["pihole-probe"]["cve"] == presets["pihole"]["cve"]
    assert presets["pihole-probe"]["detect"]["command"] == "wood-probe pihole-version {ctid}"


def test_user_presets_add_extend_and_replace(load):
    e = load("""
        items:
          - {name: A, preset: myapp, url: "http://x:1/"}
          - {name: B, preset: plex-nas, url: "http://x:2"}
          - {name: C, preset: ollama}
        """, {"mine.yaml": """
        myapp:
          detect: {type: http, url: '{url}/v', json: version}
        plex-nas:
          extends: plex
          latest: {type: fixed, version: "1.0"}
        ollama:
          detect: {type: manual}
        """})
    assert e.config_error == ""
    a, b, c = e.items
    assert a["detect"]["url"] == "http://x:1/v"
    assert b["latest"] == {"type": "fixed", "version": "1.0"} and b["cve"] and b["detect"]["url"] == "http://x:2/identity"
    assert c["detect"] == {"type": "manual"} and "latest" not in c


@pytest.mark.parametrize("preset_file, message", [
    ("a: [1,\n", "preset file x.yaml"),
    ("z: {extends: nope}\n", "extends unknown preset 'nope'"),
    ("p: {extends: q}\nq: {extends: p}\n", "loops back to itself"),
    ("- a\n", "expected a mapping"),
])
def test_bad_preset_files_are_named(load, preset_file, message):
    e = load("items: []\n", {"x.yaml": preset_file})
    assert message in e.config_error


@pytest.mark.parametrize("config, message", [
    ("items: {a: 1}", "`items` must be a list"),
    ("itmes: []", "unknown section `itmes` (did you mean 'items'?)"),
    ("items: [{preset: plex}]", "item #1 has no `name`"),
    ("items: [{name: P, preset: plexx, url: 'http://x'}]", "unknown preset 'plexx' (did you mean 'plex'?)"),
    ("items: [{name: P, preset: plex}]", "item 'P': needs `url` set on the item"),
    ("items: [{name: H, preset: homeassistant, url: 'http://x'}]", "item 'H': needs `token` set on the item"),
    ("items: [{name: S, preset: pihole-probe, host: h}]", "item 'S': needs `ctid` set on the item"),
    ("items: [{name: D, preset: docker, host: h}]", "item 'D': needs `container` set on the item"),
    ("items: [{name: E, preset: ha-update}]", "item 'E': needs `entity` set on the item"),
    ("items: [{name: X, detect: {type: htpp, url: 'http://x'}}]", "unknown detect type 'htpp' (did you mean 'http'?)"),
    ("items: [{name: X, detect: {type: ssh, host: h}}]", "detect type ssh needs `command`"),
    ("items: [{name: X, preset: manual, latest: {type: github_release}}]", "latest type github_release needs `repo`"),
    ("items: [{name: Same, preset: manual}, {name: same, preset: manual}]", "same id as item 'Same'"),
    ("items: [{name: X, preset: manual, ignore_cves: [CVE-2020-1]}]", "each ignore_cves entry needs an `id`"),
    ("items: [{name: X, preset: manual, components: [php]}]", "components need host"),
    ("items: [{name: X, preset: docker, host: h, container: 'a b', components: [php]}]", "bad container name 'a b'"),
    ("items: [{name: X, preset: docker, host: h, container: c, components: [cobol]}]", "unknown component 'cobol'"),
    ("settings: {check_interval_hours: often}", "settings.check_interval_hours must be a number"),
    ("settings: {notify: {email: {digest: 'monday 7am'}}}", 'digest must look like "mon 07:30"'),
    ("settings: {notify: {nfty: {url: 'https://ntfy.sh/t'}}}", "unknown channel `nfty` (did you mean 'ntfy'?)"),
    ("settings: {notify: {webhook: {url: 'https://x', format: teams}}}", "format must be json, discord or slack"),
])
def test_config_mistakes_get_a_clear_message(load, config, message):
    e = load(config)
    assert message in e.config_error, e.config_error


def test_a_bad_reload_keeps_the_last_good_config(load):
    e = load("items: [{name: Good, preset: manual}]")
    assert [i["name"] for i in e.items] == ["Good"]
    with open(e.config_path, "w") as f:
        f.write("items: [{name: Bad, preset: nope}]")
    e.load_config()
    assert "unknown preset 'nope'" in e.config_error
    assert [i["name"] for i in e.items] == ["Good"]


def test_component_commands_follow_the_kind_of_host(load):
    e = load("""
        ssh:
          hosts:
            10.0.0.9: {probe: true}
        items:
          - {name: Shell, preset: docker, host: 10.0.0.8, container: web, docker: "sudo -n /usr/bin/docker", components: [php, mariadb, host-os]}
          - {name: Bare, preset: ubuntu, host: 10.0.0.8, components: [nginx]}
          - {name: Locked, preset: docker, host: 10.0.0.9, container: web, components: [php, host-os]}
          - {name: Pve, preset: docker, host: 10.0.0.7, ctid: 104, container: web, components: [openresty, host-os]}
          - {name: Lxc, preset: pihole-probe, host: 10.0.0.7, ctid: 103, components: [php]}
        """)
    assert e.config_error == ""
    assert commands(e) == {
        "Shell: PHP": "sudo -n /usr/bin/docker exec web php -v",
        "Shell: MariaDB": "sudo -n /usr/bin/docker exec web mariadb --version || sudo -n /usr/bin/docker exec web mysql --version",
        "Shell: Host OS": "cat /etc/os-release",
        "Bare: nginx": "nginx -v",
        "Locked: PHP": "wood-probe component web php",
        "Locked: Host OS": "wood-probe component - os",
        "Pve: OpenResty": "wood-probe component 104 web nginx",
        "Pve: Host OS": "wood-probe component 104 - os",
        "Lxc: PHP": "wood-probe component 103 - php",
    }
