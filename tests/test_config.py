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


def test_item_files_add_to_the_items_in_config_yaml(load, monkeypatch):
    monkeypatch.setenv("NAS_TOKEN", "s3cret")
    e = load("""
        items:
          - {name: First, preset: manual}
        """, {"mine.yaml": "myapp:\n  detect: {type: http, url: '{url}/v', json: version}\n"}, {
        "b-media.yaml": """
        # a comment
        - {name: Plex, preset: myapp, url: "http://x:1", token: "${NAS_TOKEN}"}
        - name: Other
          preset: manual
        """,
        "a-network.yml": "- {name: Router, preset: manual}\n",
        "empty.yaml": "# nothing here yet\n",
        "notes.txt": "- not yaml, not read\n",
        ".hidden.yaml": "- {name: Hidden, preset: manual}\n"})
    assert e.config_error == ""
    assert [i["name"] for i in e.items] == ["First", "Router", "Plex", "Other"]   # config.yaml first, then by file name
    assert [i["position"] for i in e.items] == [0, 1, 2, 3]
    plex = e.items[2]
    assert plex["detect"]["url"] == "http://x:1/v" and plex["token"] == "s3cret"    # presets and ${NAME} work there too


def test_config_yaml_needs_no_items_of_its_own(load):
    e = load("settings: {check_interval_hours: 12}\n", items={"all.yaml": "- {name: Only, preset: manual}\n"})
    assert e.config_error == "" and [i["name"] for i in e.items] == ["Only"] and e.settings["check_interval_hours"] == 12


@pytest.mark.parametrize("text, message", [
    ("- {name: A, preset: manual\n", "items file x.yaml:"),
    ("items:\n  - {name: A, preset: manual}\n", "items file x.yaml: expected a list of items"),
    ("- just a word\n", "items file x.yaml: item #1 must be a mapping"),
    ("- {name: A, preset: manual}\n- {preset: manual}\n", "items file x.yaml: item #2 has no `name`"),
    ("- {name: A, preset: nope}\n", "item 'A': unknown preset 'nope'"),
    ("- {name: First, preset: manual}\n", "item 'First': same id as item 'First'"),
])
def test_mistakes_in_an_item_file_name_the_file_or_the_item(load, text, message):
    e = load("items:\n  - {name: First, preset: manual}\n", items={"x.yaml": text})
    assert message in e.config_error


def _order(e):
    return [(it.get("group", "Other"), it["name"]) for it in e.items if not it.get("parent")]


def test_groups_stay_together_across_files_in_first_seen_order(load):
    e = load("""
        items:
          - {name: Router, group: Network, preset: manual}
          - {name: Plex, group: Media, preset: manual}
    """, items={"extra.yaml": """
        - {name: Switch, group: Network, preset: manual}
        - {name: Odd one, preset: manual}
        - {name: Jellyfin, group: Media, preset: manual}
    """})
    assert e.config_error == ""
    assert _order(e) == [("Network", "Router"), ("Network", "Switch"), ("Media", "Plex"), ("Media", "Jellyfin"), ("Other", "Odd one")]
    assert [it["position"] for it in e.items] == list(range(len(e.items)))


def test_settings_groups_sets_the_order_and_new_groups_go_last(load):
    e = load("""
        settings:
          groups: [Media, Empty, Network]
        items:
          - {name: Router, group: Network, preset: manual}
          - {name: NAS, group: Hosts, preset: manual}
          - {name: Plex, group: Media, preset: manual}
          - {name: Switch, group: Network, preset: manual}
    """)
    assert e.config_error == ""
    assert _order(e) == [("Media", "Plex"), ("Network", "Router"), ("Network", "Switch"), ("Hosts", "NAS")]


def test_components_move_with_their_item(load):
    e = load("""
        settings:
          groups: [B, A]
        items:
          - {name: First, group: A, preset: manual, host: h, container: c, components: [python]}
          - {name: Second, group: B, preset: manual}
    """)
    assert e.config_error == ""
    assert [it["name"] for it in e.items][0] == "Second"
    names = [it["id"] for it in e.items]
    assert names.index("first--python") == names.index("first") + 1


def test_settings_groups_must_be_a_list(load):
    e = load("""
        settings:
          groups: Network
        items:
          - {name: Router, group: Network, preset: manual}
    """)
    assert "settings.groups must be a list" in e.config_error


def test_a_group_can_list_its_items_in_order_and_new_items_go_last(load):
    e = load("""
        settings:
          groups:
            - Network: [Pi-hole 2, router, Gone away]
            - Hosts:
            - Media
        items:
          - {name: Plex, group: Media, preset: manual}
          - {name: Router, group: Network, preset: manual}
          - {name: New switch, group: Network, preset: manual}
          - {name: Pi-hole 1, group: Network, preset: manual}
          - {name: Node, group: Hosts, preset: manual}
    """, items={"more.yaml": """
        - {name: Pi-hole 2, group: Network, preset: manual}
    """})
    assert e.config_error == ""
    assert _order(e) == [("Network", "Pi-hole 2"), ("Network", "Router"), ("Network", "New switch"), ("Network", "Pi-hole 1"),
                         ("Hosts", "Node"), ("Media", "Plex")]


def test_listing_an_item_under_another_group_does_not_move_it(load):
    e = load("""
        settings:
          groups: [{Network: [Plex]}, Media]
        items:
          - {name: Plex, group: Media, preset: manual}
          - {name: Router, group: Network, preset: manual}
    """)
    assert _order(e) == [("Network", "Router"), ("Media", "Plex")]


@pytest.mark.parametrize("groups, message", [
    ("[Network, Network]", "lists group 'Network' twice"),
    ("[{Network: Router}]", "the items of group 'Network' must be a list"),
    ("[{Network: [a], Hosts: [b]}]", "settings.groups must be a list of group names"),
    ("[[Network]]", "settings.groups must be a list of group names"),
])
def test_settings_groups_mistakes_are_explained(load, groups, message):
    e = load(f"""
        settings:
          groups: {groups}
        items:
          - {{name: Router, group: Network, preset: manual}}
    """)
    assert message in e.config_error, e.config_error


# ---------------------------------------------------------------- writing settings.groups back

import yaml
from app import configfiles

ORDER = [("Network", ["pfSense", "Pi-hole 1"]), ("Media", [])]
BLOCK = "  groups:\n    - Network: [pfSense, Pi-hole 1]\n    - Media\n"


def test_order_is_added_under_settings_and_nothing_else_moves():
    text = "# my lab\nsettings:\n  check_interval_hours: 6   # versions\n\nitems:\n  - {name: pfSense}\n"
    out = configfiles.set_group_order(text, ORDER)
    assert out == "# my lab\nsettings:\n" + BLOCK + "  check_interval_hours: 6   # versions\n\nitems:\n  - {name: pfSense}\n"


@pytest.mark.parametrize("old", [
    "  groups: [Media, Network]\n",
    "  groups:\n    - Media\n    - Network: [a, b]\n",
    "  groups:\n    # my favourite first\n    - Media\n\n    - Network:\n        - a\n        - b\n",
])
def test_an_existing_groups_block_is_replaced_whatever_its_shape(old):
    text = "settings:\n  base_url: http://x\n" + old + "\n  # keep me\n  notify: {}\nssh:\n  user: wood\n"
    out = configfiles.set_group_order(text, ORDER)
    assert out == "settings:\n  base_url: http://x\n" + BLOCK + "\n  # keep me\n  notify: {}\nssh:\n  user: wood\n"


def test_order_starts_a_settings_section_when_there_is_none():
    out = configfiles.set_group_order("items:\n  - {name: pfSense}\n", ORDER)
    assert out == "settings:\n" + BLOCK + "\nitems:\n  - {name: pfSense}\n"


def test_order_follows_the_files_own_indent_and_quotes_awkward_names():
    out = configfiles.set_group_order("settings:\n    base_url: x\n", [("On", ["true", "a: b", "#1", " x", "Plex (main)", "Ünï"])])
    assert yaml.safe_load(out)["settings"]["groups"] == [{"On": ["true", "a: b", "#1", " x", "Plex (main)", "Ünï"]}]
    assert out.splitlines()[1] == "    groups:"


def test_order_refuses_a_one_line_settings_section():
    with pytest.raises(ValueError, match="written on one line"):
        configfiles.set_group_order("settings: {base_url: x}\nitems: []\n", ORDER)


# ------------------------------------------------------------------ stale ignores and other hints
IGNORES = """
items:
  - name: Wiki
    preset: manual
    ignore_cves:
      - {id: CVE-2020-1, reason: "not our platform"}
      - {id: cve-2020-2}
"""


def _looked_up(e, found, version="1.0", **cols):
    """Pretend the CVE lookup for `version` ran and returned `found`."""
    e.db.update_item("wiki", current="1.0", mode="version", cve_source="NVD", cve_version=version,
                     cve_checked_at="2026-01-01T00:00:00Z", cve_error="", **cols)
    e.db.x("DELETE FROM cves WHERE item_id='wiki'")
    for cve in found:
        e.db.x("INSERT INTO cves(item_id,cve_id,version,severity,kev) VALUES('wiki',?,'1.0','HIGH',0)", (cve,))


def test_an_ignore_is_stale_once_the_lookup_for_the_installed_version_no_longer_returns_it(load):
    e = load(IGNORES)
    _looked_up(e, ["CVE-2020-1", "CVE-2020-2", "CVE-2020-3"])
    row = e.detail("wiki")
    assert row["stale_ignores"] == [] and row["cve"] == {**row["cve"], "ignored": 2, "total": 1, "stale": 0}

    _looked_up(e, ["CVE-2020-2"])
    row = e.detail("wiki")
    assert row["stale_ignores"] == [{"cve_id": "CVE-2020-1", "reason": "not our platform", "shipped": False}]
    assert row["cve"]["stale"] == 1 and row["cve"]["ignored"] == 1
    hints = e.config_hints()
    assert len(hints) == 1 and "Wiki: CVE-2020-1 no longer matches the installed version (1.0)" in hints[0]


@pytest.mark.parametrize("state", [
    {"cve_checked_at": ""},                       # never looked up
    {"cve_error": "HTTP 503"},                    # the lookup failed, so the old list proves nothing
    {"cve_source": ""},                           # no CVE source for this item
    {"mode": "digest"},                           # no version to match
])
def test_no_ignore_is_called_stale_when_the_lookup_cannot_be_trusted(load, state):
    e = load(IGNORES)
    _looked_up(e, [])
    e.db.update_item("wiki", **state)
    assert e.detail("wiki")["stale_ignores"] == [] and e.config_hints() == []


def test_no_ignore_is_called_stale_when_the_lookup_was_for_an_older_version(load):
    e = load(IGNORES)
    _looked_up(e, [], version="0.9")
    assert e.detail("wiki")["stale_ignores"] == [] and e.config_hints() == []


def test_a_stale_ignore_never_changes_counts_or_attention(load):
    e = load(IGNORES)
    _looked_up(e, [])
    row = e.detail("wiki")
    assert row["cve"]["stale"] == 2 and row["cve"]["total"] == 0 and row["cve"]["ignored"] == 0
    assert e.summary()["vulnerable"] == 0 and e.summary()["cves"] == 0


def test_the_apps_own_shipped_ignore_is_marked_and_kept_out_of_the_settings_hints(load):
    e = load("items:\n  - {name: Self, preset: self}\n")
    iid = "self--python"
    assert e.ignored(iid)
    e.db.update_item(iid, current="3.13.1", mode="version", cve_source="NVD", cve_version="3.13.1",
                     cve_checked_at="2026-01-01T00:00:00Z", cve_error="")
    stale = e.detail(iid)["stale_ignores"]
    assert stale and all(s["shipped"] for s in stale)
    assert e.config_hints() == []


def test_hints_for_group_order_names_that_match_nothing(load):
    e = load("""
        settings:
          groups:
            - network: [Router]
            - Home: [Hub, Old name, hub-two]
            - Spare
        items:
          - {name: Router, group: Network, preset: manual}
          - {name: Hub, group: Home, preset: manual}
          - {name: Hub two, group: Home, preset: manual}
    """)
    hints = e.config_hints()
    assert len(hints) == 2
    assert "'network'" in hints[0] and "'Network'" in hints[0]
    assert "'Old name' under 'Home'" in hints[1]


# ------------------------------------------------------------------ ignores.yaml and removing a written ignore
from app import configfiles  # noqa: E402


def test_ignores_file_adds_to_an_items_own_ignores_and_is_told_apart(load, tmp_path):
    e = load(IGNORES)
    (tmp_path / "config" / "ignores.yaml").write_text(configfiles.dump_ignores(
        {"wiki": [{"id": "CVE-2020-9", "reason": 'said "no": fine'}], "gone": [{"id": "CVE-2020-8", "reason": "x"}]}),
        encoding="utf-8")
    e.load_config()
    assert e.config_error == ""
    assert e.ignored("wiki") == {"CVE-2020-1": "not our platform", "CVE-2020-2": "", "CVE-2020-9": 'said "no": fine'}
    assert e.ignore_source("wiki") == {"CVE-2020-1": "written", "CVE-2020-2": "written", "CVE-2020-9": "button"}
    assert any("'gone'" in h for h in e.config_hints())


@pytest.mark.parametrize("text", ["- a list\n", "wiki: CVE-2020-1\n", "wiki: [CVE-2020-1]\n", "wiki: [{reason: none}]\n"])
def test_a_malformed_ignores_file_is_a_config_error_naming_it(load, tmp_path, text):
    e = load(IGNORES)
    (tmp_path / "config" / "ignores.yaml").write_text(text, encoding="utf-8")
    assert "ignores.yaml" in e.problem_with(str(tmp_path / "config" / "config.yaml"))


WRITTEN = """\
# my config
items:
  - name: Wiki
    preset: manual
    ignore_cves:
      # first
      - {id: CVE-2020-1, reason: "one # not a comment"}
      - id: CVE-2020-2
        reason: >
          spread over
          lines
    link: http://example.test
  - name: Shop
    preset: manual
    ignore_cves:
      - {id: cve-2020-1, reason: "same CVE, other item"}
  - {name: Inline, preset: manual, ignore_cves: [{id: CVE-2020-5, reason: x}]}
"""


def test_cutting_a_written_ignore_removes_only_that_entry():
    out = configfiles.cut_written_ignore(WRITTEN, "shop", "CVE-2020-1")
    assert out == WRITTEN.replace('    ignore_cves:\n      - {id: cve-2020-1, reason: "same CVE, other item"}\n', "")
    out = configfiles.cut_written_ignore(WRITTEN, "wiki", "cve-2020-1")
    assert out == WRITTEN.replace('      - {id: CVE-2020-1, reason: "one # not a comment"}\n', "")
    out = configfiles.cut_written_ignore(WRITTEN, "wiki", "CVE-2020-2")
    assert out == WRITTEN.replace("      - id: CVE-2020-2\n        reason: >\n          spread over\n          lines\n", "")
    assert "# first" in out and "link: http://example.test" in out


def test_cutting_refuses_what_it_cannot_do_safely():
    with pytest.raises(ValueError, match="by hand"):
        configfiles.cut_written_ignore(WRITTEN, "inline", "CVE-2020-5")          # written inside one line
    with pytest.raises(LookupError):
        configfiles.cut_written_ignore(WRITTEN, "wiki", "CVE-2020-5")            # that item does not ignore it
    mixed = WRITTEN + "  - {name: Two, preset: manual, ignore_cves: [{id: CVE-2020-1, reason: x}]}\n"
    with pytest.raises(ValueError, match="by hand"):
        configfiles.cut_written_ignore(mixed, "wiki", "CVE-2020-1")              # lines and entries do not pair up


def test_cutting_an_ignore_on_a_component():
    text = ("items:\n  - name: Cam\n    preset: manual\n    host: h\n    container: c\n    components:\n"
            "      - name: openssl\n        ignore_cves:\n          - {id: CVE-2020-7, reason: x}\n      - os\n")
    out = configfiles.cut_written_ignore(text, "cam--openssl", "CVE-2020-7")
    assert out == text.replace("        ignore_cves:\n          - {id: CVE-2020-7, reason: x}\n", "")
    with pytest.raises(LookupError):
        configfiles.cut_written_ignore(text, "cam", "CVE-2020-7")


def test_a_broken_or_odd_view_file_falls_back_to_the_default_order(tmp_path):
    from app.engine import Engine
    rows = [{"id": "a", "name": "A", "grp": "G", "parent": ""}, {"id": "b", "name": "B", "grp": "H", "parent": ""}]
    assert Engine.arrange(rows, "nonsense") == rows and Engine.arrange(rows, [{"H": ["B"]}, "G"]) == rows[::-1]
    (tmp_path / "users").mkdir()
    (tmp_path / "users" / "sam.yaml").write_text("groups: [unclosed", encoding="utf-8")
    assert configfiles.load_view(str(tmp_path), "Sam") == {}
    assert configfiles.load_view(str(tmp_path), "../auth") == {}
    with pytest.raises(ValueError):
        configfiles.save_view(str(tmp_path), "../auth", {"groups": ["G"]})
