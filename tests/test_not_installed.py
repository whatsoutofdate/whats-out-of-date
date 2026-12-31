"""A check that failed has printed no version. A program that is not there is "Not installed", any other
failure is "Check failed", and neither is ever read as a version or called up to date."""
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from app import presets, sources
from tests.test_support import context
from tests.test_web import H, signed_in, web  # noqa: F401  (web is a fixture)

SCRIPTS = Path(__file__).resolve().parent.parent / "host-scripts"
REAL_SH = "/bin/sh" if os.path.exists("/bin/sh") else None
needs_sh = pytest.mark.skipif(not REAL_SH or os.name == "nt", reason="needs a POSIX shell")
# what really came back from a host with no Node.js, before the probe scripts were changed
SHELL_SAID = "/usr/local/sbin/wood-probe: 90: node: not found\n"
OUTPUTS = {  # what each tool prints for its version
    "php": ("PHP 8.3.6 (cli) (built: Mar 19 2026 10:08:38) (NTS)\nCopyright (c) The PHP Group\n", "8.3.6"),
    "nginx": ("nginx version: nginx/1.26.3\n", "1.26.3"),
    "openresty": ("nginx version: openresty/1.25.3.1\n", "1.25.3.1"),
    "node": ("v22.14.0\n", "22.14.0"),
    "python": ("Python 3.12.3\n", "3.12.3"),
    "openssl": ("OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)\n", "3.0.13"),
    "java": ('openjdk version "21.0.6" 2025-01-21\nOpenJDK Runtime Environment (build 21.0.6+7-Ubuntu-124.04.1)\n', "21.0.6"),
    "mongodb": ("db version v7.0.14\nBuild Info: {\n", "7.0.14"),
    "mariadb": ("mariadb from 11.4.2-MariaDB, client 15.2 for debian-linux-gnu (x86_64) using  EditLine wrapper\n", "11.4.2"),
    "postgres": ("postgres (PostgreSQL) 16.8 (Ubuntu 16.8-0ubuntu0.24.04.1)\n", "16.8"),
}


class StatusSSH:
    """An SSH pool that says how the command ended, as the real one does."""
    def __init__(self, out="", code=0, error=None):
        self.cfg, self.out, self.code, self.error, self.sent = {}, out, code, error, []

    def run_status(self, host, command, timeout=30, user=None):
        self.sent.append(command)
        if self.error:
            raise self.error
        return self.out, self.code

    def run(self, host, command, timeout=30, user=None):
        return self.run_status(host, command)[0]

    def close(self):
        pass


def read(component, out, code):
    spec = {"type": "ssh", "host": "h", "command": "wood-probe component - " + component, "strict": True,
            "regex": presets.COMPONENTS[component]["regex"]}
    ctx = context(StatusSSH(out, code))
    return sources.detect({"detect": spec}, {}, ctx)


# ---------------------------------------------------------------- reading a version
@pytest.mark.parametrize("component", sorted(OUTPUTS))
def test_each_component_is_read_with_a_pattern_of_its_own(component):
    out, version = OUTPUTS[component]
    assert read(component, out, 0) == {"version": version, "mode": "version"}
    assert read(component, "WARNING: something else first\n" + out, 0)["version"] == version      # searched line by line
    # no pattern takes a number out of another tool's output, or out of an error
    for other, (theirs, _) in OUTPUTS.items():
        same = {other, component} <= {"nginx", "openresty"} or other == component
        if not same:
            assert not re.search(presets.COMPONENTS[component]["regex"], theirs, re.M | re.S), (component, other)
    for junk in (SHELL_SAID, "sh: 1: node: not found\n", "Error response from daemon: container 4f9a is not running\n",
                 "90\n", "connection timed out after 30 seconds\n", "version 2\n", ""):
        assert not re.search(presets.COMPONENTS[component]["regex"], junk, re.M | re.S), (component, junk)


def test_a_missing_program_is_not_installed_and_no_version_is_read_from_the_complaint():
    for out in (SHELL_SAID, "", "not installed\n", "v22.14.0\n"):      # even a real-looking version does not count
        with pytest.raises(sources.NotInstalled, match="^Not installed"):
            read("node", out, 127)
    with pytest.raises(sources.NotInstalled, match="node: not found"):                              # the reason is kept
        read("node", SHELL_SAID, 127)
    with pytest.raises(sources.NotInstalled):                                                       # an older docker says it with 126
        read("node", 'OCI runtime exec failed: exec: "node": executable file not found in $PATH\n', 126)


@pytest.mark.parametrize("out, code, says", [
    ("Error response from daemon: container 4f9a is not running\n", 1, "Check failed (exit code 1): Error response from daemon"),
    ("wood-probe: bad container name\n", 2, "Check failed (exit code 2)"),
    ("v22.14.0\n", 1, "Check failed (exit code 1)"),                  # failed, so what it printed is not trusted
    ("permission denied\n", 126, "Check failed (exit code 126)"),
    ("", 255, "Check failed (exit code 255)"),
])
def test_any_other_failure_is_a_failed_check(out, code, says):
    with pytest.raises(ValueError, match=re.escape(says)) as e:
        read("node", out, code)
    assert not isinstance(e.value, sources.NotInstalled)


def test_an_ssh_failure_is_passed_on_and_a_server_that_gives_no_code_is_read_as_before():
    spec = {"type": "ssh", "host": "h", "command": "x", "strict": True, "regex": presets.COMPONENTS["node"]["regex"]}
    with pytest.raises(OSError, match="timed out"):
        sources.detect({"detect": spec}, {}, context(StatusSSH(error=OSError("timed out"))))
    assert sources.detect({"detect": spec}, {}, context(StatusSSH("v22.14.0\n", None)))["version"] == "22.14.0"


def test_a_command_of_your_own_may_end_with_another_code_but_not_with_command_not_found():
    spec = {"type": "ssh", "host": "h", "command": "mytool --version; false", "regex": r"mytool (\d+\.\d+)"}
    assert sources.detect({"detect": spec}, {}, context(StatusSSH("mytool 4.2\n", 1)))["version"] == "4.2"
    with pytest.raises(sources.NotInstalled):
        sources.detect({"detect": spec}, {}, context(StatusSSH("sh: 1: mytool: not found\n", 127)))


# ---------------------------------------------------------------- what a check stores
CONFIG = """
    items:
      - name: Box
        preset: manual
        version: "1.0"
        host: h
        components: [{name: node, cve: false}]
    """


def check(e, out, code=0, error=None):
    ctx, bucket = context(StatusSSH(out, code, error)), []
    for item in e.items:
        e.check_item(item, ctx, {}, bucket)
    row = next(r for r in e.list_items() if r["component"] == "node")
    history = [h["version"] for h in e.db.q("SELECT version FROM history WHERE item_id=? ORDER BY id", (row["id"],))]
    return row, history, bucket


def test_a_missing_component_stores_no_version_no_history_and_is_never_up_to_date(load):
    e = load(CONFIG)
    assert e.config_error == ""
    row, history, bucket = check(e, SHELL_SAID, 127)
    assert (row["current"], row["status"], row["latest"]) == ("", "unknown", "")
    assert row["detect_error"].startswith("Not installed") and history == [] and bucket == []
    assert row["cve_source"] == "" and row["cve"]["total"] == 0 and row["eol"] == 0 and row["support"] == ""

    # it is installed later: read normally, as a first sighting
    row, history, _ = check(e, "v22.14.0\n")
    assert (row["current"], row["detect_error"], history) == ("22.14.0", "", ["22.14.0"]) and row["status"] != "unknown"

    # and removed again: everything known about it is cleared, and the history keeps only real versions
    row, history, bucket = check(e, "", 127)
    assert (row["current"], row["status"], row["latest"], row["eol_date"], row["cycle"]) == ("", "unknown", "", "", "")
    assert row["detect_error"] == "Not installed" and history == ["22.14.0"]
    assert not [ev for ev in bucket if ev["kind"] == "updated"]


@pytest.mark.parametrize("out, code, error", [
    ("Error response from daemon: container 4f9a is not running\n", 1, None),       # a stopped container
    ("", 0, OSError("Unable to connect to port 22 on h")),                          # ssh itself failed
])
def test_a_failed_check_keeps_the_last_version_it_read_and_adds_nothing(load, out, code, error):
    e = load(CONFIG)
    check(e, "v22.14.0\n")
    row, history, bucket = check(e, out, code, error)
    assert row["current"] == "22.14.0" and history == ["22.14.0"] and row["detect_error"]
    assert not row["detect_error"].startswith("Not installed")
    assert not [ev for ev in bucket if ev["kind"] == "updated"]
    # on a first check there is nothing to keep
    fresh = load(CONFIG.replace("Box", "Other"))
    row, history, _ = check(fresh, out, code, error)
    assert (row["current"], row["status"], history) == ("", "unknown", [])


def test_the_dashboard_never_calls_a_failed_or_missing_check_up_to_date():
    page = (SCRIPTS.parent / "app" / "static" / "index.html").read_text(encoding="utf-8")
    # up to the first place anything can be called up to date: the distribution's own status, then upstream's
    pill = page[page.index("function statusPill(i) {"):page.index('if (i.distro_status)')]
    assert page.index('if (i.distro_status)') < page.index('if (i.status === "ok")')
    assert "Not installed" in pill and "Unreachable" in pill and "Check failed" in pill             # all three come first
    assert pill.count("return") == 3 and "Up to date" not in pill


# ---------------------------------------------------------------- removing a component that is not installed
@pytest.mark.parametrize("before, after", [
    ("items:\n  - name: Box\n    host: h\n    components: [php, node, os]   # what it runs\n  - {name: Two, host: h, components: [node]}\n",
     "items:\n  - name: Box\n    host: h\n    components: [php, os]   # what it runs\n  - {name: Two, host: h, components: [node]}\n"),
    ("items:\n  - name: Box\n    components: [php, node]\n", "items:\n  - name: Box\n    components: [php]\n"),
    ("items:\n  - name: Box\n    components: [node]\n    host: h\n", "items:\n  - name: Box\n    components: []\n    host: h\n"),
    ("items:\n  - name: Box\n    components: [php, {name: node, cve: false}, os]\n", "items:\n  - name: Box\n    components: [php, os]\n"),
    ("items:\n  - name: Box\n    components:\n      - php\n      # a note\n      - name: node\n        cve: false\n      - os\n    host: h\n",
     "items:\n  - name: Box\n    components:\n      - php\n      # a note\n      - os\n    host: h\n"),
    ("items:\n  - name: Box\n    components:\n      - php\n      - node\n\n  # next\n  - name: Two\n",
     "items:\n  - name: Box\n    components:\n      - php\n\n  # next\n  - name: Two\n"),
    ("items:\n  - name: Box\n    components:\n      - node\n    host: h\n", "items:\n  - name: Box\n    host: h\n"),
    ("- name: Box\n  components: [node, os]\n- name: Two\n", "- name: Box\n  components: [os]\n- name: Two\n"),          # an items file
    ("items:\r\n  - name: Box\r\n    components:\r\n      - node\r\n      - os\r\n", "items:\r\n  - name: Box\r\n    components:\r\n      - os\r\n"),
    ("items:\n  - {name: A Box, id: box, components: [node, os]}\n", "items:\n  - {name: A Box, id: box, components: [os]}\n"),
])
def test_one_component_is_taken_out_of_the_text_and_nothing_else_changes(before, after):
    from app import configfiles
    assert configfiles.cut_component(before, "box", "node") == after


def test_a_component_that_cannot_be_taken_out_safely_is_left_for_a_person():
    from app import configfiles
    with pytest.raises(LookupError):                                    # this file does not list it
        configfiles.cut_component("items:\n  - name: Box\n    components: [php]\n", "box", "node")
    with pytest.raises(LookupError):                                    # another item's is not touched
        configfiles.cut_component("items:\n  - name: Other\n    components: [node]\n", "box", "node")
    for text in ("items:\n  - name: Box\n    components: [node, node]\n",                                   # which one?
                 "shared: &c [node, os]\nitems:\n  - name: Box\n    components: *c\n  - name: Two\n    components: *c\n"):
        with pytest.raises(ValueError, match="by hand"):
            configfiles.cut_component(text, "box", "node")


def test_the_remove_button_works_only_for_a_component_that_is_not_installed(web, tmp_path):
    cfg = tmp_path / "config"
    cfg.mkdir()
    written = ("items:\n  - name: Box\n    preset: manual\n    version: \"1.0\"\n    host: h\n"
               "    components: [{name: php, cve: false}, {name: node, cve: false}]   # what it runs\n")
    (cfg / "config.yaml").write_text(written, encoding="utf-8", newline="\n")
    main, new, pw = web()
    admin = signed_in(new, "admin", pw)
    viewer = signed_in(new, "sam", admin.post("/api/users", headers=H, json={"name": "Sam", "role": "viewer"}).json()["password"])
    e, on_disk = main.engine, lambda: (cfg / "config.yaml").read_text(encoding="utf-8")

    check(e, "v22.14.0\n")                              # node is there; php's check printed nothing it knows
    for target in ("box--node", "box--php"):            # installed, or failed some other way: not removable here
        r = admin.delete(f"/api/items/{target}/component", headers=H)
        assert r.status_code == 409 and "by hand" in r.json()["detail"], r.text
    assert admin.delete("/api/items/box/component", headers=H).status_code == 404          # not a component
    assert admin.delete("/api/items/nothing--node/component", headers=H).status_code == 404
    assert on_disk() == written

    check(e, SHELL_SAID, 127)                           # now neither is installed
    assert viewer.delete("/api/items/box--node/component", headers=H).status_code == 403   # admins only
    assert new().delete("/api/items/box--node/component", headers=H).status_code == 401
    assert on_disk() == written
    r = admin.delete("/api/items/box--node/component", headers=H)
    assert r.status_code == 200 and r.json() == {"ok": True, "file": "config.yaml", "parent": "box", "error": ""}, r.text
    assert on_disk() == written.replace(", {name: node, cve: false}", "")                  # the comment and the rest stay
    assert [i["id"] for i in e.items] == ["box", "box--php"]
    assert "box--node" not in [i["id"] for i in e.list_items()]
    # its history is kept in the database, as for any item taken out of the configuration
    assert e.db.q("SELECT version FROM history WHERE item_id='box--node'")[0]["version"] == "22.14.0"
    assert admin.delete("/api/items/box--node/component", headers=H).status_code == 404    # already gone


def test_a_component_that_comes_from_a_preset_is_not_removed_here(web, tmp_path):
    cfg = tmp_path / "config"
    (cfg / "presets").mkdir(parents=True)
    (cfg / "presets" / "stack.yaml").write_text("stack:\n  detect: {type: manual}\n  components: [{name: node, cve: false}]\n", encoding="utf-8")
    written = "items:\n  - {name: Box, preset: stack, version: \"1.0\", host: h}\n"
    (cfg / "config.yaml").write_text(written, encoding="utf-8", newline="\n")
    main, new, pw = web()
    if "box--node" not in [i["id"] for i in main.engine.items]:
        pytest.skip("presets do not carry components")
    check(main.engine, SHELL_SAID, 127)
    r = signed_in(new, "admin", pw).delete("/api/items/box--node/component", headers=H)
    assert r.status_code == 409 and "preset" in r.json()["detail"]
    assert (cfg / "config.yaml").read_text(encoding="utf-8") == written


def test_the_button_is_only_drawn_for_a_missing_component_and_asks_first():
    page = (SCRIPTS.parent / "app" / "static" / "index.html").read_text(encoding="utf-8")
    assert 'd.parent && notInstalled(d)' in page and 'class="adminonly" id="dropComp"' in page
    click = page[page.index('$("#dropComp").onclick'):page.index('if ($("#saveV")) $("#saveV").onclick')]
    assert click.index("confirm(") < click.index("/component") and "still working as it should without" in click


# ---------------------------------------------------------------- the probe scripts
def probe(tmp_path, script, programs, *args):
    """Run a probe script with only `programs` on its PATH. Each is {name: shell text}."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    for name, body in {"sh": 'exec /bin/sh "$@"', **programs}.items():
        path = bin_dir / name
        path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8", newline="\n")
        path.chmod(path.stat().st_mode | stat.S_IEXEC)
    text = (SCRIPTS / script).read_text(encoding="utf-8")
    text, n = re.subn(r"^PATH=.*$", f"PATH={bin_dir}", text, count=1, flags=re.M)
    assert n == 1
    copy = tmp_path / script
    copy.write_text(text, encoding="utf-8", newline="\n")
    done = subprocess.run([REAL_SH, str(copy), *args], capture_output=True, text=True, timeout=30)
    return done.returncode, done.stdout, done.stderr


PCT = 'shift 3; exec "$@"'          # stands in for `pct exec <ctid> -- <command>`: runs the command here
DOCKER_MISSING = 'echo "OCI runtime exec failed: exec: \\"$3\\": executable file not found in \\$PATH: unknown"; exit 127'
DOCKER_STOPPED = 'echo "Error response from daemon: container 4f9a is not running"; exit 1'
WHERE = {"wood-host-probe": ("component", "-"), "wood-probe": ("component", "101", "-")}
IN_APP = {"wood-host-probe": ("component", "app"), "wood-probe": ("component", "101", "app")}


@needs_sh
@pytest.mark.parametrize("script", ["wood-host-probe", "wood-probe"])
def test_the_probe_answers_not_installed_with_127_and_prints_no_number(tmp_path, script):
    code, out, err = probe(tmp_path, script, {"pct": PCT}, *WHERE[script], "node")
    assert (code, out, err) == (127, "", "not installed\n")
    assert not re.search(r"\d", out + err)                                              # nothing to mistake for a version

    code, out, err = probe(tmp_path, script, {"pct": PCT, "node": "echo v22.14.0"}, *WHERE[script], "node")
    assert (code, out.strip(), err) == (0, "v22.14.0", "")                              # normal output

    # the stand-in still works, and only when both are missing is it "not installed"
    code, out, err = probe(tmp_path, script, {"pct": PCT, "psql": 'echo "psql (PostgreSQL) 16.8"'}, *WHERE[script], "postgres")
    assert (code, out.strip(), err) == (0, "psql (PostgreSQL) 16.8", "")
    code, out, err = probe(tmp_path, script, {"pct": PCT, "mysql": 'echo "mysql  Ver 15.1 Distrib 10.11.6-MariaDB"'}, *WHERE[script], "mariadb")
    assert code == 0 and "10.11.6-MariaDB" in out
    (tmp_path / "bin" / "psql").unlink()
    assert probe(tmp_path, script, {"pct": PCT}, *WHERE[script], "postgres") == (127, "", "not installed\n")


@needs_sh
@pytest.mark.parametrize("script", ["wood-host-probe", "wood-probe"])
def test_inside_a_container_a_missing_program_and_a_stopped_container_are_told_apart(tmp_path, script):
    code, out, err = probe(tmp_path, script, {"pct": PCT, "docker": DOCKER_MISSING}, *IN_APP[script], "node")
    assert (code, out, err) == (127, "", "not installed\n")
    code, out, err = probe(tmp_path, script, {"pct": PCT, "docker": DOCKER_STOPPED}, *IN_APP[script], "node")
    assert code == 1 and "is not running" in out and "not installed" not in err
    code, out, err = probe(tmp_path, script, {"pct": PCT, "docker": 'echo v22.14.0'}, *IN_APP[script], "node")
    assert (code, out.strip()) == (0, "v22.14.0")
    # still refused: an unknown component, a bad container name, extra words
    for bad in ((*WHERE[script], "curl"), (*IN_APP[script][:-1], "a;b", "node"), (*WHERE[script], "node", "extra")):
        code, out, err = probe(tmp_path, script, {"pct": PCT, "docker": "echo no"}, *bad)
        assert code == 2 and out == "" and err.startswith("wood-probe: ")


@pytest.mark.parametrize("script", ["wood-host-probe", "wood-probe"])
def test_the_probe_scripts_say_why_and_keep_the_fixed_list(script):
    text = (SCRIPTS / script).read_text(encoding="utf-8")
    assert "\r" not in text and 'echo "not installed" >&2' in text and 'exit "$code" ;;' in text
    assert "inside mariadb --version || inside mysql --version || code=$?" in text
    assert "inside postgres --version || inside psql --version || code=$?" in text
    assert shutil.which("sh") is None or subprocess.run(["sh", "-n", str(SCRIPTS / script)]).returncode == 0
