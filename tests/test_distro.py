"""What a distribution says about its own packages is kept beside the CVEs matched on the version number.
It never replaces them, and a question that fails is never read as "nothing open"."""
import base64
import gzip
import json
import re
from pathlib import Path

import pytest

from app import sources, transport
from tests.test_not_installed import needs_sh, probe
from tests.test_support import context

SCRIPTS = Path(__file__).resolve().parent.parent / "host-scripts"
CONFIG = """
    ssh: {hosts: {h: {probe: true}}}
    items:
      - name: Server
        preset: manual
        version: "1.0"
        host: h
        components: [{name: openssl, cve: false}, {name: python, cve: false}]
    """
OPENSSL = "openssl|openssl|3.5.5-1ubuntu3.8|Ubuntu|3.5.5-1ubuntu3.8"
PYTHON = "python3|python3.14-minimal|3.14.4-1ubuntu0.2|Ubuntu|3.14.4-1ubuntu0.2"


def pack(data) -> str:
    return base64.b64encode(gzip.compress(json.dumps(data).encode())).decode()


def scan(packages, result="success", errors=()):
    """An answer of `pro api u.pro.security.cves.v1`, from {package: [(cve, fix_status, fix_origin, fix_version)]}."""
    names = {c[0] for rows in packages.values() for c in rows}
    return {"result": result, "errors": list(errors), "warnings": [], "data": {"attributes": {
        "packages": {p: {"current_version": "1", "cves": [
            {"name": c[0], "fix_status": c[1], "fix_origin": c[2], "fix_version": c[3]} for c in rows]}
            for p, rows in packages.items()},
        "cves": {n: {"priority": "medium", "cvss_score": 7.5, "cvss_severity": "high", "description": "About " + n,
                     "published_at": "2026-12-22T14:19:00+00:00", "notes": []} for n in names}}}}


def answer(data=None, pkgs=(OPENSSL, PYTHON), os_id="ubuntu", scan_name="ubuntu-pro"):
    lines = [f"OS_ID={os_id}", 'OS_VERSION_ID="26.04"'] + [f"PKG={p}" for p in pkgs] + [f"SCAN={scan_name}"]
    if scan_name == "ubuntu-pro":
        lines.append("DATA=" + pack(data if data is not None else scan({})))
    return "\n".join(lines) + "\n"


class HostSSH:
    """A probed host: answers the component questions, and the distro-cves question with `distro`."""

    def __init__(self, distro, openssl="3.5.5", python="3.14.4"):
        self.cfg, self.sent, self.distro = {}, [], distro
        self.versions = {"openssl": f"OpenSSL {openssl} 27 Jan 2026", "python": f"Python {python}"}

    def run_status(self, host, command, timeout=30, user=None):
        self.sent.append(command)
        if "distro-cves" in command:
            if isinstance(self.distro, Exception):
                raise self.distro
            return self.distro, 0
        if " origin " in command:
            return "PACKAGED=no\nBINARY=\n", 0
        name = command.split()[-1]
        if name not in self.versions:
            return "", 127
        return self.versions[name], 0

    def run(self, host, command, timeout=30, user=None):
        return self.run_status(host, command, timeout, user)[0]

    def close(self):
        pass


def checked(load, distro, engine=None, force=True, **versions):
    e = engine or load(CONFIG)
    assert e.config_error == ""
    ctx = context(HostSSH(distro, **versions))
    for item in e.items:
        e.check_item(item, ctx, {}, [], force_cve=force)
    return e, {r["component"]: r for r in e.list_items() if r["parent"]}, ctx.ssh


def states(e, item_id):
    return {c["cve_id"]: c.get("distro_state") for c in e.detail(item_id)["cves"]}


# ---------------------------------------------------------------- what the list says
def test_open_cves_with_no_fix_are_counted_and_the_host_is_asked_once(load):
    seven = [(f"CVE-2026-12{n:04d}", "vulnerable", None, None) for n in range(7)]
    e, rows, ssh = checked(load, answer(scan({"openssl": seven, "python3.14-minimal": seven[:2]})))
    assert rows["openssl"]["distro_source"] == "Ubuntu 26.04"
    assert rows["openssl"]["distro_package"] == "openssl 3.5.5-1ubuntu3.8"
    assert rows["openssl"]["distro_candidate"] == "3.5.5-1ubuntu3.8"
    assert rows["openssl"]["cve"]["affects"] == 7 and rows["python"]["cve"]["affects"] == 2
    assert set(states(e, "server--openssl").values()) == {"open"}
    assert [c for c in ssh.sent if "distro-cves" in c] == ["wood-probe distro-cves"]     # one scan for both components
    assert rows["openssl"]["detect_error"] == "" and rows["openssl"]["distro_note"] == ""


def test_a_fix_that_is_waiting_one_that_needs_a_subscription_and_one_not_assessed_are_told_apart(load):
    data = scan({"openssl": [("CVE-2026-0001", "fixed", "standard-updates", "3.5.5-1ubuntu3.9"),
                             ("CVE-2026-0002", "fixed", "esm-apps", "3.5.5-1ubuntu3.8+esm1"),
                             ("CVE-2026-0003", "fixed", "esm-infra", "3.5.5-1ubuntu3.8+esm2"),
                             ("CVE-2026-0004", "unknown", None, None),
                             ("CVE-2026-0005", "vulnerable", None, None)]})
    e, rows, _ = checked(load, answer(data))
    assert states(e, "server--openssl") == {"CVE-2026-0001": "fix", "CVE-2026-0002": "paid", "CVE-2026-0003": "paid",
                                           "CVE-2026-0004": "unknown", "CVE-2026-0005": "open"}
    one = next(c for c in e.detail("server--openssl")["cves"] if c["cve_id"] == "CVE-2026-0001")
    assert one["distro_fix"] == "3.5.5-1ubuntu3.9" and one["distro_priority"] == "medium"
    assert one["severity"] == "HIGH" and one["score"] == 7.5 and one["url"] == "https://ubuntu.com/security/CVE-2026-0001"
    assert rows["openssl"]["cve"]["affects"] == 5         # not assessed is not "fixed": it stays in the count


def test_a_package_the_scan_leaves_out_has_nothing_open(load):
    e, rows, _ = checked(load, answer(scan({"bash": [("CVE-2026-0009", "vulnerable", None, None)]})))
    assert rows["openssl"]["distro_source"] == "Ubuntu 26.04" and rows["openssl"]["cve"]["affects"] == 0
    assert e.detail("server--openssl")["cves"] == []


def test_the_version_matched_list_is_kept_and_each_entry_says_what_the_distribution_says(load):
    e, rows, _ = checked(load, answer(scan({"openssl": [("CVE-2026-0005", "vulnerable", None, None),
                                                        ("CVE-2026-0007", "vulnerable", None, None)]})))
    for cve, sev in (("CVE-2026-0005", "MEDIUM"), ("CVE-2026-0006", "CRITICAL")):
        e.db.x("INSERT INTO cves(item_id,cve_id,version,severity,score,summary,published,url,source,first_seen) "
               "VALUES('server--openssl',?,'3.5.5',?,9.1,'s','2026-01-01','u','NVD','x')", (cve, sev))
    listed = e.detail("server--openssl")["cves"]
    assert {c["cve_id"]: c["distro_state"] for c in listed} == {
        "CVE-2026-0005": "open", "CVE-2026-0006": "", "CVE-2026-0007": "open"}     # nothing is left out
    assert next(c for c in listed if c["cve_id"] == "CVE-2026-0007").get("distro_only") is True
    assert not next(c for c in listed if c["cve_id"] == "CVE-2026-0005").get("distro_only")
    row = next(r for r in e.list_items() if r["id"] == "server--openssl")
    assert row["cve"]["total"] == 2 and row["cve"]["affects"] == 2      # the two counts are kept apart


# ---------------------------------------------------------------- when there is no such list
@pytest.mark.parametrize("pkgs", [
    ("openssl|openssl|3.5.5-1|LP-PPA-someone|3.5.5-1", PYTHON),     # a package from somewhere else
    ("openssl|openssl|3.5.5-1ubuntu3.8||3.5.5-1ubuntu3.8", PYTHON),  # the archive it came from is not known
    ("openssl||||", PYTHON),                                         # built from source: no package owns it
    (PYTHON,),                                                       # the host did not mention it
    ("openssl|openssl; rm -rf /|3.5.5|Ubuntu|3.5.5", PYTHON),        # not a package name
])
def test_a_component_that_is_not_the_distributions_own_package_gets_no_second_list(load, pkgs):
    e, rows, _ = checked(load, answer(scan({"openssl": [("CVE-2026-0005", "vulnerable", None, None)]}), pkgs=pkgs))
    r = rows["openssl"]
    assert r["distro_source"] == "" and r["distro_note"] == "" and r["cve"]["affects"] is None
    assert e.db.q("SELECT * FROM distro_cves WHERE item_id='server--openssl'") == []
    assert r["detect_error"] == "" and r["current"] == "3.5.5"


def test_a_distribution_with_no_list_to_read_is_left_as_it_was(load):
    _, rows, _ = checked(load, answer(os_id="debian", scan_name="unsupported",
                                      pkgs=("openssl|openssl|3.0.22-1~deb12u2|Debian|3.0.22-1~deb12u2",)))
    assert rows["openssl"]["distro_source"] == "" and rows["openssl"]["distro_note"] == ""


@pytest.mark.parametrize("distro, said", [
    (answer(scan_name="no-pro"), "pro"),                                             # Ubuntu without the pro client
    (answer(scan({}, result="failure", errors=[{"msg": "boom"}])), "did not succeed"),
    (answer(scan({}, errors=[{"msg": "boom"}])), "did not succeed"),
    (answer().replace("DATA=", "DATA=!!"), "could not be read"),
    (answer().rsplit("DATA=", 1)[0] + "DATA=\n", "could not be read"),               # `pro` printed nothing
    (TimeoutError("timed out"), "timed out"),
    ("wood-probe: unknown probe\n", "unknown probe"),                                # a host script older than this check
    ("", "no output"),
])
def test_a_scan_that_fails_says_so_and_is_never_a_count_of_zero(load, distro, said):
    good = answer(scan({"openssl": [("CVE-2026-0005", "vulnerable", None, None)]}))
    e, rows, _ = checked(load, good)
    assert rows["openssl"]["cve"]["affects"] == 1
    _, rows, _ = checked(load, distro, engine=e)
    r = rows["openssl"]
    assert said in r["distro_note"]
    assert r["distro_source"] == "" and r["cve"]["affects"] is None       # "not known", which is not 0
    assert e.db.q("SELECT * FROM distro_cves WHERE item_id='server--openssl'") == []
    assert r["detect_error"] == "" and r["current"] == "3.5.5"            # the item itself is fine
    _, rows, _ = checked(load, good, engine=e, force=False)               # and it is asked again next time
    assert rows["openssl"]["cve"]["affects"] == 1 and rows["openssl"]["distro_note"] == ""


def test_the_host_is_not_asked_again_until_the_cve_interval_has_passed(load):
    good = answer(scan({"openssl": [("CVE-2026-0005", "vulnerable", None, None)]}))
    e, _, _ = checked(load, good)
    _, rows, ssh = checked(load, good, engine=e, force=False)
    assert not [c for c in ssh.sent if "distro-cves" in c] and rows["openssl"]["cve"]["affects"] == 1
    _, _, ssh = checked(load, good, engine=e, force=False, openssl="3.5.6")      # a new version is asked about at once
    assert [c for c in ssh.sent if "distro-cves" in c]


def test_a_component_that_is_no_longer_installed_loses_its_list(load):
    e, rows, _ = checked(load, answer(scan({"openssl": [("CVE-2026-0005", "vulnerable", None, None)]})))
    ssh = HostSSH(answer())
    del ssh.versions["openssl"]
    ctx = context(ssh)
    for item in e.items:
        e.check_item(item, ctx, {}, [])
    row = next(r for r in e.list_items() if r["id"] == "server--openssl")
    assert row["distro_source"] == "" and row["cve"]["affects"] is None
    assert e.db.q("SELECT * FROM distro_cves WHERE item_id='server--openssl'") == []


def test_an_ignored_cve_is_not_counted(load):
    e = load(CONFIG.replace("{name: openssl, cve: false}", "{name: openssl, cve: false, ignore_cves: [CVE-2026-0005]}"))
    _, rows, _ = checked(load, answer(scan({"openssl": [("CVE-2026-0005", "vulnerable", None, None),
                                                        ("CVE-2026-0006", "vulnerable", None, None)]})), engine=e)
    assert rows["openssl"]["cve"]["affects"] == 1
    assert {c["cve_id"]: c["ignored"] for c in e.detail("server--openssl")["cves"]} == {
        "CVE-2026-0005": True, "CVE-2026-0006": False}


# ---------------------------------------------------------------- reading the answer safely
def test_an_answer_that_unpacks_too_large_is_refused(monkeypatch):
    big = pack({"result": "success", "errors": [], "pad": "x" * 200_000})
    monkeypatch.setattr(sources, "DISTRO_UNPACKED_LIMIT", 10_000)
    with pytest.raises(ValueError, match="larger than expected"):
        sources._unpack(big)
    monkeypatch.setattr(sources, "DISTRO_PACKED_LIMIT", 100)
    with pytest.raises(ValueError, match="larger than expected"):
        sources._unpack(big)


@pytest.mark.parametrize("data", [[], "text", {"result": "success", "errors": []},
                                  {"result": "success", "errors": [], "data": {"attributes": {"packages": []}}}])
def test_an_answer_of_another_shape_is_refused(data):
    with pytest.raises(ValueError):
        sources._ubuntu_cves(data, "openssl")


def test_entries_that_are_not_cve_names_are_dropped():
    data = scan({"openssl": [("CVE-2026-0005", "vulnerable", None, None), ("<script>", "vulnerable", None, None),
                             ("USN-1234-1", "vulnerable", None, None)]})
    assert [c["cve_id"] for c in sources._ubuntu_cves(data, "openssl")] == ["CVE-2026-0005"]


# ---------------------------------------------------------------- the question itself
def test_the_question_takes_nothing_from_the_caller_and_is_not_asked_of_containers(load):
    assert transport.distro_command("h", None, {"hosts": {"h": {"probe": True}}}) == "wood-probe distro-cves"
    assert transport.distro_command("h", "101", {}) == "wood-probe distro-cves 101"
    assert transport.distro_command("h", None, {}) == f"sh -c '{transport.DISTRO_SCRIPT}'"
    assert "'" not in transport.DISTRO_SCRIPT                      # it is handed to sh -c inside one pair of them
    for script in ("wood-host-probe", "wood-probe"):               # the host scripts carry the same text
        assert f"DISTRO='{transport.DISTRO_SCRIPT}'\n" in (SCRIPTS / script).read_text(encoding="utf-8")
    listed = re.search(r"for b in ([a-z0-9 ]+); do", transport.DISTRO_SCRIPT).group(1).split()
    assert sorted(listed) == sorted(transport.DISTRO_BINARIES.values())

    e = load("""
        items:
          - {name: App, preset: manual, version: "1.0", host: h, container: app, components: [openssl]}
          - {name: Box, preset: manual, version: "1.0", host: h, components: [openssl, mariadb]}
        """)
    kids = {i["id"]: i for i in e.items if i.get("parent")}
    assert "distro" not in kids["app--openssl"]                   # inside a container: the image's business
    assert "distro" not in kids["box--mariadb"]                   # not on the list
    assert kids["box--openssl"]["distro"]["binary"] == "openssl"


BASICS = {tool: f'exec /usr/bin/env PATH=/usr/bin:/bin {tool} "$@"' for tool in ("sed", "tr", "gzip", "base64", "readlink")}
PCT = 'shift 3; exec "$@"'          # stands in for `pct exec <ctid> -- <command>`: runs the command here


@needs_sh
@pytest.mark.parametrize("script, args", [("wood-host-probe", ("distro-cves",)), ("wood-probe", ("distro-cves", "101"))])
def test_the_probe_script_answers_in_the_shape_that_is_read(tmp_path, script, args):
    told = scan({"openssl": [("CVE-2026-0005", "vulnerable", None, None)]})
    stand_ins = {**BASICS, "pct": PCT, "sh": 'exec /bin/sh "$@"', "pro": f"/bin/cat <<'EOF'\n{json.dumps(told)}\nEOF"}
    code, out, err = probe(tmp_path, script, stand_ins, *args)
    assert code == 0, err
    got = sources.distro_answer(out)
    assert sorted(got["packages"]) == sorted(transport.DISTRO_BINARIES.values())
    assert got["scan"] in ("ubuntu-pro", "unsupported")
    if got["scan"] == "ubuntu-pro":                               # on Ubuntu: the stand-in's list comes back whole
        assert sources._unpack(got["data"]) == told


@needs_sh
@pytest.mark.parametrize("script, bad", [
    ("wood-host-probe", ("distro-cves", "openssl")), ("wood-host-probe", ("distro-cves", "-", "x")),
    ("wood-probe", ("distro-cves",)), ("wood-probe", ("distro-cves", "101", "openssl")), ("wood-probe", ("distro-cves", "1;id")),
])
def test_the_probe_script_refuses_anything_extra(tmp_path, script, bad):
    code, out, err = probe(tmp_path, script, {**BASICS, "pct": PCT}, *bad)
    assert code == 2 and out == "" and "wood-probe:" in err


def test_the_dashboard_shows_two_lists_and_never_drops_one():
    page = (Path(__file__).resolve().parent.parent / "app" / "static" / "index.html").read_text(encoding="utf-8")
    assert "Affects this computer (${hit.length})" in page
    assert "not affect this computer, according to ${who} (${rest.length})" in page
    assert "rest.map(cveCard)" in page and "hit.map(cveCard)" in page          # both lists are drawn
    assert "may include CVEs the distribution has already fixed" in page        # said when the list was not read
