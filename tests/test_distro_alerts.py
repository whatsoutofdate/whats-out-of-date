"""Alerts for a component that is the distribution's own package go by the distribution's list: a CVE it
newly counts as open, one that starts being exploited, and a fix that can be installed. Each is sent once."""
import pytest

from app import notify, vuln
from tests.test_distro import CONFIG, HostSSH, answer, no_network, scan  # noqa: F401  (no_network is a fixture)
from tests.test_support import context

MATCHED = CONFIG.replace("{name: openssl, cve: false}", "{name: openssl}")
OFFERED = "openssl|openssl|3.5.5-1ubuntu3.8|Ubuntu|3.5.5-1ubuntu3.9"
KEV = {"CVE-2026-0001": {"dateAdded": "2026-12-30", "knownRansomwareCampaignUse": "Unknown"}}


def open_(*names):
    return answer(scan({"openssl": [(n, "vulnerable", None, None) for n in names]}))


def run(e, distro, kev=None):
    """One check of everything. Returns the alerts it queued, as their titles."""
    assert e.config_error == ""
    bucket, ctx = [], context(HostSSH(distro))
    for item in e.items:
        e.check_item(item, ctx, kev or {}, bucket, force_cve=True)
    return [b["title"] for b in bucket if b["item_id"] == "server--openssl"], bucket


@pytest.fixture
def matched(monkeypatch):
    """What the version-matched list finds for OpenSSL: set `.found` to a list of CVE names."""
    class Matched:
        found = []
    def lookup(cfg, version, key=""):
        return [{"cve_id": n, "severity": "HIGH", "score": 7.5, "summary": "About " + n, "published": "2026-12-01",
                 "url": "", "source": "nvd", "kev": 0, "kev_date": ""} for n in Matched.found]
    monkeypatch.setattr(vuln, "lookup", lookup)
    return Matched


def test_each_cve_the_distribution_counts_as_open_is_sent_once_and_not_repeated(load):
    e = load(CONFIG)
    titles, bucket = run(e, open_("CVE-2026-0001", "CVE-2026-0002"))
    assert titles == ["CVE-2026-0001 (High) affects Server: OpenSSL 3.5.5, according to Ubuntu - no fix released yet",
                      "CVE-2026-0002 (High) affects Server: OpenSSL 3.5.5, according to Ubuntu - no fix released yet"]
    assert all(b["kind"] == "cve" and b["severity"] == "HIGH" and notify.wanted(b, ["high"]) for b in bucket)
    assert run(e, open_("CVE-2026-0001", "CVE-2026-0002"))[0] == []        # still waiting: nothing new to say
    assert run(e, open_("CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"))[0] == [
        "CVE-2026-0003 (High) affects Server: OpenSSL 3.5.5, according to Ubuntu - no fix released yet"]


def test_the_version_matched_list_sends_nothing_for_the_distributions_own_package(load, matched):
    matched.found = ["CVE-2026-0001", "CVE-2020-1111", "CVE-2020-2222"]     # two of them fixed in the package long ago
    e = load(MATCHED)
    titles, _ = run(e, open_("CVE-2026-0001"))
    assert titles == ["CVE-2026-0001 (High) affects Server: OpenSSL 3.5.5, according to Ubuntu - no fix released yet"]
    assert len(e.db.q("SELECT * FROM cves WHERE item_id='server--openssl'")) == 3      # all still kept and shown
    assert run(e, open_("CVE-2026-0001"))[0] == []


def test_a_component_with_no_such_list_alerts_as_it_always_has(load, matched):
    matched.found = ["CVE-2020-1111"]
    e = load(MATCHED)
    titles, _ = run(e, answer(scan({}), scan_name="unsupported", os_id="debian"))
    assert titles == ["CVE-2020-1111 (High) affects Server: OpenSSL 3.5.5"]


def test_a_fix_that_can_be_installed_is_announced_once(load):
    e = load(CONFIG)
    run(e, open_("CVE-2026-0001", "CVE-2026-0002"))
    fixed = answer(scan({"openssl": [("CVE-2026-0001", "fixed", "esm-infra", "3.5.5-1ubuntu3.9+esm1"),
                                     ("CVE-2026-0002", "fixed", "security", "3.5.5-1ubuntu3.9")]}), pkgs=(OFFERED,))
    titles, bucket = run(e, fixed)
    assert titles == ["Server: OpenSSL: update 3.5.5-1ubuntu3.9 from Ubuntu fixes 1 CVE - installed 3.5.5-1ubuntu3.8",
                      "Server: OpenSSL: a fix for 1 CVE needs Ubuntu Pro - not in the free updates for 3.5.5-1ubuntu3.8"]
    assert all(b["kind"] == "release" and notify.wanted(b, ["release"]) and not notify.wanted(b, ["high"]) for b in bucket)
    assert run(e, fixed)[0] == []


def test_a_cve_that_starts_being_exploited_is_sent_again_as_exploited(load):
    e = load(CONFIG)
    run(e, open_("CVE-2026-0001", "CVE-2026-0002"))
    titles, bucket = run(e, open_("CVE-2026-0001", "CVE-2026-0002"), kev=KEV)
    assert titles == ["EXPLOITED CVE-2026-0001 in Server: OpenSSL 3.5.5 is now being used in attacks - no fix released yet"]
    assert bucket[0]["kev"] == 1 and notify.wanted(bucket[0], ["kev"])
    assert run(e, open_("CVE-2026-0001", "CVE-2026-0002"), kev=KEV)[0] == []


def test_one_that_is_exploited_when_first_seen_is_sent_once_not_twice(load):
    e = load(CONFIG)
    titles, _ = run(e, open_("CVE-2026-0001"), kev=KEV)
    assert titles == ["EXPLOITED CVE-2026-0001 (High) affects Server: OpenSSL 3.5.5, according to Ubuntu - no fix released yet"]


def test_the_version_matched_list_also_says_when_a_known_cve_starts_being_exploited(load, matched, monkeypatch):
    matched.found = ["CVE-2026-0001"]
    e = load(MATCHED)
    nothing = answer(scan({}), scan_name="unsupported", os_id="debian")
    assert run(e, nothing)[0] == ["CVE-2026-0001 (High) affects Server: OpenSSL 3.5.5"]
    assert run(e, nothing)[0] == []
    titles, bucket = run(e, nothing, kev=KEV)
    assert titles == ["EXPLOITED CVE-2026-0001 in Server: OpenSSL 3.5.5 is now being used in attacks"] and bucket[0]["kev"] == 1
    assert run(e, nothing, kev=KEV)[0] == []


def test_a_list_that_was_already_shown_before_alerts_went_by_it_is_not_sent_as_news(load):
    """The first check after the upgrade: the list is on the dashboard already, so only what is being
    exploited is sent. What is new after that is sent as usual."""
    e = load(CONFIG)
    run(e, open_("CVE-2026-0001", "CVE-2026-0002"))
    e.db.x("DELETE FROM events")                                           # as it was before this release:
    e.db.x("UPDATE items SET distro_alerts='' WHERE id='server--openssl'")  # the list kept, no alerts made from it
    titles, _ = run(e, open_("CVE-2026-0001", "CVE-2026-0002"), kev=KEV)
    assert titles == ["EXPLOITED CVE-2026-0001 (High) affects Server: OpenSSL 3.5.5, according to Ubuntu - no fix released yet"]
    kept = {r["key"]: r["digested"] for r in e.db.q("SELECT key, digested FROM events WHERE item_id='server--openssl'")}
    assert kept == {"cve:server--openssl:CVE-2026-0001": 0, "cve:server--openssl:CVE-2026-0002": 1}
    assert run(e, open_("CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"), kev=KEV)[0] == [
        "CVE-2026-0003 (High) affects Server: OpenSSL 3.5.5, according to Ubuntu - no fix released yet"]


def test_a_list_that_cannot_be_read_does_not_release_everything_it_kept_quiet(load, matched):
    matched.found = ["CVE-2026-0001", "CVE-2020-1111", "CVE-2020-2222"]
    e = load(MATCHED)
    run(e, open_("CVE-2026-0001"))
    assert run(e, RuntimeError("timed out"))[0] == []                       # the two old ones are not suddenly news
    matched.found.append("CVE-2026-0009")
    assert run(e, RuntimeError("timed out"))[0] == ["CVE-2026-0009 (High) affects Server: OpenSSL 3.5.5"]   # a new one still is
    assert run(e, open_("CVE-2026-0001"))[0] == []                          # read again: nothing is sent twice


def test_an_ignored_cve_sends_nothing(load):
    e = load(CONFIG.replace("{name: openssl, cve: false}", "{name: openssl, cve: false, ignore_cves: [CVE-2026-0001]}"))
    titles, _ = run(e, open_("CVE-2026-0001", "CVE-2026-0002"), kev=KEV)
    assert titles == ["CVE-2026-0002 (High) affects Server: OpenSSL 3.5.5, according to Ubuntu - no fix released yet"]


def test_the_digest_reports_such_a_component_by_the_distributions_list(load, matched, monkeypatch):
    matched.found = ["CVE-2026-0001", "CVE-2020-1111", "CVE-2020-2222"]
    e = load(MATCHED.replace("items:", "settings:\n      notify:\n        email: {host: mail.example.com, to: a@example.com}\n    items:"))
    run(e, open_("CVE-2026-0001"))
    sent = {}
    monkeypatch.setattr(notify, "send_email", lambda cfg, subject, text, html="", account=None: sent.update(text=text))
    e.send_digest("email")
    line = next(l for l in sent["text"].splitlines() if "OpenSSL" in l and "CVE(s)" in l)
    assert "1 CVE(s), worst HIGH, according to Ubuntu - no fix released yet" in line
    assert "3 CVE(s)" not in sent["text"]
