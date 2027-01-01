"""E-mail in the dashboard's layout and the theme's colours."""
import re
from datetime import datetime

from app import mailview, themes

LIGHT = themes.FALLBACK["light"]
DARK = themes.FALLBACK["dark"]
ZERO = {"total": 0, "kev": 0, "critical": 0, "high": 0, "fixable": 0, "act": 0, "waiting": 0, "paid": 0}


def item(name, current="1.0", status="ok", parent="", cve=None, **more):
    return {"id": name, "name": name, "parent": parent, "status": status, "current": current, "latest": current,
            "latest_date": "", "eol": 0, "cycle": "", "eol_date": "", "support": "", "support_until": "", "support_note": "",
            "detect_error": "", "mode": "version", "level": "", "distro_source": "", "distro_status": "",
            "cve": {**ZERO, **(cve or {})}, **more}


def section(html, title):
    """The part of a digest under one heading, up to the next heading."""
    parts = re.split(r"text-transform:uppercase[^>]*>", html)
    for part in parts[1:]:
        if part.startswith(title):
            return part
    return ""


def digest(items, events=(), colours=LIGHT, summary=None):
    return mailview.digest(items, list(events), "http://wood.example.lan", colours, summary or {}, datetime(2027, 1, 4))


def test_status_says_what_the_dashboard_says():
    assert mailview.status(item("a"))[0] == [("Up to date", "ok", False)]
    assert mailview.status(item("a", status="outdated", level="major"))[0] == [("Major update", "warn", False)]
    assert mailview.status(item("a", status="outdated", level="71 commits", mode="commit"))[0] == [("71 commits behind", "info", False)]
    assert mailview.status(item("a", eol=1, cycle="8.2", eol_date="2026-12-31")) == (
        [("Up to date", "ok", False), ("End of life", "bad", False)], "branch 8.2 ended 2026-12-31")
    assert mailview.status(item("a", support="maintenance", support_until="2028-06-30")) == (
        [("Up to date", "ok", False), ("Maintenance mode", "maint", False)], "security fixes until 2028-06-30")
    assert mailview.status(item("a", current="", detect_error="timed out"))[0] == [("Unreachable", "bad", False)]
    assert mailview.status(item("a", detect_error="timed out")) == ([("Check failed", "warn", False)], "last read 1.0")
    assert mailview.status(item("a", current="", detect_error="Not installed on this host"))[0] == [("Not installed", "muted", False)]


def test_status_of_a_distribution_package():
    waiting = item("a", distro_source="Ubuntu 26.04", distro_status="waiting", cve={"total": 7, "waiting": 7})
    assert mailview.status(waiting) == ([("Waiting on Ubuntu", "muted", False)], "7 open, no fix released yet")
    paid = item("a", distro_source="Ubuntu 26.04", distro_status="paid", cve={"total": 3, "paid": 2})
    assert mailview.status(paid) == ([("Fix needs Ubuntu Pro", "warn", False)], "for 2 of 3 open CVEs")
    offered = item("a", distro_source="Ubuntu 26.04", distro_status="update", latest="3.5.5-1ubuntu3.9")
    assert mailview.status(offered) == ([("Update available", "info", False)], "Ubuntu offers 3.5.5-1ubuntu3.9")


def test_maintenance_never_sits_beside_end_of_life():
    pills, _ = mailview.status(item("a", eol=1, support="maintenance", support_until="2028-06-30"))
    assert ("End of life", "bad", False) in pills and all(p[0] != "Maintenance mode" for p in pills)


def test_cve_pills():
    assert mailview.cves(item("a")) == []
    assert mailview.cves(item("a", cve={"total": 1})) == [("1 CVE", "warn", False)]
    assert mailview.cves(item("a", cve={"total": 4, "high": 1})) == [("4 CVEs", "bad", False)]
    assert mailview.cves(item("a", cve={"total": 4, "kev": 1})) == [("1 exploited", "bad", True), ("4 CVEs", "bad", False)]


def test_digest_sorts_items_into_the_three_lists():
    items = [item("Risky", cve={"total": 2, "act": 2}),
             item("Behind", status="outdated", level="patch", latest="1.1"),
             item("Quiet", support="maintenance", support_until="2028-06-30"),
             item("Fine"), item("Also fine")]
    html = digest(items)
    assert "Risky" in section(html, "Needs attention") and "Behind" not in section(html, "Needs attention")
    assert "Behind" in section(html, "Updates available") and "1.0 → 1.1" in section(html, "Updates available")
    assert "Quiet" in section(html, "Worth knowing")
    assert "2 other items are up to date with nothing to report." in html
    assert ">Fine<" not in html


def test_a_component_at_risk_brings_its_parent_to_needs_attention():
    items = [item("Box", status="outdated", level="minor", latest="2.0"),
             item("Box: PHP", parent="Box", label="PHP", eol=1, cycle="8.2", eol_date="2026-12-31"),
             item("Box: nginx", parent="Box", label="nginx")]
    top = section(digest(items), "Needs attention")
    assert "Box" in top and ">PHP<" in top and "End of life" in top
    assert ">nginx<" not in top                       # a component with nothing to report is left out
    assert section(digest(items), "Updates available") == ""


def test_waiting_on_a_distribution_is_not_needs_attention():
    items = [item("Server", status="nolatest"),
             item("Server: OpenSSL", parent="Server", label="OpenSSL", distro_source="Ubuntu 26.04", distro_status="waiting",
                  cve={"total": 7, "waiting": 7})]
    html = digest(items)
    assert section(html, "Needs attention") == ""
    assert "Waiting on Ubuntu" in section(html, "Worth knowing") and "7 CVEs" in section(html, "Worth knowing")


def test_digest_tiles_are_the_dashboard_numbers():
    html = digest([item("a")], summary={"total": 21, "outdated": 14, "vulnerable": 0, "kev": 0, "eol": 0, "maintenance": 8,
                                        "errors": 0, "components": 45, "components_at_risk": 2})
    for number, label in ((21, "tracked"), (14, "updates available"), (8, "maintenance mode"), (2, "of 45 components at risk")):
        assert re.search(rf">{number}</div><div [^>]*>{label}<", html), label
    assert f"color:{LIGHT['maint']}\">8<" in html
    assert f"color:{LIGHT['text']}\">0<" in html       # a nought is not coloured


def test_digest_lists_the_newest_events_and_counts_the_rest():
    events = [{"title": f"event {n}"} for n in range(1, 41)]
    part = section(digest([item("a")], events), "Since the last digest")
    assert part.index("event 40") < part.index("event 39")
    assert f"event {40 - mailview.SHOWN_EVENTS + 1}<" in part and f"event {40 - mailview.SHOWN_EVENTS}<" not in part
    assert f"and {40 - mailview.SHOWN_EVENTS} earlier" in part
    assert "earlier" not in digest([item("a")], events[:3])


def test_mail_is_drawn_in_the_colours_it_is_given():
    items = [item("Old", eol=1), item("Kept", support="maintenance")]
    light, dark = digest(items), digest(items, colours=DARK)
    assert f"background:{LIGHT['bg']}" in light and f"color:{LIGHT['maint']}" in light
    assert f"background:{DARK['bg']}" in dark and f"color:{DARK['maint']}" in dark and LIGHT["bg"] not in dark


def test_mail_needs_no_style_sheet_or_script():
    html = digest([item("a", status="outdated", latest="2")], [{"title": "x"}]) + mailview.alert([{"kind": "cve", "title": "x"}], "", LIGHT)
    for unwanted in ("<style", "<script", "<link", "var(--", "class="):
        assert unwanted not in html


def test_text_from_elsewhere_is_escaped():
    nasty = '<img src=x onerror="alert(1)">'
    html = digest([item(nasty, current=nasty, detect_error=nasty)], [{"title": nasty}])
    html += mailview.alert([{"kind": "release", "title": nasty}], "", LIGHT, nasty)
    assert "<img" not in html and "&lt;img" in html


def test_alert_puts_exploited_first_then_the_worst():
    events = [{"kind": "release", "title": "an update"},
              {"kind": "cve", "title": "a medium", "severity": "MEDIUM"},
              {"kind": "cve", "title": "a critical", "severity": "CRITICAL"},
              {"kind": "cve", "title": "an exploited low", "severity": "LOW", "kev": 1}]
    html = mailview.alert(events, "http://wood.example.lan", LIGHT, "4 things")
    order = [html.index(t) for t in ("an exploited low", "a critical", "a medium", "an update")]
    assert order == sorted(order)
    assert ">Exploited<" in html and ">Critical<" in html and ">Update<" in html
    assert 'href="http://wood.example.lan"' in html


def test_no_button_without_an_address():
    assert "Open What" not in mailview.alert([{"kind": "cve", "title": "x"}], "", LIGHT)
    assert "Open What" not in mailview.digest([item("a")], [], "", LIGHT, {})
