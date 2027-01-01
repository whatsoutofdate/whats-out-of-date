"""How an e-mail from WOOD looks: the dashboard's layout and the theme's colours, as far as mail allows.

A mail program is not a browser. It ignores style sheets and scripts, and the strictest ones (Outlook on
Windows) only lay things out reliably with tables. So everything here is tables with the styles written on
each element, and the colours are the theme's twelve, put in as plain values.

Classic Outlook on Windows draws mail with Word, which is stricter still. It ignores margins, padding and
width limits on anything that is not a table cell, and rounded corners everywhere. So every gap here is the
padding of a table cell, every background is also given as a bgcolor attribute, and the few things only
Outlook needs sit in "<!--[if mso]>" comments, which every other mail program skips.

Each function takes the colours to use, as themes.colours() gives them. Today that is the theme set for
everyone; when notifications go to people, it is that person's theme, and nothing here changes.
"""
import re
from datetime import date, datetime
from html import escape

FONT = "-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif"
SHOWN_EVENTS = 15      # "Since the last digest" lists this many, newest first, and counts the rest
WORST = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b")


def _text(words, c: dict) -> str:
    """Text from elsewhere, made safe to put in the page, with each CVE number a link to its entry."""
    return CVE.sub(lambda m: f'<a href="https://nvd.nist.gov/vuln/detail/{m.group(0)}" style="color:{c["info"]};'
                             f'text-decoration:underline">{m.group(0)}</a>', escape(str(words)))


def plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


GAP = "<!--[if mso]>&nbsp;<![endif]-->"      # Outlook drops a label's padding, so it gets spaces instead


def _pill(text: str, key: str, c: dict, solid: bool = False) -> str:
    colour, back = (c["panel"], c["bad"]) if solid else (c[key], c["chip"])
    return (f'{GAP}<span style="display:inline-block;padding:2px 9px;margin:1px 0 1px 4px;border-radius:999px;font-size:12px;'
            f'font-weight:700;white-space:nowrap;background:{back};color:{colour}">{GAP}{escape(text)}{GAP}</span>')


def _block(inner: str, padding: str = "0") -> str:
    """One row of the page. The space around it is the cell's padding, the one kind of space Outlook keeps."""
    return f'<tr><td style="padding:{padding}">{inner}</td></tr>'


def _whose(i: dict) -> str:
    """The distribution whose package this is: "Ubuntu 26.04" -> "Ubuntu". "" for most items."""
    return (i.get("distro_source") or "").rsplit(" ", 1)[0]


def _not_installed(i: dict) -> bool:
    return not i.get("current") and str(i.get("detect_error") or "").startswith("Not installed")


def status(i: dict) -> tuple:
    """([(text, colour, solid)], a line of small print): what the dashboard's status column says."""
    if _not_installed(i):
        return [("Not installed", "muted", False)], ""
    if i.get("detect_error") and not i.get("current"):
        return [("Unreachable", "bad", False)], str(i["detect_error"])[:120]
    if i.get("detect_error"):
        return [("Check failed", "warn", False)], f"last read {i['current']}"
    maint = i.get("support") == "maintenance" and not i.get("eol")
    extra, sub = [], ""
    if i.get("eol"):
        extra = [("End of life", "bad", False)]
        sub = f"branch {i['cycle']} ended {i['eol_date']}" if i.get("eol_date") else ""
    elif maint:
        extra = [("Maintenance mode", "maint", False)]
        sub = "security fixes " + (f"until {i['support_until']}" if i.get("support_until") else "only")
    elif i.get("support_note") and i.get("support_until"):      # a paid plan the app itself reported
        try:
            left = (date.fromisoformat(i["support_until"]) - date.today()).days
        except ValueError:
            left = 99
        if left <= 30:
            sub = f"updates {'ended' if left < 0 else 'until'} {i['support_until']}"
    cve = i.get("cve") or {}
    who = _whose(i)
    if i.get("distro_status"):
        kind = i["distro_status"]
        if kind == "update":
            return [("Update available", "info", False)] + extra, f"{who} offers {i['latest']}"
        if kind == "paid":
            return [(f"Fix needs {who} Pro", "warn", False)] + extra, f"for {cve.get('paid', 0)} of {plural(cve.get('total', 0), 'open CVE')}"
        if kind == "waiting":
            return [(f"Waiting on {who}", "muted", False)] + extra, f"{cve.get('waiting', 0)} open, no fix released yet"
        return [("Up to date", "ok", False)] + extra, sub
    if i.get("status") == "ok":
        return [("Up to date", "ok", False)] + extra, sub
    if i.get("status") == "outdated":
        level = str(i.get("level") or "")
        label = {"major": "Major update", "minor": "Minor update", "patch": "Patch update", "image": "New image"}.get(
            level, f"{level} behind" if level.endswith("commits") else "Update")
        return [(label, "warn" if level == "major" else "info", False)] + extra, sub
    return extra, sub


def cves(i: dict) -> list:
    """The pills of the dashboard's CVE column."""
    cve = i.get("cve") or {}
    total = cve.get("total", 0)
    if not total:
        return []
    out = [(f"{cve['kev']} exploited", "bad", True)] if cve.get("kev") else []
    serious = cve.get("critical", 0) or cve.get("high", 0) or cve.get("kev", 0)
    return out + [(plural(total, "CVE"), "bad" if serious else "warn", False)]


def _versions(i: dict) -> str:
    cur, new = str(i.get("current") or ""), str(i.get("latest") or "")
    if i.get("mode") == "digest":
        return "a newer image has been published" if i.get("status") == "outdated" else ""
    if i.get("status") == "outdated" and new and new != cur:
        return f"{cur} → {new}" + (f" · released {i['latest_date']}" if i.get("latest_date") else "")
    return cur


def _notable(i: dict) -> bool:
    """Is there anything to say about this component? One that is simply fine is left out."""
    cve = i.get("cve") or {}
    failed = i.get("detect_error") and not _not_installed(i)
    return bool(i.get("status") == "outdated" or cve.get("total") or i.get("eol") or i.get("support") == "maintenance" or failed)


def _risky(i: dict) -> bool:
    """Something to do about security, or something broken. An ordinary update is not this."""
    failed = i.get("detect_error") and not _not_installed(i)
    return bool((i.get("cve") or {}).get("act") or i.get("eol") or failed)


def _label(child: dict) -> str:
    return child.get("label") or str(child["name"]).split(": ", 1)[-1]


def _shown(pills: list, i: dict) -> list:
    """The pills of one row. "Up to date" is dropped when something else is said about the item: beside
    "End of life" or a CVE count it only makes the row harder to read."""
    every = pills + cves(i)
    return [p for p in every if p[0] != "Up to date"] if len(every) > 1 else every


def _row(i: dict, kids: list, c: dict, first: bool) -> str:
    pills, sub = status(i)
    notes = [s for s in (_versions(i), sub) if s]
    if _whose(i) and (i.get("cve") or {}).get("total"):
        notes.append(f"according to {_whose(i)}")
    line = "" if first else f"border-top:1px solid {c['line']};"
    out = [f'<tr><td bgcolor="{c["panel"]}" style="{line}padding:11px 6px 11px 16px;vertical-align:top">'
           f'<div style="font-size:15px;font-weight:600;color:{c["text"]}">{escape(str(i["name"]))}</div>'
           f'<div style="font-size:13px;color:{c["muted"]};margin-top:2px">{escape(" · ".join(notes))}</div></td>'
           f'<td align="right" width="44%" bgcolor="{c["panel"]}" style="{line}padding:11px 14px 11px 6px;vertical-align:top">'
           + "".join(_pill(t, k, c, s) for t, k, s in _shown(pills, i)) + "</td></tr>"]
    for k in kids:
        pills, sub = status(k)
        notes = [s for s in (_versions(k), sub) if s]
        if _whose(k) and (k.get("cve") or {}).get("total") and "no fix released" not in sub:
            notes.append(f"according to {_whose(k)}")
        out.append(f'<tr><td bgcolor="{c["panel"]}" style="padding:0 6px 9px 30px;vertical-align:top;font-size:13px;color:{c["muted"]}">'
                   f'<span style="color:{c["text"]};font-weight:600">{escape(_label(k))}</span> {escape(" · ".join(notes))}</td>'
                   f'<td align="right" width="44%" bgcolor="{c["panel"]}" style="padding:0 14px 9px 6px;vertical-align:top">'
                   + "".join(_pill(t, key, c, s) for t, key, s in _shown(pills, k)) + "</td></tr>")
    return "".join(out)


def _card(title: str, note: str, inner: str, c: dict) -> str:
    head = (f'<div style="font-size:12px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:{c["muted"]}">{escape(title)}'
            + (f' <span style="font-weight:400;text-transform:none;letter-spacing:0">· {escape(note)}</span>' if note else "") + "</div>")
    table = (f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="{c["panel"]}" style="background:{c["panel"]};'
             f'border:1px solid {c["line"]};border-radius:12px;border-collapse:separate">{inner}</table>')
    return _block(head, "22px 4px 8px") + _block(table)


def _tiles(tiles: list, c: dict) -> str:
    cells = []
    for n, label, key in tiles:
        colour = c[key] if n else c["text"]       # a nought is not coloured, as on the dashboard
        cells.append(f'<td width="{100 // len(tiles)}%" style="padding:0 4px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
                     f'bgcolor="{c["panel"]}" style="background:{c["panel"]};border:1px solid {c["line"]};border-radius:12px;border-collapse:separate"><tr>'
                     f'<td style="padding:12px 14px"><div style="font-size:26px;line-height:1.1;font-weight:700;color:{colour}">{n}</div>'
                     f'<div style="font-size:12px;color:{c["muted"]};margin-top:2px">{escape(label)}</div></td></tr></table></td>')
    return _block(f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>{"".join(cells)}</tr></table>', "8px 0 0")


def _page(heading: str, sub: str, rows: str, base_url: str, c: dict) -> str:
    """The whole message: a background that fills the window, and a column 680 wide in the middle of it.
    `rows` are _block()s."""
    button = _block(
        f'<table role="presentation" cellpadding="0" cellspacing="0"><tr><td bgcolor="{c["accent"]}" style="background:{c["accent"]};'
        f'border-radius:8px;padding:10px 18px"><a href="{escape(base_url)}" style="color:{c["bg"]};font-weight:600;font-size:14px;'
        f'text-decoration:none">Open What\'s Out of Date</a></td></tr></table>', "24px 4px 0") if base_url else ""
    head = _block(f'<div style="font-size:20px;font-weight:700;letter-spacing:-.01em;color:{c["text"]}">{escape(heading)}</div>'
                  f'<div style="font-size:13px;color:{c["muted"]};margin-top:2px">{escape(sub)}</div>', "0 4px")
    # The page says its own background too: where Outlook leaves a hairline between two rows, what shows
    # through is the page, and that is white unless told otherwise.
    return (f'<html><body bgcolor="{c["bg"]}" style="margin:0;padding:0;background:{c["bg"]}">'
            f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="{c["bg"]}" style="background:{c["bg"]}">'
            f'<tr><td align="center" style="padding:22px 10px 30px;font-family:{FONT};color:{c["text"]}">'
            # Outlook has no "no wider than": it is given a table of that width instead
            f'<!--[if mso]><table role="presentation" width="680" cellpadding="0" cellspacing="0" align="center"><tr><td><![endif]-->'
            f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" align="center" style="max-width:680px;margin:0 auto;'
            f'text-align:left;font-family:{FONT};color:{c["text"]}">{head}{rows}{button}</table>'
            f'<!--[if mso]></td></tr></table><![endif]--></td></tr></table></body></html>')


def digest(items: list, events: list, base_url: str, c: dict, summary: dict, when: datetime = None, who: str = "") -> str:
    """The digest: the dashboard's tiles, then what needs attention, what has an update, and what is worth
    knowing, each thing with the parts it relies on under it."""
    when = when or datetime.now()
    tops = [i for i in items if not i.get("parent")]
    kids = {}
    for i in items:
        if i.get("parent"):
            kids.setdefault(i["parent"], []).append(i)
    urgent, updates, notes, fine = [], [], [], 0
    for i in tops:
        mine = [k for k in kids.get(i["id"], []) if _notable(k)]
        if _risky(i) or any(_risky(k) for k in mine):
            urgent.append((i, mine))
        elif i.get("status") == "outdated":
            updates.append((i, mine))
        elif mine or _notable(i):
            notes.append((i, mine))
        else:
            fine += 1
    s = summary
    # the same tiles, with the same numbers, as the top of the dashboard
    second = [(s.get("eol", 0), "end of life", "bad"), (s.get("maintenance", 0), "maintenance mode", "maint"),
              (s.get("errors", 0), "unreachable", "warn")]
    if s.get("components"):
        second.append((s.get("components_at_risk", 0), f"of {s['components']} components at risk", "warn"))
    body = [_tiles([(s.get("total", len(tops)), "tracked", "text"), (s.get("outdated", 0), "updates available", "info"),
                    (s.get("vulnerable", 0), "with known CVEs", "warn"), (s.get("kev", 0), "exploited in the wild", "bad")], c),
            _tiles(second, c)]
    for title, note, rows in (("Needs attention", "a security fix to install, end of life, or a failed check", urgent),
                              ("Updates available", "", updates),
                              ("Worth knowing", "nothing to do yet", notes)):
        if rows:
            body.append(_card(title, note, "".join(_row(i, mine, c, n == 0) for n, (i, mine) in enumerate(rows)), c))
    if fine:
        body.append(_block(f'<div style="font-size:13px;color:{c["muted"]}">{plural(fine, "other item")} '
                           f'{"is" if fine == 1 else "are"} up to date with nothing to report.</div>', "14px 4px 0"))
    if events:
        shown = list(reversed(events))[:SHOWN_EVENTS]
        rows = "".join(f'<tr><td style="{"" if n == 0 else "border-top:1px solid " + c["line"] + ";"}padding:8px 16px;font-size:13px;'
                       f'color:{c["text"]}">{_text(e["title"], c)}</td></tr>' for n, e in enumerate(shown))
        more = len(events) - len(shown)
        if more:
            rows += (f'<tr><td style="border-top:1px solid {c["line"]};padding:8px 16px;font-size:13px;color:{c["muted"]}">'
                     f'and {more} earlier, in the history on the dashboard</td></tr>')
        body.append(_card("Since the last digest", "newest first", rows, c))
    return _page("What's Out of Date", f"Digest{' for ' + who if who else ''} · {when.strftime('%A %d %B %Y').replace(' 0', ' ')}",
                 "".join(body), base_url, c)


def _event_pill(e: dict) -> tuple:
    kind, sev = e.get("kind"), str(e.get("severity") or "").upper()
    if kind == "cve" and e.get("kev"):
        return "Exploited", "bad", True
    if kind == "cve":
        return (sev.title() or "CVE"), ("bad" if WORST.get(sev, 0) >= 3 else "warn"), False
    return {"release": ("Update", "info", False), "eol": ("End of life", "bad", False),
            "maintenance": ("Maintenance mode", "maint", False), "updated": ("Updated", "ok", False)}.get(kind, ("Change", "muted", False))


def alert(events: list, base_url: str, c: dict, heading: str = "") -> str:
    """An alert sent straight away: one line for each thing a check turned up, the exploited ones first."""
    order = sorted(events, key=lambda e: (not (e.get("kind") == "cve" and e.get("kev")), e.get("kind") != "cve",
                                          -WORST.get(str(e.get("severity") or "").upper(), 0)))
    rows = "".join(
        f'<tr><td style="{"" if n == 0 else "border-top:1px solid " + c["line"] + ";"}padding:10px 6px 10px 14px;vertical-align:top;'
        f'white-space:nowrap">{_pill(*_event_pill(e)[:2], c, _event_pill(e)[2])}</td>'
        f'<td style="{"" if n == 0 else "border-top:1px solid " + c["line"] + ";"}padding:11px 16px 11px 6px;font-size:14px;'
        f'color:{c["text"]}">{_text(e["title"], c)}</td></tr>' for n, e in enumerate(order))
    table = _block(f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="{c["panel"]}" style="background:{c["panel"]};'
                   f'border:1px solid {c["line"]};border-radius:12px;border-collapse:separate">{rows}</table>', "16px 0 0")
    return _page("What's Out of Date", heading or plural(len(events), "new thing") + " to know about", table, base_url, c)
