"""Notification channels: Home Assistant push, e-mail, ntfy and a generic webhook."""
import smtplib
import ssl
from email.message import EmailMessage
from html import escape

import requests


def ha_notify(cfg: dict, title: str, message: str, url: str = ""):
    """Call a Home Assistant notify service, e.g. notify.mobile_app_pixel."""
    domain, service = cfg.get("service", "notify.notify").split(".", 1)
    data = {"title": title, "message": message}
    if url:
        data["data"] = {"url": url, "clickAction": url}
    r = requests.post(f"{cfg['url'].rstrip('/')}/api/services/{domain}/{service}", json=data, timeout=15,
                      headers={"Authorization": f"Bearer {cfg['token']}"}, verify=cfg.get("verify", False))
    r.raise_for_status()


MAIL_VIA = ("smtp", "microsoft")     # how the email channel hands a message over; smtp when not said


def mail_via(cfg: dict) -> str:
    return str((cfg or {}).get("via") or "smtp").strip().lower()


def send_email(cfg: dict, subject: str, text: str, html: str = "", account=None):
    """Send one message. `account` is the signed-in Microsoft account (msmail.Account), needed only when
    the channel says `via: microsoft`."""
    microsoft = mail_via(cfg) == "microsoft"
    if microsoft and account is None:
        raise ValueError("no Microsoft account was given to send from")
    msg = EmailMessage()
    msg["Subject"] = subject
    # Microsoft sends as the account that signed in and refuses any other sender
    sender = account.sender() if microsoft else cfg.get("from") or cfg.get("username")
    if sender:
        msg["From"] = sender
    to = cfg["to"] if isinstance(cfg["to"], list) else [cfg["to"]]
    msg["To"] = ", ".join(to)
    msg.set_content(text)
    if html:
        # base64, not "quoted-printable": that one breaks long lines with a "=" at the end of each, and a
        # mail service that mishandles one of those breaks leaves stray "=" signs and lost letters all
        # through the page. base64 has nothing in it that can be misread.
        msg.add_alternative(html, subtype="html", cte="base64")
    if microsoft:
        account.send(cfg, msg)
        return
    port = int(cfg.get("port", 587))
    if cfg.get("ssl") or port == 465:
        server = smtplib.SMTP_SSL(cfg["host"], port, timeout=30, context=ssl.create_default_context())
    else:
        server = smtplib.SMTP(cfg["host"], port, timeout=30)
        if cfg.get("starttls", port == 587):
            server.starttls(context=ssl.create_default_context())
    with server:
        if cfg.get("username"):
            server.login(cfg["username"], cfg.get("password", ""))
        server.send_message(msg)


def _delivered(r, what: str):
    """Like raise_for_status, but without the address in the message: a webhook URL is a secret."""
    if r.status_code >= 400:
        raise ValueError(f"{what} answered HTTP {r.status_code}: {r.text.strip()[:120]}")


def ntfy(cfg: dict, title: str, message: str, url: str = "", urgent: bool = False):
    """Publish to an ntfy topic. `url` is the topic's address, e.g. https://ntfy.sh/my-topic."""
    server, _, topic = cfg["url"].rstrip("/").rpartition("/")
    if not topic or "://" not in server:
        raise ValueError("ntfy url must be the topic address, e.g. https://ntfy.sh/my-topic")
    data = {"topic": topic, "title": title, "message": message, "priority": 5 if urgent else int(cfg.get("priority", 3))}
    if url:
        data["click"] = url
    auth = (cfg["username"], cfg.get("password", "")) if cfg.get("username") else None
    headers = {"Authorization": f"Bearer {cfg['token']}"} if cfg.get("token") else {}
    r = requests.post(server, json=data, headers=headers, auth=auth, timeout=15, verify=cfg.get("verify", True))
    _delivered(r, "ntfy")


def webhook(cfg: dict, title: str, message: str, url: str = "", urgent: bool = False):
    """POST a JSON body to any URL. `format` picks the shape: json (title/message/url/priority, which
    Gotify also accepts), discord ({"content"}) or slack ({"text"}, also Mattermost and Rocket.Chat)."""
    fmt = str(cfg.get("format", "json")).lower()
    text = f"**{title}**\n{message}" + (f"\n{url}" if url else "")
    if fmt == "discord":
        data = {"content": text[:1900]}
    elif fmt == "slack":
        data = {"text": text.replace("**", "*")}
    elif fmt == "json":
        data = {"title": title, "message": message, "url": url, "priority": 8 if urgent else 5}
    else:
        raise ValueError(f"unknown webhook format {fmt!r} (use json, discord or slack)")
    try:
        r = requests.post(cfg["url"], json=data, headers=cfg.get("headers") or {}, timeout=15,
                          verify=cfg.get("verify", True))
    except requests.RequestException as e:
        raise ValueError(f"webhook could not be reached ({type(e).__name__})") from None
    _delivered(r, "webhook")


def wanted(event: dict, kinds: list) -> bool:
    """Does this event match a filter list like [kev, critical, high, release, updated, eol, maintenance]?"""
    kinds = [k.lower() for k in kinds or []]
    if event["kind"] == "cve":
        return ("kev" in kinds and event["kev"]) or event["severity"].lower() in kinds or "cve" in kinds
    return event["kind"] in kinds


def push_text(events: list):
    """One compact notification for everything a run turned up."""
    kev = [e for e in events if e["kind"] == "cve" and e["kev"]]
    cves = [e for e in events if e["kind"] == "cve" and not e["kev"]]
    rel = [e for e in events if e["kind"] == "release"]
    other = [e for e in events if e["kind"] not in ("cve", "release")]
    bits = []
    if kev:
        bits.append(f"{len(kev)} exploited CVE{'s' * (len(kev) != 1)}")
    if cves:
        bits.append(f"{len(cves)} new CVE{'s' * (len(cves) != 1)}")
    if rel:
        bits.append(f"{len(rel)} update{'s' * (len(rel) != 1)}")
    if other and not bits:
        bits.append(f"{len(other)} change{'s' * (len(other) != 1)}")
    ordered = kev + cves + rel + other
    lines = [e["title"] for e in ordered[:8]]
    if len(ordered) > 8:
        lines.append(f"... and {len(ordered) - 8} more")
    return "What's Out of Date: " + ", ".join(bits), "\n".join(lines)


def digest_push(items: list, cves_by_item: dict) -> str:
    """Short digest body that fits a phone notification."""
    lines = []
    comps = [i for i in items if i.get("parent")]
    items = [i for i in items if not i.get("parent")]
    vulnerable = [i for i in items if cves_by_item.get(i["id"])]
    if vulnerable:
        parts = []
        for i in vulnerable:
            cs = cves_by_item[i["id"]]
            kev = sum(1 for c in cs if c["kev"])
            parts.append(f"{i['name']} ({len(cs)}" + (f", {kev} exploited" if kev else "") + ")")
        lines.append("CVEs: " + ", ".join(parts))
    outdated = [i for i in items if i["status"] == "outdated"]
    if outdated:
        shown = [f"{i['name']} {i['current'][:28]} -> {i['latest'][:28]}" if i["mode"] == "version"
                 else f"{i['name']} ({i['level']} behind)" if i["mode"] == "commit"
                 else f"{i['name']} (new image)" for i in outdated[:10]]
        if len(outdated) > 10:
            shown.append(f"and {len(outdated) - 10} more")
        lines.append("Updates: " + "; ".join(shown))
    eol = [i["name"] for i in items if i["eol"]]
    if eol:
        lines.append("End of life: " + ", ".join(eol))
    maint = [f"{i['name']} {i['current']}" if i.get("parent") else i["name"]
             for i in items + comps if i.get("support") == "maintenance"]
    if maint:
        lines.append("Maintenance mode: " + ", ".join(maint[:8]) + (f", and {len(maint) - 8} more" if len(maint) > 8 else ""))
    risky = []
    for i in comps:
        cs = cves_by_item.get(i["id"], [])
        n = len(cs)
        if i.get("distro_source"):      # the distribution's own package: only what can be acted on is listed here
            n = sum(1 for c in cs if c.get("state") in ("fix", "paid") or c["kev"])
        if n or i["eol"]:
            risky.append(f"{i['name']} {i['current']} (" + " + ".join(
                ([f"{n} CVE{'s' * (n != 1)}"] if n else []) + (["end of life"] if i["eol"] else [])) + ")")
    if risky:
        lines.append("Components: " + "; ".join(risky[:8]) + (f"; and {len(risky) - 8} more" if len(risky) > 8 else ""))
    down = [i["name"] for i in items if i["detect_error"]]
    if down:
        lines.append("Not reachable: " + ", ".join(down))
    return "\n".join(lines) or "Everything tracked is up to date with no known CVEs."


SHOWN_EVENTS = 15      # how many lines "Since the last digest" lists before it counts the rest


def digest_bodies(items: list, cves_by_item: dict, events: list, base_url: str):
    """Plain-text and HTML bodies for the scheduled digest."""
    outdated = [i for i in items if i["status"] == "outdated"]
    vulnerable = [i for i in items if cves_by_item.get(i["id"])]
    tops = [i for i in items if not i.get("parent")]      # the things you run; the rest are what they rely on
    text = [f"{len(tops)} items tracked. {len(outdated)} of them or their components have an update available, "
            f"{len(vulnerable)} have known CVEs.", ""]
    html = [f"<p>{escape(text[0])}</p>"]

    def section(title, rows):
        if not rows:
            return
        text.extend([title, *[f"  - {r}" for r in rows], ""])
        html.append(f"<h3 style='margin:16px 0 6px'>{escape(title)}</h3><ul>"
                    + "".join(f"<li>{escape(r)}</li>" for r in rows) + "</ul>")

    vuln_rows = []
    for i in vulnerable:
        cs = cves_by_item[i["id"]]
        kev = sum(1 for c in cs if c["kev"])
        worst = max((c["severity"] or "UNKNOWN" for c in cs),
                    key=lambda s: {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(s, 0))
        fixed = sum(1 for c in cs if c["fixed_in_latest"])
        row = f"{i['name']} {i['current']}: {len(cs)} CVE(s), worst {worst}"
        whose = (i.get("distro_source") or "").rsplit(" ", 1)[0]     # "Ubuntu 26.04" -> "Ubuntu"; "" for most items
        if whose:
            row += f", according to {whose}"
        if kev:
            row += f", {kev} EXPLOITED IN THE WILD"
        if fixed and i["status"] == "outdated":
            row += f" - {fixed} fixed by updating to {i['latest']}"
        if whose:
            paid = sum(1 for c in cs if c.get("state") == "paid")
            if paid:
                row += f" - {paid} fixed only with {whose} Pro"
            if not fixed and not paid:
                row += " - no fix released yet"
        vuln_rows.append(row)
    section("Known vulnerabilities in installed versions", vuln_rows)
    section("Updates available", [
        f"{i['name']}: {i['current']} -> {i['latest']}"
        + (f" (released {i['latest_date']})" if i["latest_date"] else "") for i in outdated])
    section("End of life", [f"{i['name']} {i['current']} (branch {i['cycle']} ended {i['eol_date']})"
                            for i in items if i["eol"]])
    section("Maintenance mode", [
        f"{i['name']} {i['current']} (" + (f"security fixes until {i['support_until']}" if i.get("support_until")
                                           else "security fixes only") + ")"
        + (f" - {i['support_note']}" if i.get("support_note") else "")
        for i in items if i.get("support") == "maintenance"])
    recent = [e["title"] for e in reversed(events)][:SHOWN_EVENTS]
    if len(events) > len(recent):
        recent.append(f"and {len(events) - len(recent)} earlier, in the history on the dashboard")
    section("Since the last digest (newest first)", recent)
    section("Could not be checked", [f"{i['name']}: {i['detect_error']}" for i in items if i["detect_error"]])
    if base_url:
        text.append(base_url)
        html.append(f"<p><a href='{escape(base_url)}'>Open What's Out of Date</a></p>")
    return "\n".join(text), "<div style='font-family:sans-serif;font-size:14px'>" + "".join(html) + "</div>"
