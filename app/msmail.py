"""Sending e-mail from a Microsoft account (outlook.com, hotmail.com, live.com, or a work or school one).

Microsoft no longer lets a program log in to these mailboxes with a user name and password. It wants a
sign-in that the person approves on Microsoft's own page, after which the program holds a token, not the
password. This module does that sign-in, keeps the token, and hands messages to Microsoft's mail service
(Microsoft Graph) over HTTPS.

The sign-in is the "device code" kind, made for programs with no web address Microsoft could send the
browser back to: WOOD asks Microsoft for a short code, the person types it in at Microsoft's page, and WOOD
asks Microsoft now and then whether that has happened.

What is kept, in <data>/mail-microsoft.json, is the renewal ("refresh") token. Microsoft gives a new one
every time it is used, so the file is rewritten at each renewal. It is never sent to a browser.

Nothing a browser sends reaches an address here: the only hosts contacted are the two named below, and the
application ID and directory that go into the address are checked against a fixed shape first.
"""
import base64
import json
import os
import re
import threading
import time
from datetime import datetime, timezone

import requests

LOGIN = "https://login.microsoftonline.com"
SEND = "https://graph.microsoft.com/v1.0/me/sendMail"
# Mail.Send: send as the person who signed in, and nothing else (no reading mail). offline_access: be
# given a renewal token. openid/email/profile: be told which account signed in, to show it on the page.
SCOPE = "https://graph.microsoft.com/Mail.Send offline_access openid email profile"
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
CLIENT_ID = re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
TENANT = re.compile(r"^(common|consumers|organizations|[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
                    r"|[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)$")
KEEP_FRESH_SECONDS = 7 * 86400    # renew at least this often, so a quiet stretch does not let the sign-in lapse
TIMEOUT = 30
SIGN_IN_AGAIN = "Sign in again under Settings > Email."


def settings(cfg: dict) -> tuple:
    """(application ID, directory) from the email channel's settings, checked. Raises ValueError."""
    client_id = str((cfg or {}).get("client_id") or "").strip()
    tenant = str((cfg or {}).get("tenant") or "common").strip()
    if not CLIENT_ID.match(client_id):
        raise ValueError("notify.email.client_id must be the Application (client) ID of your app registration, "
                         "which looks like 00000000-0000-0000-0000-000000000000")
    if not TENANT.match(tenant):
        raise ValueError("notify.email.tenant must be common, consumers, organizations, or your directory's ID or domain")
    return client_id, tenant


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _post(url: str, **kw):
    try:
        return requests.post(url, timeout=TIMEOUT, **kw)
    except requests.RequestException as e:
        raise ValueError(f"Could not reach Microsoft: {type(e).__name__}") from None


def _said(r) -> dict:
    try:
        data = r.json()
    except ValueError:
        data = {}
    return data if isinstance(data, dict) else {}


def _why(data: dict) -> str:
    """Microsoft's own explanation, cut to its first line: the rest is tracking numbers."""
    text = str(data.get("error_description") or data.get("error") or "no reason given")
    return text.splitlines()[0].strip()[:240]


def _who(id_token: str) -> str:
    """The signed-in address, read from the identity token. It is only shown on the page and used as the
    From line, and it came straight from Microsoft over HTTPS, so its signature is not checked here."""
    try:
        part = id_token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (AttributeError, IndexError, ValueError):
        return ""
    for key in ("email", "preferred_username", "upn"):
        value = claims.get(key) if isinstance(claims, dict) else None
        if isinstance(value, str) and re.match(r"^[^@\s<>\"',;]{1,64}@[A-Za-z0-9.-]{1,190}$", value):
            return value
    return ""


class Account:
    """The one Microsoft account WOOD sends mail from."""

    def __init__(self, data_dir: str):
        self.path = os.path.join(data_dir, "mail-microsoft.json")
        self.lock = threading.Lock()
        self.pending = None          # a sign-in that has been started and not finished
        self.access = ("", 0.0)      # the short-lived token and when it stops being usable

    # ------------------------------------------------------------ what is kept
    def load(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self, data: dict):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    def forget(self) -> bool:
        """Sign out: delete the kept token. Returns whether there was one."""
        with self.lock:
            self.pending, self.access = None, ("", 0.0)
            try:
                os.remove(self.path)
                return True
            except FileNotFoundError:
                return False

    def status(self, cfg: dict) -> dict:
        """What the settings page shows. No token is ever part of it."""
        kept = self.load()
        try:
            client_id, tenant = settings(cfg)
            problem = ""
        except ValueError as e:
            client_id, tenant, problem = "", "", str(e)
        signed_in = bool(kept.get("refresh_token"))
        waiting = self.pending if self.pending and self.pending["expires"] > time.time() else None
        return {
            "problem": problem,
            "tenant": tenant,
            "signed_in": signed_in,
            "account": kept.get("account", "") if signed_in else "",
            "signed_in_at": kept.get("signed_in_at", "") if signed_in else "",
            "renewed_at": kept.get("renewed_at", "") if signed_in else "",
            # signed in for another app registration or directory than the configuration now names
            "stale": signed_in and bool(client_id) and (kept.get("client_id"), kept.get("tenant")) != (client_id, tenant),
            "waiting": waiting and {"user_code": waiting["user_code"], "verification_uri": waiting["verification_uri"],
                                    "seconds_left": int(waiting["expires"] - time.time()), "interval": waiting["interval"]},
        }

    # ------------------------------------------------------------ signing in
    def start(self, cfg: dict) -> dict:
        """Ask Microsoft for a code the person types in at its sign-in page."""
        client_id, tenant = settings(cfg)
        r = _post(f"{LOGIN}/{tenant}/oauth2/v2.0/devicecode", data={"client_id": client_id, "scope": SCOPE})
        data = _said(r)
        if r.status_code != 200 or not data.get("device_code") or not data.get("user_code"):
            raise ValueError(f"Microsoft would not start a sign-in: {_why(data)}")
        where = str(data.get("verification_uri") or "")
        if not re.match(r"^https://[A-Za-z0-9.-]+\.(microsoft|microsoftonline|live)\.com(/[A-Za-z0-9/._-]*)?$", where):
            where = "https://microsoft.com/devicelogin"      # the page is shown as a link, so only Microsoft's own
        with self.lock:
            self.pending = {
                "device_code": str(data["device_code"]), "user_code": str(data["user_code"])[:40],
                "verification_uri": where, "client_id": client_id, "tenant": tenant,
                "interval": max(2, min(int(data.get("interval") or 5), 60)),
                "expires": time.time() + max(60, min(int(data.get("expires_in") or 900), 3600)),
                "asked": 0.0,
            }
        return self.status(cfg)["waiting"]

    def poll(self) -> dict:
        """Ask Microsoft whether the code has been entered. Returns {"state": waiting|done|failed, ...}.
        Called by the page every few seconds; asks Microsoft no more often than it said to."""
        with self.lock:
            p = self.pending
            if not p:
                return {"state": "failed", "detail": "No sign-in is in progress. Start again."}
            if p["expires"] <= time.time():
                self.pending = None
                return {"state": "failed", "detail": "The code ran out before it was used. Start again."}
            if time.time() - p["asked"] < p["interval"]:
                return {"state": "waiting"}
            p["asked"] = time.time()
            try:
                r = _post(f"{LOGIN}/{p['tenant']}/oauth2/v2.0/token",
                          data={"grant_type": DEVICE_GRANT, "client_id": p["client_id"], "device_code": p["device_code"]})
            except ValueError as e:
                return {"state": "waiting", "detail": str(e)}     # a network blip: the code is still good
            data = _said(r)
            error = data.get("error")
            if error == "authorization_pending":
                return {"state": "waiting"}
            if error == "slow_down":
                p["interval"] = min(p["interval"] + 5, 60)
                return {"state": "waiting"}
            self.pending = None
            if error == "authorization_declined":
                return {"state": "failed", "detail": "The sign-in was declined on Microsoft's page."}
            if error == "expired_token":
                return {"state": "failed", "detail": "The code ran out before it was used. Start again."}
            if r.status_code != 200 or not data.get("access_token"):
                return {"state": "failed", "detail": f"Microsoft refused the sign-in: {_why(data)}"}
            if not data.get("refresh_token"):
                return {"state": "failed", "detail": "Microsoft did not give a renewal token, so the sign-in would "
                                                     "not last. Check the app registration allows public client flows."}
            account = _who(data.get("id_token", ""))
            self._save({"client_id": p["client_id"], "tenant": p["tenant"], "account": account,
                        "refresh_token": str(data["refresh_token"]), "signed_in_at": _now(), "renewed_at": _now()})
            self._remember(data)
            return {"state": "done", "account": account}

    # ------------------------------------------------------------ tokens
    def _remember(self, data: dict):
        life = max(60, int(data.get("expires_in") or 3600))
        self.access = (str(data["access_token"]), time.time() + life - 120)

    def _renew(self, cfg: dict) -> str:
        """Swap the kept renewal token for a fresh access token, and keep the new renewal token."""
        client_id, tenant = settings(cfg)
        kept = self.load()
        if not kept.get("refresh_token"):
            raise ValueError("No Microsoft account is signed in for sending e-mail. " + SIGN_IN_AGAIN.replace(" again", ""))
        if (kept.get("client_id"), kept.get("tenant")) != (client_id, tenant):
            raise ValueError("The Microsoft sign-in was made for a different app registration or directory than "
                             "the configuration now names. " + SIGN_IN_AGAIN)
        r = _post(f"{LOGIN}/{tenant}/oauth2/v2.0/token",
                  data={"grant_type": "refresh_token", "client_id": client_id, "refresh_token": kept["refresh_token"],
                        "scope": SCOPE})
        data = _said(r)
        if data.get("error") in ("invalid_grant", "interaction_required"):
            raise ValueError(f"The Microsoft sign-in is no longer accepted ({_why(data)}). " + SIGN_IN_AGAIN)
        if r.status_code != 200 or not data.get("access_token"):
            raise ValueError(f"Microsoft would not renew the sign-in: {_why(data)}")
        if data.get("refresh_token"):
            kept["refresh_token"] = str(data["refresh_token"])
        kept["renewed_at"] = _now()
        self._save(kept)
        self._remember(data)
        return self.access[0]

    def token(self, cfg: dict) -> str:
        with self.lock:
            value, until = self.access
            return value if value and time.time() < until else self._renew(cfg)

    def keep_fresh(self, cfg: dict) -> bool:
        """Renew if the sign-in has not been used for a while. Microsoft drops one left unused for about
        90 days, which a WOOD that only mails when something is wrong could reach. Returns whether it renewed."""
        kept = self.load()
        if not kept.get("refresh_token"):
            return False
        try:
            last = datetime.strptime(kept.get("renewed_at", ""), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            last = 0
        if time.time() - last < KEEP_FRESH_SECONDS:
            return False
        with self.lock:
            self._renew(cfg)
        return True

    # ------------------------------------------------------------ sending
    def sender(self) -> str:
        return self.load().get("account", "")

    def send(self, cfg: dict, message):
        """Hand a finished message (email.message.EmailMessage) to Microsoft to send."""
        # Mail lines end in CR LF. Python writes a bare LF unless told otherwise, and Microsoft then
        # misreads the message: it arrives with stray "=" signs and letters missing.
        body = base64.b64encode(message.as_bytes(policy=message.policy.clone(linesep="\r\n")))
        for attempt in (1, 2):
            r = _post(SEND, data=body, headers={"Authorization": f"Bearer {self.token(cfg)}", "Content-Type": "text/plain"})
            if r.status_code == 401 and attempt == 1:       # the access token was withdrawn early: get another
                with self.lock:
                    self.access = ("", 0.0)
                continue
            break
        if r.status_code != 202:
            err = _said(r).get("error")
            why = (err.get("message") or err.get("code")) if isinstance(err, dict) else ""
            raise ValueError(f"Microsoft did not accept the message (HTTP {r.status_code}): {str(why or 'no reason given')[:240]}")
