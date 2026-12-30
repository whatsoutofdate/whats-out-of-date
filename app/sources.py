"""Where versions come from: installed (detect) and upstream (latest)."""
import hashlib
import json
import os
import re
import threading
import time

import requests
import urllib3

from . import sshkeys, transport
from .presets import OS_PRODUCTS
from .util import jpath, to_date, vnorm, vtuple

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
SELF_REPO = "whatsoutofdate/whats-out-of-date"
UA = {"User-Agent": "whats-out-of-date/1.0 (homelab version monitor)"}
VERSION_TAG = re.compile(r"^v?\d+(\.\d+)+")
KEY_FILE = "/config/ssh/id_ed25519"   # the private key; ssh.key_file in the configuration overrides it


class Ctx:
    """Per-run state: settings, cached upstream responses, open SSH sessions."""

    def __init__(self, settings: dict, ssh_cfg: dict, data_dir: str, ssh_seen: dict = None):
        self.settings = settings
        self.ssh = SSHPool(ssh_cfg, data_dir, ssh_seen)
        self.cache = {}

    def get_json(self, url, headers=None):
        """GET an upstream JSON document once per run."""
        if url not in self.cache:
            r = requests.get(url, headers={**UA, **(headers or {})}, timeout=30)
            r.raise_for_status()
            self.cache[url] = r.json()
        return self.cache[url]

    def close(self):
        self.ssh.close()


class SSHPool:
    """Key-based SSH, one session per host per run. Host keys are pinned on first
    contact in <data>/known_hosts; a changed key is refused until that line is removed."""

    def __init__(self, cfg: dict, data_dir: str, seen: dict = None):
        self.cfg = cfg or {}
        self.known = os.path.join(data_dir, "known_hosts")
        # what each "user@host" accepted last time: which key, and what the connection negotiated.
        # The caller keeps it between runs; see Engine.check.
        self.seen = seen if seen is not None else {}
        self.clients = {}
        self.lock = threading.Lock()

    def _spec(self, host) -> dict:
        return {**self.cfg, **(self.cfg.get("hosts") or {}).get(host, {})}

    def _command(self, host, command: str) -> str:
        """Probe commands are sent as `wood-probe ...`. A host whose gate still expects another name
        (scripts installed before the project was renamed) sets ssh.probe_command, or the same per host."""
        name = str(self._spec(host).get("probe_command") or transport.PROBE)
        if name != transport.PROBE and (command == transport.PROBE or command.startswith(transport.PROBE + " ")):
            return name + command[len(transport.PROBE):]
        return command

    def _client(self, host, user=None):
        import paramiko

        if (host, user) in self.clients:
            return self.clients[(host, user)]
        spec = self._spec(host)
        login = user or spec.get("user", "wood")
        keys = self._keys(host, f"{login}@{host}")
        open(self.known, "a").close()
        known = self.known

        class PinFirst(paramiko.MissingHostKeyPolicy):
            def missing_host_key(self, client, hostname, key):
                client.get_host_keys().add(hostname, key.get_name(), key)
                client.save_host_keys(known)

        class Noting(paramiko.Transport):
            """The library forgets which key exchange was agreed once it is done, so note it as it is chosen."""
            kex_used = ""

            @property
            def kex_engine(self):
                return self.__dict__.get("kex_engine")

            @kex_engine.setter
            def kex_engine(self, engine):
                self.__dict__["kex_engine"] = engine
                if engine is not None:
                    # the names both sides can agree on, each with the class that carries it out
                    names = [n for n, kind in self._kex_info.items() if kind is type(engine)]
                    plain = [n for n in names if "@" not in n]
                    self.kex_used = str((plain or names or [type(engine).__name__])[0])

        refused = None
        for n, key_file in enumerate(keys):
            c = paramiko.SSHClient()
            c.load_host_keys(known)
            c.set_missing_host_key_policy(PinFirst())
            try:
                c.connect(spec.get("address", host), port=int(spec.get("port", 22)), username=login,
                          key_filename=key_file, timeout=10, banner_timeout=15, auth_timeout=15,
                          allow_agent=False, look_for_keys=False, transport_factory=Noting)
            except paramiko.AuthenticationException as e:
                c.close()
                refused = e
                if n == 0 and len(keys) > 1:     # the new key was refused: note when, so it is not offered every time
                    self.seen.setdefault(f"{login}@{host}", {})["offered"] = time.time()
                continue
            self._note(f"{login}@{host}", host, login, key_file, c)
            self.clients[(host, user)] = c
            return c
        raise refused

    def _keys(self, host, who: str) -> list:
        """The private keys to offer this host, in order. Normally the current key; while a replaced key
        is still kept, that one as well, so a host that has not been given the new key keeps working.
        Every refused key is a failed login in the host's log, and a few of those get an address blocked
        (sshguard, fail2ban), so a host known to need the old key is offered the new one only now and then."""
        spec = self._spec(host)
        own = (self.cfg.get("hosts") or {}).get(host, {}).get("key_file")
        if own:                                   # a host with a key of its own is not part of a replacement
            if not os.path.exists(own):
                raise RuntimeError(f"SSH key {own} not found")
            return [own]
        current, old = sshkeys.current_path(self.cfg, KEY_FILE), sshkeys.old_path(self.cfg, KEY_FILE)
        if not os.path.exists(current):
            raise RuntimeError(f"SSH key {current} not found. Create one under Settings > Configuration")
        if not os.path.exists(old):
            return [current]
        last = self.seen.get(who) or {}
        on_old = last.get("fingerprint") and last.get("fingerprint") == sshkeys.fingerprint(old)
        if on_old and time.time() - float(last.get("offered") or 0) < sshkeys.RETRY_SECONDS:
            return [old]
        return [current, old]

    def _note(self, who: str, host, login, key_file: str, client):
        """Remember which key this host accepted and what the connection negotiated."""
        entry = {"host": str(host), "user": login, "fingerprint": sshkeys.fingerprint(key_file),
                 "offered": (self.seen.get(who) or {}).get("offered", 0), "at": time.time()}
        try:
            t = client.get_transport()
            entry["server"] = str(getattr(t, "remote_version", "") or "")
            entry["kex"] = str(getattr(t, "kex_used", "") or "")
            entry["host_key"] = str(getattr(t, "host_key_type", "") or "")
        except Exception:
            pass
        self.seen[who] = entry

    def run(self, host, command, timeout=30, user=None) -> str:
        """`user` is the account one item asks for; without it the host's or the general ssh.user applies."""
        return self.run_status(host, command, timeout, user)[0]

    def run_status(self, host, command, timeout=30, user=None) -> tuple:
        """(what the command printed, its exit code). The exit code is None when the server did not
        send one. Whoever turns the output into a version must look at the code first: a command that
        failed prints an error, and an error can hold a number."""
        with self.lock:
            _, out, err = self._client(host, user).exec_command(self._command(host, command), timeout=timeout)
            text = out.read().decode(errors="replace")
            etext = err.read().decode(errors="replace")
            code = out.channel.recv_exit_status() if out.channel.status_event.wait(5) else None
            return (text if text.strip() else etext), code

    def close(self):
        for c in self.clients.values():
            try:
                c.close()
            except Exception:
                pass
        self.clients = {}


class NotInstalled(ValueError):
    """The program a check runs is not on that host or in that container. Not a fault of the
    connection: the check worked, and the answer is that there is nothing there to have a version."""


def _ssh_read(ctx, spec: dict) -> str:
    """Run an ssh check and return what it printed, after looking at how the command ended.

    Exit code 127 is the shell's "command not found" (126 with those words is docker's): the program
    is not installed, and nothing in the output is a version. Any other failure of a `strict` check
    (the components, whose commands are WOOD's own) is a failed check, for the same reason. A check
    that is not strict keeps its output, because a command someone wrote themselves may print the
    version and still end with a code other than 0."""
    run = getattr(ctx.ssh, "run_status", None)
    if run is None:                       # a pool that cannot tell how the command ended
        return ctx.ssh.run(spec["host"], spec["command"], **_ssh_user(spec))
    out, code = run(spec["host"], spec["command"], **_ssh_user(spec))
    if not code:                          # 0, or the server did not say
        return out
    said = next((line.strip() for line in out.splitlines() if line.strip()), "")[:160]
    if code == 127 or (code == 126 and re.search(r"not found|no such file", out, re.I)):
        raise NotInstalled("Not installed" + (f": {said}" if said and said.lower() != "not installed" else ""))
    if spec.get("strict"):
        raise ValueError(f"Check failed (exit code {code})" + (f": {said}" if said else ""))
    return out


def _ssh_user(spec: dict) -> dict:
    """The account an ssh detect or latest block names with `user:`, as an argument for SSHPool.run.
    Empty when it names none; a preset's unfilled '{user}' counts as none."""
    user = str(spec.get("user") or "")
    if not user or user.startswith("{"):
        return {}
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", user):
        raise ValueError(f"not a user name: {user!r}")
    return {"user": user}


def public_key(key_file: str = "") -> str:
    """The public half of the SSH key, as the one line that goes into authorized_keys on a host.
    Worked out from the private key itself, so it is always the key that is really used."""
    return sshkeys.describe(key_file or sshkeys.current_path({}, KEY_FILE))["public"]


def _pick(spec, text, loader):
    """Pull one value out of a response using spec.json or spec.regex."""
    if spec.get("json"):
        val = jpath(loader(), spec["json"])
        if isinstance(val, dict):  # e.g. NPM: {"major":2,"minor":17,"revision":1}
            parts = [val.get(k) for k in ("major", "minor", "revision", "patch") if val.get(k) is not None]
            val = ".".join(str(p) for p in parts)
        return str(val).strip()
    if spec.get("regex"):
        m = re.search(spec["regex"], text, re.M | re.S)
        if not m:
            raise ValueError(f"pattern not found in response: {text.strip()[:120]!r}")
        return m.group(1).strip()
    return text.strip()


def _http(spec, lan):
    auth = (spec["username"], spec.get("password", "")) if spec.get("username") else None
    r = requests.request(spec.get("method", "GET"), spec["url"], headers={**UA, **spec.get("headers", {})},
                         auth=auth, timeout=spec.get("timeout", 15), verify=spec.get("verify", not lan))
    r.raise_for_status()
    return r


# ---------------------------------------------------------------- installed

def detect(item: dict, row: dict, ctx: Ctx) -> dict:
    """Return {'version': str, 'mode': 'version'|'digest', 'image': str}."""
    spec = item.get("detect") or {"type": "manual"}
    kind = spec.get("type", "manual")
    if kind == "manual":
        v = row.get("manual") or str(item.get("version") or "")
        if not v:
            raise ValueError("no version entered yet")
        return {"version": v, "mode": "version"}
    if kind == "http":
        r = _http(spec, lan=True)
        return {"version": _pick(spec, r.text, r.json), "mode": "version"}
    if kind == "ssh":
        out = _ssh_read(ctx, spec)
        if spec.get("os_release"):
            return _os_release(out)
        if spec.get("commit"):  # built from source: the "version" is a git commit
            return {"version": _pick(spec, out, None)[:7].lower(), "mode": "commit"}
        return {"version": _pick(spec, out, lambda: __import__("json").loads(out)), "mode": "version"}
    if kind == "ha":
        if spec.get("device_of"):
            value = ha_device_attr(ctx, spec["device_of"], spec.get("device_attribute", "sw_version"))
        else:
            value = ha_state(ctx, spec["entity"])["attributes"].get(spec.get("attribute", "installed_version"))
        if value in (None, "", "None", "unknown", "unavailable"):
            raise ValueError("Home Assistant has no version for this yet")
        return {"version": str(value), "mode": "version"}
    if kind == "docker":
        return _detect_docker(item, spec, ctx)
    if kind == "blueiris":
        return _blueiris(spec)
    if kind == "self":
        return _detect_self(spec)
    raise ValueError(f"unknown detect type {kind!r}")


BI_CHANGELOG = "https://blueirissoftware.com/changelog6.pdf"
BI_VERSION = re.compile(r"\d{1,5}(\.\d{1,5}){1,3}")


def _bi_day(ms) -> str:
    """A day from Blue Iris, which sends it as milliseconds at midnight in the server's own time zone.
    Adding 13.5 hours lands on the right calendar day for every zone from UTC-10 to UTC+13."""
    try:
        return time.strftime("%Y-%m-%d", time.gmtime(float(ms) / 1000 + 13.5 * 3600))
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def _bi_plan(text, expire_ms=None) -> dict:
    """Blue Iris's maintenance plan, from the login reply's "support" text such as "31/12/2026 [Extended]".
    Updates released after that day cannot be installed without renewing. {} when it is not stated."""
    day = ""
    found = re.match(r"\s*(\d{1,2})/(\d{1,2})/(\d{4})", text) if isinstance(text, str) else None
    if found:
        d, m, y = (int(n) for n in found.groups())
        if m > 12 >= d:                   # written month first
            d, m = m, d
        if 1 <= m <= 12 and 1 <= d <= 31:
            day = f"{y:04d}-{m:02d}-{d:02d}"
    day = day or (_bi_day(expire_ms) if expire_ms else "")
    if not day:
        return {}
    ended = day < time.strftime("%Y-%m-%d")
    return {"until": day, "ended": ended,
            "note": (f"The Blue Iris maintenance plan ended on {day}. Releases made after that day need a renewal to install."
                     if ended else f"The Blue Iris maintenance plan runs until {day}. Releases made after that day will need a renewal to install.")}


def _bi_newest(versions, stable=False) -> dict:
    """The newest entry of an "updatecheck" reply's list of versions, as {'version','date','url'}.
    With stable=True, the newest one Blue Iris marks as a stable release."""
    best = None
    for one in versions if isinstance(versions, list) else []:
        if not isinstance(one, dict) or (stable and one.get("stable") is not True):
            continue
        number = str(one.get("version") or "")
        if BI_VERSION.fullmatch(number) and (best is None or vtuple(number) > vtuple(best["version"])):
            best = {"version": number, "date": _bi_day(one.get("date")) if one.get("date") else "", "url": BI_CHANGELOG}
    return best or {}


def _blueiris(spec: dict) -> dict:
    """Ask Blue Iris's own web server which version it is, logging in the way its web page does: the
    server hands out a session, and the answer is an MD5 of "user:session:password", so the password
    itself is never sent. Any Blue Iris user will do; it does not need to be an administrator.

    The same login also says when the maintenance plan ends and, when Blue Iris has noticed one, the
    newer version it knows of. If the user IS an administrator, Blue Iris is also asked for its own
    update check, the list its "News and Updates" window shows. A plain user is refused that, so it is
    not tried."""
    url = spec["url"].rstrip("/") + "/json"

    def call(body):
        r = requests.post(url, json=body, headers=UA, timeout=spec.get("timeout", 15), verify=spec.get("verify", False))
        r.raise_for_status()
        try:
            reply = r.json()
        except ValueError:
            reply = None
        if not isinstance(reply, dict):
            raise ValueError("not a Blue Iris web server: check the address and port")
        return reply

    session = call({"cmd": "login"}).get("session")
    if not session:
        raise ValueError("Blue Iris gave no session: check the address and port of its web server")
    answer = hashlib.md5(f"{spec['username']}:{session}:{spec['password']}".encode()).hexdigest()
    reply = call({"cmd": "login", "session": session, "response": answer})
    try:
        if reply.get("result") != "success":
            raise ValueError("Blue Iris refused the login: check the user name and password")
        data = reply.get("data") or {}
        version = data.get("version")
        if not version:
            raise ValueError("Blue Iris logged in but reported no version")
        out = {"version": str(version), "mode": "version"}
        newer, expire, notes = {}, None, []
        if isinstance(data.get("newversion"), str) and BI_VERSION.fullmatch(data["newversion"]):
            newer = {"version": data["newversion"], "date": "", "url": BI_CHANGELOG}
        if data.get("admin"):
            try:                          # extra, never a reason for the check to fail
                check = call({"cmd": "updatecheck", "session": session})
                listed = check.get("data") if check.get("result") == "success" and isinstance(check.get("data"), dict) else {}
                expire = listed.get("maintenance_expire")
                newest = _bi_newest(listed.get("newversions"))
                if newest and (not newer or vtuple(newest["version"]) >= vtuple(newer["version"])):
                    newer = newest
                # what only an administrator is told: the stable release, and the vendor's news line
                steady = _bi_newest(listed.get("newversions"), stable=True)
                if steady:
                    notes.append(f"Newest stable release: {steady['version']}" + (f" ({steady['date']})" if steady["date"] else ""))
                if isinstance(listed.get("news"), str) and listed["news"].strip():
                    notes.append("News from Blue Iris: " + " ".join(listed["news"].split())[:300])
            except Exception:
                pass
        if newer and vtuple(newer["version"]) > vtuple(out["version"]):
            out["vendor_latest"] = newer
        plan = _bi_plan(data.get("support"), expire)
        if plan:
            out["plan"] = plan
        if notes:
            out["notes"] = notes
        return out
    finally:
        try:   # do not leave the session open on the server
            call({"cmd": "logout", "session": session})
        except Exception:
            pass


def _detect_self(spec: dict) -> dict:
    """This program and what it runs on, read from inside its own process: nothing to set up.
    `what` is app (the default), python, openssl, os, or the name of an installed Python package."""
    what = str(spec.get("what") or "app")
    if what == "app":
        version = os.environ.get("WOOD_VERSION", "").strip()
        if re.fullmatch(r"v?\d+\.\d+(\.\d+)*", version):   # a release image; the rolling one says "edge"
            return {"version": version.lstrip("v"), "mode": "version"}
        commit = os.environ.get("WOOD_COMMIT", "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{7,40}", commit):
            raise ValueError("this build does not record which commit it was built from (the published image does)")
        return {"version": commit[:7], "mode": "commit"}
    if what == "python":
        import platform
        return {"version": platform.python_version(), "mode": "version"}
    if what == "openssl":
        import ssl
        m = re.search(r"OpenSSL ([\d.]+)", ssl.OPENSSL_VERSION)
        if not m:
            raise ValueError(f"not OpenSSL: {ssl.OPENSSL_VERSION!r}")
        return {"version": m.group(1), "mode": "version"}
    if what == "os":
        with open("/etc/os-release", encoding="utf-8") as f:
            return _os_release(f.read())
    from importlib import metadata
    try:
        return {"version": metadata.version(what), "mode": "version"}
    except metadata.PackageNotFoundError:
        raise ValueError(f"Python package {what!r} is not installed here") from None


def _os_release(text: str) -> dict:
    """Turn /etc/os-release into 'Debian 12' plus the endoflife.date product to check it against."""
    fields = dict(re.findall(r"""^(ID|VERSION_ID)=["']?([A-Za-z0-9._-]+)""", text, re.M))
    if "ID" not in fields:
        raise ValueError(f"no os-release: {text.strip()[:120]!r}")
    name, product = OS_PRODUCTS.get(fields["ID"], (fields["ID"].capitalize(), None))
    return {"version": f"{name} {fields.get('VERSION_ID', '')}".strip(), "mode": "version", "product": product}


def _ha(ctx):
    s = ctx.settings
    cfg = s.get("home_assistant") or (s.get("notify") or {}).get("home_assistant") or {}
    if not cfg.get("url") or not cfg.get("token"):
        raise ValueError("Home Assistant url and token are not configured")
    return cfg["url"].rstrip("/"), {"Authorization": f"Bearer {cfg['token']}"}


def ha_state(ctx, entity: str) -> dict:
    """One entity's state from Home Assistant, fetched once per run."""
    if not re.fullmatch(r"[a-z0-9_]+\.[a-z0-9_]+", entity or ""):
        raise ValueError(f"not an entity id: {entity!r}")
    key = "ha:" + entity
    if key not in ctx.cache:
        base, headers = _ha(ctx)
        r = requests.get(f"{base}/api/states/{entity}", headers=headers, timeout=15, verify=False)
        r.raise_for_status()
        ctx.cache[key] = r.json()
    return ctx.cache[key]


def ha_device_attr(ctx, entity: str, attribute: str) -> str:
    """An attribute of the device an entity belongs to (the template API needs an admin token)."""
    if not re.fullmatch(r"[a-z0-9_]+\.[a-z0-9_]+", entity or "") or not re.fullmatch(r"[a-z_]+", attribute):
        raise ValueError(f"not an entity id / attribute: {entity!r} {attribute!r}")
    base, headers = _ha(ctx)
    r = requests.post(f"{base}/api/template", headers=headers, timeout=15, verify=False,
                      json={"template": "{{ device_attr('%s', '%s') }}" % (entity, attribute)})
    r.raise_for_status()
    return r.text.strip()


def ha_reload(ctx, entity: str):
    """Ask Home Assistant to reload the integration behind an entity. Some integrations only read
    a device's software version when they load, so this is how a stale version gets refreshed."""
    if not re.fullmatch(r"[a-z0-9_]+\.[a-z0-9_]+", entity or ""):
        raise ValueError(f"not an entity id: {entity!r}")
    base, headers = _ha(ctx)
    r = requests.post(f"{base}/api/services/homeassistant/reload_config_entry", headers=headers, timeout=30,
                      verify=False, json={"entity_id": entity})
    r.raise_for_status()


def _detect_docker(item, spec, ctx):
    docker = spec.get("docker") or "docker"
    if docker.startswith("{"):
        docker = "docker"
    name = transport.check_name(spec["container"])
    digests = None
    probe = transport.docker_image_command(spec["host"], spec.get("ctid"), name, ctx.ssh.cfg)
    if probe:
        # a host locked to a probe script (Proxmox node or Docker host) returns everything in one call
        out = ctx.ssh.run(spec["host"], probe).strip()
        if out.count("|") < 3:
            raise ValueError(out[:160] or "no output from wood-probe")
        image, image_id, label, digests = (p.strip() for p in out.split("|", 3))
    else:
        out = ctx.ssh.run(spec["host"], f"{docker} inspect --format '{transport.DOCKER_FORMAT}' {name}").strip()
        if out.count("|") < 2:
            raise ValueError(out[:160] or "no output from docker inspect")
        image, image_id, label = (p.strip() for p in out.split("|", 2))
    ref = image.split("@")[0]
    tag = ref.rsplit(":", 1)[1] if ":" in ref.rsplit("/", 1)[-1] else "latest"
    if spec.get("version_from") == "label" and label:
        return {"version": label, "mode": "version", "image": image}
    if VERSION_TAG.match(tag):
        return {"version": tag, "mode": "version", "image": image}
    if digests is None:
        digests = ctx.ssh.run(spec["host"], f"{docker} image inspect --format '{{{{join .RepoDigests \",\"}}}}' {image_id}")
    m = re.search(r"sha256:[0-9a-f]{64}", digests)
    if not m:
        raise ValueError("image has no registry digest (built locally?)")
    return {"version": m.group(0)[7:19], "mode": "digest", "image": image}


# ----------------------------------------------------------------- upstream

def _document_text(spec, ctx: Ctx) -> str:
    """An upstream page as text, fetched once per run. PDFs (a vendor change log) are converted."""
    key = "doc:" + spec["url"]
    if key not in ctx.cache:
        r = _http(spec, lan=False)
        if spec.get("pdf") or str(r.headers.get("content-type", "")).startswith("application/pdf"):
            import io
            from pypdf import PdfReader
            pages = PdfReader(io.BytesIO(r.content)).pages
            ctx.cache[key] = "\n".join((p.extract_text() or "") for p in pages[:int(spec.get("pdf_pages", 80))])
        else:
            ctx.cache[key] = r.text
    return ctx.cache[key]


def released_on(item: dict, version: str, ctx: Ctx) -> str:
    """Release date of one specific version, where a source lists its history (version_date_regex)."""
    specs = item.get("latest") or []
    for spec in specs if isinstance(specs, list) else [specs]:
        if spec.get("type") == "http" and spec.get("version_date_regex"):
            try:
                pattern = spec["version_date_regex"].replace("{version}", re.escape(vnorm(version)))
                m = re.search(pattern, _document_text(spec, ctx), re.M | re.S)
                if m:
                    return to_date(m.group(1))
            except Exception:
                pass
    return ""


def latest(item: dict, found: dict, ctx: Ctx):
    """Return {'version','date','url'} or None when the item has no upstream source.
    `latest` may be a list of sources: the first one that answers wins, the rest are fallbacks.
    When the app itself named a newer version while it was being read (found['vendor_latest']), that
    one wins if it is newer than what the sources say, and stands in for them when they fail."""
    hint = found.get("vendor_latest")
    try:
        got = _latest_listed(item, found, ctx)
    except Exception:
        if not hint:
            raise
        got = None
    if hint and (not got or vtuple(hint["version"]) > vtuple(got["version"])):
        return {"version": hint["version"], "date": hint.get("date", ""), "url": hint.get("url", "")}
    return got


def _latest_listed(item: dict, found: dict, ctx: Ctx):
    spec = item.get("latest")
    if found.get("mode") == "digest":
        return {"version": registry_digest(found["image"])[7:19], "date": "", "url": ""}
    if isinstance(spec, list):
        error = None
        for one in spec:
            try:
                return _latest_one(one, found, ctx)
            except Exception as e:
                error = error or e
        if error:
            raise error
        return None
    return _latest_one(spec, found, ctx)


def _latest_one(spec, found: dict, ctx: Ctx):
    if not spec or spec.get("type") in (None, "none"):
        return None
    kind = spec["type"]
    current = found.get("version", "")
    if kind == "self":  # this program: a release is compared with the newest release, any other build with main
        if found.get("mode") == "commit":
            return _latest_one({"type": "github_commits", "repo": SELF_REPO, "branch": "main"}, found, ctx)
        return _latest_one({"type": "github_tags", "repo": SELF_REPO, "tag_regex": r"^v?(\d+\.\d+(?:\.\d+)*)$",
                            "link": f"https://github.com/{SELF_REPO}/blob/main/CHANGELOG.md"}, found, ctx)
    if kind == "github_release":
        return _github_release(spec, ctx)
    if kind == "github_tags":
        return _github_tags(spec, ctx)
    if kind == "github_commits":  # newest commit on a branch, and how far the installed build is behind it
        repo, branch = spec["repo"], spec.get("branch", "main")
        head = _gh(ctx, f"repos/{repo}/commits/{branch}")
        behind = None
        if current and not head["sha"].startswith(current):
            try:
                behind = _gh(ctx, f"repos/{repo}/compare/{current}...{branch}").get("ahead_by")
            except Exception:
                behind = None
        if behind == 0:   # nothing on the branch is missing here: a build from work that is ahead of it
            return {"version": current, "date": "", "url": f"https://github.com/{repo}/commits/{branch}", "behind": 0}
        link = f"https://github.com/{repo}/compare/{current}...{branch}" if current else f"https://github.com/{repo}/commits/{branch}"
        return {"version": head["sha"][:7], "date": to_date(head["commit"]["committer"]["date"]), "url": link,
                "behind": behind}
    if kind == "pypi":  # newest release of a Python package
        data = ctx.get_json(f"https://pypi.org/pypi/{spec['package']}/json", {})
        newest = data["info"]["version"]
        files = data.get("urls") or []
        return {"version": newest, "date": to_date(files[0]["upload_time_iso_8601"]) if files else "",
                "url": f"https://pypi.org/project/{spec['package']}/{newest}/"}
    if kind == "endoflife":
        info = eol_info(spec["product"], current, ctx)
        if spec.get("track") == "newest" or not info.get("cycle"):
            return {"version": info["newest"], "date": info["newest_date"], "url": info["newest_link"]}
        return {"version": info["cycle_latest"], "date": info["cycle_latest_date"], "url": info["cycle_link"]}
    if kind == "http":
        data_text = None
        if spec.get("json") and not spec.get("headers"):
            doc = ctx.get_json(spec["url"])
            loader, data_text = (lambda: doc), ""
        else:
            data_text = _document_text(spec, ctx)
            loader = lambda: __import__("json").loads(data_text)  # noqa: E731
        date = ""
        if spec.get("date_json"):
            try:
                date = to_date(jpath(loader(), spec["date_json"]))
            except Exception:
                date = ""
        if spec.get("date_regex"):
            m = re.search(spec["date_regex"], data_text or "", re.M | re.S)
            date = to_date(m.group(1)) if m else ""
        return {"version": _pick(spec, data_text, loader), "date": date, "url": spec.get("link", "")}
    if kind == "ssh":
        out = ctx.ssh.run(spec["host"], spec["command"], timeout=90, **_ssh_user(spec))
        m = re.search(spec["regex"], out, re.M | re.S)
        if m:
            return {"version": m.group(1), "date": "", "url": spec.get("link", "")}
        if spec.get("uptodate_regex") and re.search(spec["uptodate_regex"], out, re.I):
            return {"version": current, "date": "", "url": spec.get("link", "")}
        raise ValueError(f"could not read update check output: {out.strip()[:120]!r}")
    if kind == "ha":
        attrs = ha_state(ctx, spec["entity"])["attributes"]
        if not attrs.get("latest_version"):
            raise ValueError("Home Assistant reports no latest version for this")
        # exact: 'DSM 7.2.2-72806 Update 10' vs 'Update 11' differ only outside the leading number
        return {"version": str(attrs["latest_version"]), "date": "", "url": attrs.get("release_url") or "",
                "exact": True}
    if kind == "fixed":  # latest known version typed into the config
        return {"version": str(spec["version"]), "date": to_date(spec.get("date")), "url": spec.get("link", "")}
    raise ValueError(f"unknown latest type {kind!r}")


def _gh(ctx, path):
    token = ctx.settings.get("github_token")
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return ctx.get_json(f"https://api.github.com/{path}", headers)


def _tag_version(spec, tag):
    if spec.get("tag_regex"):
        m = re.search(spec["tag_regex"], tag)
        return m.group(1) if m else ""
    return tag


def _github_release(spec, ctx):
    repo = spec["repo"]
    if spec.get("include_prerelease"):
        rel = next(r for r in _gh(ctx, f"repos/{repo}/releases?per_page=20") if not r.get("draft"))
    else:
        rel = _gh(ctx, f"repos/{repo}/releases/latest")
    return {"version": _tag_version(spec, rel["tag_name"]), "date": to_date(rel.get("published_at")),
            "url": rel.get("html_url", f"https://github.com/{repo}/releases")}


def _github_tags(spec, ctx):
    repo = spec["repo"]
    tags = [_tag_version(spec, t["name"]) for t in _gh(ctx, f"repos/{repo}/tags?per_page=100")]
    tags = [t for t in tags if vtuple(t) and not re.search(r"(rc|beta|alpha|dev)", t, re.I)]
    if not tags:
        raise ValueError("no version-like tags found")
    return {"version": max(tags, key=vtuple), "date": "", "url": spec.get("link") or f"https://github.com/{repo}/tags"}


def eol_info(product: str, current: str, ctx: Ctx) -> dict:
    """endoflife.date: newest release overall, plus the cycle the installed version belongs to.

    `support` says where that cycle stands: eol (no free security fixes), maintenance (normal support
    has ended, free security fixes continue until `support_until`) or supported. isMaintained is not
    used: it stays true while paid support exists. Nor is isEoes, which is extended, usually paid, support."""
    releases = ctx.get_json(f"https://endoflife.date/api/v1/products/{product}")["result"]["releases"]
    cur = vnorm(current)
    newest = releases[0]
    info = {"newest": (newest.get("latest") or {}).get("name") or newest["name"],
            "newest_date": to_date((newest.get("latest") or {}).get("date") or newest.get("releaseDate")),
            "newest_link": (newest.get("latest") or {}).get("link") or f"https://endoflife.date/{product}"}
    match = None
    for rel in releases:
        name = str(rel["name"])
        if cur == name or cur.startswith(name + "."):
            if match is None or len(name) > len(str(match["name"])):
                match = rel
    if match:
        lat = match.get("latest") or {}
        info.update(cycle=str(match["name"]), cycle_latest=lat.get("name") or str(match["name"]),
                    cycle_latest_date=to_date(lat.get("date")),
                    cycle_link=lat.get("link") or f"https://endoflife.date/{product}",
                    eol_date=to_date(match.get("eolFrom")), is_eol=bool(match.get("isEol")))
        info["support"] = "eol" if match.get("isEol") else "maintenance" if match.get("isEoas") else "supported"
        info["support_until"] = info["eol_date"]
    return info


# A package revision that names the Debian release it was built for: 3.0.22-1~deb12u2, 3.11.2-1+deb12u1.
DEB_REVISION = re.compile(r"[+~]deb(\d+)u\d+$")


def package_origin(text: str):
    """Read the answer of the origin probe (see transport.ORIGIN_SCRIPT) and name the distro release
    whose security team maintains the package, or None when nobody does: the binary is not from a
    package, or the package is not clearly a Debian or Ubuntu one. Returns
    {'product', 'release', 'label', 'version'}; raises ValueError when the answer is not a probe answer.

    The release comes from the package itself where it says so. os-release alone is not enough: an
    image can report Debian 13 and still carry OpenSSL from Debian 12."""
    fields = {k: v.strip().strip("\"'") for k, v in re.findall(r"^([A-Z_]+)=(.*)$", text.replace("\r", ""), re.M)}
    if fields.get("PACKAGED") not in ("yes", "no"):
        raise ValueError(text.strip()[:120] or "no output")
    version = fields.get("VERSION", "")
    if fields["PACKAGED"] != "yes" or not re.fullmatch(r"[A-Za-z0-9.+~:-]{1,80}", version):
        return None
    m = DEB_REVISION.search(version)
    if m:
        return {"product": "debian", "release": m.group(1), "label": f"Debian {m.group(1)}", "version": version}
    release = fields.get("OS_VERSION_ID", "")
    if "ubuntu" in version and fields.get("OS_ID") == "ubuntu" and re.fullmatch(r"\d+\.\d+", release):
        return {"product": "ubuntu", "release": release, "label": f"Ubuntu {release}", "version": version}
    return None


def distro_support(origin: dict, ctx: Ctx):
    """For a component whose upstream branch has ended: is the installed package still maintained by a
    supported distro release? Runs the read-only origin probe where the component lives. Returns
    {'until', 'label', 'version'} when it is, None when it is not, and raises when the probe gave no answer."""
    found = package_origin(ctx.ssh.run(origin["host"], origin["command"]))
    if not found:
        return None
    info = eol_info(found["product"], found["release"], ctx)
    if info.get("support") not in ("supported", "maintenance"):
        return None
    return {"until": info.get("support_until", ""), "label": found["label"], "version": found["version"]}


# ---------------------------------------------------------------- what a distribution says about its own packages
# A distribution repairs its packages without changing the upstream version number, so a list matched on
# that number holds CVEs the package no longer has. Where the distribution publishes which CVEs are
# still open in a package, that is read too. Ubuntu is the first; another distribution is another
# reader in DISTRO_READERS that returns the same shape.
DISTRO_PACKED_LIMIT = 48 * 1024 * 1024      # the packed answer, as sent
DISTRO_UNPACKED_LIMIT = 256 * 1024 * 1024   # and unpacked: an answer that grows past this is refused
DISTRO_STATES = ("open", "fix", "paid", "unknown")
PACKAGE_VERSION = re.compile(r"[A-Za-z0-9.+~:-]{1,80}")


class NoDistroData(ValueError):
    """The host answered, and there is nothing to use: a reason to say so, never a count of zero."""


def _unpack(text: str):
    """The DATA line of the distro-cves probe: JSON, packed with gzip and then base64."""
    import base64
    import binascii
    import zlib

    if len(text) > DISTRO_PACKED_LIMIT:
        raise ValueError("the list the host sent is larger than expected")
    try:
        raw = base64.b64decode(text, validate=True)
        unpacker = zlib.decompressobj(16 + zlib.MAX_WBITS)
        data = unpacker.decompress(raw, DISTRO_UNPACKED_LIMIT)
        if unpacker.unconsumed_tail:
            raise ValueError("the list the host sent is larger than expected")
        return json.loads(data)
    except (binascii.Error, zlib.error, UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("the list the host sent could not be read") from None


def _ubuntu_cves(data, package: str) -> list:
    """What `pro api u.pro.security.cves.v1` says about one package. A package it leaves out has
    nothing open, which is only true of an answer that says it succeeded."""
    if not isinstance(data, dict) or data.get("result") != "success" or data.get("errors"):
        raise ValueError("Ubuntu's security scan did not succeed")
    attrs = (data.get("data") or {}).get("attributes") or {}
    packages, details = attrs.get("packages"), attrs.get("cves") or {}
    if not isinstance(packages, dict):
        raise ValueError("Ubuntu's security scan has no package list")
    out = []
    for c in (packages.get(package) or {}).get("cves") or []:
        name = str(c.get("name") or "").upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", name):
            continue
        status, origin = c.get("fix_status"), str(c.get("fix_origin") or "")
        state = ("open" if status == "vulnerable" else "paid" if status == "fixed" and origin.startswith("esm") else
                 "fix" if status == "fixed" else "unknown")   # "unknown": Ubuntu has not said, which is not "fixed"
        d = details.get(c.get("name")) or {}
        score = d.get("cvss_score")
        out.append({"cve_id": name, "state": state, "fix_version": str(c.get("fix_version") or "")[:80],
                    "fix_origin": origin[:40], "priority": str(d.get("priority") or "")[:20],
                    "severity": str(d.get("cvss_severity") or "").upper()[:12],
                    "score": score if isinstance(score, (int, float)) else None,
                    "summary": str(d.get("description") or "")[:600], "published": str(d.get("published_at") or "")[:10],
                    "url": f"https://ubuntu.com/security/{name}"})
    return out


# scan name the probe reports -> (the distribution's os-release ID, the archive its packages name, the reader)
DISTRO_READERS = {"ubuntu-pro": ("ubuntu", "Ubuntu", _ubuntu_cves)}


def distro_answer(text: str) -> dict:
    """Read the answer of the distro-cves probe (see transport.DISTRO_SCRIPT). Raises ValueError when
    it is not one, which is what a host with an older probe script gives."""
    fields, packages = {}, {}
    for line in text.replace("\r", "").split("\n"):
        key, eq, value = line.partition("=")
        if not eq or not re.fullmatch(r"[A-Z_]+", key):
            continue
        if key == "PKG":
            parts = value.split("|")
            if len(parts) == 5:
                packages[parts[0]] = dict(zip(("package", "version", "origin", "candidate"), (x.strip() for x in parts[1:])))
        else:
            fields[key] = value.strip().strip("\"'")
    if "SCAN" not in fields:
        raise ValueError(text.strip()[:120] or "no output")
    return {"os_id": fields.get("OS_ID", ""), "os_version": fields.get("OS_VERSION_ID", ""), "scan": fields["SCAN"],
            "packages": packages, "data": fields.get("DATA", ""), "unpacked": None}


def distro_cves(spec: dict, ctx: Ctx) -> dict:
    """What the distribution says about the package one component came from. Asks the host once per run,
    whatever number of its components want to know. Returns {'source', 'package', 'version', 'candidate',
    'cves'}; raises NoDistroData when this component has no such list (it is not from a package, or not
    from the distribution's own archive, or this distribution has none), and anything else when the
    question failed."""
    key = ("distro", spec["host"], spec["command"])
    if key not in ctx.cache:
        try:
            ctx.cache[key] = distro_answer(ctx.ssh.run(spec["host"], spec["command"], timeout=120))
        except Exception as e:
            ctx.cache[key] = e
    answer = ctx.cache[key]
    if isinstance(answer, Exception):
        raise answer
    pkg = answer["packages"].get(spec["binary"]) or {}
    name, version = pkg.get("package", "").split(":")[0], pkg.get("version", "")
    if not name or not re.fullmatch(r"[a-z0-9][a-z0-9+.-]{0,80}", name) or not PACKAGE_VERSION.fullmatch(version):
        raise NoDistroData("not installed from a package")
    if answer["scan"] not in DISTRO_READERS:
        if answer["scan"] == "no-pro" and pkg.get("origin") == "Ubuntu":
            raise ValueError("this host has no `pro` command (the ubuntu-pro-client package), so Ubuntu's own list of open CVEs was not read")
        raise NoDistroData("this distribution has no list WOOD can read yet")
    os_id, archive, reader = DISTRO_READERS[answer["scan"]]
    if answer["os_id"] != os_id or pkg.get("origin") != archive:
        raise NoDistroData(f"the package is not from {archive}'s own archive")
    if answer["unpacked"] is None:
        answer["unpacked"] = _unpack(answer["data"])
    release = answer["os_version"] if re.fullmatch(r"[0-9.]{1,10}", answer["os_version"]) else ""
    candidate = pkg.get("candidate", "")
    return {"source": f"{archive} {release}".strip(), "package": name, "version": version,
            "candidate": candidate if PACKAGE_VERSION.fullmatch(candidate) else "",
            "cves": reader(answer["unpacked"], name)}


def registry_digest(image: str) -> str:
    """Digest a registry currently serves for image:tag (Docker Hub, GHCR/lscr, or anonymous v2)."""
    ref = image.split("@")[0]
    first = ref.split("/", 1)[0]
    registry = first if ("." in first or ":" in first) and "/" in ref else "docker.io"
    rest = ref.split("/", 1)[1] if registry != "docker.io" else ref
    repo, tag = rest.rsplit(":", 1) if ":" in rest.rsplit("/", 1)[-1] else (rest, "latest")
    token_url = None
    if registry == "docker.io":
        repo = repo if "/" in repo else f"library/{repo}"
        base = "https://registry-1.docker.io"
        token_url = f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull"
    elif registry in ("ghcr.io", "lscr.io"):
        base = "https://ghcr.io"
        token_url = f"https://ghcr.io/token?service=ghcr.io&scope=repository:{repo}:pull"
    else:
        base = f"https://{registry}"
    headers = {**UA, "Accept": ", ".join([
        "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"])}
    if token_url:
        tok = requests.get(token_url, headers=UA, timeout=20)
        tok.raise_for_status()
        headers["Authorization"] = f"Bearer {tok.json()['token']}"
    r = requests.head(f"{base}/v2/{repo}/manifests/{tag}", headers=headers, timeout=20, allow_redirects=True)
    r.raise_for_status()
    digest = r.headers.get("Docker-Content-Digest", "")
    if not digest.startswith("sha256:"):
        raise ValueError("registry returned no digest")
    return digest
