"""Who may use the dashboard and API.

Accounts and API keys live in <data>/auth.json; passwords and keys are stored only as hashes.
There is never a default password: when no account exists, the first start creates `admin` with a
generated password and prints it once to the log. `python -m app.password` replaces a lost one.

A request is recognised by, in order: an API key (Authorization: Bearer wood_..., or X-API-Key),
user:password (HTTP Basic, for scripts), or the session cookie set by the login page.

Roles: an admin can do everything; a viewer can look and start checks, nothing else.
User names are not case sensitive. Passwords are.

WOOD_AUTH in the environment:
  off              no login at all: everyone is an admin (only behind a proxy that has its own login)
  user:password    one extra admin account with fixed credentials (a bare password means user admin)
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass

log = logging.getLogger("wood.auth")
USER = "admin"
ROLES = ("admin", "viewer")
OFF = ("off", "none", "disabled", "false", "no")
ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o, 1/l/i: it is read from a log and typed by hand
MAX_FAILURES, WINDOW, LOCKOUT = 10, 600, 60   # wrong passwords from one address, seconds, seconds
SESSION_DAYS = 14
COOKIE = "wood_session"
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
# An address is put in a mail header, so nothing that could start a second header or a second address
# is let through: no spaces, line breaks, commas, semicolons, quotes or angle brackets.
EMAIL = re.compile(r"^[^\s@<>,;:\"'\\()\[\]]{1,64}@[^\s@<>,;:\"'\\()\[\]]{1,180}\.[A-Za-z0-9-]{2,24}$")
MAX_REAL_NAME = 60
# What a stored account may carry besides its name, role and password. A new kind of detail about a
# person (a second sign-in step, a passkey) becomes a new key here and in _public(); an account written
# before that key existed simply does not have it.
PROFILE = {"first": "", "last": "", "email": ""}
MAIL = {"digest": False, "alerts": False}      # which e-mails this person is sent, at their own address
MIN_PASSWORD = 10


@dataclass
class Identity:
    name: str      # user name, or the API key's name
    role: str      # admin | viewer
    via: str       # session | basic | key | off

    @property
    def admin(self) -> bool:
        return self.role == "admin"


def generate() -> str:
    """A random password such as k7wq-m2xr-9hfa-tnp4 (about 79 bits)."""
    return "-".join("".join(secrets.choice(ALPHABET) for _ in range(4)) for _ in range(4))


def _hash(password: str, salt: bytes) -> str:
    return hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32).hex()


def _key_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()  # keys are long and random: no slow hash needed


def path(data_dir: str) -> str:
    return os.path.join(data_dir, "auth.json")


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class Auth:
    def __init__(self, data_dir: str, env: str = "", bootstrap: bool = True):
        self.data_dir, env = data_dir, (env or "").strip()
        self.lock = threading.RLock()
        self.failures = {}          # client address -> [count, first failure, locked until]
        self.accepted = (None, set())   # (file stamp, digests of credentials that passed)
        self._cache = (None, None)
        self.off = env.lower() in OFF
        self.fixed = None
        if self.off:
            log.warning("WOOD_AUTH=off: the dashboard and API have no login")
        elif env:
            user, sep, password = env.partition(":")
            self.fixed = (user, password) if sep else (USER, env)
        if bootstrap and not self.off and not self.fixed and not self._read()["users"]:
            password = self.add_user(USER, "admin")
            log.warning("\n" + "=" * 62 + "\n  What's Out of Date login - shown once, it is not stored anywhere\n"
                        f"      user:     {USER}\n      password: {password}\n"
                        "  New one: docker exec wood python -m app.password\n" + "=" * 62)

    # ------------------------------------------------------------ the file
    def _stamp(self):
        try:
            return os.stat(path(self.data_dir)).st_mtime_ns
        except OSError:
            return None

    def _read(self) -> dict:
        """The stored accounts and keys, re-read when the file changes (the reset command writes it too)."""
        stamp = self._stamp()
        if self._cache[0] != stamp or self._cache[1] is None:
            data = {}
            try:
                with open(path(self.data_dir)) as f:
                    data = json.load(f)
            except (OSError, ValueError):
                pass
            if "user" in data and "users" not in data:      # the single-account file of earlier versions
                data = {"users": [{"name": data["user"], "role": "admin", "salt": data["salt"], "hash": data["hash"]}]}
            data.setdefault("users", [])
            data.setdefault("keys", [])
            self._cache = (stamp, data)
        return self._cache[1]

    def _write(self, data: dict):
        data.setdefault("secret", secrets.token_hex(32))
        os.makedirs(self.data_dir, exist_ok=True)
        tmp = path(self.data_dir) + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f, indent=1)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path(self.data_dir))
        self._cache = (self._stamp(), data)

    def _user(self, name: str):
        return next((u for u in self._read()["users"] if u["name"].casefold() == str(name).casefold()), None)

    # ------------------------------------------------------------ accounts
    @staticmethod
    def _public(u: dict) -> dict:
        """What may be shown of a stored account: never its salt or hash."""
        mail = u.get("mail") if isinstance(u.get("mail"), dict) else {}
        return {"name": u["name"], "role": u["role"], "fixed": False,
                **{k: str(u.get(k) or "") for k in PROFILE}, "mail": {k: bool(mail.get(k)) for k in MAIL}}

    def users(self) -> list:
        out = [self._public(u) for u in self._read()["users"]]
        if self.fixed:      # the account set by WOOD_AUTH is not stored, so it has no details to keep
            out.insert(0, {"name": self.fixed[0], "role": "admin", "fixed": True, **PROFILE, "mail": dict(MAIL)})
        return out

    def user(self, name: str):
        """One stored account's details, or None."""
        u = self._user(name)
        return self._public(u) if u else None

    def set_profile(self, name: str, first=None, last=None, email=None, digest=None, alerts=None):
        """Change a person's details. Anything left as None is not touched; "" clears it."""
        with self.lock:
            user = self._user(name)
            if not user:
                raise ValueError(f"no user {name!r}" + (": the account set by WOOD_AUTH keeps no details" if self.fixed else ""))
            new = {}
            for key, value, label in (("first", first, "first name"), ("last", last, "surname")):
                if value is not None:
                    value = " ".join(str(value).split())
                    if len(value) > MAX_REAL_NAME or any(ord(ch) < 32 or ch in "<>" for ch in value):
                        raise ValueError(f"a {label} is at most {MAX_REAL_NAME} characters, without < or >")
                    new[key] = value
            if email is not None:
                email = str(email).strip()
                if email and (len(email) > 254 or not EMAIL.fullmatch(email)):
                    raise ValueError("that does not look like an e-mail address")
                new["email"] = email
            mail = dict(user.get("mail") if isinstance(user.get("mail"), dict) else {})
            for key, value in (("digest", digest), ("alerts", alerts)):
                if value is not None:
                    mail[key] = bool(value)
            if not new.get("email", user.get("email")) and (mail.get("digest") or mail.get("alerts")):
                raise ValueError("give an e-mail address before choosing which e-mails to send")
            user.update(new)
            user["mail"] = {k: bool(mail.get(k)) for k in MAIL}
            self._write(self._read())

    def _admins_left_without(self, name: str) -> int:
        return sum(1 for u in self._read()["users"] if u["role"] == "admin" and u["name"].casefold() != name.casefold()) \
            + (1 if self.fixed else 0)

    @staticmethod
    def _check_password(password: str):
        if len(password) < MIN_PASSWORD:
            raise ValueError(f"use at least {MIN_PASSWORD} characters for a password")

    def add_user(self, name: str, role: str = "viewer", password: str = None) -> str:
        """Create an account. Without a password one is generated; either way it is returned."""
        with self.lock:
            if not NAME.match(str(name)):
                raise ValueError("a user name is 1-32 letters, digits, dots, dashes or underscores")
            if role not in ROLES:
                raise ValueError("role must be admin or viewer")
            if self._user(name) or (self.fixed and self.fixed[0].casefold() == name.casefold()):
                raise ValueError(f"user {name!r} already exists (names are not case sensitive)")
            if password is None:
                password = generate()
            else:
                self._check_password(password)
            salt = secrets.token_bytes(16)
            data = self._read()
            data["users"].append({"name": name, "role": role, "salt": salt.hex(), "hash": _hash(password, salt)})
            self._write(data)
            return password

    def set_password(self, name: str, password: str = None) -> str:
        """Replace an account's password (generated when none is given). Signs its sessions out."""
        with self.lock:
            user = self._user(name)
            if not user:
                raise ValueError(f"no user {name!r}")
            if password is None:
                password = generate()
            else:
                self._check_password(password)
            salt = secrets.token_bytes(16)
            user["salt"], user["hash"] = salt.hex(), _hash(password, salt)
            self._write(self._read())
            return password

    def set_role(self, name: str, role: str):
        with self.lock:
            user = self._user(name)
            if not user:
                raise ValueError(f"no user {name!r}")
            if role not in ROLES:
                raise ValueError("role must be admin or viewer")
            if role != "admin" and user["role"] == "admin" and not self._admins_left_without(name):
                raise ValueError("this is the only admin: make someone else an admin first")
            user["role"] = role
            self._write(self._read())

    def delete_user(self, name: str):
        with self.lock:
            user = self._user(name)
            if not user:
                raise ValueError(f"no user {name!r}")
            if user["role"] == "admin" and not self._admins_left_without(name):
                raise ValueError("this is the only admin: it cannot be deleted")
            data = self._read()
            data["users"].remove(user)
            self._write(data)

    def verify(self, name: str, password: str):
        """The Identity for a user name and password, or None."""
        if self.fixed and name.casefold() == self.fixed[0].casefold() \
                and secrets.compare_digest(password.encode(), self.fixed[1].encode()):
            return Identity(self.fixed[0], "admin", "basic")
        with self.lock:
            user = self._user(name)
            if not user:
                return None
            stamp = self._stamp()
            digest = hashlib.sha256(f"{name.casefold()}\0{password}".encode()).digest()
            if self.accepted[0] != stamp:
                self.accepted = (stamp, set())
            if digest not in self.accepted[1]:      # skip the deliberately slow hash for a repeat
                if not secrets.compare_digest(_hash(password, bytes.fromhex(user["salt"])), user["hash"]):
                    return None
                self.accepted[1].add(digest)
            return Identity(user["name"], user["role"], "basic")

    # ------------------------------------------------------------ sessions
    def _mac(self, user: dict, payload: str) -> str:
        key = bytes.fromhex(self._read().get("secret", "")) + user["hash"].encode()   # a new password ends old sessions
        return hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()

    def _session_user(self, name: str):
        """The account a session belongs to; the WOOD_AUTH account is bound to its fixed password."""
        if self.fixed and self.fixed[0].casefold() == str(name).casefold():
            return {"name": self.fixed[0], "role": "admin", "hash": hashlib.sha256(self.fixed[1].encode()).hexdigest()}
        return self._user(name)

    def session_for(self, name: str) -> str:
        """A signed cookie value for a user who has just proved their password."""
        with self.lock:
            user = self._session_user(name)
            if not user:
                raise ValueError(f"no user {name!r}")
            if "secret" not in self._read():
                self._write(self._read())
            payload = f"{user['name']}|{int(time.time()) + SESSION_DAYS * 86400}"
            return base64.urlsafe_b64encode(payload.encode()).decode() + "." + self._mac(user, payload)

    def _session(self, cookie: str):
        try:
            encoded, mac = cookie.split(".", 1)
            payload = base64.urlsafe_b64decode(encoded).decode()
            name, expires = payload.rsplit("|", 1)
            user = self._session_user(name)
            if user and int(expires) > time.time() and "secret" in self._read() \
                    and secrets.compare_digest(self._mac(user, payload), mac):
                return Identity(user["name"], user["role"], "session")
        except Exception:
            pass
        return None

    # ------------------------------------------------------------ API keys
    def keys(self) -> list:
        return [{k: key.get(k, "") for k in ("id", "name", "role", "created", "last_used")} for key in self._read()["keys"]]

    def add_key(self, name: str, role: str = "viewer") -> dict:
        """Create an API key. The token is in the result and is never shown again."""
        with self.lock:
            name = str(name).strip()
            if not name or len(name) > 60:
                raise ValueError("give the key a name of up to 60 characters, e.g. what will use it")
            if role not in ROLES:
                raise ValueError("role must be admin or viewer")
            token = "wood_" + secrets.token_urlsafe(32)
            key = {"id": secrets.token_hex(4), "name": name, "role": role, "hash": _key_hash(token),
                   "created": _now(), "last_used": ""}
            data = self._read()
            data["keys"].append(key)
            self._write(data)
            return {"id": key["id"], "name": name, "role": role, "token": token}

    def delete_key(self, key_id: str):
        with self.lock:
            data = self._read()
            key = next((k for k in data["keys"] if k["id"] == key_id), None)
            if not key:
                raise ValueError("no such key")
            data["keys"].remove(key)
            self._write(data)

    def _key(self, token: str):
        digest = _key_hash(token)
        with self.lock:
            for key in self._read()["keys"]:
                if secrets.compare_digest(key["hash"], digest):
                    if key.get("last_used", "")[:13] != _now()[:13]:    # note the hour it was last used
                        key["last_used"] = _now()
                        self._write(self._read())
                    return Identity(key["name"], key["role"], "key")
        return None

    # ------------------------------------------------------------ requests
    def locked(self, client: str) -> bool:
        seen = self.failures.get(client)
        return bool(seen and seen[2] > time.time())

    def failed(self, client: str):
        """Count a wrong password or key from an address; ten in ten minutes lock it out for one."""
        now = time.time()
        with self.lock:
            seen = self.failures.get(client)
            if not seen or now - seen[1] > WINDOW:
                seen = self.failures[client] = [0, now, 0]
            seen[0] += 1
            if seen[0] >= MAX_FAILURES:
                seen[0], seen[1], seen[2] = 0, now, now + LOCKOUT
                log.warning("login: %s locked out for %ss after %s wrong attempts", client or "client", LOCKOUT, MAX_FAILURES)
            if len(self.failures) > 5000:   # do not let a scan grow this without limit
                self.failures = {k: v for k, v in self.failures.items() if v[2] > now or now - v[1] <= WINDOW}

    def login(self, name: str, password: str, client: str = ""):
        """For the login page: (status, Identity or None). 200 in, 401 wrong, 429 locked out."""
        if self.locked(client):
            return 429, None
        who = self.verify(str(name), str(password))
        if not who:
            self.failed(client)
            return 401, None
        self.failures.pop(client, None)
        return 200, who

    def identify(self, authorization: str = "", api_key: str = "", cookie: str = "", client: str = ""):
        """Who is making a request: (status, Identity or None). 401 means not signed in."""
        if self.off:
            return 200, Identity("", "admin", "off")
        if self.locked(client):
            return 429, None
        scheme, _, value = (authorization or "").partition(" ")
        who, tried = None, False
        if api_key or scheme.lower() == "bearer":
            who, tried = self._key(api_key or value.strip()), True
        elif scheme.lower() == "basic":
            tried = True
            try:
                user, sep, password = base64.b64decode(value).decode().partition(":")
                who = self.verify(user, password) if sep else None
            except Exception:
                who = None
        elif cookie:
            who = self._session(cookie)     # an expired cookie is not an attack: it does not count
        if who:
            if tried:
                self.failures.pop(client, None)
            return 200, who
        if tried:
            self.failed(client)
        return 401, None
