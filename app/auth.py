"""Login for the dashboard and API: HTTP Basic, one account.

There is never a default password. Where the password comes from, in order:

  PW_AUTH=off              no login at all, for use behind a reverse proxy that already has one
  PW_AUTH=user:password    fixed credentials from the environment (or just a password: the user is admin)
  otherwise                a password generated on first start and printed once to the log; only its
                           salted hash is kept, in <data>/auth.json. `python -m app.password` replaces it.

The user name is not case sensitive. The password is.
"""
import base64
import hashlib
import json
import logging
import os
import secrets
import threading
import time

log = logging.getLogger("patchwatch.auth")
USER = "admin"
OFF = ("off", "none", "disabled", "false", "no")
ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o, 1/l/i: it is read from a log and typed by hand
MAX_FAILURES, WINDOW, LOCKOUT = 10, 600, 60   # wrong passwords from one address, seconds, seconds


def generate() -> str:
    """A random password such as k7wq-m2xr-9hfa-tnp4 (about 79 bits)."""
    return "-".join("".join(secrets.choice(ALPHABET) for _ in range(4)) for _ in range(4))


def _hash(password: str, salt: bytes) -> str:
    return hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32).hex()


def path(data_dir: str) -> str:
    return os.path.join(data_dir, "auth.json")


def store(data_dir: str, password: str, user: str = USER):
    """Save the salted hash of a new password, replacing any earlier one."""
    salt = secrets.token_bytes(16)
    os.makedirs(data_dir, exist_ok=True)
    tmp = path(data_dir) + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"user": user, "salt": salt.hex(), "hash": _hash(password, salt)}, f)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path(data_dir))


class Auth:
    def __init__(self, data_dir: str, env: str = ""):
        self.data_dir, env = data_dir, (env or "").strip()
        self.lock = threading.Lock()
        self.failures = {}          # client address -> [count, first failure, locked until]
        self.accepted = None        # (file stamp, digest of the last credentials that passed)
        self.fixed = None
        if env.lower() in OFF:
            self.mode = "off"
            log.warning("PW_AUTH=off: the dashboard and API have no login")
        elif env:
            self.mode = "env"
            user, sep, password = env.partition(":")
            self.fixed = (user, password) if sep else (USER, env)
        else:
            self.mode = "file"
            if not os.path.exists(path(data_dir)):
                password = generate()
                store(data_dir, password)
                log.warning("\n" + "=" * 62 + "\n  PatchWatch login - shown once, it is not stored anywhere\n"
                            f"      user:     {USER}\n      password: {password}\n"
                            "  New one: docker exec patchwatch python -m app.password\n" + "=" * 62)

    # ------------------------------------------------------------ checking
    def _stamp(self):
        try:
            return os.stat(path(self.data_dir)).st_mtime_ns
        except OSError:
            return None

    def _matches(self, user: str, password: str) -> bool:
        if self.mode == "env":
            return (user.casefold() == self.fixed[0].casefold()
                    and secrets.compare_digest(password.encode(), self.fixed[1].encode()))
        stamp = self._stamp()
        digest = hashlib.sha256(f"{user.casefold()}\0{password}".encode()).digest()
        if self.accepted and self.accepted[0] == stamp and secrets.compare_digest(self.accepted[1], digest):
            return True             # same credentials as last time: skip the deliberately slow hash
        try:
            with open(path(self.data_dir)) as f:
                saved = json.load(f)
            good = (user.casefold() == str(saved["user"]).casefold()
                    and secrets.compare_digest(_hash(password, bytes.fromhex(saved["salt"])), saved["hash"]))
        except (OSError, ValueError, KeyError):
            return False            # no readable password file: nobody gets in until one is set
        if good:
            self.accepted = (stamp, digest)
        return good

    def check(self, header: str, client: str = "") -> int:
        """HTTP status for a request's Authorization header: 200 in, 401 ask (again), 429 locked out."""
        if self.mode == "off":
            return 200
        now = time.time()
        with self.lock:
            seen = self.failures.get(client)
            if seen and seen[2] > now:
                return 429
            if not header:
                return 401
            try:
                scheme, _, encoded = header.partition(" ")
                user, sep, password = base64.b64decode(encoded).decode().partition(":")
                good = scheme.lower() == "basic" and bool(sep) and self._matches(user, password)
            except Exception:
                good = False
            if good:
                self.failures.pop(client, None)
                return 200
            if not seen or now - seen[1] > WINDOW:
                seen = self.failures[client] = [0, now, 0]
            seen[0] += 1
            if seen[0] >= MAX_FAILURES:
                seen[2] = now + LOCKOUT
                seen[0], seen[1] = 0, now
                log.warning("login: %s locked out for %ss after %s wrong passwords", client or "client", LOCKOUT, MAX_FAILURES)
            if len(self.failures) > 5000:   # do not let a scan grow this without limit
                self.failures = {k: v for k, v in self.failures.items() if v[2] > now or now - v[1] <= WINDOW}
            return 401
