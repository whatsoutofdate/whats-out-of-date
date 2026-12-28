"""The SSH key WOOD logs in with: making one, and replacing it without losing access.

Replacing is done in two steps so nothing breaks in between. A new key is made and the one it replaces is
kept beside it as `<key>.old`. Each host is tried with the new key first and the old one second, and what
it accepted is remembered. When every host has accepted the new key, the old one is deleted.

Nothing here assumes a kind of key. KINDS lists what can be made today; a key of any kind that the SSH
library can read is used as it is, so a newer kind is one more entry and an ordinary replacement.
"""
import base64
import hashlib
import os

KINDS = {"ed25519": "Ed25519", "rsa": "RSA 4096"}      # what generate() can make; the first is the default
NAME = "key"                                           # new keys are <ssh folder>/key, whatever their kind
RETRY_SECONDS = 1800       # how often a host that still needs the old key is offered the new one again


def current_path(cfg: dict, legacy: str) -> str:
    """The private key in use. `legacy` is where a key made by hand with ssh-keygen has always lived."""
    if (cfg or {}).get("key_file"):
        return str(cfg["key_file"])
    fresh = os.path.join(os.path.dirname(legacy), NAME)
    return fresh if os.path.exists(fresh) else legacy


def next_path(cfg: dict, legacy: str) -> str:
    """Where a newly made key goes."""
    return str((cfg or {}).get("key_file") or os.path.join(os.path.dirname(legacy), NAME))


def old_path(cfg: dict, legacy: str) -> str:
    """The key that was replaced, kept until no host needs it."""
    return next_path(cfg, legacy) + ".old"


def generate(kind: str) -> str:
    """A new private key, unencrypted, in the format OpenSSH itself writes."""
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

    if kind == "ed25519":
        key = ed25519.Ed25519PrivateKey.generate()
    elif kind == "rsa":
        key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    else:
        raise ValueError(f"cannot make a key of kind {kind!r}: choose one of {', '.join(KINDS)}")
    return key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()).decode()


def _write(path: str, text: str):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)     # never over an existing key
        with os.fdopen(fd, "w", newline="\n") as f:
            f.write(text)
    except FileExistsError:
        raise ValueError(f"{path} already exists") from None
    except OSError as e:
        if e.errno in (30, 13):     # read-only file system, permission denied
            raise ValueError("the config folder is read-only, so a key cannot be saved there. In "
                             "docker-compose.yml change `./config:/config:ro` to `./config:/config`, then "
                             "recreate the container") from None
        raise


def describe(path: str) -> dict:
    """{public, kind, fingerprint} of a private key file. Raises ValueError when there is none to read."""
    import paramiko

    if not os.path.exists(path):
        raise ValueError(f"there is no SSH key yet: {path} does not exist")
    try:
        key = paramiko.PKey.from_path(path)
    except Exception as e:
        raise ValueError(f"{path} could not be read as an SSH key ({e})") from None
    digest = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
    return {"public": f"{key.get_name()} {key.get_base64()} wood", "kind": key.get_name(),
            "fingerprint": "SHA256:" + digest}


def fingerprint(path: str) -> str:
    try:
        return describe(path)["fingerprint"]
    except ValueError:
        return ""


def create(cfg: dict, legacy: str, kind: str) -> str:
    """Make the first key. Refuses when there already is one: that is a replacement."""
    if os.path.exists(current_path(cfg, legacy)):
        raise ValueError("there already is an SSH key: replace it instead")
    path = next_path(cfg, legacy)
    _write(path, generate(kind))
    return path


def replace(cfg: dict, legacy: str, kind: str) -> str:
    """Make a new key and keep the one in use as the old key, which goes on working."""
    current, new, old = current_path(cfg, legacy), next_path(cfg, legacy), old_path(cfg, legacy)
    if not os.path.exists(current):
        raise ValueError("there is no SSH key to replace yet: create one first")
    if os.path.exists(old):
        raise ValueError("the key replaced last time is still kept, because some hosts have not been given the "
                         "current one. Finish that first, or remove the old key")
    text = generate(kind)                    # before anything is moved, so a failure here changes nothing
    try:
        os.replace(current, old)
    except OSError as e:
        if e.errno in (30, 13):
            raise ValueError("the config folder is read-only, so the key cannot be replaced. In docker-compose.yml "
                             "change `./config:/config:ro` to `./config:/config`, then recreate the container") from None
        raise
    try:
        _write(new, text)
    except Exception:
        os.replace(old, current)             # put it back: never be left without a key
        raise
    if os.path.exists(current + ".pub"):     # a .pub written by ssh-keygen would now name the wrong key
        os.replace(current + ".pub", old + ".pub")
    return new


def remove_old(cfg: dict, legacy: str) -> bool:
    old = old_path(cfg, legacy)
    gone = False
    for path in (old, old + ".pub"):
        if os.path.exists(path):
            os.remove(path)
            gone = True
    return gone
