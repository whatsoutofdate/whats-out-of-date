"""Presets: named recipes for reading a product's installed version, latest release and CVEs.

An item with `preset: plex` starts from the preset called plex; any key set on the item itself
(detect/latest/cve/eol) replaces the preset's.

Presets are YAML files. Each file is a mapping of preset name to definition and may hold several.
The built-in ones ship in the presets/ folder of the project. Files in the `presets` folder next to
config.yaml are loaded on top of them, so a user preset can add to the built-ins, replace one of the
same name, or build on one with `extends: <name>` (its own top-level keys replace the parent's).

Placeholders filled from the item: {url} {host} {token} {container} {docker} {entity} {ctid}.
{version} inside a CPE is filled at lookup time with the installed version.
"""
import copy
import glob
import os

import yaml

BUILTIN_DIR = os.environ.get("WOOD_PRESETS") or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "presets")


def _read_dir(folder: str) -> dict:
    """Every preset defined in a folder's *.yaml / *.yml files, each tagged with the file it came from."""
    found = {}
    for path in sorted(glob.glob(os.path.join(folder, "*.yaml")) + glob.glob(os.path.join(folder, "*.yml"))):
        where = os.path.basename(path)
        try:
            with open(path, encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
        except yaml.YAMLError as e:
            raise ValueError(f"preset file {where}: {e}") from None
        if not isinstance(data, dict):
            raise ValueError(f"preset file {where}: expected a mapping of preset name to definition")
        for name, body in data.items():
            if not isinstance(body, dict):
                raise ValueError(f"preset file {where}: preset {name!r} must be a mapping")
            if name in found:
                raise ValueError(f"preset {name!r} is defined in both {found[name][1]} and {where}")
            found[str(name)] = (body, where)
    return found


def load_presets(user_dir: str = "") -> dict:
    """Built-in presets with the user's folder on top, `extends` resolved. Raises ValueError with the
    file and preset name when something is wrong, so the message can go straight to the dashboard."""
    raw = _read_dir(BUILTIN_DIR)
    if not raw:
        raise ValueError(f"no built-in presets found in {BUILTIN_DIR}")
    if user_dir and os.path.isdir(user_dir):
        raw.update(_read_dir(user_dir))
    done = {}

    def resolve(name, chain=()):
        if name in done:
            return done[name]
        body, where = raw[name]
        parent = body.get("extends")
        if parent is None:
            merged = body
        else:
            if parent not in raw:
                raise ValueError(f"preset {name!r} ({where}): extends unknown preset {parent!r}")
            if parent == name or parent in chain:
                raise ValueError(f"preset {name!r} ({where}): extends loops back to itself")
            merged = {**resolve(parent, chain + (name,)), **{k: v for k, v in body.items() if k != "extends"}}
        done[name] = copy.deepcopy(merged)
        return done[name]

    for name in raw:
        resolve(name)
    return done


# Technologies an item relies on. `components: [php, nginx, os]` on an item with a `host` adds one tracked
# child per entry, measured where the application runs (see transport.py: on the host, in a Docker
# container, or in an LXC on a Proxmox node). `probe` names the command in transport.COMMANDS when it
# differs from the component's own name. `os` is the image's base OS, `host-os` the host or LXC itself.
def _cpe(*pairs):
    return [{"nvd": "cpe:2.3:a:" + p + ":{version}:*:*:*:*:*:*:*"} for p in pairs]


# Each pattern names what the tool prints, at the start of a line, with a full version after it. It is
# searched line by line. A pattern that takes "the first number in the output" would read a version out
# of an error message, such as the line number in "wood-probe: 90: node: not found".
COMPONENTS = {
    "php": {"label": "PHP", "regex": r"^PHP (\d+\.\d+(?:\.\d+)*)", "eol": "php", "cve": _cpe("php:php")},
    "nginx": {"label": "nginx", "regex": r"^nginx version: nginx/(\d+\.\d+(?:\.\d+)*)", "eol": "nginx", "cve": _cpe("f5:nginx", "nginx:nginx")},
    "openresty": {"label": "OpenResty", "probe": "nginx", "regex": r"^nginx version: openresty/(\d+\.\d+(?:\.\d+)*)",
                  "github": "openresty/openresty", "cve": _cpe("openresty:openresty")},
    "node": {"label": "Node.js", "regex": r"^v(\d+\.\d+\.\d+)", "eol": "nodejs", "cve": _cpe("nodejs:node.js")},
    "python": {"label": "Python", "regex": r"^Python (\d+\.\d+(?:\.\d+)*)", "eol": "python", "cve": _cpe("python:python")},
    "openssl": {"label": "OpenSSL", "regex": r"^OpenSSL (\d+\.\d+(?:\.\d+)*)", "eol": "openssl", "cve": _cpe("openssl:openssl")},
    "java": {"label": "Java", "regex": r'^(?:openjdk|java) version "?(\d+(?:\.\d+)*)', "eol": "eclipse-temurin"},  # no reliable CVE source by build
    "mongodb": {"label": "MongoDB", "regex": r"^db version v(\d+\.\d+(?:\.\d+)*)", "eol": "mongodb", "cve": _cpe("mongodb:mongodb")},
    "mariadb": {"label": "MariaDB", "regex": r"\b(\d+\.\d+\.\d+)-MariaDB", "eol": "mariadb", "cve": _cpe("mariadb:mariadb")},
    "postgres": {"label": "PostgreSQL", "regex": r"^(?:postgres|psql) \(PostgreSQL\) (\d+(?:\.\d+)+)", "eol": "postgresql",
                 "cve": _cpe("postgresql:postgresql")},
    "os": {"label": "OS", "os": True},
    "host-os": {"label": "Host OS", "probe": "os", "os": True, "host": True},
}
# /etc/os-release ID -> (display name, endoflife.date product)
OS_PRODUCTS = {"debian": ("Debian", "debian"), "ubuntu": ("Ubuntu", "ubuntu"), "alpine": ("Alpine", "alpine-linux")}
