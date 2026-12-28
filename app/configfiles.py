"""Reading and writing the configuration from the settings page: config.yaml, the user's item and preset
files, and the secrets that ${NAME} placeholders refer to.

A file is only saved after the whole configuration has been loaded with the new text and found valid.
The version it replaces is kept in <data>/config-backups. Secrets are stored in <data>/secrets.json,
readable by the container's user only, and are never sent back to the browser.
"""
import json
import os
import re
import shutil
import tempfile
import time

import yaml

# The two folders next to config.yaml that hold more YAML: items/ (more of the `items:` list) and presets/.
FOLDERS = ("items", "presets")
EXTRA_FILE = re.compile(r"^(items|presets)/[A-Za-z0-9][A-Za-z0-9._-]{0,60}\.ya?ml$")
SECRET_NAME = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
KEEP_BACKUPS = 20
MAX_SIZE = 512 * 1024


# ------------------------------------------------------------------ secrets
def secrets_path(data_dir: str) -> str:
    return os.path.join(data_dir, "secrets.json")


def load_secrets(data_dir: str) -> dict:
    try:
        with open(secrets_path(data_dir)) as f:
            data = json.load(f)
        return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_secret(data_dir: str, name: str, value):
    """Store a secret, or remove it when value is None."""
    if not SECRET_NAME.match(name):
        raise ValueError("a secret's name is capital letters, digits and underscores, e.g. HA_TOKEN")
    data = load_secrets(data_dir)
    if value is None:
        data.pop(name, None)
    else:
        data[name] = str(value)
    os.makedirs(data_dir, exist_ok=True)
    tmp = secrets_path(data_dir) + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=1)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, secrets_path(data_dir))


# ------------------------------------------------------------------ item files
def load_item_files(folder: str) -> list:
    """The items in every *.yaml / *.yml file of a folder, in file name order. Each file is a YAML list
    written exactly like the `items:` list in config.yaml. Raises ValueError naming the file."""
    if not os.path.isdir(folder):
        return []
    out = []
    for where in sorted(f for f in os.listdir(folder) if f.endswith((".yaml", ".yml")) and not f.startswith(".")):
        try:
            with open(os.path.join(folder, where), encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except yaml.YAMLError as e:
            raise ValueError(f"items file {where}: {e}") from None
        if data is None:                  # an empty file, or one that is all comments
            continue
        if not isinstance(data, list):
            raise ValueError(f"items file {where}: expected a list of items, written like the `items:` list in config.yaml")
        for n, it in enumerate(data, 1):
            if not isinstance(it, dict):
                raise ValueError(f"items file {where}: item #{n} must be a mapping with at least a `name`")
            if not it.get("name") or not isinstance(it["name"], (str, int, float)):
                raise ValueError(f"items file {where}: item #{n} has no `name`")
        out += data
    return out


_PLAIN = re.compile(r"[A-Za-z][A-Za-z0-9 ._-]*")
_WORDS = {"true", "false", "yes", "no", "on", "off", "null", "y", "n"}


def _scalar(value: str) -> str:
    """A name written so YAML reads it back as the same text: bare when that is safe, quoted otherwise."""
    value = str(value)
    if _PLAIN.fullmatch(value) and value == value.strip() and value.lower() not in _WORDS:
        return value
    return json.dumps(value, ensure_ascii=False)


def set_group_order(text: str, groups: list) -> str:
    """Return config.yaml's text with settings.groups replaced by `groups`, a list of
    (group name, [item names]). Only that block is rewritten: every other line, comment and blank
    line stays as it was. Raises ValueError when the file's layout makes that impossible to do safely."""
    lines = text.split("\n")
    top = next((n for n, line in enumerate(lines) if re.match(r"settings:\s*(#.*)?$", line)), None)
    if top is None and re.search(r"^settings:\s*\S", text, re.M):
        raise ValueError("`settings:` is written on one line in config.yaml: put its entries on lines of their own first")

    def is_content(line):
        return bool(line.strip()) and not line.lstrip().startswith("#")

    indent = "  "
    head, tail = [], []
    if top is None:                       # no settings section yet: start one at the top of the file
        block_at = block_end = 0
        head, tail = ["settings:"], [""]
    else:
        end = next((n for n in range(top + 1, len(lines)) if is_content(lines[n]) and not lines[n].startswith((" ", "\t"))), len(lines))
        first = next((lines[n] for n in range(top + 1, end) if is_content(lines[n])), None)
        if first is not None:
            indent = first[:len(first) - len(first.lstrip())]
            if "\t" in indent:
                raise ValueError("config.yaml is indented with tabs under `settings:`")
        key = next((n for n in range(top + 1, end) if re.match(re.escape(indent) + r"groups:", lines[n])), None)
        if key is None:
            block_at = block_end = top + 1
        else:
            block_at, block_end = key, key + 1
            while block_end < end and (not is_content(lines[block_end]) or len(lines[block_end]) - len(lines[block_end].lstrip()) > len(indent)):
                block_end += 1
            while block_end > key + 1 and not is_content(lines[block_end - 1]):   # leave trailing blanks and comments alone
                block_end -= 1
    block = [f"{indent}groups:"]
    for name, items in groups:
        entry = _scalar(name) + (": [" + ", ".join(_scalar(i) for i in items) + "]" if items else "")
        block.append(f"{indent}{indent}- {entry}")
    return "\n".join(lines[:block_at] + head + block + tail + lines[block_end:])



# ------------------------------------------------------------------ files
class Files:
    def __init__(self, config_path: str, data_dir: str):
        self.config_path = os.path.abspath(config_path)
        self.folder = os.path.dirname(self.config_path)
        self.main = os.path.basename(self.config_path)
        self.data_dir = data_dir

    def _path(self, name: str) -> str:
        if name == self.main:
            return self.config_path
        if EXTRA_FILE.match(name):
            return os.path.join(self.folder, *name.split("/"))
        raise ValueError(f"only {self.main}, items/<name>.yaml and presets/<name>.yaml can be edited here")

    def names(self) -> list:
        found = []
        for sub in FOLDERS:
            folder = os.path.join(self.folder, sub)
            found += sorted(f"{sub}/{f}" for f in (os.listdir(folder) if os.path.isdir(folder) else [])
                            if EXTRA_FILE.match(f"{sub}/{f}"))
        return [self.main] + found

    def read(self, name: str) -> str:
        try:
            with open(self._path(name), encoding="utf-8") as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def writable(self) -> bool:
        return os.access(self.folder, os.W_OK)

    def candidate(self, name: str, text):
        """A temporary copy of the config folder with one file replaced (or removed when text is None).
        Returns (folder, path of its config file); the caller removes the folder."""
        target = self._path(name)
        if text is not None and len(text.encode("utf-8")) > MAX_SIZE:
            raise ValueError("that is too large for a configuration file")
        tmp = tempfile.mkdtemp(prefix="pw-config-")
        if os.path.exists(self.config_path):
            shutil.copy(self.config_path, os.path.join(tmp, self.main))
        for sub in FOLDERS:
            os.makedirs(os.path.join(tmp, sub))
        for other in self.names()[1:]:
            shutil.copy(self._path(other), os.path.join(tmp, *other.split("/")))
        copy = os.path.join(tmp, os.path.relpath(target, self.folder))
        if text is None:
            if os.path.exists(copy):
                os.remove(copy)
        else:
            with open(copy, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        return tmp, os.path.join(tmp, self.main)

    def _backup(self, name: str):
        source = self._path(name)
        if not os.path.exists(source):
            return
        folder = os.path.join(self.data_dir, "config-backups")
        os.makedirs(folder, exist_ok=True)
        flat = name.replace("/", "__")
        shutil.copy(source, os.path.join(folder, f"{flat}.{time.strftime('%Y%m%d-%H%M%S')}"))
        old = sorted(f for f in os.listdir(folder) if f.startswith(flat + "."))
        for stale in old[:-KEEP_BACKUPS]:
            os.remove(os.path.join(folder, stale))

    def write(self, name: str, text):
        """Replace a file (or delete an items or preset file when text is None), keeping a backup of the old one."""
        target = self._path(name)
        if text is None and name == self.main:
            raise ValueError(f"{self.main} cannot be deleted")
        try:
            self._backup(name)
            if text is None:
                if os.path.exists(target):
                    os.remove(target)
                return
            os.makedirs(os.path.dirname(target), exist_ok=True)
            tmp = target + ".tmp"
            with open(tmp, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            os.replace(tmp, target)
        except OSError as e:
            if e.errno in (30, 13):     # read-only file system, permission denied
                raise ValueError("the config folder is read-only. In docker-compose.yml change the volume "
                                 "`./config:/config:ro` to `./config:/config`, then recreate the container") from None
            raise
