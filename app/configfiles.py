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

from .util import slug

# The two folders next to config.yaml that hold more YAML: items/ (more of the `items:` list) and presets/.
FOLDERS = ("items", "presets", "themes", "styles")
EXTRA_FILE = re.compile(r"^(items|presets|themes|styles)/[A-Za-z0-9][A-Za-z0-9._-]{0,60}\.ya?ml$")
SECRET_NAME = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
IGNORES_FILE = "ignores.yaml"      # CVE ignores made with the dashboard's Ignore button; WOOD writes this one
ADVISORY_ID = re.compile(r"^[A-Za-z][A-Za-z0-9]*(-[A-Za-z0-9]+){1,6}$")   # CVE-2024-1234, GHSA-xxxx-xxxx-xxxx, PYSEC-2024-1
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


def set_theme(text: str, name) -> str:
    """Return config.yaml's text with settings.theme set to `name`, or taken out when name is empty."""
    return set_setting(text, "theme", name)


def set_setting(text: str, setting: str, name) -> str:
    """Return config.yaml's text with settings.<setting> set to `name`, or taken out when name is empty.
    Only that one line is written: every other line, comment and blank line stays as it was.
    `setting` is always a word from the code (theme, style), never text from a request."""
    if setting not in ("theme", "style"):
        raise ValueError("only settings.theme and settings.style are written this way")
    lines = text.split("\n")
    top = next((n for n, line in enumerate(lines) if re.match(r"settings:\s*(#.*)?$", line)), None)
    if top is None and re.search(r"^settings:\s*\S", text, re.M):
        raise ValueError("`settings:` is written on one line in config.yaml: put its entries on lines of their own first")
    if top is None:                       # no settings section yet: start one at the top of the file
        return text if not name else "\n".join(["settings:", f"  {setting}: {_scalar(name)}", ""] + lines)

    def is_content(line):
        return bool(line.strip()) and not line.lstrip().startswith("#")

    end = next((n for n in range(top + 1, len(lines)) if is_content(lines[n]) and not lines[n].startswith((" ", "\t"))), len(lines))
    first = next((lines[n] for n in range(top + 1, end) if is_content(lines[n])), None)
    indent = first[:len(first) - len(first.lstrip())] if first is not None else "  "
    if "\t" in indent:
        raise ValueError("config.yaml is indented with tabs under `settings:`")
    key = next((n for n in range(top + 1, end) if re.match(re.escape(indent) + setting + r":", lines[n])), None)
    new = [f"{indent}{setting}: {_scalar(name)}"] if name else []
    if key is None:
        return "\n".join(lines[:top + 1] + new + lines[top + 1:])
    return "\n".join(lines[:key] + new + lines[key + 1:])


# ------------------------------------------------------------------ files
# ------------------------------------------------------------------ a user's own view
# What one signed-in user chose for themselves: today the dashboard's order. It is kept in the data folder,
# not with the configuration, because the user owns it and WOOD writes it. Anything an admin decides FOR a
# user belongs with the accounts instead, never in this file.
USER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")


def view_path(data_dir: str, user: str) -> str:
    if not USER_NAME.match(user or ""):
        raise ValueError("that is not a user name")
    return os.path.join(data_dir, "users", user.casefold() + ".yaml")


def load_view(data_dir: str, user: str) -> dict:
    """{} when the user has chosen nothing, or the file cannot be read: the default view is always safe."""
    try:
        with open(view_path(data_dir, user), encoding="utf-8") as f:
            data = yaml.safe_load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, yaml.YAMLError):
        return {}


def save_view(data_dir: str, user: str, view: dict):
    """Store a user's view; an empty one removes the file."""
    path = view_path(data_dir, user)
    view = {k: v for k, v in (view or {}).items() if v not in (None, "", [], {})}
    if not view:
        if os.path.exists(path):
            os.remove(path)
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write("# This user's own view of the dashboard. Written by WOOD; change it from the dashboard.\n")
        yaml.safe_dump(view, f, allow_unicode=True, sort_keys=False, default_flow_style=None, width=1000)
    os.replace(tmp, path)


# ------------------------------------------------------------------ ignored CVEs
def load_ignores(folder: str) -> dict:
    """ignores.yaml next to config.yaml: {item id: [{id, reason}]}. Raises ValueError when it is not that."""
    try:
        with open(os.path.join(folder, IGNORES_FILE), encoding="utf-8") as f:
            data = yaml.safe_load(f)
    except FileNotFoundError:
        return {}
    except yaml.YAMLError as e:
        raise ValueError(f"{IGNORES_FILE}: {e}") from None
    if data is None:
        return {}
    shape = f"{IGNORES_FILE}: expected `item-id: [{{id: CVE-2020-1234, reason: \"why\"}}]`"
    if not isinstance(data, dict):
        raise ValueError(shape)
    out = {}
    for item_id, entries in data.items():
        if not isinstance(entries, list) or any(not isinstance(e, dict) or not e.get("id") for e in entries):
            raise ValueError(f"{shape}, but the entry for {item_id!r} is not a list of those")
        out[str(item_id)] = [{"id": str(e["id"]).upper(), "reason": str(e.get("reason") or "")} for e in entries]
    return out


def dump_ignores(data: dict) -> str:
    """The text of ignores.yaml. The whole file is rewritten each time, so it has one fixed layout."""
    lines = ["# CVEs dismissed with the Ignore button on the dashboard, by item id.",
             "# WOOD rewrites this file, so comments added here are lost. An ignore written by hand can",
             "# stay on its item as `ignore_cves`; the two are combined.", ""]
    for item_id in sorted(data):
        if not data[item_id]:
            continue
        lines.append(f"{json.dumps(item_id, ensure_ascii=False)}:")
        for e in data[item_id]:
            lines.append(f"  - {{id: {e['id']}, reason: {json.dumps(e.get('reason') or '', ensure_ascii=False)}}}")
    return "\n".join(lines) + "\n"


def written_ignores(doc) -> list:
    """Every ignore_cves entry in one parsed config or items file, in the order it is written, as
    (item id, CVE id). Entries on a component belong to the component's own item id."""
    items = doc.get("items") if isinstance(doc, dict) else doc
    out = []
    for it in items if isinstance(items, list) else []:
        if not isinstance(it, dict) or not it.get("name"):
            continue
        own = str(it.get("id") or slug(str(it["name"])))
        for key, value in it.items():           # in file order, so the nth one found is the nth one written
            if key == "ignore_cves":
                out += [(own, str(e.get("id", "")).upper()) for e in value or [] if isinstance(e, dict)]
            elif key == "components":
                for comp in value or []:
                    if isinstance(comp, dict) and comp.get("name"):
                        out += [(f"{own}--{slug(str(comp['name']))}", str(e.get("id", "")).upper())
                                for e in comp.get("ignore_cves") or [] if isinstance(e, dict)]
    return out


def _without(node, cve: str):
    """A parsed file with every ignore of this CVE taken out, and ignore lists left empty by that dropped."""
    if isinstance(node, list):
        return [_without(n, cve) for n in node]
    if not isinstance(node, dict):
        return node
    out = {}
    for k, v in node.items():
        if k == "ignore_cves":
            kept = [e for e in v or [] if not (isinstance(e, dict) and str(e.get("id", "")).upper() == cve)]
            if kept:
                out[k] = kept
        else:
            out[k] = _without(v, cve)
    return out


def _less_component(doc, item_id: str, component: str):
    """A parsed config or items file as it should be once one component is taken off one item. An item
    left with no components has no `components` at all, however that was written."""
    def item(it):
        if not isinstance(it, dict):
            return it
        out = dict(it)
        mine = it.get("name") and str(it.get("id") or slug(str(it["name"]))) == item_id
        kept = [c for c in it.get("components") or []
                if not (mine and (c.get("name") if isinstance(c, dict) else c) == component)]
        out.pop("components", None)
        if kept:
            out["components"] = kept
        return out
    if isinstance(doc, dict):
        return {**doc, "items": [item(it) for it in doc.get("items") or []]} if isinstance(doc.get("items"), list) else doc
    return [item(it) for it in doc] if isinstance(doc, list) else doc


def cut_component(text: str, item_id: str, component: str) -> str:
    """Take one entry out of one item's `components:` list in a config or items file, touching nothing
    else. Raises LookupError when no item in this file lists it, and ValueError when it is written in a
    way that cannot be changed safely. The result is read back and compared before it is returned."""
    by_hand = ValueError(f"`{component}` is written in a way that cannot be removed for you: take it out of the "
                         f"item's `components` in the configuration by hand")
    before = yaml.safe_load(text)
    root = yaml.compose(text)             # the same file as a tree that knows where each part is written
    items = root
    if isinstance(root, yaml.MappingNode):
        items = next((v for k, v in root.value if getattr(k, "value", None) == "items"), None)
    found = None                          # (the components list, the entry in it)
    for it in items.value if isinstance(items, yaml.SequenceNode) else []:
        if not isinstance(it, yaml.MappingNode):
            continue
        fields = {k.value: v for k, v in it.value if isinstance(k, yaml.ScalarNode)}
        name, own = fields.get("name"), fields.get("id")
        if not isinstance(name, yaml.ScalarNode):
            continue
        if str(own.value if isinstance(own, yaml.ScalarNode) else slug(str(name.value))) != item_id:
            continue
        listed = fields.get("components")
        for entry in listed.value if isinstance(listed, yaml.SequenceNode) else []:
            called = entry
            if isinstance(entry, yaml.MappingNode):
                called = next((v for k, v in entry.value if getattr(k, "value", None) == "name"), None)
            if isinstance(called, yaml.ScalarNode) and called.value == component:
                if found:                 # listed twice: which one is meant is not ours to guess
                    raise by_hand
                found = (listed, entry)
    if not found:
        raise LookupError(component)
    listed, entry = found
    at, alone = listed.value.index(entry), len(listed.value) == 1
    if listed.flow_style:                 # written as [php, node, os]
        if alone:
            start, end = entry.start_mark.index, entry.end_mark.index
        elif at + 1 < len(listed.value):  # up to where the next entry starts, which takes the comma with it
            start, end = entry.start_mark.index, listed.value[at + 1].start_mark.index
        else:                             # the last one: from the end of the entry before it
            start, end = listed.value[at - 1].end_mark.index, entry.end_mark.index
        new = text[:start] + text[end:]
    else:                                 # written as one "- entry" under another
        lines = text.splitlines(keepends=True)
        first = entry.start_mark.line
        if not re.fullmatch(r"\s*-\s+", lines[first][:entry.start_mark.column]):
            raise by_hand
        if at + 1 < len(listed.value):
            last = listed.value[at + 1].start_mark.line
        else:
            last = entry.end_mark.line + (1 if entry.end_mark.column else 0)
            while last > first + 1 and (not lines[last - 1].strip() or lines[last - 1].lstrip().startswith("#")):
                last -= 1                 # blank lines and comments after the last entry belong to what follows
        del lines[first:last]
        if alone:                         # a `components:` line with nothing left under it goes too
            above = next((n for n in range(first - 1, -1, -1) if lines[n].strip() and not lines[n].lstrip().startswith("#")), None)
            if above is None or not re.fullmatch(r"\s*(-\s+)?components:\s*(#.*)?", lines[above].rstrip("\r\n")) or "- " in lines[above]:
                raise by_hand
            del lines[above]
        new = "".join(lines)
    try:
        after = yaml.safe_load(new)
    except yaml.YAMLError:
        raise by_hand from None
    if _less_component(before, item_id, component) != _less_component(after, item_id, "") or before == after:
        raise by_hand
    return new


def cut_written_ignore(text: str, item_id: str, cve: str) -> str:
    """Take one hand-written ignore_cves entry out of a config or items file, touching nothing else.
    Raises LookupError when this file has no such entry, and ValueError when it has one that cannot be
    removed safely, for example several entries written on one line."""
    cve = cve.upper()
    before = yaml.safe_load(text)
    found = [e for e in written_ignores(before) if e[1] == cve]       # every ignore of this CVE, in file order
    if (item_id, cve) not in found:
        raise LookupError(cve)
    nth = found.index((item_id, cve))
    lines = text.splitlines(keepends=True)
    first = re.compile(r"^(\s*)-\s*(\{\s*)?[\"']?id[\"']?\s*:\s*[\"']?" + re.escape(cve) + r"[\"']?\s*(,|\}|#|$)", re.I)
    starts = [n for n, line in enumerate(lines) if first.match(line.rstrip("\r\n"))]
    by_hand = ValueError("this ignore is written in a way that cannot be removed for you: delete it from "
                         "`ignore_cves` in the configuration by hand")
    if len(starts) != len(found):          # some are written inline, so lines and entries do not pair up
        raise by_hand
    at = starts[nth]
    indent = len(first.match(lines[at]).group(1))
    end = at + 1
    while end < len(lines) and lines[end].strip() and len(lines[end]) - len(lines[end].lstrip()) > indent:
        end += 1                           # the further lines of an entry written over several lines
    del lines[at:end]
    # an `ignore_cves:` line left with nothing under it goes too
    above = next((n for n in range(at - 1, -1, -1) if lines[n].strip()), None)
    below = next((n for n in range(at, len(lines)) if lines[n].strip()), None)
    key = re.match(r"^(\s*)ignore_cves:\s*(#.*)?$", lines[above].rstrip("\r\n")) if above is not None else None
    if key:
        child = re.match(r"^(\s*)-", lines[below]) if below is not None else None
        if not child or len(child.group(1)) < len(key.group(1)):
            del lines[above]
    new = "".join(lines)
    try:
        after = yaml.safe_load(new)
    except yaml.YAMLError:
        raise by_hand from None
    left = list(written_ignores(before))
    left.remove((item_id, cve))
    same_rest = _without(before, cve) == _without(after, cve)
    others = [e for e in written_ignores(before) if e[1] == cve]
    others.pop(nth)
    if not same_rest or [e for e in written_ignores(after) if e[1] == cve] != others or written_ignores(after) != left:
        raise by_hand
    return new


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
        if name == IGNORES_FILE:
            return os.path.join(self.folder, IGNORES_FILE)
        raise ValueError(f"only {self.main}, items/<name>.yaml, presets/<name>.yaml, themes/<name>.yaml and styles/<name>.yaml can be edited here")

    def names(self) -> list:
        found = []
        for sub in FOLDERS:
            folder = os.path.join(self.folder, sub)
            found += sorted(f"{sub}/{f}" for f in (os.listdir(folder) if os.path.isdir(folder) else [])
                            if EXTRA_FILE.match(f"{sub}/{f}"))
        own = [IGNORES_FILE] if os.path.isfile(os.path.join(self.folder, IGNORES_FILE)) else []
        return [self.main] + own + found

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

    def versions(self, name: str) -> list:
        """The earlier versions kept of a file, newest first: [(stamp, path)]. A stamp is YYYYMMDD-HHMMSS,
        the moment that version was replaced."""
        folder, flat = os.path.join(self.data_dir, "config-backups"), name.replace("/", "__") + "."
        if not os.path.isdir(folder):
            return []
        stamps = sorted((f[len(flat):] for f in os.listdir(folder) if f.startswith(flat) and re.fullmatch(r"\d{8}-\d{6}", f[len(flat):])), reverse=True)
        return [(stamp, os.path.join(folder, flat + stamp)) for stamp in stamps]

    def keep_versions(self, name: str, keep: int):
        """Remove all but the newest `keep` earlier versions of a file; keep=0 removes them all."""
        for _, path in self.versions(name)[max(0, keep):]:
            try:
                os.remove(path)
            except OSError:
                pass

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
