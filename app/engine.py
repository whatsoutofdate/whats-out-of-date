"""The check cycle: detect -> latest -> status -> CVEs -> events -> notifications."""
import copy
import json
import logging
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone

import yaml

from . import configfiles, mailview, msmail, notify, sources, sshkeys, styles, themes, transport, validate, vuln
from .db import DB
from .presets import COMPONENTS, load_presets
from .util import clean, compare, env_subst, fill, now_iso, slug, vnorm, vtuple

log = logging.getLogger("wood")
DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


def short(exc: Exception) -> str:
    """An error as one line for the dashboard. Our own messages (ValueError) need no type in front."""
    return (str(exc) if type(exc) is ValueError else f"{type(exc).__name__}: {exc}")[:300]


class Engine:
    def __init__(self, config_path: str, data_dir: str):
        self.config_path, self.data_dir = config_path, data_dir
        os.makedirs(data_dir, exist_ok=True)
        db_path, old = os.path.join(data_dir, "wood.db"), os.path.join(data_dir, "patchwatch.db")
        if os.path.exists(old) and not os.path.exists(db_path):   # data from before the project was renamed
            for tail in ("", "-wal", "-shm"):
                if os.path.exists(old + tail):
                    os.replace(old + tail, db_path + tail)
        self.db = DB(db_path)
        self.lock = threading.Lock()
        self.progress = {"running": False, "done": 0, "total": 0, "item": ""}
        self.settings, self.ssh_cfg, self.items, self.config_error = {}, {}, [], ""
        self.mail_account = msmail.Account(data_dir)      # the Microsoft account mail is sent from, if any
        # The stored accounts, as auth.users() gives them. The web app sets this; the engine itself knows
        # nothing about sign-in, only who asked for mail and where to send it.
        self.people = lambda: []
        self.load_config()

    # ------------------------------------------------------------ config
    def parse(self, config_path: str):
        """Read a config file, with the items and presets folders next to it, into (settings, ssh settings,
        items). Raises ValueError, naming the item and field, when something in it is wrong."""
        secrets = configfiles.load_secrets(self.data_dir)
        folder = os.path.dirname(os.path.abspath(config_path))
        with open(config_path, encoding="utf-8") as f:
            raw = env_subst(yaml.safe_load(f) or {}, secrets)
        validate.report(validate.check_raw(raw))
        wanted = (raw.get("settings") or {}).get("theme")
        if wanted:
            known, _ = themes.load(folder)
            if not themes.find(wanted, known):
                raise ValueError(f"settings.theme: there is no theme {wanted!r}{themes.suggest(wanted, known)}")
        wanted = (raw.get("settings") or {}).get("style")
        if wanted:
            known, _ = styles.load(folder)
            if not styles.find(wanted, known):
                raise ValueError(f"settings.style: there is no style {wanted!r}{styles.suggest(wanted, known)}")
        # items/*.yaml holds more of the `items:` list, for splitting a long config. They come after
        # config.yaml's own items, in file name order.
        listed = (raw.get("items") or []) + env_subst(configfiles.load_item_files(os.path.join(folder, "items")), secrets)
        presets = load_presets(os.path.join(folder, "presets"))
        blocks, parents = [], []      # a block is one item followed by its components
        for it in listed:
            preset = it.get("preset")
            if preset and preset not in presets:
                raise ValueError(f"item {it.get('name')!r}: unknown preset {preset!r}{validate.suggest(preset, presets)}")
            merged = {**copy.deepcopy(presets.get(preset, {})), **it}
            values = {k: v for k, v in it.items() if isinstance(v, (str, int, float)) and k != "version"}
            if "url" in values:
                values["url"] = str(values["url"]).rstrip("/")
            values.setdefault("docker", "docker")
            merged = fill(merged, values)
            cve = merged.get("cve") or []
            merged["cve"] = [{"nvd": cve}] if isinstance(cve, str) else [cve] if isinstance(cve, dict) else cve
            merged["id"] = it.get("id") or slug(str(it["name"]))
            parents.append(merged)
            blocks.append([merged] + self._children(merged, raw.get("ssh") or {}))
        validate.report(validate.check_items(parents) + validate.check_settings(raw.get("settings") or {}))
        # Keep each group together whichever file its items came from. settings.groups names the groups
        # in the order to show them, and may list a group's items in order too. A group or item it does
        # not name follows the named ones, in the order it was read.
        order, wanted = validate.group_order((raw.get("settings") or {}).get("groups"))
        for block in blocks:
            group = str(block[0].get("group", "Other"))
            if group not in order:
                order.append(group)

        def place(block):
            head = block[0]
            group = str(head.get("group", "Other"))
            names = wanted.get(group, [])
            spot = next((n for n, name in enumerate(names) if name in (str(head["name"]), head["id"])), len(names))
            return order.index(group), spot
        blocks.sort(key=place)        # stable: items the list does not name keep the order they were read in
        items = [it for block in blocks for it in block]
        # ignores made with the dashboard's button live in ignores.yaml, by item id; they add to an item's own
        extra = configfiles.load_ignores(folder)
        for pos, merged in enumerate(items):
            merged["position"] = pos
            if extra.get(merged["id"]):
                merged["ignore_cves"] = list(merged.get("ignore_cves") or []) + [
                    {**e, "button": True} for e in extra[merged["id"]]]
        return raw.get("settings") or {}, raw.get("ssh") or {}, items

    def problem_with(self, config_path: str) -> str:
        """What is wrong with a config file that is not the live one ('' when it would load)."""
        try:
            self.parse(config_path)
            return ""
        except Exception as e:
            return short(e)

    def load_config(self):
        try:
            self.settings, self.ssh_cfg, self.items = self.parse(self.config_path)
            self.config_error = ""
        except Exception as e:  # keep serving the last good config
            self.config_error = short(e)
            log.error("config: %s", self.config_error)
            return
        self.db.x("UPDATE items SET active=0")
        for it in self.items:
            self.db.x(
                "INSERT INTO items(id,name,grp,link,position,active,parent,component,label) VALUES(?,?,?,?,?,1,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET name=excluded.name, grp=excluded.grp, link=excluded.link, "
                "position=excluded.position, active=1, parent=excluded.parent, component=excluded.component, "
                "label=excluded.label",
                (it["id"], it["name"], it.get("group", "Other"), it.get("link") or it.get("url") or "", it["position"],
                 it.get("parent", ""), it.get("component", ""), it.get("label", "")))

    @staticmethod
    def _children(parent: dict, ssh_cfg: dict) -> list:
        """One tracked child item per entry in the parent's `components` list."""
        out = []
        for entry in parent.get("components") or []:
            spec = {"name": entry} if isinstance(entry, str) else dict(entry)
            key = spec.get("name")
            if (parent.get("detect") or {}).get("type") == "self":
                out.append(Engine._self_child(parent, str(key), spec))
                continue
            cat = COMPONENTS.get(key)
            if not cat:
                raise ValueError(f"item {parent['name']!r}: unknown component {key!r}")
            if not parent.get("host"):
                raise ValueError(f"item {parent['name']!r}: components need host (the machine to ask over SSH)")
            container = "" if cat.get("host") else str(spec.get("container") or parent.get("container") or "")
            try:
                command = transport.component_command(cat.get("probe", key), parent["host"], parent.get("ctid"),
                                                      container, parent.get("docker"), ssh_cfg)
            except ValueError as e:
                raise ValueError(f"item {parent['name']!r}: {e}") from None
            # strict: the command is one of WOOD's own, so one that fails has printed no version
            detect = {"type": "ssh", "host": parent["host"], "command": command, "strict": True}
            if cat.get("os"):
                detect["os_release"] = True
            else:
                detect["regex"] = cat["regex"]
            child = {"id": f"{parent['id']}--{key}", "name": f"{parent['name']}: {cat['label']}",
                     "group": parent.get("group", "Other"), "link": "", "parent": parent["id"], "component": key,
                     "label": cat["label"], "detect": detect, "ignore_cves": spec.get("ignore_cves") or [],
                     "cve": [] if spec.get("cve") is False else copy.deepcopy(cat.get("cve", []))}
            if key in transport.ORIGIN_BINARIES:   # a distro may keep this one patched after upstream stops
                child["origin"] = {"host": parent["host"], "command": transport.origin_command(
                    key, parent["host"], parent.get("ctid"), container, parent.get("docker"), ssh_cfg)}
            if key in transport.DISTRO_BINARIES and not container:   # a package of the host's own distribution, perhaps
                child["distro"] = {"host": parent["host"], "binary": transport.DISTRO_BINARIES[key],
                                   "command": transport.distro_command(parent["host"], parent.get("ctid"), ssh_cfg)}
            if cat.get("eol"):
                child["latest"] = {"type": "endoflife", "product": cat["eol"]}
            elif cat.get("github"):
                child["latest"] = {"type": "github_tags", "repo": cat["github"], "tag_regex": r"^v?(\d[\d.]*)$"}
            out.append(child)
        return out

    @staticmethod
    def _self_child(parent: dict, key: str, spec: dict) -> dict:
        """A component of this program itself: python, openssl, os, or any installed Python package by name.
        Read in-process, so no host or SSH is involved."""
        cat = COMPONENTS.get(key) if key in ("python", "openssl", "os") else None
        label = cat["label"] if cat else key
        child = {"id": f"{parent['id']}--{slug(key)}", "name": f"{parent['name']}: {label}",
                 "group": parent.get("group", "Other"), "link": "", "parent": parent["id"], "component": key,
                 "label": label, "detect": {"type": "self", "what": key}, "ignore_cves": spec.get("ignore_cves") or []}
        if cat:
            child["cve"] = copy.deepcopy(cat.get("cve", []))
            if cat.get("eol"):
                child["latest"] = {"type": "endoflife", "product": cat["eol"]}
        else:
            child["cve"] = [{"osv": {"ecosystem": "PyPI", "name": key.lower()}}]
            child["latest"] = {"type": "pypi", "package": key}
            child["link"] = f"https://pypi.org/project/{key}/"
        if spec.get("cve") is False:
            child["cve"] = []
        return child

    def item_cfg(self, item_id):
        return next((i for i in self.items if i["id"] == item_id), None)

    def ignored(self, item_id) -> dict:
        """CVE ids dismissed for this item in config.yaml (ignore_cves), mapped to the reason given."""
        out = {}
        for entry in (self.item_cfg(item_id) or {}).get("ignore_cves") or []:
            if isinstance(entry, dict):
                out[str(entry.get("id", "")).upper()] = str(entry.get("reason", ""))
            else:
                out[str(entry).upper()] = ""
        return out

    def ignore_source(self, item_id) -> dict:
        """Where each ignore comes from: 'button' (ignores.yaml), 'shipped' (the app's own preset) or
        'written' (the user's configuration)."""
        cfg = self.item_cfg(item_id) or {}
        shipped = (cfg.get("detect") or {}).get("type") == "self"
        out = {}
        for entry in cfg.get("ignore_cves") or []:
            key = str(entry.get("id", "") if isinstance(entry, dict) else entry).upper()
            button = isinstance(entry, dict) and entry.get("button")
            out[key] = "button" if button else out.get(key) or ("shipped" if shipped else "written")
        return out

    def stale_ignores(self, row: dict, present) -> list:
        """ignore_cves entries that no longer do anything: the last CVE lookup, made for the version that is
        installed now, did not return them. Empty whenever that cannot be said for certain (no lookup yet,
        the lookup failed, or it was made for an older version)."""
        if (row.get("mode") != "version" or not row.get("cve_source") or not row.get("cve_checked_at")
                or row.get("cve_error") or not row.get("current") or row.get("cve_version") != row.get("current")):
            return []
        present = {str(p).upper() for p in present}
        # WOOD's own components ship with their ignores in a built-in preset, which is not the user's to edit
        source = self.ignore_source(row["id"])
        return [{"cve_id": k, "reason": v, "shipped": source.get(k) == "shipped"}
                for k, v in self.ignored(row["id"]).items() if k and k not in present]

    def themes(self) -> tuple:
        """({id: theme}, what is wrong with any theme file that cannot be used)."""
        return themes.load(os.path.dirname(os.path.abspath(self.config_path)))

    def mail_colours(self, view: dict = None) -> dict:
        """The colours e-mail is drawn in: the theme this person chose (`view` is their own view), else the
        theme set for everyone, else the light default. Mail cannot follow the reader's device between
        light and dark the way a page can, so it is one or the other."""
        known, _ = self.themes()
        theme = themes.find((view or {}).get("theme"), known) or themes.find(self.settings.get("theme"), known) \
            or known.get(themes.LIGHT) \
            or {"mode": "light", "colors": themes.FALLBACK["light"]}
        return themes.colours(theme, known)

    def styles(self) -> tuple:
        """({id: style}, what is wrong with any style file that cannot be used)."""
        return styles.load(os.path.dirname(os.path.abspath(self.config_path)))

    def config_hints(self) -> list:
        """Things in the configuration that still load but no longer do what they were written for."""
        out = []
        for r in self.list_items():
            ids = ", ".join(s["cve_id"] for s in r["stale_ignores"] if not s["shipped"])
            if not ids:
                continue
            out.append(f"{r['name']}: {ids} no longer matches the installed version ({r['current']}), "
                       f"so its ignore_cves entry can be removed.")
        try:
            known = {i["id"] for i in self.items}
            for item_id in configfiles.load_ignores(os.path.dirname(os.path.abspath(self.config_path))):
                if item_id not in known:
                    out.append(f"ignores.yaml has ignores for {item_id!r}, which is not an item now. It may have "
                               f"been renamed or removed.")
        except ValueError:
            pass
        out += self.themes()[1]
        out += self.styles()[1]
        try:
            names, per_group = validate.group_order(self.settings.get("groups"))
        except ValueError:
            return out
        tops = [i for i in self.items if not i.get("parent")]
        groups = {i.get("group", "Other") for i in tops}
        for g in names:
            twin = next((x for x in groups if x != g and x.lower() == g.lower()), None)
            if g not in groups and twin:
                out.append(f"settings.groups lists {g!r}, but the items use {twin!r}. Names must match exactly, "
                           f"capitals included.")
        for g, wanted in per_group.items():
            have = {k for i in tops if i.get("group", "Other") == g for k in (i["name"], i["id"])}
            for n in wanted:
                if g in groups and n not in have:
                    out.append(f"settings.groups lists {n!r} under {g!r}, but no item in that group has that "
                               f"name. It may have been renamed or moved.")
        return out

    # ------------------------------------------------------------ events
    def event(self, bucket, key, kind, item, title, detail="", severity="", kev=0, quiet=False):
        """Record that something happened, once per key, and queue it to be sent. `quiet` records it as
        already told, so it is neither sent now nor listed in the next digest: for what was true before
        WOOD started looking, which is not news. Returns whether the key was new."""
        try:
            self.db.x("INSERT INTO events(key,kind,item_id,title,detail,severity,kev,created_at,digested) VALUES(?,?,?,?,?,?,?,?,?)",
                      (key, kind, item["id"], title, detail, severity, kev, now_iso(), int(quiet)))
        except sqlite3.IntegrityError:
            return False  # already reported
        if not quiet:
            bucket.append({"kind": kind, "title": title, "severity": severity, "kev": kev, "item_id": item["id"]})
        return True

    # ------------------------------------------------------------ one item
    def check_item(self, item, ctx, kev_feed, bucket, force_cve=False, reloaded=False):
        iid = item["id"]
        row = self.db.one("SELECT * FROM items WHERE id=?", (iid,))
        upd = {"checked_at": now_iso(), "detect_error": "", "latest_error": ""}
        found = None
        try:
            found = sources.detect(item, row, ctx)
            found["version"] = clean(found["version"])
        except sources.NotInstalled as e:
            # The check worked and the answer is that the program is not there. Nothing it knew before
            # holds now, so the version, what it was compared with and its CVEs are all cleared. It is
            # not written to the version history: "not installed" is not a version.
            self.db.x("DELETE FROM cves WHERE item_id=?", (iid,))
            self.db.x("DELETE FROM distro_cves WHERE item_id=?", (iid,))
            self.db.update_item(iid, distro_source="", distro_package="", distro_candidate="", distro_checked_at="",
                                distro_note="")
            self.db.update_item(iid, checked_at=now_iso(), detect_error=str(e)[:300], latest_error="", current="",
                                latest="", latest_date="", latest_url="", status="unknown", level="",
                                eol_date="", eol=0, cycle="", support="", support_until="", support_note="",
                                app_notes="", cve_source="", cve_error="", cve_version="", cve_checked_at="")
            return
        except Exception as e:
            upd["detect_error"] = short(e)

        current, mode = row["current"], row["mode"]
        if found:
            # lines the app itself reported while it was read; kept as they are, for the item's panel
            upd["app_notes"] = "\n".join(str(line)[:400] for line in (found.get("notes") or [])[:6])
            mode = found["mode"]
            if found["version"] != current:
                first = not current
                rel_date = self._release_date(item, found, ctx) if mode in ("version", "commit") else ""
                self.db.x("INSERT INTO history(item_id,version,previous,seen_at,release_date,baseline) VALUES(?,?,?,?,?,?)",
                          (iid, found["version"], current, now_iso(), rel_date, int(first)))
                if not first:
                    self.event(bucket, f"updated:{iid}:{found['version']}", "updated", item,
                               f"{item['name']} changed {current} -> {found['version']}")
                current = found["version"]
                upd["changed_at"] = now_iso()
            else:  # unchanged: fill in its release date if a source that lists history can now supply it
                last = self.db.one("SELECT id, release_date FROM history WHERE item_id=? ORDER BY id DESC LIMIT 1", (iid,))
                if last and not last["release_date"]:
                    listed = sources.released_on(item, current, ctx)
                    if listed:
                        self.db.x("UPDATE history SET release_date=? WHERE id=?", (listed, last["id"]))
            upd.update(current=current, mode=mode)

        # upstream
        lat = None
        if current and (found or mode == "version"):
            try:
                lat = sources.latest(item, found or {"version": current, "mode": "version"}, ctx)
                if lat:
                    lat["version"] = clean(lat["version"])
            except Exception as e:
                upd["latest_error"] = short(e)
        status, level = row["status"], row["level"]
        if not current:
            status, level = "unknown", ""
        elif lat:
            if mode == "digest":
                status, level = ("ok", "") if lat["version"] == current else ("outdated", "image")
            elif mode == "commit":
                same = lat["version"].startswith(current) or current.startswith(lat["version"])
                status, level = ("ok", "") if same else (
                    "outdated", f"{lat['behind']} commits" if lat.get("behind") else "commits")
            else:
                status, level = compare(current, lat["version"])
                if lat.get("exact") and status != "outdated":
                    status, level = ("ok", "") if lat["version"] == current else ("outdated", "patch")
            self.db.x("INSERT OR IGNORE INTO releases(item_id,version,published,url,first_seen) VALUES(?,?,?,?,?)",
                      (iid, lat["version"], lat["date"], lat["url"], now_iso()))
            announce = not item.get("parent") and item.get("notify_releases", True)  # false: digest only
            if status == "outdated" and lat["version"] != row["latest"] and announce:
                when = f" (released {lat['date']})" if lat["date"] else ""
                title = (f"{item['name']}: a newer image has been published for its tag" if mode == "digest" else
                         f"{item['name']}: {level} behind upstream" if mode == "commit" else
                         f"{item['name']} {lat['version']} is available{when} - installed {current}")
                self.event(bucket, f"release:{iid}:{lat['version']}", "release", item, title)
            upd.update(latest=lat["version"], latest_date=lat["date"], latest_url=lat["url"])
        elif not upd["latest_error"]:
            status, level = "nolatest", ""
            upd.update(latest="", latest_date="", latest_url="")
        upd.update(status=status, level=level)

        # support: end of life, or maintenance mode (normal support over, free security fixes continue)
        first = item.get("latest") or {}
        first = (first[0] if first else {}) if isinstance(first, list) else first
        product = (item.get("eol") or {}).get("product") or (found or {}).get("product") or (
            first["product"] if first.get("type") == "endoflife" else None)
        changed = "changed_at" in upd
        blank = {"eol_date": "", "eol": 0, "cycle": "", "support": "", "support_until": "", "support_note": ""}
        if product and current and mode == "version":
            try:
                info = sources.eol_info(product, current, ctx)
                support, until, note = info.get("support", ""), info.get("support_until", ""), ""
                if support == "eol" and item.get("origin"):
                    support, until, note = self._distro_support(item, row, info, changed, ctx)
                upd.update(eol_date=info.get("eol_date", ""), eol=int(support == "eol"), cycle=info.get("cycle", ""),
                           support=support, support_until=until, support_note=note)
                what = f"{item['name']} {current if item.get('parent') else info.get('cycle', '')}"
                if support == "eol":
                    self.event(bucket, f"eol:{iid}:{info['cycle']}", "eol", item,
                               f"{what} is end of life (since {info['eol_date']})")
                elif support == "maintenance" and row["support"] == "supported" and row["cycle"] == info["cycle"]:
                    # only a move seen happening: never on first sight, nor on the first run after an upgrade
                    self.event(bucket, f"maintenance:{iid}:{info['cycle']}", "maintenance", item,
                               f"{what} is in maintenance mode" + (f" (security fixes until {until})" if until else ""))
            except Exception as e:
                upd["latest_error"] = upd["latest_error"] or short(e)
                if changed:   # what was known belongs to another version
                    upd.update(blank)
        elif found and found.get("plan"):
            # A paid plan the app itself reported (Blue Iris): not end of life and not maintenance mode,
            # so it raises no event. The date and the note are kept for the dashboard to show.
            plan = found["plan"]
            upd.update(blank)
            upd.update(support="" if plan.get("ended") else "supported", support_until=plan.get("until", ""),
                       support_note=plan.get("note", ""))
        elif found:
            upd.update(blank)

        self.db.update_item(iid, **upd)
        # A version read from Home Assistant can be stale (see sources.ha_reload). If the item looks
        # out of date, reload its integration and read again: at most once a day, or on a manual re-check.
        spec = item.get("detect") or {}
        if status == "outdated" and spec.get("reload_when_outdated") and spec.get("device_of") and not reloaded:
            hours = float(spec.get("reload_hours", 24))
            if force_cve or time.time() - _epoch(self.db.meta_get(f"ha_reload:{iid}")) >= hours * 3600:
                try:
                    sources.ha_reload(ctx, spec["device_of"])
                    self.db.meta_set(f"ha_reload:{iid}", now_iso())
                    time.sleep(float(spec.get("reload_wait_seconds", 8)))
                    return self.check_item(item, ctx, kev_feed, bucket, force_cve, reloaded=True)
                except Exception as e:
                    log.warning("reload of %s failed: %s", spec["device_of"], short(e))
        by = self._check_distro(item, row, current, mode, "changed_at" in upd, ctx, force_cve, kev_feed, bucket)
        self._check_cves(item, row, current, mode, status, upd.get("latest", ""), kev_feed, bucket, force_cve, by)

    def _check_distro(self, item, row, current, mode, changed, ctx, force, kev_feed=None, bucket=None):
        """What the distribution says about the package this component came from: which CVEs it still
        counts as open. Kept beside the list matched on the version number, never in place of it. A
        question that fails clears what was known and says why: a failed scan is never a count of zero.

        Returns who raises this item's CVE alerts: "distro" (this list does, so the version-matched list
        stays quiet), "lost" (this list did until now and could not be read, so the version-matched list
        alerts only for what it has not seen before, and not for everything it kept quiet about), or ""
        (there is no such list: the version-matched list alerts as it always has)."""
        iid, spec = item["id"], item.get("distro")
        bucket = [] if bucket is None else bucket
        had = bool(row.get("distro_source"))
        nothing = {"distro_source": "", "distro_package": "", "distro_candidate": "", "distro_checked_at": "",
                   "distro_note": ""}
        if not spec or not current or mode != "version":
            if row.get("distro_source") or row.get("distro_note"):
                self.db.x("DELETE FROM distro_cves WHERE item_id=?", (iid,))
                self.db.update_item(iid, **nothing)
            return ""
        max_age = float(self.settings.get("cve_interval_hours", 24)) * 3600
        fresh = time.time() - _epoch(row.get("distro_checked_at") or "") < max_age
        if not force and not changed and fresh and not row.get("distro_note"):
            return "distro" if had else ""
        try:
            found = sources.distro_cves(spec, ctx)
        except sources.NoDistroData:
            # not this distribution's package: there is no second list, and nothing to say about it
            self.db.x("DELETE FROM distro_cves WHERE item_id=?", (iid,))
            self.db.update_item(iid, **{**nothing, "distro_checked_at": now_iso()})
            return "lost" if had else ""
        except Exception as e:
            log.info("distro-cves probe for %s gave no answer: %s", iid, short(e))
            self.db.x("DELETE FROM distro_cves WHERE item_id=?", (iid,))
            # distro_alerts is kept: when the list is read again, it is compared with nothing, and the
            # alert keys already recorded stop anything being sent twice
            self.db.update_item(iid, **{**nothing, "distro_note": short(e)[:300]})
            return "lost" if had or row.get("distro_note") else ""
        before = {r["cve_id"]: r for r in self.db.q("SELECT cve_id, first_seen, state, kev FROM distro_cves WHERE item_id=?", (iid,))}
        known = {k: r["first_seen"] for k, r in before.items()}
        try:   # how likely each is to be exploited: good to have, and not worth losing the list over
            epss = vuln.epss_scores([f["cve_id"] for f in found["cves"]]) if found["cves"] else {}
        except Exception:
            epss = {}
        with self.db.conn() as c:
            c.execute("DELETE FROM distro_cves WHERE item_id=?", (iid,))
            for f in found["cves"]:
                k = (kev_feed or {}).get(f["cve_id"])      # known to be exploited, whoever listed the CVE
                f["kev"] = int(bool(k))
                ransom = int(bool(k) and str(k.get("knownRansomwareCampaignUse", "")).lower() == "known")
                c.execute("INSERT OR REPLACE INTO distro_cves(item_id,cve_id,state,fix_version,fix_origin,priority,severity,"
                          "score,summary,published,url,first_seen,kev,kev_date,ransomware,epss) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          (iid, f["cve_id"], f["state"], f["fix_version"], f["fix_origin"], f["priority"], f["severity"],
                           f["score"], f["summary"], f["published"], f["url"], known.get(f["cve_id"], now_iso()),
                           int(bool(k)), (k or {}).get("dateAdded", ""), ransom, epss.get(f["cve_id"])))
        self.db.update_item(iid, distro_source=found["source"], distro_package=f"{found['package']} {found['version']}",
                            distro_candidate=found["candidate"], distro_checked_at=now_iso(), distro_note="", distro_alerts=1)
        # A list that was already being shown before alerts went by it is not news: it is recorded,
        # and only what is being exploited is sent. After that, each change is.
        self._distro_events(item, row, current, found, before, bucket, settled=had and not row.get("distro_alerts"))
        return "distro"

    def _distro_events(self, item, row, current, found, before, bucket, settled):
        """Alerts from the distribution's list: a CVE it newly counts as open, one that has started being
        exploited, and a fix that can now be installed. Each is sent once. A CVE that stays open with no
        fix is not repeated."""
        iid, skip = item["id"], self.ignored(item["id"])
        whose = found["source"].rsplit(" ", 1)[0]                       # "Ubuntu 26.04" -> "Ubuntu"
        rank = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "negligible": "LOW"}
        say = {"fix": f"fix waiting: install {found['candidate'] or 'the update'}", "paid": f"fix needs {whose} Pro",
               "open": "no fix released yet", "unknown": f"not assessed by {whose} yet"}
        new_fix, new_paid = [], []
        for f in found["cves"]:
            cid = f["cve_id"]
            if cid.upper() in skip:
                continue    # dismissed in the configuration: stays visible in the panel, never notifies
            was = before.get(cid)
            kev = int(bool(f.get("kev")))
            sev = f["severity"] or rank.get(str(f["priority"]).lower(), "")
            label = (f["severity"] or f["priority"] or "unscored").title()
            tag = "EXPLOITED " if kev else ""
            first = self.event(bucket, f"cve:{iid}:{cid}", "cve", item,
                       f"{tag}{cid} ({label}) affects {item['name']} {current}, according to {whose} - {say.get(f['state'], say['open'])}",
                       f["summary"], sev, kev, quiet=settled and not kev)
            if kev and was and not was["kev"] and not first:      # told of before, and now being used in attacks
                self.event(bucket, f"kev:{iid}:{cid}", "cve", item,
                           f"EXPLOITED {cid} in {item['name']} {current} is now being used in attacks - {say.get(f['state'], say['open'])}",
                           f["summary"], sev, 1)
            if f["state"] == "fix" and not (was and was["state"] == "fix"):
                new_fix.append(cid)
            if f["state"] == "paid" and not (was and was["state"] == "paid"):
                new_paid.append(cid)
        package, installed = found["package"], found["version"]
        offered = found["candidate"]
        if new_fix and offered and offered != installed:
            n = len(new_fix)
            self.event(bucket, f"release:{iid}:{offered}", "release", item,
                       f"{item['name']}: update {offered} from {whose} fixes {n} CVE{'s' * (n != 1)} - installed {installed}",
                       ", ".join(sorted(new_fix)), quiet=settled)
        if new_paid:
            n = len(new_paid)
            self.event(bucket, f"paid:{iid}:{','.join(sorted(new_paid))}"[:240], "release", item,
                       f"{item['name']}: a fix for {n} CVE{'s' * (n != 1)} needs {whose} Pro - not in the free updates for {installed}",
                       ", ".join(sorted(new_paid)), quiet=settled)

    def _distro_support(self, item, row, info, changed, ctx):
        """Upstream has ended this component's branch. If the installed package comes from a distro
        release that still gets security fixes, it is in maintenance mode until that release ends.
        Returns (support, until, note). Anything short of a clear yes leaves it end of life, quietly:
        a probe that fails, or a host whose probe script is older than this check, is not an error."""
        try:
            cover = sources.distro_support(item["origin"], ctx)
        except Exception as e:
            log.info("origin probe for %s gave no answer: %s", item["id"], short(e))
            if row["support"] == "maintenance" and row["support_note"] and not changed and row["cycle"] == info["cycle"]:
                # same version as last time, when the probe did answer: one missed probe changes nothing
                return "maintenance", row["support_until"], row["support_note"]
            cover = None
        if not cover:
            return "eol", info.get("support_until", ""), ""
        ended = f"Upstream ended {info['eol_date']}. " if info.get("eol_date") else "Upstream support has ended. "
        return "maintenance", cover["until"], f"{ended}Security fixes from {cover['label']} (package {cover['version']})."

    def _release_date(self, item, found, ctx) -> str:
        """When was the installed version published? Known release first, then GitHub by tag."""
        version = found["version"]
        for r in self.db.q("SELECT version, published FROM releases WHERE item_id=?", (item["id"],)):
            if r["published"] and vtuple(r["version"]) == vtuple(version):
                return r["published"]
        listed = sources.released_on(item, version, ctx)
        if listed:
            return listed
        spec = item.get("latest") or {}
        spec = {} if isinstance(spec, list) else spec
        if spec.get("type") == "self" and not vtuple(version):   # this program, built from a commit
            spec = {"type": "github_commits", "repo": sources.SELF_REPO}
        if spec.get("type") == "github_commits":
            try:
                commit = sources._gh(ctx, f"repos/{spec['repo']}/commits/{version}")
                return (commit["commit"]["committer"]["date"] or "")[:10]
            except Exception:
                return ""
        if spec.get("type") == "github_release" and not spec.get("tag_regex"):
            for tag in dict.fromkeys([version, "v" + vnorm(version), vnorm(version)]):
                try:
                    rel = sources._gh(ctx, f"repos/{spec['repo']}/releases/tags/{tag}")
                    return (rel.get("published_at") or "")[:10]
                except Exception:
                    continue
        return ""

    def _check_cves(self, item, row, current, mode, status, latest, kev_feed, bucket, force, by=""):
        """The CVEs matched on the version number. `by` is who raises this item's alerts, as
        _check_distro says: when the distribution's list does, this one is kept and shown but sends nothing."""
        iid, cfg = item["id"], item.get("cve") or []
        label = vuln.source_label(cfg)
        if not cfg or not current or mode != "version":
            self.db.update_item(iid, cve_source=label if mode == "version" else "", cve_error="")
            if not cfg:
                self.db.x("DELETE FROM cves WHERE item_id=?", (iid,))
            return
        max_age = float(self.settings.get("cve_interval_hours", 24)) * 3600
        age = time.time() - _epoch(row["cve_checked_at"])
        if not force and row["cve_version"] == current and age < max_age and not row["cve_error"]:
            self.db.update_item(iid, cve_source=label)
            return
        key = self.settings.get("nvd_api_key", "")
        try:
            found = vuln.lookup(cfg, current, key)
            fixed = None
            if found and status == "outdated" and latest:
                try:
                    still = {c["cve_id"] for c in vuln.lookup(cfg, latest, key)}
                    fixed = {c["cve_id"] for c in found} - still
                except Exception:
                    fixed = None
            epss = vuln.epss_scores([c["cve_id"] for c in found]) if found else {}
            seen = {r["cve_id"]: r for r in self.db.q("SELECT cve_id, first_seen, kev FROM cves WHERE item_id=?", (iid,))}
            known = {k: r["first_seen"] for k, r in seen.items()}
            with self.db.conn() as c:
                c.execute("DELETE FROM cves WHERE item_id=?", (iid,))
                for f in found:
                    k = kev_feed.get(f["cve_id"])
                    if k:
                        f["kev"], f["kev_date"] = 1, k.get("dateAdded", "")
                    ransom = int(bool(k) and str(k.get("knownRansomwareCampaignUse", "")).lower() == "known")
                    c.execute(
                        "INSERT INTO cves(item_id,cve_id,version,severity,score,summary,published,url,source,kev,"
                        "kev_date,ransomware,epss,fixed_in_latest,first_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (iid, f["cve_id"], current, f["severity"], f["score"], f["summary"], f["published"], f["url"],
                         f["source"], f["kev"], f["kev_date"], ransom, epss.get(f["cve_id"]),
                         None if fixed is None else int(f["cve_id"] in fixed), known.get(f["cve_id"], now_iso())))
            skip = self.ignored(iid)
            for f in found:
                if f["cve_id"].upper() in skip:
                    continue  # dismissed in config.yaml: stays visible in the panel, never notifies
                if by == "distro" or (by == "lost" and f["cve_id"] in seen):
                    continue  # the distribution's list speaks for this item, or did when this was first seen
                tag = "EXPLOITED " if f["kev"] else ""
                sev = f["severity"].title() or "Unscored"
                first = self.event(bucket, f"cve:{iid}:{f['cve_id']}", "cve", item,
                                   f"{tag}{f['cve_id']} ({sev}) affects {item['name']} {current}",
                                   f["summary"], f["severity"], f["kev"])
                was = seen.get(f["cve_id"])
                if f["kev"] and was and not was["kev"] and not first:     # told of before, and now being used in attacks
                    self.event(bucket, f"kev:{iid}:{f['cve_id']}", "cve", item,
                               f"EXPLOITED {f['cve_id']} in {item['name']} {current} is now being used in attacks",
                               f["summary"], f["severity"], 1)
            self.db.update_item(iid, cve_source=label, cve_version=current, cve_checked_at=now_iso(), cve_error="")
        except Exception as e:
            self.db.update_item(iid, cve_source=label, cve_error=short(e))

    # ------------------------------------------------------------ the SSH key and the hosts that accept it
    def ssh_seen(self) -> dict:
        """What each "user@host" accepted at its last successful login; see sources.SSHPool."""
        try:
            data = json.loads(self.db.meta_get("ssh_seen") or "{}")
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    def ssh_targets(self) -> dict:
        """Every "user@host" the configuration logs in to over SSH, with the names of the items read there."""
        hosts = self.ssh_cfg.get("hosts") or {}
        out = {}
        for it in self.items:
            latest = it.get("latest")
            specs = [it.get("detect"), it.get("origin")] + (latest if isinstance(latest, list) else [latest])
            for spec in specs:
                if not isinstance(spec, dict) or not spec.get("host") or spec.get("type") not in (None, "ssh", "docker"):
                    continue
                host = str(spec["host"])
                try:
                    user = sources._ssh_user(spec).get("user")
                except ValueError:
                    user = None
                login = user or (hosts.get(host) or {}).get("user") or self.ssh_cfg.get("user") or "wood"
                names = out.setdefault(f"{login}@{host}", {"host": host, "user": login, "items": [], "ids": []})
                top = it.get("parent") or it["id"]
                if top not in names["ids"]:
                    names["ids"].append(top)
                    names["items"].append(str((self.item_cfg(top) or it)["name"]))
        return out

    def ssh_status(self) -> dict:
        """The key in use, the replaced key if one is still kept, and for each host which of them it accepts."""
        legacy = sources.KEY_FILE
        current, old = sshkeys.current_path(self.ssh_cfg, legacy), sshkeys.old_path(self.ssh_cfg, legacy)
        out = {"key": "", "kind": "", "fingerprint": "", "error": "", "old": None, "kinds": sshkeys.KINDS,
               "retry_minutes": sshkeys.RETRY_SECONDS // 60, "user": str(self.ssh_cfg.get("user") or "wood")}
        try:
            info = sshkeys.describe(current)
            out.update(key=info["public"], kind=info["kind"], fingerprint=info["fingerprint"])
        except ValueError as e:
            out["error"] = str(e)
        old_print = sshkeys.fingerprint(old) if os.path.exists(old) else ""
        if old_print:
            out["old"] = {"fingerprint": old_print, "kind": sshkeys.describe(old)["kind"]}
        seen, own = self.ssh_seen(), self.ssh_cfg.get("hosts") or {}
        hosts = []
        for who, target in self.ssh_targets().items():
            last = seen.get(who) or {}
            if (own.get(target["host"]) or {}).get("key_file"):
                state = "own"                      # this host has a key of its own in the configuration
            elif not last.get("fingerprint"):
                state = "unknown"                  # no successful login recorded yet
            elif last["fingerprint"] == out["fingerprint"]:
                state = "current"
            elif old_print and last["fingerprint"] == old_print:
                state = "old"
            else:
                state = "unknown"                  # last seen with a key that is no longer here
            hosts.append({"host": target["host"], "user": target["user"], "items": target["items"], "ids": target["ids"],
                          "state": state, "server": last.get("server", ""), "kex": last.get("kex", ""),
                          "seen": last.get("at") or 0})
        out["hosts"] = sorted(hosts, key=lambda h: (h["host"], h["user"]))
        return out

    def retire_old_key(self) -> bool:
        """Delete the replaced key once every host the configuration logs in to has accepted the new one.
        A host that has not answered since the replacement counts as not done, so the old key stays."""
        legacy = sources.KEY_FILE
        if not os.path.exists(sshkeys.old_path(self.ssh_cfg, legacy)):
            return False
        waiting = [h for h in self.ssh_status()["hosts"] if h["state"] in ("old", "unknown")]
        if waiting:
            return False
        sshkeys.remove_old(self.ssh_cfg, legacy)
        log.warning("ssh: every host accepts the new key, so the replaced key has been deleted")
        return True

    def old_key_items(self) -> set:
        """Ids of the items read from a host that still only accepts the replaced key."""
        if not os.path.exists(sshkeys.old_path(self.ssh_cfg, sources.KEY_FILE)):
            return set()
        return {i for h in self.ssh_status()["hosts"] if h["state"] == "old" for i in h["ids"]}

    # ------------------------------------------------------------ cycles
    def check(self, only=None, force_cve=False):
        """Check everything, or one item id. Returns False if a run is already going."""
        if not self.lock.acquire(blocking=False):
            return False
        try:
            self.load_config()
            todo = [i for i in self.items if only in (None, i["id"], i.get("parent"))]  # an item brings its components
            self.progress = {"running": True, "done": 0, "total": len(todo), "item": "", "only": only or ""}
            seen = self.ssh_seen()
            ctx = sources.Ctx(self.settings, self.ssh_cfg, self.data_dir, seen)
            kev_feed = vuln.load_kev(self.data_dir)
            bucket = []
            for item in todo:
                self.progress["item"] = item["name"]
                try:
                    self.check_item(item, ctx, kev_feed, bucket, force_cve)
                except Exception as e:
                    log.exception("check %s", item["id"])
                    self.db.update_item(item["id"], detect_error=short(e), checked_at=now_iso())
                self.progress["done"] += 1
            ctx.close()
            self.db.meta_set("ssh_seen", json.dumps(seen))
            self.retire_old_key()
            if only is None:
                self.db.meta_set("last_check", now_iso())
            self._push(bucket)
        finally:
            self.progress = {"running": False, "done": 0, "total": 0, "item": ""}
            self.lock.release()
        return True

    def _push(self, bucket):
        if not bucket:
            return
        base = self.settings.get("base_url", "")
        first_run = self.db.meta_get("baseline_done") != "1"
        self.db.meta_set("baseline_done", "1")
        jobs = [("home_assistant", t, t.get("events") or [], self._ha) for t in self.ha_targets()]
        sender = self.mail_sender()
        people = self.mail_people("alerts") if sender else []
        mail = self._shared(self.channel("email"), people)
        if mail:
            jobs.append(("email", mail, mail.get("immediate") or [], self._mail))
        jobs += [("ntfy", t, t.get("events") or [], notify.ntfy) for t in self.targets("ntfy")]
        jobs += [("webhook", t, t.get("events") or [], notify.webhook) for t in self.targets("webhook")]
        for channel, cfg, kinds, send in jobs:
            chosen = [e for e in bucket if notify.wanted(e, kinds)]
            if first_run:  # the first inventory would otherwise page for every old CVE
                chosen = [e for e in chosen if e["kev"]]
            if chosen:
                try:
                    if channel == "email":
                        title, body = notify.push_text(chosen)
                        html = mailview.alert(chosen, base, self.mail_colours(), title.split(": ", 1)[-1])
                        notify.send_email(cfg, title, body + (f"\n\n{base}" if base else ""), html, account=self.mail_account)
                    elif channel in ("ntfy", "webhook"):
                        send(cfg, *notify.push_text(chosen), base, urgent=any(e.get("kev") for e in chosen))
                    else:
                        send(cfg, *notify.push_text(chosen), base)
                except Exception as e:
                    log.error("%s notification failed: %s", channel, short(e))
                    self.db.meta_set(f"{channel}_error", short(e))
        if people:
            self._push_people(bucket, sender, people, first_run, base)

    def _push_people(self, bucket, sender, people, first_run, base):
        """Alerts to each person who asked for them, at their own address and in their own theme. They are
        told what the shared address would be told (notify.email.immediate), less anything in a group they
        hid from their own view."""
        kinds = sender.get("immediate") or []
        for person, view in people:
            seen = {r["id"] for r in self.rows_for(view)}
            chosen = [e for e in bucket if notify.wanted(e, kinds) and e.get("item_id") in seen]
            if first_run:
                chosen = [e for e in chosen if e["kev"]]
            if not chosen:
                continue
            try:
                title, body = notify.push_text(chosen)
                html = mailview.alert(chosen, base, self.mail_colours(view), title.split(": ", 1)[-1])
                notify.send_email({**sender, "to": person["email"]}, title, body + (f"\n\n{base}" if base else ""), html,
                                  account=self.mail_account)
            except Exception as e:
                log.error("e-mail to %s failed: %s", person["name"], short(e))
                self.db.meta_set("email_error", short(e))

    def ha_targets(self):
        """One entry per Home Assistant notify service, each with its own event filter."""
        cfg = self.channel("home_assistant")
        if not cfg:
            return []
        targets = cfg.get("targets") or [{"service": cfg.get("service", "notify.notify"),
                                          "events": cfg.get("events") or []}]
        return [{**cfg, **t} for t in targets]

    def channel(self, name):
        """A notification channel's config, or None while its essentials are still blank."""
        cfg = (self.settings.get("notify") or {}).get(name) or {}
        if name == "home_assistant":
            need = ("url", "token")
        else:       # e-mail goes to a mail server, or to Microsoft with a sign-in in place of a password
            need = ("client_id", "to") if notify.mail_via(cfg) == "microsoft" else ("host", "to")
        return cfg if all(cfg.get(k) for k in need) else None

    def mail_sender(self):
        """notify.email once it says how to send (a mail server, or a Microsoft app), whether or not it
        names a shared address. None until then."""
        cfg = (self.settings.get("notify") or {}).get("email")
        if not isinstance(cfg, dict):
            return None
        return cfg if cfg.get("client_id" if notify.mail_via(cfg) == "microsoft" else "host") else None

    def mail_people(self, kind: str, only=None) -> list:
        """[(person, their own view)] for everyone who is sent this kind of mail ("digest" or "alerts") at
        their own address. `only`: just these user names, lower case."""
        out = []
        for p in self.people():
            if p.get("fixed") or not p.get("email") or not (p.get("mail") or {}).get(kind):
                continue
            if only is not None and p["name"].casefold() not in only:
                continue
            out.append((p, configfiles.load_view(self.data_dir, p["name"])))
        return out

    @staticmethod
    def _shared(cfg, people: list):
        """The shared address(es) of notify.email, without anyone who is sent their own copy: they would
        otherwise get the same news twice. None when nobody is left."""
        if not cfg:
            return None
        to = cfg.get("to") or []
        own = {p["email"].casefold() for p, _ in people}
        rest = [a for a in (to if isinstance(to, list) else [to]) if str(a).strip().casefold() not in own]
        return {**cfg, "to": rest} if rest else None

    def rows_for(self, view: dict) -> list:
        """The items one person sees: in their order, without the groups they chose to hide."""
        hidden = self.hidden_groups(view)
        return [r for r in self.list_items(view) if r["grp"] not in hidden]

    def targets(self, name):
        """The destinations of a channel that takes one mapping or a list of them (ntfy, webhook),
        leaving out any whose url is still blank."""
        cfg = (self.settings.get("notify") or {}).get(name) or []
        return [t for t in (cfg if isinstance(cfg, list) else [cfg]) if isinstance(t, dict) and t.get("url")]

    @staticmethod
    def _ha(cfg, title, body, base):
        notify.ha_notify(cfg, title, body, base)

    def _mail(self, cfg, title, body, base):
        notify.send_email(cfg, title, body + (f"\n\n{base}" if base else ""), account=self.mail_account)

    def keep_mail_sign_in(self):
        """Renew the Microsoft sign-in when it has gone unused for a week, so it does not lapse."""
        mail = self.channel("email")
        if not mail or notify.mail_via(mail) != "microsoft":
            return
        try:
            self.mail_account.keep_fresh(mail)
        except Exception as e:
            log.error("email sign-in: %s", short(e))
            self.db.meta_set("email_error", short(e))

    @staticmethod
    def _digest_subject(s: dict) -> str:
        return (f"What's Out of Date digest: {mailview.plural(s['outdated'], 'update')}, {mailview.plural(s['cves'], 'CVE')}"
                + (f", {s['kev']} exploited" if s["kev"] else ""))

    def send_digest(self, channel=None, keep=False, only=None):
        """Weekly summary by e-mail and/or as a Home Assistant notification (channel=None: both).
        keep: leave "since the last digest" as it is, so the next scheduled digest still reports it all.
        That is for a digest someone asked to see now, on one channel.
        only: of the people who are sent their own digest, just these user names (lower case)."""
        items = self.list_items()
        by_item = {}
        for c in self.db.q("SELECT * FROM cves"):
            if c["cve_id"].upper() not in self.ignored(c["item_id"]):
                by_item.setdefault(c["item_id"], []).append(c)
        # A component that is the distribution's own package is reported by the distribution's list,
        # as it is on the dashboard. Each entry is given the fields the version-matched ones have.
        theirs = {i["id"] for i in items if i.get("distro_source")}
        for iid in theirs:
            by_item.pop(iid, None)
        for c in self.db.q("SELECT * FROM distro_cves"):
            if c["item_id"] in theirs and c["cve_id"].upper() not in self.ignored(c["item_id"]):
                by_item.setdefault(c["item_id"], []).append({**c, "fixed_in_latest": int(c["state"] == "fix")})
        events = self.db.q("SELECT * FROM events WHERE digested=0 ORDER BY id")
        base = self.settings.get("base_url", "")
        s = self.summary()
        subject = self._digest_subject(s)
        sent, failed = 0, ""
        sender = self.mail_sender() if channel in (None, "email") else None
        people = self.mail_people("digest", only) if sender else []
        mail = self._shared(self.channel("email"), people) if sender else None
        if mail:
            text, _ = notify.digest_bodies(items, by_item, events, base)
            html = mailview.digest(items, events, base, self.mail_colours(), s)
            notify.send_email(mail, subject, text, html, account=self.mail_account)
            sent += 1
        # Each person who asked for it gets their own: the items in their order, without the groups they
        # hid, with the numbers for what they see, in their theme. One bad address does not stop the rest.
        for person, view in people:
            rows = self.rows_for(view)
            seen = {r["id"] for r in rows}
            mine = [e for e in events if e["item_id"] in seen]
            theirs_s = self.summary(rows)
            try:
                text, _ = notify.digest_bodies(rows, by_item, mine, base)
                html = mailview.digest(rows, mine, base, self.mail_colours(view), theirs_s, who=person.get("first") or person["name"])
                notify.send_email({**sender, "to": person["email"]}, self._digest_subject(theirs_s), text, html, account=self.mail_account)
                sent += 1
            except Exception as e:
                failed = failed or f"e-mail to {person['name']} failed: {short(e)}"
                log.error("digest e-mail to %s failed: %s", person["name"], short(e))
        ha = self.channel("home_assistant")
        if ha and ha.get("digest") and channel in (None, "home_assistant"):
            service = ha.get("digest_service") or self.ha_targets()[0]["service"]
            notify.ha_notify({**ha, "service": service}, subject, notify.digest_push(items, by_item), base)
            sent += 1
        for name, send in (("ntfy", notify.ntfy), ("webhook", notify.webhook)):
            for t in self.targets(name):
                if t.get("digest") and channel in (None, name):
                    send(t, subject, notify.digest_push(items, by_item), base)
                    sent += 1
        if not sent:
            raise ValueError(failed or "no digest channel is configured")
        if not keep:
            self.db.x("UPDATE events SET digested=1")

    # ------------------------------------------------------------ queries
    @staticmethod
    def arrange(rows: list, groups) -> list:
        """Rows in one user's order. `groups` is written like settings.groups. A group or item it does not
        name follows the named ones in the default order, so this can reorder rows but never drop one."""
        try:
            order, wanted = validate.group_order(groups)
        except ValueError:
            return rows
        heads = [r for r in rows if not r["parent"]]
        for r in heads:
            if r["grp"] not in order:
                order.append(r["grp"])

        def place(pair):
            n, r = pair
            names = wanted.get(r["grp"], [])
            return order.index(r["grp"]), next((i for i, name in enumerate(names) if name in (r["name"], r["id"])), len(names)), n
        out = []
        for _, head in sorted(enumerate(heads), key=place):
            out.append(head)
            out += [r for r in rows if r["parent"] == head["id"]]
        return out + [r for r in rows if r["parent"] and r["parent"] not in {h["id"] for h in heads}]

    def list_items(self, view: dict = None):
        """Every tracked item with its CVE counts, in the default order, or in the order of one user's
        view. Everything that lists items for a person comes through here, so what a user sees is decided
        on the server."""
        rows = self._list_items()
        return self.arrange(rows, view["groups"]) if view and view.get("groups") else rows

    @staticmethod
    def hidden_groups(view: dict) -> set:
        """The groups a user chose to leave out of their own view. This is a filter the user sets and can
        lift at any time, not a restriction: it must never be relied on to keep something from them."""
        hidden = (view or {}).get("hidden")
        return {str(g) for g in hidden} if isinstance(hidden, list) else set()

    def _list_items(self):
        rows = self.db.q("SELECT * FROM items WHERE active=1 ORDER BY position")
        counts = {}
        zero = {"total": 0, "kev": 0, "critical": 0, "high": 0, "fixable": 0, "ignored": 0}
        skip, present = {}, {}
        for c in self.db.q("SELECT item_id, cve_id, severity, kev, fixed_in_latest FROM cves"):
            d = counts.setdefault(c["item_id"], dict(zero))
            present.setdefault(c["item_id"], set()).add(c["cve_id"])
            if c["cve_id"].upper() in skip.setdefault(c["item_id"], self.ignored(c["item_id"])):
                d["ignored"] += 1
                continue
            d["total"] += 1
            d["kev"] += c["kev"]
            d["critical"] += c["severity"] == "CRITICAL"
            d["high"] += c["severity"] == "HIGH"
            d["fixable"] += c["fixed_in_latest"] == 1
        said = {}   # what each item's distribution still counts as open in its package
        for c in self.db.q("SELECT item_id, cve_id, state, severity, kev FROM distro_cves"):
            if c["cve_id"].upper() in skip.setdefault(c["item_id"], self.ignored(c["item_id"])):
                continue
            d = said.setdefault(c["item_id"], {"total": 0, "kev": 0, "critical": 0, "high": 0, "fix": 0, "paid": 0,
                                               "waiting": 0, "act": 0})
            d["total"] += 1
            d["kev"] += c["kev"]
            d["critical"] += c["severity"] == "CRITICAL"
            d["high"] += c["severity"] == "HIGH"
            d["fix"] += c["state"] == "fix"
            d["paid"] += c["state"] == "paid"
            d["waiting"] += c["state"] in ("open", "unknown")
            # something to do about it: a fix to install or to pay for, or one being exploited
            d["act"] += c["state"] in ("fix", "paid") or bool(c["kev"])
        last = {h["item_id"]: h for h in self.db.q(
            "SELECT h.* FROM history h JOIN (SELECT item_id, MAX(id) m FROM history GROUP BY item_id) x ON h.id=x.m")}
        on_old = self.old_key_items()
        for r in rows:
            r["cve"] = counts.get(r["id"], dict(zero))
            r["stale_ignores"] = self.stale_ignores(r, present.get(r["id"], ()))
            r["cve"]["stale"] = len(r["stale_ignores"])
            r["cve"].update(affects=None, matched=None, act=r["cve"]["total"])
            if r.get("distro_source"):
                self._by_distro(r, said.get(r["id"]) or {})
            h = last.get(r["id"]) or {}
            r["installed_release_date"] = h.get("release_date", "")
            r["installed_seen"] = "" if h.get("baseline") else h.get("seen_at", "")
            r["manual_entry"] = ((self.item_cfg(r["id"]) or {}).get("detect") or {}).get("type", "manual") == "manual"
            r["old_key"] = (r["parent"] or r["id"]) in on_old
        return rows

    @staticmethod
    def _by_distro(r: dict, d: dict):
        """A component that is the distribution's own package goes by what the distribution says: its
        list is the count, and the newest version is the one its archive offers. What was matched on
        the version number, and what upstream has released, are kept beside it as information."""
        c = r["cve"]
        c.update(matched=c["total"], total=d.get("total", 0), kev=d.get("kev", 0), critical=d.get("critical", 0),
                 high=d.get("high", 0), fixable=d.get("fix", 0), fix=d.get("fix", 0), paid=d.get("paid", 0),
                 waiting=d.get("waiting", 0), act=d.get("act", 0), affects=d.get("total", 0))
        installed = r["distro_package"].split(" ", 1)[-1]
        offered = r.get("distro_candidate") or installed
        r["upstream"] = {"latest": r["latest"], "status": r["status"], "level": r["level"]}
        newer = offered != installed
        r.update(latest=offered, latest_date="", latest_url="", status="outdated" if newer else "ok",
                 level="package" if newer else "",
                 distro_status="update" if newer else "paid" if c["paid"] else "waiting" if c["waiting"] else "ok")

    def detail(self, item_id):
        row = next((r for r in self.list_items() if r["id"] == item_id), None)
        if not row:
            return None
        row["components"] = [r for r in self.list_items() if r["parent"] == item_id]
        row["history"] = self.db.q("SELECT * FROM history WHERE item_id=? ORDER BY id DESC LIMIT 50", (item_id,))
        skip, source = self.ignored(item_id), self.ignore_source(item_id)
        cves = self.db.q("SELECT * FROM cves WHERE item_id=?", (item_id,))
        for c in cves:
            c["ignored"] = c["cve_id"].upper() in skip
            c["ignore_reason"] = skip.get(c["cve_id"].upper(), "")
            c["ignore_shipped"] = c["ignored"] and source.get(c["cve_id"].upper()) == "shipped"
        if row.get("distro_source"):
            # Each CVE says what the distribution says of it: "open", "fix" (an update is waiting), "paid"
            # (the fix needs a subscription), "unknown" (it has not said), or "" when the distribution does
            # not list it as open. One the distribution lists and the version match missed is added.
            said = {d["cve_id"].upper(): d for d in self.db.q("SELECT * FROM distro_cves WHERE item_id=?", (item_id,))}
            for c in cves:
                d = said.pop(c["cve_id"].upper(), None)
                if d and d["kev"] and not c["kev"]:
                    c.update(kev=1, kev_date=d["kev_date"], ransomware=d["ransomware"])
                c.update(distro_state=d["state"] if d else "", distro_priority=d["priority"] if d else "",
                         distro_fix=d["fix_version"] if d else "")
            for d in said.values():
                up = d["cve_id"].upper()
                cves.append({"item_id": item_id, "cve_id": d["cve_id"], "version": row["current"], "severity": d["severity"],
                             "score": d["score"], "summary": d["summary"], "published": d["published"], "url": d["url"],
                             "source": row["distro_source"], "kev": d["kev"] or 0, "kev_date": d["kev_date"] or "",
                             "ransomware": d["ransomware"] or 0, "epss": d["epss"],
                             "fixed_in_latest": None, "first_seen": d["first_seen"], "distro_state": d["state"],
                             "distro_priority": d["priority"], "distro_fix": d["fix_version"], "distro_only": True,
                             "ignored": up in skip, "ignore_reason": skip.get(up, ""),
                             "ignore_shipped": up in skip and source.get(up) == "shipped"})
        row["cves"] = sorted(cves, key=lambda c: (c["ignored"], -c["kev"], -vuln.SEV_ORDER.get(c["severity"], 0),
                                                  -(c["score"] or 0)))
        row["releases"] = self.db.q("SELECT * FROM releases WHERE item_id=? ORDER BY first_seen DESC LIMIT 20", (item_id,))
        return row

    def summary(self, rows: list = None):
        """The dashboard's numbers, for every item or for the rows one user is shown."""
        everything = self.list_items() if rows is None else rows
        items = [i for i in everything if not i["parent"]]      # the things you run
        parts = [i for i in everything if i["parent"]]          # what they are built on
        return {
            "total": len(items),
            "outdated": sum(i["status"] == "outdated" for i in items),
            "current": sum(i["status"] == "ok" for i in items),
            "vulnerable": sum(i["cve"]["total"] > 0 for i in items),
            "cves": sum(i["cve"]["total"] for i in items),
            "kev": sum(i["cve"]["kev"] for i in everything),
            "critical": sum(i["cve"]["critical"] for i in items),
            "eol": sum(i["eol"] for i in items),
            "maintenance": sum(i["support"] == "maintenance" for i in everything),   # mostly components
            "errors": sum(bool(i["detect_error"]) for i in items),
            "old_key": sum(bool(i.get("old_key")) for i in items),
            "components": len(parts),
            "components_at_risk": sum(bool(i["cve"]["act"] or i["eol"]) for i in parts),
            "last_check": self.db.meta_get("last_check"),
            "config_error": self.config_error,
            "progress": self.progress,
        }

    # ------------------------------------------------------------ scheduler
    def run_forever(self):
        time.sleep(float(self.settings.get("startup_delay_seconds", 60)))
        while True:
            try:
                interval = float(self.settings.get("check_interval_hours", 6)) * 3600
                if time.time() - _epoch(self.db.meta_get("last_check")) >= interval:
                    self.check()
                    self.keep_mail_sign_in()
                self._maybe_digest()
            except Exception:
                log.exception("scheduler")
            time.sleep(30)

    def _maybe_digest(self):
        now = datetime.now()
        today = now.strftime("%Y-%m-%d")
        for channel in ("email", "home_assistant", "ntfy", "webhook"):
            if channel in ("ntfy", "webhook"):  # several destinations share the first one's schedule
                spec = next((t["digest"] for t in self.targets(channel) if t.get("digest")), None)
            else:
                spec = (self.channel(channel) or {}).get("digest")
            if not spec:
                continue
            day, _, hhmm = str(spec).lower().partition(" ")
            if day not in ("daily", DAYS[now.weekday()]) or now.strftime("%H:%M") < hhmm:
                continue
            if self.db.meta_get(f"last_digest_{channel}") == today:
                continue
            self.db.meta_set(f"last_digest_{channel}", today)
            try:
                self.send_digest(channel)
            except Exception as e:
                log.error("%s digest failed: %s", channel, short(e))
                self.db.meta_set(f"{channel}_error", short(e))


def _epoch(iso: str) -> float:
    try:
        return datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except Exception:
        return 0.0
