"""SQLite storage. One connection per call keeps threads simple."""
import sqlite3
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
  id TEXT PRIMARY KEY, name TEXT, grp TEXT, link TEXT, position INTEGER DEFAULT 0, active INTEGER DEFAULT 1,
  current TEXT DEFAULT '', mode TEXT DEFAULT 'version', manual TEXT DEFAULT '',
  latest TEXT DEFAULT '', latest_date TEXT DEFAULT '', latest_url TEXT DEFAULT '',
  status TEXT DEFAULT 'unknown', level TEXT DEFAULT '',
  eol_date TEXT DEFAULT '', eol INTEGER DEFAULT 0, cycle TEXT DEFAULT '',
  detect_error TEXT DEFAULT '', latest_error TEXT DEFAULT '', cve_error TEXT DEFAULT '',
  cve_source TEXT DEFAULT '', cve_version TEXT DEFAULT '', cve_checked_at TEXT DEFAULT '',
  checked_at TEXT DEFAULT '', changed_at TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS history (
  id INTEGER PRIMARY KEY AUTOINCREMENT, item_id TEXT, version TEXT, previous TEXT,
  seen_at TEXT, release_date TEXT DEFAULT '', baseline INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS releases (
  item_id TEXT, version TEXT, published TEXT DEFAULT '', url TEXT DEFAULT '', first_seen TEXT,
  PRIMARY KEY (item_id, version)
);
CREATE TABLE IF NOT EXISTS cves (
  item_id TEXT, cve_id TEXT, version TEXT, severity TEXT, score REAL, summary TEXT, published TEXT,
  url TEXT, source TEXT, kev INTEGER DEFAULT 0, kev_date TEXT DEFAULT '', ransomware INTEGER DEFAULT 0,
  epss REAL, fixed_in_latest INTEGER, first_seen TEXT,
  PRIMARY KEY (item_id, cve_id)
);
CREATE TABLE IF NOT EXISTS distro_cves (
  item_id TEXT, cve_id TEXT, state TEXT, fix_version TEXT DEFAULT '', fix_origin TEXT DEFAULT '',
  priority TEXT DEFAULT '', severity TEXT DEFAULT '', score REAL, summary TEXT DEFAULT '', published TEXT DEFAULT '',
  url TEXT DEFAULT '', first_seen TEXT, kev INTEGER DEFAULT 0, kev_date TEXT DEFAULT '', ransomware INTEGER DEFAULT 0,
  epss REAL,
  PRIMARY KEY (item_id, cve_id)
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT UNIQUE, kind TEXT, item_id TEXT, title TEXT,
  detail TEXT, severity TEXT DEFAULT '', kev INTEGER DEFAULT 0, created_at TEXT, digested INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


class DB:
    def __init__(self, path: str):
        self.path = path
        with self.conn() as c:
            c.executescript(SCHEMA)
            # added after the first release; `support` is "", supported, maintenance or eol;
            # `app_notes` is lines of text the app itself reported when it was read
            # the distro_ columns: what the distribution says about the package a component came from.
            # distro_source is its name ("Ubuntu 26.04") and is empty when there is no such list.
            for column in ("parent", "component", "label", "support", "support_until", "support_note", "app_notes",
                           "distro_source", "distro_package", "distro_candidate", "distro_checked_at", "distro_note",
                           "distro_alerts"):
                try:
                    c.execute(f"ALTER TABLE items ADD COLUMN {column} TEXT DEFAULT ''")
                except sqlite3.OperationalError:
                    pass  # already there
            for column in ("kev INTEGER DEFAULT 0", "kev_date TEXT DEFAULT ''", "ransomware INTEGER DEFAULT 0", "epss REAL"):
                try:
                    c.execute(f"ALTER TABLE distro_cves ADD COLUMN {column}")
                except sqlite3.OperationalError:
                    pass  # already there

    @contextmanager
    def conn(self):
        c = sqlite3.connect(self.path, timeout=30)
        c.row_factory = sqlite3.Row
        try:
            yield c
            c.commit()
        finally:
            c.close()

    def q(self, sql, args=()):
        with self.conn() as c:
            return [dict(r) for r in c.execute(sql, args).fetchall()]

    def one(self, sql, args=()):
        rows = self.q(sql, args)
        return rows[0] if rows else None

    def x(self, sql, args=()):
        with self.conn() as c:
            return c.execute(sql, args).rowcount

    def update_item(self, item_id, **fields):
        cols = ", ".join(f"{k}=?" for k in fields)
        self.x(f"UPDATE items SET {cols} WHERE id=?", (*fields.values(), item_id))

    def meta_get(self, key, default=""):
        row = self.one("SELECT value FROM meta WHERE key=?", (key,))
        return row["value"] if row else default

    def meta_set(self, key, value):
        self.x("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
               (key, str(value)))
