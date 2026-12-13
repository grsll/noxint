"""SQLite result cache with run-over-run diff (NEW / GONE / SAME)."""
import os
import sqlite3
import threading
import time

from .util import CACHE

DB_PATH = os.path.join(CACHE, "noxint.db")
_lock = threading.Lock()


def _conn():
    os.makedirs(CACHE, exist_ok=True)
    con = sqlite3.connect(DB_PATH, timeout=15)
    con.execute("""CREATE TABLE IF NOT EXISTS results (
        kind TEXT NOT NULL,
        target TEXT NOT NULL,
        site TEXT NOT NULL,
        status TEXT NOT NULL,
        url TEXT,
        note TEXT,
        ts REAL NOT NULL,
        PRIMARY KEY (kind, target, site)
    )""")
    con.execute("""CREATE TABLE IF NOT EXISTS runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT, target TEXT, ts REAL, found INTEGER, checked INTEGER
    )""")
    return con


def previous(kind, target):
    """Return {site: status} from the last stored run."""
    try:
        with _lock, _conn() as con:
            rows = con.execute(
                "SELECT site, status FROM results WHERE kind=? AND target=?",
                (kind, target)).fetchall()
        return {r[0]: r[1] for r in rows}
    except sqlite3.Error:
        return {}


def store(kind, target, records):
    """Persist current statuses; returns dict site -> 'new' | 'gone' | 'same'."""
    prev = previous(kind, target)
    now = {r.get("name") or r.get("site"): r.get("status") for r in records}
    changes = {}
    for site, status in now.items():
        old = prev.get(site)
        if old is None:
            changes[site] = "new" if status == "found" else "same"
        elif old != status:
            changes[site] = "new" if status == "found" else ("gone" if status != "found" else "same")
        else:
            changes[site] = "same"
    for site, old in prev.items():
        if site not in now and old == "found":
            changes[site] = "gone"
    try:
        with _lock, _conn() as con:
            ts = time.time()
            con.executemany(
                "INSERT OR REPLACE INTO results (kind,target,site,status,url,note,ts) "
                "VALUES (?,?,?,?,?,?,?)",
                [(kind, target, site, status,
                  next((r.get("url", "") for r in records
                        if (r.get("name") or r.get("site")) == site), ""),
                  next((r.get("note", "") for r in records
                        if (r.get("name") or r.get("site")) == site), ""),
                  ts) for site, status in now.items()])
            con.execute("INSERT INTO runs (kind,target,ts,found,checked) VALUES (?,?,?,?,?)",
                        (kind, target, ts, sum(1 for s in now.values() if s == "found"), len(now)))
    except sqlite3.Error:
        pass
    return changes


def history(kind, target, limit=10):
    try:
        with _lock, _conn() as con:
            return con.execute(
                "SELECT ts, found, checked FROM runs WHERE kind=? AND target=? "
                "ORDER BY ts DESC LIMIT ?", (kind, target, limit)).fetchall()
    except sqlite3.Error:
        return []
