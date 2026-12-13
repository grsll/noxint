import json
import os
import re
import time
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKDIR = os.path.join(ROOT, ".workdir")
REPORTS = os.path.join(WORKDIR, "reports")
CACHE = os.path.join(WORKDIR, "cache")


def ensure_dirs():
    for d in (WORKDIR, REPORTS, CACHE):
        os.makedirs(d, exist_ok=True)


def ts():
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


def slug(text, limit=60):
    s = re.sub(r"[^A-Za-z0-9._@+-]+", "_", str(text)).strip("_")
    return (s or "target")[:limit]


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default if default is not None else {}


def save_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    return path


def load_sites():
    return load_json(os.path.join(ROOT, "data", "sites.json"), {"auto": [], "manual": []})


class Stopwatch:
    def __enter__(self):
        self.t0 = time.time()
        return self

    def __exit__(self, *exc):
        self.elapsed = time.time() - self.t0

    @property
    def seconds(self):
        return round(getattr(self, "elapsed", time.time() - self.t0), 2)
