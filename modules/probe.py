"""Deep email account probe (holehe registry) + auto-verification.

122 endpoints are imported from the `holehe` package. Every endpoint is verified
against a fresh random email: a working endpoint must report exists=False for an
address that certainly does not exist. Endpoints that error, rate-limit or claim
the random address exists are marked `unverified` and skipped until re-verified.
"""
import asyncio
import importlib
import inspect
import json
import os
import pkgutil
import random
import string
import time

from ..core.util import CACHE

VERIFY_FILE = os.path.join(CACHE, "probe_verify.json")
TTL = 7 * 86400
RETRY_TTL = 6 * 3600  # unverified endpoints re-check sooner
MAX_WORKERS = 12
TIMEOUT = 20

_registry_cache = None


def registry():
    global _registry_cache
    if _registry_cache:
        return _registry_cache
    import holehe.modules as mm
    entries, seen = [], set()
    for cat in pkgutil.iter_modules(mm.__path__):
        cat_mod = importlib.import_module(f"holehe.modules.{cat.name}")
        for fm in pkgutil.iter_modules(cat_mod.__path__):
            if fm.name.startswith("_"):
                continue
            mod = importlib.import_module(f"holehe.modules.{cat.name}.{fm.name}")
            for n, obj in inspect.getmembers(mod, inspect.isfunction):
                if not (inspect.iscoroutinefunction(obj)
                        and not n.startswith("_")
                        and obj.__module__ == mod.__name__):
                    continue
                if n in seen:
                    continue
                seen.add(n)
                entries.append({"name": n, "cat": cat.name, "fn": obj})
    _registry_cache = sorted(entries, key=lambda e: e["name"])
    return _registry_cache


def random_email():
    tag = "nx" + "".join(random.choices(string.ascii_lowercase + string.digits, k=18))
    return f"{tag}@gmail.com"


async def _arun(entries, email, limit=MAX_WORKERS):
    import httpx
    out = []
    sem = asyncio.Semaphore(limit)
    async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True,
                                 headers={
                                     "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                                     "Accept-Language": "en-US,en;q=0.9",
                                 }) as client:
        async def one(entry):
            async with sem:
                try:
                    await entry["fn"](email, client, out)
                except Exception:
                    pass
        await asyncio.gather(*(one(e) for e in entries))
    return out


def _load_verify():
    try:
        with open(VERIFY_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save_verify(data):
    os.makedirs(CACHE, exist_ok=True)
    with open(VERIFY_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)


def verify(force=False, ttl=TTL):
    """Probe endpoints with a fresh random email. Returns verify map."""
    data = _load_verify()
    now = time.time()
    reg = registry()
    stale = []
    for e in reg:
        prev = data.get(e["name"])
        if force or not prev:
            stale.append(e)
            continue
        age = now - prev.get("ts", 0)
        if prev.get("verified"):
            if age > ttl:
                stale.append(e)
        elif age > RETRY_TTL:
            stale.append(e)
    if stale:
        mail = random_email()
        raw = asyncio.run(_arun(stale, mail))
        found = {r.get("name"): r for r in raw if isinstance(r, dict)}
        for e in stale:
            r = found.get(e["name"])
            if r is None:
                data[e["name"]] = {"verified": False, "ts": now, "reason": "no response"}
            elif r.get("rateLimit"):
                data[e["name"]] = {"verified": False, "ts": now, "reason": "rate limited"}
            elif r.get("exists") is False:
                data[e["name"]] = {"verified": True, "ts": now, "reason": "ok"}
            else:
                data[e["name"]] = {"verified": False, "ts": now,
                                   "reason": f"exists={r.get('exists')} for random email"}
        _save_verify(data)
    return data


def run(email, only_verified=True, reverify=False):
    reg = registry()
    vmap = verify(force=reverify)
    rows = []
    entries = [e for e in reg
               if not only_verified or vmap.get(e["name"], {}).get("verified")]
    if entries:
        raw = asyncio.run(_arun(entries, email))
        found = {r.get("name"): r for r in raw if isinstance(r, dict)}
        for e in entries:
            r = found.get(e["name"])
            v = vmap.get(e["name"], {})
            exists = r.get("exists") if r else None
            rate = r.get("rateLimit", False) if r else False
            rows.append({
                "site": e["name"],
                "exists": exists,
                "verified": bool(v.get("verified")),
                "category": e["cat"],
                "evidence": ("rate limited" if rate
                             else (r.get("method") or "holehe") if r else "no response"),
            })
    broken = [n for n, v in vmap.items() if not v.get("verified")]
    summary = {
        "endpoints": len(reg),
        "verified": sum(1 for v in vmap.values() if v.get("verified")),
        "unverified": len(broken),
        "last_verify": time.strftime("%Y-%m-%dT%H:%M:%S",
                                     time.localtime(max([v.get("ts", 0) for v in vmap.values()] or [0]))),
        "checked": len(entries),
    }
    return rows, summary