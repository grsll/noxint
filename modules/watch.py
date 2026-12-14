"""Watch / Monitor mode: periodic diff checks via SQLite cache + optional webhook alert."""
import re
import time

from ..core import cache
from ..core.util import now_iso
from . import domain as domain_mod
from . import ip as ip_mod
from . import username as username_mod


def parse_interval(val):
    s = str(val or "3600").strip().lower()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([smhd]?)", s)
    if not m:
        raise ValueError(f"invalid interval: {val}")
    num = float(m.group(1))
    unit = m.group(2) or "s"
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return max(1.0, num * mult)


def send_webhook(engine, url, message, extra=None):
    if not url:
        return False
    payload = {"content": message, "text": message, "noxint": extra or {}}
    r = engine.post(url, json=payload, headers={"Content-Type": "application/json"})
    return bool(r is not None and r.status_code < 400)


def run_once(engine, kind, target, workers=10):
    if kind == "user":
        res = username_mod.run(engine, target, include_manual=False,
                               workers=workers, cache_results=True)
        new_items = [f"{r['name']} ({r['url']})" for r in res["results"] if r.get("change") == "new"]
        gone_items = [f"{r['name']} ({r['url']})" for r in res["results"] if r.get("change") == "gone"]
        found_count = sum(1 for r in res["results"] if r["status"] == "found")
        return {
            "kind": kind, "target": target, "timestamp": now_iso(),
            "new": new_items, "gone": gone_items,
            "summary": f"{found_count} found ({len(new_items)} new, {len(gone_items)} gone)",
        }

    if kind == "domain":
        res = domain_mod.run(engine, target, subdomains=True, rdap=False,
                             ssl_check=False, include_links=False)
        subs = res.get("sections", {}).get("subdomains") or []
        records = [{"site": s, "status": "found", "url": s, "note": "sub"} for s in subs]
        changes = cache.store("domain_sub", target, records)
        new_items = [s for s, ch in changes.items() if ch == "new"]
        gone_items = [s for s, ch in changes.items() if ch == "gone"]
        return {
            "kind": kind, "target": target, "timestamp": now_iso(),
            "new": new_items, "gone": gone_items,
            "summary": f"{len(subs)} subdomains ({len(new_items)} new, {len(gone_items)} gone)",
        }

    if kind == "ip":
        res = ip_mod.run(engine, target, use_providers=True, include_links=False)
        ports = (res.get("sections", {}).get("shodan-internetdb") or {}).get("ports") or []
        records = [{"site": f"port:{p}", "status": "found", "url": target, "note": ""} for p in ports]
        changes = cache.store("ip_port", target, records)
        new_items = [s for s, ch in changes.items() if ch == "new"]
        gone_items = [s for s, ch in changes.items() if ch == "gone"]
        return {
            "kind": kind, "target": target, "timestamp": now_iso(),
            "new": new_items, "gone": gone_items,
            "summary": f"{len(ports)} open ports ({len(new_items)} new, {len(gone_items)} gone)",
        }

    raise ValueError(f"unsupported watch kind: {kind}")


def watch_loop(engine, kind, target, interval_sec=3600.0, count=0,
               webhook=None, workers=10, on_tick=None):
    tick = 0
    history = []
    while True:
        tick += 1
        snap = run_once(engine, kind, target, workers=workers)
        snap["tick"] = tick
        history.append(snap)
        if on_tick:
            on_tick(snap)
        if webhook and (snap["new"] or snap["gone"]):
            msg = (f"[noxint watch] {kind}:{target} — {snap['summary']}\n"
                   + (f"+ NEW: {', '.join(snap['new'][:10])}\n" if snap["new"] else "")
                   + (f"- GONE: {', '.join(snap['gone'][:10])}" if snap["gone"] else ""))
            send_webhook(engine, webhook, msg.strip(), extra=snap)
        if count and tick >= count:
            break
        time.sleep(interval_sec)
    return history
