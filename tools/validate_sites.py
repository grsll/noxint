#!/usr/bin/env python3
"""Validate the username site database.

For every auto site:
  * probe with a random username -> any `found` is a false positive
  * probe with a known username   -> any `not_found` may be a false negative (informational)

Usage:
    python tools/validate_sites.py                 # false-positive scan
    python tools/validate_sites.py --known torvalds
    python tools/validate_sites.py --fix           # move false positives to manual
    python tools/validate_sites.py --cat dev,social
"""
import argparse
import json
import os
import random
import string
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(ROOT))

from noxint.core.http import Engine  # noqa: E402
from noxint.modules.username import check_site  # noqa: E402

SITES = os.path.join(ROOT, "data", "sites.json")


def rand_name(n=18):
    return "zzq" + "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def probe(engine, sites, username, workers):
    out = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(check_site, engine, s, username): s for s in sites}
        for fut in as_completed(futs):
            out.append(fut.result())
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--known", default=None, help="known-existing username for false-negative scan")
    ap.add_argument("--cat", default=None)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--fix", action="store_true", help="move false positives to manual")
    ap.add_argument("--proxy-file", default=None)
    args = ap.parse_args()

    data = json.load(open(SITES, encoding="utf-8"))
    sites = data["auto"]
    if args.cat:
        cats = {c.strip().lower() for c in args.cat.split(",")}
        sites = [s for s in sites if s.get("cat", "").lower() in cats]

    engine = Engine(proxy_file=args.proxy_file)
    fake = rand_name()
    print(f"[*] false-positive scan: {len(sites)} sites as '{fake}'")
    results = probe(engine, sites, fake, args.workers)

    fps = [r for r in results if r["status"] == "found"]
    unknown = [r for r in results if r["status"] == "unknown"]

    print(f"\n[+] false positives: {len(fps)}")
    for r in sorted(fps, key=lambda x: x["name"]):
        print(f"    {r['name']:<22} {r['url']}  [{r['note']}]")

    print(f"\n[?] unknown/blocked: {len(unknown)}")
    for r in sorted(unknown, key=lambda x: x["name"])[:40]:
        print(f"    {r['name']:<22} {r['note']}")

    if args.known:
        print(f"\n[*] false-negative scan as '{args.known}'")
        res2 = probe(engine, sites, args.known, args.workers)
        missed = [r for r in res2 if r["status"] == "not_found"]
        print(f"[+] not found: {len(missed)} (may be legitimately absent)")
        for r in sorted(missed, key=lambda x: x["name"])[:40]:
            print(f"    {r['name']:<22} {r['note']}")

    if args.fix and fps:
        names = {r["name"] for r in fps}
        moved = []
        for s in list(data["auto"]):
            if s["name"] in names:
                data["auto"].remove(s)
                data["manual"].append({"name": s["name"], "url": s["url"], "cat": s.get("cat", "")})
                moved.append(s["name"])
        json.dump(data, open(SITES, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
        print(f"\n[+] moved to manual: {', '.join(moved)}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
