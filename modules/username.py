import json
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import quote

from ..core import cache
from ..core.search import site_profile
from ..core.util import Stopwatch, load_sites, now_iso
from .enrich import enrich_results

BLOCKED_STATUS = {401, 403, 407, 429, 503}
BLOCKED_MARKERS = (
    "client challenge", "just a moment", "attention required",
    "cf-challenge", "enable javascript and cookies", "captcha",
    "are you a robot", "request blocked", "checking your browser",
)
VARIANT_CATS = {"dev", "social", "gaming", "messaging"}
SUFFIXES = ("", ".", "_", "-", "1", "_id", ".id", "id", "official")


def _match_path(obj, path):
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        else:
            return None
    return cur


def _classify(site, username, r):
    status = r.status_code
    body = r.text or ""
    low = body.lower()
    final_url = (getattr(r, "url", "") or "").lower()

    absent_codes = set(site.get("absent_status", [404, 410]))
    if site.get("m_code") is not None and site.get("m_code") != site.get("e_code") and not site.get("m_string"):
        absent_codes.add(int(site["m_code"]))
    if status in absent_codes:
        return "not_found", f"http {status}"

    if site.get("allow_redirects") is False and status in (301, 302, 303, 307, 308):
        return ("found", f"redirect {status}") if site.get("redirect_is_found") else ("not_found", f"redirect {status}")

    if final_url and username.lower() not in final_url:
        from urllib.parse import urlparse
        fpath = urlparse(final_url).path.rstrip("/") or "/"
        if fpath in ("/", "/login", "/signin", "/signup", "/register", "/404", "/not-found", "/error"):
            return "not_found", f"redirected to {fpath}"

    absent_markers = list(site.get("absent_markers", []))
    if site.get("m_string"):
        absent_markers.append(site["m_string"])
    for marker in absent_markers:
        if marker.lower() in low:
            return "not_found", f"marker: {marker[:40]}"

    present_markers = list(site.get("present_markers", []))
    if site.get("e_string"):
        present_markers.append(site["e_string"])
    for marker in present_markers:
        if marker.lower() in low:
            return "found", f"marker: {marker[:40]}"

    required = site.get("required")
    if required:
        if all(m.lower() in low for m in required):
            return "found", "required markers present"
        return "not_found", "required markers missing"

    if status in BLOCKED_STATUS or len(low) < 60000:
        for marker in BLOCKED_MARKERS + tuple(m.lower() for m in site.get("blocked_markers", [])):
            if marker in low:
                return "unknown", f"blocked ({marker[:28]})"

    stype = site.get("type", "status")

    if stype in ("json", "json-post"):
        try:
            data = r.json()
        except ValueError:
            return "unknown", "invalid json"
        val = _match_path(data, site.get("path", ""))
        return ("found", "json path hit") if val else ("not_found", "json path empty")

    if status in BLOCKED_STATUS or status >= 500:
        return "unknown", f"blocked ({status})"
    if status in (202, 203):
        return "unknown", f"soft-block ({status})"
    if status >= 400:
        return "not_found", f"http {status}"

    if site.get("e_code") is not None and status != int(site["e_code"]):
        return "unknown", f"http {status} != e_code {site['e_code']}"

    if stype == "marker":
        return "found", f"http {status}"
    if stype == "status" and site.get("verify") != "body":
        return "found", f"http {status}"
    if username.lower() in low:
        return "found", "username in body"
    return "unknown", f"http {status}, no username in body"


def check_site(engine, site, username):
    url = site["url"].replace("{u}", quote(username, safe=""))
    stype = site.get("type", "status")
    rec = {"name": site["name"], "url": url, "cat": site.get("cat", ""),
           "status": "unknown", "note": "", "http": None}

    allow_redir = site.get("allow_redirects", True)
    if stype == "json-post":
        payload = json.loads(json.dumps(site.get("json", {})).replace("{u}", username))
        r = engine.post(url, json=payload, headers={"Accept": "application/json"}, allow_redirects=allow_redir)
    else:
        r = engine.get(url, allow_redirects=allow_redir)

    if r is None:
        rec["note"] = "request failed"
        return rec

    rec["http"] = r.status_code
    state, detail = _classify(site, username, r)
    if state == "unknown" and ("403" in str(detail) or "429" in str(detail)) and not site.get("no_retry"):
        import time
        time.sleep(1.2)
        r2 = engine.get(url, allow_redirects=allow_redir)
        if r2 is not None:
            state2, detail2 = _classify(site, username, r2)
            if state2 != "unknown":
                state, detail, rec["http"] = state2, detail2, r2.status_code
            else:
                detail = detail2
    rec["status"] = state
    if state != "found":
        rec["note"] = detail
    return rec


def generate_variants(username):
    base = username.strip()
    out = []
    for suf in SUFFIXES:
        cand = base + suf
        if cand != base and cand not in out:
            out.append(cand)
    if re.fullmatch(r"[A-Za-z]+[._-][A-Za-z]+", base):
        out.append(re.sub(r"[._-]", "", base))
    return out


def run(engine, username, categories=None, include_manual=True, workers=10,
        on_progress=None, variants=False, search_fallback=False, cache_results=True,
        variant_limit=None, enrich=False):
    db = load_sites()
    sites = db.get("auto", [])
    cats = {c.strip().lower() for c in categories} if categories else None
    if cats:
        sites = [s for s in sites if s.get("cat", "").lower() in cats]
    manual = []
    if include_manual:
        manual = [{"name": m["name"],
                   "url": m["url"].replace("{u}", quote(username, safe="")),
                   "cat": m.get("cat", "")} for m in db.get("manual", [])]
        if cats:
            manual = [m for m in manual if m["cat"].lower() in cats]

    results = []
    checked = 0
    with Stopwatch() as sw:
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            futs = {pool.submit(check_site, engine, s, username): s for s in sites}
            for fut in as_completed(futs):
                rec = fut.result()
                rec["variant"] = ""
                results.append(rec)
                if on_progress:
                    on_progress(rec)
        checked = len(sites)

        if variants:
            extra = generate_variants(username)
            if variant_limit:
                extra = extra[:variant_limit]
            v_sites = [s for s in sites if s.get("cat", "").lower() in VARIANT_CATS]
            for cand in extra:
                with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
                    futs = {pool.submit(check_site, engine, s, cand): s for s in v_sites}
                    for fut in as_completed(futs):
                        rec = fut.result()
                        if rec["status"] != "found":
                            continue
                        rec["variant"] = cand
                        results.append(rec)
                        if on_progress:
                            on_progress(rec)
                checked += len(v_sites)

        if search_fallback:
            unknown = [r for r in results if r["status"] == "unknown" and not r.get("variant")]
            for rec in unknown[:8]:
                found, evidence = site_profile(engine, rec["url"], username)
                if found:
                    rec["status"] = "found"
                    rec["note"] = f"search fallback: {evidence}"
                    if on_progress:
                        on_progress(rec)

    pivots = None
    if enrich:
        pivots = enrich_results(engine, results, username, workers=workers)

    results.sort(key=lambda r: (r["status"] != "found", r["status"] != "unknown",
                                r["name"].lower(), r.get("variant", "")))
    result = {
        "kind": "username",
        "target": username,
        "timestamp": now_iso(),
        "checked": checked,
        "elapsed": sw.seconds,
        "results": results,
        "manual": manual,
    }
    if pivots:
        result["pivots"] = pivots
    if cache_results:
        changes = cache.store("username", username, results)
        for rec in results:
            key = rec["name"]
            if rec.get("variant"):
                key = f"{rec['name']}#{rec['variant']}"
            change = changes.get(rec["name"], "same")
            if change in ("new", "gone"):
                rec["change"] = change
    return result
