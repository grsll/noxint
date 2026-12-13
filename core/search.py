"""Search-engine helpers: Bing scrape, redirect unwrap, site-profile fallback."""
import base64
import html
import re
from urllib.parse import quote_plus, urlparse

BING = "https://www.bing.com/search?q={q}&count=30"


def unwrap_bing(url):
    url = html.unescape(url)
    m = re.search(r"[?&]u=a1([A-Za-z0-9_\-=]+)", url)
    if not m:
        return url
    raw = m.group(1) + "=" * (-len(m.group(1)) % 4)
    try:
        return base64.urlsafe_b64decode(raw).decode("utf-8", "replace")
    except Exception:
        return url


def _clean(s):
    return html.unescape(re.sub(r"<[^>]+>", "", s)).strip()


def bing(engine, query, count=30):
    r = engine.get(BING.format(q=quote_plus(query)),
                   headers={"Accept-Language": "en-US,en;q=0.9"})
    if r is None:
        return {"error": "request failed"}
    if r.status_code != 200:
        return {"error": f"http {r.status_code}"}
    results = []
    for block in re.findall(r'<li class="b_algo".*?</li>', r.text, re.S)[:count]:
        m = re.search(r'<h2[^>]*>\s*<a[^>]*href="([^"]+)"[^>]*>(.*?)</a>', block, re.S)
        if not m:
            continue
        sn = (re.search(r'<p[^>]*class="[^"]*b_lineclamp[^"]*"[^>]*>(.*?)</p>', block, re.S)
              or re.search(r'<div class="b_caption"[^>]*>.*?<p[^>]*>(.*?)</p>', block, re.S))
        results.append({
            "title": _clean(m.group(2)),
            "url": unwrap_bing(m.group(1)),
            "snippet": _clean(sn.group(1)) if sn else "",
        })
    return {"engine": "bing", "query": query, "results": results}


def serpapi(engine, query, count=20):
    import os
    key = os.environ.get("SERPAPI_KEY")
    if not key:
        return {"skipped": "set SERPAPI_KEY"}
    r = engine.get("https://serpapi.com/search.json",
                   params={"q": query, "api_key": key, "num": count, "engine": "google"})
    if r is None:
        return {"error": "request failed"}
    try:
        data = r.json()
    except ValueError:
        return {"error": f"http {r.status_code}"}
    out = [{"title": it.get("title", ""), "url": it.get("link", ""),
            "snippet": it.get("snippet", "")} for it in data.get("organic_results", [])]
    return {"engine": "google", "query": query, "results": out}


def _matches(results, host, username):
    needle = username.lower()
    for res in results:
        parsed = urlparse(res.get("url", ""))
        if parsed.netloc.lower().replace("www.", "") != host:
            continue
        path = (parsed.path or "").lower()
        blob = " ".join([res.get("title", ""), res.get("snippet", "")]).lower()
        if needle in path or needle in blob:
            return res.get("url", "")
    return ""


def site_profile(engine, site_url, username):
    """Ask Bing whether a profile URL exists on the given site.

    Returns (found, evidence_url) or (None, "") when the search itself fails.
    """
    host = urlparse(site_url).netloc.lower().replace("www.", "")
    if not host:
        return None, ""
    google = serpapi(engine, f"site:{host} {username}", count=20)
    if "results" in google:
        hit = _matches(google["results"], host, username)
        if hit:
            return True, hit

    data = bing(engine, f"site:{host} {username}", count=20)
    if "error" in data:
        return None, ""
    hit = _matches(data["results"], host, username)
    return (True, hit) if hit else (False, "")
