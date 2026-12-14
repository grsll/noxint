"""Search-engine helpers: Bing scrape, redirect unwrap, site-profile fallback."""
import base64
import html
import re
from urllib.parse import parse_qs, quote_plus, unquote, urlparse

BING = "https://www.bing.com/search?q={q}&count=30&mkt=en-US&setlang=en"
DDG_LITE = "https://lite.duckduckgo.com/lite/?q={q}"


def unwrap_ddg(url):
    url = html.unescape(url)
    if "uddg=" in url:
        parsed = urlparse(url if url.startswith("http") else "https:" + url)
        qs = parse_qs(parsed.query)
        if "uddg" in qs and qs["uddg"]:
            return qs["uddg"][0]
    return url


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


def ddg_lite(engine, query, count=30):
    r = engine.get(DDG_LITE.format(q=quote_plus(query)))
    if r is None:
        return {"error": "request failed"}
    if r.status_code != 200:
        return {"error": f"http {r.status_code}"}
    links = re.findall(
        r'<a[^>]+href=["\']([^"\']*uddg=[^"\']+)["\'][^>]*>(.*?)</a>',
        r.text, re.S
    )
    snippets = re.findall(
        r'<td[^>]*class=["\'][^"\']*result-snippet[^"\']*["\'][^>]*>(.*?)</td>',
        r.text, re.S
    )
    results = []
    for idx, (href, title) in enumerate(links[:count]):
        url = unwrap_ddg(href)
        if not url.startswith("http"):
            continue
        sn = _clean(snippets[idx]) if idx < len(snippets) else ""
        results.append({"title": _clean(title), "url": url, "snippet": sn})
    return {"engine": "ddg_lite", "query": query, "results": results}


def search(engine, query, count=20):
    """Unified web search: SerpAPI (if keyed) -> DuckDuckGo Lite -> Bing."""
    google = serpapi(engine, query, count=count)
    if "results" in google and google["results"]:
        return google
    ddg = ddg_lite(engine, query, count=count)
    if "results" in ddg and ddg["results"]:
        return ddg
    b = bing(engine, query, count=count)
    if "results" in b and b["results"]:
        return b
    return ddg if "error" not in ddg else b


def site_profile(engine, site_url, username):
    """Ask search engines whether a profile URL exists on the given site.

    Returns (found, evidence_url) or (None, "") when the search itself fails.
    """
    host = urlparse(site_url).netloc.lower().replace("www.", "")
    if not host:
        return None, ""
    data = search(engine, f"site:{host} {username}", count=20)
    if "error" in data and not data.get("results"):
        return None, ""
    hit = _matches(data.get("results", []), host, username)
    return (True, hit) if hit else (False, "")
