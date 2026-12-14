"""Profile metadata enrichment and IOC/pivot extraction for FOUND accounts."""
import html
import re
from concurrent.futures import ThreadPoolExecutor, as_completed

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"https?://[^\s\"'<>()]+")
HANDLE_RE = re.compile(r"(?:^|[\s(])@([A-Za-z0-9_.-]{3,30})")
TAG_RE = re.compile(r"<[^>]+>")


def _strip_html(text):
    if not text:
        return ""
    return re.sub(r"\s+", " ", html.unescape(TAG_RE.sub(" ", str(text)))).strip()


def extract_pivots(text_blobs, self_username=""):
    """Extract emails, external URLs, and @handles from text blobs."""
    emails, urls, handles = [], [], []
    low_self = (self_username or "").lower()
    for blob in text_blobs:
        if not blob:
            continue
        for em in EMAIL_RE.findall(blob):
            if em not in emails:
                emails.append(em)
        for u in URL_RE.findall(blob):
            u = u.rstrip(".,;:")
            if u not in urls:
                urls.append(u)
        for h in HANDLE_RE.findall(blob):
            if h.lower() != low_self and h not in handles:
                handles.append(h)
    pivots = emails + handles
    return {"emails": emails, "urls": urls, "handles": handles, "pivots": pivots}


def _meta(body, key):
    m = re.search(
        rf'<meta[^>]+(?:name|property)=["\']{re.escape(key)}["\'][^>]+content=["\']([^"\']+)["\']',
        body, re.IGNORECASE
    )
    if not m:
        m = re.search(
            rf'<meta[^>]+content=["\']([^"\']+)["\'][^>]+(?:name|property)=["\']{re.escape(key)}["\']',
            body, re.IGNORECASE
        )
    return html.unescape(m.group(1)).strip() if m else ""


def _enrich_github(engine, username):
    r = engine.get(f"https://api.github.com/users/{username}",
                   headers={"Accept": "application/vnd.github+json"})
    if r is None or r.status_code != 200:
        return None
    try:
        d = r.json()
    except ValueError:
        return None
    return {
        "display_name": d.get("name") or "",
        "bio": d.get("bio") or "",
        "location": d.get("location") or "",
        "company": d.get("company") or "",
        "blog": d.get("blog") or "",
        "email": d.get("email") or "",
        "twitter": d.get("twitter_username") or "",
        "followers": d.get("followers"),
        "repos": d.get("public_repos"),
        "avatar": d.get("avatar_url") or "",
    }


def _enrich_gitlab(engine, username):
    r = engine.get(f"https://gitlab.com/api/v4/users?username={username}")
    if r is None or r.status_code != 200:
        return None
    try:
        arr = r.json()
    except ValueError:
        return None
    if not isinstance(arr, list) or not arr:
        return None
    d = arr[0]
    return {
        "display_name": d.get("name") or "",
        "bio": d.get("bio") or "",
        "location": d.get("location") or "",
        "organization": d.get("organization") or "",
        "website": d.get("website_url") or "",
        "avatar": d.get("avatar_url") or "",
    }


def _enrich_reddit(engine, username):
    r = engine.get(f"https://www.reddit.com/user/{username}/about.json")
    if r is None or r.status_code != 200:
        return None
    try:
        d = (r.json() or {}).get("data") or {}
    except ValueError:
        return None
    sub = d.get("subreddit") or {}
    return {
        "display_name": sub.get("title") or d.get("name") or "",
        "bio": sub.get("public_description") or "",
        "karma": d.get("total_karma"),
        "avatar": (d.get("icon_img") or "").split("?")[0],
    }


def _enrich_bluesky(engine, username):
    r = engine.get(
        f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={username}.bsky.app"
    )
    if r is None or r.status_code != 200:
        return None
    try:
        d = r.json()
    except ValueError:
        return None
    return {
        "display_name": d.get("displayName") or "",
        "bio": d.get("description") or "",
        "followers": d.get("followersCount"),
        "posts": d.get("postsCount"),
        "avatar": d.get("avatar") or "",
    }


def _enrich_devto(engine, username):
    r = engine.get(f"https://dev.to/api/users/by_username?url={username}")
    if r is None or r.status_code != 200:
        return None
    try:
        d = r.json()
    except ValueError:
        return None
    return {
        "display_name": d.get("name") or "",
        "bio": d.get("summary") or "",
        "location": d.get("location") or "",
        "website": d.get("website_url") or "",
        "github": d.get("github_username") or "",
        "twitter": d.get("twitter_username") or "",
        "avatar": d.get("profile_image") or "",
    }


def _enrich_mastodon(engine, username):
    r = engine.get(f"https://mastodon.social/api/v1/accounts/lookup?acct={username}")
    if r is None or r.status_code != 200:
        return None
    try:
        d = r.json()
    except ValueError:
        return None
    fields = [f"{_strip_html(f.get('name'))}: {_strip_html(f.get('value'))}"
              for f in (d.get("fields") or [])]
    return {
        "display_name": d.get("display_name") or "",
        "bio": _strip_html(d.get("note") or ""),
        "followers": d.get("followers_count"),
        "fields": fields,
        "avatar": d.get("avatar") or "",
    }


def _enrich_html(engine, url):
    r = engine.get(url)
    if r is None or r.status_code >= 400:
        return None
    body = (r.text or "")[:120000]
    title = ""
    tm = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    if tm:
        title = _strip_html(tm.group(1))
    display = _meta(body, "og:title") or title
    bio = _meta(body, "og:description") or _meta(body, "description")
    avatar = _meta(body, "og:image")
    if not (display or bio or avatar):
        return None
    return {"display_name": display[:140], "bio": bio[:300], "avatar": avatar}


_SITE_HANDLERS = {
    "github": _enrich_github,
    "gitlab": _enrich_gitlab,
    "reddit": _enrich_reddit,
    "bluesky": _enrich_bluesky,
    "dev.to": _enrich_devto,
    "mastodon": _enrich_mastodon,
}


def enrich_profile(engine, site_name, url, username):
    """Fetch profile metadata for a single FOUND site record."""
    key = (site_name or "").strip().lower()
    handler = _SITE_HANDLERS.get(key)
    prof = handler(engine, username) if handler else _enrich_html(engine, url)
    if not prof:
        return None
    blobs = [str(v) for v in prof.values() if isinstance(v, str)]
    if isinstance(prof.get("fields"), list):
        blobs.extend(prof["fields"])
    ioc = extract_pivots(blobs, self_username=username)
    for extra_k in ("email", "twitter", "github", "blog", "website"):
        val = prof.get(extra_k)
        if val:
            if extra_k == "email" and val not in ioc["emails"]:
                ioc["emails"].append(val)
            elif extra_k in ("twitter", "github") and val not in ioc["handles"]:
                ioc["handles"].append(val)
            elif extra_k in ("blog", "website") and val not in ioc["urls"]:
                ioc["urls"].append(val)
    ioc["pivots"] = list(dict.fromkeys(ioc["emails"] + ioc["handles"]))
    prof.update(ioc)
    return {k: v for k, v in prof.items() if v not in ("", None, [])}


def enrich_results(engine, results, username, workers=8, limit=25):
    """Enrich FOUND records in-place and return aggregated pivot summary."""
    targets = [r for r in results if r.get("status") == "found"][:limit]
    agg_emails, agg_handles, agg_urls = [], [], []
    if not targets:
        return {"emails": [], "handles": [], "urls": []}

    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets)))) as pool:
        futs = {
            pool.submit(enrich_profile, engine, r["name"], r["url"],
                        r.get("variant") or username): r
            for r in targets
        }
        for fut in as_completed(futs):
            rec = futs[fut]
            try:
                prof = fut.result()
            except Exception:
                prof = None
            if prof:
                rec["profile"] = prof
                for em in prof.get("emails", []):
                    if em not in agg_emails:
                        agg_emails.append(em)
                for h in prof.get("handles", []):
                    if h not in agg_handles:
                        agg_handles.append(h)
                for u in prof.get("urls", []):
                    if u not in agg_urls:
                        agg_urls.append(u)
    return {"emails": agg_emails, "handles": agg_handles, "urls": agg_urls}
