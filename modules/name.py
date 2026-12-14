import base64
import hashlib
import html
import os
import re
from urllib.parse import parse_qs, quote_plus, unquote, urlparse

from ..core.search import bing as bing_search
from ..core.search import ddg_lite, search as web_search, unwrap_bing
from ..core.util import now_iso

BING = "https://www.bing.com/search?q={q}&count=30"


def _unwrap_bing(url):
    return unwrap_bing(url)


def _clean(s):
    s = re.sub(r"<[^>]+>", "", s)
    return html.unescape(s).strip()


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
        url, title = m.group(1), _clean(m.group(2))
        sn = (re.search(r'<p[^>]*class="[^"]*b_lineclamp[^"]*"[^>]*>(.*?)</p>', block, re.S)
              or re.search(r'<div class="b_caption"[^>]*>.*?<p[^>]*>(.*?)</p>', block, re.S))
        results.append({"title": title, "url": _unwrap_bing(url),
                        "snippet": _clean(sn.group(1)) if sn else ""})
    return {"engine": "bing", "query": query, "results": results}


def sinta_authors(engine, name, limit=10):
    q = quote_plus(name)
    r = engine.get(f"https://sinta.kemdiktisaintek.go.id/authors?q={q}")
    if r is None:
        return {"error": "request failed"}
    if r.status_code != 200:
        return {"error": f"http {r.status_code}"}
    out = []
    seen = set()
    for url, label in re.findall(
            r'href="(https://sinta\.kemdiktisaintek\.go\.id/authors/profile/[^"]+)"[^>]*>(.*?)</a>',
            r.text, re.S):
        title = _clean(label)
        if not title or url in seen:
            continue
        seen.add(url)
        out.append({"name": title, "url": url})
        if len(out) >= limit:
            break
    return {"engine": "sinta", "query": name, "results": out}


def serpapi(engine, query, count=20):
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


def dorks(name, extra=None):
    q = quote_plus(f'"{name}"')
    nq = quote_plus(name)
    base = [
        ("Google", f"https://www.google.com/search?q={q}"),
        ("Bing", f"https://www.bing.com/search?q={q}"),
        ("Yandex", f"https://yandex.com/search/?text={q}"),
        ("LinkedIn", f"https://www.linkedin.com/search/results/people/?keywords={nq}"),
        ("Facebook", f"https://www.facebook.com/search/people/?q={nq}"),
        ("Instagram", f"https://www.google.com/search?q=site%3Ainstagram.com+{q}"),
        ("X / Twitter", f"https://www.google.com/search?q=site%3Ax.com+{q}"),
        ("GitHub users", f"https://github.com/search?q={q}&type=users"),
        ("Pinterest", f"https://www.pinterest.com/search/people/?q={nq}"),
        ("TikTok", f"https://www.google.com/search?q=site%3Atiktok.com+{q}"),
        ("Pastebin", f"https://www.google.com/search?q=site%3Apastebin.com+{q}"),
        ("PDF docs", f"https://www.google.com/search?q={q}+filetype%3Apdf"),
        ("News", f"https://news.google.com/search?q={q}"),
        ("Kaskus", f"https://www.google.com/search?q=site%3Akaskus.co.id+{q}"),
        ("SINTA (ID)", "https://www.google.com/search?q=" + q + "+site%3Asinta.kemdikbud.go.id"),
        ("PDDikti (ID)", "https://www.google.com/search?q=" + q + "+site%3Apddikti.kemdikbud.go.id"),
        ("LPSE (ID)", "https://www.google.com/search?q=" + q + "+site%3Alpse.lkpp.go.id+OR+inurl%3Alpse"),
        ("Putusan MA (ID)", "https://www.google.com/search?q=" + q + "+site%3Aputusan3.mahkamahagung.go.id"),
        ("BPOM (ID)", "https://www.google.com/search?q=" + q + "+site%3Acekbpom.pom.go.id"),
        ("AHU / OSS (ID)", "https://www.google.com/search?q=" + q + "+site%3Aahu.go.id+OR+site%3Aoss.go.id"),
    ]
    if extra:
        base.append((extra, f"https://www.google.com/search?q={q}+{quote_plus(extra)}"))
    return [{"name": n, "url": u} for n, u in base]


def generate_email_permutations(name, domain):
    """Generate common corporate/academic email permutations for a full name + domain."""
    dom = (domain or "").strip().lower().lstrip("@")
    parts = [re.sub(r"[^a-z0-9]", "", p.lower()) for p in re.split(r"\s+", name.strip()) if p]
    parts = [p for p in parts if p]
    if not parts or not dom:
        return []
    first = parts[0]
    last = parts[-1] if len(parts) > 1 else ""
    cands = [f"{first}@{dom}"]
    if last:
        cands.extend([
            f"{first}.{last}@{dom}",
            f"{first}{last}@{dom}",
            f"{first[0]}{last}@{dom}",
            f"{first[0]}.{last}@{dom}",
            f"{first}_{last}@{dom}",
            f"{first}{last[0]}@{dom}",
            f"{last}.{first}@{dom}",
            f"{last}@{dom}",
        ])
    return list(dict.fromkeys(cands))


def check_email_permutations(engine, name, domain):
    cands = generate_email_permutations(name, domain)
    out = []
    for addr in cands:
        h = hashlib.md5(addr.lower().encode()).hexdigest()
        r = engine.get(f"https://www.gravatar.com/avatar/{h}?d=404")
        grav = bool(r is not None and r.status_code == 200)
        out.append({"email": addr, "gravatar": grav})
    return out


def variants(name):
    parts = [p for p in re.split(r"\s+", name.strip()) if p]
    out = {name}
    if len(parts) >= 2:
        out.add(" ".join(parts[::-1]))
        out.add("".join(parts))
        out.add(".".join(parts).lower())
        out.add(parts[0][0] + parts[-1])
        out.add(parts[0] + parts[-1])
        out.add("_".join(parts))
    return sorted(out)


def run(engine, name, extra_dork=None, include_links=True, use_providers=True, domain=None):
    result = {"kind": "name", "target": name, "timestamp": now_iso(),
              "info": {"name": name, "variants": variants(name)},
              "sections": {}, "links": dorks(name, extra_dork) if include_links else []}
    if domain:
        result["info"]["domain"] = domain
        result["sections"]["email_permutations"] = (
            check_email_permutations(engine, name, domain)
            if use_providers else
            [{"email": e, "gravatar": None} for e in generate_email_permutations(name, domain)]
        )
    if use_providers:
        result["sections"]["web"] = ddg_lite(engine, f'"{name}"')
        result["sections"]["bing"] = bing_search(engine, f'"{name}"')
        result["sections"]["google"] = serpapi(engine, f'"{name}"')
        result["sections"]["sinta"] = sinta_authors(engine, name)
    return result
