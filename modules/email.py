import hashlib
import os
import re
import shutil
import subprocess

from ..core.util import now_iso
from . import email_accounts, probe


def _dig(name, rtype):
    exe = shutil.which("dig")
    if not exe:
        return []
    try:
        out = subprocess.run([exe, "+short", rtype, name], capture_output=True,
                             text=True, timeout=8).stdout
    except (subprocess.SubprocessError, OSError):
        return []
    return [ln.strip().strip('"') for ln in out.splitlines() if ln.strip()]


def _guess_mail_provider(mx):
    blob = " ".join(mx).lower()
    table = {
        "google": "Google Workspace", "outlook": "Microsoft 365",
        "protection.outlook": "Microsoft 365", "zoho": "Zoho Mail",
        "yandex": "Yandex Mail", "protonmail": "Proton Mail", "proton": "Proton Mail",
        "mail.ru": "Mail.ru", "icloud": "Apple iCloud", "secureserver": "GoDaddy",
        "hostinger": "Hostinger", "titan": "Titan Mail", "mimecast": "Mimecast",
        "barracuda": "Barracuda", "proofpoint": "Proofpoint", "qq.com": "Tencent QQ",
        "163.com": "NetEase", "aliyun": "Alibaba Mail", "cpanel": "cPanel",
        "locaweb": "Locaweb", "registrar-servers": "Namecheap",
    }
    for k, v in table.items():
        if k in blob:
            return v
    return ""


def dns_checks(domain):
    mx = _dig(domain, "MX")
    txt = _dig(domain, "TXT")
    return {
        "mx": mx,
        "spf": [t for t in txt if t.lower().startswith("v=spf1")],
        "dmarc": [t for t in _dig(f"_dmarc.{domain}", "TXT") if "dmarc" in t.lower()],
        "dkim_hint": f"check <selector>._domainkey.{domain}",
        "mail_provider": _guess_mail_provider(mx),
    }


def gravatar(engine, email):
    h = hashlib.md5(email.strip().lower().encode()).hexdigest()
    r = engine.get(f"https://www.gravatar.com/avatar/{h}?d=404&s=200")
    if r is None:
        return {"exists": None, "note": "request failed"}
    out = {"exists": r.status_code == 200, "hash": h,
           "url": f"https://www.gravatar.com/avatar/{h}?s=400",
           "profile": f"https://gravatar.com/{h}"}
    if out["exists"]:
        prof = engine.get(f"https://en.gravatar.com/{h}.json")
        if prof is not None and prof.status_code == 200:
            try:
                entry = (prof.json().get("entry") or [{}])[0]
                if entry.get("displayName"):
                    out["display_name"] = entry["displayName"]
                if entry.get("currentLocation"):
                    out["location"] = entry["currentLocation"]
                if entry.get("aboutMe"):
                    out["bio"] = entry["aboutMe"]
                accs = [a.get("url") for a in (entry.get("accounts") or []) if a.get("url")]
                if accs:
                    out["accounts"] = accs
            except (ValueError, IndexError, TypeError):
                pass
    return out


def emailrep(engine, email):
    r = engine.get(f"https://emailrep.io/{email}", headers={"Accept": "application/json"})
    if r is None:
        return {"error": "request failed"}
    if r.status_code == 401:
        return {"error": "emailrep requires API key (EMAILREP_KEY)"}
    if r.status_code == 429:
        return {"error": "rate limited"}
    try:
        return r.json()
    except ValueError:
        return {"error": f"http {r.status_code}"}


def hibp(engine, email):
    key = os.environ.get("HIBP_API_KEY")
    if not key:
        return {"skipped": "set HIBP_API_KEY"}
    r = engine.get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
                   params={"truncateResponse": "false"},
                   headers={"hibp-api-key": key, "User-Agent": "noxint"})
    if r is None:
        return {"error": "request failed"}
    if r.status_code == 404:
        return {"breaches": []}
    if r.status_code == 200:
        try:
            data = r.json()
            return {"count": len(data), "breaches": [b.get("Name") for b in data]}
        except ValueError:
            return {"error": "invalid json"}
    return {"error": f"http {r.status_code}"}


def github_commits(engine, email):
    r = engine.get("https://api.github.com/search/commits",
                   params={"q": f"author-email:{email}"},
                   headers={"Accept": "application/vnd.github.cloak-preview+json"})
    if r is None:
        return {"error": "request failed"}
    if r.status_code == 403:
        return {"error": "rate limited / auth required"}
    try:
        data = r.json()
    except ValueError:
        return {"error": f"http {r.status_code}"}
    items = data.get("items", [])
    authors = {}
    for it in items[:20]:
        a = it.get("commit", {}).get("author") or {}
        name = a.get("name")
        if name:
            authors[name] = authors.get(name, 0) + 1
    return {
        "total": data.get("total_count", 0),
        "authors": authors,
        "repos": sorted({it.get("repository", {}).get("full_name", "") for it in items})[:20],
    }


def links(email):
    e = email
    dom = email.split("@")[-1]
    h = hashlib.md5(e.strip().lower().encode()).hexdigest()
    return [
        {"name": "HIBP (manual)", "url": f"https://haveibeenpwned.com/unifiedsearch/{e}"},
        {"name": "Google dork", "url": f'https://www.google.com/search?q=%22{e}%22'},
        {"name": "Bing dork", "url": f'https://www.bing.com/search?q=%22{e}%22'},
        {"name": "GitHub code", "url": f'https://github.com/search?q=%22{e}%22&type=code'},
        {"name": "GitHub commits", "url": f'https://github.com/search?q=author-email%3A{e}&type=commits'},
        {"name": "Gravatar", "url": f"https://gravatar.com/{h}"},
        {"name": "Hunter.io", "url": f"https://hunter.io/email-verifier/{e}"},
        {"name": "EmailRep", "url": f"https://emailrep.io/{e}"},
        {"name": "Have I Been Sold", "url": f"https://haveibeensold.app/?email={e}"},
        {"name": "DeHashed", "url": f"https://dehashed.com/search?query={e}"},
        {"name": "LeakCheck", "url": f"https://leakcheck.io/search?query={e}"},
        {"name": "IntelX", "url": f"https://intelx.io/?s={e}"},
        {"name": "MXToolbox", "url": f"https://mxtoolbox.com/SuperTool.aspx?action=mx%3a{dom}"},
    ]


def run(engine, email, use_providers=True, include_links=True, deep=True,
        probe_all=False, reverify=False):
    email = email.strip()
    domain = email.split("@")[-1] if "@" in email else ""
    result = {
        "kind": "email",
        "target": email,
        "timestamp": now_iso(),
        "info": {
            "email": email,
            "domain": domain,
            "valid_syntax": bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)),
        },
        "sections": {},
        "links": links(email) if include_links else [],
    }
    if domain:
        result["sections"]["dns"] = dns_checks(domain)
    if use_providers:
        result["sections"]["gravatar"] = gravatar(engine, email)
        result["sections"]["emailrep"] = emailrep(engine, email)
        result["sections"]["hibp"] = hibp(engine, email)
        result["sections"]["github_commits"] = github_commits(engine, email)
        custom = email_accounts.run(engine, email)
        if deep:
            rows, summary = probe.run(email, only_verified=not probe_all, reverify=reverify)
            result["info"]["probe"] = summary
            custom_names = {c["site"].lower() for c in custom}
            rows = [r for r in rows if r["site"].lower() not in custom_names]
            rows_all = custom + rows
            rows_all.sort(key=lambda r: (r.get("exists") is not True,
                                         r.get("exists") is not False, r["site"]))
            result["sections"]["accounts"] = rows_all
        else:
            result["sections"]["accounts"] = custom
    return result
