"""Structured domain recon: DNS records, passive subdomains, RDAP, TLS/SSL cert, takeover hints."""
import shutil
import socket
import ssl
import subprocess
from urllib.parse import urlparse

from ..core.util import now_iso

TAKEOVER_CNAME_PATTERNS = (
    ("github.io", "GitHub Pages"),
    ("herokuapp.com", "Heroku"),
    ("s3.amazonaws.com", "AWS S3"),
    ("netlify.app", "Netlify"),
    ("vercel.app", "Vercel"),
    ("azurewebsites.net", "Azure App Service"),
    ("pantheonsite.io", "Pantheon"),
    ("myshopify.com", "Shopify"),
    ("ghost.io", "Ghost"),
    ("readme.io", "ReadMe"),
)


def _dig(name, rtype):
    if not shutil.which("dig"):
        return []
    try:
        out = subprocess.check_output(
            ["dig", "+short", "+time=3", "+tries=1", rtype, name],
            stderr=subprocess.DEVNULL, text=True, timeout=6
        )
        return [line.strip() for line in out.splitlines() if line.strip()]
    except Exception:
        return []


def dns_audit(domain):
    records = {}
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CAA", "CNAME"):
        vals = _dig(domain, rtype)
        if vals:
            records[rtype.lower()] = vals
    if "a" not in records or "aaaa" not in records:
        a, aaaa = [], []
        try:
            for fam, _, _, _, sockaddr in socket.getaddrinfo(domain, None):
                if fam == socket.AF_INET and sockaddr[0] not in a:
                    a.append(sockaddr[0])
                elif fam == socket.AF_INET6 and sockaddr[0] not in aaaa:
                    aaaa.append(sockaddr[0])
        except (socket.gaierror, OSError):
            pass
        if a and "a" not in records:
            records["a"] = a
        if aaaa and "aaaa" not in records:
            records["aaaa"] = aaaa
    dmarc = _dig(f"_dmarc.{domain}", "TXT")
    if dmarc:
        records["dmarc"] = dmarc
    txt_all = " ".join(records.get("txt", []))
    records["has_spf"] = "v=spf1" in txt_all.lower()
    records["has_dmarc"] = bool(dmarc)
    return records


def ssl_inspect(domain, port=443, timeout=6.0):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
    except Exception as exc:
        return {"error": str(exc)[:120]}
    if not cert:
        return {"error": "empty certificate"}
    subject = {k: v for part in cert.get("subject", ()) for k, v in part}
    issuer = {k: v for part in cert.get("issuer", ()) for k, v in part}
    sans = [val for typ, val in cert.get("subjectAltName", ()) if typ == "DNS"]
    return {
        "common_name": subject.get("commonName", ""),
        "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
        "not_before": cert.get("notBefore", ""),
        "not_after": cert.get("notAfter", ""),
        "sans": sans[:50],
    }


def rdap_lookup(engine, domain):
    r = engine.get(f"https://rdap.org/domain/{domain}",
                   headers={"Accept": "application/rdap+json,application/json"})
    if r is None:
        return {"error": "request failed"}
    if r.status_code == 404:
        return {"note": "not found in rdap.org"}
    try:
        d = r.json()
    except ValueError:
        return {"error": f"http {r.status_code}"}
    events = {e.get("eventAction"): e.get("eventDate") for e in (d.get("events") or []) if e.get("eventAction")}
    ns = [n.get("ldhName") for n in (d.get("nameservers") or []) if n.get("ldhName")]
    registrar = ""
    for ent in d.get("entities") or []:
        if "registrar" in (ent.get("roles") or []):
            vc = ent.get("vcardArray") or []
            if len(vc) > 1:
                for item in vc[1]:
                    if isinstance(item, list) and item[0] == "fn":
                        registrar = item[-1]
                        break
    return {
        "name": d.get("ldhName") or domain,
        "registrar": registrar,
        "status": d.get("status") or [],
        "registered": events.get("registration", ""),
        "expires": events.get("expiration", ""),
        "updated": events.get("last changed", ""),
        "nameservers": ns,
    }


def passive_subdomains(engine, domain, limit=200):
    subs = set()
    sources = {}
    low_dom = domain.lower().lstrip(".")

    def _add(host):
        host = (host or "").strip().lower().rstrip(".")
        if host.startswith("*."):
            host = host[2:]
        if host and (host == low_dom or host.endswith("." + low_dom)) and " " not in host:
            subs.add(host)

    # 1. crt.sh
    r = engine.get(f"https://crt.sh/?q=%25.{low_dom}&output=json")
    if r is not None and r.status_code == 200:
        try:
            rows = r.json()
            c = 0
            for row in rows:
                for line in (row.get("name_value") or "").splitlines():
                    _add(line)
                    c += 1
            sources["crt.sh"] = f"ok ({c})"
        except ValueError:
            sources["crt.sh"] = "invalid json"
    else:
        sources["crt.sh"] = f"http {r.status_code}" if r else "failed"

    # 2. HackerTarget
    r2 = engine.get("https://api.hackertarget.com/hostsearch/", params={"q": low_dom})
    if r2 is not None and r2.status_code == 200:
        txt = (r2.text or "").strip()
        if txt and not txt.lower().startswith("error"):
            c = 0
            for line in txt.splitlines():
                host = line.split(",")[0].strip()
                if host:
                    _add(host)
                    c += 1
            sources["hackertarget"] = f"ok ({c})"
        else:
            sources["hackertarget"] = txt[:60] or "empty"
    else:
        sources["hackertarget"] = f"http {r2.status_code}" if r2 else "failed"

    # 3. Wayback CDX
    r3 = engine.get(
        "https://web.archive.org/cdx/search/cdx",
        params={"url": f"*.{low_dom}/*", "output": "json", "fl": "original",
                "collapse": "urlkey", "limit": "200"},
    )
    if r3 is not None and r3.status_code == 200:
        try:
            rows = r3.json()
            c = 0
            for row in rows[1:]:
                if row:
                    host = urlparse(row[0]).hostname
                    if host:
                        _add(host)
                        c += 1
            sources["wayback"] = f"ok ({c})"
        except ValueError:
            sources["wayback"] = "invalid json"
    else:
        sources["wayback"] = f"http {r3.status_code}" if r3 else "failed"

    return sorted(subs)[:limit], sources


def takeover_hints(subdomains, max_check=25):
    """Check CNAMEs of discovered subdomains for known dangling SaaS patterns."""
    if not shutil.which("dig"):
        return []
    hints = []
    for sub in subdomains[:max_check]:
        cnames = _dig(sub, "CNAME")
        for cn in cnames:
            low_cn = cn.lower().rstrip(".")
            for pat, svc in TAKEOVER_CNAME_PATTERNS:
                if low_cn.endswith(pat):
                    a = _dig(sub, "A")
                    if not a:
                        hints.append({"subdomain": sub, "cname": low_cn, "service": svc})
    return hints


def run(engine, domain, subdomains=True, rdap=True, ssl_check=True, include_links=True):
    domain = domain.strip().lower().lstrip("https://").lstrip("http://").split("/")[0]
    dns = dns_audit(domain)
    info = {
        "domain": domain,
        "a": dns.get("a", []),
        "aaaa": dns.get("aaaa", []),
        "mx": dns.get("mx", []),
        "ns": dns.get("ns", []),
        "has_spf": dns.get("has_spf", False),
        "has_dmarc": dns.get("has_dmarc", False),
    }
    sections = {"dns": dns}

    if ssl_check:
        sections["ssl"] = ssl_inspect(domain)
    if rdap:
        sections["rdap"] = rdap_lookup(engine, domain)
    if subdomains:
        subs, sub_sources = passive_subdomains(engine, domain)
        sections["subdomains"] = subs
        sections["subdomain_sources"] = sub_sources
        info["subdomain_count"] = len(subs)
        hints = takeover_hints(subs)
        if hints:
            sections["takeover_hints"] = hints

    links = []
    if include_links:
        links = [
            {"name": "crt.sh", "url": f"https://crt.sh/?q=%25.{domain}"},
            {"name": "SecurityTrails", "url": f"https://securitytrails.com/domain/{domain}/dns"},
            {"name": "DNSDumpster", "url": "https://dnsdumpster.com/"},
            {"name": "urlscan.io", "url": f"https://urlscan.io/domain/{domain}"},
            {"name": "VirusTotal", "url": f"https://www.virustotal.com/gui/domain/{domain}"},
            {"name": "Wayback", "url": f"https://web.archive.org/web/*/{domain}/*"},
            {"name": "MXToolbox", "url": f"https://mxtoolbox.com/SuperTool.aspx?action=mx%3a{domain}"},
        ]
    return {
        "kind": "domain",
        "target": domain,
        "timestamp": now_iso(),
        "info": info,
        "sections": sections,
        "links": links,
    }
