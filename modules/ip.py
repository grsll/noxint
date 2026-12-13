import ipaddress
import os
import socket

from ..core.util import now_iso


def _rdns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


def _resolve(host):
    out = {"a": [], "aaaa": []}
    try:
        for fam, _, _, _, sockaddr in socket.getaddrinfo(host, None):
            addr = sockaddr[0]
            if fam == socket.AF_INET and addr not in out["a"]:
                out["a"].append(addr)
            elif fam == socket.AF_INET6 and addr not in out["aaaa"]:
                out["aaaa"].append(addr)
    except (socket.gaierror, OSError):
        pass
    return out


def ipapi(engine, ip):
    r = engine.get(f"http://ip-api.com/json/{ip}",
                   params={"fields": "status,message,country,countryCode,region,regionName,"
                                     "city,zip,lat,lon,timezone,isp,org,as,asname,reverse,"
                                     "mobile,proxy,hosting,query"})
    if r is None:
        return {"error": "request failed"}
    try:
        data = r.json()
    except ValueError:
        return {"error": f"http {r.status_code}"}
    if data.get("status") == "fail":
        return {"error": data.get("message", "lookup failed")}
    return data


def shodan_internetdb(engine, ip):
    r = engine.get(f"https://internetdb.shodan.io/{ip}")
    if r is None:
        return {"error": "request failed"}
    if r.status_code == 404:
        return {"ports": [], "note": "no data"}
    try:
        return r.json()
    except ValueError:
        return {"error": f"http {r.status_code}"}


def ipinfo(engine, ip):
    token = os.environ.get("IPINFO_TOKEN")
    params = {"token": token} if token else {}
    r = engine.get(f"https://ipinfo.io/{ip}/json", params=params)
    if r is None:
        return {"error": "request failed"}
    try:
        return r.json()
    except ValueError:
        return {"error": f"http {r.status_code}"}


def abuseipdb(engine, ip):
    key = os.environ.get("ABUSEIPDB_KEY")
    if not key:
        return {"skipped": "set ABUSEIPDB_KEY"}
    r = engine.get("https://api.abuseipdb.com/api/v2/check",
                   params={"ipAddress": ip, "maxAgeInDays": 90},
                   headers={"Key": key, "Accept": "application/json"})
    if r is None:
        return {"error": "request failed"}
    try:
        return r.json().get("data", r.json())
    except ValueError:
        return {"error": f"http {r.status_code}"}


def reverse_ip(engine, ip, limit=50):
    r = engine.get("https://api.hackertarget.com/reverseiplookup/", params={"q": ip})
    if r is None:
        return {"error": "request failed"}
    text = (r.text or "").strip()
    if not text or text.lower().startswith("error") or "no dns" in text.lower():
        return {"domains": [], "note": text[:120] or "no data"}
    domains = [d.strip() for d in text.splitlines() if d.strip()][:limit]
    return {"count": len(domains), "domains": domains}


def shodan_host(engine, ip):
    key = os.environ.get("SHODAN_KEY")
    if not key:
        return {"skipped": "set SHODAN_KEY"}
    r = engine.get(f"https://api.shodan.io/shodan/host/{ip}", params={"key": key})
    if r is None:
        return {"error": "request failed"}
    try:
        data = r.json()
    except ValueError:
        return {"error": f"http {r.status_code}"}
    if r.status_code != 200:
        return {"error": data.get("error", f"http {r.status_code}")}
    return {
        "org": data.get("org"), "os": data.get("os"), "ports": data.get("ports"),
        "hostnames": data.get("hostnames"), "vulns": list((data.get("vulns") or {}).keys())[:20],
        "country": data.get("country_name"), "city": data.get("city"),
        "last_update": data.get("last_update"),
    }


def run(engine, target, use_providers=True, include_links=True):
    target = target.strip()
    info = {"target": target}
    ip = None
    try:
        ipaddress.ip_address(target)
        ip = target
        info["input_type"] = "ip"
    except ValueError:
        info["input_type"] = "domain"
        info["dns"] = _resolve(target)
        candidates = info["dns"].get("a") or info["dns"].get("aaaa") or []
        ip = candidates[0] if candidates else None
        info["resolved_ip"] = ip

    if ip:
        info["ip"] = ip
        info["reverse_dns"] = _rdns(ip)
        addr = ipaddress.ip_address(ip)
        info["version"] = addr.version
        info["private"] = addr.is_private
        info["reserved"] = addr.is_reserved
        info["loopback"] = addr.is_loopback
        info["global"] = addr.is_global
        try:
            info["network"] = str(ipaddress.ip_network(f"{ip}/24", strict=False))
        except ValueError:
            pass

    result = {"kind": "ip", "target": target, "timestamp": now_iso(),
              "info": info, "sections": {}, "links": []}

    if use_providers and ip and ipaddress.ip_address(ip).is_global:
        result["sections"]["ip-api"] = ipapi(engine, ip)
        result["sections"]["ipinfo"] = ipinfo(engine, ip)
        result["sections"]["shodan-internetdb"] = shodan_internetdb(engine, ip)
        result["sections"]["abuseipdb"] = abuseipdb(engine, ip)
        result["sections"]["shodan-host"] = shodan_host(engine, ip)
        result["sections"]["reverse-ip"] = reverse_ip(engine, ip)

    if include_links:
        q = ip or target
        result["links"] = [
            {"name": "Shodan", "url": f"https://www.shodan.io/host/{q}"},
            {"name": "Censys", "url": f"https://search.censys.io/hosts/{q}"},
            {"name": "VirusTotal", "url": f"https://www.virustotal.com/gui/ip-address/{q}"},
            {"name": "AbuseIPDB", "url": f"https://www.abuseipdb.com/check/{q}"},
            {"name": "IPinfo", "url": f"https://ipinfo.io/{q}"},
            {"name": "GreyNoise", "url": f"https://viz.greynoise.io/ip/{q}"},
            {"name": "IPQS", "url": f"https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/{q}"},
            {"name": "urlscan.io", "url": f"https://urlscan.io/ip/{q}"},
            {"name": "CriminalIP", "url": f"https://www.criminalip.io/asset/report/{q}"},
            {"name": "Google dork", "url": f"https://www.google.com/search?q=%22{q}%22"},
        ]
        if info.get("input_type") == "domain":
            result["links"] += [
                {"name": "crt.sh", "url": f"https://crt.sh/?q={target}"},
                {"name": "SecurityTrails", "url": f"https://securitytrails.com/domain/{target}/dns"},
                {"name": "DNSDumpster", "url": "https://dnsdumpster.com/"},
                {"name": "Wayback", "url": f"https://web.archive.org/web/*/{target}/*"},
            ]
    return result
