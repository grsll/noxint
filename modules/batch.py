"""Batch scanning across a list of targets from a text file."""
from ..core.util import Stopwatch, now_iso
from . import domain as domain_mod
from . import email as email_mod
from . import ip as ip_mod
from . import nik as nik_mod
from . import phone as phone_mod
from . import username as username_mod


def load_targets(path):
    targets = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                if line not in targets:
                    targets.append(line)
    return targets


def _summarize(kind, target, res):
    if kind == "user":
        found = sum(1 for r in res.get("results", []) if r.get("status") == "found")
        return {"target": target, "found": found, "checked": res.get("checked", 0)}
    if kind == "phone":
        info = res.get("info", {})
        return {"target": target, "e164": info.get("e164", ""),
                "operator": info.get("operator") or info.get("carrier", ""),
                "city": info.get("city", "")}
    if kind == "email":
        info = res.get("info", {})
        grav = (res.get("sections", {}).get("gravatar") or {}).get("exists")
        return {"target": target, "domain": info.get("domain", ""), "gravatar": grav}
    if kind == "ip":
        info = res.get("info", {})
        return {"target": target, "ip": info.get("ip", ""), "rdns": info.get("reverse_dns", "")}
    if kind == "domain":
        info = res.get("info", {})
        return {"target": target, "a": ", ".join(info.get("a") or []),
                "subdomains": info.get("subdomain_count", 0)}
    if kind == "nik":
        info = res.get("info", {})
        return {"target": target, "valid": info.get("valid", False),
                "province": info.get("province", ""), "gender": info.get("gender", ""),
                "birth_date": info.get("birth_date", "")}
    return {"target": target}


def run(engine, kind, targets, workers=10, on_item=None):
    items = []
    summary = []
    with Stopwatch() as sw:
        for t in targets:
            if kind == "user":
                res = username_mod.run(engine, t, include_manual=False, workers=workers)
            elif kind == "phone":
                res = phone_mod.run(engine, t, include_links=False)
            elif kind == "email":
                res = email_mod.run(engine, t, deep=False, include_links=False)
            elif kind == "ip":
                res = ip_mod.run(engine, t, include_links=False)
            elif kind == "domain":
                res = domain_mod.run(engine, t, include_links=False)
            elif kind == "nik":
                res = nik_mod.run(t)
            else:
                raise ValueError(f"unsupported batch kind: {kind}")
            items.append(res)
            row = _summarize(kind, t, res)
            summary.append(row)
            if on_item:
                on_item(row)

    return {
        "kind": "batch",
        "target": f"{kind}:{len(targets)}",
        "timestamp": now_iso(),
        "elapsed": sw.seconds,
        "info": {"batch_kind": kind, "count": len(targets), "elapsed": sw.seconds},
        "sections": {"summary": summary, "items": items},
        "links": [],
    }
