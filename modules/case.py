"""Case & Auto-Pivot engine: correlate email, username, phone, domain, and IP into an entity graph."""
import ipaddress
import re

from ..core.util import Stopwatch, now_iso
from . import domain as domain_mod
from . import email as email_mod
from . import ip as ip_mod
from . import phone as phone_mod
from . import username as username_mod


def detect_seed_type(seed):
    s = seed.strip()
    if "@" in s and "." in s.split("@", 1)[-1]:
        return "email"
    try:
        ipaddress.ip_address(s)
        return "ip"
    except ValueError:
        pass
    if re.fullmatch(r"\+?[0-9][0-9\s\-()]{6,18}", s):
        return "phone"
    if "." in s and " " not in s and not s.startswith("."):
        return "domain"
    return "username"


def _mermaid_id(label, idx_map):
    if label not in idx_map:
        idx_map[label] = f"N{len(idx_map) + 1}"
    return idx_map[label]


def build_mermaid(nodes, edges):
    idx_map = {}
    lines = ["graph LR"]
    for n in nodes:
        nid = _mermaid_id(n["id"], idx_map)
        safe_lbl = str(n["id"]).replace('"', "'")
        lines.append(f'    {nid}["{safe_lbl} ({n["kind"]})"]')
    for e in edges:
        s = _mermaid_id(e["src"], idx_map)
        d = _mermaid_id(e["dst"], idx_map)
        rel = str(e["rel"]).replace('"', "'")
        lines.append(f'    {s} -->|"{rel}"| {d}')
    return "\n".join(lines)


def run(engine, seed, seed_type=None, depth=1, workers=10, deep_email=False):
    seed = seed.strip()
    kind = seed_type or detect_seed_type(seed)
    nodes = {}
    edges = []
    seen_runs = set()
    runs = {}

    def add_node(nid, nkind):
        if nid and nid not in nodes:
            nodes[nid] = {"id": nid, "kind": nkind}

    def add_edge(src, rel, dst, note=""):
        if not (src and dst):
            return
        edge = {"src": src, "rel": rel, "dst": dst, "note": note}
        if edge not in edges:
            edges.append(edge)

    queue = [(kind, seed, 0)]
    add_node(seed, kind)

    with Stopwatch() as sw:
        while queue:
            cur_kind, cur_val, cur_depth = queue.pop(0)
            key = (cur_kind, cur_val)
            if key in seen_runs:
                continue
            seen_runs.add(key)

            if cur_kind == "email":
                res = email_mod.run(engine, cur_val, deep=deep_email, include_links=False)
                runs[f"email:{cur_val}"] = {
                    "gravatar": (res.get("sections", {}).get("gravatar") or {}).get("exists"),
                    "domain": res.get("info", {}).get("domain"),
                }
                local = cur_val.split("@", 1)[0]
                dom = cur_val.split("@", 1)[1]
                add_node(local, "username")
                add_edge(cur_val, "local_part", local)
                add_node(dom, "domain")
                add_edge(cur_val, "email_domain", dom)
                gh = res.get("sections", {}).get("github_commits") or {}
                for login in gh.get("logins", []) if isinstance(gh, dict) else []:
                    add_node(login, "username")
                    add_edge(cur_val, "github_commit", login)
                    if cur_depth < depth:
                        queue.append(("username", login, cur_depth + 1))
                if cur_depth < depth:
                    queue.append(("username", local, cur_depth + 1))

            elif cur_kind == "username":
                res = username_mod.run(
                    engine, cur_val, include_manual=False, workers=workers,
                    cache_results=True, enrich=True
                )
                found = [r for r in res.get("results", []) if r.get("status") == "found"]
                runs[f"username:{cur_val}"] = {"found": len(found), "checked": res.get("checked", 0)}
                for r in found:
                    acc_id = f"{r['name']}:{cur_val}"
                    add_node(acc_id, "account")
                    add_edge(cur_val, "has_account", acc_id, r.get("url", ""))
                    prof = r.get("profile") or {}
                    for em in prof.get("emails", []):
                        add_node(em, "email")
                        add_edge(acc_id, "bio_email", em)
                        if cur_depth < depth:
                            queue.append(("email", em, cur_depth + 1))
                    for h in prof.get("handles", []):
                        add_node(h, "username")
                        add_edge(acc_id, "bio_handle", h)
                        if cur_depth < depth:
                            queue.append(("username", h, cur_depth + 1))

            elif cur_kind == "domain":
                res = domain_mod.run(engine, cur_val, subdomains=True, rdap=False,
                                     ssl_check=True, include_links=False)
                subs = res.get("sections", {}).get("subdomains") or []
                ips = res.get("info", {}).get("a") or []
                runs[f"domain:{cur_val}"] = {"a": ips, "subdomains": len(subs)}
                for addr in ips:
                    add_node(addr, "ip")
                    add_edge(cur_val, "resolves_to", addr)
                    if cur_depth < depth:
                        queue.append(("ip", addr, cur_depth + 1))
                for sub in subs[:15]:
                    add_node(sub, "domain")
                    add_edge(cur_val, "subdomain", sub)

            elif cur_kind == "ip":
                res = ip_mod.run(engine, cur_val, use_providers=True, include_links=False)
                rdns = res.get("info", {}).get("reverse_dns")
                runs[f"ip:{cur_val}"] = {"reverse_dns": rdns}
                if rdns:
                    add_node(rdns, "domain")
                    add_edge(cur_val, "reverse_dns", rdns)

            elif cur_kind == "phone":
                res = phone_mod.run(engine, cur_val, include_links=False)
                info = res.get("info", {})
                runs[f"phone:{cur_val}"] = {
                    "e164": info.get("e164"),
                    "operator": info.get("operator") or info.get("carrier"),
                    "city": info.get("city"),
                }
                if info.get("operator"):
                    op = info["operator"]
                    add_node(op, "carrier")
                    add_edge(cur_val, "carrier", op)
                if info.get("city"):
                    city = info["city"]
                    add_node(city, "location")
                    add_edge(cur_val, "hlr_city", city)

    node_list = list(nodes.values())
    mermaid = build_mermaid(node_list, edges)
    return {
        "kind": "case",
        "target": seed,
        "timestamp": now_iso(),
        "elapsed": sw.seconds,
        "info": {
            "seed": seed,
            "seed_type": kind,
            "depth": depth,
            "nodes": len(node_list),
            "edges": len(edges),
        },
        "sections": {
            "runs": runs,
            "nodes": node_list,
            "edges": edges,
        },
        "graph_mermaid": mermaid,
        "links": [],
    }
