import csv
import html
import io
import json
import os

from .util import REPORTS, now_iso, save_json, slug, ts

CSS = """
:root{--bg:#0b0f14;--card:#111823;--line:#1e2a3a;--fg:#d7e2ee;--dim:#7c8da3;
--ok:#2ee6a8;--warn:#ffb020;--bad:#ff5c6c;--acc:#4da3ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
header{padding:28px 32px;border-bottom:1px solid var(--line);background:linear-gradient(180deg,#0e1620,#0b0f14)}
h1{margin:0;font-size:20px;letter-spacing:.5px}
.sub{color:var(--dim);margin-top:6px;font-size:12px}
main{padding:24px 32px;max-width:1200px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin-bottom:18px}
h2{font-size:13px;text-transform:uppercase;letter-spacing:1.2px;color:var(--acc);margin:0 0 14px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;color:var(--dim);font-weight:600;padding:8px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:8px 10px;border-bottom:1px solid #16202c;vertical-align:top;word-break:break-word}
tr:last-child td{border-bottom:none}
a{color:var(--acc);text-decoration:none}
a:hover{text-decoration:underline}
.tag{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;border:1px solid var(--line)}
.ok{color:var(--ok);border-color:#1d5f4a;background:#0c2119}
.bad{color:var(--dim)}
.warn{color:var(--warn);border-color:#5f4a1d;background:#21190c}
.kv{display:grid;grid-template-columns:220px 1fr;gap:6px 16px;font-size:13px}
.kv div:nth-child(odd){color:var(--dim)}
code{background:#0a1119;border:1px solid var(--line);padding:1px 6px;border-radius:4px;font-size:12px}
footer{color:var(--dim);font-size:11px;padding:20px 32px;border-top:1px solid var(--line)}
"""


def _e(v):
    return html.escape("" if v is None else str(v))


def _table(headers, rows):
    out = ["<table><thead><tr>"] + [f"<th>{_e(h)}</th>" for h in headers] + ["</tr></thead><tbody>"]
    for r in rows:
        out.append("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>")
    out.append("</tbody></table>")
    return "".join(out)


def _kv(pairs):
    out = ['<div class="kv">']
    for k, v in pairs:
        if v in (None, "", [], {}):
            continue
        if isinstance(v, (list, tuple)):
            v = ", ".join(str(x) for x in v)
        elif isinstance(v, dict):
            v = json.dumps(v, ensure_ascii=False)
        out.append(f"<div>{_e(k)}</div><div>{_e(v)}</div>")
    out.append("</div>")
    return "".join(out)


def _link(url, label=None):
    return f'<a href="{_e(url)}" target="_blank" rel="noopener">{_e(label or url)}</a>'


def _render_username(d):
    found = [r for r in d["results"] if r["status"] == "found"]
    missing = [r for r in d["results"] if r["status"] == "not_found"]
    unknown = [r for r in d["results"] if r["status"] not in ("found", "not_found")]
    rows = [[_e(r["name"]), '<span class="tag ok">FOUND</span>', _link(r["url"]), _e(r.get("cat", ""))]
            for r in found]
    rows += [[_e(r["name"]), '<span class="tag warn">UNKNOWN</span>', _link(r["url"]), _e(r.get("note", ""))]
             for r in unknown]
    rows += [[_e(r["name"]), '<span class="tag bad">—</span>', _link(r["url"]), _e(r.get("cat", ""))]
             for r in missing]
    body = f"""
    <div class="card"><h2>Summary</h2>{_kv([
        ("Target", d["target"]), ("Sites checked", d["checked"]),
        ("Found", len(found)), ("Not found", len(missing)),
        ("Unknown / blocked", len(unknown)), ("Elapsed", f'{d["elapsed"]}s')])}</div>
    <div class="card"><h2>Results</h2>{_table(["Site", "Status", "Profile", "Category"], rows)}</div>
    """
    if d.get("manual"):
        mrows = [[_e(m["name"]), _link(m["url"]), _e(m.get("cat", ""))] for m in d["manual"]]
        body += f'<div class="card"><h2>Manual verification</h2>{_table(["Site", "URL", "Category"], mrows)}</div>'
    return body


def _render_phone(d):
    info = d.get("info", {})
    rows = [[_e(k), _e(", ".join(v) if isinstance(v, list) else v)] for k, v in info.items()]
    body = f'<div class="card"><h2>Number intelligence</h2>{_table(["Field", "Value"], rows)}</div>'
    prov = d.get("providers", {})
    if prov:
        prows = [[_e(k), _e(json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v)]
                 for k, v in prov.items()]
        body += f'<div class="card"><h2>Providers</h2>{_table(["Provider", "Result"], prows)}</div>'
    if d.get("hits"):
        hrows = [[_e(h.get("title", "")), _link(h.get("url", "")), _e((h.get("snippet") or "")[:200])]
                 for h in d["hits"]]
        body += f'<div class="card"><h2>Web mentions</h2>{_table(["Title", "URL", "Snippet"], hrows)}</div>'
    if d.get("links"):
        lrows = [[_e(l["name"]), _link(l["url"])] for l in d["links"]]
        body += f'<div class="card"><h2>Verification links</h2>{_table(["Service", "URL"], lrows)}</div>'
    return body


def _render_generic(d):
    info = d.get("info", {})
    body = ""
    if info:
        body += f'<div class="card"><h2>Data</h2>{_kv(list(info.items()))}</div>'
    if d.get("graph_mermaid"):
        body += (f'<div class="card"><h2>Entity Graph (Mermaid)</h2>'
                 f'<pre>{_e(d["graph_mermaid"])}</pre></div>')
    for section, items in d.get("sections", {}).items():
        if isinstance(items, list) and items and isinstance(items[0], dict):
            keys = list(items[0].keys())
            rows = [[_e(i.get(k)) for k in keys] for i in items]
            body += f'<div class="card"><h2>{_e(section)}</h2>{_table(keys, rows)}</div>'
        elif isinstance(items, dict):
            body += f'<div class="card"><h2>{_e(section)}</h2>{_kv(list(items.items()))}</div>'
        else:
            body += (f'<div class="card"><h2>{_e(section)}</h2><pre>'
                     f'{_e(json.dumps(items, indent=2, ensure_ascii=False))}</pre></div>')
    if d.get("links"):
        lrows = [[_e(l["name"]), _link(l["url"])] for l in d["links"]]
        body += f'<div class="card"><h2>Links</h2>{_table(["Service", "URL"], lrows)}</div>'
    return body


def render_html(d):
    kind = d.get("kind", "generic")
    if kind == "username":
        body = _render_username(d)
    elif kind == "phone":
        body = _render_phone(d)
    else:
        body = _render_generic(d)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>noxint · {_e(kind)} · {_e(d.get('target'))}</title><style>{CSS}</style></head>
<body><header><h1>noxint — {_e(kind)} report</h1>
<div class="sub">target <code>{_e(d.get('target'))}</code> · {_e(d.get('timestamp'))}</div></header>
<main>{body}</main><footer>generated by noxint · {_e(now_iso())}</footer></body></html>"""


def render_markdown(d):
    kind = d.get("kind", "generic")
    lines = [f"# noxint — {kind}: `{d.get('target')}`", "",
             f"_generated {d.get('timestamp')}_", ""]
    if kind == "username":
        found = [r for r in d["results"] if r["status"] == "found"]
        lines += ["## Found", ""]
        for r in found:
            lines.append(f"- [{r['name']}]({r['url']})")
            if r.get("profile"):
                p = r["profile"]
                meta = [p.get("display_name"), p.get("location"), p.get("bio")]
                meta = [str(m).replace("\n", " ")[:120] for m in meta if m]
                if meta:
                    lines.append(f"  - _{' · '.join(meta)}_")
        if not found:
            lines.append("- none")
        lines += ["", "## Not found", ""]
        lines += [f"- {r['name']} — {r['url']}" for r in d["results"] if r["status"] == "not_found"]
        unknown = [r for r in d["results"] if r["status"] not in ("found", "not_found")]
        if unknown:
            lines += ["", "## Unknown / blocked", ""]
            lines += [f"- {r['name']} — {r.get('note','')} — {r['url']}" for r in unknown]
        if d.get("manual"):
            lines += ["", "## Manual verification", ""]
            lines += [f"- [{m['name']}]({m['url']})" for m in d["manual"]]
    elif kind == "phone":
        lines += ["## Number intelligence", ""]
        lines += [f"- **{k}**: {v}" for k, v in d.get("info", {}).items()]
        if d.get("providers"):
            lines += ["", "## Providers", ""]
            for k, v in d["providers"].items():
                val = json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v
                lines.append(f"- **{k}**: `{val}`")
        if d.get("links"):
            lines += ["", "## Verification links", ""]
            lines += [f"- [{l['name']}]({l['url']})" for l in d["links"]]
    else:
        lines += ["## Data", "", "```json",
                  json.dumps(d.get("info", {}), indent=2, ensure_ascii=False), "```"]
        if d.get("graph_mermaid"):
            lines += ["", "## Entity Graph", "", "```mermaid", d["graph_mermaid"], "```"]
        for section, items in d.get("sections", {}).items():
            lines += ["", f"## {section}", "", "```json",
                      json.dumps(items, indent=2, ensure_ascii=False), "```"]
        if d.get("links"):
            lines += ["", "## Links", ""]
            lines += [f"- [{l['name']}]({l['url']})" for l in d["links"]]
    return "\n".join(lines) + "\n"


def render_obsidian(d):
    """Obsidian-flavored Markdown with YAML frontmatter and [[wikilinks]]."""
    kind = d.get("kind", "generic")
    target = str(d.get("target") or "")
    lines = [
        "---",
        f"type: osint-{kind}",
        f"target: \"{target}\"",
        f"generated: \"{d.get('timestamp', now_iso())}\"",
        "tags: [noxint, osint, " + kind + "]",
        "---",
        "",
        f"# [[{target}]] ({kind})",
        "",
    ]
    if kind == "username":
        found = [r for r in d.get("results", []) if r.get("status") == "found"]
        lines += ["## Discovered Accounts", ""]
        for r in found:
            lines.append(f"- [[{r['name']}]] — [{r['url']}]({r['url']})")
            for piv in (r.get("profile") or {}).get("pivots", []):
                lines.append(f"  - pivot: [[{piv}]]")
        if not found:
            lines.append("- _none_")
    elif kind == "case":
        lines += ["## Entities", ""]
        for node in d.get("sections", {}).get("nodes", []):
            lines.append(f"- [[{node.get('id')}]] (`{node.get('kind')}`)")
        if d.get("graph_mermaid"):
            lines += ["", "## Graph", "", "```mermaid", d["graph_mermaid"], "```"]
    else:
        lines += ["## Attributes", ""]
        for k, v in d.get("info", {}).items():
            lines.append(f"- **{k}**: `{v}`")
        for sec, items in d.get("sections", {}).items():
            lines += ["", f"## {sec}", ""]
            if isinstance(items, dict):
                for k, v in items.items():
                    lines.append(f"- **{k}**: `{v}`")
            elif isinstance(items, list):
                for it in items[:100]:
                    lines.append(f"- {it}")
    return "\n".join(lines) + "\n"


def _extract_edges(d):
    kind = d.get("kind", "generic")
    target = str(d.get("target") or "")
    edges = []
    if kind == "username":
        for r in d.get("results", []):
            if r.get("status") == "found":
                edges.append((target, "has_account", f"{r['name']}:{r['url']}", r.get("cat", "")))
                for piv in (r.get("profile") or {}).get("pivots", []):
                    edges.append((f"{r['name']}:{target}", "pivots_to", piv, "profile"))
    elif kind == "case":
        for e in d.get("sections", {}).get("edges", []):
            edges.append((e.get("src", ""), e.get("rel", ""), e.get("dst", ""), e.get("note", "")))
    elif kind == "domain":
        for sub in d.get("sections", {}).get("subdomains", []) or []:
            edges.append((target, "has_subdomain", sub, "passive"))
        for ip in (d.get("info", {}).get("dns", {}).get("a") or []):
            edges.append((target, "resolves_to", ip, "A"))
    elif kind == "email":
        for acc in d.get("sections", {}).get("accounts", []) or []:
            if isinstance(acc, dict) and acc.get("exists"):
                edges.append((target, "registered_at", acc.get("site", ""), str(acc.get("evidence", ""))[:80]))
    else:
        for k, v in d.get("info", {}).items():
            if v not in (None, "", [], {}):
                edges.append((target, str(k), str(v)[:120], kind))
    return edges


def render_csv(d):
    """Edge-list CSV suitable for Maltego / Gephi / spreadsheet import."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["source", "relation", "target", "detail"])
    for row in _extract_edges(d):
        w.writerow(row)
    return buf.getvalue()


def write_reports(d, formats=None):
    kind = d.get("kind", "generic")
    base = os.path.join(REPORTS, f"noxint_{kind}_{slug(d.get('target'))}_{ts()}")
    fmts = set(formats) if formats else {"json", "html", "md"}
    if "all" in fmts:
        fmts = {"json", "html", "md", "obsidian", "csv"}
    paths = {}
    if "json" in fmts:
        paths["json"] = save_json(base + ".json", d)
    if "html" in fmts:
        html_path = base + ".html"
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(render_html(d))
        paths["html"] = html_path
    if "md" in fmts:
        md_path = base + ".md"
        with open(md_path, "w", encoding="utf-8") as f:
            f.write(render_markdown(d))
        paths["md"] = md_path
    if "obsidian" in fmts:
        obs_path = base + ".obsidian.md"
        with open(obs_path, "w", encoding="utf-8") as f:
            f.write(render_obsidian(d))
        paths["obsidian"] = obs_path
    if "csv" in fmts:
        csv_path = base + ".csv"
        with open(csv_path, "w", encoding="utf-8", newline="") as f:
            f.write(render_csv(d))
        paths["csv"] = csv_path
    return paths
