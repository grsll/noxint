import argparse
import json
import os
import re
import shutil
import sys

from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn
from rich.table import Table

from .core import config
from .core.http import Engine, FlareSolverr
from .core.report import write_reports
from .core.util import ensure_dirs, load_sites
from .modules import batch as batch_mod
from .modules import case as case_mod
from .modules import domain as domain_mod
from .modules import email as email_mod
from .modules import ip as ip_mod
from .modules import name as name_mod
from .modules import nik as nik_mod
from .modules import photo as photo_mod
from .modules import phone as phone_mod
from .modules import username as username_mod
from .modules import watch as watch_mod

BANNER = r"""
██╗   ██╗ ██████╗ ██╗  ██╗ ██╗   ██╗ ██████╗
██║   ██║██╔═══██╗██║ ██╔╝ ██║   ██║██╔═══██╗
██║   ██║██║   ██║█████╔╝  ██║   ██║██║   ██║
██║   ██║██║   ██║██╔═██╗  ██║   ██║██║   ██║
╚██████╔╝╚██████╔╝██║  ██╗ ╚██████╔╝╚██████╔╝
 ╚═════╝  ╚═════╝ ╚═╝  ╚═╝  ╚═════╝  ╚═════╝
        noxint · footprint recon
"""

console = Console()


def _engine(args):
    cookie = args.cookie or os.environ.get("NOXINT_COOKIE")
    proxy = args.proxy
    if getattr(args, "tor", False) and not proxy:
        proxy = os.environ.get("NOXINT_TOR_PROXY", "socks5h://127.0.0.1:9050")
    return Engine(proxy=proxy, proxy_file=args.proxy_file, timeout=args.timeout,
                  rate=args.rate, jitter=args.jitter, insecure=args.insecure,
                  user_agent=args.user_agent, cookie=cookie,
                  impersonate=args.impersonate, backend=args.backend,
                  flare=(FlareSolverr(args.flare) if args.flare else None))


def _finish(result, args, title):
    paths = {}
    if not args.no_report:
        raw_exp = getattr(args, "export", None)
        formats = None
        if raw_exp:
            formats = [x.strip().lower() for part in raw_exp for x in part.split(",") if x.strip()]
        paths = write_reports(result, formats=formats)
    if args.json:
        sys.stdout.write(json.dumps(result, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    return paths


def _print_paths(paths):
    if paths:
        console.print()
        console.print("[dim]report →[/dim] " + "  ".join(f"[cyan]{p}[/cyan]" for p in paths.values()))


def cmd_user(args):
    engine = _engine(args)
    db = load_sites()
    total = len(db.get("auto", []))
    found = 0
    rows = []
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                  BarColumn(), TextColumn("{task.completed}/{task.total}"),
                  console=Console(stderr=True), transient=True) as prog:
        task = prog.add_task(f"checking username [bold]{args.username}[/bold]", total=total)

        def on_progress(rec):
            nonlocal found
            if rec["status"] == "found":
                found += 1
            prog.update(task, advance=1,
                        description=f"checking [bold]{args.username}[/bold] · found {found}")

        result = username_mod.run(engine, args.username,
                                  categories=args.cat, include_manual=not args.no_manual,
                                  workers=args.workers, on_progress=on_progress,
                                  variants=args.variants, variant_limit=args.variant_limit,
                                  search_fallback=args.search_fallback,
                                  cache_results=not args.no_cache,
                                  enrich=args.enrich)

    table = Table(title=f"username: {args.username}", title_style="bold cyan", show_lines=False)
    table.add_column("Site", style="white")
    table.add_column("Status", justify="center")
    table.add_column("URL", style="dim")
    for rec in result["results"]:
        if args.only_found and rec["status"] != "found":
            continue
        if rec["status"] == "found":
            status = "[bold green]FOUND[/bold green]"
        elif rec["status"] == "not_found":
            status = "[dim]—[/dim]"
        else:
            status = f"[yellow]UNKNOWN[/yellow] [dim]{rec.get('note','')}[/dim]"
        name_cell = rec["name"] + (f" [cyan]({rec['variant']})[/cyan]" if rec.get("variant") else "")
        if rec.get("change") == "new":
            name_cell += " [green]NEW[/green]"
        elif rec.get("change") == "gone":
            name_cell += " [red]GONE[/red]"
        table.add_row(name_cell, status, rec["url"])
    console.print(table)

    found_n = sum(1 for r in result["results"] if r["status"] == "found")
    console.print(f"[green]{found_n}[/green] found · "
                  f"[dim]{sum(1 for r in result['results'] if r['status']=='not_found')} not found · "
                  f"{sum(1 for r in result['results'] if r['status'] not in ('found','not_found'))} unknown[/dim] · "
                  f"{result['elapsed']}s")

    if args.enrich:
        enriched = [r for r in result["results"] if r.get("profile")]
        if enriched:
            et = Table(title="enriched profiles", title_style="bold magenta", show_lines=True)
            et.add_column("Site"); et.add_column("Name"); et.add_column("Bio / Info", style="dim")
            et.add_column("Pivots", style="cyan")
            for r in enriched:
                p = r["profile"]
                bio = (p.get("bio") or p.get("location") or "")[:120]
                piv = ", ".join(p.get("pivots", []))
                et.add_row(r["name"], p.get("display_name", ""), bio, piv)
            console.print(et)

    if result.get("manual") and not args.only_found:
        mt = Table(title="manual verification", title_style="bold yellow")
        mt.add_column("Site"); mt.add_column("URL", style="dim")
        for m in result["manual"]:
            mt.add_row(m["name"], m["url"])
        console.print(mt)

    paths = _finish(result, args, "username")
    _print_paths(paths)


def cmd_phone(args):
    engine = _engine(args)
    with console.status("analyzing number..."):
        result = phone_mod.run(engine, args.number, region=args.region,
                               use_providers=not args.no_providers,
                               include_links=not args.no_links)
    info = result["info"]
    t = Table(title=f"phone: {args.number}", title_style="bold cyan", show_lines=False)
    t.add_column("Field", style="dim"); t.add_column("Value")
    for k, v in info.items():
        if isinstance(v, list):
            v = ", ".join(str(x) for x in v)
        t.add_row(k, str(v))
    console.print(t)

    if result["providers"]:
        pt = Table(title="providers", title_style="bold magenta")
        pt.add_column("Provider"); pt.add_column("Result", style="dim")
        for k, v in result["providers"].items():
            pt.add_row(k, json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else str(v))
        console.print(pt)

    if result.get("note"):
        console.print(f"[yellow]{result['note']}[/yellow]")

    if result.get("sources"):
        src = Table(title="sources", title_style="bold blue")
        src.add_column("Source", style="dim"); src.add_column("Status")
        for k, v in result["sources"].items():
            src.add_row(k, str(v))
        console.print(src)

    if result.get("hits"):
        ht = Table(title="web mentions", title_style="bold cyan")
        ht.add_column("Title"); ht.add_column("URL", style="dim"); ht.add_column("Snippet", style="dim")
        for h in result["hits"]:
            ht.add_row(h.get("title", ""), h.get("url", ""), (h.get("snippet") or "")[:160])
        console.print(ht)

    if result["links"] and not args.no_links:
        lt = Table(title="verification links", title_style="bold yellow")
        lt.add_column("Service"); lt.add_column("URL", style="dim")
        for l in result["links"]:
            lt.add_row(l["name"], l["url"])
        console.print(lt)

    paths = _finish(result, args, "phone")
    _print_paths(paths)


def cmd_email(args):
    engine = _engine(args)
    with console.status("enriching email..."):
        result = email_mod.run(engine, args.email,
                               use_providers=not args.no_providers,
                               include_links=not args.no_links,
                               deep=not args.no_probe,
                               probe_all=args.probe_all,
                               reverify=args.reverify)
    t = Table(title=f"email: {args.email}", title_style="bold cyan")
    t.add_column("Field", style="dim"); t.add_column("Value")
    for k, v in result["info"].items():
        t.add_row(k, str(v))
    console.print(t)

    for section, data in result["sections"].items():
        st = Table(title=section, title_style="bold magenta")
        st.add_column("Key", style="dim"); st.add_column("Value")
        if isinstance(data, dict):
            for k, v in data.items():
                if isinstance(v, (dict, list)):
                    v = json.dumps(v, ensure_ascii=False)
                st.add_row(str(k), str(v))
        elif isinstance(data, list) and data and isinstance(data[0], dict):
            for item in data:
                st.add_row(str(item.get("site", "")),
                           f"{item.get('exists')} (verified={item.get('verified')}) "
                           f"{str(item.get('evidence', ''))[:80]}")
        else:
            st.add_row("value", json.dumps(data, ensure_ascii=False))
        console.print(st)

    if result["links"] and not args.no_links:
        lt = Table(title="links", title_style="bold yellow")
        lt.add_column("Service"); lt.add_column("URL", style="dim")
        for l in result["links"]:
            lt.add_row(l["name"], l["url"])
        console.print(lt)

    paths = _finish(result, args, "email")
    _print_paths(paths)


def cmd_ip(args):
    engine = _engine(args)
    with console.status("resolving target..."):
        result = ip_mod.run(engine, args.target,
                            use_providers=not args.no_providers,
                            include_links=not args.no_links)
    t = Table(title=f"ip/domain: {args.target}", title_style="bold cyan")
    t.add_column("Field", style="dim"); t.add_column("Value")
    for k, v in result["info"].items():
        if isinstance(v, (dict, list)):
            v = json.dumps(v, ensure_ascii=False)
        t.add_row(k, str(v))
    console.print(t)

    for section, data in result["sections"].items():
        st = Table(title=section, title_style="bold magenta")
        st.add_column("Key", style="dim"); st.add_column("Value")
        if isinstance(data, dict):
            for k, v in data.items():
                if isinstance(v, (dict, list)):
                    v = json.dumps(v, ensure_ascii=False)
                st.add_row(str(k), str(v))
        else:
            st.add_row("value", str(data))
        console.print(st)

    if result["links"] and not args.no_links:
        lt = Table(title="links", title_style="bold yellow")
        lt.add_column("Service"); lt.add_column("URL", style="dim")
        for l in result["links"]:
            lt.add_row(l["name"], l["url"])
        console.print(lt)

    paths = _finish(result, args, "ip")
    _print_paths(paths)


def cmd_name(args):
    engine = _engine(args)
    with console.status("searching public sources..."):
        result = name_mod.run(engine, args.name, extra_dork=args.dork,
                              include_links=not args.no_links,
                              use_providers=not args.no_providers,
                              domain=args.domain)
    console.print(Panel(", ".join(result["info"]["variants"]),
                        title="name variants", border_style="cyan"))

    perms = result["sections"].get("email_permutations")
    if perms:
        pt = Table(title=f"email permutations ({args.domain})", title_style="bold green")
        pt.add_column("Candidate"); pt.add_column("Gravatar")
        for p in perms:
            grav = "[green]YES[/green]" if p.get("gravatar") else ("[dim]—[/dim]" if p.get("gravatar") is False else "[dim]skipped[/dim]")
            pt.add_row(p["email"], grav)
        console.print(pt)

    for section, data in result["sections"].items():
        if not isinstance(data, dict):
            continue
        results = data.get("results") or []
        if data.get("error"):
            console.print(f"[yellow]{section}: {data['error']}[/yellow]")
            continue
        if data.get("skipped"):
            continue
        t = Table(title=f"{section} — {len(results)} results", title_style="bold magenta", show_lines=True)
        t.add_column("#", width=3, style="dim")
        t.add_column("Title"); t.add_column("URL", style="dim"); t.add_column("Snippet", style="dim")
        for i, r in enumerate(results, 1):
            t.add_row(str(i), r.get("title", ""), r.get("url", ""), (r.get("snippet", "") or "")[:220])
        console.print(t)

    if result["links"] and not args.no_links:
        lt = Table(title="dork links", title_style="bold yellow")
        lt.add_column("Source"); lt.add_column("URL", style="dim")
        for l in result["links"]:
            lt.add_row(l["name"], l["url"])
        console.print(lt)

    paths = _finish(result, args, "name")
    _print_paths(paths)


def cmd_session(args):
    import subprocess
    root = os.path.dirname(os.path.abspath(__file__))
    tools = os.path.join(root, "tools")
    number = re.sub(r"[^0-9]", "", args.number)
    if args.kind == "wa":
        node = shutil.which("node")
        if not node:
            console.print("[red]node not found[/red] — install Node.js first")
            return 1
        script = os.path.join(tools, "wa_check.js")
        if not os.path.isdir(os.path.join(tools, "node_modules")):
            console.print("[yellow]installing baileys...[/yellow]")
            subprocess.run(["npm", "install", "--silent"], cwd=tools)
        console.print("[cyan]scan/enter pairing code in WhatsApp → Linked devices[/cyan]")
        return subprocess.run([node, script, "--pair", number]).returncode
    script = os.path.join(tools, "tg_check.py")
    try:
        import telethon  # noqa: F401
    except ImportError:
        console.print("[red]telethon missing[/red] — pip install telethon")
        return 1
    if not (os.environ.get("TG_API_ID") and os.environ.get("TG_API_HASH")):
        console.print("[red]set TG_API_ID and TG_API_HASH[/red] (my.telegram.org)")
        return 1
    return subprocess.run([sys.executable, script, "--login", "+" + number]).returncode


def cmd_photo(args):
    engine = _engine(args)
    with console.status("reading image..."):
        result = photo_mod.run(engine, args.target, do_upload=not args.no_upload)

    t = Table(title=f"photo: {args.target}", title_style="bold cyan")
    t.add_column("Field", style="dim"); t.add_column("Value")
    for k, v in result["info"].items():
        if isinstance(v, (dict, list)):
            v = json.dumps(v, ensure_ascii=False)
        t.add_row(k, str(v))
    console.print(t)

    exif = result["sections"].get("exif") or {}
    if exif:
        et = Table(title="exif", title_style="bold magenta")
        et.add_column("Tag", style="dim"); et.add_column("Value")
        for k, v in exif.items():
            et.add_row(str(k), str(v))
        console.print(et)

    geo = result["sections"].get("gps")
    if isinstance(geo, dict):
        gt = Table(title="gps reverse geocode", title_style="bold green")
        gt.add_column("Field", style="dim"); gt.add_column("Value")
        for k, v in geo.items():
            gt.add_row(str(k), str(v))
        console.print(gt)

    matches = result["sections"].get("reverse_matches")
    if matches:
        mt = Table(title=f"reverse matches ({len(matches)})", title_style="bold magenta", show_lines=True)
        mt.add_column("#", width=3, style="dim")
        mt.add_column("Title"); mt.add_column("Source", style="dim"); mt.add_column("URL", style="dim")
        for i, m in enumerate(matches, 1):
            mt.add_row(str(i), (m.get("title") or "")[:80], m.get("source", ""), m.get("url", ""))
        console.print(mt)

    for sec in ("reverse_results",):
        data = result["sections"].get(sec)
        if isinstance(data, dict) and (data.get("skipped") or data.get("error")):
            console.print(f"[yellow]{sec}: {data.get('skipped') or data.get('error')}[/yellow]")

    if result["links"]:
        lt = Table(title="reverse image links", title_style="bold yellow")
        lt.add_column("Engine"); lt.add_column("URL", style="dim")
        for l in result["links"]:
            lt.add_row(l["name"], l["url"])
        console.print(lt)

    paths = _finish(result, args, "photo")
    _print_paths(paths)


def cmd_config(args):
    if args.set:
        for pair in args.set:
            if "=" not in pair:
                console.print(f"[red]invalid[/red] {pair} (expected KEY=VALUE)")
                continue
            k, v = pair.split("=", 1)
            config.set_key(k.strip(), v.strip())
            console.print(f"[green]set[/green] {k.strip()}")
        config.load_keys(override=True)
        return
    if args.unset:
        for k in args.unset:
            config.unset_key(k)
            console.print(f"[yellow]unset[/yellow] {k}")
        return
    config.load_keys()
    root = os.path.dirname(os.path.abspath(__file__))
    rows, sessions = config.status(root)
    t = Table(title="api keys", title_style="bold cyan")
    t.add_column("Key"); t.add_column("Status"); t.add_column("Value", style="dim")
    for k, st, val in rows:
        style = "green" if st == "set" else "dim"
        t.add_row(k, f"[{style}]{st}[/{style}]", val)
    console.print(t)
    st = Table(title="sessions", title_style="bold cyan")
    st.add_column("Session"); st.add_column("Status"); st.add_column("Setup", style="dim")
    for k, state, hint in sessions:
        style = "green" if state == "ready" or state == "set" else "yellow"
        st.add_row(k, f"[{style}]{state}[/{style}]", hint)
    console.print(st)
    console.print(f"[dim]keys file: {config.KEYS_FILE}[/dim]")


def cmd_domain(args):
    engine = _engine(args)
    with console.status("auditing domain..."):
        result = domain_mod.run(engine, args.domain,
                                subdomains=not args.no_subdomains,
                                rdap=not args.no_rdap,
                                ssl_check=not args.no_ssl,
                                include_links=not args.no_links)
    t = Table(title=f"domain: {result['target']}", title_style="bold cyan")
    t.add_column("Field", style="dim"); t.add_column("Value")
    for k, v in result["info"].items():
        if isinstance(v, (dict, list)):
            v = json.dumps(v, ensure_ascii=False)
        t.add_row(k, str(v))
    console.print(t)

    for sec in ("ssl", "rdap", "subdomain_sources"):
        data = result["sections"].get(sec)
        if isinstance(data, dict):
            st = Table(title=sec, title_style="bold magenta")
            st.add_column("Key", style="dim"); st.add_column("Value")
            for k, v in data.items():
                if isinstance(v, (dict, list)):
                    v = json.dumps(v, ensure_ascii=False)
                st.add_row(str(k), str(v))
            console.print(st)

    subs = result["sections"].get("subdomains") or []
    if subs:
        console.print(Panel(", ".join(subs[:60]) + (f" ... (+{len(subs)-60})" if len(subs) > 60 else ""),
                            title=f"passive subdomains ({len(subs)})", border_style="green"))

    hints = result["sections"].get("takeover_hints") or []
    if hints:
        ht = Table(title="potential subdomain takeover", title_style="bold red")
        ht.add_column("Subdomain"); ht.add_column("CNAME"); ht.add_column("Service")
        for h in hints:
            ht.add_row(h["subdomain"], h["cname"], h["service"])
        console.print(ht)

    if result["links"] and not args.no_links:
        lt = Table(title="links", title_style="bold yellow")
        lt.add_column("Service"); lt.add_column("URL", style="dim")
        for l in result["links"]:
            lt.add_row(l["name"], l["url"])
        console.print(lt)

    paths = _finish(result, args, "domain")
    _print_paths(paths)


def cmd_nik(args):
    engine = None if args.no_providers else _engine(args)
    with console.status("parsing NIK..."):
        result = nik_mod.run(args.nik, engine=engine, use_providers=not args.no_providers)
    t = Table(title=f"nik: {result['target']}", title_style="bold cyan")
    t.add_column("Field", style="dim"); t.add_column("Value")
    for k, v in result["info"].items():
        t.add_row(str(k), str(v))
    console.print(t)

    cands = result["sections"].get("name_candidates")
    if cands:
        console.print(Panel(", ".join(cands), title="name candidates (from public mentions)", border_style="green"))

    srcs = result["sections"].get("sources")
    if isinstance(srcs, dict) and srcs:
        st = Table(title="sources", title_style="bold blue")
        st.add_column("Source", style="dim"); st.add_column("Status")
        for k, v in srcs.items():
            st.add_row(str(k), str(v))
        console.print(st)

    hits = result["sections"].get("web_mentions")
    if hits:
        ht = Table(title="web mentions", title_style="bold magenta", show_lines=True)
        ht.add_column("Title"); ht.add_column("URL", style="dim"); ht.add_column("Snippet", style="dim")
        for h in hits:
            ht.add_row(h.get("title", ""), h.get("url", ""), (h.get("snippet") or "")[:160])
        console.print(ht)

    if result["links"]:
        lt = Table(title="links", title_style="bold yellow")
        lt.add_column("Service"); lt.add_column("URL", style="dim")
        for l in result["links"]:
            lt.add_row(l["name"], l["url"])
        console.print(lt)
    paths = _finish(result, args, "nik")
    _print_paths(paths)


def cmd_case(args):
    engine = _engine(args)
    with console.status(f"running case pivot on [bold]{args.seed}[/bold]..."):
        result = case_mod.run(engine, args.seed, seed_type=args.type,
                              depth=args.depth, workers=args.workers,
                              deep_email=args.deep_email)
    t = Table(title=f"case: {args.seed}", title_style="bold cyan")
    t.add_column("Field", style="dim"); t.add_column("Value")
    for k, v in result["info"].items():
        t.add_row(str(k), str(v))
    t.add_row("elapsed", f"{result['elapsed']}s")
    console.print(t)

    edges = result["sections"].get("edges") or []
    if edges:
        et = Table(title=f"entity graph ({len(edges)} edges)", title_style="bold magenta")
        et.add_column("Source"); et.add_column("Relation", style="cyan"); et.add_column("Target")
        for e in edges[:60]:
            et.add_row(e["src"], e["rel"], e["dst"])
        console.print(et)

    paths = _finish(result, args, "case")
    _print_paths(paths)


def cmd_watch(args):
    engine = _engine(args)
    interval_sec = watch_mod.parse_interval(args.interval)

    def on_tick(snap):
        console.print(f"[cyan][{snap['timestamp']}][/cyan] #{snap['tick']} "
                      f"{snap['kind']}:{snap['target']} — {snap['summary']}")
        for item in snap["new"]:
            console.print(f"  [green]+ NEW[/green] {item}")
        for item in snap["gone"]:
            console.print(f"  [red]- GONE[/red] {item}")

    history = watch_mod.watch_loop(
        engine, args.kind, args.target, interval_sec=interval_sec,
        count=args.count, webhook=args.webhook, workers=args.workers, on_tick=on_tick
    )
    if args.json:
        sys.stdout.write(json.dumps(history, ensure_ascii=False) + "\n")
        sys.stdout.flush()


def cmd_batch(args):
    engine = _engine(args)
    targets = batch_mod.load_targets(args.file)
    if not targets:
        console.print("[yellow]no targets found in file[/yellow]")
        return
    with console.status(f"running batch {args.kind} ({len(targets)} targets)..."):
        result = batch_mod.run(engine, args.kind, targets, workers=args.workers)
    summary = result["sections"].get("summary") or []
    if summary:
        keys = list(summary[0].keys())
        t = Table(title=f"batch {args.kind} ({len(targets)})", title_style="bold cyan")
        for k in keys:
            t.add_column(k)
        for row in summary:
            t.add_row(*(str(row.get(k, "")) for k in keys))
        console.print(t)
    paths = _finish(result, args, "batch")
    _print_paths(paths)


def cmd_tui(args):
    from .tui import launch
    launch()


def cmd_sites(args):
    db = load_sites()
    t = Table(title="username sites", title_style="bold cyan")
    t.add_column("Name"); t.add_column("Category", style="dim"); t.add_column("Mode", style="dim")
    t.add_column("URL", style="dim")
    for s in db.get("auto", []):
        t.add_row(s["name"], s.get("cat", ""), s.get("type", "status"), s["url"])
    console.print(t)
    mt = Table(title="manual-only sites", title_style="bold yellow")
    mt.add_column("Name"); mt.add_column("Category", style="dim"); mt.add_column("URL", style="dim")
    for s in db.get("manual", []):
        mt.add_row(s["name"], s.get("cat", ""), s["url"])
    console.print(mt)
    console.print(f"[dim]{len(db.get('auto',[]))} auto · {len(db.get('manual',[]))} manual[/dim]")


def _common_opts(parser, suppress_defaults=False):
    default = argparse.SUPPRESS if suppress_defaults else None
    parser.add_argument("--proxy", default=default, help="http(s)/socks proxy URL")
    parser.add_argument("--tor", action="store_true", default=default, help="route via Tor (socks5h://127.0.0.1:9050)")
    parser.add_argument("--export", action="append", default=default,
                        help="report export formats: json,html,md,obsidian,csv,all")
    parser.add_argument("--timeout", type=float, default=default or 12.0)
    parser.add_argument("--rate", type=float, default=default or 0.0, help="requests/sec limit")
    parser.add_argument("--jitter", type=float, default=default or 0.0)
    parser.add_argument("--workers", type=int, default=default or 10)
    parser.add_argument("--insecure", action="store_true", default=default, help="skip TLS verification")
    parser.add_argument("--user-agent", default=default)
    parser.add_argument("--cookie", default=default, help="raw Cookie header (cf_clearance etc.)")
    parser.add_argument("--proxy-file", default=default, help="file with one proxy per line")
    parser.add_argument("--flare", default=default, help="FlareSolverr URL (http://127.0.0.1:8191)")
    parser.add_argument("--impersonate", default=default, help="curl_cffi profile (chrome124)")
    parser.add_argument("--backend", default=default, choices=["curl_cffi", "requests"])
    parser.add_argument("--json", action="store_true", default=default, help="print raw JSON")
    parser.add_argument("--no-report", action="store_true", default=default, help="do not write report files")


def build_parser():
    p = argparse.ArgumentParser(prog="noxint", description="noxint — recon toolkit")
    p.add_argument("-V", "--version", action="version", version="noxint 1.2.0")
    _common_opts(p)

    common = argparse.ArgumentParser(add_help=False)
    _common_opts(common, suppress_defaults=True)
    sub = p.add_subparsers(dest="cmd", required=True)

    u = sub.add_parser("user", parents=[common], help="username enumeration")
    u.add_argument("username")
    u.add_argument("--cat", nargs="+", help="filter categories (social dev gaming ...)")
    u.add_argument("--no-manual", action="store_true")
    u.add_argument("--only-found", action="store_true")
    u.add_argument("--variants", action="store_true", help="also scan username variants")
    u.add_argument("--variant-limit", type=int, default=None)
    u.add_argument("--search-fallback", action="store_true", help="verify blocked sites via search engine")
    u.add_argument("--enrich", action="store_true", help="scrape profile metadata & extract pivots from FOUND sites")
    u.add_argument("--no-cache", action="store_true", help="do not store/diff results")
    u.set_defaults(func=cmd_user)

    ph = sub.add_parser("phone", parents=[common], help="phone number intelligence")
    ph.add_argument("number")
    ph.add_argument("--region", default=None, help="default region (ID, US, GB ...)")
    ph.add_argument("--no-providers", action="store_true")
    ph.add_argument("--no-links", action="store_true")
    ph.set_defaults(func=cmd_phone)

    em = sub.add_parser("email", parents=[common], help="email enrichment")
    em.add_argument("email")
    em.add_argument("--no-providers", action="store_true")
    em.add_argument("--no-links", action="store_true")
    em.add_argument("--no-probe", action="store_true", help="skip deep account probe (holehe)")
    em.add_argument("--probe-all", action="store_true", help="include unverified endpoints")
    em.add_argument("--reverify", action="store_true", help="force fresh verification run")
    em.set_defaults(func=cmd_email)

    ip = sub.add_parser("ip", parents=[common], help="ip / domain intelligence")
    ip.add_argument("target")
    ip.add_argument("--no-providers", action="store_true")
    ip.add_argument("--no-links", action="store_true")
    ip.set_defaults(func=cmd_ip)

    nm = sub.add_parser("name", parents=[common], help="public web search by name")
    nm.add_argument("name")
    nm.add_argument("--dork", default=None, help="extra dork keyword")
    nm.add_argument("--domain", default=None, help="generate & check email permutations on domain")
    nm.add_argument("--no-providers", action="store_true")
    nm.add_argument("--no-links", action="store_true")
    nm.set_defaults(func=cmd_name)

    dm = sub.add_parser("domain", parents=[common], help="domain recon: DNS, subdomains, RDAP, SSL")
    dm.add_argument("domain")
    dm.add_argument("--no-subdomains", action="store_true")
    dm.add_argument("--no-rdap", action="store_true")
    dm.add_argument("--no-ssl", action="store_true")
    dm.add_argument("--no-links", action="store_true")
    dm.set_defaults(func=cmd_domain)

    nk = sub.add_parser("nik", parents=[common], help="Indonesian NIK (KTP) parser + public mention lookup")
    nk.add_argument("nik")
    nk.add_argument("--no-providers", action="store_true", help="offline parse only (skip web mention/API lookup)")
    nk.set_defaults(func=cmd_nik)

    cs = sub.add_parser("case", parents=[common], help="auto-pivot entity correlation graph")
    cs.add_argument("seed")
    cs.add_argument("--type", choices=["email", "username", "phone", "domain", "ip"], default=None)
    cs.add_argument("--depth", type=int, default=1, help="pivot hop depth (default 1)")
    cs.add_argument("--deep-email", action="store_true", help="run holehe email probe during pivot")
    cs.set_defaults(func=cmd_case)

    wt = sub.add_parser("watch", parents=[common], help="periodic monitor with NEW/GONE diff & webhook")
    wt.add_argument("kind", choices=["user", "domain", "ip"])
    wt.add_argument("target")
    wt.add_argument("--interval", default="3600", help="interval (e.g. 30s, 15m, 6h)")
    wt.add_argument("--count", type=int, default=0, help="max checks (0 = continuous)")
    wt.add_argument("--webhook", default=None, help="Discord/Slack/HTTP webhook URL")
    wt.set_defaults(func=cmd_watch)

    bt = sub.add_parser("batch", parents=[common], help="batch scan targets from file")
    bt.add_argument("kind", choices=["user", "phone", "email", "ip", "domain", "nik"])
    bt.add_argument("file")
    bt.set_defaults(func=cmd_batch)

    tu = sub.add_parser("tui", help="launch interactive Textual TUI workbench")
    tu.set_defaults(func=cmd_tui)

    st = sub.add_parser("sites", parents=[common], help="list username site database")
    st.set_defaults(func=cmd_sites)

    pt = sub.add_parser("photo", parents=[common], help="EXIF + reverse image search")
    pt.add_argument("target", help="image path or URL")
    pt.add_argument("--no-upload", action="store_true", help="do not upload local file")
    pt.set_defaults(func=cmd_photo)

    se = sub.add_parser("session", help="link WhatsApp/Telegram session for live phone checks")
    se.add_argument("kind", choices=["wa", "tg"])
    se.add_argument("number")
    se.set_defaults(func=cmd_session)

    cf = sub.add_parser("config", help="show/set API keys and session status")
    cf.add_argument("--set", nargs="+", metavar="KEY=VALUE")
    cf.add_argument("--unset", nargs="+", metavar="KEY")
    cf.set_defaults(func=cmd_config)

    return p


def main(argv=None):
    global console
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    if not raw_argv:
        raw_argv = ["tui"]
    args = build_parser().parse_args(raw_argv)
    config.load_keys()
    ensure_dirs()
    if args.json:
        console = Console(stderr=True)
    if args.cmd not in ("sites", "config", "session", "tui") and not args.json:
        console.print(BANNER, style="bold cyan", highlight=False)
    try:
        args.func(args)
    except KeyboardInterrupt:
        console.print("[yellow]interrupted[/yellow]")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
