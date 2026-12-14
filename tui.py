"""Interactive Textual TUI for noxint."""
import json
import os

from rich.json import JSON as RichJSON
from rich.panel import Panel
from rich.table import Table as RichTable
from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    ListItem,
    ListView,
    ProgressBar,
    RichLog,
    Select,
    Static,
    Switch,
    TabbedContent,
    TabPane,
)

from .core import config
from .core.http import Engine
from .core.report import write_reports
from .core.util import REPORTS, ensure_dirs, load_sites
from .modules import case as case_mod
from .modules import domain as domain_mod
from .modules import email as email_mod
from .modules import ip as ip_mod
from .modules import name as name_mod
from .modules import nik as nik_mod
from .modules import phone as phone_mod
from .modules import photo as photo_mod
from .modules import username as username_mod

MODULES = [
    ("user", "Username", "e.g. torvalds", "Optional: filter category (social,dev)"),
    ("phone", "Phone Intel", "e.g. +6281234567890", "Optional: region (ID, US)"),
    ("email", "Email Enrich", "e.g. alice@example.com", ""),
    ("ip", "IP / Host", "e.g. 8.8.8.8", ""),
    ("domain", "Domain Recon", "e.g. example.com", ""),
    ("name", "Name Search", "e.g. Budi Santoso", "Optional: domain for email perms"),
    ("nik", "NIK Parser", "e.g. 3273011508950001", ""),
    ("case", "Case Pivot", "e.g. alice@example.com", "Optional: depth (1 or 2)"),
    ("photo", "Photo OSINT", "e.g. /path/to/photo.jpg", ""),
    ("reports", "Saved Reports", "Filter filename...", ""),
]


class NoxintApp(App):
    TITLE = "noxint · footprint recon"
    SUB_TITLE = "interactive OSINT workbench"

    CSS = """
    Screen {
        background: #0b0f14;
        color: #d7e2ee;
    }
    Header {
        background: #0e1620;
        color: #2ee6a8;
        border-bottom: solid #1e2a3a;
    }
    Footer {
        background: #0e1620;
        color: #7c8da3;
    }
    #layout {
        height: 1fr;
    }
    #sidebar {
        width: 28;
        background: #111823;
        border-right: solid #1e2a3a;
        padding: 1;
    }
    .side-title {
        color: #4da3ff;
        text-style: bold;
        margin: 0 0 1 0;
    }
    #mod-list {
        height: 1fr;
        background: #0b0f14;
        border: solid #1e2a3a;
        margin-bottom: 1;
    }
    #mod-list > ListItem {
        padding: 0 1;
        height: auto;
    }
    #mod-list > ListItem.--highlight {
        background: #1b2838;
        color: #2ee6a8;
        text-style: bold;
    }
    .opt-row {
        height: 3;
        align: left middle;
    }
    .opt-label {
        width: 1fr;
        color: #9fb0c3;
    }
    #export-select {
        margin-top: 1;
    }
    #main {
        width: 1fr;
        padding: 1 2;
    }
    #input-bar {
        height: 3;
        margin-bottom: 1;
    }
    #target-input {
        width: 2fr;
        margin-right: 1;
        background: #111823;
        border: solid #1e2a3a;
    }
    #extra-input {
        width: 1fr;
        margin-right: 1;
        background: #111823;
        border: solid #1e2a3a;
    }
    #run-btn {
        width: 12;
        height: 3;
        background: #1d5f4a;
        color: #2ee6a8;
        border: solid #2ee6a8;
    }
    #user-opts {
        height: auto;
        margin-bottom: 1;
        align: left middle;
    }
    .chk-wrap {
        width: auto;
        margin-right: 2;
        height: 3;
        align: left middle;
    }
    .chk-lbl {
        margin-right: 1;
        color: #9fb0c3;
    }
    #status-bar {
        height: 2;
        margin-bottom: 1;
        align: left middle;
    }
    #status-text {
        width: 1fr;
        color: #7c8da3;
    }
    #prog-bar {
        width: 30;
    }
    TabbedContent {
        height: 1fr;
        background: #111823;
        border: solid #1e2a3a;
    }
    DataTable {
        height: 1fr;
        background: #0b0f14;
    }
    RichLog {
        height: 1fr;
        background: #0b0f14;
        padding: 1;
    }
    .hidden {
        display: none;
    }
    """

    BINDINGS = [
        Binding("ctrl+r", "run_scan", "Run", show=True),
        Binding("ctrl+l", "clear_results", "Clear", show=True),
        Binding("ctrl+e", "export_last", "Export All", show=True),
        Binding("ctrl+q", "quit", "Quit", show=True),
    ]

    def __init__(self):
        super().__init__()
        self.current_mod = "user"
        self.last_result = None
        self._scan_active = False

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="layout"):
            with Vertical(id="sidebar"):
                yield Static("MODULES", classes="side-title")
                items = [ListItem(Label(label), id=f"mod-{key}") for key, label, _, _ in MODULES]
                yield ListView(*items, id="mod-list")
                yield Static("OPTIONS", classes="side-title")
                with Horizontal(classes="opt-row"):
                    yield Label("Tor (9050)", classes="opt-label")
                    yield Switch(value=False, id="sw-tor")
                with Horizontal(classes="opt-row"):
                    yield Label("Save Report", classes="opt-label")
                    yield Switch(value=True, id="sw-report")
                yield Select(
                    [("JSON+HTML+MD", "default"), ("Obsidian+CSV", "obsidian,csv"), ("All Formats", "all")],
                    value="default",
                    id="export-select",
                    allow_blank=False,
                )

            with Vertical(id="main"):
                with Horizontal(id="input-bar"):
                    yield Input(placeholder="e.g. torvalds", id="target-input")
                    yield Input(placeholder="Optional: filter category (social,dev)", id="extra-input")
                    yield Button("RUN", id="run-btn", variant="success")

                with Horizontal(id="user-opts"):
                    with Horizontal(classes="chk-wrap", id="wrap-enrich"):
                        yield Label("Enrich", classes="chk-lbl")
                        yield Switch(value=True, id="sw-enrich")
                    with Horizontal(classes="chk-wrap", id="wrap-variants"):
                        yield Label("Variants", classes="chk-lbl")
                        yield Switch(value=False, id="sw-variants")
                    with Horizontal(classes="chk-wrap", id="wrap-only-found"):
                        yield Label("Only Found", classes="chk-lbl")
                        yield Switch(value=False, id="sw-only-found")
                    with Horizontal(classes="chk-wrap", id="wrap-deep"):
                        yield Label("Deep Probe", classes="chk-lbl")
                        yield Switch(value=False, id="sw-deep")

                with Horizontal(id="status-bar"):
                    yield Static("Ready · Select a module, enter target, press Enter or Ctrl+R.", id="status-text")
                    yield ProgressBar(total=100, show_eta=False, id="prog-bar")

                with TabbedContent(id="tabs"):
                    with TabPane("Results Table", id="tab-table"):
                        yield DataTable(id="res-table", zebra_stripes=True, cursor_type="row")
                    with TabPane("Details & Pivots", id="tab-details"):
                        yield RichLog(id="details-log", highlight=True, markup=True)
                    with TabPane("Raw JSON", id="tab-json"):
                        yield RichLog(id="json-log", highlight=True, markup=False)
                    with TabPane("Activity Log", id="tab-activity"):
                        yield RichLog(id="activity-log", highlight=True, markup=True)
        yield Footer()

    def on_mount(self) -> None:
        config.load_keys()
        ensure_dirs()
        self.query_one("#mod-list", ListView).index = 0
        self._sync_module_ui("user")
        self.query_one("#target-input", Input).focus()
        self._log_activity("[bold cyan]noxint TUI ready[/bold cyan] · keys & workdir loaded.")

    def _log_activity(self, msg: str) -> None:
        self.query_one("#activity-log", RichLog).write(msg)

    def _set_status(self, msg: str) -> None:
        self.query_one("#status-text", Static).update(msg)

    def _set_running_ui(self, running: bool) -> None:
        self._scan_active = running
        btn = self.query_one("#run-btn", Button)
        btn.disabled = running
        btn.label = "..." if running else "RUN"

    def _sync_module_ui(self, key: str) -> None:
        if key == self.current_mod and key != "reports":
            # still ensure visibility matches on initial mount
            pass
        self.current_mod = key
        meta = next((m for m in MODULES if m[0] == key), MODULES[0])
        _, label, ph, extra_ph = meta
        t_in = self.query_one("#target-input", Input)
        e_in = self.query_one("#extra-input", Input)
        t_in.placeholder = ph
        if extra_ph:
            e_in.placeholder = extra_ph
            e_in.remove_class("hidden")
        else:
            e_in.value = ""
            e_in.add_class("hidden")

        u_opts = self.query_one("#user-opts")
        w_enrich = self.query_one("#wrap-enrich")
        w_var = self.query_one("#wrap-variants")
        w_found = self.query_one("#wrap-only-found")
        w_deep = self.query_one("#wrap-deep")

        if key == "user":
            u_opts.remove_class("hidden")
            w_enrich.remove_class("hidden")
            w_var.remove_class("hidden")
            w_found.remove_class("hidden")
            w_deep.add_class("hidden")
        elif key in ("email", "case"):
            u_opts.remove_class("hidden")
            w_enrich.add_class("hidden")
            w_var.add_class("hidden")
            w_found.add_class("hidden")
            w_deep.remove_class("hidden")
        else:
            u_opts.add_class("hidden")

        if key == "reports":
            self._load_reports_table()
        else:
            self._set_status(f"Module: [bold cyan]{label}[/bold cyan] · Enter target and press Enter.")

    @on(ListView.Highlighted, "#mod-list")
    def on_mod_highlighted(self, event: ListView.Highlighted) -> None:
        if event.item and event.item.id:
            self._sync_module_ui(event.item.id.replace("mod-", ""))

    @on(ListView.Selected, "#mod-list")
    def on_mod_selected(self, event: ListView.Selected) -> None:
        if event.item and event.item.id:
            self._sync_module_ui(event.item.id.replace("mod-", ""))
            self.query_one("#target-input", Input).focus()

    @on(Button.Pressed, "#run-btn")
    def on_run_pressed(self) -> None:
        self.action_run_scan()

    @on(Input.Submitted, "#target-input")
    @on(Input.Submitted, "#extra-input")
    def on_input_submitted(self) -> None:
        if self.current_mod == "reports":
            self._load_reports_table(self.query_one("#target-input", Input).value.strip())
        else:
            self.action_run_scan()

    @on(DataTable.RowSelected, "#res-table")
    def on_row_selected(self, event: DataTable.RowSelected) -> None:
        if self.current_mod != "reports":
            return
        table = self.query_one("#res-table", DataTable)
        row = table.get_row(event.row_key)
        if not row:
            return
        fname = str(row[0])
        fpath = os.path.join(REPORTS, fname)
        if os.path.exists(fpath):
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    data = json.load(f)
                self.last_result = data
                self._render_details_and_json(data)
                self.query_one("#tabs", TabbedContent).active = "tab-details"
                self._set_status(f"Loaded report: [cyan]{fname}[/cyan]")
            except Exception as exc:
                self._log_activity(f"[red]Failed to load {fname}: {exc}[/red]")

    def _load_reports_table(self, filt: str = "") -> None:
        table = self.query_one("#res-table", DataTable)
        table.clear(columns=True)
        table.add_columns("File", "Kind", "Size")
        self.query_one("#tabs", TabbedContent).active = "tab-table"
        if not os.path.isdir(REPORTS):
            self._set_status("No reports directory yet.")
            return
        files = sorted((f for f in os.listdir(REPORTS) if f.endswith(".json")), reverse=True)
        if filt:
            files = [f for f in files if filt.lower() in f.lower()]
        for f in files[:100]:
            p = os.path.join(REPORTS, f)
            sz = f"{max(1, os.path.getsize(p) // 1024)} KB"
            parts = f.split("_")
            kind = parts[1] if len(parts) > 1 else "?"
            table.add_row(f, kind, sz)
        self._set_status(f"Showing {min(len(files), 100)} saved JSON reports (click or press Enter on a row).")

    def action_clear_results(self) -> None:
        self.query_one("#res-table", DataTable).clear(columns=True)
        self.query_one("#details-log", RichLog).clear()
        self.query_one("#json-log", RichLog).clear()
        self.query_one("#prog-bar", ProgressBar).update(total=100, progress=0)
        self._set_status("Cleared.")

    def action_export_last(self) -> None:
        if not self.last_result:
            self._set_status("[yellow]No scan result to export yet.[/yellow]")
            return
        paths = write_reports(self.last_result, formats=["all"])
        self._log_activity("[green]Exported all formats:[/green] " + ", ".join(paths.values()))
        self._set_status(f"Exported {len(paths)} files to .workdir/reports/")

    def action_run_scan(self) -> None:
        if self._scan_active:
            self._set_status("[yellow]Scan already running...[/yellow]")
            return
        if self.current_mod == "reports":
            self._load_reports_table(self.query_one("#target-input", Input).value.strip())
            return
        target = self.query_one("#target-input", Input).value.strip()
        if not target:
            self._set_status("[red]Please enter a target first.[/red]")
            return
        extra = self.query_one("#extra-input", Input).value.strip()
        exp_val = self.query_one("#export-select", Select).value
        opts = {
            "tor": self.query_one("#sw-tor", Switch).value,
            "save_report": self.query_one("#sw-report", Switch).value,
            "export": str(exp_val) if exp_val != Select.BLANK else "default",
            "enrich": self.query_one("#sw-enrich", Switch).value,
            "variants": self.query_one("#sw-variants", Switch).value,
            "only_found": self.query_one("#sw-only-found", Switch).value,
            "deep": self.query_one("#sw-deep", Switch).value,
        }
        self._set_running_ui(True)
        self._execute_scan(self.current_mod, target, extra, opts)

    @work(thread=True)
    def _execute_scan(self, mod: str, target: str, extra: str, opts: dict) -> None:
        self.call_from_thread(self._set_status, f"Running [bold cyan]{mod}[/bold cyan] on [bold]{target}[/bold]...")
        self.call_from_thread(self._log_activity, f"[cyan]START[/cyan] {mod} → {target}")

        proxy = os.environ.get("NOXINT_TOR_PROXY", "socks5h://127.0.0.1:9050") if opts["tor"] else None
        engine = Engine(proxy=proxy)
        prog = self.query_one("#prog-bar", ProgressBar)

        try:
            if mod == "user":
                cats = [c.strip() for c in extra.split(",") if c.strip()] if extra else None
                sites = load_sites().get("auto", [])
                if cats:
                    sites = [s for s in sites if s.get("cat", "").lower() in {c.lower() for c in cats}]
                total = max(1, len(sites))
                self.call_from_thread(prog.update, total=total, progress=0)
                done = 0

                def on_prog(_rec):
                    nonlocal done
                    done += 1
                    self.call_from_thread(prog.update, progress=min(done, total))

                res = username_mod.run(
                    engine, target, categories=cats, include_manual=True,
                    variants=opts["variants"], enrich=opts["enrich"], on_progress=on_prog
                )
                self.call_from_thread(prog.update, progress=total)
            elif mod == "phone":
                self.call_from_thread(prog.update, total=1, progress=0)
                res = phone_mod.run(engine, target, region=extra or None)
                self.call_from_thread(prog.update, total=1, progress=1)
            elif mod == "email":
                self.call_from_thread(prog.update, total=1, progress=0)
                res = email_mod.run(engine, target, deep=opts["deep"])
                self.call_from_thread(prog.update, total=1, progress=1)
            elif mod == "ip":
                self.call_from_thread(prog.update, total=1, progress=0)
                res = ip_mod.run(engine, target)
                self.call_from_thread(prog.update, total=1, progress=1)
            elif mod == "domain":
                self.call_from_thread(prog.update, total=1, progress=0)
                res = domain_mod.run(engine, target)
                self.call_from_thread(prog.update, total=1, progress=1)
            elif mod == "name":
                self.call_from_thread(prog.update, total=1, progress=0)
                res = name_mod.run(engine, target, domain=extra or None)
                self.call_from_thread(prog.update, total=1, progress=1)
            elif mod == "nik":
                self.call_from_thread(prog.update, total=1, progress=0)
                res = nik_mod.run(target, engine=engine)
                self.call_from_thread(prog.update, total=1, progress=1)
            elif mod == "case":
                self.call_from_thread(prog.update, total=1, progress=0)
                depth = max(1, min(3, int(extra))) if extra.isdigit() else 1
                res = case_mod.run(engine, target, depth=depth, deep_email=opts["deep"])
                self.call_from_thread(prog.update, total=1, progress=1)
            elif mod == "photo":
                self.call_from_thread(prog.update, total=1, progress=0)
                res = photo_mod.run(engine, target)
                self.call_from_thread(prog.update, total=1, progress=1)
            else:
                res = {"kind": mod, "target": target, "info": {"error": "unknown module"}, "sections": {}}

            paths = {}
            if opts["save_report"]:
                fmts = None if opts["export"] == "default" else opts["export"].split(",")
                paths = write_reports(res, formats=fmts)

            self.call_from_thread(self._populate_results, res, opts, paths)
        except Exception as exc:
            self.call_from_thread(self._set_status, f"[red]Error: {exc}[/red]")
            self.call_from_thread(self._log_activity, f"[red]ERROR[/red] {exc}")
        finally:
            self.call_from_thread(self._set_running_ui, False)

    def _populate_results(self, res: dict, opts: dict, paths: dict) -> None:
        self.last_result = res
        table = self.query_one("#res-table", DataTable)
        table.clear(columns=True)
        kind = res.get("kind", "generic")

        if kind == "username":
            table.add_columns("Site", "Status", "Category", "URL", "Note / Profile")
            found_n = 0
            for r in res.get("results", []):
                st = r.get("status")
                if st == "found":
                    found_n += 1
                if opts.get("only_found") and st != "found":
                    continue
                badge = Text("FOUND", style="bold green") if st == "found" else (
                    Text("—", style="dim") if st == "not_found" else Text("UNKNOWN", style="yellow")
                )
                prof = r.get("profile") or {}
                parts = [prof.get("display_name"), prof.get("location")]
                note = " · ".join(p for p in parts if p) or r.get("note") or ""
                if r.get("change"):
                    note = f"[{r['change'].upper()}] {note}"
                table.add_row(r.get("name", ""), badge, r.get("cat", ""), r.get("url", ""), note[:60])
            self._set_status(f"Done: [green]{found_n} found[/green] / {res.get('checked', 0)} checked ({res.get('elapsed', 0)}s)")

        elif kind == "case":
            table.add_columns("Source", "Relation", "Target", "Note")
            for e in res.get("sections", {}).get("edges", []):
                table.add_row(e.get("src", ""), e.get("rel", ""), e.get("dst", ""), e.get("note", ""))
            info = res.get("info", {})
            self._set_status(f"Case done: {info.get('nodes', 0)} nodes, {info.get('edges', 0)} edges ({res.get('elapsed', 0)}s)")

        elif kind == "domain":
            table.add_columns("Section / Field", "Value")
            for k, v in (res.get("info") or {}).items():
                table.add_row(str(k), ", ".join(v) if isinstance(v, list) else str(v))
            for sub in (res.get("sections", {}).get("subdomains") or [])[:100]:
                table.add_row("subdomain", sub)
            self._set_status(f"Domain done: {res.get('info', {}).get('subdomain_count', 0)} passive subdomains")

        else:
            table.add_columns("Field", "Value")
            for k, v in (res.get("info") or {}).items():
                val = json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else str(v)
                table.add_row(str(k), val)
            if kind == "email":
                for acc in res.get("sections", {}).get("accounts", []) or []:
                    if isinstance(acc, dict) and acc.get("exists"):
                        table.add_row("account:FOUND", f"{acc.get('site')} ({acc.get('evidence', '')[:60]})")
            self._set_status(f"Done: {kind} → {res.get('target')}")

        self._render_details_and_json(res)
        self.query_one("#tabs", TabbedContent).active = "tab-table"
        if paths:
            self._log_activity("[green]Saved:[/green] " + "  ".join(paths.values()))

    def _render_details_and_json(self, res: dict) -> None:
        dlog = self.query_one("#details-log", RichLog)
        jlog = self.query_one("#json-log", RichLog)
        dlog.clear()
        jlog.clear()

        if res.get("graph_mermaid"):
            dlog.write(Panel(res["graph_mermaid"], title="Entity Graph (Mermaid)", border_style="cyan"))

        if res.get("pivots"):
            dlog.write(Panel(json.dumps(res["pivots"], indent=2, ensure_ascii=False),
                             title="Extracted Pivots", border_style="green"))

        for sec, data in (res.get("sections") or {}).items():
            if sec == "accounts" and isinstance(data, list):
                hits = [a for a in data if isinstance(a, dict) and a.get("exists")]
                rt = RichTable(title=f"accounts ({len(hits)} exists / {len(data)} checked)")
                rt.add_column("Site"); rt.add_column("Exists"); rt.add_column("Verified"); rt.add_column("Evidence")
                for a in (hits or data[:20]):
                    rt.add_row(str(a.get("site", "")), str(a.get("exists", "")),
                               str(a.get("verified", "")), str(a.get("evidence", ""))[:60])
                dlog.write(rt)
            elif isinstance(data, list) and data and isinstance(data[0], dict):
                rt = RichTable(title=sec, show_lines=False)
                keys = list(data[0].keys())[:5]
                for k in keys:
                    rt.add_column(str(k))
                for item in data[:40]:
                    rt.add_row(*(str(item.get(k, ""))[:80] for k in keys))
                dlog.write(rt)
            else:
                dlog.write(Panel(json.dumps(data, indent=2, ensure_ascii=False)[:4000],
                                 title=sec, border_style="magenta"))

        if res.get("links"):
            lt = RichTable(title="Verification / Dork Links")
            lt.add_column("Service"); lt.add_column("URL")
            for l in res["links"]:
                lt.add_row(l.get("name", ""), l.get("url", ""))
            dlog.write(lt)

        jlog.write(RichJSON.from_data(res))


def launch():
    app = NoxintApp()
    app.run()
