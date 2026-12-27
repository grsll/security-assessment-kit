"""Interactive Textual TUI workbench for VULNEX (inspired by noxint)."""

import json
import os
import types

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

import core
import exploit as exploit_mod
from tui import counts_inline, severity_bar, severity_counts

PRESETS = [
    ("full", "Full Audit", "https://example.com", "Optional: modules (e.g. inj,authz,api)"),
    ("vuln", "Vuln Checks", "https://example.com", "Optional: exclude path (e.g. /logout)"),
    ("recon", "Recon & Crawl", "https://example.com", "Optional: dir-limit (e.g. 350)"),
    ("api", "API & Authz", "https://example.com", "Optional: Bearer JWT token"),
    ("inj", "Injection Suite", "https://example.com", "Optional: proxy (http://127.0.0.1:8080)"),
    ("reports", "Saved Reports", "Filter filename...", ""),
]

REPORTS_DIR = "./.workdir/reports"


class VulnexApp(App):
    TITLE = "vulnex · web vuln scanner"
    SUB_TITLE = "interactive pentest workbench"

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
        width: 30;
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
        height: 2;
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
    #profile-select {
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
        background: #1d5f4a;
        color: #2ee6a8;
        border: solid #2ee6a8;
    }
    #scan-opts {
        height: 3;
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
    #threads-select {
        width: 14;
        margin-right: 2;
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
        width: 32;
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
        Binding("ctrl+e", "export_last", "Export", show=True),
        Binding("ctrl+q", "quit", "Quit", show=True),
    ]

    def __init__(self):
        super().__init__()
        self.current_preset = "full"
        self.last_findings = []
        self.last_url = ""
        self.last_elapsed = 0.0
        self._scan_active = False
        self._current_menu = []

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="layout"):
            with Vertical(id="sidebar"):
                yield Static("PRESETS", classes="side-title")
                items = [ListItem(Label(f" {label}"), id=f"mod-{key}") for key, label, _, _ in PRESETS]
                yield ListView(*items, id="mod-list")
                yield Static("OPTIONS", classes="side-title")
                with Horizontal(classes="opt-row"):
                    yield Label("Safe Mode", classes="opt-label")
                    yield Switch(value=False, id="sw-safe")
                with Horizontal(classes="opt-row"):
                    yield Label("OOB Callback", classes="opt-label")
                    yield Switch(value=False, id="sw-oob")
                with Horizontal(classes="opt-row"):
                    yield Label("Wayharvest", classes="opt-label")
                    yield Switch(value=True, id="sw-wayharvest")
                with Horizontal(classes="opt-row"):
                    yield Label("Save Report", classes="opt-label")
                    yield Switch(value=True, id="sw-report")
                yield Select(
                    [
                        ("Profile: Generic", "generic"),
                        ("Profile: WordPress", "wordpress"),
                        ("Profile: Next.js", "nextjs"),
                        ("Profile: Laravel", "laravel"),
                        ("Profile: API", "api"),
                        ("Profile: All", "all"),
                    ],
                    value="generic",
                    id="profile-select",
                    allow_blank=False,
                )

            with Vertical(id="main"):
                with Horizontal(id="input-bar"):
                    yield Input(placeholder="https://example.com", id="target-input")
                    yield Input(placeholder="Optional: modules (e.g. inj,authz,api)", id="extra-input")
                    yield Button("RUN", id="run-btn", variant="success")

                with Horizontal(id="scan-opts"):
                    yield Label("Threads:", classes="chk-lbl")
                    yield Select(
                        [("20", 20), ("40", 40), ("80", 80)],
                        value=40,
                        id="threads-select",
                        allow_blank=False,
                    )
                    with Horizontal(classes="chk-wrap"):
                        yield Label("Brute", classes="chk-lbl")
                        yield Switch(value=False, id="sw-brute")
                    with Horizontal(classes="chk-wrap"):
                        yield Label("Smuggle", classes="chk-lbl")
                        yield Switch(value=False, id="sw-smuggle")
                    with Horizontal(classes="chk-wrap"):
                        yield Label("Filter FP", classes="chk-lbl")
                        yield Switch(value=False, id="sw-ml-filter")

                with Horizontal(id="status-bar"):
                    yield Static("Ready · Select a preset, enter target URL, press Enter or Ctrl+R.", id="status-text")
                    yield ProgressBar(total=100, show_eta=False, id="prog-bar")

                with TabbedContent(id="tabs"):
                    with TabPane("Findings Table", id="tab-table"):
                        yield DataTable(id="res-table", zebra_stripes=True)
                    with TabPane("Details & Guides", id="tab-details"):
                        yield RichLog(id="details-log", highlight=True, markup=True)
                    with TabPane("Exploits", id="tab-exploits"):
                        yield DataTable(id="exploit-table", zebra_stripes=True)
                    with TabPane("Raw JSON", id="tab-json"):
                        yield RichLog(id="json-log", highlight=True, markup=False)
                    with TabPane("Activity Log", id="tab-activity"):
                        yield RichLog(id="activity-log", highlight=True, markup=True)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#mod-list", ListView).index = 0
        self.query_one("#target-input", Input).focus()
        self._log_activity("[bold #2ee6a8]vulnex TUI ready[/bold #2ee6a8] · engine + ML triage initialized.")

    def _log_activity(self, msg) -> None:
        self.query_one("#activity-log", RichLog).write(msg)

    def _set_status(self, msg: str) -> None:
        self.query_one("#status-text", Static).update(msg)

    def _sync_preset_ui(self, key: str) -> None:
        self.current_preset = key
        meta = next((m for m in PRESETS if m[0] == key), PRESETS[0])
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

        if key == "reports":
            self._load_reports_table()
        else:
            self._set_status(f"Preset: [bold cyan]{label}[/bold cyan] · Enter target URL and press Enter.")

    @on(ListView.Selected, "#mod-list")
    def on_mod_selected(self, event: ListView.Selected) -> None:
        if event.item and event.item.id:
            self._sync_preset_ui(event.item.id.replace("mod-", ""))

    @on(Button.Pressed, "#run-btn")
    def on_run_pressed(self) -> None:
        self.action_run_scan()

    @on(Input.Submitted, "#target-input")
    def on_target_submitted(self) -> None:
        if self.current_preset == "reports":
            self._load_reports_table(self.query_one("#target-input", Input).value.strip())
        else:
            self.action_run_scan()

    @on(DataTable.RowSelected, "#res-table")
    def on_row_selected(self, event: DataTable.RowSelected) -> None:
        table = self.query_one("#res-table", DataTable)
        row = table.get_row(event.row_key)
        if not row:
            return
        if self.current_preset == "reports":
            fname = str(row[0])
            fpath = os.path.join(REPORTS_DIR, fname)
            if os.path.exists(fpath):
                try:
                    with open(fpath, "r", encoding="utf-8") as fh:
                        data = json.load(fh)
                    self.last_url = data.get("target", "")
                    self.last_findings = data.get("findings") or []
                    self._render_report_data(data)
                    self.query_one("#tabs", TabbedContent).active = "tab-details"
                    self._set_status(f"Loaded report: [cyan]{fname}[/cyan]")
                except Exception as exc:
                    self._log_activity(f"[red]Failed to load {fname}: {exc}[/red]")
            return

        # Inspect selected finding in Details tab
        idx_str = str(row[0]).strip()
        if idx_str.isdigit():
            idx = int(idx_str) - 1
            if 0 <= idx < len(self.last_findings):
                self._show_finding_detail(self.last_findings[idx])
                self.query_one("#tabs", TabbedContent).active = "tab-details"

    @on(DataTable.RowSelected, "#exploit-table")
    def on_exploit_selected(self, event: DataTable.RowSelected) -> None:
        if self._scan_active or not self._current_menu or not self.last_url:
            return
        table = self.query_one("#exploit-table", DataTable)
        row = table.get_row(event.row_key)
        if not row:
            return
        idx_str = str(row[0]).strip()
        if not idx_str.isdigit():
            return
        pick = next((m for m in self._current_menu if str(m[0]) == idx_str), None)
        if pick:
            self._run_single_exploit(pick)

    @work(thread=True)
    def _run_single_exploit(self, pick) -> None:
        n, f, fn, mode, desc = pick
        self.call_from_thread(self._set_status, f"Running exploit #{n}: [magenta]{desc}[/magenta]...")
        self.call_from_thread(self._log_activity, f"[magenta]EXPLOIT #{n}[/magenta] {desc} ({f.get('title')})")
        try:
            ctx = {
                "root": self.last_url.split("?")[0].rstrip("/"),
                "session": core.make_session(timeout=10),
                "timeout": 10,
            }
            res = exploit_mod.run(ctx, f, fn, {"loot_full": False, "loot_limit": 1000, "loot_n": 5})
            self.call_from_thread(self._log_activity, f"[green]EXPLOIT #{n} RESULT:[/green] {res}")
            self.call_from_thread(self._set_status, f"Exploit #{n} finished.")
        except Exception as exc:
            self.call_from_thread(self._log_activity, f"[red]EXPLOIT #{n} ERROR:[/red] {exc}")
            self.call_from_thread(self._set_status, f"[red]Exploit #{n} failed: {exc}[/red]")

    def _load_reports_table(self, filt: str = "") -> None:
        table = self.query_one("#res-table", DataTable)
        table.clear(columns=True)
        table.add_columns("File", "Target", "Size")
        if not os.path.isdir(REPORTS_DIR):
            self._set_status("No reports directory yet.")
            return
        files = sorted((f for f in os.listdir(REPORTS_DIR) if f.endswith(".json")), reverse=True)
        if filt:
            files = [f for f in files if filt.lower() in f.lower()]
        for f in files[:100]:
            p = os.path.join(REPORTS_DIR, f)
            sz = f"{max(1, os.path.getsize(p) // 1024)} KB"
            host = f.rsplit("_", 2)[0]
            table.add_row(f, host, sz)
        self._set_status(f"Showing {min(len(files), 100)} saved JSON reports (click a row to inspect).")

    def action_clear_results(self) -> None:
        self.query_one("#res-table", DataTable).clear(columns=True)
        self.query_one("#exploit-table", DataTable).clear(columns=True)
        self.query_one("#details-log", RichLog).clear()
        self.query_one("#json-log", RichLog).clear()
        self._set_status("Cleared.")

    def action_export_last(self) -> None:
        if not self.last_url:
            self._set_status("[yellow]No scan result to export yet.[/yellow]")
            return
        import vulnex
        jpath, mpath, hpath, spath = vulnex.save_report(self.last_url, {"duration": self.last_elapsed})
        self._log_activity(f"[green]Exported:[/green] {jpath} · {mpath} · {hpath or '-'}")
        self._set_status(f"Exported reports to {REPORTS_DIR}/")

    def _build_opts(self, extra: str) -> types.SimpleNamespace:
        preset = self.current_preset
        threads = int(self.query_one("#threads-select", Select).value or 40)
        safe = self.query_one("#sw-safe", Switch).value
        oob = self.query_one("#sw-oob", Switch).value
        wayharvest = self.query_one("#sw-wayharvest", Switch).value
        brute = self.query_one("#sw-brute", Switch).value
        smuggle = self.query_one("#sw-smuggle", Switch).value
        ml_filter_fp = self.query_one("#sw-ml-filter", Switch).value
        profile = str(self.query_one("#profile-select", Select).value or "generic")

        modules = None
        ports = True
        dirs = True
        sensitive = True
        vuln = True
        only_vuln = False
        token = None
        proxy = None
        exclude = []
        dir_limit = 350

        if preset == "vuln":
            only_vuln = True
            ports = dirs = sensitive = False
            if extra:
                exclude = [x.strip() for x in extra.split(",") if x.strip()]
        elif preset == "recon":
            vuln = False
            if extra.isdigit():
                dir_limit = int(extra)
        elif preset == "api":
            modules = {"api", "authz", "abuse", "extra"}
            if extra:
                token = extra
        elif preset == "inj":
            modules = {"inj", "oob", "smuggle"}
            if extra:
                proxy = extra
        elif preset == "full" and extra:
            modules = {m.strip().lower() for m in extra.split(",") if m.strip()}

        return types.SimpleNamespace(
            threads=threads,
            timeout=10,
            dir_limit=dir_limit,
            ports=ports,
            dirs=dirs,
            sensitive=sensitive,
            vuln=vuln,
            only_vuln=only_vuln,
            safe=safe,
            quiet=True,
            flood=0,
            concurrency=100,
            method="GET",
            exploit_limit=10,
            brute=brute,
            brute_size=800,
            enum_limit=500,
            exploit=None,
            exploit_menu=False,
            loot_full=False,
            loot_limit=1000,
            loot_n=5,
            yes=False,
            header=[],
            header_short=[],
            cookie=None,
            token=token,
            token_admin=None,
            proxy=proxy,
            rate=0.0,
            jitter=0.0,
            exclude=exclude,
            profile=profile,
            modules=modules,
            oob=oob,
            oob_server="oast.me",
            oob_wait=20,
            upload_cleanup=True,
            wayharvest=wayharvest,
            wh_file=None,
            wh_limit=3000,
            smuggle=smuggle,
            ml=True,
            ml_filter_fp=ml_filter_fp,
            compare=None,
            guides=False,
            list_modules=False,
        )

    def action_run_scan(self) -> None:
        if self._scan_active:
            self._set_status("[yellow]Scan already running...[/yellow]")
            return
        if self.current_preset == "reports":
            self._load_reports_table(self.query_one("#target-input", Input).value.strip())
            return
        target = self.query_one("#target-input", Input).value.strip()
        if not target:
            self._set_status("[red]Please enter a target URL first.[/red]")
            return
        extra = self.query_one("#extra-input", Input).value.strip()
        save_rep = self.query_one("#sw-report", Switch).value
        opts = self._build_opts(extra)
        self._execute_scan(target, opts, save_rep)

    @work(thread=True)
    def _execute_scan(self, target: str, opts: types.SimpleNamespace, save_rep: bool) -> None:
        import vulnex

        self._scan_active = True
        core.FINDINGS.clear()
        core.LOG_LINES.clear()
        core.TESTS["n"] = 0
        core.MODULE_TESTS.clear()
        last_log_idx = 0

        prog = self.query_one("#prog-bar", ProgressBar)
        self.call_from_thread(prog.update, total=100, progress=0)
        self.call_from_thread(self._set_status, f"Running [bold cyan]{self.current_preset}[/bold cyan] on [bold]{target}[/bold]...")
        self.call_from_thread(self._log_activity, f"[cyan]START[/cyan] {self.current_preset} → {target}")

        def on_prog(stage_name, pct):
            nonlocal last_log_idx
            self.call_from_thread(prog.update, total=100, progress=max(0, min(100, int(pct))))
            self.call_from_thread(
                self._set_status,
                f"[bold yellow]{stage_name}[/bold yellow] · {core.TESTS['n']} reqs · {len(core.FINDINGS)} findings",
            )
            cur_logs = list(core.LOG_LINES)
            if len(cur_logs) > last_log_idx:
                for line in cur_logs[last_log_idx:]:
                    self.call_from_thread(self._log_activity, line)
                last_log_idx = len(cur_logs)

        try:
            final_url, elapsed = vulnex.run_scan(target, opts, on_progress=on_prog)
            merged = sorted(
                core.merge_findings(),
                key=lambda x: (
                    core.SEV_ORDER.get(x["sev"], 9),
                    0 if x.get("confidence") == "confirmed" else 1,
                    x["title"],
                ),
            )
            self.last_url = final_url
            self.last_elapsed = elapsed
            self.last_findings = merged

            paths = {}
            if save_rep:
                jpath, mpath, hpath, spath = vulnex.save_report(
                    final_url,
                    {
                        "duration": elapsed,
                        "threads": opts.threads,
                        "ml_filter_fp": bool(getattr(opts, "ml_filter_fp", False)),
                    },
                )
                paths = {"json": jpath, "md": mpath, "html": hpath, "sarif": spath}

            self.call_from_thread(prog.update, total=100, progress=100)
            self.call_from_thread(self._populate_results, final_url, merged, elapsed, paths)
        except SystemExit:
            self.call_from_thread(self._set_status, "[red]Invalid target URL.[/red]")
        except Exception as exc:
            self.call_from_thread(self._set_status, f"[red]Error: {exc}[/red]")
            self.call_from_thread(self._log_activity, f"[red]ERROR[/red] {exc}")
        finally:
            self._scan_active = False

    def _populate_results(self, url: str, rows: list, elapsed: float, paths: dict) -> None:
        table = self.query_one("#res-table", DataTable)
        table.clear(columns=True)
        has_ml = any(isinstance(f.get("ml"), dict) for f in rows)
        if has_ml:
            table.add_columns("#", "SEV", "CONF", "ML", "TEMUAN", "DETAIL", "LOKASI")
        else:
            table.add_columns("#", "SEV", "CONF", "TEMUAN", "DETAIL", "LOKASI")
        sev_styles = {
            "CRITICAL": "bold red",
            "HIGH": "bold dark_orange",
            "MEDIUM": "bold yellow",
            "LOW": "bold blue",
            "INFO": "bold cyan",
        }
        for i, f in enumerate(rows, 1):
            sev = f.get("sev", "INFO")
            conf = Text("✓", style="bold green") if f.get("confidence") == "confirmed" else Text("~", style="yellow")
            title = f.get("title", "") + (f" (x{f['count']})" if f.get("count", 1) > 1 else "")
            row_cells = [str(i), Text(sev, style=sev_styles.get(sev, "white")), conf]
            if has_ml:
                ml_info = f.get("ml") or {}
                ml_txt = f"{ml_info['ml_risk']}%" if "ml_risk" in ml_info else "-"
                row_cells.append(Text(ml_txt, style="cyan" if ml_info.get("ml_risk", 0) >= 75 else "dim"))
            row_cells.extend([
                title[:48],
                str(f.get("detail", ""))[:56],
                str(f.get("path", ""))[:44],
            ])
            table.add_row(*row_cells)

        # Exploits table
        et = self.query_one("#exploit-table", DataTable)
        et.clear(columns=True)
        self._current_menu = exploit_mod.build_menu(rows)
        if self._current_menu:
            et.add_columns("#", "SEV", "MODE", "AKSI", "TARGET")
            for n, f, fn, mode, desc in self._current_menu:
                et.add_row(
                    str(n),
                    Text(f.get("sev", ""), style=sev_styles.get(f.get("sev", ""), "white")),
                    mode.upper(),
                    desc,
                    f.get("path", ""),
                )

        ml_rows = [f["ml"] for f in rows if isinstance(f.get("ml"), dict)]
        extra_meta = {}
        if ml_rows:
            ml_tp = sum(1 for m in ml_rows if m.get("ml_label") == "true_positive")
            ml_fp = sum(1 for m in ml_rows if m.get("ml_label") == "likely_fp")
            extra_meta["ml_summary"] = {
                "total": len(ml_rows),
                "true_positive": ml_tp,
                "review": len(ml_rows) - ml_tp - ml_fp,
                "likely_fp": ml_fp,
                "avg_risk": round(sum(m.get("ml_risk", 0) for m in ml_rows) / len(ml_rows), 1),
            }
        payload = {
            "target": url,
            "counts": severity_counts(merged=True),
            "tests_run": core.TESTS["n"],
            "module_tests": dict(core.MODULE_TESTS),
            "findings": rows,
            "duration": round(elapsed, 2),
            "extra": extra_meta,
        }
        self._render_report_data(payload)
        ml_stat = ""
        if extra_meta.get("ml_summary"):
            ms = extra_meta["ml_summary"]
            ml_stat = f" · ML {ms['true_positive']} TP (avg {ms['avg_risk']}%)"
        self._set_status(f"Done: [bold]{len(rows)}[/bold] findings · {core.TESTS['n']} reqs · {elapsed:.1f}s{ml_stat}")
        if paths:
            self._log_activity("[green]Saved reports:[/green] " + "  ".join(v for v in paths.values() if v))

    def _show_finding_detail(self, f: dict) -> None:
        dlog = self.query_one("#details-log", RichLog)
        dlog.clear()
        lines = [
            f"[bold cyan]Title:[/] {f.get('title', '')}",
            f"[bold cyan]Severity:[/] {f.get('sev', '')}  |  [bold cyan]Confidence:[/] {f.get('confidence', 'suspected')}",
            f"[bold cyan]Path:[/] {f.get('path', '-')}",
            f"[bold cyan]Detail:[/] {f.get('detail', '')}",
        ]
        if f.get("ml") and isinstance(f["ml"], dict):
            ml = f["ml"]
            lbl = ml.get("ml_label", "-")
            lbl_col = "#2ee6a8" if lbl == "true_positive" else ("dim" if lbl == "likely_fp" else "yellow")
            lines.append(
                f"[bold cyan]ML Triage:[/] [{lbl_col}]{ml.get('ml_risk', 0)}% ({lbl})[/] · TP prob {ml.get('tp_prob', 0)}"
            )
            if ml.get("ml_reasons"):
                lines.append(f"[bold cyan]ML Signals:[/] {', '.join(str(r) for r in ml['ml_reasons'])}")
        if f.get("tool"):
            lines.append(f"[bold cyan]Tool:[/] {f['tool']}")
        if f.get("fix"):
            lines.append(f"[bold green]Fix:[/] {f['fix']}")
        dlog.write(Panel("\n".join(lines), title="Selected Finding", border_style="cyan"))
        if f.get("exploit"):
            guide = "\n".join(f"  {i}. {step}" for i, step in enumerate(f["exploit"], 1))
            dlog.write(Panel(guide, title="Exploit Guide", border_style="magenta"))
        if f.get("proof"):
            dlog.write(Panel(json.dumps(f["proof"], indent=2, ensure_ascii=False)[:4000], title="Proof", border_style="yellow"))

    def _render_report_data(self, data: dict) -> None:
        dlog = self.query_one("#details-log", RichLog)
        jlog = self.query_one("#json-log", RichLog)
        dlog.clear()
        jlog.clear()

        counts = data.get("counts") or {}
        sum_body = f"{counts_inline(counts)}\n\n{severity_bar(counts, 46)}"
        ms = (data.get("extra") or {}).get("ml_summary")
        if ms:
            sum_body += (
                f"\n\n[cyan]ML Triage:[/] [#2ee6a8]{ms.get('true_positive', 0)} TP[/] · "
                f"[yellow]{ms.get('review', 0)} review[/] · "
                f"[dim]{ms.get('likely_fp', 0)} likely-FP[/] (avg risk {ms.get('avg_risk', 0)}%)"
            )
        dlog.write(
            Panel(
                sum_body,
                title=f"Summary · {data.get('target', '')}",
                border_style="cyan",
            )
        )

        mod_tests = data.get("module_tests") or {}
        if mod_tests:
            rt = RichTable(title="Module Coverage", show_lines=False)
            rt.add_column("Module", style="cyan")
            rt.add_column("Requests", justify="right")
            for m, n in sorted(mod_tests.items(), key=lambda x: -x[1])[:12]:
                if n:
                    rt.add_row(m, str(n))
            dlog.write(rt)

        findings = data.get("findings") or []
        if findings:
            has_ml = any(isinstance(f.get("ml"), dict) for f in findings)
            ft = RichTable(title=f"Findings ({len(findings)})", show_lines=False)
            ft.add_column("SEV")
            if has_ml:
                ft.add_column("ML", justify="right")
            ft.add_column("Title"); ft.add_column("Path")
            for f in findings[:40]:
                if has_ml:
                    ml_r = (f.get("ml") or {}).get("ml_risk")
                    ft.add_row(f.get("sev", ""), f"{ml_r}%" if ml_r is not None else "-", f.get("title", ""), f.get("path", ""))
                else:
                    ft.add_row(f.get("sev", ""), f.get("title", ""), f.get("path", ""))
            dlog.write(ft)

        jlog.write(RichJSON.from_data(data))


def launch():
    app = VulnexApp()
    app.run()
