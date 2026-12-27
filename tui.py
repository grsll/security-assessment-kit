"""TUI rendering components for VULNEX (Rich-based, responsive)."""

import json
import re
from urllib.parse import urlparse

from rich import box
from rich.console import Group
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from core import (
    CURRENT_MODULE,
    FINDINGS,
    LOG_LINES,
    MODULE_TESTS,
    SEV_COLOR,
    SEV_ORDER,
    SEV_SHORT,
    TESTS,
    VERSION,
    badge,
    console,
    merge_findings,
)

_PILL_BADGE = {
    "CRITICAL": "[bold white on red] CRIT [/]",
    "HIGH": "[bold black on dark_orange] HIGH [/]",
    "MEDIUM": "[bold black on yellow] MED  [/]",
    "LOW": "[bold white on blue] LOW  [/]",
    "INFO": "[bold black on cyan] INFO [/]",
}


def pill_badge(sev):
    return _PILL_BADGE.get(sev, badge(sev))


def severity_counts(merged=False):
    c = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    src = merge_findings() if merged else FINDINGS
    for f in src:
        c[f["sev"]] = c.get(f["sev"], 0) + 1
    return c


def severity_bar(counts, width=36):
    order = [
        ("CRITICAL", "red"),
        ("HIGH", "dark_orange"),
        ("MEDIUM", "yellow"),
        ("LOW", "blue"),
        ("INFO", "cyan"),
    ]
    total = sum(counts.values())
    if not total:
        return "[#2ee6a8]" + ("━" * min(14, width)) + " bersih[/]"
    parts = []
    used = 0
    for sev, col in order:
        n = counts.get(sev, 0)
        if n:
            seg = max(1, round(n / total * width))
            used += seg
            parts.append(f"[{col}]{'━' * seg}[/{col}]")
    if used < width:
        parts.append(f"[bright_black]{'─' * (width - used)}[/bright_black]")
    return "".join(parts)


def counts_inline(counts):
    colors = {
        "CRITICAL": "bold red",
        "HIGH": "bold dark_orange",
        "MEDIUM": "bold yellow",
        "LOW": "bold blue",
        "INFO": "bold cyan",
    }
    out = []
    for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        v = counts.get(k, 0)
        if v > 0:
            out.append(f"[{colors[k]}]{SEV_SHORT[k]} {v}[/]")
        else:
            out.append(f"[dim]{SEV_SHORT[k]} {v}[/]")
    return "  ".join(out)


def _risk_verdict(counts):
    if counts.get("CRITICAL", 0) > 0:
        return "[bold white on red] CRITICAL [/]"
    if counts.get("HIGH", 0) > 0:
        return "[bold black on dark_orange] HIGH [/]"
    if counts.get("MEDIUM", 0) > 0:
        return "[bold black on yellow] MEDIUM [/]"
    if counts.get("LOW", 0) > 0:
        return "[bold white on blue] LOW [/]"
    return "[bold black on #2ee6a8] CLEAN [/]"


def _fmt_duration(seconds):
    if seconds is None:
        return "--"
    if seconds < 60:
        return f"{seconds:.1f}s"
    mins, secs = divmod(int(seconds), 60)
    return f"{mins:02d}:{secs:02d}"


def splash():
    """Header ringkas saat dijalankan interaktif tanpa argumen."""
    head = Text()
    head.append(" VULNEX ", style="bold black on #2ee6a8")
    head.append(f"  v{VERSION}", style="bold #2ee6a8")
    head.append("  ·  web vulnerability scanner + exploit engine", style="dim")
    console.print(
        Panel(
            head,
            box=box.ROUNDED,
            border_style="#1e2a3a",
            padding=(0, 1),
            subtitle="[dim]vulnex <url> --help  ·  --list-modules[/dim]",
            subtitle_align="right",
        )
    )


def banner(url, opts=None):
    head = Text()
    head.append(" VULNEX ", style="bold black on #2ee6a8")
    head.append(f"  v{VERSION}", style="bold #2ee6a8")
    head.append("  ·  web vulnerability scanner + exploit engine", style="dim")

    info = Table.grid(padding=(0, 2))
    info.add_column(style="bold cyan", no_wrap=True, width=8)
    info.add_column(overflow="fold")
    info.add_row("target", f"[bold white]{url}[/]")

    if opts is not None:
        threads = getattr(opts, "threads", 40)
        timeout = getattr(opts, "timeout", 10)
        profile = getattr(opts, "profile", "generic")
        info.add_row(
            "engine",
            f"[white]{threads}[/] threads [dim]·[/] [white]{timeout}s[/] timeout [dim]·[/] profile [cyan]{profile}[/]",
        )
        modes = []
        if getattr(opts, "safe", False):
            modes.append("[#2ee6a8]safe[/]")
        if getattr(opts, "only_vuln", False):
            modes.append("[cyan]only-vuln[/]")
        if getattr(opts, "token", None):
            modes.append("[magenta]auth[/]")
        if getattr(opts, "proxy", None):
            modes.append("[blue]proxy[/]")
        if getattr(opts, "oob", False):
            modes.append("[yellow]oob[/]")
        if getattr(opts, "brute", False) and not getattr(opts, "safe", False):
            modes.append("[red]brute[/]")
        if getattr(opts, "ml", True):
            modes.append("[#2ee6a8]ml[/]")
        else:
            modes.append("[dim]ml:off[/]")
        if getattr(opts, "ml_filter_fp", False):
            modes.append("[yellow]ml-filter-fp[/]")
        if getattr(opts, "rate", 0):
            modes.append(f"[dim]rate:{opts.rate}s[/]")
        if modes:
            info.add_row("mode", " [dim]·[/] ".join(modes))

    return Panel(
        Group(head, info),
        box=box.ROUNDED,
        border_style="cyan",
        padding=(0, 1),
        title="[dim]recon · audit · exploit[/dim]",
        title_align="right",
    )


def build_dashboard(url, stage_name, pct, elapsed=None):
    counts = severity_counts(merged=True)
    pct_clamped = max(0, min(100, int(pct)))
    done = pct_clamped >= 100
    dot = "[bold #2ee6a8]✓[/]" if done else "[bold #2ee6a8]●[/]"
    rps = (TESTS["n"] / elapsed) if (elapsed and elapsed > 0.4) else 0.0

    st = Table.grid(padding=(0, 1))
    st.add_column(style="cyan", no_wrap=True, width=7)
    st.add_column(overflow="ellipsis")
    st.add_row("stage", f"{dot} [bold yellow]{stage_name}[/]")
    st.add_row(
        "modul",
        f"[white]{CURRENT_MODULE['name']}[/] [dim]·[/] [bold]{TESTS['n']}[/] tes"
        + (f" [dim]({rps:.1f}/s)[/]" if rps > 0 else "")
        + (f" [dim]·[/] [bold]{_fmt_duration(elapsed)}[/]" if elapsed is not None else ""),
    )
    st.add_row("found", counts_inline(counts))

    prog = Progress(
        SpinnerColumn("dots", style="#2ee6a8") if not done else TextColumn("[bold #2ee6a8]✓[/]"),
        BarColumn(
            bar_width=None,
            complete_style="#2ee6a8",
            finished_style="green",
            pulse_style="cyan",
        ),
        TextColumn("[bold cyan]{task.percentage:>3.0f}%[/]"),
        expand=True,
    )
    prog.add_task(stage_name, total=100, completed=pct_clamped)

    left = Panel(
        Group(st, prog, Text.from_markup(severity_bar(counts, width=32))),
        title="[bold cyan]STATUS[/bold cyan]",
        border_style="cyan" if not done else "green",
        box=box.ROUNDED,
        padding=(0, 1),
    )

    lg = Table.grid(padding=(0, 0), expand=True)
    lg.add_column(overflow="ellipsis", no_wrap=True)
    recent = LOG_LINES[-10:]
    if recent:
        for t in recent:
            line = Text("› ", style="dim cyan")
            line.append_text(t)
            lg.add_row(line)
    else:
        lg.add_row(Text("Menunggu aktivitas modul...", style="dim"))

    right = Panel(
        lg,
        title="[bold]AKTIVITAS[/bold]",
        subtitle=f"[dim]{len(FINDINGS)} temuan[/dim]",
        subtitle_align="right",
        border_style="bright_black",
        box=box.ROUNDED,
        padding=(0, 1),
    )

    if console.width >= 96:
        grid = Table.grid(expand=True, padding=(0, 1))
        grid.add_column(ratio=2)
        grid.add_column(ratio=3)
        grid.add_row(left, right)
        return grid
    return Group(left, right)


def _fit(widths, avail, minimum=8):
    """Skalakan bobot kolom agar pas di `avail` (hindari collapse rich)."""
    total = sum(widths)
    if total <= 0:
        return widths
    out = [max(minimum, int(w / total * avail)) for w in widths]
    while sum(out) > avail:
        i = out.index(max(out))
        if out[i] <= minimum:
            break
        out[i] -= 1
    return out


def build_report_table():
    rows = sorted(
        merge_findings(),
        key=lambda x: (
            SEV_ORDER.get(x["sev"], 9),
            0 if x.get("confidence") == "confirmed" else 1,
            x["title"],
        ),
    )
    if not rows:
        return Panel(
            "[bold #2ee6a8]✓ Tidak ada kerentanan yang terdeteksi pada target ini.[/]",
            title=f"[bold]HASIL TEMUAN[/]  [dim]0 temuan · {TESTS['n']} tes[/]",
            title_align="left",
            border_style="green",
            box=box.ROUNDED,
            padding=(0, 1),
        )

    has_ml = any(isinstance(f.get("ml"), dict) for f in rows)
    W = console.width
    fixed = 3 + 6 + 4 + (5 if has_ml else 0)  # #, SEV, CONF, [ML]
    overhead = fixed + (3 * 2) + 4
    avail = max(24, W - overhead)

    if W >= 106:
        ratios = [28, 42, 26]
        names = ["TEMUAN", "DETAIL", "LOKASI"]
    elif W >= 76:
        ratios = [46, 54]
        names = ["TEMUAN", "LOKASI"]
    else:
        ratios = [100]
        names = ["TEMUAN"]
    widths = _fit(ratios, avail)

    tbl = Table(
        box=box.SIMPLE_HEAD,
        header_style="bold cyan",
        expand=True,
        padding=(0, 1),
        show_edge=False,
        pad_edge=False,
        title=f"[bold white]HASIL TEMUAN[/]  [dim]{len(rows)} temuan · {TESTS['n']} tes[/]",
        title_justify="left",
    )
    tbl.add_column("#", width=3, justify="right", style="dim", no_wrap=True)
    tbl.add_column("SEV", width=6, no_wrap=True)
    tbl.add_column("CONF", width=4, justify="center", no_wrap=True)
    if has_ml:
        tbl.add_column("ML", width=5, justify="right", no_wrap=True)
    for name, w in zip(names, widths):
        tbl.add_column(name, width=w, no_wrap=True, overflow="ellipsis")

    for i, f in enumerate(rows, 1):
        title = f["title"] + (f" [dim](x{f['count']})[/]" if f.get("count", 1) > 1 else "")
        conf = "[bold #2ee6a8]✓[/]" if f.get("confidence") == "confirmed" else "[yellow]~[/]"
        head = [str(i), pill_badge(f["sev"]), conf]
        if has_ml:
            ml = f.get("ml") or {}
            risk = ml.get("ml_risk")
            lbl = ml.get("ml_label")
            if risk is None:
                head.append("[dim]-[/]")
            elif lbl == "likely_fp":
                head.append(f"[dim]{risk}%[/]")
            elif risk >= 75:
                head.append(f"[bold #2ee6a8]{risk}%[/]")
            else:
                head.append(f"[yellow]{risk}%[/]")
        head.append(title)
        if len(names) == 3:
            tail = [f["detail"], f"[dim]{f['path']}[/]" if f["path"] else ""]
        elif len(names) == 2:
            tail = [f"[dim]{f['path']}[/]" if f["path"] else ""]
        else:
            tail = []
        tbl.add_row(*(head + tail))
    return tbl


def exploit_panels(limit=10):
    panels = []
    rows = sorted(merge_findings(), key=lambda x: (SEV_ORDER.get(x["sev"], 9), x["title"]))
    shown = 0
    seen = set()
    for f in rows:
        if not f.get("exploit") or f["title"] in seen:
            continue
        seen.add(f["title"])
        if shown >= limit:
            break

        def _clean(x):
            return re.sub(r"^\s*\d+\.\s*", "", str(x))

        lines = "\n".join(f"  [cyan]{i}.[/] {_clean(st)}" for i, st in enumerate(f["exploit"], 1))
        extra = ""
        if f.get("tool"):
            extra += f"\n[cyan]tool[/]  {f['tool']}"
        if f.get("fix"):
            extra += f"\n[green]fix[/]   {f['fix']}"
        panels.append(
            Panel(
                f"{pill_badge(f['sev'])} [bold white]{f['title']}[/]"
                + (f"  [dim]{f['path']}[/]" if f["path"] else "")
                + "\n\n"
                + lines
                + extra,
                border_style=SEV_COLOR.get(f["sev"], "white"),
                box=box.ROUNDED,
                padding=(0, 1),
                title=f"[dim]#{shown + 1}[/dim]",
                title_align="left",
            )
        )
        shown += 1
    return panels


def exploit_table(menu=None, interactive=False):
    if menu is None:
        import exploit as exploit_mod
        menu = exploit_mod.build_menu(merge_findings())
    if not menu:
        return None
    W = console.width
    tbl = Table(
        box=box.SIMPLE_HEAD,
        header_style="bold magenta",
        expand=True,
        padding=(0, 1),
        show_edge=False,
        pad_edge=False,
    )
    tbl.add_column("#", width=3, justify="right", style="dim", no_wrap=True)
    tbl.add_column("SEV", width=6, no_wrap=True)
    show_mode = W >= 76
    show_target = W >= 92
    if show_mode:
        tbl.add_column("MODE", width=7, no_wrap=True)
    tbl.add_column("AKSI", no_wrap=True, overflow="ellipsis")
    if show_target:
        tbl.add_column("TARGET", no_wrap=True, overflow="ellipsis", style="dim")

    mode_pill = {
        "read": "[bold black on #2ee6a8] READ  [/]",
        "write": "[bold white on red] WRITE [/]",
        "auth": "[bold white on magenta] AUTH  [/]",
    }
    for n, f, fn, mode, desc in menu:
        row = [str(n), pill_badge(f["sev"])]
        if show_mode:
            row.append(mode_pill.get(mode, mode))
        row.append(desc)
        if show_target:
            row.append(f.get("path", ""))
        tbl.add_row(*row)

    sub = (
        "[dim]pilih nomor (koma), 'all', atau Enter untuk lewati[/dim]"
        if interactive
        else "[dim]vulnex <url> --exploit-menu  ·  --exploit 1,3 --yes[/dim]"
    )
    return Panel(
        tbl,
        title=f"[bold magenta]EKSPLOIT TERSEDIA[/bold magenta] [dim]({len(menu)})[/dim]",
        border_style="magenta",
        box=box.ROUNDED,
        padding=(0, 1),
        subtitle=sub,
        subtitle_align="left",
    )


def print_summary(url, elapsed, show_guides=False, exploit_limit=10):
    counts = severity_counts(merged=True)
    rows = sorted(merge_findings(), key=lambda x: (SEV_ORDER.get(x["sev"], 9), x["title"]))
    conf_n = sum(1 for f in rows if f.get("confidence") == "confirmed")
    rps = (TESTS["n"] / elapsed) if elapsed > 0 else 0.0

    console.print()
    console.print(build_report_table())

    verdict = _risk_verdict(counts)
    ml_rows = [f["ml"] for f in rows if isinstance(f.get("ml"), dict)]
    summary_items = [
        Text.from_markup(f"{verdict}   {counts_inline(counts)}"),
        Text.from_markup(severity_bar(counts, 40)),
        Text.from_markup(
            f"[bold white]{len(rows)}[/] temuan [dim]·[/] "
            f"[#2ee6a8]{conf_n} confirmed[/] [dim]·[/] "
            f"[yellow]{len(rows) - conf_n} suspected[/] [dim]·[/] "
            f"[bold]{TESTS['n']}[/] tes [dim]·[/] "
            f"[bold]{_fmt_duration(elapsed)}[/] [dim]({rps:.1f} req/s)[/]"
        ),
    ]
    if ml_rows:
        ml_tp = sum(1 for m in ml_rows if m.get("ml_label") == "true_positive")
        ml_fp = sum(1 for m in ml_rows if m.get("ml_label") == "likely_fp")
        ml_rev = len(ml_rows) - ml_tp - ml_fp
        avg_r = round(sum(m.get("ml_risk", 0) for m in ml_rows) / len(ml_rows), 1)
        summary_items.append(
            Text.from_markup(
                f"[cyan]ML Triage:[/] [#2ee6a8]{ml_tp} TP[/] [dim]·[/] "
                f"[yellow]{ml_rev} review[/] [dim]·[/] "
                f"[dim]{ml_fp} likely-FP[/] [dim](avg risk {avg_r}%)[/]"
            )
        )
    left = Panel(
        Group(*summary_items),
        title="[bold #2ee6a8]RINGKASAN[/bold #2ee6a8]",
        border_style="green" if not (counts["CRITICAL"] or counts["HIGH"]) else "cyan",
        box=box.ROUNDED,
        padding=(0, 1),
    )

    top_mods = [(m, n) for m, n in sorted(MODULE_TESTS.items(), key=lambda x: -x[1]) if n][:8]
    mods = Table(box=None, show_header=False, padding=(0, 1), expand=True)
    mods.add_column(style="cyan", no_wrap=True)
    mods.add_column(no_wrap=True)
    mods.add_column(justify="right", no_wrap=True, style="bold")
    max_m = max((n for _, n in top_mods), default=1)
    for m, n in top_mods:
        bar_len = max(1, round((n / max_m) * 10))
        mods.add_row(m, f"[#2ee6a8]{'█' * bar_len}[/][bright_black]{'░' * (10 - bar_len)}[/]", str(n))
    right = Panel(
        mods,
        title="[bold]TES PER MODUL[/bold]",
        border_style="bright_black",
        box=box.ROUNDED,
        padding=(0, 1),
    )

    if top_mods and console.width >= 96:
        grid = Table.grid(expand=True, padding=(0, 1))
        grid.add_column(ratio=3)
        grid.add_column(ratio=2)
        grid.add_row(left, right)
        console.print(grid)
    elif top_mods:
        console.print(left)
        console.print(right)
    else:
        console.print(left)

    et = exploit_table()
    if et:
        console.print(et)
    if show_guides:
        for p in exploit_panels(limit=exploit_limit):
            console.print(p)


def footer(url, jpath, mpath, hpath=None, spath=None):
    host = urlparse(url).netloc.replace(":", "_")
    body = Table.grid(padding=(0, 2))
    body.add_column(style="bold cyan", no_wrap=True, width=9)
    body.add_column(overflow="fold")
    rep_lines = []
    if hpath:
        rep_lines.append(f"[bold white]{hpath}[/bold white] [dim](HTML)[/dim]")
    rep_lines.append(f"[dim]{mpath} (MD)[/dim]")
    rep_lines.append(f"[dim]{jpath} (JSON)[/dim]")
    if spath:
        rep_lines.append(f"[dim]{spath} (SARIF)[/dim]")
    body.add_row("laporan", "\n".join(rep_lines))
    body.add_row("loot", f"[dim].workdir/loot/{host}/[/dim]")
    body.add_row("eksploit", f"[bold white]vulnex {url} --exploit-menu[/bold white]  [dim]atau  --exploit 1,3 --yes[/dim]")
    console.print(
        Panel(
            body,
            box=box.ROUNDED,
            border_style="cyan",
            padding=(0, 1),
            title="[bold cyan]SELANJUTNYA[/bold cyan]",
            title_align="left",
        )
    )


def render_modules_table(all_modules, desc_map):
    tbl = Table(
        box=box.SIMPLE_HEAD,
        header_style="bold cyan",
        title="[bold white]MODUL VULNEX[/bold white]",
        title_justify="left",
        padding=(0, 1),
    )
    tbl.add_column("MODUL", style="bold #2ee6a8", no_wrap=True)
    tbl.add_column("KETERANGAN")
    for m in all_modules:
        tbl.add_row(m, desc_map.get(m, ""))
    console.print(tbl)
    console.print("[dim]pakai: vulnex <url> --modules inj,authz,crypto[/dim]")


def render_compare_table(old_path, current_merged):
    try:
        with open(old_path) as fh:
            old_data = json.load(fh)
        old_rows = old_data.get("findings") or []
    except Exception as e:
        console.print(f"[yellow]Gagal memuat baseline {old_path}: {e}[/yellow]")
        return
    old_keys = {(f.get("sev"), f.get("title"), f.get("path", "")) for f in old_rows}
    cur_keys = {(f.get("sev"), f.get("title"), f.get("path", "")) for f in current_merged}
    new_items = sorted(cur_keys - old_keys)
    fixed_items = sorted(old_keys - cur_keys)
    if not new_items and not fixed_items:
        console.print(f"[dim]Diff vs {old_path}: tidak ada perubahan temuan.[/dim]")
        return
    tbl = Table(
        box=box.SIMPLE_HEAD,
        header_style="bold cyan",
        title=f"[bold]DIFF vs {old_path}[/bold]",
        title_justify="left",
        padding=(0, 1),
    )
    tbl.add_column("STATUS", style="bold", no_wrap=True)
    tbl.add_column("SEV", no_wrap=True)
    tbl.add_column("TEMUAN")
    tbl.add_column("PATH", style="dim", overflow="fold")
    for sev, title, p in new_items:
        tbl.add_row("[bold red]+ BARU[/bold red]", pill_badge(sev), title, p)
    for sev, title, p in fixed_items:
        tbl.add_row("[bold #2ee6a8]- HILANG[/bold #2ee6a8]", pill_badge(sev), title, p)
    console.print(tbl)
