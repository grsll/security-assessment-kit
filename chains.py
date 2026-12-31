import os
import json
from core import add_finding, console, log

class Chainer:
    def __init__(self, ctx, findings):
        self.ctx = ctx
        self.findings = findings
        self.loot = ".workdir/loot"

    def run_chain(self):
        """Logic sederhana untuk chaining eksploit."""
        # 1. Jika ada Arbitrary File Write + LFI, coba upload shell
        writes = [f for f in self.findings if "File Write" in f["title"]]
        lfis = [f for f in self.findings if "LFI" in f["title"]]
        if writes and lfis:
            console.print("[yellow]Chaining: Arbitrary File Write + LFI detected -> Webshell[/yellow]")
            # Logika pemicuan akan ditambahkan nanti
        
        # 2. Jika ada SSTI, coba RCE
        sstis = [f for f in self.findings if "SSTI" in f["title"]]
        if sstis:
             console.print("[yellow]Chaining: SSTI detected -> RCE exploration[/yellow]")

    def trigger(self, exploit_fn, finding):
        """Pemicu manual chain."""
        console.print(f"[bold cyan]Triggering chain for {exploit_fn.__name__}[/bold cyan]")
        return exploit_fn(self.ctx, finding)
