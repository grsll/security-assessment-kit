"""Contoh plugin VULNEX. Letakkan file .py di folder plugins/."""
from core import add_finding, log, set_module

def register():
    set_module("plugin")
    log("Plugin example_check aktif", "cyan")

def run(root, session, opts):
    """Dipanggil jika plugin ingin melakukan scan tambahan."""
    pass
