"""Checkpoint & resume state untuk scan panjang."""
import json
import os
from pathlib import Path
from urllib.parse import urlparse

import core


def checkpoint_path(url, base_dir=".workdir/checkpoints"):
    host = (urlparse(url).netloc or "target").replace(":", "_")
    return Path(base_dir) / f"{host}.json"


def load_checkpoint(url, base_dir=".workdir/checkpoints"):
    p = checkpoint_path(url, base_dir=base_dir)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict) and not data.get("done"):
            return data
    except Exception:
        return None
    return None


def save_checkpoint(url, completed, findings, extra=None, done=False, base_dir=".workdir/checkpoints"):
    p = checkpoint_path(url, base_dir=base_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "url": url,
        "completed": list(completed),
        "findings": list(findings),
        "extra": extra or {},
        "done": bool(done),
    }
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.replace(tmp, p)
    return p


def restore_findings(findings_list):
    with core._LOCK:
        existing = {(f.get("title"), f.get("path")) for f in core.FINDINGS}
        for f in findings_list or []:
            key = (f.get("title"), f.get("path"))
            if key not in existing:
                core.FINDINGS.append(f)
                existing.add(key)
