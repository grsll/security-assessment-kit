"""SQLite asset & finding history, continuous diff, dan webhook alert."""
import json
import sqlite3
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import requests


def _connect(db_path=".workdir/vulnex.db"):
    p = Path(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p))
    conn.execute(
        "CREATE TABLE IF NOT EXISTS scans ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "host TEXT NOT NULL, url TEXT NOT NULL, "
        "scanned_at TEXT NOT NULL, counts_json TEXT NOT NULL)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS findings ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "scan_id INTEGER NOT NULL, host TEXT NOT NULL, "
        "sev TEXT NOT NULL, title TEXT NOT NULL, "
        "path TEXT NOT NULL, confidence TEXT NOT NULL)"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_host ON scans(host, id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id)")
    return conn


def record_scan(url, findings, counts, db_path=".workdir/vulnex.db"):
    """Simpan hasil scan ke SQLite dan hitung diff dibanding scan sebelumnya untuk host sama."""
    host = (urlparse(url).netloc or url).lower()
    now = datetime.now().isoformat()
    conn = _connect(db_path)
    try:
        prev_row = conn.execute(
            "SELECT id FROM scans WHERE host = ? ORDER BY id DESC LIMIT 1", (host,)
        ).fetchone()
        prev_keys = set()
        had_prev = prev_row is not None
        if had_prev:
            for sev, title, path in conn.execute(
                "SELECT sev, title, path FROM findings WHERE scan_id = ?", (prev_row[0],)
            ):
                prev_keys.add((sev, title, path))

        cur = conn.execute(
            "INSERT INTO scans (host, url, scanned_at, counts_json) VALUES (?, ?, ?, ?)",
            (host, url, now, json.dumps(counts or {})),
        )
        scan_id = cur.lastrowid

        curr_map = {}
        for f in findings or []:
            key = (f.get("sev", "INFO"), f.get("title", ""), f.get("path", ""))
            curr_map[key] = f
            conn.execute(
                "INSERT INTO findings (scan_id, host, sev, title, path, confidence) VALUES (?, ?, ?, ?, ?, ?)",
                (scan_id, host, key[0], key[1], key[2], f.get("confidence", "suspected")),
            )
        conn.commit()

        curr_keys = set(curr_map.keys())
        new_items = [curr_map[k] for k in sorted(curr_keys - prev_keys)] if had_prev else []
        resolved_keys = sorted(prev_keys - curr_keys) if had_prev else []
        return {
            "scan_id": scan_id,
            "host": host,
            "had_previous": had_prev,
            "new": new_items,
            "resolved": [{"sev": k[0], "title": k[1], "path": k[2]} for k in resolved_keys],
        }
    finally:
        conn.close()


def send_webhook(webhook_url, url, counts, new_findings=None, timeout=8):
    """Kirim ringkasan scan ke webhook (kompatibel Discord/Slack/generic JSON)."""
    if not webhook_url:
        return False
    c = counts or {}
    summary = (
        f"[VULNEX] {url} | CRIT={c.get('CRITICAL', 0)} HIGH={c.get('HIGH', 0)} "
        f"MED={c.get('MEDIUM', 0)} LOW={c.get('LOW', 0)} INFO={c.get('INFO', 0)}"
    )
    if new_findings:
        tops = ", ".join(f"[{f.get('sev')}] {f.get('title')}" for f in new_findings[:5])
        summary += f"\nTemuan baru ({len(new_findings)}): {tops}"
    payload = {
        "content": summary,
        "text": summary,
        "vulnex": {"target": url, "counts": c, "new_count": len(new_findings or [])},
    }
    try:
        r = requests.post(webhook_url, json=payload, timeout=timeout)
        return 200 <= r.status_code < 300
    except Exception:
        return False
