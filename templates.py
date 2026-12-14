"""Template engine deklaratif (JSON / YAML opsional) untuk rule deteksi modular."""
import json
import re
from pathlib import Path

from core import add_finding, is_soft404, log, req, set_module

try:
    import yaml as _yaml
except Exception:
    _yaml = None


def _parse_template_file(path):
    p = Path(path)
    text = p.read_text(encoding="utf-8", errors="replace")
    if p.suffix.lower() in (".yaml", ".yml"):
        if _yaml is None:
            return None
        data = _yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict) or not data.get("id") or not data.get("requests"):
        return None
    return data


def load_templates(source):
    """Muat template dari file atau direktori (*.json, dan *.yaml/*.yml bila pyyaml terpasang)."""
    if not source:
        return []
    p = Path(source)
    if not p.exists():
        return []
    files = [p] if p.is_file() else sorted(
        f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in (".json", ".yaml", ".yml")
    )
    out = []
    for f in files:
        try:
            tpl = _parse_template_file(f)
            if tpl:
                tpl.setdefault("_file", str(f))
                out.append(tpl)
        except Exception:
            continue
    return out


def _part_text(resp, part):
    if part == "header":
        return "\n".join(f"{k}: {v}" for k, v in (resp.headers or {}).items())
    if part == "all":
        hdr = "\n".join(f"{k}: {v}" for k, v in (resp.headers or {}).items())
        return hdr + "\n\n" + (resp.text or "")
    return resp.text or ""


def match_response(resp, matchers, condition="and"):
    """Evaluasi list matcher terhadap HTTP response."""
    if resp is None or not matchers:
        return False
    results = []
    for m in matchers:
        mtype = (m.get("type") or "").lower()
        part = (m.get("part") or "body").lower()
        cond = (m.get("condition") or "and").lower()
        neg = bool(m.get("negative", False))
        ok = False
        if mtype == "status":
            statuses = m.get("status") or []
            ok = resp.status_code in statuses
        elif mtype == "word":
            hay = _part_text(resp, part)
            words = m.get("words") or []
            if words:
                checks = [w in hay for w in words]
                ok = all(checks) if cond == "and" else any(checks)
        elif mtype == "regex":
            hay = _part_text(resp, part)
            rxs = m.get("regex") or []
            if rxs:
                checks = [bool(re.search(rx, hay, re.M)) for rx in rxs]
                ok = all(checks) if cond == "and" else any(checks)
        if neg:
            ok = not ok
        results.append(ok)
    if not results:
        return False
    return all(results) if (condition or "and").lower() == "and" else any(results)


def extract_values(resp, extractors):
    if resp is None or not extractors:
        return []
    out = []
    for ex in extractors:
        part = (ex.get("part") or "body").lower()
        hay = _part_text(resp, part)
        for rx in ex.get("regex") or []:
            for m in re.finditer(rx, hay, re.M):
                val = m.group(1) if m.lastindex else m.group(0)
                if val not in out:
                    out.append(val)
    return out[:20]


def run_templates(root, session, source, timeout=10):
    """Jalankan semua template dari file/direktori terhadap root URL."""
    set_module("templates")
    tpls = load_templates(source)
    if not tpls:
        return 0
    hits = 0
    for tpl in tpls:
        reqs = tpl.get("requests")
        if isinstance(reqs, dict):
            reqs = [reqs]
        sev = (tpl.get("severity") or "INFO").upper()
        name = tpl.get("name") or tpl["id"]
        matched_paths = []
        extracted = []
        for rq in reqs:
            method = (rq.get("method") or "GET").upper()
            paths = rq.get("path") or ["/"]
            if isinstance(paths, str):
                paths = [paths]
            hdrs = rq.get("headers") or {}
            body = rq.get("body")
            matchers = rq.get("matchers") or tpl.get("matchers") or []
            mcond = rq.get("matchers-condition") or tpl.get("matchers-condition") or "and"
            extractors = rq.get("extractors") or tpl.get("extractors") or []
            for p in paths:
                u = root.rstrip("/") + "/" + p.lstrip("/")
                r = req(session, u, method=method, headers=hdrs or None, data=body, timeout=timeout)
                if r is None or (r.status_code == 200 and is_soft404(r)):
                    continue
                if match_response(r, matchers, condition=mcond):
                    matched_paths.append(p)
                    extracted.extend(extract_values(r, extractors))
                    break
        if matched_paths:
            hits += 1
            detail = f"Template `{tpl['id']}` cocok pada {matched_paths[0]}"
            if extracted:
                detail += f" (ekstrak: {', '.join(extracted[:3])})"
            add_finding(
                sev,
                name,
                detail,
                matched_paths[0],
                confidence="confirmed",
                proof={"template_id": tpl["id"], "paths": matched_paths, "extracted": extracted[:10]},
                fix=tpl.get("remediation") or "",
            )
    log(f"Templates: {len(tpls)} dimuat -> {hits} cocok", "cyan")
    return hits
