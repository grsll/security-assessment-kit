"""wayharvest — tarik URL dari Wayback Machine + CommonCrawl.

Output JSON siap dimakan modul `crawl` vulnex:

    python3 wayharvest.py example.com -o .workdir/wayharvest/example.com.json
    vulnex https://example.com --wayharvest                 # harvest lalu feed crawl
    vulnex https://example.com --wh-file jalan/keluar.json   # pakai hasil simpanan

Sumber:
  * Wayback CDX  https://web.archive.org/cdx/search/cdx?url=<domain>&matchType=domain
  * CommonCrawl  https://index.commoncrawl.org/<index>-index?url=<domain>/*
"""
import argparse
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

import requests

WB_CDX = "https://web.archive.org/cdx/search/cdx"
CC_COLLS = "https://index.commoncrawl.org/collinfo.json"
UA = {"User-Agent": "vulnex-wayharvest/1.0 (+recon)"}

INTERESTING = re.compile(
    r"(^|/)\.(env|git|svn|htaccess|htpasswd|ds_store|aws|ssh|bak)|"
    r"phpinfo|wp-config|web\.config|configuration\.php|config\.(json|yml|yaml|php|bak)|"
    r"[\w.-]+\.(sql|bak|old|zip|tar|gz|dump)(\?|$)|"
    r"/(admin|administrator|phpmyadmin|manager|console|actuator|debug|trace)(/|$)|"
    r"swagger|openapi|graphql|/api/|/v[0-9]+/|backup|upload|\.git/|backup\.(sql|zip|tar)",
    re.I)
SECRET_PARAM = re.compile(r"token|secret|passw|pwd|key|auth|session|sig|access|api|bearer", re.I)
API_LIKE = re.compile(r"(/api/|graphql|\.json($|\?)|/v[0-9]+/|/rest/|/ws/)", re.I)
MAX_LIST = 4000


def _get(url, timeout=30, **kw):
    try:
        r = requests.get(url, headers=UA, timeout=timeout, **kw)
        return r if r.status_code == 200 else None
    except requests.RequestException:
        return None


def _parse_cdx(text):
    """CDX output=json: baris pertama header, sisanya array / dict."""
    rows = []
    text = (text or "").strip()
    if not text:
        return rows
    if text.startswith("["):
        try:
            rows = json.loads(text)
        except ValueError:
            return rows
    else:
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("["):
                continue
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
    out = []
    for row in rows:
        if isinstance(row, dict):
            out.append((row.get("original") or row.get("url") or "",
                        str(row.get("statuscode") or row.get("status") or "")))
        elif isinstance(row, list) and len(row) >= 2:
            if row[0] in ("original", "urlkey"):
                continue  # header
            out.append((str(row[0]), str(row[1])))
    return out


def wayback(domain, limit=3000, timeout=60):
    """CDX: arsip domain (query prefix dulu, fallback matchType=domain)."""
    attempts = [
        ({"url": f"{domain}/*", "output": "json", "fl": "original,statuscode",
          "collapse": "urlkey", "limit": limit}, "prefix"),
        ({"url": domain, "matchType": "domain", "output": "json",
          "fl": "original,statuscode", "collapse": "urlkey",
          "limit": min(limit, 500)}, "domain"),
    ]
    urls, notes = [], []
    for params, label in attempts:
        r = _get(WB_CDX, timeout=timeout, params=params)
        if r is None:
            notes.append(f"{label}:err")
            continue
        got = [u for u, st in _parse_cdx(r.text)
               if u.startswith("http") and (st.startswith("2") or st.startswith("3"))]
        urls += got
        notes.append(f"{label}:{len(got)}")
        if len(urls) >= limit * 0.5:
            break
    return urls[:limit], "+".join(notes)


def commoncrawl(domain, indexes=5, limit_each=4000, timeout=30):
    """NDJSON per indeks CC (terbaru dulu)."""
    colls = _get(CC_COLLS, timeout=min(timeout, 20))
    if colls is None:
        return [], "unreachable"
    try:
        api_list = colls.json()
    except ValueError:
        return [], "bad collinfo"
    urls, note = [], []
    for coll in api_list[:indexes]:
        api = coll.get("cdx-api") or ""
        if not api:
            continue
        params = {"url": f"{domain}/*", "output": "json", "filter": "status:200",
                  "limit": limit_each}
        r = _get(api, timeout=max(timeout, 40), params=params)
        if r is None:
            note.append(f"{coll.get('id', '?')}:err")
            break  # index pertama gagal = upstream tak terjangkau, jangan tunggu N kali
        n = 0
        for line in r.text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            u = rec.get("url") or rec.get("original") or ""
            if u.startswith("http"):
                urls.append(u)
                n += 1
        note.append(f"{coll.get('id', '?')}:{n}")
        if len(urls) >= limit_each * indexes:
            break
    return urls, " ".join(note)


def _norm(u, domain):
    try:
        p = urlparse(u)
    except ValueError:
        return None
    if p.scheme not in ("http", "https") or not p.netloc:
        return None
    host = (p.hostname or "").lower()
    root = domain.lower()
    if not host or (host != root and not host.endswith("." + root)):
        return None
    return f"https://{host}{p.path}" + (f"?{p.query}" if p.query else "")


def analyze(urls, domain):
    """Turunan siap-pakai untuk modul crawl + findings."""
    seen, clean = set(), []
    for u in urls:
        n = _norm(u, domain)
        if n and n not in seen:
            seen.add(n)
            clean.append(n)

    endpoints, params, subs = [], [], set()
    with_q, js, api, interesting, secrets = [], [], [], [], []
    for u in clean:
        p = urlparse(u)
        if p.netloc.lower() != domain.lower():
            subs.add(p.netloc)
        if p.query:
            with_q.append(u)
            for k, v in parse_qsl(p.query, keep_blank_values=True):
                params.append({"path": p.path or "/", "param": k})
                if SECRET_PARAM.search(k) and v and len(v) > 6:
                    secrets.append({"url": u, "param": k, "value": v[:8] + "..."})
        path = p.path or "/"
        if path not in endpoints:
            endpoints.append(path)
        if re.search(r"\.js($|\?)", path, re.I) or re.search(r"\.js($|\?)", u, re.I):
            js.append(u)
        if API_LIKE.search(u):
            api.append(u)
        if INTERESTING.search(u):
            interesting.append(u)

    params = list({(r["path"], r["param"]): r for r in params}.values())
    return {
        "urls": clean[:MAX_LIST],
        "urls_with_query": with_q[:MAX_LIST],
        "endpoints": endpoints[:MAX_LIST],
        "params": sorted(params, key=lambda r: r["path"])[:MAX_LIST],
        "js": js[:MAX_LIST],
        "api_like": api[:MAX_LIST],
        "interesting": interesting[:MAX_LIST],
        "secrets": secrets[:MAX_LIST],
        "subdomains": sorted(subs),
    }


def harvest(domain, limit=5000, wb=True, cc=True, cc_indexes=5, timeout=30, quiet=False):
    raw, notes = [], []
    if wb:
        urls, note = wayback(domain, limit=limit, timeout=timeout)
        raw += urls
        notes.append(f"wayback:{note}")
    if cc:
        urls, note = commoncrawl(domain, indexes=cc_indexes, timeout=timeout)
        raw += urls
        notes.append(f"cc:{note}")
    data = analyze(raw, domain)
    data.update({
        "target": domain,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sources": {"wayback": wb, "commoncrawl": cc},
        "raw_count": len(raw),
        "notes": notes,
    })
    if not quiet:
        print(f"[wayharvest] {domain}: raw={len(raw)} "
              f"urls={len(data['urls'])} params={len(data['params'])} "
              f"interesting={len(data['interesting'])} secrets={len(data['secrets'])}")
    return data


def save(data, path):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
    return str(p)


def load(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    for key in ("urls", "urls_with_query", "endpoints", "params", "js",
                "api_like", "interesting", "secrets", "subdomains"):
        data.setdefault(key, [])
    return data


def main():
    ap = argparse.ArgumentParser(description="Wayback + CommonCrawl harvest -> JSON")
    ap.add_argument("domain")
    ap.add_argument("-o", "--out", default=None, help="jalur file JSON")
    ap.add_argument("--limit", type=int, default=5000)
    ap.add_argument("--no-wb", dest="wb", action="store_false")
    ap.add_argument("--no-cc", dest="cc", action="store_false")
    ap.add_argument("--cc-indexes", type=int, default=5)
    ap.add_argument("--timeout", type=int, default=30)
    args = ap.parse_args()

    t0 = time.time()
    data = harvest(args.domain, limit=args.limit, wb=args.wb, cc=args.cc,
                   cc_indexes=args.cc_indexes, timeout=args.timeout)
    host = re.sub(r"[^A-Za-z0-9.-]", "_", args.domain)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    out = args.out or f".workdir/wayharvest/{host}_{stamp}.json"
    print(f"[wayharvest] {time.time() - t0:.1f}s -> {save(data, out)}")


if __name__ == "__main__":
    main()