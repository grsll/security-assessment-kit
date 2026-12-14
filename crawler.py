"""Crawler ringan + parameter miner + parser OpenAPI/Swagger/GraphQL.
Hasilnya diumpankan ke modul injeksi (checks.py) & authz."""
import json
import re
import urllib.parse as up

from core import add_finding, log, req, set_module, tick

MAX_URLS = 60
MAX_DEPTH = 2
PARAM_HINT = re.compile(r"^[a-z][a-z0-9_]*$", re.I)
SKIP_EXT = re.compile(r"\.(png|jpg|jpeg|gif|svg|webp|ico|css|js|woff2?|ttf|mp4|pdf|zip|xml)$", re.I)
FORM_RE = re.compile(r"<form[^>]*>.*?</form>", re.I | re.S)
INPUT_RE = re.compile(r"<(?:input|textarea|select)[^>]*>", re.I)


def _origin(url):
    p = up.urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def _normalize(url, origin):
    if not url or url.startswith(("javascript:", "mailto:", "tel:", "#", "data:")):
        return None
    u = up.urljoin(origin, url)
    if up.urlparse(u).netloc != up.urlparse(origin).netloc:
        return None
    if SKIP_EXT.search(up.urlparse(u).path):
        return None
    return u.split("#")[0]


def extract_params(url, body=""):
    """Kembalikan list (name, nilai_awal, sumber) dari query + form."""
    out = {}
    q = up.parse_qs(up.urlparse(url).query, keep_blank_values=True)
    for k, v in q.items():
        out[k] = (v[0] if v else "", "query")
    for tag in re.findall(r"<(?:input|textarea|select)[^>]*>", body or "", re.I):
        name = re.search(r'name\s*=\s*["\']([^"\']+)', tag, re.I)
        if not name:
            continue
        val = re.search(r'value\s*=\s*["\']([^"\']*)', tag, re.I)
        typ = re.search(r'type\s*=\s*["\']([^"\']+)', tag, re.I)
        t = (typ.group(1).lower() if typ else "text")
        if t in ("submit", "button", "image", "file"):
            continue
        out[name.group(1)] = (val.group(1) if val else "", "form")
    return list(out.items())


def parse_openapi(root, session, timeout=12):
    """Ambil endpoint + param dari /openapi.json, /swagger.json, /v2/api-docs."""
    set_module("openapi")
    for path in ("/openapi.json", "/swagger.json", "/v2/api-docs", "/v3/api-docs", "/api-docs"):
        tick()
        r = req(session, root + path, timeout=timeout)
        if r is None or r.status_code != 200 or "json" not in r.headers.get("Content-Type", "").lower():
            continue
        try:
            doc = json.loads(r.text)
        except Exception:
            continue
        if not isinstance(doc, dict) or ("paths" not in doc and "swagger" not in doc and "openapi" not in doc):
            continue
        paths = doc.get("paths", {})
        endpoints, params = [], []
        for p, methods in (paths.items() if isinstance(paths, dict) else []):
            if not isinstance(methods, dict):
                continue
            endpoints.append(p)
            for m, spec in methods.items():
                if not isinstance(spec, dict):
                    continue
                for prm in spec.get("parameters", []) or []:
                    if isinstance(prm, dict) and prm.get("name"):
                        params.append((p, prm["name"], prm.get("in", "query"), spec.get("method", m)))
                rb = spec.get("requestBody")
                if isinstance(rb, dict):
                    sch = ((rb.get("content") or {}).get("application/json") or {}).get("schema") or {}
                    props = list(((sch.get("properties") or sch.get("schema", {}) or {}).get("properties") or {}).keys())
                    for pn in props:
                        params.append((p, pn, "body", spec.get("method", m)))
        ver = doc.get("openapi") or doc.get("swagger") or "?"
        add_finding("MEDIUM", "OpenAPI/Swagger terekspos",
                    f"{path} -> {len(endpoints)} endpoint, {len(params)} param (openapi {ver})", path,
                    confidence="confirmed", proof={"endpoints": len(endpoints), "params": len(params)})
        return {"endpoints": endpoints, "params": params, "src": path}
    return None


def harvest_sitemap(root, session, timeout=12, limit=200):
    """Tarik URL dari sitemap.xml / sitemap_index.xml (rekursif 1 level)."""
    set_module("sitemap")
    found = []
    queue = ["/sitemap.xml", "/sitemap_index.xml", "/sitemap-index.xml", "/robots.txt"]
    seen = set()
    while queue and len(found) < limit:
        path = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        tick()
        r = req(session, root + path, timeout=timeout)
        if r is None or r.status_code != 200:
            continue
        body = r.text or ""
        locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", body, re.I)
        if path.endswith("robots.txt"):
            locs += re.findall(r"(?i)sitemap:\s*(\S+)", body)
        for loc in locs:
            loc = loc.strip()
            if loc.endswith((".xml", ".xml.gz")) and len(queue) < 20:
                if loc.startswith("http"):
                    if up.urlparse(loc).netloc == up.urlparse(root).netloc:
                        queue.append(up.urlparse(loc).path)
                else:
                    queue.append(loc if loc.startswith("/") else "/" + loc)
                continue
            if loc.startswith("http"):
                p2 = up.urlparse(loc)
                if p2.netloc != up.urlparse(root).netloc:
                    continue
                loc = p2.path + (("?" + p2.query) if p2.query else "")
            if loc.startswith("/") and loc not in found:
                found.append(loc)
    if found:
        log(f"Sitemap: {len(found)} URL", "cyan")
    return found[:limit]


def crawl(url, session, timeout=10, max_urls=MAX_URLS, max_depth=MAX_DEPTH):
    """BFS same-origin: kumpulkan URL berparameter + form + endpoint."""
    set_module("crawler")
    origin = _origin(url)
    seen, queue, pages, forms = set(), [(url, 0)], [], []
    while queue and len(pages) < max_urls:
        u, depth = queue.pop(0)
        if u in seen:
            continue
        seen.add(u)
        tick()
        r = req(session, u, timeout=timeout)
        if r is None or r.status_code != 200:
            continue
        if up.urlparse(u).query and u not in pages:
            pages.append(u)
        ct = r.headers.get("Content-Type", "").lower()
        if "html" not in ct:
            continue
        body = r.text or ""
        if u not in pages:
            pages.append(u)
        for m in FORM_RE.finditer(body):
            ftag = m.group(0)
            action = re.search(r'action\s*=\s*["\']([^"\']*)', ftag, re.I)
            method = (re.search(r'method\s*=\s*["\']?(\w+)', ftag, re.I) or [None, "GET"])[1].upper()
            target = _normalize(action.group(1) if action else u, origin) or u
            fields = {}
            for tag in INPUT_RE.findall(ftag):
                nm = re.search(r'name\s*=\s*["\']([^"\']+)', tag, re.I)
                if not nm:
                    continue
                vl = re.search(r'value\s*=\s*["\']([^"\']*)', tag, re.I)
                typ = re.search(r'type\s*=\s*["\']([^"\']+)', tag, re.I)
                if typ and typ.group(1).lower() in ("submit", "button", "image"):
                    continue
                fields[nm.group(1)] = vl.group(1) if vl else ""
            if fields:
                forms.append({"method": method, "action": target, "fields": fields})
        if depth < max_depth:
            for m in re.finditer(r'href\s*=\s*["\']([^"\']+)', body, re.I):
                n = _normalize(m.group(1), origin)
                if n and n not in seen:
                    queue.append((n, depth + 1))
    urls_with_q = [u for u in pages if up.urlparse(u).query]
    log(f"Crawler: {len(pages)} halaman, {len(forms)} form, {len(urls_with_q)} URL berparameter", "cyan")
    return {"pages": pages, "forms": forms, "urls_with_query": urls_with_q}


def injection_targets(root, session, start_url, openapi=None, timeout=10, limit=24, extra=None):
    """Gabungkan semua sumber parameter -> daftar URL siap diuji injeksi."""
    set_module("targets")
    targets = []
    seen = set()

    def add(u, param, kind):
        if not u or not param or not PARAM_HINT.match(param):
            return
        key = (u.split("?")[0], param, kind)
        if key in seen:
            return
        seen.add(key)
        targets.append({"url": u, "param": param, "kind": kind})

    c = crawl(start_url, session, timeout=timeout)
    sm = harvest_sitemap(root, session, timeout=timeout)
    if sm:
        c["pages"].extend(sm)
        c["urls_with_query"].extend([u for u in sm if "?" in u])
    for u in c["urls_with_query"]:
        for name, (val, src) in extract_params(u):
            add(u, name, src)
    for f in c["forms"]:
        for name in f["fields"]:
            add(f["action"], name, "form-" + f["method"].lower())
    for raw in [
        "id", "q", "s", "search", "page", "lang", "cat", "category", "slug",
        "user", "file", "path", "name", "template", "redirect", "url", "callback",
        "sort", "order", "filter", "ref", "doc", "item",
    ]:
        add(f"{root}/?{raw}=1", raw, "common")
    if openapi and openapi.get("params"):
        for p, pname, loc, meth in openapi["params"]:
            if loc in ("path", "query", "body", "form"):
                add(root + p, pname, "openapi-" + loc)
    if extra:
        archived = [u for u in (extra.get("urls_with_query") or [])][:200]
        for u in archived:
            for name, (val, src) in extract_params(u):
                add(u, name, "archive")
        c["urls_with_query"].extend(archived)
        for ep in (extra.get("endpoints") or [])[:limit]:
            if not ep.startswith("/") or len(ep) > 120:
                continue
            for raw in ("id", "page", "q"):
                add(f"{root}{ep}?{raw}=1", raw, "archive")
        log(f"Wayharvest: {len(extra.get('urls') or [])} URL arsip -> "
            f"{len(targets)} kombinasi param", "cyan")
    log(f"Target injeksi: {len(targets)} kombinasi param", "cyan")
    return targets, c