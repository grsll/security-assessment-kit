"""Web cache: deteksi lapisan cache, cache deception, dan cache poisoning."""
import random
import re
import string

from core import add_finding, log, req, set_module, tick

CACHE_HDRS = ("x-cache", "cf-cache-status", "x-varnish", "age", "x-proxy-cache",
              "x-served-by", "x-fastly-request-id", "x-cdn", "via", "x-cache-status")
CACHEABLE_CC = re.compile(r"(?i)(public|max-age=\d{2,}|s-maxage=\d+)")
UNKEYED_HEADERS = ("X-Forwarded-Host", "X-Host", "X-Forwarded-Server",
                   "X-Original-Host", "X-Forwarded-Prefix", "X-Forwarded-Scheme",
                   "X-Forwarded-Proto")
SENSITIVE_MARK = re.compile(r'(?i)("email"|"token"|"nisn"|"nik"|"password"|"saldo"|'
                            r'"balance"|"api_key"|csrf|session)')


def _hdr(r):
    return {k.lower(): v for k, v in (r.headers.items() if r is not None else [])}


def detect_layer(root, session, timeout=10):
    """Apakah ada lapisan cache di depan origin?"""
    set_module("cache")
    tick()
    r = req(session, f"{root}/?vulnex_cache={'%d' % random.randint(1000, 9999)}", timeout=timeout)
    if r is None:
        return None
    h = _hdr(r)
    markers = [k for k in CACHE_HDRS if k in h]
    cacheable = bool(CACHEABLE_CC.search(h.get("cache-control", "")))
    if markers or cacheable:
        add_finding("INFO", "Lapisan cache terdeteksi",
                    f"header: {', '.join(markers) or 'cache-control'} "
                    f"(cache-control: {h.get('cache-control', '-')})", "/",
                    confidence="confirmed")
        return {"markers": markers, "cacheable": cacheable}
    log("Cache: tidak ada lapisan cache terlihat", "green")
    return None


def deception(root, session, protected_paths, timeout=10):
    """Path sensitif + ekstensi statis -> apakah di-cache dan membocorkan data."""
    set_module("cache")
    paths = protected_paths or ["/api/auth/me", "/api/dashboard", "/admin", "/api/user"]
    hit = False
    for p in paths[:4]:
        for ext in (".css", ".js", ".png"):
            tick()
            u = f"{root}{p.rstrip('/')}/vulnex{ext}"
            r = req(session, u, timeout=timeout)
            if r is None or r.status_code != 200:
                continue
            ct = (r.headers.get("Content-Type") or "").lower()
            body = r.text or ""
            if "json" not in ct and "<html" not in body.lower():
                continue
            h = _hdr(r)
            cached = any(k in h for k in CACHE_HDRS) or bool(CACHEABLE_CC.search(h.get("cache-control", "")))
            sensitive = bool(SENSITIVE_MARK.search(body))
            if cached and sensitive:
                add_finding("HIGH", "Cache deception (data sensitif ter-cache)",
                            f"{u} -> {r.status_code} {ct.split(';')[0]}, cacheable & berisi data sensitif",
                            p, confidence="confirmed", proof={"url": u})
                hit = True
            elif cached:
                add_finding("MEDIUM", "Cache deception kandidat",
                            f"{u} -> {r.status_code} dengan header cache", p, confidence="suspected",
                            proof={"url": u})
                hit = True
            break
    if not hit:
        log("Cache deception: tidak terdeteksi", "green")
    return hit


def poisoning(root, session, timeout=10):
    """Header unkeyed yang tercermin ke respons (cache poisoning)."""
    set_module("cache")
    marker = "vulnexcache" + "".join(random.choices(string.ascii_lowercase, k=6)) + ".example"
    hit = False
    for hdr in UNKEYED_HEADERS:
        tick()
        r = req(session, root + "/", headers={hdr: marker}, timeout=timeout)
        if r is None:
            continue
        blob = (r.text or "") + str(r.headers)
        if marker in blob:
            add_finding("MEDIUM", "Cache poisoning kandidat (header unkeyed)",
                        f"`{hdr}` tercermin pada respons — berpotensi mencemari cache",
                        "/", confidence="suspected", proof={"header": hdr})
            hit = True
    tick()
    r = req(session, root + "/", headers={"X-Forwarded-Scheme": "http"}, timeout=timeout)
    if r is not None and r.status_code in (301, 302):
        loc = r.headers.get("Location", "")
        if loc.startswith("http://"):
            add_finding("LOW", "Scheme poisoning (X-Forwarded-Scheme)",
                        f"redirect ke {loc[:60]} — bisa memaksa downgrade bila ter-cache",
                        "/", confidence="suspected")
            hit = True
    if not hit:
        log("Cache poisoning: tidak ada header unkeyed tercermin", "green")
    return hit