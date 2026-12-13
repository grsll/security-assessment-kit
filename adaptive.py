"""Adaptive engine: deteksi tipe target (stack, auth, WAF, API-only) lalu
jalankan check spesifik yang relevan dan lewati yang tidak relevan."""
import re

from core import add_finding, log, req, set_module, tick

STACK_MARKERS = [
    ("wordpress", r"wp-content|wp-includes|wp-json"),
    ("nextjs", r"__NEXT_DATA__|_next/static|next-router-state-tree"),
    ("react-spa", r"data-reactroot|__REACT_DEVTOOLS|react\.production"),
    ("laravel", r"laravel_session|XSRF-TOKEN|laravel-"),
    ("spring", r"Whitelabel Error Page|springframework|\.actuator"),
    ("django", r"csrfmiddlewaretoken|__admin__|django"),
    ("flask", r"werkzeug|flask"),
    ("express", r"X-Powered-By.*express|__express"),
    ("magento", r"Magento"),
    ("prestashop", r"prestashop"),
    ("opencart", r"opencart"),
    ("drupal", r"drupal-settings-json|/sites/default/"),
    ("joomla", r"/media/jui/|Joomla!"),
    ("woocommerce", r"woocommerce|wc-ajax"),
    ("ghost", r"ghost-sdk|content/ghost"),
    ("shopify", r"cdn\.shopify"),
    ("squarespace", r"squarespace"),
    ("wix", r"wix\.static"),
]

AUTH_COOKIE_RE = re.compile(r"(sessionid|phpsessid|jsessionid|laravel_session|asp\.net_sessionid|connect\.sid|railscard)", re.I)
AUTH_BEARER_RE = re.compile(r"Bearer\s|Authorization.*Bearer|getToken\(|localStorage\.[sg]etItem\([^)]*[Tt]oken", re.I)

WAF_MARKERS = {"cloudflare": r"cf-ray|cf-mitigated|__cfduid", "aws": r"x-amzn-requestid|aws waf",
               "akamai": r"akamaighost", "sucuri": r"sucuri|cloudproxy",
               "incapsula": r"x-iinfo|incapsula", "wordfence": r"wordfence"}


def build_profile(url, session, resp, timeout=10):
    """Bangun profil target dari respons root + opsi probe ringan."""
    set_module("adaptive")
    prof = {"stacks": [], "auth": "unknown", "html": False, "api_only": False,
            "ratelimit": False, "waf": None, "tls": url.startswith("https")}
    if resp is None:
        return prof
    h = {k.lower(): v for k, v in resp.headers.items()}
    body = (resp.text or "")[:120000]
    prof["html"] = "<html" in body.lower() or "<!doctype" in body.lower()
    prof["api_only"] = not prof["html"] and ("json" in h.get("content-type", "") or body[:1] in ("{", "["))
    for name, pat in STACK_MARKERS:
        if re.search(pat, body, re.I):
            prof["stacks"].append(name)
    if "x-powered-by" in h and "php" in h["x-powered-by"].lower():
        prof["stacks"].append("php")
    hdr_blob = " ".join(f"{k}:{v}" for k, v in h.items())
    for w, pat in WAF_MARKERS.items():
        if re.search(pat, hdr_blob, re.I):
            prof["waf"] = w
            break
    if not prof["waf"] and "wordpress" in prof["stacks"]:
        for w in ("wordfence", "sucuri"):
            if re.search(WAF_MARKERS[w], body, re.I):
                prof["waf"] = w
                break
    prof["ratelimit"] = any(k in h for k in ("x-ratelimit-limit", "ratelimit-limit", "x-ratelimit-remaining"))
    cookies = h.get("set-cookie", "")
    if AUTH_COOKIE_RE.search(cookies):
        prof["auth"] = "cookie"
    elif AUTH_BEARER_RE.search(body):
        prof["auth"] = "bearer"
    elif h.get("www-authenticate", "").lower().startswith("basic"):
        prof["auth"] = "basic"
    if not prof["stacks"] and prof["html"]:
        prof["stacks"].append("generic-html")
    if not prof["stacks"] and prof["api_only"]:
        prof["stacks"].append("api-only")
    log(f"Profil target: {', '.join(prof['stacks']) or '?'} | auth={prof['auth']} | "
        f"ratelimit={'ya' if prof['ratelimit'] else 'tidak'} | waf={prof['waf'] or '-'}", "cyan")
    return prof


def _gen_version(body):
    m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I)
    return m.group(1).strip() if m else None


def run_adaptive(root, session, prof, resp=None, timeout=10):
    set_module("adaptive")
    if not prof:
        return
    stacks = set(prof["stacks"])
    body = (resp.text if resp is not None else "") or ""

    gen = _gen_version(body)
    if gen and re.search(r"\d+\.\d+", gen):
        add_finding("LOW", "Versi CMS/plugin bocor (meta generator)",
                    f"generator: {gen[:90]}", "/",
                    confidence="confirmed" if re.search(r"\d+\.\d+", gen) else "suspected")

    if "wordpress" in stacks:
        r = req(session, root + "/xmlrpc.php", method="POST",
                data=b"<?xml version='1.0'?><methodCall><methodName>system.listMethods</methodName></methodCall>",
                headers={"Content-Type": "text/xml"}, timeout=timeout)
        if r is not None and r.status_code == 200 and "methodResponse" in (r.text or ""):
            add_finding("MEDIUM", "XML-RPC aktif (POST)",
                        "system.listMethods OK -> amplifikasi brute-force & pingback SSRF",
                        "/xmlrpc.php", confidence="confirmed")
        r2 = req(session, root + "/xmlrpc.php", data=b"<?xml version='1.0'?><methodCall><methodName>pingback.ping</methodName></methodCall>",
                 headers={"Content-Type": "text/xml"}, timeout=timeout)
        if r2 is not None and r2.status_code == 200 and "faultString" in (r2.text or "") and "not found" not in (r2.text or "").lower():
            add_finding("MEDIUM", "pingback.ping tersedia",
                        "metode ada -> kandidat SSRF via pingback (perlu verifikasi)",
                        "/xmlrpc.php", confidence="suspected")
        r3 = req(session, root + "/wp-json/", timeout=timeout)
        if r3 is not None and r3.status_code == 200 and "json" in r3.headers.get("Content-Type", "").lower():
            try:
                import json as _json
                data = _json.loads(r3.text)
                ns = data.get("namespaces", [])
                if ns:
                    add_finding("MEDIUM", "REST API namespace terekspos",
                                f"{len(ns)} namespace: {', '.join(ns[:12])}",
                                "/wp-json/", confidence="confirmed")
            except Exception:
                pass
        r4 = req(session, root + "/?author=1", allow_redirects=True, timeout=timeout)
        if r4 is not None and r4.status_code == 200 and "/author/" in (r4.url or ""):
            add_finding("LOW", "WP user enumeration", f"Author ID 1 -> {r4.url}", "/?author=1")

    if "laravel" in stacks:
        for p in ("/_ignition/health", "/_ignition/scripts", "/telescope/requests"):
            r = req(session, root + p, timeout=timeout)
            if r is not None and r.status_code == 200:
                sev = "CRITICAL" if "ignition" in p else "MEDIUM"
                add_finding(sev, "Laravel debug/ignition terekspos", f"{p} -> {r.status_code}", p, confidence="confirmed")

    if "spring" in stacks:
        for p in ("/actuator", "/actuator/health", "/actuator/env", "/actuator/heapdump", "/env"):
            tick()
            r = req(session, root + p, timeout=timeout)
            if r is None:
                continue
            txt = (r.text or "")[:400]
            if r.status_code == 200 and ("_links" in txt or "status" in txt or "heap" in txt or p.endswith("health")):
                sev = "CRITICAL" if p.endswith(("env", "heapdump")) else "HIGH"
                add_finding(sev, "Spring Actuator terekspos",
                            f"{p} -> {r.status_code}: {txt[:80]}", p, confidence="confirmed")

    if "django" in stacks:
        r = req(session, root + "/admin/", allow_redirects=False, timeout=timeout)
        if r is not None and r.status_code in (200, 302) and "login" in (r.headers.get("Location", "") + (r.text or "")[:500]).lower():
            add_finding("LOW", "Django admin terekspos", f"/admin/ -> {r.status_code}", "/admin/", confidence="suspected")

    if "flask" in stacks:
        r = req(session, root + "/console", timeout=timeout)
        if r is not None and r.status_code == 200 and "debugger" in (r.text or "").lower():
            add_finding("CRITICAL", "Flask debugger aktif", "/console -> Werkzeug debugger (RCE)", "/console", confidence="confirmed")

    if prof["auth"] == "cookie":
        add_finding("INFO", "Auth via cookie", "CSRF relevan untuk aksi yang mengubah state", confidence="confirmed")
    if prof["auth"] == "bearer" and prof["html"]:
        add_finding("INFO", "Auth Bearer (SPA)", "CSRF umumnya tidak berlaku; fokus ke XSS->token", confidence="confirmed")
    if prof["ratelimit"]:
        log("Adaptive: header rate-limit terdeteksi -> modul XFF bypass prioritas", "cyan")
    if prof["waf"]:
        add_finding("INFO", "WAF aktif", f"{prof['waf']} -> antisipasi filter payload", confidence="suspected")
    if prof["api_only"]:
        log("Adaptive: API-only (tanpa HTML) -> lewati check form/CSRF/mixed-content", "yellow")