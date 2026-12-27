import concurrent.futures as cf
import json
import re
import socket
import ssl
import string
import random

from urllib.parse import urlparse

from core import add_finding, log, profile_extra, req, tick, console, UA, is_soft404
from data import (
    API_KEY_PATTERNS, BACKUP_EXTS, BACKUP_FILES, DIR_WORDS, PORTS, PORT_NAME,
    SENSITIVE_PATHS, SERVICE_PROBES, SUBDOMAINS, WAF_SIG,
)


def absurl(base, path):
    p = urlparse(base)
    if path.startswith("//"):
        return p.scheme + ":" + path
    return p.scheme + "://" + p.netloc + (path if path.startswith("/") else "/" + path)


def check_security_headers(url, session):
    r = req(session, url, timeout=10)
    if r is None:
        log("Tidak bisa fetch halaman utama", "red")
        return None
    h = {k.lower(): v for k, v in r.headers.items()}
    checks = [
        ("strict-transport-security", "MEDIUM", "HSTS tidak diatur"),
        ("content-security-policy", "MEDIUM", "CSP tidak diatur (risiko XSS)"),
        ("x-content-type-options", "LOW", "X-Content-Type-Options hilang (MIME sniffing)"),
        ("referrer-policy", "LOW", "Referrer-Policy hilang"),
        ("permissions-policy", "LOW", "Permissions-Policy hilang"),
    ]
    _hdr_fixes = {
        "strict-transport-security": "Tambahkan header Strict-Transport-Security: max-age=31536000; includeSubDomains.",
        "content-security-policy": "Terapkan Content-Security-Policy yang ketat untuk membatasi sumber script/style.",
        "x-content-type-options": "Tambahkan header X-Content-Type-Options: nosniff.",
        "referrer-policy": "Tambahkan header Referrer-Policy: strict-origin-when-cross-origin.",
        "permissions-policy": "Tambahkan header Permissions-Policy untuk membatasi fitur browser.",
    }
    for k, sev, msg in checks:
        if k not in h:
            if k == "strict-transport-security" and urlparse(url).scheme != "https":
                continue
            add_finding(sev, msg, f"Header `{k}` tidak ada pada respons", urlparse(url).path or "/", fix=_hdr_fixes.get(k, ""))
    if "x-powered-by" in h:
        add_finding("INFO", "Info teknologi bocor", f"X-Powered-By: {h['x-powered-by']}")
    if "server" in h and re.search(r"\d", h["server"]):
        add_finding("LOW", "Versi server bocor", f"Server: {h['server']}")

    csp = h.get("content-security-policy", "")
    if csp:
        weak = []
        if "unsafe-inline" in csp:
            weak.append("unsafe-inline")
        if "unsafe-eval" in csp:
            weak.append("unsafe-eval")
        if re.search(r"script-src[^;]*\*", csp):
            weak.append("wildcard script-src")
        if "data:" in csp:
            weak.append("data:")
        if weak:
            add_finding("MEDIUM", "CSP lemah", "Mengandung: " + ", ".join(weak), urlparse(url).path or "/",
                        fix="Hapus 'unsafe-inline'/'unsafe-eval'/wildcard dari CSP dan gunakan nonce atau hash.")
        else:
            log("CSP tampak ketat", "green")

    for c in r.cookies:
        rest = {k.lower(): v for k, v in (c._rest or {}).items()}
        flags = []
        if "httponly" not in rest:
            flags.append("HttpOnly")
        if "samesite" not in rest:
            flags.append("SameSite")
        if urlparse(url).scheme == "https" and not c.secure:
            flags.append("Secure")
        if flags:
            add_finding("LOW", "Cookie tanpa flag keamanan", f"Cookie `{c.name}` miss: {', '.join(flags)}")
        if re.match(r"^(PHPSESSID|JSESSIONID|ASP\.NET_SessionId|sessionid)$", c.name, re.I) and len(c.value) < 16:
            add_finding("LOW", "Session ID terlalu pendek", f"Panjang {len(c.value)} char -> bisa ditebak", urlparse(url).path)

    if urlparse(url).scheme == "http":
        r2 = req(session, url.replace("http://", "https://", 1), timeout=8)
        if r2 is not None:
            add_finding("INFO", "HTTPS tersedia", "Host membalas HTTPS — gunakan https://")
        else:
            add_finding("MEDIUM", "Tanpa HTTPS", "Tidak ada endpoint HTTPS")
    return r


def analyze_html(url, session, resp):
    if resp is None:
        return
    body = resp.text
    comments = re.findall(r"<!--(.*?)-->", body, re.S)
    interesting = [c.strip()[:200] for c in comments if re.search(r"(?i)pass|todo|fixme|key|secret|token|admin|debug|password", c)]
    if interesting:
        add_finding("MEDIUM", "Komentar HTML sensitif", " | ".join(interesting[:3])[:300], urlparse(url).path)

    for pat, name in API_KEY_PATTERNS:
        mm = re.search(pat, body)
        if mm:
            add_finding("CRITICAL", "Kunci API rahasia di JavaScript", f"{name}: {mm.group(0)[:60]}", urlparse(url).path)

    forms = re.findall(r"<form[^>]*>.*?</form>", body, re.I | re.S)
    for f in forms:
        if re.search(r"method=[\"']?post", f, re.I) and not re.search(r"(csrf|nonce|authenticity_token|_token|__requestverificationtoken)", f, re.I):
            action = re.search(r"action=[\"']([^\"']*)", f, re.I)
            add_finding("MEDIUM", "CSRF tanpa token proteksi", "Form POST tanpa anti-CSRF token", action.group(1) if action else "inline")
            break

    js_urls = []
    for u in re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", body, re.I)[:15]:
        full = u if u.startswith("http") else absurl(url, u)
        if urlparse(full).netloc in ("", urlparse(url).netloc):
            js_urls.append(full)
    scan_js_files(url, session, js_urls)
    check_source_maps(session, js_urls)


def scan_js_files(url, session, js_urls, timeout=8):
    for u in js_urls[:12]:
        r = req(session, u, timeout=timeout)
        if r is None or r.status_code != 200:
            continue
        tick()
        text = r.text[:400000]
        for pat, name in API_KEY_PATTERNS:
            mm = re.search(pat, text)
            if mm:
                add_finding("CRITICAL", "Kunci API rahasia di JavaScript", f"{name}: {mm.group(0)[:70]}", urlparse(u).path)
                break
        hidden = set(re.findall(r"[\"'](/[a-zA-Z0-9_\-/]{3,60})[\"']", text))
        intp = [h for h in hidden if re.search(r"(?i)admin|internal|debug|private|manage|console|upload|import", h)]
        if intp:
            add_finding("LOW", "Endpoint tersembunyi di JS", ", ".join(sorted(intp)[:10]), urlparse(u).path)
        for m in re.finditer(r"localStorage\.(?:setItem|getItem)\(\s*(?:[\"']([^\"']+)[\"']|([a-zA-Z_$][\w$]*))\s*,\s*([^)]{0,120})\)", text):
            k = m.group(1) or m.group(2) or ""
            v = m.group(3) or ""
            if re.search(r"(?i)token|jwt|auth|session", k) or v.startswith("eyJ") or re.search(r"(?i)\b\w*\.token\b", v):
                add_finding("MEDIUM", "JWT disimpan di localStorage", f"localStorage.setItem({k}, *.token) -> 1 XSS = token dicuri", urlparse(u).path, confidence="confirmed")
                break


ENDPOINT_RE = re.compile(r"""["'`](/api/[A-Za-z0-9_./?=&${}\-]{2,90})["'`]""")
ENDPOINT_BARE_RE = re.compile(r"""(/api/[A-Za-z0-9_./\-]{2,90})""")


def harvest_endpoints(url, session, max_js=25, timeout=8):
    """Panen endpoint API dari HTML + semua bundle JS (bukan cuma wordlist)."""
    r = req(session, url, timeout=timeout)
    if r is None:
        return []
    page = r.text or ""
    js_urls = []
    for u in re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", page, re.I)[:max_js]:
        full = u if u.startswith("http") else absurl(url, u)
        if urlparse(full).netloc in ("", urlparse(url).netloc):
            js_urls.append(full)
    blobs = [page]
    for u in js_urls:
        rr = req(session, u, timeout=timeout)
        if rr is not None and rr.status_code == 200:
            blobs.append(rr.text[:600000])
    eps = set()
    for blob in blobs:
        for m in ENDPOINT_RE.finditer(blob):
            eps.add(m.group(1))
        for m in ENDPOINT_BARE_RE.finditer(blob):
            e = m.group(1).rstrip(".,)")
            if len(e) < 90 and not re.search(r"\.(js|css|map|png|jpg|svg|webp|woff)$", e):
                eps.add(e)
    eps = sorted(e for e in eps if " " not in e and "${" not in e)
    log(f"Harvest endpoint dari JS/HTML: {len(eps)}", "cyan")
    return eps


def check_source_maps(session, js_urls):
    for u in js_urls[:8]:
        r = req(session, u + ".map", timeout=8)
        if r is not None and r.status_code == 200 and "sourcesContent" in r.text[:200000]:
            add_finding("MEDIUM", "Source map (.map) terekspos", "Source frontend bisa direkonstruksi", urlparse(u + ".map").path)
            return


def robots_sitemap(root, session):
    for p in ("/robots.txt", "/sitemap.xml"):
        r = req(session, root + p)
        if r is not None and r.status_code == 200 and r.text:
            interesting = []
            for line in r.text.splitlines():
                if line.strip().lower().startswith(("disallow:", "allow:")):
                    path = line.split(":", 1)[1].strip()
                    if path and path != "/":
                        interesting.append(path)
            if interesting:
                add_finding("INFO", f"Daftar path di {p}", ", ".join(interesting[:15]))
            if p == "/robots.txt" and re.search(r"(?i)admin|backup|private|staging", r.text):
                add_finding("LOW", "robots.txt mengekspos path sensitif", "Ada path admin/backup", p)


def tech_fingerprint(url, session, resp=None):
    r = resp or req(session, url)
    if r is None:
        return {}
    techs = set()
    h = {k.lower(): v for k, v in r.headers.items()}
    server = h.get("server", "").lower()
    for k in ("nginx", "apache", "iis", "litespeed", "openresty", "gunicorn", "uvicorn", "tomcat", "jetty", "cloudflare"):
        if k in server:
            techs.add(k)
    xp = h.get("x-powered-by", "").lower()
    for k in ("php", "asp.net", "express", "laravel", "django", "rails", "spring", "tomcat", "next.js"):
        if k in xp:
            techs.add(k)
    body = r.text[:80000]
    pats = {
        "WordPress": r"wp-content|wp-includes", "Joomla": r"/media/jui/|Joomla!",
        "Drupal": r"drupal-settings-json|/sites/default/", "Laravel": r"XSRF-TOKEN|laravel_session",
        "React": r"__NEXT_DATA__|react", "Vue": r"__vue__|data-v-",
        "Angular": r"ng-version|angular", "jQuery": r"jquery", "Bootstrap": r"bootstrap",
        "Google Analytics": r"google-analytics|gtag", "Vite": r"__vite",
        "Django": r"csrfmiddlewaretoken", "Flask": r"werkzeug",
        "Magento": r"Magento", "PrestaShop": r"prestashop", "OpenCart": r"opencart",
        "WooCommerce": r"woocommerce", "Shopify": r"cdn.shopify",
        "Spring": r"Whitelabel Error Page|springframework", "ASP.NET": r"__VIEWSTATE|ASP.NET",
    }
    for name, pat in pats.items():
        if re.search(pat, body, re.I):
            techs.add(name)
    if re.search(r"wp-content", body, re.I):
        rwp = req(session, url.split("?")[0].rstrip("/") + "/wp-json/")
        if rwp is not None and rwp.status_code == 200:
            techs.add("WordPress REST API aktif")
    if techs:
        add_finding("INFO", "Fingerprint teknologi", ", ".join(sorted(techs)))
    return {"tech": sorted(techs)}


def check_host_header(url, session, timeout=8):
    host = "vulnex-scan-attacker.example"
    try:
        r = session.get(url, headers={"X-Forwarded-Host": host, "Forwarded": f"host={host}"}, timeout=timeout, verify=False)
        if r is not None and host in r.text:
            add_finding("MEDIUM", "Host header injection", "X-Forwarded-Host dipantulkan -> password/cache poisoning")
            return
        r2 = session.get(url, headers={"Host": host}, timeout=timeout, verify=False, allow_redirects=False)
        if r2 is not None and host in r2.text:
            add_finding("MEDIUM", "Host header injection", "Host header langsung dipantulkan")
    except Exception:
        pass


def check_mixed_content(url, session, resp):
    if urlparse(url).scheme != "https" or resp is None:
        return
    insecure = re.findall(r"(?:src|href)=[\"'](http://[^\"']+)[\"']", resp.text, re.I)
    insecure = [u for u in insecure if not re.match(r"http://\(?\d", u) and not re.search(r"\.(?:js|css|png|jpe?g|gif|svg|webp|woff2?|ttf|ico|json|xml)(?:\?|$)", u, re.I)]
    if insecure:
        add_finding("MEDIUM", "Mixed content", f"{len(insecure)} resource HTTP di halaman HTTPS (contoh: {insecure[0][:80]})", confidence="confirmed")
    elif re.findall(r"(?:src|href)=[\"'](http://[^\"']+)[\"']", resp.text, re.I):
        log("Mixed content: hanya link non-resource (telepon) — diabaikan", "green")


def check_tor_like_404(url, session):
    from core import set_soft404, SOFT404
    fake = url.split("?")[0].rstrip("/") + "/nonexistent_" + "".join(random.choices(string.ascii_lowercase, k=12))
    r = req(session, fake)
    if r is None:
        return False
    if r.status_code == 200:
        set_soft404(len(r.content or b""), sig=(r.text or "")[:300])
        add_finding("INFO", "Soft-404 terdeteksi",
                    f"Path acak balas 200 ({len(r.content or b'')}B) — path brute & bypass difilter otomatis")
        return True
    if r.status_code in (404, 403, 405, 410):
        set_soft404(0, sig="")
    return False


def check_upload_forms(url, session, timeout=10):
    r = req(session, url, timeout=timeout)
    if r is None:
        return
    for m in re.finditer(r"<form[^>]*>", r.text, re.I | re.S):
        tag = m.group(0)
        if "multipart/form-data" in tag.lower() or re.search(r'action=["\'][^"\']*upload', tag, re.I):
            action = re.search(r'action=["\']([^"\']*)', tag, re.I)
            add_finding("MEDIUM", "Form upload terdeteksi", "Upload multipart — uji unrestricted upload", action.group(1) if action else "inline")
            return
    for p in ("/upload", "/uploader.php", "/upload.php", "/fileupload", "/media/upload", "/api/upload"):
        rr = req(session, url.split("?")[0].rstrip("/") + p, allow_redirects=False, timeout=timeout)
        if rr is not None and rr.status_code in (200, 405) and "multipart" in (rr.text or "").lower():
            add_finding("MEDIUM", "Form upload terdeteksi", f"HTTP {rr.status_code}", p)
            return
    log("Upload form: tidak terdeteksi", "green")


# ---------------- ports ----------------

def banner_grab(host, port, timeout=2.0):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            probe = SERVICE_PROBES.get(port)
            try:
                if probe:
                    s.sendall(probe)
                data = s.recv(1024)
                if not data and not probe:
                    s.sendall(b"\r\n")
                    data = s.recv(1024)
                return data or b""
            except Exception:
                return b""
    except Exception:
        return b""


def port_scan(host, ports=None, threads=200, timeout=1.5):
    ports = ports or PORTS
    open_ports = []

    def probe(p):
        tick()
        try:
            with socket.create_connection((host, p), timeout=timeout):
                return p
        except Exception:
            return None

    with cf.ThreadPoolExecutor(max_workers=threads) as ex:
        for res in ex.map(probe, ports):
            if res:
                open_ports.append(res)
    open_ports.sort()
    for p in open_ports:
        name = PORT_NAME.get(p, "?")
        banner = banner_grab(host, p)
        handle_service(p, name, banner)
    if not open_ports:
        log("Tidak ada port umum yang terbuka", "yellow")
    return open_ports


def handle_service(p, name, banner):
    tick()
    bstr = banner.decode("latin-1", "ignore").replace("\r", " ").replace("\n", " ")[:120]
    if p == 6379:
        if "+PONG" in bstr or "+ERR" in bstr or "PONG" in bstr:
            add_finding("CRITICAL", "Service Redis terbuka", f"Tanpa auth — PONG diterima. {bstr}", f"tcp/{p}")
        else:
            log(f"Port {p} ({name}) terbuka", "cyan")
    elif p == 11211:
        if "STAT" in bstr:
            add_finding("HIGH", "Redis/Memcached tanpa auth", f"stats diterima: {bstr[:60]}", f"tcp/{p}")
    elif p == 9200:
        if re.search(r"indices|yellow|epoch|hits", bstr):
            add_finding("CRITICAL", "Elasticsearch terbuka", "API tanpa auth — dump via /_search", f"tcp/{p}")
    elif p == 2375:
        if "Version" in bstr:
            add_finding("CRITICAL", "Docker API terbuka", "Kontainer bisa diambil alih via /containers/create", f"tcp/{p}")
    elif p == 10250:
        log(f"Port {p} ({name}) terbuka — cek /pods", "yellow")
    elif p == 3306:
        if bstr:
            add_finding("LOW", "MySQL banner", bstr, f"tcp/{p}")
        else:
            log(f"Port {p} ({name}) terbuka", "cyan")
    elif p == 27017:
        if b"\x00" in banner[:4] or "ismaster" in bstr.lower():
            add_finding("HIGH", "MongoDB terbuka", "Handshake diterima — cek auth: mongosh --host target", f"tcp/{p}")
    elif p == 21:
        if "230" in bstr or "anonymous" in bstr.lower():
            add_finding("HIGH", "FTP anonymous login", bstr, f"tcp/{p}")
        else:
            log(f"Port {p} (FTP) banner: {bstr[:50]}", "cyan")
    elif p == 25:
        if bstr:
            add_finding("INFO", "SMTP terbuka", f"Banner: {bstr[:80]} — uji open relay dengan swaks", f"tcp/{p}")
    elif p == 22:
        log(f"Port {p} (SSH) banner: {bstr[:50]}", "cyan")
    elif p == 23:
        add_finding("HIGH", "Telnet terbuka", "Protokol plaintext", f"tcp/{p}")
    elif p == 445:
        add_finding("MEDIUM", "SMB terbuka", "Cek EternalBlue/MS17-010 & share enumeration", f"tcp/{p}")
    elif p == 3389:
        add_finding("MEDIUM", "RDP terbuka", "Cek BlueKeep (CVE-2019-0708) & brute force", f"tcp/{p}")
    elif p == 5900:
        add_finding("MEDIUM", "VNC terbuka", "Cek auth VNC (bisa tanpa password)", f"tcp/{p}")
    elif p in (2082, 2083, 2086, 2087, 2096):
        add_finding("LOW", "cPanel/WHM port terbuka", "Target brute-force panel", f"tcp/{p}")
    elif p in (9418,):
        add_finding("MEDIUM", "Git daemon (9418) terbuka", "Ambil repo: git clone git://target/repo", f"tcp/{p}")
    elif p == 23:
        pass
    else:
        log(f"Port {p} ({name}) terbuka" + (f" — {bstr[:50]}" if bstr else ""), "cyan")



def passive_subdomains(d, t=15):
    try:
        import json, urllib.request, urllib.parse
        url = "https://crt.sh/?q=%25." + urllib.parse.quote(d) + "&output=json"
        req = urllib.request.Request(url, headers={"User-Agent": "vulnex/3.0"})
        with urllib.request.urlopen(req, timeout=t) as r:
            rows = json.loads(r.read().decode("utf-8", "replace"))
        out = set()
        for row in rows:
            for name in row.get("name_value", "").splitlines():
                name = name.strip().lower().lstrip("*.")
                if name.endswith("." + d) and name != d:
                    out.add(name)
        return sorted(out)
    except Exception:
        return []


def subdomain_enum(domain, timeout=2.0, threads=60):
    found = []
    wildcard = False
    try:
        import random as _r
        rnd = "vulnex-%s.%s" % ("".join(_r.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(12)), domain)
        socket.getaddrinfo(rnd, None)
        wildcard = True
        add_finding("MEDIUM", "Wildcard DNS terdeteksi",
                    f"*.{domain} resolve semua -> enum subdomain perlu difilter IP", domain)
    except Exception:
        wildcard = False
    fake_ips = set()
    if wildcard:
        for probe_name in ("nonexistent-a", "nonexistent-b"):
            try:
                for info in socket.getaddrinfo(f"{probe_name}.{domain}", None):
                    fake_ips.add(info[4][0])
            except Exception:
                pass

    def probe(sub):
        tick()
        name = f"{sub}.{domain}"
        try:
            ips = socket.getaddrinfo(name, None)
            return (name, ips[0][4][0] if ips else "?")
        except Exception:
            return None

    all_subs = list(set(SUBDOMAINS) | set(passive_subdomains(domain)))
    import async_engine
    found = async_engine.dns_enum(domain, all_subs, concurrency=threads)
    if not found:
        with cf.ThreadPoolExecutor(max_workers=threads) as ex:
            for out in ex.map(probe, all_subs):
                if out:
                    found.append(out)
    if wildcard and fake_ips:
        before = len(found)
        found = [(n, i) for n, i in found if i not in fake_ips]
        dropped = before - len(found)
        if dropped:
            log(f"Wildcard DNS: {dropped} subdomain dibuang (resolve wildcard)", "yellow")
    for name, ip in found:
        priv = ip.startswith(("10.", "192.168.", "127.", "169.254.")) or ip.startswith("172.")
        add_finding("LOW" if priv else "INFO", "Subdomain hidup ditemukan", f"{name} -> {ip}" + (" (IP privat!)" if priv else ""))
    if found:
        add_finding("INFO", "Ringkasan subdomain", f"{len(found)} subdomain hidup: " + ", ".join(n.split('.')[0] for n, _ in found[:12]))
    check_subdomain_takeover(found)
    return found


TAKEOVER_SIGNS = [
    (r"github\.io", "There isn't a GitHub Pages site here"),
    (r"herokuapp\.com", "No such app"),
    (r"azurewebsites\.net", "Error 404 - Web app not found"),
    (r"amazonaws\.com|s3", "NoSuchBucket"),
    (r"wordpress\.com", "doesn't exist"),
    (r"netlify\.(app|com)", "Not Found - Request ID"),
    (r"bitbucket\.io", "Repository not found"),
]


def check_subdomain_takeover(found, timeout=6):
    if not found:
        return
    import subprocess
    for name, ip in found:
        try:
            r = subprocess.run(["getent", "hosts", name], capture_output=True, text=True, timeout=5)
            cname = ""
            try:
                out = subprocess.run(["dig", "+short", "CNAME", name], capture_output=True, text=True, timeout=5)
                cname = out.stdout.strip().splitlines()[0] if out.stdout.strip() else ""
            except Exception:
                pass
            rr = req(None, f"http://{name}/", timeout=timeout) if False else None
            import urllib.request
            body = ""
            try:
                with urllib.request.urlopen(f"http://{name}/", timeout=timeout) as resp:
                    body = resp.read(200000).decode("utf-8", "ignore")
            except Exception:
                pass
            for pat, sign in TAKEOVER_SIGNS:
                if re.search(pat, cname, re.I) and sign.lower() in body.lower():
                    add_finding("HIGH", "Subdomain takeover kandidat",
                                f"{name} -> CNAME {cname} menunjuk layanan tak terpakai ({sign[:40]})", name,
                                confidence="suspected")
                    break
        except Exception:
            continue


# ---------------- sensitive files ----------------

def scan_sensitive(root, session, threads=30, timeout=8):
    def probe(path):
        tick()
        try:
            r = session.get(root + path, timeout=timeout, allow_redirects=False, verify=False)
            ct = r.headers.get("Content-Type", "").lower()
            sample = ""
            if r.status_code == 200 and len(r.content) < 300000:
                try:
                    sample = r.text[:400]
                except Exception:
                    sample = ""
            if r.status_code == 403:
                return (path, 403, "", "", "")
            if r.status_code == 200 and ("text/html" not in ct or re.search(r"APP_KEY|DB_|PASSWORD|SECRET|AWS_|PRIVATE KEY|root:x:0:0", sample, re.I) or "index of" in sample.lower()):
                return (path, 200, ct, sample, str(len(r.content)))
            return None
        except Exception:
            return None

    results = []
    with cf.ThreadPoolExecutor(max_workers=threads) as ex:
        for out in ex.map(probe, SENSITIVE_PATHS):
            if out:
                results.append(out)
    blocked = [path for path, code, ct, sample, size in results if code == 403]
    for path, code, ct, sample, size in results:
        if code != 403:
            classify_sensitive(path, code, ct, sample)
    if blocked:
        add_finding("MEDIUM", "Proteksi akses (N path 403)",
                    f"{len(blocked)} path dibalas 403 (contoh: {', '.join(blocked[:5])})",
                    confidence="confirmed" if len(blocked) > 1 else "suspected")
    backup_probe(root, session, threads=threads, timeout=timeout)
    return results


def classify_sensitive(path, code, ct, sample):
    if code == 403:
        add_finding("LOW", "Path diblokir (403)", "Proteksi akses — nilai recon", path)
        return
    low = path.lower()
    if low.endswith("/.git/head"):
        add_finding("CRITICAL", "Repositori Git terekspos", "Bisa dump seluruh source code", path)
    elif ".env" in low:
        add_finding("CRITICAL", "File .env bocor", "APP_KEY, DB password, API key", path)
    elif re.search(r"id_rsa|\.ssh|credentials|\.pem|\.key|authorized_keys", low):
        add_finding("CRITICAL", "Kredensial/SSH key bocor", "Kunci privat ter-expose", path)
    elif sample and re.search(r"APP_KEY|BEGIN .*PRIVATE KEY|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}", sample):
        add_finding("CRITICAL", "Secret/kredensial dalam respons", "Pola secret dalam body", path)
    elif "phpinfo" in low or "info.php" in low:
        add_finding("HIGH", "Halaman phpinfo/info", "Konfigurasi server lengkap", path)
    elif "cgi-bin/.%2e" in low:
        if "root:x:0:0" in sample:
            add_finding("CRITICAL", "Apache path traversal (CVE-2021-41773/42013)", "Berhasil baca /etc/passwd", path)
    elif "eval-stdin" in low:
        add_finding("CRITICAL", "phpunit eval-stdin RCE", "Endpoint RCE known — POST kode PHP", path)
    elif low in ("/actuator/env", "/actuator/configprops", "/actuator/heapdump", "/actuator/mappings", "/actuator/beans", "/env"):
        add_finding("CRITICAL", "Spring Actuator ter-expose", "Env/heapdump bocorkan secret", path)
    elif low in ("/jmx-console/", "/invoker/jmxinvokerservlet", "/jmx-console/htmladaptor", "/web-console/"):
        add_finding("CRITICAL", "JBoss/JMX console terekspos", "Deploy WAR -> RCE", path)
    elif low in ("/manager/html", "/host-manager/html", "/manager/status"):
        add_finding("HIGH", "Tomcat Manager terekspos", "Uji default credential tomcat:tomcat", path)
    elif any(x in low for x in (".bak", ".old", ".orig", ".save", ".swp", ".sql", ".zip", ".tar", ".dump")):
        add_finding("HIGH", "File backup/source terekspos", f"{ct} {path}", path)
    elif low in ("/server-status", "/server-info", "/nginx_status", "/stub_status"):
        add_finding("MEDIUM", "Halaman status server", "Info request/process internal", path)
    elif low in ("/phpmyadmin/", "/pma/", "/adminer.php", "/adminer/", "/myadmin/", "/console"):
        add_finding("HIGH", "Panel admin ditemukan", "Brute-force kredensial", path)
    elif low in ("/.aws/credentials", "/.kube/config", "/.docker/config.json", "/secrets.json", "/credentials.json", "/firebase.json", "/google-services.json"):
        add_finding("CRITICAL", "Kredensial/SSH key bocor", "File konfigurasi cloud/akun", path)
    elif low in ("/graphql", "/graphiql", "/playground"):
        add_finding("MEDIUM", "GraphQL introspection aktif", "Introspection/UI aktif — dump schema", path)
    elif low in ("/swagger.json", "/swagger-ui.html", "/api-docs", "/v2/api-docs", "/openapi.json", "/redoc"):
        add_finding("MEDIUM", "API docs terekspos", "Enumerasi API penuh", path)
    elif low in ("/web.config", "/web.config.bak", "/.htpasswd", "/crossdomain.xml"):
        add_finding("MEDIUM", "Konfigurasi web terekspos", "Info path/internal", path)
    elif low in ("/storage/logs/laravel.log", "/debug.log", "/error.log", "/access.log", "/logs/error.log", "/app.log", "/log.txt"):
        add_finding("MEDIUM", "Log file terekspos", "Stack trace & path internal", path)
    elif "index of" in sample.lower():
        add_finding("MEDIUM", "Directory listing aktif", ct, path)
    elif low in ("/proc/self/environ", "/etc/passwd", "/etc/shadow"):
        add_finding("CRITICAL", "Local File Inclusion", "File sistem terbaca via path", path)
    elif low == "/wp-json/wp/v2/users":
        add_finding("LOW", "WP user enumeration", "Daftar user via REST", path)
    elif low in ("/wp-admin/setup-config.php", "/wp-admin/install.php"):
        add_finding("HIGH", "WP install/setup terbuka", "Bisa install ulang / reset config", path)
    elif low in ("/vendor/composer/installed.json", "/composer.json", "/package.json", "/composer.lock", "/requirements.txt"):
        add_finding("LOW", "Manifest dependensi bocor", "Versi library -> cari CVE", path)
    elif re.search(r"/(metrics|prometheus|health|healthz|status|version|info|ready|ping|liveness)$", low):
        add_finding("INFO", "Endpoint operational terekspos", f"{code} {ct}" if ct else str(code), path)
    elif low in ("/.bash_history", "/.history", "/.mysql_history", "/.sh_history"):
        add_finding("HIGH", "Riwayat shell/command bocor", "Berisi kredensial & path", path)
    elif low in ("/dump.rdb", "/appendonly.aof", "/core", "/core.dump"):
        add_finding("CRITICAL", "Dump data mentah bocor", "Isi database/cache", path)
    elif re.search(r"sitemap|robots|crossdomain|browserconfig|manifest|humans", low):
        add_finding("INFO", "File meta terekspos", f"{code} {ct}", path)
    else:
        add_finding("MEDIUM", "Resource sensitif terekspos", f"{code} {ct}", path)


def backup_probe(root, session, threads=40, timeout=6):
    probes = []
    for name in BACKUP_FILES:
        if not re.match(r"^[\w\-\.]+$", name):
            continue
        for ext in BACKUP_EXTS:
            probes.append(f"/{name}{ext}")
    for base in ("/config.php", "/wp-config.php", "/settings.php", "/database.yml", "/.env", "/config.json", "/config.yml", "/index.php", "/web.config"):
        for ext in BACKUP_EXTS:
            probes.append(base + ext)

    def probe(path):
        tick()
        try:
            r = session.get(root + path, timeout=timeout, allow_redirects=False, verify=False)
            if r.status_code == 200 and "text/html" not in r.headers.get("Content-Type", "").lower() and len(r.content) > 20:
                return (path, len(r.content), r.headers.get("Content-Type", ""))
            if r.status_code == 200 and re.search(r"(?i)pass|secret|define\(|password|api_key", r.text[:400], re.I):
                return (path, len(r.content), "text/html")
        except Exception:
            return None
        return None

    hits = []
    with cf.ThreadPoolExecutor(max_workers=threads) as ex:
        for out in ex.map(probe, probes):
            if out:
                hits.append(out)
    for path, size, ct in hits:
        add_finding("HIGH", "File backup/source terekspos", f"{ct} {size}B", path)
    if hits:
        log(f"Backup file ditemukan: {len(hits)}", "red")
    return len(probes)


def dir_bruteforce(root, session, threads=40, timeout=6, limit=500):
    found = []

    def probe(name):
        tick()
        path = "/" + name.strip("/")
        try:
            r = session.get(root + path, timeout=timeout, allow_redirects=False, verify=False)
            if r.status_code == 200 and is_soft404(r):
                return None
            if r.status_code in (301, 302, 307, 308, 200, 401, 403, 405, 500):
                return (path, r.status_code, len(r.content))
        except Exception:
            return None
        return None

    from core import get_custom_wordlist
    import async_engine
    cw = get_custom_wordlist()
    words = list(dict.fromkeys(cw + DIR_WORDS + profile_extra("dir")))[:max(limit, len(cw))]
    found = async_engine.probe_paths(root, words, session=session, concurrency=threads, timeout=timeout)

    blocked_403 = 0
    for path, code, size in found:
        low = path.lower()
        if code == 401:
            add_finding("LOW", "Endpoint butuh auth", "401 Unauthorized — target brute-force", path)
        elif code == 403:
            blocked_403 += 1
            log(f"403 {path}", "yellow")
        elif code == 405:
            add_finding("INFO", "Endpoint method-specific", "405 — cek method lain (POST/PUT)", path)
        elif any(k in low for k in ("admin", "panel", "console", "dashboard", "manager", "phpmyadmin", "adminer")):
            add_finding("MEDIUM", "Panel admin ditemukan", f"HTTP {code}", path)
        elif any(k in low for k in ("backup", "bak", "old", "dump", "sql", "debug", "test", "staging")):
            add_finding("MEDIUM", "Path berisiko ditemukan", f"HTTP {code} ({size}B)", path)
        elif any(k in low for k in ("graphql", "swagger", "api/docs", "playground", "graphiql")):
            add_finding("INFO", "Path GraphQL/API-docs ditemukan (belum tentu aktif)",
                        f"HTTP {code} — verifikasi introspection manual", path,
                        confidence="suspected")
        elif code == 200:
            log(f"200 {path} ({size}B)", "cyan")
    if blocked_403:
        add_finding("MEDIUM", "Proteksi akses (N path 403)",
                    f"{blocked_403} path dibalas 403 saat directory brute", confidence="confirmed")
    if found:
        log(f"Total path terdeteksi: {len(found)}", "cyan")
    return found