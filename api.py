import json
import os
import random
import re
import string
import time

from urllib.parse import urlparse

from core import add_finding, log, profile_extra, req, tick, console

API_PATHS = [
    "news", "berita", "lomba", "teachers", "guru", "loker", "beasiswa", "spmb",
    "talenta", "partners", "facilities", "users", "user", "students", "siswa",
    "products", "categories", "events", "agenda", "gallery", "pengumuman",
    "ppdb", "alumni", "ekstrakurikuler", "prestasi", "jadwal", "perpus",
    "kantin", "kos", "testimonials", "testimoni", "comments", "reviews",
    "dashboard", "auth", "config", "settings", "stats", "statistics",
    "orders", "messages", "contact", "subscribe", "newsletter", "downloads",
    "files", "images", "videos", "articles", "blogs", "faq", "program",
    "jurusan", "kelas", "nilai", "absensi", "graduation", "talent", "partners",
    "facilities", "visitors", "hit", "feedback", "reports", "apply",
    "registrations", "registrations/public", "submissions", "guestbook",
    "notifications", "payments", "invoices", "profiles", "teachers/public",
    "schools", "classes", "schedules", "exams", "certificates", "alumni/list",
    "menus", "portfolios", "achievements", "organizations", "organizations/public",
    "activities", "scholarships", "vacancies", "announcements", "galleries",
    "videos/public", "albums", "banners", "sliders", "testimony", "votes",
    "polls", "survey", "surveys", "inquiries", "tickets", "chat", "threads",
    "posts", "pages", "tags", "search", "lookup", "check", "status", "health",
    "me", "profile", "account", "whoami", "session", "token", "refresh",
    "v1/news", "v1/users", "v1/auth/login", "v1/config",
    "graduation/check", "graduation/students", "feedback", "health", "healthz",
]

MUTATOR_WORDS = re.compile(
    r"(testimon|contact|comment|review|message|subscribe|newsletter|order|"
    r"submission|hit|visitor|feedback|report|apply|registration|guestbook|"
    r"vote|poll|survey|inquiry|ticket|chat|subscribe|kos|spmb|ppdb|message)",
    re.I,
)

PII_KEYS = [
    "nisn", "nis", "nik", "kk", "nama_ibu", "ibu_kandung", "tempat_lahir",
    "tanggal_lahir", "birth", "password", "rekening", "npwp", "bpjs",
    "student_id", "birth_date", "mother_name",
]
CONTACT_KEYS = ["alamat", "address", "phone", "no_hp", "telepon", "email",
                "nilai", "gpa", "ipk", "sertifikat", "certificate"]

NEED_PARAM = []
REQUIRED_RE = re.compile(r"([A-Za-z][A-Za-z_ ]{0,18}?)\s*(?:wajib diisi|wajib|harus diisi|required|missing)\b|missing required field[:\s']+([a-z_]+)", re.I)
SAMPLE_VAL_RE = re.compile(r"\b(\d{1,6}[/-]\d{1,6}(?:[.]\d{1,6})?|\d{8,12})\b")

STACK_MARKERS = [
    "traceback (most recent call last)", "whoops!", "symfony \\component",
    "production.error", "at object.", "at new module.exports",
    "node_modules", "nextjs", "econnrefused", "prisma", "sequelize",
    "stack trace", "exception details", "undefined is not a function",
    "laravel", "invalid state", "internal server error:",
    "cannot get /", "cannot post /", "cannot delete /", "cannot put /",
    "sqlstate[", "pg_", "typeorm", "webpack://",
]


def discover_api(root, session, threads=30, timeout=8, anom_det=None):
    endpoints = []
    paths = []
    for p in API_PATHS + profile_extra("api"):
        paths.append(f"/api/{p}")
    paths += ["/api", "/api/v1", "/api/auth", "/graphql", "/api/health", "/api/config", "/api/settings"]

    def probe(path):
        tick()
        try:
            r = session.get(root + path, timeout=timeout, verify=False, allow_redirects=False)
            return path, r
        except Exception:
            return path, None

    results = []
    with __import__("concurrent.futures", fromlist=["x"]).ThreadPoolExecutor(max_workers=threads) as ex:
        for path, r in ex.map(probe, paths):
            if r is None:
                continue
            ctype = r.headers.get("Content-Type", "").lower()
            is_json = "json" in ctype or (r.text[:1].strip() in ("{", "["))
            results.append((path, r.status_code, ctype, len(r.content), r.text[:20000] if is_json else "", r))

    for path, code, ctype, size, text, r in results:
        if anom_det is not None and r is not None:
            _abody = (r.text or "")[:8000]
            _anom = anom_det.score_response(code, _abody)
            if code >= 500 and _anom.get("is_anomalous") and any("error_tokens" in s for s in _anom.get("signals", [])):
                add_finding(
                    "MEDIUM",
                    "Anomali respons HTTP / error leak (ML)",
                    f"HTTP {code} ({', '.join(_anom['signals'][:4])}) skor={_anom['anomaly_score']}",
                    path,
                    confidence="suspected",
                    proof={"anomaly": _anom},
                )
            elif code in (200, 401, 403, 404):
                anom_det.fit_sample(code, _abody)
        if code == 404 or code == 405:
            continue
        if code == 500 or code == 502 or code == 503:
            add_finding("LOW", "Fitur rusak (endpoint 500)", f"HTTP {code} — fitur mati/stack", path)
            continue
        if code == 401 or code == 403:
            log(f"{code} {path} (terproteksi)", "cyan")
            continue
        if code == 200 and "json" in ctype:
            endpoints.append(path)
            try:
                data = json.loads(text)
            except Exception:
                data = None
            blob = text.lower()
            pii = [k for k in PII_KEYS if f'"{k}' in blob]
            contact = [k for k in CONTACT_KEYS if f'"{k}' in blob]
            if pii:
                add_finding("HIGH", "PII publik tanpa auth", f"JSON terbuka mengandung: {', '.join(pii[:8])}", path, confidence="confirmed")
            else:
                ml_pii = None
                if data is not None:
                    try:
                        from ml_engine import PIIClassifier
                        ml_pii = PIIClassifier().scan_json_pii(data)
                    except Exception:
                        ml_pii = None
                if ml_pii and ml_pii.get("has_pii"):
                    add_finding(
                        "HIGH",
                        "Kebocoran PII Publik (ML)",
                        f"JSON terbuka mengandung field sensitif: {', '.join(ml_pii['fields'][:8])} (skor {ml_pii['max_prob']})",
                        path,
                        confidence="confirmed",
                        proof={"ml_pii_fields": ml_pii["fields"][:10], "scores": ml_pii["scores"]},
                    )
                elif contact:
                    add_finding("INFO", "Data kontak publik", f"field: {', '.join(contact[:8])}", path)
                elif size > 2048 or (isinstance(data, list) and len(data) > 5):
                    if isinstance(data, list):
                        n = f"{len(data)} record"
                    elif isinstance(data, dict):
                        n = f"{len(data)} field"
                    else:
                        n = "?"
                    add_finding("INFO", "Data publik mudah di-dump", f"{size}B, {n}", path)
                else:
                    log(f"200 JSON {path} ({size}B)", "cyan")
        elif code in (400, 422):
            if re.search(r"(?i)wajib|required|missing|param|invalid", text):
                add_finding("INFO", "Endpoint aktif (butuh parameter)", f"HTTP {code}: {text[:90]}", path, confidence="confirmed")
                m = REQUIRED_RE.search(text)
                pname = (m.group(1) or m.group(2)) if m else None
                if pname:
                    NEED_PARAM.append((path, pname.strip().lower().replace(" ", "_")))
        elif code in (200, 301, 302, 201, 202):
            log(f"{code} {path} ({ctype[:30]})", "cyan")
    log(f"API endpoint aktif: {len(endpoints)}", "cyan")
    return endpoints


def check_xff_ratelimit(root, session, timeout=10):
    targets = ["/api/auth/me", "/api/me", "/api/user", "/api/profile", "/api/auth/login"]
    chosen = None
    from core import is_soft404
    for p in targets:
        tick()
        try:
            r = session.get(root + p, timeout=timeout, verify=False)
            if r is not None and r.status_code not in (404, 403) and not is_soft404(r):
                chosen = p
                break
        except Exception:
            continue
    if not chosen:
        log("XFF bypass: tidak ada endpoint target", "yellow")
        return False

    def get_limit(xff):
        try:
            r = session.get(root + chosen, headers={"X-Forwarded-For": xff}, timeout=timeout, verify=False)
        except Exception:
            return None
        if r is None:
            return None
        hdr = {k.lower(): v for k, v in r.headers.items()}
        rem = hdr.get("x-ratelimit-remaining") or hdr.get("ratelimit-remaining") or hdr.get("x-ratelimit-remaining-left")
        lim = hdr.get("x-ratelimit-limit") or hdr.get("ratelimit-limit")
        return rem, lim, r.status_code

    a1 = get_limit("10.0.0.1")
    a2 = get_limit("10.0.0.1")
    b1 = get_limit("10.0.0.2")
    tick(3)
    if a1 and a1[0] is not None:
        rem_a1, lim, _ = a1
        rem_a2 = a2[0] if a2 else None
        rem_b1 = b1[0] if b1 else None
        try:
            if rem_a2 is not None and rem_b1 is not None:
                if int(rem_b1) > int(rem_a2):
                    add_finding("HIGH", "Rate-limit di-bypass via X-Forwarded-For", f"Remaining reset per XFF: {rem_a2} -> {rem_b1} di {chosen}", chosen)
                    return True
            if rem_a2 is not None and rem_a1 is not None and rem_a2 == rem_a1 and int(rem_a1) > 0:
                add_finding("MEDIUM", "Rate-limit di-bypass via X-Forwarded-For", f"Counter tidak turun dengan XFF sama: {rem_a1}", chosen)
                return True
        except Exception:
            pass

    base_blocked = 0
    for _ in range(15):
        tick()
        try:
            r = session.get(root + chosen, headers={"X-Forwarded-For": "1.2.3.4"}, timeout=timeout, verify=False)
            if r is not None and r.status_code == 429:
                base_blocked += 1
        except Exception:
            break
    if base_blocked == 0:
        log(f"XFF rate-limit: {chosen} tidak memicu 429 pada baseline", "green")
        return False

    no_limit = 0
    for i in range(1, 16):
        tick()
        try:
            r = session.get(root + chosen, headers={"X-Forwarded-For": f"9.9.9.{i}"}, timeout=timeout, verify=False)
            if r is not None and r.status_code != 429:
                no_limit += 1
        except Exception:
            break
    if no_limit >= 14:
        add_finding("MEDIUM", "Rate-limit di-bypass via X-Forwarded-For", f"Baseline diblokir ({base_blocked}/15), namun 15 request XFF unik lolos di {chosen}", chosen)
        return True
    log("XFF rate-limit: tidak terdeteksi", "green")
    return False


def check_login_timing(root, session, timeout=15, rounds=5):
    domain = urlparse(root).hostname or "example.com"
    endpoints = ["/api/auth/login", "/api/login", "/api/auth/signin", "/api/users/login", "/api/user/login"]
    chosen = None
    for p in endpoints:
        tick()
        try:
            r = session.post(root + p, json={"email": "x@x.xy", "password": "zzzz"},
                             headers={"Content-Type": "application/json"}, timeout=timeout, verify=False)
            if r is not None and r.status_code in (400, 401, 422, 200) and "json" in r.headers.get("Content-Type", "").lower():
                chosen = p
                break
        except Exception:
            continue
    if not chosen:
        log("Timing enum: endpoint login tidak terdeteksi", "yellow")
        return False

    def timed(email):
        t0 = time.time()
        tick()
        try:
            session.post(root + chosen, json={"email": email, "password": "zzzqqq99"},
                         headers={"Content-Type": "application/json", "X-Forwarded-For": f"9.9.9.{random.randint(2, 250)}"},
                         timeout=timeout, verify=False)
        except Exception:
            pass
        return time.time() - t0

    def med(xs):
        xs = sorted(xs)
        n = len(xs)
        return xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2

    rounds = max(rounds, 7)
    rand_email = f"vulnex-none-{random.randint(10000,99999)}@{domain}"
    candidates = [f"{r}@{domain}" for r in ("admin", "info", "spmb", "tu", "kepala", "operator")]
    baseline = [timed(rand_email) for _ in range(rounds)]
    base_med = med(baseline)
    for cand in candidates:
        samples = [timed(cand) for _ in range(rounds)]
        cand_med = med(samples)
        diff = cand_med - base_med
        ratio = cand_med / base_med if base_med > 0 else 0
        if diff > max(0.12, base_med * 1.2) or (ratio >= 1.8 and diff > 0.06):
            add_finding("HIGH", "User enumeration via timing",
                        f"`{cand}`: median {cand_med:.2f}s vs tidak ada {base_med:.2f}s (ratio {ratio:.1f}x, bcrypt)",
                        chosen, {"email": cand}, confidence="confirmed",
                        proof={"candidate_median": round(cand_med, 3), "baseline_median": round(base_med, 3)})
            return True
    log(f"Timing enum: tidak signifikan (base median {base_med:.2f}s)", "green")
    return False


def check_public_mutators(root, session, endpoints, timeout=10, safe=False):
    if safe:
        log("Mutator test dilewati (--safe)", "yellow")
        return False
    rand = "".join(random.choices(string.ascii_lowercase, k=8))
    canary = f"vulnex-canary-{rand}"
    xss_probe = f"<img src=x onerror=alert(1)> {canary}"
    mutator_paths = [f"/api/{p}" for p in API_PATHS if MUTATOR_WORDS.search(p)]
    mutator_paths += ["/api/testimonials", "/api/contact", "/api/dashboard/visitors/hit", "/api/notifications"]
    mutator_paths = list(dict.fromkeys(mutator_paths))[:40]

    hits = []
    for path in mutator_paths:
        tick()
        body = {
            "name": canary, "role": "vulnex-role-tester", "content": xss_probe,
            "email": f"{canary}@example.test", "rating": 5,
            "message": canary, "text": canary, "comment": canary,
            "avatar": "https://evil.example/x.png",
            "url": "https://evil.example/x.png",
            "is_admin": True, "role_admin": True, "approved": True,
            "website": "https://evil.example/",
        }
        try:
            r = session.post(root + path, json=body,
                             headers={"Content-Type": "application/json", "X-Forwarded-For": f"8.8.4.{random.randint(2, 250)}"},
                             timeout=timeout, verify=False, allow_redirects=False)
        except Exception:
            continue
        if r is None:
            continue
        if r.status_code in (200, 201, 202):
            hits.append((path, r.status_code, r.text[:20000] if r is not None else ""))
            continue
        if r.status_code in (400, 422, 500):
            log(f"{r.status_code} {path} (terima body tapi validasi/format beda)", "cyan")

    if not hits:
        log("Mutator: tidak ada endpoint tulis publik", "green")
        return False

    for hit, code, post_body in hits[:6]:
        if re.search(r"(?i)logout|refresh|health|status|ping", hit):
            add_finding("INFO", "Endpoint tulis publik (tak berbahaya)", f"POST {hit} -> {code} tanpa token", hit, confidence="confirmed")
            continue
        add_finding("HIGH", "Endpoint mutator publik tanpa auth",
                    f"POST {hit} -> HTTP {code} tanpa token (bisa spam/inflate/DoS)", hit, confidence="confirmed",
                    proof={"status": code})
        text = post_body
        src = "body POST"
        if canary not in text:
            try:
                r = session.get(root + hit, timeout=timeout, verify=False)
                if r is not None:
                    text = r.text
                    src = "GET readback"
            except Exception:
                pass
        echo = (src == "body POST")
        if canary in text:
            if xss_probe in text and not echo:
                add_finding("CRITICAL", "Stored XSS", f"Payload HTML tersimpan & tampil publik di {hit}", hit, confidence="confirmed")
            elif xss_probe in text and echo:
                add_finding("MEDIUM", "Payload HTML diterima API tanpa sanitasi",
                            f"Respons POST {hit} memantulkan payload utuh (echo) — verifikasi penyimpanan/publik",
                            hit, confidence="suspected")
            elif not echo:
                add_finding("MEDIUM", "Spam konten tanpa login", f"Canary tampil publik di {hit}", hit, confidence="confirmed")
            if "https://evil.example/x.png" in text:
                add_finding("MEDIUM", "Mass assignment",
                            f"Field `avatar`/`url` luar {'dipantulkan API' if echo else 'tersimpan'} di {hit}",
                            hit, confidence="suspected" if echo else "confirmed")
            if re.search(r'"is_admin"\s*:\s*true|"role_admin"\s*:\s*true|"role"\s*:\s*"admin"', text):
                add_finding("CRITICAL", "Mass assignment",
                            "Field priviliase (role/is_admin) " + ("dipantulkan" if echo else "tersimpan") + " -> verifikasi penyimpanan",
                            hit, confidence="suspected" if echo else "confirmed")
        else:
            log(f"Canary {hit} tidak terbaca (antrean moderasi?)", "yellow")
    return True


def check_s3(url, session, timeout=12, safe=False):
    p = urlparse(url)
    host = p.hostname or ""
    netloc = p.netloc or host
    scheme = p.scheme
    candidates = set()

    if re.search(r"(s3|storage|cdn|blob|minio|spaces|oss|asset|files|media|static|bucket)", host, re.I):
        candidates.add(netloc)

    try:
        r = session.get(url, timeout=timeout, verify=False)
        html = r.text if r is not None else ""
    except Exception:
        html = ""
    if re.search(r"/(uploads|assets|static|media|files|images|img|storage)/", html, re.I):
        candidates.add(netloc)
    harvested_buckets = set()
    for m in re.finditer(r"https?://([a-zA-Z0-9.\-]+(?::\d+)?)(/[^\s\"'<>]*)?", html):
        h2, path2 = m.group(1), m.group(2) or ""
        seg = path2.strip("/").split("/")[0] if path2 else ""
        if h2 in (netloc, host):
            if re.search(r"/(uploads|assets|static|media|files|images)/", path2):
                candidates.add(netloc)
            if seg and re.fullmatch(r"[a-z0-9][a-z0-9._\-]{2,50}", seg) and re.search(r"(storage|upload|bucket|media|asset|file|cdn|backup|public)", seg, re.I):
                harvested_buckets.add(seg)
            continue
        if re.search(r"(s3[.-]|storage|cdn|blob|minio|spaces|oss-|asset|bucket)", h2, re.I):
            candidates.add(h2)
            if seg and re.fullmatch(r"[a-z0-9][a-z0-9._\-]{2,50}", seg):
                harvested_buckets.add(seg)
        if path2 and re.match(r"/[a-z0-9.\-]{3,40}/", path2):
            candidates.add(h2)
            if seg and re.fullmatch(r"[a-z0-9][a-z0-9._\-]{2,50}", seg) and re.search(r"(storage|upload|bucket|media|asset|cdn)", seg, re.I):
                harvested_buckets.add(seg)

    if not candidates:
        log("S3: tidak ada host bucket terdeteksi", "yellow")
        return False

    buckets_word = [
        "uploads", "static", "assets", "media", "files", "public", "storage",
        "images", "img", "cdn", "backup", "site", "www", "app", "data",
        "prod", "dev", "test", "default", "bucket", "web",
    ]
    buckets_word = (sorted(harvested_buckets, key=len, reverse=True)
                    + [b for b in profile_extra("bucket") if b not in harvested_buckets]
                    + [b for b in buckets_word if b not in harvested_buckets])
    rand = "".join(random.choices(string.ascii_lowercase, k=8))

    for h in candidates:
        base_urls = [f"{scheme}://{h}/", f"{scheme}://{h}/?list-type=2&max-keys=10"]
        for b in buckets_word:
            base_urls.append(f"{scheme}://{h}/{b}/?list-type=2&max-keys=10")
            base_urls.append(f"{scheme}://{h}/{b}")

        found_bucket = None
        for u in base_urls:
            tick()
            try:
                r = session.get(u, timeout=timeout, verify=False, allow_redirects=False)
            except Exception:
                continue
            if r is None or r.status_code != 200:
                continue
            body = r.text[:4000]
            if "ListBucketResult" in body:
                name = re.search(r"<Name>([^<]+)</Name>", body)
                found_bucket = name.group(1) if name else (u.split("/")[-1] or h)
                add_finding("CRITICAL", "Bucket S3 anonim (list)",
                            f"ListBucketResult publik di {h} (bucket: {found_bucket}) -> semua objek bisa di-dump", u,
                            confidence="confirmed", proof={"bucket": found_bucket, "keys_sample": body.count("<Key>")})
                break
            if re.search(r"AccessDenied|SignatureDoesNotMatch", body):
                log(f"S3 {h}: root ditolak (AccessDenied) — coba per-bucket", "cyan")
        if not found_bucket:
            continue

        put_url = f"{scheme}://{h}/{found_bucket}/vulnex-canary-{rand}.html"
        if safe:
            log(f"S3: mode read-only dilewati (PUT/DELETE) di {h}", "yellow")
            tick()
            try:
                r = session.get(f"{scheme}://{h}/{found_bucket}/", headers={"Origin": "https://evil.example"},
                                timeout=timeout, verify=False)
                if r is not None and r.headers.get("Access-Control-Allow-Origin") in ("*", "https://evil.example"):
                    add_finding("MEDIUM", "CORS * di bucket", f"ACAO: {r.headers.get('Access-Control-Allow-Origin')} di {h}", f"/{found_bucket}/")
            except Exception:
                pass
            return True
        tick()
        try:
            r = session.put(put_url, data=f"<html><body>vulnex {rand}</body></html>",
                            headers={"Content-Type": "text/html"}, timeout=timeout, verify=False)
        except Exception:
            r = None
        if r is not None and r.status_code in (200, 201):
            add_finding("CRITICAL", "Bucket S3 anonim (upload)",
                        f"PUT anonim sukses -> deface/phishing di domain bucket", put_url)
            tick()
            try:
                g = session.get(put_url, timeout=timeout, verify=False)
                if g is not None and g.status_code == 200 and "vulnex" in g.text:
                    add_finding("CRITICAL", "Bucket S3 anonim (upload)",
                                "HTML yang di-upload dieksekusi publik di domain bucket", put_url + "#served",
                                confidence="confirmed", proof={"GET": g.status_code})
            except Exception:
                pass
            tick()
            try:
                d = session.delete(put_url, timeout=timeout, verify=False)
                if d is not None and d.status_code in (200, 204):
                    add_finding("HIGH", "Bucket S3 anonim (delete)",
                                "DELETE anonim sukses -> hapus massal aset situs", put_url + "#deleted",
                                confidence="confirmed", proof={"DELETE": d.status_code})
            except Exception:
                pass
        tick()
        try:
            r = session.get(f"{scheme}://{h}/{found_bucket}/", headers={"Origin": "https://evil.example"},
                            timeout=timeout, verify=False)
            if r is not None and r.headers.get("Access-Control-Allow-Origin") in ("*", "https://evil.example"):
                add_finding("MEDIUM", "CORS * di bucket", f"ACAO: {r.headers.get('Access-Control-Allow-Origin')} di {h}", f"/{found_bucket}/")
        except Exception:
            pass
        return True
    return False


KEY_FIELDS = re.compile(r"^(id|uuid|nis|nisn|nik|slug|code|kode)$", re.I)


def check_enumeration(root, endpoints, session, limit=500, timeout=10):
    """Scan kunci berulang pada endpoint yang mengembalikan objek per kunci."""
    from core import set_module
    set_module("enumeration")
    for ep in endpoints[:40]:
        r = req(session, root + ep, timeout=timeout)
        if r is None or r.status_code != 200:
            continue
        try:
            j = json.loads(r.text)
        except Exception:
            continue
        rows = j.get("data") if isinstance(j, dict) else j
        if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
            continue
        num_fields = [k for k in rows[0] if KEY_FIELDS.match(k) and re.fullmatch(r"\d+", str(rows[0][k] or ""))]
        if not num_fields:
            continue
        field = num_fields[0]
        base_val = int(rows[0][field])
        collected = {}
        scanned = 0
        for off in range(-limit // 2, limit // 2):
            v = base_val + off
            if v <= 0:
                continue
            scanned += 1
            rr = req(session, f"{root}{ep}/{v}", timeout=timeout)
            if rr is None or rr.status_code != 200:
                continue
            try:
                obj = json.loads(rr.text)
                obj = obj.get("data", obj) if isinstance(obj, dict) else obj
                if isinstance(obj, dict):
                    collected[str(v)] = obj
            except Exception:
                continue
        if len(collected) > len(rows):
            pii = set()
            for obj in collected.values():
                for k in obj:
                    if k.lower() in PII_KEYS:
                        pii.add(k)
            if not pii:
                try:
                    from ml_engine import PIIClassifier
                    ml_pii = PIIClassifier().scan_json_pii(list(collected.values()))
                    if ml_pii.get("has_pii"):
                        pii.update(ml_pii["fields"][:8])
                except Exception:
                    pass
            add_finding("HIGH", "Enumerasi kunci ID (dump massal)",
                        f"{ep}: {len(collected)} record unik dalam {scanned} scan (field `{field}`)"
                        + (f" | PII: {', '.join(sorted(pii))}" if pii else ""),
                        ep, confidence="confirmed", proof={"records": len(collected), "scanned": scanned})
            out = f".workdir/enum_{root.split('//')[-1].split('/')[0]}.jsonl".replace(":", "_")
            try:
                import os
                os.makedirs(".workdir", exist_ok=True)
                with open(out, "w") as fh:
                    for k, obj in collected.items():
                        fh.write(json.dumps({"key": k, "obj": obj}) + "\n")
            except Exception:
                pass
            return True
    return False


def check_error_fingerprint(root, session, timeout=8):
    suffix = "".join(random.choices(string.ascii_lowercase, k=8))
    for p in (f"/api/nonexistent-{suffix}", f"/api/v9999/x{suffix}", f"/{suffix}json"):
        tick()
        try:
            r = session.get(root + p, headers={"Accept": "application/json"}, timeout=timeout, verify=False)
        except Exception:
            continue
        if r is None:
            continue
        body = r.text[:4000].lower()
        for m in STACK_MARKERS:
            if m in body:
                add_finding("LOW", "Error & versi bocor", f"Stack/marker `{m}` di respons {p}", p)
                return True
        if re.search(r'"trace"\s*:', body) or "exception" in body:
            add_finding("LOW", "Error & versi bocor", "Objek exception ter-serialize ke klien", p)
            return True
    log("Error fingerprint: tidak ada stack bocor", "green")
    return False

def probe_key_params(root, session, page_html="", timeout=10, max_probe=40):
    """Probing kunci terpaksa: ambil nama param dari pesan error, lalu uji sampel
    nilai (placeholder/harvest HTML) -> deteksi dump data terproteksi."""
    from core import set_module
    set_module("key-probe")
    if not NEED_PARAM:
        return False
    samples = []
    for gen in ("12345/678.090", "12345678", "1", "100", "2026", "1001"):
        samples.append(gen)
    for m in SAMPLE_VAL_RE.finditer(page_html or ""):
        v = m.group(1)
        if v not in samples:
            samples.append(v)
    for ep, pname in NEED_PARAM[:6]:
        for val in samples[:max_probe]:
            for method, url, body in (
                ("GET", f"{root}{ep}?{pname}={val}", None),
                ("POST", f"{root}{ep}", json.dumps({pname: val}).encode()),
            ):
                tick()
                try:
                    kw = dict(timeout=timeout, verify=False, allow_redirects=False)
                    if body:
                        r = session.post(url, data=body, headers={"Content-Type": "application/json"}, **kw)
                    else:
                        r = session.get(url, **kw)
                except Exception:
                    continue
                if r is None or r.status_code not in (200, 201):
                    continue
                ct = r.headers.get("Content-Type", "").lower()
                if "json" not in ct:
                    continue
                try:
                    obj = json.loads(r.text)
                except Exception:
                    continue
                data = obj.get("data", obj) if isinstance(obj, dict) else obj
                rec = data if isinstance(data, dict) else (data[0] if isinstance(data, list) and data and isinstance(data[0], dict) else None)
                if not rec:
                    continue
                pii = [k for k in rec if k.lower() in PII_KEYS or k.lower() in CONTACT_KEYS]
                add_finding("HIGH", "Kunci terpaksa -> data bocor",
                            f"{ep}: param `{pname}={val}` mengembalikan {len(rec)} field ({', '.join(list(rec)[:6])})",
                            ep, confidence="confirmed", proof={"param": pname, "value": val, "fields": list(rec)[:10]})
                if pii:
                    add_finding("HIGH", "PII publik via kunci terpaksa",
                                f"{ep} bocorkan field: {', '.join(pii[:8])} (param `{pname}={val}`)",
                                ep, confidence="confirmed")
                try:
                    os.makedirs(".workdir", exist_ok=True)
                    host = root.split("//")[-1].split("/")[0].replace(":", "_")
                    with open(f".workdir/enum_{host}.jsonl", "a") as fh:
                        fh.write(json.dumps({"ep": ep, "param": pname, "value": val, "obj": rec}) + "\n")
                except Exception:
                    pass
                return True
        log(f"Key-probe {ep}: {len(samples)} sampel tidak cocok", "yellow")
    return False
