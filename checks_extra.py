"""Pemeriksaan tambahan: Mass Assignment, Prototype Pollution, OAuth2/OIDC, WebSocket."""
import base64
import json
import os
import re
import socket
import ssl
from urllib.parse import urlparse

from core import add_finding, is_soft404, log, req, set_module, tick


def check_mass_assignment(root, endpoints, session, timeout=10, safe=False):
    """Deteksi Mass Assignment pada endpoint JSON API dengan field canary non-destruktif."""
    set_module("mass-assignment")
    if safe:
        log("Mass Assignment: dilewati (--safe)", "yellow")
        return False
    cands = [e for e in (endpoints or []) if e.startswith("/api") and not re.search(r"(?i)logout|health|ping|login", e)]
    for fallback in ("/api/profile", "/api/user", "/api/users", "/api/account", "/api/me"):
        if fallback not in cands:
            cands.append(fallback)
    cands = cands[:12]
    if not cands:
        log("Mass Assignment: tidak ada endpoint API kandidat", "green")
        return False
    canary_fields = {"role": "admin", "isAdmin": True, "is_admin": True, "verified": True}
    hit = False
    for ep in cands:
        url = root + ep
        for method in ("POST", "PUT", "PATCH"):
            r = req(session, url, method=method, json=canary_fields,
                    headers={"Content-Type": "application/json"}, timeout=timeout)
            if r is None or r.status_code not in (200, 201):
                continue
            ct = (r.headers.get("Content-Type") or "").lower()
            if "json" not in ct or is_soft404(r):
                continue
            try:
                data = r.json()
            except Exception:
                continue
            if not isinstance(data, dict):
                continue
            matched = [k for k, v in canary_fields.items() if data.get(k) == v]
            if matched:
                add_finding(
                    "HIGH",
                    "Mass Assignment terdeteksi",
                    f"{method} {ep} menerima & mengembalikan field sensitif: {', '.join(matched)}",
                    ep,
                    confidence="confirmed",
                    proof={"method": method, "fields": matched, "status": r.status_code},
                    fix="Gunakan allowlist field eksplisit (DTO/schema) sebelum menyimpan payload ke model/DB.",
                )
                hit = True
                break
        if hit:
            break
    if not hit:
        log("Mass Assignment: tidak terdeteksi", "green")
    return hit


def check_prototype_pollution(root, targets, session, timeout=10, safe=False):
    """Deteksi indikasi Prototype Pollution via query string & JSON body."""
    set_module("proto-pollution")
    probes = [
        "__proto__[vulnex_pp]=vulnex_ok",
        "constructor[prototype][vulnex_pp]=vulnex_ok",
    ]
    hit = False
    urls = [root + "/"]
    for t in (targets or [])[:6]:
        u = t.get("url", "").split("?")[0]
        if u and u not in urls:
            urls.append(u)
    for base in urls[:5]:
        for p in probes:
            sep = "&" if "?" in base else "?"
            r = req(session, f"{base}{sep}{p}", timeout=timeout)
            if r is not None and r.status_code < 500 and "vulnex_pp" in (r.text or "") and "vulnex_ok" in (r.text or ""):
                add_finding(
                    "MEDIUM",
                    "Indikasi Prototype Pollution (query)",
                    f"Parameter `{p}` terefleksi pada respons {urlparse(base).path or '/'}",
                    urlparse(base).path or "/",
                    confidence="suspected",
                    proof={"probe": p, "status": r.status_code},
                    fix="Tolak key `__proto__`, `constructor`, dan `prototype` saat parsing query/JSON.",
                )
                hit = True
                break
        if hit:
            break
    if not hit and not safe:
        for t in [x for x in (targets or []) if x.get("kind") in ("form-post", "openapi-body")][:4]:
            r = req(session, t["url"], method="POST",
                    json={"__proto__": {"vulnex_pp": "vulnex_ok"}},
                    headers={"Content-Type": "application/json"}, timeout=timeout)
            ct = (r.headers.get("Content-Type") or "").lower() if r is not None else ""
            txt = (r.text or "") if r is not None else ""
            if r is not None and r.status_code < 500 and "json" in ct and "vulnex_ok" in txt and "__proto__" not in txt:
                add_finding(
                    "HIGH",
                    "Prototype Pollution (JSON body)",
                    f"Payload `__proto__` diproses oleh {urlparse(t['url']).path}",
                    urlparse(t["url"]).path,
                    confidence="suspected",
                    proof={"status": r.status_code},
                    fix="Gunakan `Object.create(null)` atau validasi skema JSON ketat (tolak `__proto__`).",
                )
                hit = True
                break
    if not hit:
        log("Prototype Pollution: tidak terdeteksi", "green")
    return hit


def check_oauth_oidc(root, session, timeout=10):
    """Audit konfigurasi OAuth2 / OpenID Connect (.well-known & authorize endpoint)."""
    set_module("oauth-oidc")
    hit = False
    for path in ("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"):
        r = req(session, root + path, timeout=timeout)
        if r is None or r.status_code != 200:
            continue
        try:
            meta = r.json()
        except Exception:
            continue
        if not isinstance(meta, dict) or not (meta.get("authorization_endpoint") or meta.get("issuer")):
            continue
        issues = []
        for k in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"):
            v = meta.get(k, "")
            if isinstance(v, str) and v.startswith("http://") and root.startswith("https://"):
                issues.append(f"{k} memakai HTTP non-TLS")
        rtypes = meta.get("response_types_supported") or []
        if any("token" in str(rt) for rt in rtypes):
            issues.append("Implicit flow (`token`) masih didukung")
        pkce = meta.get("code_challenge_methods_supported") or []
        if "plain" in pkce:
            issues.append("PKCE `plain` diizinkan")
        if issues:
            add_finding(
                "MEDIUM",
                "Kelemahan konfigurasi OAuth2/OIDC",
                f"{path}: " + "; ".join(issues),
                path,
                confidence="confirmed",
                proof={"issues": issues},
                fix="Nonaktifkan implicit flow & PKCE plain; wajibkan HTTPS dan `S256`.",
            )
            hit = True
        auth_ep = meta.get("authorization_endpoint")
        if isinstance(auth_ep, str) and auth_ep.startswith(("http://", "https://")):
            probe_url = f"{auth_ep}?response_type=code&client_id=vulnex&redirect_uri=https://evil.example/cb"
            ar = req(session, probe_url, allow_redirects=False, timeout=timeout)
            if ar is not None and ar.status_code in (301, 302, 303, 307, 308):
                loc = ar.headers.get("Location", "")
                if "evil.example" in loc and "error=" not in loc:
                    add_finding(
                        "HIGH",
                        "OAuth2 Open redirect_uri / missing state",
                        f"Authorize endpoint mengarahkan ke redirect_uri eksternal tanpa validasi ketat",
                        urlparse(auth_ep).path,
                        confidence="confirmed",
                        proof={"location": loc[:200]},
                        fix="Validasi exact-match `redirect_uri` terhadap allowlist client dan wajibkan `state`.",
                    )
                    hit = True
        break
    if not hit:
        log("OAuth2/OIDC: tidak ditemukan kelemahan atau tidak aktif", "green")
    return hit


def check_websocket(root, session, pages=None, timeout=5):
    """Uji Cross-Site WebSocket Hijacking (Origin check) pada endpoint ws:// / wss://."""
    set_module("websocket")
    parsed = urlparse(root)
    host = parsed.hostname
    if not host:
        return False
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    use_tls = parsed.scheme == "https"

    ws_paths = []
    for html in (pages or [])[:10]:
        for m in re.findall(r"wss?://[^\"'\s<>]+", html or ""):
            p = urlparse(m).path or "/"
            if p not in ws_paths:
                ws_paths.append(p)
    for common in ("/ws", "/websocket", "/socket.io/?EIO=4&transport=websocket"):
        if common not in ws_paths:
            ws_paths.append(common)

    hit = False
    for path in ws_paths[:5]:
        tick()
        key = base64.b64encode(os.urandom(16)).decode()
        raw_req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {parsed.netloc}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"Origin: https://evil.example\r\n\r\n"
        ).encode()
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
            if use_tls:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=host)
            with sock:
                sock.sendall(raw_req)
                resp = sock.recv(1024).decode(errors="ignore")
        except Exception:
            continue
        if resp.startswith("HTTP/1.1 101"):
            add_finding(
                "MEDIUM",
                "WebSocket menerima Origin eksternal (CSWSH)",
                f"Handshake WS `{path}` mengembalikan 101 Switching Protocols untuk Origin `https://evil.example`",
                path,
                confidence="confirmed",
                proof={"status": 101, "origin": "https://evil.example"},
                fix="Validasi header `Origin` pada handshake WebSocket terhadap daftar origin tepercaya.",
            )
            hit = True
            break
    if not hit:
        log("WebSocket: tidak ada endpoint rentan CSWSH", "green")
    return hit
