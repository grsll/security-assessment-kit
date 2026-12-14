import random
import re
import string

from core import add_finding, log, set_module, is_soft404

WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
ALT_HEADERS = [
    "x-admin-secret", "x-api-key", "x-auth-token", "token", "x-access-token",
]
ALT_VALUES = ["", "null", "undefined", "admin", "secret"]
ALT_QUERIES = ["?token=admin", "?api_key=admin", "?token=null"]


def _send(session, url, method, headers=None, body=None, timeout=10):
    headers = headers or {}
    kw = dict(timeout=timeout, allow_redirects=False, verify=False, headers=headers)
    if body is not None:
        kw["data"] = body
    try:
        return session.request(method, url, **kw)
    except Exception:
        return None


def _dummy():
    return "vulnex-nonexistent-" + "".join(random.choices(string.ascii_lowercase, k=8))


def bola_diff(root, session, endpoints, token_a, token_b, timeout=10, limit=20):
    """BOLA/BAC: bandingkan akses token A (biasa) vs token B (admin) per endpoint.
    A=403/401 tapi B=200 -> pelanggaran otorisasi horizontal/vertikal."""
    set_module("bola")
    if not (token_a and token_b):
        return False
    ha = {"Authorization": "Bearer " + token_a}
    hb = {"Authorization": "Bearer " + token_b}
    hit = False
    for ep in [e for e in endpoints if e.startswith("/api")][:limit]:
        ra = _send(session, root + ep, "GET", headers=ha, timeout=timeout)
        rb = _send(session, root + ep, "GET", headers=hb, timeout=timeout)
        if ra is None or rb is None:
            continue
        a_s, b_s = ra.status_code, rb.status_code
        if a_s in (401, 403) and b_s in (200, 201, 204):
            add_finding("HIGH", "BOLA/BAC: token admin beda hak akses",
                        f"{ep}: tokenA={a_s} vs tokenB={b_s} -> privilege escalation terbukti",
                        ep, confidence="confirmed", proof={"A": a_s, "B": b_s})
            hit = True
        elif a_s == 200 and b_s in (401, 403):
            add_finding("MEDIUM", "BOLA/BAC: token admin DITOLAK (terbalik)",
                        f"{ep}: tokenA=200 vs tokenB={b_s} -> admin tak bisa akses", ep,
                        confidence="suspected", proof={"A": a_s, "B": b_s})
    if not hit:
        log("BOLA diff: tidak ada selisih hak akses signifikan", "green")
    return hit


def run_authz(root, session, endpoints, timeout=10, max_eps=60, token_a=None, token_b=None):
    set_module("authz")
    eps = []
    for e in endpoints:
        if not e.startswith("/"):
            e = "/" + e
        e = e.split("?")[0].rstrip("/") or "/"
        if e not in eps:
            eps.append(e)
    for common in ("/api/auth/me", "/api/me", "/api/user", "/api/profile",
                   "/api/admin/users", "/api/dashboard"):
        if common not in eps:
            eps.append(common)
    eps = eps[:max_eps]

    protected = []
    public_writes = 0
    for ep in eps:
        r = _send(session, root + ep, "GET", timeout=timeout)
        if r is not None and r.status_code == 401:
            protected.append(ep)
        dummy = _dummy()
        for m in WRITE_METHODS:
            target = root + ep if m == "POST" else f"{root}{ep}/{dummy}"
            body = b"{}" if m in ("POST", "PUT", "PATCH") else None
            r = _send(session, target, m, body=body,
                      headers={"Content-Type": "application/json"}, timeout=timeout)
            if r is None or r.status_code in (404, 405):
                continue
            if r.status_code in (200, 201, 202, 204) and not is_soft404(r):
                if re.search(r"(?i)logout|refresh|health|status|ping", ep):
                    add_finding("INFO", "Endpoint tulis publik (tak berbahaya)",
                                f"{m} {ep} -> {r.status_code} tanpa token (logout/health)", ep,
                                confidence="confirmed")
                else:
                    public_writes += 1
                    add_finding("HIGH", "Mutator publik tanpa auth",
                                f"{m} {ep} -> HTTP {r.status_code} tanpa token",
                                ep, confidence="confirmed",
                                proof={"method": m, "status": r.status_code})
            elif r.status_code == 401 and ep not in protected:
                protected.append(ep)
    if public_writes == 0:
        log("Authz matrix: tidak ada mutator publik", "green")

    hit = False
    for ep in protected[:10]:
        base = _send(session, root + ep, "GET", timeout=timeout)
        if base is None or base.status_code not in (401, 403):
            continue
        for h in ALT_HEADERS:
            for v in ALT_VALUES:
                r = _send(session, root + ep, "GET", headers={h: v}, timeout=timeout)
                if r is not None and r.status_code in (200, 201, 204) and not is_soft404(r):
                    add_finding("CRITICAL", "Bypass autentikasi via header alternatif",
                                f"`{h}: {v or '(kosong)'}'` mengubah {base.status_code}->{r.status_code} di {ep}",
                                ep, confidence="confirmed",
                                proof={"header": h, "value": v, "base": base.status_code, "status": r.status_code})
                    hit = True
                    break
            if hit:
                break
        if hit:
            break
        for q in ALT_QUERIES:
            r = _send(session, root + ep + q, "GET", timeout=timeout)
            if r is not None and r.status_code in (200, 201, 204) and not is_soft404(r):
                add_finding("CRITICAL", "Bypass autentikasi via query token",
                            f"`{q}` mengubah {base.status_code}->{r.status_code} di {ep}", ep,
                            confidence="confirmed", proof={"query": q, "base": base.status_code})
                hit = True
                break
        if hit:
            break
    if not hit:
        log(f"Authz matrix: {len(protected)} endpoint terproteksi, alt-auth gagal", "green")
    bola_diff(root, session, endpoints, token_a, token_b, timeout=timeout)
    horizontal_idor(root, session, endpoints, token_a, timeout=timeout)
    return {"protected": len(protected), "public_writes": public_writes}


def horizontal_idor(root, session, endpoints, token_a=None, timeout=10, limit=15):
    """Uji IDOR horizontal: substitusi ID numerik pada endpoint API dengan token user biasa."""
    if not token_a:
        return False
    set_module("idor-horizontal")
    ha = {"Authorization": "Bearer " + token_a}
    cands = []
    for e in (endpoints or []):
        m = re.match(r"^(.*/)(\d+)(/.*)?$", e)
        if m:
            cands.append((m.group(1), int(m.group(2)), m.group(3) or ""))
        elif re.match(r"^/api/(users|orders|invoices|profiles|accounts|tickets|messages)$", e, re.I):
            cands.append((e.rstrip("/") + "/", 1, ""))
    if not cands:
        return False
    hit = False
    for prefix, num, suffix in cands[:limit]:
        other = num + 1 if num < 9999 else num - 1
        r1 = _send(session, f"{root}{prefix}{num}{suffix}", "GET", headers=ha, timeout=timeout)
        r2 = _send(session, f"{root}{prefix}{other}{suffix}", "GET", headers=ha, timeout=timeout)
        if r1 is None or r2 is None:
            continue
        if r1.status_code == 200 and r2.status_code == 200 and not is_soft404(r2):
            if r1.text != r2.text and len(r2.text or "") > 10:
                ep = f"{prefix}{other}{suffix}"
                add_finding(
                    "HIGH",
                    "IDOR horizontal (substitusi ID)",
                    f"{ep}: token user dapat mengakses ID lain ({num} & {other}) dengan respons berbeda",
                    ep,
                    confidence="suspected",
                    proof={"id_a": num, "id_b": other, "status": 200},
                )
                hit = True
                break
    return hit
