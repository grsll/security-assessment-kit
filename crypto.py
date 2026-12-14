"""Analisis kriptografi: versi TLS, cipher lemah, sertifikat, penggunaan hash lemah.

Fokus pada kelemahan kripto yang bisa dibuktikan dari luar (bukan tebakan):
- protokol usang (TLS 1.0/1.1, SSLv3)
- cipher lemah (RC4, 3DES, DES, NULL, EXPORT, aNULL, MD5)
- sertifikat: kunci pendek, tanda tangan SHA-1/MD5, kedaluwarsa, self-signed,
  masa berlaku berlebih, SAN tidak cocok
- penggunaan hash/kripto lemah di JavaScript klien
"""
import re
import socket
import ssl
import time

from core import add_finding, log, set_module, tick

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
    from cryptography.hazmat.primitives import hashes
    _X509 = True
except Exception:      # pragma: no cover
    _X509 = False

WEAK_CIPHER_GROUPS = [
    ("RC4", "HIGH", "Cipher RC4 (broken)"),
    ("3DES", "MEDIUM", "Cipher 3DES (SWEET32, birthday)"),
    ("DES", "HIGH", "Cipher DES (56-bit)"),
    ("NULL", "HIGH", "Cipher NULL (tanpa enkripsi)"),
    ("EXPORT", "CRITICAL", "Cipher EXPORT (40-bit)"),
    ("aNULL", "HIGH", "Cipher anonim (tanpa autentikasi)"),
    ("MD5", "HIGH", "Cipher berbasis MD5"),
    ("PSK", "LOW", "Cipher PSK"),
]

LEGACY_VERSIONS = [
    ("TLSv1", "HIGH", "TLS 1.0 masih aktif (deprecated)"),
    ("TLSv1.1", "MEDIUM", "TLS 1.1 masih aktif (deprecated)"),
    ("SSLv3", "CRITICAL", "SSLv3 aktif (POODLE)"),
]

WEAK_HASH_JS = [
    (r"CryptoJS\.(MD5|SHA1)\b|\bmd5\(|\bsha1\(", "MEDIUM",
     "Hash lemah dipakai di klien (MD5/SHA-1)"),
    (r"(?i)\b(des|rc4|blowfish)\b\s*[.(]", "LOW",
     "Algoritma kripto lemah dirujuk di klien (DES/RC4)"),
    (r"(?i)(token|secret|key|nonce|salt|otp)[^;\n]{0,40}Math\.random\(\)"
     r"|Math\.random\(\)[^;\n]{0,40}(token|secret|key|nonce|salt|otp)", "HIGH",
     "Random tidak aman (Math.random) untuk nilai sensitif"),
]


# ---------------- TLS ----------------

def _ctx(minv=None, maxv=None, ciphers=None, seclevel=0):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers(ciphers or "DEFAULT@SECLEVEL=%d" % seclevel)
    except Exception:
        return None      # jangan fallback: fallback menyebabkan false positive
    if minv is not None:
        try:
            import warnings as _w
            with _w.catch_warnings():
                _w.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = minv
        except Exception:
            return None
    if maxv is not None:
        try:
            import warnings as _w
            with _w.catch_warnings():
                _w.simplefilter("ignore", DeprecationWarning)
                ctx.maximum_version = maxv
        except Exception:
            return None
    return ctx


def _handshake(host, port, ctx, timeout=6):
    if ctx is None:
        return None
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                return {"version": ss.version(), "cipher": ss.cipher(),
                        "der": ss.getpeercert(binary_form=True)}
    except Exception:
        return None


def supported_versions(host, port=443, timeout=6):
    out = {}
    trials = [("SSLv3", ssl.TLSVersion.SSLv3), ("TLSv1", ssl.TLSVersion.TLSv1),
              ("TLSv1.1", ssl.TLSVersion.TLSv1_1), ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
              ("TLSv1.3", ssl.TLSVersion.TLSv1_3)]
    for name, ver in trials:
        tick()
        ctx = _ctx(minv=ver, maxv=ver)
        r = _handshake(host, port, ctx, timeout)
        out[name] = bool(r)
    return out


CIPHER_MATCH = {
    "RC4": lambda c: "RC4" in c,
    "3DES": lambda c: ("3DES" in c) or ("DES-CBC3" in c),
    "DES": lambda c: ("DES" in c) and ("3DES" not in c) and ("DES-CBC3" not in c),
    "NULL": lambda c: "NULL" in c,
    "EXPORT": lambda c: "EXP" in c,
    "aNULL": lambda c: ("ADH" in c) or ("AECDH" in c),
    "MD5": lambda c: "MD5" in c,
    "PSK": lambda c: "PSK" in c,
}


def weak_ciphers(host, port=443, timeout=6):
    """Uji cipher lemah dengan max TLS 1.2 (TLS 1.3 mengabaikan set_ciphers)
    dan VALIDASI cipher hasil negosiasi benar-benar termasuk grup lemah."""
    found = []
    for name, sev, desc in WEAK_CIPHER_GROUPS:
        tick()
        ctx = _ctx(maxv=ssl.TLSVersion.TLSv1_2, ciphers=name + ":@SECLEVEL=0")
        r = _handshake(host, port, ctx, timeout)
        if not r or not r.get("cipher"):
            continue
        cname = str(r["cipher"][0]).upper()
        check = CIPHER_MATCH.get(name)
        if check and not check(cname):
            continue
        found.append((name, sev, desc, r["cipher"]))
    return found


# ---------------- sertifikat ----------------

def classify_cert(cert, host=None):
    """Kembalikan daftar temuan dari objek x509.Certificate (fungsi murni, mudah diuji)."""
    out = []
    try:
        pub = cert.public_key()
    except Exception:
        return out

    if isinstance(pub, rsa.RSAPublicKey):
        ks = pub.key_size
        if ks < 2048:
            out.append(("HIGH", "Sertifikat: kunci RSA lemah",
                        f"RSA {ks}-bit (< 2048) — bisa difaktorkan"))
        elif ks < 3072:
            out.append(("INFO", "Sertifikat: kunci RSA 2048-bit", "sesuai minimum, pertimbangkan 3072+"))
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        ks = pub.curve.key_size
        if ks < 256:
            out.append(("HIGH", "Sertifikat: kurva EC lemah", f"EC {ks}-bit (< 256)"))
    elif isinstance(pub, dsa.DSAPublicKey):
        ks = pub.key_size
        if ks < 2048:
            out.append(("HIGH", "Sertifikat: kunci DSA lemah", f"DSA {ks}-bit"))

    try:
        sig = cert.signature_algorithm_oid._name.lower()
    except Exception:
        sig = ""
    if "md5" in sig:
        out.append(("CRITICAL", "Sertifikat: tanda tangan MD5", "MD5WithRSA — dapat dipalsukan"))
    elif "sha1" in sig or "sha-1" in sig:
        out.append(("HIGH", "Sertifikat: tanda tangan SHA-1", "SHA-1 deprecated — collision"))

    try:
        not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
        not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
    except Exception:
        not_after = not_before = None
    if not_after is not None:
        try:
            import datetime as _dt
            now = _dt.datetime.now(not_after.tzinfo) if not_after.tzinfo else _dt.datetime.now()
            days = (not_after - now).days
            if days < 0:
                out.append(("HIGH", "Sertifikat kedaluwarsa", f"berakhir {not_after.date()}"))
            elif days < 14:
                out.append(("MEDIUM", "Sertifikat hampir kedaluwarsa", f"{days} hari lagi"))
            if not_before is not None and not_after is not None:
                span = (not_after - not_before).days
                if span > 825:
                    out.append(("LOW", "Sertifikat: masa berlaku berlebih",
                                f"{span} hari (> 825, melanggar aturan CA/Browser)"))
        except Exception:
            pass

    try:
        subj = cert.subject.rfc4514_string()
        iss = cert.issuer.rfc4514_string()
        if subj == iss:
            out.append(("MEDIUM", "Sertifikat self-signed", "issuer == subject"))
    except Exception:
        pass

    san_names = []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        vals = san.value.get_values_for_type(x509.DNSName)
        san_names = [v if isinstance(v, str) else getattr(v, "value", str(v)) for v in vals]
    except Exception:
        out.append(("LOW", "Sertifikat tanpa SAN", "banyak klien modern menolak CN-only"))
    if host and san_names:
        ok = any(n == host or (n.startswith("*.") and host.endswith(n[1:])) for n in san_names)
        if not ok:
            out.append(("HIGH", "Sertifikat: SAN tidak cocok",
                        f"host `{host}` tidak ada di {san_names[:4]}"))
    return out


def analyze_cert(host, port=443, timeout=6):
    if not _X509:
        log("Crypto: modul `cryptography` tidak ada — analisis sertifikat dilewati", "yellow")
        return None
    tick()
    r = _handshake(host, port, _ctx(), timeout)
    if not r or not r.get("der"):
        log("Crypto: gagal ambil sertifikat", "yellow")
        return None
    try:
        cert = x509.load_der_x509_certificate(r["der"])
    except Exception as e:
        log(f"Crypto: parse sertifikat gagal ({e})", "yellow")
        return None
    findings = classify_cert(cert, host)
    for sev, title, detail in findings:
        add_finding(sev, title, detail, "", confidence="confirmed")
    return {"findings": len(findings), "version": r["version"]}


def analyze_tls(host, port=443, timeout=6):
    """Orkestrasi: versi, cipher lemah, sertifikat."""
    set_module("crypto")
    if not host:
        return None
    vers = supported_versions(host, port, timeout)
    for name, sev, desc in LEGACY_VERSIONS:
        if vers.get(name):
            add_finding(sev, desc, f"{name} diterima pada {host}:{port}", "", confidence="confirmed")
    if vers.get("TLSv1.2") and not vers.get("TLSv1.3"):
        add_finding("LOW", "TLS 1.3 tidak tersedia",
                    "hanya TLS 1.2 — pertimbangkan 1.3", "", confidence="confirmed")

    for name, sev, desc, cipher in weak_ciphers(host, port, timeout):
        add_finding(sev, desc, f"diterima: {cipher[0]} ({cipher[1]})", "",
                    confidence="confirmed", proof={"cipher": cipher[0]})

    analyze_cert(host, port, timeout)
    log(f"Crypto: TLS {[k for k, v in vers.items() if v] or 'tidak terbaca'}", "cyan")
    return {"versions": vers}


# ---------------- kripto di sisi klien ----------------

def check_weak_hash_usage(texts):
    """Deteksi MD5/SHA-1/DES/RC4/Math.random di bundle JS."""
    set_module("crypto")
    if isinstance(texts, str):
        texts = [texts]
    hits = {}
    for text in texts:
        if not text:
            continue
        for pat, sev, desc in WEAK_HASH_JS:
            m = re.search(pat, text)
            if not m:
                continue
            if desc in hits:
                continue
            hits[desc] = (sev, m.group(0)[:60])
    for desc, (sev, sample) in hits.items():
        add_finding(sev, desc, f"contoh: `{sample}`", "", confidence="suspected")
    if not hits:
        log("Crypto: tidak ada hash lemah di JS", "green")
    return list(hits)

def collect_js_texts(url, session, limit=6, timeout=8):
    """Ambil isi bundle JS same-origin untuk pemeriksaan hash lemah."""
    from core import req
    from urllib.parse import urlparse, urljoin
    r = req(session, url, timeout=timeout)
    if r is None:
        return []
    texts = [r.text or ""]
    host = urlparse(url).netloc
    srcs = re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", r.text or "", re.I)
    for src in srcs:
        if len(texts) > limit:
            break
        full = src if src.startswith("http") else urljoin(url, src)
        if urlparse(full).netloc != host:
            continue
        tick()
        rr = req(session, full, timeout=timeout)
        if rr is not None and rr.status_code == 200:
            texts.append(rr.text[:400000])
    return texts
