"""Deteksi HTTP Request Smuggling (CL.TE / TE.CL / TE obfuscation).

Butuh raw socket (bukan requests) karena harus mengirim header bertentangan.
Metode: **timing-differential** yang non-destruktif + cek penerimaan TE ter-obfuscate.
Semua temuan berlabel `suspected` — smuggling harus diverifikasi manual.

Modul ini DEFAULT OFF (`--smuggle`) karena mengirim request malformed yang bisa
mengganggu koneksi front-end.
"""
import re
import socket
import ssl
import time

from core import add_finding, log, set_module, tick

OBFUSCATED_TE = [
    ("Transfer-Encoding : chunked", "spasi sebelum titik dua"),
    ("Transfer-Encoding: xchunked", "nilai tidak standar"),
    ("Transfer-Encoding:\tchunked", "tab"),
    ("Transfer-Encoding: chunked\r\nTransfer-Encoding: x", "header ganda"),
    ("Transfer-encoding: chunked", "huruf kecil"),
]


def _raw(host, port, payload, tls=False, timeout=8, max_bytes=20000):
    """Kirim payload mentah; kembalikan (elapsed, respons_bytes, timed_out)."""
    t0 = time.time()
    timed_out = False
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        sock.settimeout(timeout)
        sock.sendall(payload)
        chunks = []
        try:
            while True:
                d = sock.recv(4096)
                if not d:
                    break
                chunks.append(d)
                if sum(len(c) for c in chunks) > max_bytes:
                    break
        except socket.timeout:
            timed_out = True
    except Exception:
        pass
    finally:
        try:
            if sock:
                sock.close()
        except Exception:
            pass
    return time.time() - t0, b"".join(chunks), timed_out


def _status(resp):
    m = re.match(rb"HTTP/\d(?:\.\d)?\s+(\d{3})", resp or b"")
    return int(m.group(1)) if m else None


def build_probes(host):
    h = f"Host: {host}\r\n"
    base = (f"POST / HTTP/1.1\r\n{h}Content-Length: 6\r\nConnection: close\r\n"
            f"User-Agent: vulnex\r\n\r\nvulnex").encode()
    # CL.TE: front-end pakai CL=13, back-end pakai TE -> sisa data jadi request berikut
    cl_te = (f"POST / HTTP/1.1\r\n{h}Content-Length: 13\r\nTransfer-Encoding: chunked\r\n"
             f"Connection: close\r\nUser-Agent: vulnex\r\n\r\n"
             "0\r\n\r\nVULNEX\r\n").encode()
    # TE.CL: front-end pakai TE, back-end pakai CL=3
    te_cl = (f"POST / HTTP/1.1\r\n{h}Content-Length: 3\r\nTransfer-Encoding: chunked\r\n"
             f"Connection: close\r\nUser-Agent: vulnex\r\n\r\n"
             "8\r\nVULNEX\r\n0\r\n\r\n").encode()
    return {"baseline": base, "cl_te": cl_te, "te_cl": te_cl}


def check(host, port=443, tls=True, timeout=8, delay_threshold=3.0):
    """Deteksi berbasis timing-differential + penerimaan TE ter-obfuscate."""
    set_module("smuggle")
    if not host:
        return False
    probes = build_probes(host)
    results = {}
    for name, payload in probes.items():
        tick()
        elapsed, resp, to = _raw(host, port, payload, tls=tls, timeout=timeout)
        results[name] = {"elapsed": round(elapsed, 2), "status": _status(resp),
                         "timeout": to, "len": len(resp)}
        log(f"Smuggle {name}: {results[name]}", "cyan")

    base_t = results["baseline"]["elapsed"]
    base_s = results["baseline"]["status"]
    hit = False

    for name, desc in (("cl_te", "CL.TE"), ("te_cl", "TE.CL")):
        r = results[name]
        slow = (r["elapsed"] - base_t) >= delay_threshold or (r["timeout"] and not results["baseline"]["timeout"])
        if slow and base_s:
            add_finding("MEDIUM", f"HTTP Request Smuggling kandidat ({desc})",
                        f"{name}: {r['elapsed']}s vs baseline {base_t}s "
                        f"(status {r['status']} vs {base_s}) — timing differential",
                        "/", confidence="suspected",
                        proof={"variant": name, "timings": results})
            hit = True

    # TE obfuscation: diterima (bukan 400/501) sementara normal TE juga diterima
    for header, desc in OBFUSCATED_TE:
        body = "0\r\n\r\n"
        payload = (f"POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 5\r\n{header}\r\n"
                   f"Connection: close\r\nUser-Agent: vulnex\r\n\r\n{body}").encode()
        tick()
        elapsed, resp, to = _raw(host, port, payload, tls=tls, timeout=timeout)
        st = _status(resp)
        if st and st not in (400, 501, 405):
            add_finding("LOW", "TE obfuscation diterima",
                        f"`{header.split(chr(13))[0]}` ({desc}) -> HTTP {st} "
                        f"(server tidak menolak header TE tidak standar)",
                        "/", confidence="suspected", proof={"header": header, "status": st})
            hit = True

    if not hit:
        log("Smuggling: tidak ada indikasi (server menolak konsisten)", "green")
    return hit