"""Deteksi race condition / limit-overrun (single-packet style burst).

Pendekatan: kirim N request identik *serentak* (threading.Barrier) ke endpoint
yang bersifat sekali-pakai (vote/claim/redeem/checkout/...), lalu analisis:
- jumlah respons sukses
- id unik yang berbeda (indikasi diproses ganda)
- field kuota/saldo/stok yang tidak konsisten (bukti kuat)

Semua temuan berlabel `suspected` kecuali ada bukti kuota/saldo melampaui batas.
"""
import json
import random
import re
import string
import threading

from core import add_finding, log, set_module, tick

RACE_PATTERN = re.compile(
    r"(vote|like|claim|redeem|coupon|voucher|checkout|transfer|withdraw|topup|"
    r"balance|saldo|point|poin|stock|stok|quota|kuota|apply|register|submit|"
    r"order|purchase|book|reserve|follow|invite|referral|spin|gacha|lottery)", re.I)

COUNTER_KEY = re.compile(r"(?i)(remaining|sisa|quota|kuota|stock|stok|balance|saldo|"
                         r"point|poin|limit|count|jumlah)")
SUCCESS_MARK = re.compile(r'(?i)("success"\s*:\s*true|"status"\s*:\s*"(ok|success)"|'
                          r"berhasil|successfully|terima kasih)")


def find_targets(endpoints, limit=6):
    out = []
    for e in endpoints or []:
        if not RACE_PATTERN.search(e):
            continue
        if e in out:
            continue
        out.append(e)
        if len(out) >= limit:
            break
    return out


def burst(session, url, n=12, method="POST", body=b"{}", headers=None, timeout=10):
    """Kirim n request serentak memakai barrier agar sedekat mungkin."""
    barrier = threading.Barrier(n)
    results, lock = [], threading.Lock()

    def worker():
        try:
            barrier.wait(timeout=8)
        except Exception:
            pass
        tick()
        try:
            r = session.request(method, url, data=body, headers=headers or {},
                                timeout=timeout, verify=False, allow_redirects=False)
            with lock:
                results.append((r.status_code, (r.text or "")[:4000]))
        except Exception as e:
            with lock:
                results.append((0, type(e).__name__))

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout + 5)
    return results


def _json(resp_text):
    try:
        return json.loads(resp_text)
    except Exception:
        return None


def analyze(results):
    """Kembalikan dict bukti: successes, distinct ids, counter inconsistency."""
    def _code(x):
        try:
            return int(x)
        except Exception:
            return 0
    ok = [(s, b) for s, b in results if _code(s) in (200, 201, 202, 204)]
    ids, counters, success_marks = set(), [], 0
    for _s, body in ok:
        obj = _json(body)
        if SUCCESS_MARK.search(body or ""):
            success_marks += 1
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k.lower() in ("id", "uid", "order_id", "trx_id", "transaction_id") and isinstance(v, (str, int)):
                    ids.add(str(v))
                if COUNTER_KEY.search(k) and isinstance(v, (int, float)):
                    counters.append((k, v))
    distinct_counter = len({v for _k, v in counters}) > 1
    return {"successes": len(ok), "total": len(results), "distinct_ids": len(ids),
            "counter_inconsistent": distinct_counter, "counters": counters[:6],
            "success_marks": success_marks}


def detect(root, session, endpoints, timeout=10, n=12):
    set_module("race")
    targets = find_targets(endpoints)
    if not targets:
        log("Race: tidak ada endpoint sensitif pola race", "green")
        return False
    hit = False
    for ep in targets:
        url = root + ep
        res = burst(session, url, n=n, timeout=timeout)
        info = analyze(res)
        strong = (info["counter_inconsistent"] and info["successes"] >= 2)
        weak = (info["distinct_ids"] >= 2 or info["success_marks"] >= 2)
        if strong:
            add_finding("HIGH", "Race condition (kuota/saldo tidak konsisten)",
                        f"{ep}: {info['successes']}/{info['total']} sukses paralel, counter berubah tak konsisten "
                        f"({info['counters']})", ep, confidence="confirmed", proof=info)
            hit = True
        elif weak:
            add_finding("MEDIUM", "Race condition kandidat",
                        f"{ep}: {info['successes']}/{info['total']} sukses paralel, "
                        f"{info['distinct_ids']} id berbeda, {info['success_marks']} tanda sukses",
                        ep, confidence="suspected", proof=info)
            hit = True
        else:
            log(f"Race {ep}: {info['successes']}/{info['total']} sukses (tidak mencurigakan)", "cyan")
    return hit