import base64
import hashlib
import hmac
import json
import re
import threading
from urllib.parse import quote, urlparse

import requests
import urllib3
from requests.adapters import HTTPAdapter
from rich.console import Console

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

console = Console()

_LOCK = threading.Lock()
SOFT404 = {"active": False, "len": 0, "sig": ""}
RATE = {"delay": 0.0, "jitter": 0.0, "_last": 0.0, "429_streak": 0, "adaptive_warned": False}
EXTRA_HEADERS = {}
TOKENS = {"a": None, "b": None}
PROFILE = {"name": "generic"}
EXCLUDE_RES = []
SCOPE_RES = []
CUSTOM_WORDLIST = []
_AUTH_STATE = {"had_auth": False, "401_streak": 0, "warned": False}


def set_custom_wordlist(path):
    CUSTOM_WORDLIST.clear()
    if not path:
        return 0
    from pathlib import Path
    p = Path(path)
    if not p.exists():
        return 0
    seen = set()
    for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
        w = ln.strip()
        if w and not w.startswith("#") and w not in seen:
            seen.add(w)
            CUSTOM_WORDLIST.append(w)
    return len(CUSTOM_WORDLIST)


def get_custom_wordlist():
    return list(CUSTOM_WORDLIST)


def reset_run_state():
    with _LOCK:
        FINDINGS.clear()
        LOG_LINES.clear()
        TESTS["n"] = 0
        MODULE_TESTS.clear()
        CURRENT_MODULE["name"] = "init"
        SOFT404.update({"active": False, "len": 0, "sig": ""})
        RATE.update({"429_streak": 0, "adaptive_warned": False})
        _AUTH_STATE.update({"had_auth": False, "401_streak": 0, "warned": False})


def _compile_patterns(patterns):
    out = []
    for p in (patterns or []):
        p = (p or "").strip()
        if not p:
            continue
        try:
            out.append(re.compile(p, re.I))
        except re.error:
            out.append(re.compile(re.escape(p), re.I))
    return out


def set_excludes(patterns):
    EXCLUDE_RES.clear()
    EXCLUDE_RES.extend(_compile_patterns(patterns))


def set_scope(patterns):
    SCOPE_RES.clear()
    SCOPE_RES.extend(_compile_patterns(patterns))


def in_scope(url):
    if not SCOPE_RES or not url:
        return True
    return any(rx.search(url) for rx in SCOPE_RES)


def is_excluded(url):
    if not url:
        return False
    if EXCLUDE_RES and any(rx.search(url) for rx in EXCLUDE_RES):
        return True
    if SCOPE_RES and not any(rx.search(url) for rx in SCOPE_RES):
        return True
    return False


def set_rate(delay=0.0, jitter=0.0):
    RATE["delay"] = float(delay)
    RATE["jitter"] = float(jitter)


def set_extra_headers(hdrs):
    EXTRA_HEADERS.clear()
    EXTRA_HEADERS.update(hdrs or {})


def set_profile(name):
    PROFILE["name"] = (name or "generic").strip().lower()


def profile_extra(kind):
    """Kata tambahan sesuai profil aktif (kind: api/login/dir/bucket)."""
    try:
        from data import PROFILE_EXTRA
    except Exception:
        return []
    name = PROFILE["name"]
    names = list(PROFILE_EXTRA) if name == "all" else [name]
    out = []
    for n in names:
        for w in PROFILE_EXTRA.get(n, {}).get(kind, []):
            if w not in out:
                out.append(w)
    return out


def set_tokens(a=None, b=None):
    TOKENS["a"] = a or None
    TOKENS["b"] = b or None


def _throttle():
    d = RATE.get("delay", 0.0)
    if d <= 0:
        return
    import random as _r
    import time as _t
    with _LOCK:
        now = _t.time()
        wait = RATE["_last"] + d - now
        if wait > 0:
            _t.sleep(wait)
            now = _t.time()
        RATE["_last"] = now + (RATE.get("jitter", 0) and _r.uniform(0, RATE["jitter"]) or 0)


def set_soft404(length, sig=""):
    SOFT404.update({"active": True, "len": length, "sig": sig})


def is_soft404(resp, tolerance=0.08):
    """True bila respons identik dengan baseline path tak-ada (soft-404 SPA)."""
    if not SOFT404["active"] or resp is None:
        return False
    if resp.status_code != 200:
        return False
    n = len(resp.content or b"")
    base = SOFT404["len"]
    if base and abs(n - base) <= max(64, base * tolerance):
        return True
    return bool(SOFT404["sig"] and SOFT404["sig"] in (resp.text or "")[:4000])


_WAF_HINTS = (
    ("cloudflare", ("ray id", "attention required", "sorry, you have been blocked")),
    ("mod_security", ("not acceptable", "modsecurity", "mod_security")),
    ("akamai", ("reference #", "access denied")),
    ("incapsula", ("incident id", "powered by incapsula")),
    ("sucuri", ("sucuri website firewall", "access denied")),
)


def is_waf_block(resp, base_code=200, base_text=""):
    """True bila respons merupakan halaman blokir WAF/CDN, bukan evaluasi aplikasi."""
    if resp is None:
        return False
    if resp.status_code in (403, 406, 429, 503) and base_code < 400:
        return True
    low = (resp.text or "")[:8000].lower()
    base_low = (base_text or "")[:8000].lower()
    for vendor, markers in _WAF_HINTS:
        if vendor in low and any(m in low for m in markers) and vendor not in base_low:
            return True
    return False

VERSION = "3.0"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

FINDINGS = []
LOG_LINES = []
TESTS = {"n": 0}
MODULE_TESTS = {}
CURRENT_MODULE = {"name": "init"}

SEV_COLOR = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "blue", "INFO": "cyan"}
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# badge ringkas & konsisten (tanpa emoji)
SEV_BADGE = {
    "CRITICAL": "[bold white on red]CRIT[/]",
    "HIGH":     "[bold black on dark_orange]HIGH[/]",
    "MEDIUM":   "[bold black on yellow]MED[/]",
    "LOW":      "[bold white on blue]LOW[/]",
    "INFO":     "[bold black on cyan]INFO[/]",
}
SEV_SHORT = {"CRITICAL": "CRIT", "HIGH": "HIGH", "MEDIUM": "MED", "LOW": "LOW", "INFO": "INFO"}


def badge(sev):
    return SEV_BADGE.get(sev, f"[dim]{sev}[/dim]")

try:
    from guides import EXPLOIT_GUIDE
except ImportError:
    EXPLOIT_GUIDE = {}

try:
    from guides_api import EXTRA_GUIDES
    EXPLOIT_GUIDE = {**EXPLOIT_GUIDE, **EXTRA_GUIDES}
except ImportError:
    pass


def tick(n=1):
    with _LOCK:
        TESTS["n"] += n
        m = CURRENT_MODULE["name"]
        MODULE_TESTS[m] = MODULE_TESTS.get(m, 0) + n


def set_module(name):
    CURRENT_MODULE["name"] = name


def log(msg, style="white"):
    from rich.text import Text
    try:
        t = Text.from_markup(str(msg), style=style)
    except Exception:
        t = Text(str(msg), style=style)
    LOG_LINES.append(t)
    del LOG_LINES[:-400]



def get_cvss(sev):
    return {"CRITICAL": 9.8, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 3.0, "INFO": 0.0}.get(sev.upper(), 0.0)


def add_finding(sev, title, detail, path="", extra=None, exploit=None, fix=None,
                confidence="suspected", proof=None):
    g = EXPLOIT_GUIDE.get(title, {})
    sev = sev.upper()
    item = {
        "sev": sev,
        "cvss": get_cvss(sev),
        "title": title,
        "detail": detail,
        "path": path,
        "extra": extra or {},
        "exploit": exploit if exploit is not None else g.get("how"),
        "tool": g.get("tool", ""),
        "fix": fix or g.get("fix", ""),
        "confidence": confidence,
        "proof": proof or {},
    }
    with _LOCK:
        # Better Dedup: Title + normalized path (no query params in path key for some vulns)
        # but keep params for SQLi/XSS.
        dedup_path = path.split("?")[0] if sev not in ("HIGH", "CRITICAL") else path
        if not any(f["title"] == title and (f.get("path") or "").split("?")[0] == dedup_path.split("?")[0] for f in FINDINGS):
            FINDINGS.append(item)
    log(f"{badge(sev)} {title}" + (f"  [dim]{path}[/dim]" if path else ""), "white")



VOLATILE_RES = [
    (re.compile(r"(?i)(csrf|nonce|_token|authenticity_token|token)[\"']?\s*[:=]\s*[\"'][^\"']{6,}[\"']"), r"\1=STRIPPED"),
    (re.compile(r"\b\d{10,13}\b"), "TS"),
    (re.compile(r"\b[0-9a-fA-F]{32,64}\b"), "HASH"),
]


def strip_volatile(text):
    for rx, rep in VOLATILE_RES:
        text = rx.sub(rep, text)
    return text


def baseline(session, url, timeout=10):
    r = req(session, url, timeout=timeout)
    if r is None:
        return None
    return r, strip_volatile(r.text or "")


def count_outside_baseline(base_text, hit_text, needle, window=120):
    """True bila `needle` muncul di hit_text pada area yang tak ada di baseline."""
    hits = [m.start() for m in re.finditer(re.escape(needle), hit_text)]
    for pos in hits:
        ctx = hit_text[max(0, pos - window):pos + window]
        if ctx not in base_text:
            return True, pos
    return False, -1


def merge_findings():
    with _LOCK:
        src = list(FINDINGS)
    merged = {}
    order = []
    for f in src:
        key = (f["sev"], f["title"])
        if key not in merged:
            m = dict(f)
            m["count"] = 1
            m["paths"] = [f["path"]] if f["path"] else []
            merged[key] = m
            order.append(key)
        else:
            m = merged[key]
            m["count"] += 1
            if f["path"] and f["path"] not in m["paths"]:
                m["paths"].append(f["path"])
            if f.get("confidence") == "confirmed" and m.get("confidence") != "confirmed":
                m["confidence"] = "confirmed"
                m["proof"] = f.get("proof")
    return [merged[k] for k in order]


def normalize_url(target):
    target = target.strip()
    if not target.startswith(("http://", "https://")):
        target = "http://" + target
    return target.rstrip("/")


def make_session(timeout=10, proxy=None, pool=40, delay=0.0, jitter=0.0, headers=None):
    s = requests.Session()
    s.headers.update({"User-Agent": UA, "Accept": "*/*"})
    if headers:
        s.headers.update(headers)
    s.verify = False
    ad = HTTPAdapter(pool_connections=pool, pool_maxsize=pool, max_retries=0)
    s.mount("http://", ad)
    s.mount("https://", ad)
    if proxy:
        s.proxies.update({"http": proxy, "https": proxy})
    if delay and delay > 0:
        set_rate(delay, jitter)
        _orig = s.request

        def _throttled(method, url, **kw):
            _throttle()
            return _orig(method, url, **kw)
        s.request = _throttled
    return s


def req(session, url, method="GET", allow_redirects=True, timeout=10, retries=2, **kw):
    if is_excluded(url):
        return None
    tick()
    if EXTRA_HEADERS:
        hdrs = dict(kw.pop("headers", None) or {})
        for k, v in EXTRA_HEADERS.items():
            hdrs.setdefault(k, v)
        kw["headers"] = hdrs
    has_auth = bool(
        TOKENS.get("a")
        or (getattr(session, "headers", None) or {}).get("Authorization")
        or (getattr(session, "headers", None) or {}).get("Cookie")
    )
    if has_auth:
        _AUTH_STATE["had_auth"] = True
    r = None
    for attempt in range(retries + 1):
        if RATE.get("delay", 0.0) > 0:
            _throttle()
        try:
            r = session.request(method, url, allow_redirects=allow_redirects, timeout=timeout, **kw)
        except Exception:
            return None
        if r.status_code == 429:
            with _LOCK:
                RATE["429_streak"] = RATE.get("429_streak", 0) + 1
                if RATE["429_streak"] >= 3:
                    new_d = min(max(RATE.get("delay", 0.0) * 1.5, 0.25), 5.0)
                    if new_d > RATE.get("delay", 0.0):
                        RATE["delay"] = round(new_d, 2)
                        if not RATE.get("adaptive_warned"):
                            RATE["adaptive_warned"] = True
                            log(f"[!] 429 berulang: adaptive backoff aktif (delay={RATE['delay']}s)", "yellow")
        elif r.status_code < 400:
            with _LOCK:
                RATE["429_streak"] = 0
        if r.status_code in (429, 503) and attempt < retries:
            import time as _t
            ra = r.headers.get("Retry-After")
            try:
                wait = min(float(ra), 3.0) if ra else 0.4 * (attempt + 1)
            except (TypeError, ValueError):
                wait = 0.4 * (attempt + 1)
            _t.sleep(max(0.1, wait))
            continue
        break
    if r is not None and _AUTH_STATE["had_auth"]:
        if r.status_code == 401:
            _AUTH_STATE["401_streak"] += 1
            if _AUTH_STATE["401_streak"] >= 8 and not _AUTH_STATE["warned"]:
                _AUTH_STATE["warned"] = True
                log("[!] Peringatan: 401 berulang saat authenticated scan — token/cookie mungkin kedaluwarsa", "yellow")
        elif r.status_code < 400:
            _AUTH_STATE["401_streak"] = 0
    return r


def get_params(url):
    return re.findall(r"([a-zA-Z0-9_]+)=([^&]*)", urlparse(url).query)


def rebuild(base, params, overrides):
    d = {k: v for k, v in params}
    d.update(overrides)
    return base + "?" + "&".join(f"{k}={quote(str(v))}" for k, v in d.items())


def b64d(s):
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def jwt_hunt(session, url, timeout=10):
    r = req(session, url, timeout=timeout)
    if r is None:
        return None
    blob = " ".join([
        r.headers.get("Set-Cookie", ""),
        r.text[:50000],
        "; ".join(f"{k}={v}" for k, v in r.cookies.get_dict().items()),
    ])
    m = re.search(r"(eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*)", blob)
    return m.group(1) if m else None


def jwt_crack(tok):
    from data import JWT_SECRETS
    parts = tok.split(".")
    signing = f"{parts[0]}.{parts[1]}".encode()
    try:
        sig = b64d(parts[2])
    except Exception:
        return False
    for sec in JWT_SECRETS:
        tick()
        try:
            for cand in (sec, sec.encode().hex(), base64.b64encode(sec.encode()).decode()):
                if hmac.new(cand.encode(), signing, hashlib.sha256).digest() == sig:
                    add_finding("CRITICAL", "JWT HS256", f"SECRET DITEMUKAN: `{sec}` -> forge token admin", extra={"secret": sec})
                    return True
        except Exception:
            continue
    log("JWT crack: secret tidak ada di wordlist", "yellow")
    return False