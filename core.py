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
RATE = {"delay": 0.0, "jitter": 0.0, "_last": 0.0}
EXTRA_HEADERS = {}
TOKENS = {"a": None, "b": None}
PROFILE = {"name": "generic"}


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


def add_finding(sev, title, detail, path="", extra=None, exploit=None, fix=None,
                confidence="suspected", proof=None):
    g = EXPLOIT_GUIDE.get(title, {})
    item = {
        "sev": sev,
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
        if not any(f["title"] == title and f["path"] == path for f in FINDINGS):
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


def req(session, url, method="GET", allow_redirects=True, timeout=10, **kw):
    tick()
    if EXTRA_HEADERS:
        hdrs = dict(kw.pop("headers", None) or {})
        for k, v in EXTRA_HEADERS.items():
            hdrs.setdefault(k, v)
        kw["headers"] = hdrs
    try:
        return session.request(method, url, allow_redirects=allow_redirects, timeout=timeout, **kw)
    except Exception:
        return None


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