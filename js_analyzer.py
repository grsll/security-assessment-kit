"""JS Bundle & Source Map Analyzer: ekstrak endpoint tersembunyi, secret, dan .js.map."""
import json
import re
from urllib.parse import urljoin, urlparse

from core import add_finding, log, req, set_module

_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
_SOURCEMAP_RE = re.compile(r'//[#@]\s*sourceMappingURL=([^\s\'"`]+)')

_ENDPOINT_RE = re.compile(
    r'["\'](/(?:api|v[1-9]\d*|graphql|gql|admin|auth|oauth2?|internal|webhooks?|uploads?|users?|orders?|payments?|checkout)[a-zA-Z0-9_/\-{}.?=&]*)["\']'
)

_SECRET_PATTERNS = [
    ("AWS Access Key", re.compile(r'\b(AKIA[0-9A-Z]{16})\b')),
    ("Google API Key", re.compile(r'\b(AIza[0-9A-Za-z\-_]{35})\b')),
    ("Stripe Live Key", re.compile(r'\b(sk_live_[0-9a-zA-Z]{16,})\b')),
    ("GitHub Token", re.compile(r'\b((?:gh[pousr]|github_pat)_[0-9A-Za-z_]{20,})\b')),
    ("Slack Token", re.compile(r'\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b')),
    ("Private Key", re.compile(r'(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)')),
    ("Hardcoded JWT", re.compile(r'\b(eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})\b')),
    ("Generic Secret/API Key", re.compile(
        r'(?i)(?:api_?key|secret_?key|client_?secret|auth_?token|access_?token|private_?key)\s*[:=]\s*["\']([A-Za-z0-9_\-\.]{16,80})["\']'
    )),
]

_S3_RE = re.compile(r'https?://([a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com[^\s"\'`<>]*)', re.I)
_CUSTOM_S3_RE = re.compile(
    r'(https?://(?:s3|storage|minio|bucket|oss|spaces|cdn)[.-][a-z0-9.-]+(?::\d+)?/[a-z0-9._/-]+)',
    re.I,
)
_INTERNAL_URL_RE = re.compile(
    r'https?://(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d+)?[^\s"\'`<>]*'
)
_TOKEN_STORAGE_RE = re.compile(
    r'\b(localStorage|sessionStorage)\.setItem\s*\(\s*["\']([^"\']*(?:token|jwt|auth|access|refresh|session|bearer|secret)[^"\']*)["\']',
    re.I,
)
_DOM_SINK_RE = re.compile(
    r'\b(dangerouslySetInnerHTML|innerHTML\s*=|outerHTML\s*=|document\.write\s*\()'
)

_PLACEHOLDER_HINTS = ("example", "placeholder", "your_", "xxxx", "dummy", "changeme", "test_key", "123456")


def _mask(val):
    if len(val) <= 10:
        return val[:3] + "***"
    return val[:6] + "..." + val[-4:]


def _is_placeholder(val):
    low = val.lower()
    return any(h in low for h in _PLACEHOLDER_HINTS) or len(set(val)) < 6


def collect_js_urls(root, page_html="", crawl_pages=None, extra_wh=None, limit=30):
    """Kumpulkan URL file .js unik dari HTML, hasil crawl, dan wayharvest."""
    base_host = (urlparse(root).hostname or "").lower()
    seen = set()
    out = []

    def add(raw):
        if not raw or raw.startswith("data:"):
            return
        u = urljoin(root + "/", raw.strip())
        p = urlparse(u)
        if p.scheme not in ("http", "https"):
            return
        h = (p.hostname or "").lower()
        if base_host and h != base_host and not h.endswith("." + base_host):
            return
        if u not in seen:
            seen.add(u)
            out.append(u)

    if page_html:
        for m in _SCRIPT_SRC_RE.finditer(page_html):
            add(m.group(1))
    for u in (crawl_pages or []):
        if ".js" in urlparse(u).path.lower():
            add(u)
    if isinstance(extra_wh, dict):
        for u in (extra_wh.get("js_files") or []):
            add(u)
    return out[:limit]


def analyze_js_text(js_url, text):
    """Ekstrak endpoint, secret, referensi S3, URL internal, token storage, dan DOM sink dari konten JS."""
    if not text:
        return {
            "endpoints": [],
            "secrets": [],
            "s3": [],
            "internal_urls": [],
            "token_storage": [],
            "dom_sinks": [],
        }

    endpoints = []
    seen_ep = set()
    for m in _ENDPOINT_RE.finditer(text):
        ep = m.group(1).split("?")[0]
        if len(ep) > 2 and ep not in seen_ep:
            seen_ep.add(ep)
            endpoints.append(ep)

    secrets = []
    seen_sec = set()
    _sec_clf = None
    try:
        from ml_engine import SecretClassifier
        _sec_clf = SecretClassifier()
    except Exception:
        _sec_clf = None
    for kind, rx in _SECRET_PATTERNS:
        for m in rx.finditer(text):
            val = m.group(1)
            if _is_placeholder(val):
                continue
            sec_meta = {}
            if _sec_clf is not None and kind != "Private Key":
                sc = _sec_clf.score_secret(val, context=kind)
                if not sc["is_real_secret"] and kind == "Generic Secret/API Key":
                    continue
                sec_meta = {"ml_prob": sc["prob"], "entropy": sc["entropy"]}
            key = (kind, val)
            if key not in seen_sec:
                seen_sec.add(key)
                item = {"kind": kind, "preview": _mask(val), "source": js_url}
                item.update(sec_meta)
                secrets.append(item)

    s3 = sorted(set(_S3_RE.findall(text)) | set(_CUSTOM_S3_RE.findall(text)))
    internal_urls = sorted(set(_INTERNAL_URL_RE.findall(text)))

    token_storage = []
    seen_ts = set()
    for m in _TOKEN_STORAGE_RE.finditer(text):
        item = f"{m.group(1)}.setItem('{m.group(2)}')"
        if item not in seen_ts:
            seen_ts.add(item)
            token_storage.append({"pattern": item, "source": js_url})

    dom_sinks = []
    seen_ds = set()
    for m in _DOM_SINK_RE.finditer(text):
        sink = m.group(1).rstrip("=( ")
        if sink not in seen_ds:
            seen_ds.add(sink)
            dom_sinks.append({"sink": sink, "source": js_url})

    return {
        "endpoints": endpoints[:100],
        "secrets": secrets[:20],
        "s3": s3[:20],
        "internal_urls": internal_urls[:20],
        "token_storage": token_storage[:20],
        "dom_sinks": dom_sinks[:20],
    }


def check_sourcemap(js_url, js_text, session, timeout=10):
    """Cek apakah .js.map terekspos dan scan sourcesContent bila ada."""
    candidates = []
    tail = (js_text or "")[-512:]
    m = _SOURCEMAP_RE.search(tail)
    if m:
        ref = m.group(1).strip()
        if not ref.startswith("data:"):
            candidates.append(urljoin(js_url, ref))
    base_no_q = js_url.split("?")[0]
    if base_no_q.endswith(".js"):
        fallback = base_no_q + ".map"
        if fallback not in candidates:
            candidates.append(fallback)

    for map_url in candidates:
        r = req(session, map_url, timeout=timeout)
        if r is None or r.status_code != 200:
            continue
        body = r.text or ""
        if "<html" in body[:200].lower():
            continue
        try:
            data = json.loads(body)
        except Exception:
            continue
        if not isinstance(data, dict) or not ("mappings" in data or "sources" in data):
            continue
        sources = data.get("sources") or []
        add_finding(
            "MEDIUM",
            "Source Map JS terekspos",
            f"{map_url} dapat diakses ({len(sources)} file sumber tercantum)",
            urlparse(map_url).path,
            confidence="confirmed",
            proof={"map_url": map_url, "sources_count": len(sources), "sample_sources": sources[:10]},
            fix="Jangan deploy file .js.map ke production atau batasi akses di web server/CDN.",
        )
        extra_eps, extra_secs = [], []
        for idx, src_code in enumerate((data.get("sourcesContent") or [])[:10]):
            if isinstance(src_code, str) and src_code:
                res = analyze_js_text(f"{map_url}#source[{idx}]", src_code[:200000])
                extra_eps.extend(res["endpoints"])
                extra_secs.extend(res["secrets"])
        return {"map_url": map_url, "sources": sources[:50], "endpoints": extra_eps, "secrets": extra_secs}
    return None


def scan_js_bundles(root, session, page_html="", crawl_pages=None, extra_wh=None, timeout=10, limit=30):
    """Ambil & analisis semua JS bundle untuk endpoint tersembunyi, secret, dan source map."""
    set_module("js-analyzer")
    urls = collect_js_urls(root, page_html=page_html, crawl_pages=crawl_pages, extra_wh=extra_wh, limit=limit)
    all_eps = []
    all_secrets = []
    sourcemaps = []
    s3_refs = []
    internal_refs = []
    token_storage_refs = []
    dom_sink_refs = []

    for u in urls:
        r = req(session, u, timeout=timeout)
        if r is None or r.status_code != 200:
            continue
        ct = (r.headers.get("Content-Type") or "").lower()
        text = r.text or ""
        if "html" in ct and "<html" in text[:200].lower():
            continue
        res = analyze_js_text(u, text[:500000])
        all_eps.extend(res["endpoints"])
        all_secrets.extend(res["secrets"])
        s3_refs.extend(res["s3"])
        internal_refs.extend(res["internal_urls"])
        token_storage_refs.extend(res["token_storage"])
        dom_sink_refs.extend(res["dom_sinks"])

        sm = check_sourcemap(u, text, session, timeout=timeout)
        if sm:
            sourcemaps.append(sm["map_url"])
            all_eps.extend(sm["endpoints"])
            all_secrets.extend(sm["secrets"])

    all_eps = list(dict.fromkeys(all_eps))
    s3_refs = sorted(set(s3_refs))
    internal_refs = sorted(set(internal_refs))

    for sec in all_secrets[:10]:
        add_finding(
            "HIGH",
            "Potensi secret/token di JS bundle",
            f"{sec['kind']} ({sec['preview']}) ditemukan di {sec['source']}",
            urlparse(sec["source"]).path,
            confidence="confirmed",
            proof=sec,
            fix="Pindahkan secret ke backend/environment server dan segera rotasi kredensial yang terekspos.",
        )

    if s3_refs:
        add_finding(
            "INFO",
            "Referensi bucket S3 di JS bundle",
            f"{len(s3_refs)} URL S3 ditemukan: {', '.join(s3_refs[:5])}",
            "",
            confidence="confirmed",
            proof={"s3": s3_refs[:20]},
        )

    if internal_refs:
        add_finding(
            "LOW",
            "URL internal/private IP di JS bundle",
            f"{len(internal_refs)} URL internal ditemukan: {', '.join(internal_refs[:5])}",
            "",
            confidence="confirmed",
            proof={"internal_urls": internal_refs[:20]},
            fix="Hapus referensi host/IP internal dari build frontend production.",
        )

    if token_storage_refs:
        sample_ts = [x["pattern"] for x in token_storage_refs[:5]]
        add_finding(
            "MEDIUM",
            "Token/sesi disimpan di Web Storage (localStorage/sessionStorage)",
            f"{len(token_storage_refs)} pola penyimpanan token di client-side: {', '.join(sample_ts)}",
            urlparse(token_storage_refs[0]["source"]).path,
            confidence="confirmed",
            proof={"token_storage": token_storage_refs[:20]},
            fix="Pindahkan token autentikasi ke cookie HttpOnly, Secure, SameSite agar tidak dapat dicuri via XSS.",
        )

    if dom_sink_refs:
        sample_ds = sorted({x["sink"] for x in dom_sink_refs})
        add_finding(
            "LOW",
            "Sink DOM berisiko XSS di JS bundle",
            f"Penggunaan sink DOM ({', '.join(sample_ds)}) ditemukan di {len(dom_sink_refs)} lokasi JS bundle",
            urlparse(dom_sink_refs[0]["source"]).path,
            confidence="heuristic",
            proof={"dom_sinks": dom_sink_refs[:20]},
            fix="Pastikan seluruh input HTML disanitasi ketat (mis. DOMPurify) sebelum dirender ke DOM.",
        )

    if all_eps:
        log(f"JS Analyzer: {len(urls)} bundle -> {len(all_eps)} endpoint, {len(all_secrets)} secret, {len(sourcemaps)} sourcemap", "cyan")

    return {
        "js_count": len(urls),
        "endpoints": all_eps,
        "secrets": all_secrets,
        "sourcemaps": sourcemaps,
        "s3": s3_refs,
        "internal_urls": internal_refs,
        "token_storage": token_storage_refs,
        "dom_sinks": dom_sink_refs,
    }
