"""Pemetaan versi komponen -> CVE (CIRCL CVE-Search API, tanpa API key).

Mengumpulkan versi dari header/HTML/JS (nginx, WordPress, Elementor, jQuery, PHP,
dst), lalu mencari CVE yang menyebut versi tersebut. Hasil selalu `suspected`
karena kecocokan CPE perlu verifikasi manual.
"""
import json
import re

from core import add_finding, log, req, set_module, tick

CIRCL = "https://cve.circl.lu/api/search/{vendor}/{product}"
NVD = ("https://services.nvd.nist.gov/rest/json/cves/2.0"
       "?cpeName=cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*")
MAX_PER_COMPONENT = 5
_cache = {}

# (regex, vendor, product, sumber)
VERSION_PATTERNS = [
    (re.compile(r"(?i)\bnginx/(\d+\.\d+(?:\.\d+)?)"), "nginx", "nginx", "Server header"),
    (re.compile(r"(?i)\bopenresty/(\d+\.\d+(?:\.\d+)?)"), "openresty", "openresty", "Server header"),
    (re.compile(r"(?i)\bApache/(\d+\.\d+(?:\.\d+)?)"), "apache", "http_server", "Server header"),
    (re.compile(r"(?i)\bIIS/(\d+\.\d+)"), "microsoft", "internet_information_services", "Server header"),
    (re.compile(r"(?i)X-Powered-By:\s*PHP/(\d+\.\d+(?:\.\d+)?)"), "php", "php", "X-Powered-By"),
    (re.compile(r'(?i)content="WordPress\s+(\d+\.\d+(?:\.\d+)?)'), "wordpress", "wordpress", "generator meta"),
    (re.compile(r'(?i)content="Elementor\s+(\d+\.\d+(?:\.\d+)?)'), "elementor", "elementor", "generator meta"),
    (re.compile(r'(?i)content="WooCommerce\s+(\d+\.\d+(?:\.\d+)?)'), "woocommerce", "woocommerce", "generator meta"),
    (re.compile(r'(?i)content="Drupal\s+(\d+\.\d+(?:\.\d+)?)'), "drupal", "drupal", "generator meta"),
    (re.compile(r'(?i)content="Joomla!\s*(\d+\.\d+(?:\.\d+)?)'), "joomla", "joomla", "generator meta"),
    (re.compile(r"(?i)jquery[/-](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js"), "jquery", "jquery", "script src"),
    (re.compile(r"[?&]ver=(\d+\.\d+(?:\.\d+)?)"), None, None, "asset ?ver="),
    (re.compile(r'(?i)content="([A-Za-z][\w .-]{2,20})\s+(\d+\.\d+(?:\.\d+)?)'), None, None, "generator meta"),
]


def collect_versions(headers=None, body="", js_texts=None):
    """Kumpulkan (vendor, product, version, sumber) dari header + HTML + JS."""
    blob = ""
    if headers:
        blob += "\n".join(f"{k}: {v}" for k, v in headers.items()) + "\n"
    blob += (body or "")
    if js_texts:
        blob += "\n" + "\n".join(t[:200000] for t in js_texts if t)
    found, seen = [], set()

    def add(vendor, product, ver, src):
        if not (vendor and product and ver):
            return
        key = (vendor, product, ver)
        if key in seen:
            return
        seen.add(key)
        found.append({"vendor": vendor, "product": product, "version": ver, "source": src})

    for rx, vendor, product, src in VERSION_PATTERNS:
        for m in rx.finditer(blob):
            if vendor and product:
                add(vendor, product, m.group(1), src)
            elif m.lastindex and m.lastindex >= 2:
                name = re.sub(r"[^a-z0-9]+", "_", m.group(1).lower()).strip("_")
                add(name, name, m.group(2), src)
            else:
                add("wordpress", "wordpress_plugin", m.group(1), src)
    return found


def _vtuple(v):
    out = []
    for part in re.split(r"[.\-]", str(v)):
        m = re.match(r"(\d+)", part)
        out.append(int(m.group(1)) if m else 0)
    return tuple(out[:4])


def _ver_lt(a, b):
    ta, tb = _vtuple(a), _vtuple(b)
    n = max(len(ta), len(tb))
    ta += (0,) * (n - len(ta))
    tb += (0,) * (n - len(tb))
    return ta < tb


def _version_in_cpe(version, cpes):
    """Cocokkan versi dengan daftar CPE (format lama)."""
    v = version.split(".")
    for cpe in cpes or []:
        if not isinstance(cpe, str):
            continue
        if f":{version}:" in cpe or cpe.endswith(f":{version}"):
            return True
        if len(v) >= 2 and f":{v[0]}.{v[1]}." in cpe:
            return True
    return False


def _flatten(data):
    """Normalisasi respons CIRCL: list lama ATAU dict {results:{src:[[id,obj]]}}."""
    if isinstance(data, list):
        return [d for d in data if isinstance(d, dict)]
    if not isinstance(data, dict):
        return []
    out = []
    results = data.get("results")
    if isinstance(results, list):
        out.extend(x for x in results if isinstance(x, dict))
    elif isinstance(results, dict):
        for src_items in results.values():
            if not isinstance(src_items, list):
                continue
            for item in src_items:
                if isinstance(item, list) and len(item) >= 2 and isinstance(item[1], dict):
                    out.append(item[1])
                elif isinstance(item, dict):
                    out.append(item)
    return out


def _cvss(obj):
    if isinstance(obj.get("cvss"), (int, float)):
        return float(obj["cvss"])
    metrics = obj.get("metrics") or {}
    best = 0.0
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        for m in metrics.get(key) or []:
            data = (m or {}).get("cvssData") or {}
            score = data.get("baseScore") or (m or {}).get("baseScore")
            if isinstance(score, (int, float)):
                best = max(best, float(score))
    return best


def _summary(obj):
    if obj.get("summary"):
        return str(obj["summary"])
    for d in obj.get("descriptions") or []:
        if isinstance(d, dict) and d.get("lang", "en").startswith("en"):
            return str(d.get("value") or "")
    return ""


def _affected(version, obj):
    """True bila `version` termasuk rentang rentan."""
    cpes = obj.get("vulnerable_configuration") or obj.get("vulnerable_configuration_cpe_2_2")
    if cpes and _version_in_cpe(version, cpes):
        return True
    for conf in obj.get("configurations") or []:
        for node in (conf or {}).get("nodes") or []:
            for cm in (node or {}).get("cpeMatch") or []:
                crit = cm.get("criteria") or ""
                if f":{version}:" in crit or crit.endswith(f":{version}"):
                    return True
                start = cm.get("versionStartIncluding")
                end_excl = cm.get("versionEndExcluding")
                end_incl = cm.get("versionEndIncluding")
                if (start or end_excl or end_incl) and crit:
                    ok = True
                    if start and _ver_lt(version, start):
                        ok = False
                    if end_excl and not _ver_lt(version, end_excl):
                        ok = False
                    if end_incl and _ver_lt(end_incl, version):
                        ok = False
                    if ok:
                        return True
    return False


# NVD kadang memindahkan vendor/produk; coba beberapa alias.
CPE_ALIASES = {
    ("nginx", "nginx"): [("f5", "nginx"), ("nginx", "nginx")],
    ("elementor", "elementor"): [("elementor", "elementor_page_builder"),
                                 ("elementor", "elementor_website_builder"),
                                 ("elementor", "elementor")],
    ("openresty", "openresty"): [("openresty", "openresty"), ("f5", "nginx")],
}


def lookup_nvd(vendor, product, version, session, timeout=15):
    """NVD 2.0: filter langsung per CPE (presisi, tanpa tebak-tebakan versi)."""
    vulns = []
    for v_alias, p_alias in CPE_ALIASES.get((vendor, product), [(vendor, product)]):
        tick()
        url = NVD.format(vendor=v_alias, product=p_alias, version=version)
        r = req(session, url, timeout=timeout)
        if r is None or r.status_code != 200:
            continue
        try:
            data = json.loads(r.text)
        except Exception:
            continue
        vulns = data.get("vulnerabilities") or []
        if vulns:
            break
    if not vulns:
        return []
    out = []
    for v in vulns:
        c = (v or {}).get("cve") or {}
        out.append({"id": c.get("id"), "cvss": _cvss(c), "summary": _summary(c)[:160]})
    out.sort(key=lambda x: x.get("cvss") or 0, reverse=True)
    return out[:MAX_PER_COMPONENT]


def lookup(vendor, product, version, session, timeout=8, base=None, pages=2):
    key = (vendor, product, version)
    if key in _cache:
        return _cache[key]
    if not base:
        res = lookup_nvd(vendor, product, version, session, timeout=max(timeout, 12))
        if res is not None:
            _cache[key] = res
            return res
        log(f"CVE: NVD tidak menjawab untuk {product} {version}, coba CIRCL", "yellow")
    tmpl = base or CIRCL
    items = []
    for page in range(1, pages + 1):
        tick()
        url = tmpl.format(vendor=vendor, product=product)
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}page={page}&page_size=100"
        r = req(session, url, timeout=timeout)
        if r is None or r.status_code != 200:
            if page == 1:
                _cache[key] = None
                return None
            break
        try:
            data = json.loads(r.text)
        except Exception:
            _cache[key] = None
            return None
        batch = _flatten(data)
        items.extend(batch)
        total = data.get("total_count") if isinstance(data, dict) else None
        if not batch or (isinstance(total, int) and page * 100 >= total):
            break

    matched = [c for c in items if _affected(version, c)]
    matched.sort(key=lambda c: _cvss(c), reverse=True)
    out = []
    for c in matched[:MAX_PER_COMPONENT]:
        out.append({"id": c.get("id") or c.get("cveMetadata", {}).get("cveId"),
                    "cvss": _cvss(c),
                    "summary": _summary(c)[:160]})
    _cache[key] = out
    return out


def check(versions, session, timeout=8, base=None):
    """Cari CVE untuk setiap versi yang terdeteksi."""
    set_module("cve")
    if not versions:
        log("CVE: tidak ada versi komponen yang bisa dipetakan", "green")
        return False
    hit, offline = False, False
    for comp in versions[:8]:
        res = lookup(comp["vendor"], comp["product"], comp["version"], session, timeout, base=base)
        if res is None:
            offline = True
            continue
        if not res:
            log(f"CVE: {comp['product']} {comp['version']} — tidak ada CVE cocok", "green")
            continue
        top = res[0]
        ids = ", ".join(f"{c['id']}(cvss {c['cvss']})" for c in res if c.get("id"))
        add_finding("MEDIUM", "CVE kandidat untuk komponen terdeteksi",
                    f"{comp['product']} {comp['version']} ({comp['source']}): {ids}",
                    "", confidence="suspected",
                    proof={"component": f"{comp['vendor']}/{comp['product']}",
                           "version": comp["version"], "cves": res,
                           "top_summary": top.get("summary", "")})
        hit = True
    if offline and not hit:
        log("CVE: API CIRCL tidak terjangkau (offline) — dilewati", "yellow")
    return hit