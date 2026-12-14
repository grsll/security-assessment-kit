"""Headless DOM / SPA Analyzer (--browser): intercept XHR/fetch runtime & cek DOM XSS sink."""
import re
from urllib.parse import urlparse

from core import add_finding, log, req, set_module

_DOM_SINKS = re.compile(
    r'\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write|document\.writeln|eval\s*\(|new\s+Function\s*\(|dangerouslySetInnerHTML)\b'
)
_DOM_SOURCES = re.compile(
    r'\b(location\.(?:search|hash|href|pathname)|document\.(?:URL|documentURI|referrer)|window\.name)\b'
)


def has_playwright():
    try:
        import playwright.sync_api  # noqa: F401
        return True
    except Exception:
        return False


def scan_dom_static(text, source_url="/"):
    """Deteksi pola DOM source -> sink pada HTML/JS."""
    if not text:
        return []
    sinks = sorted(set(_DOM_SINKS.findall(text)))
    sources = sorted(set(_DOM_SOURCES.findall(text)))
    if sinks and sources:
        add_finding(
            "MEDIUM",
            "Potensi DOM XSS (source -> sink)",
            f"Source ({', '.join(sources[:3])}) & sink ({', '.join(sinks[:3])}) ditemukan bersamaan",
            urlparse(source_url).path or "/",
            confidence="suspected",
            proof={"sources": sources[:6], "sinks": sinks[:6], "url": source_url},
            fix="Gunakan textContent/createTextNode atau sanitasi DOMPurify sebelum menulis ke DOM.",
        )
        return [{"url": source_url, "sources": sources, "sinks": sinks}]
    return []


def crawl_spa(root, session=None, page_html="", timeout=15, max_pages=6):
    """Render SPA via Playwright (jika tersedia) untuk sadap XHR/fetch & DOM XSS; fallback ke static check."""
    set_module("browser-dom")
    if not has_playwright():
        log("Browser DOM: playwright belum terpasang; menjalankan static DOM sink check", "yellow")
        html = page_html
        if not html and session is not None:
            r = req(session, root, timeout=timeout)
            html = r.text if r is not None else ""
        hits = scan_dom_static(html, root)
        return {"mode": "static-fallback", "endpoints": [], "pages": [], "dom_hits": hits}

    from playwright.sync_api import sync_playwright

    host = (urlparse(root).hostname or "").lower()
    api_urls = []
    seen_ep = set()
    pages = [root]
    seen_pg = {root}
    dom_hits = []

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
        ctx = browser.new_context(ignore_https_errors=True)
        page = ctx.new_page()

        def _on_req(rq):
            u = rq.url
            pu = urlparse(u)
            if (pu.hostname or "").lower() == host and rq.resource_type in ("xhr", "fetch"):
                if pu.path and pu.path not in seen_ep:
                    seen_ep.add(pu.path)
                    api_urls.append(pu.path)

        page.on("request", _on_req)
        idx = 0
        while idx < len(pages) and idx < max_pages:
            u = pages[idx]
            idx += 1
            try:
                page.goto(u, wait_until="networkidle", timeout=timeout * 1000)
                dom_hits.extend(scan_dom_static(page.content(), u))
                hrefs = page.eval_on_selector_all(
                    "a[href]", "els => els.map(e => e.href).filter(Boolean)"
                )
                for h in hrefs[:30]:
                    ph = urlparse(h)
                    if (ph.hostname or "").lower() == host and h not in seen_pg:
                        seen_pg.add(h)
                        pages.append(h)
            except Exception:
                continue
        browser.close()

    log(f"Browser DOM: {len(pages)} halaman SPA -> {len(api_urls)} XHR/fetch endpoint", "cyan")
    return {"mode": "playwright", "endpoints": api_urls, "pages": pages, "dom_hits": dom_hits}
