"""Async HTTP probe engine: pakai httpx.AsyncClient jika tersedia, fallback ke thread pool."""
import asyncio
import concurrent.futures as cf

import requests

from core import is_excluded, is_soft404, tick


def has_httpx():
    try:
        import httpx  # noqa: F401
        return True
    except Exception:
        return False


class _ProbeResp:
    """Adapter ringan agar objek respons httpx & requests seragam untuk is_soft404."""
    def __init__(self, status_code, content):
        self.status_code = status_code
        self.content = content or b""
        self._text = None

    @property
    def text(self):
        if self._text is None:
            self._text = self.content.decode("utf-8", errors="replace")
        return self._text


async def _httpx_probe_all(root, paths, concurrency=60, timeout=6, headers=None, proxy=None):
    import httpx

    sem = asyncio.Semaphore(concurrency)
    results = []
    kw = {"verify": False, "follow_redirects": False, "timeout": timeout}
    if headers:
        kw["headers"] = headers
    if proxy:
        kw["proxy"] = proxy

    async with httpx.AsyncClient(**kw) as client:
        async def one(raw_p):
            p = "/" + raw_p.strip("/")
            url = root.rstrip("/") + p
            if is_excluded(url):
                return
            tick()
            async with sem:
                try:
                    r = await client.get(url)
                except Exception:
                    return
                pr = _ProbeResp(r.status_code, r.content)
                if r.status_code == 200 and is_soft404(pr):
                    return
                if r.status_code in (301, 302, 307, 308, 200, 401, 403, 405, 500):
                    results.append((p, r.status_code, len(pr.content)))

        await asyncio.gather(*(one(p) for p in paths))
    return results


def probe_paths(root, paths, session=None, concurrency=60, timeout=6, headers=None, proxy=None):
    """Probe banyak path secara paralel (httpx async bila tersedia, atau ThreadPoolExecutor)."""
    if has_httpx():
        try:
            return asyncio.run(_httpx_probe_all(
                root, paths, concurrency=concurrency, timeout=timeout, headers=headers, proxy=proxy
            ))
        except Exception:
            pass

    sess = session or requests.Session()
    found = []

    def one(raw_p):
        p = "/" + raw_p.strip("/")
        url = root.rstrip("/") + p
        if is_excluded(url):
            return None
        tick()
        try:
            r = sess.get(url, timeout=timeout, allow_redirects=False, verify=False)
            if r.status_code == 200 and is_soft404(r):
                return None
            if r.status_code in (301, 302, 307, 308, 200, 401, 403, 405, 500):
                return (p, r.status_code, len(r.content or b""))
        except Exception:
            return None
        return None

    with cf.ThreadPoolExecutor(max_workers=min(concurrency, max(1, len(paths)))) as ex:
        for out in ex.map(one, paths):
            if out:
                found.append(out)
    return found


async def _async_dns_probe(names, concurrency=60):
    sem = asyncio.Semaphore(concurrency)
    results = []
    async def one(sub, domain):
        name = f"{sub}.{domain}"
        tick()
        async with sem:
            try:
                ips = await asyncio.to_thread(socket.getaddrinfo, name, None)
                return (name, ips[0][4][0] if ips else "?")
            except Exception:
                return None
    return results

async def resolve_subdomains(domain, subdomains, concurrency=60):
    import socket
    sem = asyncio.Semaphore(concurrency)
    found = []
    async def one(sub):
        tick()
        name = f"{sub}.{domain}"
        async with sem:
            try:
                ips = await asyncio.to_thread(socket.getaddrinfo, name, None)
                return (name, ips[0][4][0] if ips else "?")
            except Exception:
                return None
    tasks = [one(s) for s in subdomains]
    for out in await asyncio.gather(*tasks):
        if out:
            found.append(out)
    return found

def dns_enum(domain, subdomains, concurrency=60):
    try:
        return asyncio.run(resolve_subdomains(domain, subdomains, concurrency))
    except Exception:
        return []
