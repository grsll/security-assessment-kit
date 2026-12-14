"""Import raw HTTP request (Burp/DevTools) & HAR, serta generator PoC curl."""
import json
import shlex
from pathlib import Path
from urllib.parse import parse_qsl, urljoin, urlparse


def _extract_body_params(body, content_type=""):
    params = []
    if not body:
        return params
    ct = (content_type or "").lower()
    if "json" in ct or body.lstrip().startswith("{"):
        try:
            obj = json.loads(body)
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if isinstance(v, (str, int, float, bool)) or v is None:
                        params.append((str(k), "" if v is None else str(v), "json"))
                return params
        except Exception:
            pass
    if "x-www-form-urlencoded" in ct or ("=" in body and "&" in body and "<" not in body[:20]):
        for k, v in parse_qsl(body, keep_blank_values=True):
            params.append((k, v, "form-post"))
    return params


def parse_raw_request(text, default_scheme="https"):
    """Parse raw HTTP request (format Burp/curl-trace) -> dict siap scan."""
    norm = (text or "").replace("\r\n", "\n")
    head, _, body = norm.partition("\n\n")
    lines = [ln for ln in head.split("\n") if ln.strip()]
    if not lines:
        raise ValueError("Raw request kosong")

    parts = lines[0].strip().split()
    if len(parts) < 2:
        raise ValueError(f"Request line tidak valid: {lines[0]!r}")
    method = parts[0].upper()
    target = parts[1]

    headers = {}
    host = ""
    for ln in lines[1:]:
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        k, v = k.strip(), v.strip()
        if k.lower() == "host":
            host = v
        elif k.lower() == "content-length":
            continue
        else:
            headers[k] = v

    if target.startswith(("http://", "https://")):
        full_url = target
    else:
        if not host:
            raise ValueError("Header Host tidak ditemukan pada raw request")
        base = f"{default_scheme}://{host}"
        full_url = urljoin(base, target)

    p = urlparse(full_url)
    params = [(k, v, "query") for k, v in parse_qsl(p.query, keep_blank_values=True)]
    ct = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
    params.extend(_extract_body_params(body, ct))

    return {
        "method": method,
        "url": full_url,
        "headers": headers,
        "body": body,
        "params": params,
    }


def parse_har(path):
    """Parse file .har -> list request dict."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = (raw.get("log") or {}).get("entries") or []
    out = []
    for ent in entries:
        rq = ent.get("request") or {}
        method = (rq.get("method") or "GET").upper()
        url = rq.get("url") or ""
        if not url.startswith(("http://", "https://")):
            continue
        headers = {}
        for h in rq.get("headers") or []:
            name = (h.get("name") or "").strip()
            val = h.get("value") or ""
            if not name or name.startswith(":") or name.lower() == "content-length":
                continue
            headers[name] = val
        pd = rq.get("postData") or {}
        body = pd.get("text") or ""
        ct = pd.get("mimeType") or next((v for k, v in headers.items() if k.lower() == "content-type"), "")
        p = urlparse(url)
        params = [(k, v, "query") for k, v in parse_qsl(p.query, keep_blank_values=True)]
        params.extend(_extract_body_params(body, ct))
        out.append({
            "method": method,
            "url": url,
            "headers": headers,
            "body": body,
            "params": params,
        })
    return out


def load_requests(path, default_scheme="https"):
    """Muat raw HTTP request (.txt) atau HAR (.har/.json) -> list request dict."""
    p = Path(path)
    text = p.read_text(encoding="utf-8", errors="replace")
    if p.suffix.lower() == ".har" or text.lstrip().startswith("{"):
        try:
            reqs = parse_har(p)
            if reqs:
                return reqs
        except Exception:
            if p.suffix.lower() == ".har":
                raise
    return [parse_raw_request(text, default_scheme=default_scheme)]


def build_curl_poc(url, method="GET", headers=None, data=None):
    """Bangun perintah curl PoC yang aman di-copy untuk verifikasi temuan."""
    parts = ["curl", "-sk", "-X", (method or "GET").upper()]
    for k, v in (headers or {}).items():
        if k.lower() in ("host", "content-length", "connection"):
            continue
        parts.extend(["-H", f"{k}: {v}"])
    if data:
        parts.extend(["--data-raw", str(data)])
    parts.append(url)
    return " ".join(shlex.quote(x) for x in parts)


def finding_curl_poc(base_url, finding):
    """Buat perintah curl PoC untuk sebuah finding berdasarkan path & proof."""
    path = (finding or {}).get("path") or ""
    if not path:
        return ""
    if path.startswith(("http://", "https://")):
        target_url = path
    elif path.startswith("/"):
        target_url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
    else:
        return ""
    proof = finding.get("proof") or {}
    method = "GET"
    if isinstance(proof, dict) and proof.get("method"):
        method = str(proof["method"]).upper()
    return build_curl_poc(target_url, method=method)
