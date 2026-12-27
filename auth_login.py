"""Auto-login module: deteksi form login, ekstrak CSRF, submit, simpan sesi."""
import re
import requests
from urllib.parse import urljoin
from core import log, set_module, tick

try:
    from bs4 import BeautifulSoup
    _BS4 = True
except ImportError:
    _BS4 = False

def find_login_form(html, base_url):
    """Cari form login di HTML. Return (action_url, method, fields_dict, csrf_field, csrf_token)."""
    if not _BS4:
        # Simple regex fallback
        m = re.search(r'<form[^>]*action=["\']([^"\']+)["\'][^>]*>.*?</form>', html, re.S | re.I)
        if not m:
            return None
        action = urljoin(base_url, m.group(1))
        return (action, "POST", {"username": "", "password": ""}, None, None)

    soup = BeautifulSoup(html, "html.parser")
    for form in soup.find_all("form"):
        inputs = form.find_all("input")
        has_pass = any(inp.get("type", "").lower() == "password" for inp in inputs)
        if not has_pass:
            continue
        action = form.get("action", "")
        action_url = urljoin(base_url, action) if action else base_url
        method = (form.get("method") or "POST").upper()
        fields = {}
        csrf_field = None
        csrf_token = None
        for inp in inputs:
            name = inp.get("name")
            if not name:
                continue
            val = inp.get("value", "")
            itype = inp.get("type", "text").lower()
            if itype == "password":
                fields[name] = ""
            elif itype in ("text", "email"):
                fields[name] = ""
            elif itype == "hidden":
                if any(k in name.lower() for k in ("csrf", "token", "authenticity", "_token")):
                    csrf_field = name
                    csrf_token = val
                else:
                    fields[name] = val
            else:
                fields[name] = val
        return (action_url, method, fields, csrf_field, csrf_token)
    return None

def auto_login(root, session, username, password, timeout=10):
    """Coba login otomatis ke root URL atau common login paths."""
    set_module("auth")
    login_paths = ["/", "/login", "/signin", "/auth/login", "/user/login", "/admin/login"]
    for path in login_paths:
        url = root.rstrip("/") + path
        tick()
        try:
            r = session.get(url, timeout=timeout, verify=False)
            if r.status_code != 200:
                continue
            form_info = find_login_form(r.text, url)
            if not form_info:
                continue
            action_url, method, fields, csrf_field, csrf_token = form_info
            # Fill credentials
            user_field = next((k for k in fields if any(w in k.lower() for w in ("user", "email", "login"))), "username")
            pass_field = next((k for k in fields if "pass" in k.lower()), "password")
            fields[user_field] = username
            fields[pass_field] = password
            if csrf_field:
                fields[csrf_field] = csrf_token or ""
            log(f"Auto-login: mencoba form di {action_url} ({method})", "cyan")
            if method == "POST":
                resp = session.post(action_url, data=fields, timeout=timeout, verify=False, allow_redirects=True)
            else:
                resp = session.get(action_url, params=fields, timeout=timeout, verify=False, allow_redirects=True)
            if resp.status_code in (200, 302, 303):
                # Cek apakah login berhasil (misal tidak ada lagi form login atau ada cookie baru)
                if len(session.cookies) > 0:
                    log(f"Auto-login: berhasil! Cookies: {len(session.cookies)}", "green")
                    return True
                log(f"Auto-login: respons {resp.status_code}, cek manual", "yellow")
                return False
        except Exception as e:
            continue
    log("Auto-login: form tidak ditemukan atau gagal", "yellow")
    return False
