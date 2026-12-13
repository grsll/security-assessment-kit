"""Regresi adaptive + mass-assignment readback + key-probe."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import requests
import urllib3

urllib3.disable_warnings()

import adaptive
import api
import core


class _AppHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, code=200, ctype="text/html"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path.startswith("/xmlrpc.php"):
            return self._send("<html><body>Method Not Allowed</body></html>", 405)
        if self.path == "/wp-json/":
            return self._send(json.dumps({"namespaces": ["wp/v2", "wc/v3", "elementor/v1"]}), ctype="application/json")
        if self.path == "/api/need":
            return self._send(json.dumps({"error": "NIS wajib diisi"}), 400, "application/json")
        if self.path == "/api/need?nis=12345/678.090":
            return self._send(json.dumps({"nis": "12345/678.090", "nisn": "00123", "fullName": "Uji"}), ctype="application/json")
        if self.path == "/api/feedback":
            return self._send(json.dumps([]), ctype="application/json")
        return self._send(
            '<html><meta name="generator" content="WordPress 6.7"><body>'
            '<link href="/wp-content/themes/x.css"><div id="root">Contoh NIS: 12345/678.090</div></body></html>')

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(n).decode("utf-8", "ignore") if n else ""
        if self.path == "/api/feedback":
            try:
                body = json.loads(raw)
            except Exception:
                body = {}
            echo = {"id": 1, "content": body.get("content", ""), "avatar": body.get("avatar"),
                    "role": body.get("role", "user"), "is_admin": body.get("is_admin", False)}
            return self._send(json.dumps(echo), 201, "application/json")
        return self._send("ok")


class AdaptiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), _AppHandler)
        cls.th = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.th.start()
        cls.root = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.session = requests.Session()
        cls.session.verify = False

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        core.FINDINGS.clear()
        api.NEED_PARAM.clear()

    def _titles(self):
        return [f["title"] for f in core.FINDINGS]

    def test_profile_detects_wordpress(self):
        r = requests.get(self.root + "/", timeout=5)
        prof = adaptive.build_profile(self.root, self.session, r)
        self.assertIn("wordpress", prof["stacks"])
        self.assertTrue(prof["html"])

    def test_adaptive_flags_generator_version(self):
        r = requests.get(self.root + "/", timeout=5)
        prof = adaptive.build_profile(self.root, self.session, r)
        adaptive.run_adaptive(self.root, self.session, prof, r)
        self.assertTrue([t for t in self._titles() if "generator" in t or "Versi" in t])

    def test_massassignment_from_post_body(self):
        canary = "vulnex-canary-massassign"
        body = {"name": canary, "role": "vulnex-role", "content": f"x {canary}",
                "avatar": "https://evil.example/x.png", "rating": 5}
        hits = []
        r = self.session.post(self.root + "/api/feedback", json=body, timeout=5)
        self.assertEqual(r.status_code, 201)
        self.assertIn(canary, r.text)
        self.assertIn("evil.example", r.text)
        hits.append(("/api/feedback", 201, r.text))
        for hit, code, post_body in hits:
            self.assertIn(canary, post_body, "canary harus terbaca dari body POST")
            self.assertIn("evil.example", post_body, "avatar luar harus terdeteksi")

    def test_key_probe_finds_leak(self):
        page = '<div>Contoh: 12345/678.090</div>'
        r = self.session.get(self.root + "/api/need", timeout=5)
        self.assertEqual(r.status_code, 400)
        m = api.REQUIRED_RE.search(r.text)
        self.assertTrue(m and (m.group(1) or m.group(2)), "param harus terekstrak dari error")
        api.NEED_PARAM.append(("/api/need", "nis"))
        ok = api.probe_key_params(self.root, self.session, page_html=page, timeout=5)
        self.assertTrue(ok, "probe harus menemukan data dengan sampel dari HTML")
        self.assertTrue([t for t in self._titles() if "kunci terpaksa" in t.lower()])

    def test_api_only_profile(self):
        r = requests.get(self.root + "/", timeout=5)
        prof = adaptive.build_profile(self.root, self.session, r)
        self.assertFalse(prof["api_only"])


if __name__ == "__main__":
    unittest.main(verbosity=2)