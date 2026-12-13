"""Regresi sensitivitas: pada server yang MEMANG rentan, detektor wajib menemukan."""
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import requests
import urllib3

urllib3.disable_warnings()

import core
import checks


class _VulnHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, code=200, headers=None):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/search":
            return self._send(f"<html><body>Hasil: {q.get('q','')}</body></html>")
        if u.path == "/tmpl":
            v = q.get("name", "")
            out = v.replace("{{7*7}}", "49").replace("${7*7}", "49").replace("{{7*'7'}}", "777777777")
            return self._send(f"<html><body>Halo {out}</body></html>")
        if u.path == "/login":
            if "'" in q.get("user", ""):
                return self._send("You have an error in your SQL syntax; check the manual")
            return self._send("denied")
        return self._send("ok")


class VulnTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), _VulnHandler)
        cls.th = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.th.start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.session = requests.Session()
        cls.session.verify = False

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        core.FINDINGS.clear()

    def test_xss_detected(self):
        checks.check_xss(f"{self.base}/search?q=abc", self.session)
        self.assertTrue([f for f in core.FINDINGS if "XSS" in f["title"]])

    def test_ssti_detected(self):
        checks.check_ssti(f"{self.base}/tmpl?name=abc", self.session)
        ssti = [f for f in core.FINDINGS if "SSTI" in f["title"]]
        self.assertTrue(ssti, "SSTI nyata tidak terdeteksi")
        self.assertEqual(ssti[0]["sev"], "CRITICAL")

    def test_sqli_detected(self):
        checks.check_sqli(f"{self.base}/login?user=1", self.session)
        self.assertTrue([f for f in core.FINDINGS if "SQL" in f["title"]])


if __name__ == "__main__":
    unittest.main(verbosity=2)
