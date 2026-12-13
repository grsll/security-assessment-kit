"""Regresi Batch 2 & 3: crawler, param propagation, NoSQLi, JWT aktif, header/proxy/rate."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import requests
import urllib3

urllib3.disable_warnings()

import authz
import checks
import core
import crawler


class _App(BaseHTTPRequestHandler):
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
        from urllib.parse import urlparse, parse_qs
        u = urlparse(self.path)
        if u.path == "/":
            return self._send(
                '<html><body><form method="POST" action="/login">'
                '<input name="user" value=""><input name="pass" type="password">'
                '<input type="hidden" name="csrf" value="x"></form>'
                '<a href="/search?q=hello">cari</a></body></html>')
        if u.path == "/search":
            return self._send(f"<html><body>{parse_qs(u.query).get('q',[''])[0]}</body></html>")
        if u.path == "/openapi.json":
            return self._send(json.dumps({
                "openapi": "3.0.0",
                "paths": {"/pet/{id}": {"get": {"parameters": [
                    {"name": "id", "in": "path"}]}}}}), ctype="application/json")
        if u.path == "/api/login" or u.path == "/login":
            return self._send(json.dumps({"error": "invalid"}), 400, "application/json")
        return self._send("not found", 404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(n).decode("utf-8", "ignore") if n else ""
        if self.path == "/login":
            try:
                body = json.loads(raw)
            except Exception:
                return self._send(json.dumps({"error": "bad"}), 400, "application/json")
            if isinstance(body.get("user"), dict) and "$ne" in body["user"]:
                return self._send(json.dumps({"_id": "507f1", "role": "admin"}), 200, "application/json")
            return self._send(json.dumps({"error": "denied"}), 401, "application/json")
        return self._send("ok", 200)


class Batch23Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), _App)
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
        core.SOFT404.update({"active": False, "len": 0, "sig": ""})

    def test_crawler_finds_form_and_query(self):
        c = crawler.crawl(self.root + "/", self.session, timeout=5, max_urls=6, max_depth=1)
        self.assertTrue(c["forms"], "form tidak ditemukan")
        self.assertTrue(any("user" in f["fields"] for f in c["forms"]))
        self.assertTrue(c["urls_with_query"], "URL query tidak ditemukan")

    def test_injection_targets_include_openapi(self):
        doc = crawler.parse_openapi(self.root, self.session, timeout=5)
        self.assertIsNotNone(doc, "openapi tidak terdeteksi")
        targets, _ = crawler.injection_targets(self.root, self.session, self.root + "/", openapi=doc, timeout=5)
        names = {t["param"] for t in targets}
        self.assertIn("id", names)
        self.assertTrue({"q", "search"} & names, "param umum tidak masuk")

    def test_nosqli_detected(self):
        targets = [{"url": self.root + "/login", "param": "user", "kind": "form-post"}]
        ok = checks.check_nosqli(self.root, targets, self.session, timeout=5)
        self.assertTrue(ok, "NoSQLi tidak terdeteksi")

    def test_jwt_active_no_token(self):
        ok = checks.check_jwt_active(self.root, self.session, endpoints=["/api/x"], timeout=5)
        self.assertFalse(ok, "tanpa token harus False")

    def test_header_and_token_injection(self):
        core.set_extra_headers({"X-Custom": "abc"})
        r = core.req(self.session, self.root + "/", timeout=5)
        self.assertIsNotNone(r)
        core.set_extra_headers({})
        s = core.make_session(headers={"X-Static": "v"})
        self.assertEqual(s.headers.get("X-Static"), "v")

    def test_rate_throttle(self):
        import time
        s = core.make_session(delay=0.25, headers={"X-T": "1"})
        t0 = time.time()
        s.get(self.root + "/", timeout=5)
        s.get(self.root + "/", timeout=5)
        dt = time.time() - t0
        self.assertGreaterEqual(dt, 0.20, f"throttle tidak bekerja ({dt:.3f}s)")

    def test_bola_requires_two_tokens(self):
        core.FINDINGS.clear()
        ok = authz.bola_diff(self.root, self.session, ["/api/x"], None, None, timeout=5)
        self.assertFalse(ok)

    def test_proxy_applied(self):
        s = core.make_session(proxy="http://127.0.0.1:9")
        self.assertIn("http", s.proxies)


if __name__ == "__main__":
    unittest.main(verbosity=2)