"""Regresi modul race, cve, cache, sarif."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import requests
import urllib3

urllib3.disable_warnings()

import cache
import core
import cve
import race
import sarif


class _RaceServer(BaseHTTPRequestHandler):
    n = 0
    lock = threading.Lock()

    def log_message(self, *a):
        pass

    def _j(self, obj, code=200):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        self.rfile.read(n)
        with _RaceServer.lock:
            _RaceServer.n += 1
            cur = _RaceServer.n
        if urlparse(self.path).path == "/api/claim":
            return self._j({"success": True, "id": f"claim-{cur}", "remaining": 10 - cur})
        return self._j({"ok": True})


class RaceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _RaceServer)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.root = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.session = requests.Session()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        core.FINDINGS.clear()
        _RaceServer.n = 0

    def test_find_targets(self):
        eps = ["/api/claim", "/api/news", "/api/vote", "/api/like"]
        self.assertIn("/api/claim", race.find_targets(eps))
        self.assertNotIn("/api/news", race.find_targets(eps))

    def test_burst_sends_all(self):
        res = race.burst(self.session, self.root + "/api/claim", n=6, timeout=5)
        self.assertEqual(len(res), 6)
        self.assertTrue(all(s == 200 for s, _ in res))

    def test_analyze_distinct_ids(self):
        res = [("200", json.dumps({"success": True, "id": f"c{i}"})) for i in range(4)]
        info = race.analyze(res)
        self.assertEqual(info["successes"], 4)
        self.assertGreaterEqual(info["distinct_ids"], 4)

    def test_detect_reports_race(self):
        ok = race.detect(self.root, self.session, ["/api/claim"], timeout=5, n=8)
        self.assertTrue(ok, "race harus terdeteksi")
        titles = [f["title"] for f in core.FINDINGS]
        self.assertTrue(any("Race" in t for t in titles), titles)

    def test_no_race_on_boring_endpoint(self):
        ok = race.detect(self.root, self.session, ["/api/news"], timeout=5, n=4)
        self.assertFalse(ok)


class _CveServer(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/api/search/nginx/nginx"):
            body = [{
                "id": "CVE-2021-23017",
                "cvss": 7.7,
                "summary": "nginx resolver off-by-one",
                "vulnerable_configuration": ["cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"],
            }]
            b = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
            return
        self.send_response(404)
        self.end_headers()


class CveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _CveServer)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}" + "/api/search/{vendor}/{product}"
        cls.session = requests.Session()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        core.FINDINGS.clear()
        cve._cache.clear()

    def test_collect_versions_from_headers(self):
        vers = cve.collect_versions({"Server": "nginx/1.18.0 (Ubuntu)"}, "<html></html>")
        self.assertTrue(any(v["product"] == "nginx" and v["version"] == "1.18.0" for v in vers), vers)

    def test_collect_versions_generator_meta(self):
        body = '<meta name="generator" content="Elementor 3.32.4">'
        vers = cve.collect_versions({}, body)
        self.assertTrue(any(v["product"] == "elementor" and v["version"] == "3.32.4" for v in vers), vers)

    def test_lookup_matches_version(self):
        res = cve.lookup("nginx", "nginx", "1.18.0", self.session, timeout=4, base=self.base)
        self.assertTrue(res)
        self.assertEqual(res[0]["id"], "CVE-2021-23017")

    def test_lookup_other_version_no_match(self):
        res = cve.lookup("nginx", "nginx", "9.9.9", self.session, timeout=4, base=self.base)
        self.assertEqual(res, [])

    def test_check_creates_finding(self):
        vers = [{"vendor": "nginx", "product": "nginx", "version": "1.18.0", "source": "test"}]
        ok = cve.check(vers, self.session, timeout=4, base=self.base)
        self.assertTrue(ok)
        f = [x for x in core.FINDINGS if "CVE" in x["title"]]
        self.assertTrue(f)
        self.assertEqual(f[0]["sev"], "MEDIUM")
        self.assertEqual(f[0]["confidence"], "suspected")


class _CacheServer(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        p = urlparse(self.path).path
        if p.startswith("/api/auth/me/"):
            body = json.dumps({"email": "admin@example.test", "token": "abc"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Cache", "HIT")
            self.send_header("Cache-Control", "public, max-age=600")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"<html>ok</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Cache", "MISS")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class CacheTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _CacheServer)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.root = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.session = requests.Session()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        core.FINDINGS.clear()

    def test_detect_layer(self):
        info = cache.detect_layer(self.root, self.session, timeout=4)
        self.assertIsNotNone(info)
        self.assertIn("x-cache", info["markers"])

    def test_deception_detected(self):
        ok = cache.deception(self.root, self.session, ["/api/auth/me"], timeout=4)
        self.assertTrue(ok)
        f = [x for x in core.FINDINGS if "Cache deception" in x["title"]]
        self.assertTrue(f)
        self.assertEqual(f[0]["sev"], "HIGH")

    def test_poisoning_reflection(self):
        class S(_CacheServer):
            pass

        # server yang memantulkan X-Forwarded-Host
        class Echo(_CacheServer):
            def do_GET(self):
                marker = self.headers.get("X-Forwarded-Host", "")
                body = f"<html>{marker}</html>".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Echo)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            root = f"http://127.0.0.1:{srv.server_address[1]}"
            ok = cache.poisoning(root, self.session, timeout=4)
            self.assertTrue(ok)
            self.assertTrue(any("poisoning" in f["title"].lower() for f in core.FINDINGS))
        finally:
            srv.shutdown()


class SarifTest(unittest.TestCase):
    def test_build_structure(self):
        rows = [
            {"sev": "CRITICAL", "title": "Bucket S3 anonim (list)", "detail": "x",
             "path": "https://s3/x", "confidence": "confirmed", "count": 1,
             "proof": {"a": 1}, "fix": "matikan public access"},
            {"sev": "LOW", "title": "Versi server bocor", "detail": "nginx", "path": "",
             "confidence": "suspected", "count": 1},
        ]
        doc = sarif.build("https://t", rows, {"scanned_at": "2026-01-01T00:00:00", "tests_run": 10})
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "VULNEX")
        self.assertEqual(len(run["results"]), 2)
        levels = {r["ruleId"]: r["level"] for r in run["results"]}
        self.assertEqual(levels["bucket-s3-anonim-list"], "error")
        self.assertEqual(levels["versi-server-bocor"], "note")
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 2)
        json.dumps(doc)  # harus serializable

    def test_security_severity_present(self):
        rows = [{"sev": "HIGH", "title": "X", "detail": "", "path": "", "confidence": "confirmed"}]
        doc = sarif.build("https://t", rows, {})
        rule = doc["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertEqual(rule["properties"]["security-severity"], "8.0")


if __name__ == "__main__":
    unittest.main(verbosity=2)