"""Unit test untuk fitur baru: js_analyzer, req_import, scope/429 backoff, checkpoint."""
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import api
import async_engine
import browser_dom
import checkpoint
import checks
import core
import exploit
import js_analyzer
import req_import
import store
import templates
import vulnex


class _MockServer(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="application/json"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path == "/app.js":
            js = (
                'fetch("/api/v2/admin/users");\n'
                'const aws = "AKIA9X8Y7Z6W5V4U3T2S";\n'
                'const placeholder = "your_api_key_placeholder_here";\n'
                '//# sourceMappingURL=app.js.map\n'
            )
            return self._send(200, js, "application/javascript")
        if self.path == "/app.js.map":
            sm = {
                "version": 3,
                "sources": ["src/secret.ts"],
                "mappings": "AAAA",
                "sourcesContent": ['const ep = "/internal/debug/metrics";'],
            }
            return self._send(200, json.dumps(sm), "application/json")
        if self.path == "/rate":
            return self._send(429, '{"error":"too many requests"}')
        if self.path == "/.well-known/security.txt":
            return self._send(200, "Contact: security@example.test\nPolicy: https://example.test/sec", "text/plain")
        if self.path.startswith("/waf-ssti"):
            if "7*7" in self.path or "7%2A7" in self.path or "7*'7'" in self.path:
                return self._send(403, "<html>Cloudflare Ray ID: 49a12b3c Attention Required</html>", "text/html")
            return self._send(200, "<html><body>Normal page</body></html>", "text/html")
        if self.path == "/api/auth/me":
            return self._send(401, '{"error":"unauthorized"}', "application/json")
        if self.path.startswith("/json-echo"):
            return self._send(200, json.dumps({"echo": self.path}), "application/json")
        return self._send(200, "<html><script src='/app.js'></script></html>", "text/html")

    def do_POST(self):
        ln = int(self.headers.get("Content-Length", 0) or 0)
        self.rfile.read(ln)
        return self._send(200, '{"ok":true}', "application/json")


class TestNewFeatures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockServer)
        cls.port = cls.srv.server_address[1]
        cls.t = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.t.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        core.set_excludes([])
        core.set_scope([])
        core.RATE.update({"delay": 0.0, "jitter": 0.0, "_last": 0.0, "429_streak": 0, "adaptive_warned": False})

    def test_js_analyzer_and_sourcemap(self):
        with core._LOCK:
            before = len(core.FINDINGS)
        s = core.make_session()
        res = js_analyzer.scan_js_bundles(
            self.base, s, page_html="<script src='/app.js'></script>", timeout=5
        )
        self.assertIn("/api/v2/admin/users", res["endpoints"])
        self.assertIn("/internal/debug/metrics", res["endpoints"])
        self.assertTrue(any(sec["kind"] == "AWS Access Key" for sec in res["secrets"]))
        self.assertTrue(any(u.endswith("/app.js.map") for u in res["sourcemaps"]))
        with core._LOCK:
            titles = [f["title"] for f in core.FINDINGS[before:]]
        self.assertIn("Source Map JS terekspos", titles)
        self.assertIn("Potensi secret/token di JS bundle", titles)

    def test_req_import_raw_and_har_and_curl(self):
        raw = (
            "POST /api/login?next=/home HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "Content-Type: application/json\r\n"
            "X-Custom: abc\r\n\r\n"
            '{"user":"admin","pass":"secret"}'
        )
        parsed = req_import.parse_raw_request(raw)
        self.assertEqual(parsed["method"], "POST")
        self.assertEqual(parsed["url"], "https://example.com/api/login?next=/home")
        pnames = [p[0] for p in parsed["params"]]
        self.assertEqual(pnames, ["next", "user", "pass"])

        with tempfile.TemporaryDirectory() as td:
            har_p = Path(td) / "test.har"
            har_p.write_text(json.dumps({
                "log": {"entries": [{"request": {
                    "method": "GET",
                    "url": "https://example.com/v1/items?id=42",
                    "headers": [{"name": "Authorization", "value": "Bearer tok"}],
                }}]}
            }), encoding="utf-8")
            reqs = req_import.load_requests(har_p)
            self.assertEqual(len(reqs), 1)
            self.assertEqual(reqs[0]["params"][0], ("id", "42", "query"))

        poc = req_import.finding_curl_poc("https://example.com", {"path": "/admin?x=1", "proof": {"method": "POST"}})
        self.assertIn("curl -sk -X POST", poc)
        self.assertIn("https://example.com/admin?x=1", poc)

    def test_scope_and_adaptive_429_backoff(self):
        core.set_scope([r"^https?://127\.0\.0\.1"])
        core.set_excludes([r"/logout"])
        self.assertFalse(core.is_excluded("http://127.0.0.1/api/me"))
        self.assertTrue(core.is_excluded("http://127.0.0.1/logout"))
        self.assertTrue(core.is_excluded("https://evil.example/api"))

        core.set_scope([])
        s = core.make_session()
        for _ in range(3):
            core.req(s, f"{self.base}/rate", retries=0, timeout=3)
        self.assertGreaterEqual(core.RATE["delay"], 0.25)

    def test_checkpoint_save_load_restore(self):
        with tempfile.TemporaryDirectory() as td:
            ck_url = "https://target.example:8443"
            checkpoint.save_checkpoint(ck_url, ["RECON", "PORTS"], [{"title": "T1", "path": "/a", "sev": "LOW"}], base_dir=td)
            loaded = checkpoint.load_checkpoint(ck_url, base_dir=td)
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded["completed"], ["RECON", "PORTS"])
            checkpoint.save_checkpoint(ck_url, ["RECON", "PORTS"], [], done=True, base_dir=td)
            self.assertIsNone(checkpoint.load_checkpoint(ck_url, base_dir=td))

    def test_cli_flags_present(self):
        args = vulnex.parse_args([
            "--scope", "example\\.com", "--resume", "-r", "req.txt",
            "-l", "targets.txt", "-w", "wl.txt", "--templates", "tpls",
            "--webhook", "https://hook.test", "https://example.com",
        ])
        self.assertEqual(args.scope, ["example\\.com"])
        self.assertTrue(args.resume)
        self.assertEqual(args.request, "req.txt")
        self.assertEqual(args.target_list, "targets.txt")
        self.assertEqual(args.wordlist, "wl.txt")
        self.assertEqual(args.templates, "tpls")
        self.assertEqual(args.webhook, "https://hook.test")

    def test_template_engine_and_exploit_sourcemap_match(self):
        self.assertIsNotNone(exploit.matches({"title": "Source Map JS terekspos"}))
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td) / "sec_txt.json"
            tp.write_text(json.dumps({
                "id": "security-txt-check",
                "name": "Security.txt terdeteksi",
                "severity": "INFO",
                "requests": [{
                    "method": "GET",
                    "path": ["/.well-known/security.txt"],
                    "matchers": [
                        {"type": "status", "status": [200]},
                        {"type": "word", "words": ["Contact:"]},
                    ],
                    "extractors": [{"type": "regex", "regex": [r"Contact:\s*(\S+)"]}],
                }],
            }), encoding="utf-8")
            s = core.make_session()
            hits = templates.run_templates(self.base, s, td, timeout=3)
            self.assertEqual(hits, 1)

    def test_store_sqlite_diff_webhook_and_wordlist(self):
        with tempfile.TemporaryDirectory() as td:
            dbp = Path(td) / "test.db"
            d1 = store.record_scan("https://app.test", [{"sev": "LOW", "title": "A", "path": "/"}], {"LOW": 1}, db_path=dbp)
            self.assertFalse(d1["had_previous"])
            d2 = store.record_scan(
                "https://app.test",
                [{"sev": "LOW", "title": "A", "path": "/"}, {"sev": "HIGH", "title": "B", "path": "/api"}],
                {"LOW": 1, "HIGH": 1},
                db_path=dbp,
            )
            self.assertTrue(d2["had_previous"])
            self.assertEqual(len(d2["new"]), 1)
            self.assertEqual(d2["new"][0]["title"], "B")
            self.assertTrue(store.send_webhook(f"{self.base}/hook", "https://app.test", {"HIGH": 1}, d2["new"]))

            wl = Path(td) / "wl.txt"
            wl.write_text("# comment\ncustom_admin\ncustom_api\n", encoding="utf-8")
            self.assertEqual(core.set_custom_wordlist(wl), 2)
            self.assertEqual(core.get_custom_wordlist(), ["custom_admin", "custom_api"])

    def test_ssti_and_xff_false_positive_guards(self):
        with core._LOCK:
            before = len(core.FINDINGS)
        s = core.make_session()
        self.assertFalse(checks.check_ssti(f"{self.base}/waf-ssti?s=hello", s, timeout=3))
        self.assertFalse(api.check_xff_ratelimit(self.base, s, timeout=3))
        with core._LOCK:
            new_titles = [f["title"] for f in core.FINDINGS[before:]]
        self.assertFalse(any("SSTI" in t for t in new_titles))
        self.assertFalse(any("X-Forwarded-For" in t for t in new_titles))

    def test_upgrades_1_to_4(self):
        s = core.make_session()
        # 1. Context-aware XSS: JSON reflection should not report HIGH Reflected XSS
        self.assertFalse(checks.check_xss(f"{self.base}/json-echo?q=testvalue", s, timeout=3))
        # 2. Built-in YAML templates pack loads cleanly
        builtin = templates.load_templates(Path(__file__).resolve().parent.parent / "templates")
        self.assertGreaterEqual(len(builtin), 6)
        # 3. Browser DOM static sink/source detection + CLI --browser
        dom_hits = browser_dom.scan_dom_static(
            "<script>var x = location.search; el.innerHTML = x;</script>", f"{self.base}/spa"
        )
        self.assertEqual(len(dom_hits), 1)
        self.assertTrue(vulnex.parse_args(["--browser", "https://example.com"]).browser)
        # 4. Async engine probe_paths
        res = async_engine.probe_paths(self.base, ["app.js", ".well-known/security.txt"], session=s, concurrency=4, timeout=3)
        paths = [p for p, _code, _sz in res]
        self.assertIn("/app.js", paths)
        self.assertIn("/.well-known/security.txt", paths)


if __name__ == "__main__":
    unittest.main()
