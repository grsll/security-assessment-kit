import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import authz
import checks
import checks_extra
import core
import crawler
import exploit


class _MockHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/":
            html = (
                '<a href="/p1">1</a><a href="/p2">2</a><a href="/p3">3</a>'
                '<form method="POST" action="/upload">'
                '<input type="file" name="avatar"><input type="submit" value="Go">'
                "</form>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(html.encode())
        elif self.path in ("/p1", "/p2", "/p3"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(f'<a href="/deep_{self.path[1:]}">d</a>'.encode())
        elif self.path.startswith("/deep_"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"ok")
        elif self.path == "/logout":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"logged out")
        elif self.path == "/.well-known/openid-configuration":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "issuer": "https://example.com",
                "authorization_endpoint": "/oauth/authorize",
                "response_types_supported": ["code", "token"],
                "code_challenge_methods_supported": ["plain", "S256"],
            }).encode())
        elif self.path == "/api/users/1":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"id": 1, "name": "alice"}')
        elif self.path == "/api/users/2":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"id": 2, "name": "bob"}')
        elif self.path.startswith("/download") and "etc/passwd" in self.path:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"root:x:0:0:root:/root:/bin/bash\n")
        elif self.path.startswith("/fetch"):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"metadata-ok")
        elif self.path == "/admin-only":
            if self.headers.get("X-Admin-Secret") == "admin":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"admin": true}')
            else:
                self.send_response(403)
                self.end_headers()
        elif self.path == "/.env":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"APP_KEY=test123\n")
        elif "__proto__" in self.path:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok vulnex_pp=vulnex_ok")
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode(errors="ignore")
        if self.path == "/api/profile":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"id": 1, "role": "admin"}).encode())
        elif self.path == "/comment":
            from urllib.parse import parse_qs
            parsed = parse_qs(body)
            msg = (parsed.get("msg") or [body])[0]
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(f"<div>{msg}</div>".encode())
        else:
            self.send_response(404)
            self.end_headers()


class TestImprovements(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), _MockHandler)
        cls.port = cls.srv.server_address[1]
        cls.root = f"http://127.0.0.1:{cls.port}"
        cls.th = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.th.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        core.FINDINGS.clear()
        core.set_excludes([])
        self.sess = core.make_session()

    def tearDown(self):
        core.set_excludes([])
        self.sess.close()

    def test_crawler_keeps_file_input_and_bfs_depth(self):
        res = crawler.crawl(self.root + "/", self.sess, max_urls=20, max_depth=2)
        self.assertTrue(any("avatar" in f["fields"] for f in res["forms"]))
        self.assertTrue(any("/deep_p3" in p for p in res["pages"]))

    def test_scope_exclude(self):
        core.set_excludes([r"/logout"])
        self.assertIsNone(core.req(self.sess, self.root + "/logout"))
        self.assertIsNotNone(core.req(self.sess, self.root + "/"))

    def test_post_injection_xss(self):
        targets = [{"url": self.root + "/comment", "param": "msg", "kind": "form-post"}]
        hit = checks.check_post_injection(targets, self.sess)
        self.assertTrue(hit)
        self.assertTrue(any("XSS Reflected (POST)" in f["title"] for f in core.FINDINGS))

    def test_mass_assignment(self):
        hit = checks_extra.check_mass_assignment(self.root, ["/api/profile"], self.sess)
        self.assertTrue(hit)
        self.assertTrue(any("Mass Assignment" in f["title"] for f in core.FINDINGS))

    def test_prototype_pollution(self):
        hit = checks_extra.check_prototype_pollution(self.root, [], self.sess)
        self.assertTrue(hit)
        self.assertTrue(any("Prototype Pollution" in f["title"] for f in core.FINDINGS))

    def test_oauth_oidc(self):
        hit = checks_extra.check_oauth_oidc(self.root, self.sess)
        self.assertTrue(hit)
        self.assertTrue(any("OAuth2/OIDC" in f["title"] for f in core.FINDINGS))

    def test_horizontal_idor(self):
        hit = authz.horizontal_idor(self.root, self.sess, ["/api/users/1"], token_a="tokA")
        self.assertTrue(hit)
        self.assertTrue(any("IDOR horizontal" in f["title"] for f in core.FINDINGS))

    def test_collection_idor_and_fallback_mass_assignment(self):
        self.assertTrue(authz.horizontal_idor(self.root, self.sess, ["/api/users"], token_a="tokA"))
        core.FINDINGS.clear()
        self.assertTrue(checks_extra.check_mass_assignment(self.root, [], self.sess))

    def test_new_exploit_handlers_and_menu(self):
        ctx = {"root": self.root, "session": self.sess, "timeout": 5}
        r1 = exploit.lfi_read(ctx, {"path": "/download", "extra": {"param": "file"}})
        self.assertEqual(r1["files"], 1)
        r2 = exploit.ssrf_probe(ctx, {"path": "/fetch", "extra": {"param": "url"}})
        self.assertEqual(r2["probed"], 3)
        r3 = exploit.auth_bypass_replay(ctx, {"path": "/admin-only", "proof": {"header": "X-Admin-Secret", "value": "admin"}})
        self.assertEqual(r3["status"], 200)
        r4 = exploit.idor_dump(ctx, {"path": "/api/users/1"}, limit=3)
        self.assertGreaterEqual(r4["records"], 2)
        r5 = exploit.fetch_sensitive_artifact(ctx, {"path": "/.env"})
        self.assertGreater(r5["bytes"], 0)
        r6 = exploit.cors_poc(ctx, {"path": "/api/users/1"})
        self.assertTrue(r6["file"].endswith("cors_poc.html"))
        # build_menu keeps distinct paths separate
        core.add_finding("HIGH", "PII publik tanpa auth", "d", "/api/a")
        core.add_finding("HIGH", "PII publik tanpa auth", "d", "/api/b")
        menu = exploit.build_menu(core.FINDINGS)
        self.assertEqual(len(menu), 2)


if __name__ == "__main__":
    unittest.main()
