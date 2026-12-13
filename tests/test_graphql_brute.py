"""Regresi: GraphQL anti-FP + dump multi-metode, dan brute WordPress."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import requests
import urllib3

urllib3.disable_warnings()

import brute
import checks
import core
import exploit


SCHEMA = {"data": {"__schema": {"queryType": {"name": "Query"},
                                "types": [{"name": "Query"}, {"name": "User"}]}}}


class _GqlHtml(BaseHTTPRequestHandler):
    """SPA yang membalas 200 HTML untuk semua path (sumber false positive)."""
    def log_message(self, *a):
        pass

    def _s(self, body, code=200, ct="text/html"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        self._s("<html><script>var x='__schema __typename'</script></html>")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0) or 0))
        self._s("<html>__schema</html>")


class _GqlReal(BaseHTTPRequestHandler):
    """GraphQL asli: hanya GET yang mendukung introspection."""
    def log_message(self, *a):
        pass

    def _s(self, body, code=200, ct="application/json"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("query", [""])[0]
        if "__schema" in q:
            return self._s(json.dumps(SCHEMA))
        return self._s(json.dumps({"data": {}}))

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0) or 0))
        return self._s(json.dumps({"errors": [{"message": "POST not allowed"}]}))


class _WpSrv(BaseHTTPRequestHandler):
    """WordPress palsu: /wp-login.php dengan field log/pwd."""
    def log_message(self, *a):
        pass

    def _s(self, body, code=200, ct="text/html", extra=None):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path.startswith("/wp-login.php"):
            return self._s('<form><input name="log"><input name="pwd" type="password">'
                           '<input name="wp-submit" value="Log In"></form>')
        return self._s("ok")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        body = parse_qs(self.rfile.read(n).decode())
        log = (body.get("log") or [""])[0]
        pwd = (body.get("pwd") or [""])[0]
        if log == "admin" and pwd == "admin":
            return self._s("", 302, "text/html",
                           {"Location": "/wp-admin/", "Set-Cookie": "wordpress_logged_in_x=1; path=/"})
        return self._s("ERROR: incorrect password", 200)


class GraphQLTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = ThreadingHTTPServer(("127.0.0.1", 0), _GqlHtml)
        cls.real = ThreadingHTTPServer(("127.0.0.1", 0), _GqlReal)
        for srv in (cls.html, cls.real):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        cls.html_root = f"http://127.0.0.1:{cls.html.server_address[1]}"
        cls.real_root = f"http://127.0.0.1:{cls.real.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.html.shutdown()
        cls.real.shutdown()

    def setUp(self):
        core.FINDINGS.clear()
        self.s = requests.Session()

    def test_spa_html_not_reported(self):
        ok = checks.check_graphql(self.html_root, self.s, timeout=5)
        self.assertFalse(ok, f"HTML berisi '__schema' tidak boleh dianggap GraphQL: {core.FINDINGS}")

    def test_real_introspection_reported(self):
        ok = checks.check_graphql(self.real_root, self.s, timeout=5)
        self.assertTrue(ok)
        f = [x for x in core.FINDINGS if "GraphQL" in x["title"]]
        self.assertEqual(f[0]["sev"], "HIGH")
        self.assertEqual(f[0]["confidence"], "confirmed")

    def test_exploit_dump_html_reports_reason(self):
        ctx = {"root": self.html_root, "session": self.s, "timeout": 5}
        res = exploit.graphql_dump(ctx, {"path": "/graphql"})
        self.assertEqual(res["entries"], 0)
        self.assertTrue(res["reason"])

    def test_exploit_dump_real_via_get(self):
        ctx = {"root": self.real_root, "session": self.s, "timeout": 5}
        res = exploit.graphql_dump(ctx, {"path": "/graphql"})
        self.assertGreaterEqual(res["entries"], 1)


class WpBruteTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _WpSrv)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.root = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        core.FINDINGS.clear()
        self.s = requests.Session()

    def test_wp_detect(self):
        self.assertTrue(brute._wp_detect(self.s, self.root, 5))

    def test_wp_brute_finds_admin(self):
        core.set_profile("generic")
        res = brute._wp_brute(self.root, self.s, timeout=5, size=40)
        self.assertEqual(res, ("admin", "admin"))
        f = [x for x in core.FINDINGS if "Kredensial" in x["title"]]
        self.assertTrue(f)
        self.assertEqual(f[0]["confidence"], "confirmed")

    def test_run_brute_routes_to_wp(self):
        core.set_profile("generic")
        res = brute.run_brute(self.root, self.s, timeout=5, size=40)
        self.assertEqual(res, ("admin", "admin"))


if __name__ == "__main__":
    unittest.main(verbosity=2)