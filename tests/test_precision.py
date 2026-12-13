"""Regresi presisi: detektor TIDAK boleh menghasilkan temuan pada server yang
sekadar merefleksikan payload (tanpa evaluasi/injeksi)."""
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import requests
import urllib3

urllib3.disable_warnings()

import core
import checks

FP_PAGE = """<html><head><style>
.x{background:linear-gradient(#a981bb 49%,#fff 100%)}
</style></head><body>
<h1>Portal Sekolah</h1><p>Total siswa: 49 orang</p><p>Kalender 2049, kode 4949</p>
<div>__QUERY__</div><img src="/logo.png" />
</body></html>"""


class _FPHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        import html as _h
        q = parse_qs(urlparse(self.path).query)
        val = " ".join(f"{k}={v[0]}" for k, v in q.items())
        body = FP_PAGE.replace("__QUERY__", _h.escape(val))
        b = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


class PrecisionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), _FPHandler)
        cls.port = cls.srv.server_address[1]
        cls.th = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.th.start()
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.session = requests.Session()
        cls.session.verify = False

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        core.FINDINGS.clear()

    def _titles(self):
        return [f["title"] for f in core.FINDINGS]

    def test_ssti_no_false_positive(self):
        url = f"{self.base}/?name=abc"
        checks.check_ssti(url, self.session)
        self.assertFalse([t for t in self._titles() if "SSTI" in t],
                         f"FP SSTI: {self._titles()}")

    def test_xss_no_false_positive(self):
        url = f"{self.base}/?s=abc"
        checks.check_xss(url, self.session)
        self.assertFalse([t for t in self._titles() if "XSS" in t],
                         f"FP XSS: {self._titles()}")

    def test_sqli_no_false_positive(self):
        url = f"{self.base}/?id=1"
        checks.check_sqli(url, self.session)
        self.assertFalse([t for t in self._titles() if "SQL" in t],
                         f"FP SQLi: {self._titles()}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
