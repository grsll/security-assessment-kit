"""Regresi OOB (interactsh-compatible) dengan server fixture lokal."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import requests
import urllib3

urllib3.disable_warnings()

import core
import oob


class _OOBServer(BaseHTTPRequestHandler):
    interactions = []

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
        body = self.rfile.read(n).decode("utf-8", "ignore")
        if self.path == "/register":
            try:
                j = json.loads(body)
            except Exception:
                return self._j({"message": "bad"}, 400)
            if not j.get("correlation-id") or not j.get("secret-key"):
                return self._j({"message": "missing"}, 400)
            return self._j({"message": "registration successful"})
        return self._j({}, 404)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/poll":
            if q.get("id", [""])[0] and q.get("secret", [""])[0]:
                data = [json.dumps(it) for it in _OOBServer.interactions]
                return self._j({"data": data, "aes_key": "", "tlddata": []})
            return self._j({"data": []})
        if u.path == "/deregister":
            return self._j({"message": "deregistered"})
        return self._j({}, 404)


class _TargetServer(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def _s(self, body="ok", code=200, ctype="text/html"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        _TargetServer.seen.append(("GET", self.path))
        return self._s("ok")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(n).decode("utf-8", "ignore")
        _TargetServer.seen.append(("POST", self.path, body))
        return self._s("ok")


class OOBTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.oob_srv = ThreadingHTTPServer(("127.0.0.1", 0), _OOBServer)
        cls.tgt_srv = ThreadingHTTPServer(("127.0.0.1", 0), _TargetServer)
        for s in (cls.oob_srv, cls.tgt_srv):
            threading.Thread(target=s.serve_forever, daemon=True).start()
        cls.oob_base = f"http://127.0.0.1:{cls.oob_srv.server_address[1]}"
        cls.root = f"http://127.0.0.1:{cls.tgt_srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.oob_srv.shutdown()
        cls.tgt_srv.shutdown()

    def setUp(self):
        core.FINDINGS.clear()
        _OOBServer.interactions = []
        _TargetServer.seen = []
        self.session = requests.Session()
        self.o = oob.OOB(base=self.oob_base, timeout=5, session=self.session)
        self.assertTrue(self.o.register(), "register harus sukses")

    def tearDown(self):
        self.o.close()

    def test_register_and_domain(self):
        self.assertIn(self.o.cid, self.o.domain)
        self.assertTrue(self.o.domain.endswith("127.0.0.1:" + str(self.oob_srv.server_address[1])))

    def test_new_url_unique_and_tracked(self):
        a = self.o.new_url("ssrf")
        b = self.o.new_url("ssrf")
        self.assertNotEqual(a, b)
        self.assertTrue(a.startswith("http://"))
        self.assertEqual(len(self.o.issued), 2)

    def test_poll_parses_plaintext(self):
        u = self.o.new_url("ssrf")
        host = u.split("//")[1].split("/")[0]
        _OOBServer.interactions = [{
            "protocol": "dns", "unique-id": host.split(".")[0], "full-id": host,
            "remote-address": "203.0.113.9", "raw-request": "GET / HTTP/1.1",
            "timestamp": "2026-12-13T00:00:00Z"}]
        got = self.o.poll()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["label"], "ssrf")
        self.assertEqual(got[0]["remote"], "203.0.113.9")

    def test_poll_parses_dict_items(self):
        _OOBServer.interactions = [{
            "protocol": "http", "full-id": "zzz", "remote-address": "1.2.3.4",
            "raw-request": "POST /x"}]
        got = self.o.poll()
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["protocol"], "http")

    def test_wait_returns_and_dedupes(self):
        u = self.o.new_url("xxe")
        host = u.split("//")[1].split("/")[0]
        _OOBServer.interactions = [{
            "protocol": "dns", "full-id": host, "unique-id": host.split(".")[0],
            "remote-address": "5.6.7.8", "raw-request": "x"}]
        got = self.o.wait(seconds=1, interval=0.3)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["label"], "xxe")

    def test_report_creates_confirmed_findings(self):
        u = self.o.new_url("ssrf")
        host = u.split("//")[1].split("/")[0]
        _OOBServer.interactions = [{
            "protocol": "http", "full-id": host, "unique-id": host.split(".")[0],
            "remote-address": "9.9.9.9", "raw-request": "GET /ssrf"}]
        hits = self.o.poll()
        n = self.o.report(hits)
        self.assertEqual(n, 1)
        f = [x for x in core.FINDINGS if "Blind SSRF" in x["title"]]
        self.assertTrue(f, "temuan blind SSRF harus dibuat")
        self.assertEqual(f[0]["sev"], "CRITICAL")
        self.assertEqual(f[0]["confidence"], "confirmed")

    def test_report_no_interaction(self):
        n = self.o.report([])
        self.assertEqual(n, 0)
        self.assertFalse(core.FINDINGS)

    def test_blind_ssrf_injects_oob_host(self):
        targets = [{"url": self.root + "/fetch?url=1", "param": "url", "kind": "query"}]
        n = oob.blind_ssrf(self.root, targets, self.session, self.o, timeout=3)
        self.assertEqual(n, 1)
        self.assertTrue(any("GET" == m[0] for m in _TargetServer.seen))
        self.assertTrue(any("127.0.0.1" in m[1] for m in _TargetServer.seen))

    def test_blind_xxe_posts_entity(self):
        n = oob.blind_xxe(self.root, self.session, self.o, timeout=3, paths=["/xml"])
        self.assertEqual(n, 1)
        body = [m for m in _TargetServer.seen if m[0] == "POST"][0][2]
        self.assertIn("<!ENTITY", body)
        self.assertIn("127.0.0.1", body)

    def test_blind_xss_posts_script(self):
        n = oob.blind_xss(self.root, self.session, ["/api/testimonials"], self.o, timeout=3)
        self.assertEqual(n, 1)
        body = [m for m in _TargetServer.seen if m[0] == "POST"][0][2]
        self.assertIn("<script src=", body)

    def test_crypto_roundtrip(self):
        """Simulasikan server: RSA-OAEP(aes_key) + AES-GCM(payload)."""
        import base64 as b64
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        import os as _os

        aes = _os.urandom(32)
        enc_key = self.o._priv.public_key().encrypt(
            aes, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                              algorithm=hashes.SHA256(), label=None))
        aes_key = self.o._aes_key(b64.b64encode(enc_key).decode())
        self.assertEqual(aes_key, aes, "RSA-OAEP decrypt harus mengembalikan AES key")

        payload = json.dumps({"protocol": "dns", "full-id": "abc", "remote-address": "1.1.1.1"}).encode()
        nonce = _os.urandom(12)
        blob = nonce + AESGCM(aes).encrypt(nonce, payload, None)
        item = b64.b64encode(blob).decode()
        out = self.o._decrypt_item(item, aes_key)
        self.assertIsNotNone(out, "AES-GCM decrypt harus berhasil")
        self.assertEqual(out["protocol"], "dns")

    def test_crypto_rejects_bad_ciphertext(self):
        import base64 as b64
        self.assertIsNone(self.o._decrypt_item(b64.b64encode(b"pendek").decode(), b"k" * 32))

    def test_deregister(self):
        self.o.close()
        self.assertFalse(self.o.registered)


if __name__ == "__main__":
    unittest.main(verbosity=2)