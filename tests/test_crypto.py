"""Regresi modul crypto: sertifikat, hash lemah di JS, TLS lokal."""
import datetime
import os
import socket
import ssl
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import urllib3

urllib3.disable_warnings()

import core
import crypto

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

TMP = os.path.join(os.path.dirname(__file__), "..", ".workdir", "tmp")


def _mk_cert(key_size=2048, san=None, days=365, self_signed=True):
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "vulnex.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (x509.CertificateBuilder()
               .subject_name(name).issuer_name(name)
               .public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - datetime.timedelta(days=1))
               .not_valid_after(now + datetime.timedelta(days=days)))
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in san]), critical=False)
    cert = builder.sign(key, hashes.SHA256())
    return key, cert


class CryptoCertTest(unittest.TestCase):
    def setUp(self):
        core.FINDINGS.clear()

    def _titles(self):
        return [f["title"] for f in core.FINDINGS]

    def test_weak_rsa_key(self):
        _, cert = _mk_cert(key_size=1024, san=["vulnex.test"])
        out = crypto.classify_cert(cert, "vulnex.test")
        titles = [t for _s, t, _d in out]
        self.assertIn("Sertifikat: kunci RSA lemah", titles)

    def test_self_signed_detected(self):
        _, cert = _mk_cert(san=["vulnex.test"])
        titles = [t for _s, t, _d in crypto.classify_cert(cert, "vulnex.test")]
        self.assertIn("Sertifikat self-signed", titles)

    def test_san_mismatch(self):
        _, cert = _mk_cert(san=["lain.test"])
        titles = [t for _s, t, _d in crypto.classify_cert(cert, "vulnex.test")]
        self.assertIn("Sertifikat: SAN tidak cocok", titles)

    def test_no_san_flagged(self):
        _, cert = _mk_cert(san=None)
        titles = [t for _s, t, _d in crypto.classify_cert(cert, None)]
        self.assertIn("Sertifikat tanpa SAN", titles)

    def test_long_validity(self):
        _, cert = _mk_cert(san=["vulnex.test"], days=900)
        titles = [t for _s, t, _d in crypto.classify_cert(cert, "vulnex.test")]
        self.assertIn("Sertifikat: masa berlaku berlebih", titles)

    def test_expired(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "vulnex.test")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(1)
                .not_valid_before(now - datetime.timedelta(days=400))
                .not_valid_after(now - datetime.timedelta(days=10))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("vulnex.test")]), False)
                .sign(key, hashes.SHA256()))
        titles = [t for _s, t, _d in crypto.classify_cert(cert, "vulnex.test")]
        self.assertIn("Sertifikat kedaluwarsa", titles)

    def test_clean_cert_minimal_findings(self):
        _, cert = _mk_cert(key_size=2048, san=["vulnex.test"], days=90)
        out = crypto.classify_cert(cert, "vulnex.test")
        sevs = [s for s, _t, _d in out]
        self.assertNotIn("HIGH", sevs)
        self.assertNotIn("CRITICAL", sevs)


class CryptoJSTest(unittest.TestCase):
    def setUp(self):
        core.FINDINGS.clear()

    def test_detect_md5_and_sha1(self):
        hits = crypto.check_weak_hash_usage(["var h = CryptoJS.MD5(x); sha1(y)"])
        self.assertTrue(any("Hash lemah" in h for h in hits))

    def test_detect_math_random_token(self):
        hits = crypto.check_weak_hash_usage(["token = Math.random().toString(36)"])
        self.assertTrue(any("Random tidak aman" in h for h in hits))

    def test_clean_js_no_finding(self):
        hits = crypto.check_weak_hash_usage(["const x = crypto.subtle.digest('SHA-256', b)"])
        self.assertEqual(hits, [])
        self.assertFalse(core.FINDINGS)


class CryptoTLSTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.makedirs(TMP, exist_ok=True)
        cls.key, cls.cert = _mk_cert(key_size=2048, san=["127.0.0.1"])
        cls.certfile = os.path.join(TMP, "c.pem")
        cls.keyfile = os.path.join(TMP, "k.pem")
        with open(cls.certfile, "wb") as fh:
            fh.write(cls.cert.public_bytes(serialization.Encoding.PEM))
        with open(cls.keyfile, "wb") as fh:
            fh.write(cls.key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                b = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cls.certfile, cls.keyfile)
        cls.srv.socket = ctx.wrap_socket(cls.srv.socket, server_side=True)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        core.FINDINGS.clear()

    def test_analyze_tls_runs_and_flags_cert(self):
        res = crypto.analyze_tls("127.0.0.1", self.port, timeout=5)
        self.assertIsNotNone(res)
        titles = [f["title"] for f in core.FINDINGS]
        self.assertTrue(any("self-signed" in t for t in titles), titles)

    def test_supported_versions_returns_dict(self):
        v = crypto.supported_versions("127.0.0.1", self.port, timeout=5)
        self.assertIn("TLSv1.2", v)
        self.assertTrue(v["TLSv1.2"], "server TLS lokal harus mendukung 1.2")

    def test_no_weak_cipher_false_positive(self):
        """Server modern (OpenSSL default) TIDAK boleh dilaporkan punya RC4/DES/NULL."""
        found = crypto.weak_ciphers("127.0.0.1", self.port, timeout=4)
        names = [f[0] for f in found]
        for weak in ("RC4", "DES", "NULL", "EXPORT", "aNULL", "MD5", "3DES"):
            self.assertNotIn(weak, names, f"false positive cipher {weak}: {found}")

    def test_cipher_match_validator(self):
        self.assertTrue(crypto.CIPHER_MATCH["RC4"]("ECDHE-RSA-RC4-SHA"))
        self.assertFalse(crypto.CIPHER_MATCH["RC4"]("TLS_AES_256_GCM_SHA384"))
        self.assertFalse(crypto.CIPHER_MATCH["DES"]("DES-CBC3-SHA"))
        self.assertTrue(crypto.CIPHER_MATCH["3DES"]("DES-CBC3-SHA"))
        self.assertFalse(crypto.CIPHER_MATCH["NULL"]("AES256-GCM-SHA384"))

    def test_no_crash_on_closed_port(self):
        res = crypto.analyze_tls("127.0.0.1", 1, timeout=2)
        self.assertIsNotNone(res)


if __name__ == "__main__":
    unittest.main(verbosity=2)