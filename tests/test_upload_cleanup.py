"""Regresi: upload bypass + percobaan pembersihan otomatis."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import requests
import urllib3

urllib3.disable_warnings()

import checks
import core


class _UploadSrv(BaseHTTPRequestHandler):
    """mode: 'cleanable' (punya DELETE) atau 'sticky' (tidak bisa dihapus)."""
    mode = "cleanable"
    stored = {}
    deleted = set()

    def log_message(self, *a):
        pass

    def _send(self, body, code=200, ctype="application/json"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(n)
        if self.path == "/upload":
            name = "vulnex_probe.html"
            for part in raw.split(b"\r\n"):
                if b'filename="' in part:
                    name = part.split(b'filename="')[1].split(b'"')[0].decode()
                    break
            _UploadSrv.stored["7"] = name
            return self._send(json.dumps({"id": 7, "url": f"/uploads/{name}"}), 201)
        return self._send("{}", 404)

    def do_DELETE(self):
        p = urlparse(self.path).path
        if p.startswith("/api/uploads/"):
            fid = p.rsplit("/", 1)[-1]
            if fid in _UploadSrv.stored and _UploadSrv.mode == "cleanable":
                _UploadSrv.deleted.add(fid)
                _UploadSrv.stored.pop(fid, None)
                return self._send("", 204)
            return self._send("{}", 403)
        return self._send("{}", 404)

    def do_GET(self):
        p = urlparse(self.path).path
        if p.startswith("/uploads/"):
            name = p.split("/uploads/")[1]
            if _UploadSrv.mode == "cleanable" and not _UploadSrv.stored:
                return self._send("gone", 404, "text/plain")
            if _UploadSrv.mode == "sticky":
                return self._send("<html>vulnex</html>", 200, "text/html")
            return self._send("<html>vulnex</html>", 200, "text/html")
        if p == "/":
            return self._send("<html>ok</html>", 200, "text/html")
        return self._send("{}", 404)


class UploadCleanupTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _UploadSrv)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.root = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        core.FINDINGS.clear()
        _UploadSrv.stored = {}
        _UploadSrv.deleted = set()
        self.session = requests.Session()

    def _forms(self):
        return [{"method": "POST", "action": self.root + "/upload",
                 "fields": {"file": "", "title": "x"}}]

    def test_cleanable_upload_is_deleted(self):
        _UploadSrv.mode = "cleanable"
        ok = checks.check_upload_bypass(self.root, self.session, self._forms(),
                                        timeout=5, cleanup=True)
        self.assertTrue(ok, "upload bypass harus terdeteksi")
        f = [x for x in core.FINDINGS if "Upload" in x["title"]][0]
        self.assertIn("dibersihkan", f["detail"].lower())
        self.assertIn("cleanup", f["proof"])
        self.assertTrue(_UploadSrv.deleted, "DELETE harus dipanggil")

    def test_sticky_upload_reports_leftover(self):
        _UploadSrv.mode = "sticky"
        ok = checks.check_upload_bypass(self.root, self.session, self._forms(),
                                        timeout=5, cleanup=True)
        self.assertTrue(ok)
        f = [x for x in core.FINDINGS if "Upload" in x["title"]][0]
        self.assertIn("gagal dibersihkan", f["detail"].lower())
        self.assertIn("leftover", f["proof"])

    def test_cleanup_disabled(self):
        _UploadSrv.mode = "cleanable"
        ok = checks.check_upload_bypass(self.root, self.session, self._forms(),
                                        timeout=5, cleanup=False)
        self.assertTrue(ok)
        f = [x for x in core.FINDINGS if "Upload" in x["title"]][0]
        self.assertNotIn("dibersihkan", f["detail"].lower())
        self.assertFalse(_UploadSrv.deleted, "tanpa cleanup tidak boleh DELETE")

    def test_upload_ids_extraction(self):
        ids = checks._upload_ids(json.dumps({"data": {"id": 12, "file_id": "abc"}}))
        self.assertIn("12", ids)
        self.assertIn("abc", ids)


if __name__ == "__main__":
    unittest.main(verbosity=2)