"""Regresi HTTP request smuggling (server socket lokal)."""
import socket
import threading
import time
import unittest

import core
import smuggling


class _SockServer(threading.Thread):
    def __init__(self, mode):
        super().__init__(daemon=True)
        self.mode = mode
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.stop = False

    def run(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        data = b""
        conn.settimeout(2)
        try:
            while b"\r\n\r\n" not in data:
                d = conn.recv(4096)
                if not d:
                    break
                data += d
        except Exception:
            pass
        hdr = data.split(b"\r\n\r\n")[0].lower()
        if self.mode == "strict":
            resp = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        elif self.mode == "slow":
            if b"transfer-encoding" in hdr:
                time.sleep(4)
            resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        else:  # accept
            resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        try:
            conn.sendall(resp)
        except Exception:
            pass
        conn.close()

    def shutdown(self):
        self.stop = True
        try:
            self.sock.close()
        except Exception:
            pass


class SmuggleTest(unittest.TestCase):
    def setUp(self):
        core.FINDINGS.clear()

    def _run(self, mode):
        srv = _SockServer(mode)
        srv.start()
        try:
            ok = smuggling.check("127.0.0.1", srv.port, tls=False, timeout=6, delay_threshold=2.0)
        finally:
            srv.shutdown()
        return ok

    def test_build_probes(self):
        p = smuggling.build_probes("example.test")
        self.assertIn(b"Content-Length: 13", p["cl_te"])
        self.assertIn(b"Transfer-Encoding: chunked", p["cl_te"])
        self.assertIn(b"Content-Length: 3", p["te_cl"])

    def test_strict_server_no_finding(self):
        ok = self._run("strict")
        self.assertFalse(ok, f"server ketat tidak boleh dilaporkan: {core.FINDINGS}")

    def test_slow_server_timing_finding(self):
        ok = self._run("slow")
        self.assertTrue(ok)
        titles = [f["title"] for f in core.FINDINGS]
        self.assertTrue(any("Smuggling" in t for t in titles), titles)
        f = [x for x in core.FINDINGS if "Smuggling" in x["title"]][0]
        self.assertEqual(f["confidence"], "suspected")

    def test_te_obfuscation_accepted(self):
        ok = self._run("accept")
        self.assertTrue(ok)
        self.assertTrue(any("TE obfuscation" in f["title"] for f in core.FINDINGS))

    def test_raw_timeout_flag(self):
        srv = _SockServer("slow")
        srv.start()
        try:
            el, resp, to = smuggling._raw("127.0.0.1", srv.port,
                                          b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                                          tls=False, timeout=1)
            self.assertGreaterEqual(el, 0.9)
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main(verbosity=2)