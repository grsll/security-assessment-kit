import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import wayharvest as wh  # noqa: E402
import crawler as crawler_mod  # noqa: E402


class CdxParseTests(unittest.TestCase):
    def test_header_and_rows(self):
        text = json.dumps([["original", "statuscode"],
                           ["http://x.com/", "200"],
                           ["http://x.com/a", "404"]])
        rows = wh._parse_cdx(text)
        self.assertEqual(rows, [("http://x.com/", "200"), ("http://x.com/a", "404")])

    def test_dict_rows(self):
        text = json.dumps([{"original": "http://y.com/", "statuscode": "200"}])
        self.assertEqual(wh._parse_cdx(text), [("http://y.com/", "200")])

    def test_empty(self):
        self.assertEqual(wh._parse_cdx(""), [])
        self.assertEqual(wh._parse_cdx("junk"), [])


class NormalizeTests(unittest.TestCase):
    def test_same_host_kept(self):
        self.assertEqual(wh._norm("http://ex.com:80/a?b=1#frag", "ex.com"),
                         "https://ex.com/a?b=1")

    def test_foreign_host_rejected(self):
        self.assertIsNone(wh._norm("https://evil.com/x", "ex.com"))

    def test_subdomain_kept(self):
        self.assertEqual(wh._norm("https://api.ex.com/v1", "ex.com"),
                         "https://api.ex.com/v1")

    def test_garbage(self):
        for u in ("javascript:alert(1)", "mailto:a@b.c", "ftp://x", "", "://x"):
            self.assertIsNone(wh._norm(u, "ex.com"))


class AnalyzeTests(unittest.TestCase):
    def _run(self):
        urls = [
            "https://ex.com/admin/login?token=abcdef123456&next=/",
            "https://ex.com/admin/login?token=zzz",
            "https://ex.com/static/app.js",
            "https://ex.com/api/v1/users?id=5",
            "https://ex.com/.env",
            "https://api.ex.com/v1/orders?page=2",
            "https://evil.com/x?y=1",
            "https://ex.com/page",
        ]
        return wh.analyze(urls, "ex.com")

    def test_dedupe_and_filter(self):
        d = self._run()
        self.assertNotIn("https://evil.com/x?y=1", d["urls"])

    def test_params_deduped(self):
        d = self._run()
        pairs = {(p["path"], p["param"]) for p in d["params"]}
        self.assertIn(("/admin/login", "token"), pairs)
        self.assertEqual(len([p for p in d["params"] if p["path"] == "/admin/login"]), 2)

    def test_secrets_redacted(self):
        d = self._run()
        self.assertEqual(len(d["secrets"]), 1)
        self.assertNotIn("abcdef123456", d["secrets"][0]["value"])

    def test_interesting(self):
        d = self._run()
        self.assertTrue(any(".env" in u for u in d["interesting"]))

    def test_js_and_subdomains(self):
        d = self._run()
        self.assertTrue(any(u.endswith("app.js") for u in d["js"]))
        self.assertEqual(d["subdomains"], ["api.ex.com"])

    def test_endpoints(self):
        d = self._run()
        self.assertIn("/api/v1/users", d["endpoints"])


class SaveLoadTests(unittest.TestCase):
    def test_roundtrip(self):
        data = wh.analyze(["https://ex.com/a?b=1"], "ex.com")
        data["target"] = "ex.com"
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "out.json")
            wh.save(data, path)
            back = wh.load(path)
        for key in ("urls", "urls_with_query", "endpoints", "params", "js",
                    "interesting", "secrets", "subdomains"):
            self.assertIn(key, back)
        self.assertEqual(back["target"], "ex.com")


class CrawlerExtraTests(unittest.TestCase):
    def test_extra_feeds_targets(self):
        extra = {
            "urls": ["https://ex.com/x"],
            "urls_with_query": ["https://ex.com/list?id=1&sort=asc"],
            "endpoints": ["/admin", "nope"],
            "params": [], "js": [], "interesting": [], "secrets": [], "subdomains": [],
        }
        empty = {"pages": [], "forms": [], "urls_with_query": []}
        with mock.patch.object(crawler_mod, "crawl", return_value=empty), \
             mock.patch.object(crawler_mod, "harvest_sitemap", return_value=[]), \
             mock.patch.object(crawler_mod, "log"), \
             mock.patch.object(crawler_mod, "tick"):
            targets, crawl_data = crawler_mod.injection_targets(
                "https://ex.com", None, "https://ex.com", extra=extra)
        pairs = {(t["param"], t["kind"]) for t in targets}
        self.assertIn(("id", "archive"), pairs)
        self.assertIn(("sort", "archive"), pairs)
        self.assertIn(("id", "common"), pairs)  # fallback umum tetap ada
        # endpoint tanpa query -> param umum dari arsip
        admin_targets = [t for t in targets if "/admin?" in t["url"]]
        self.assertTrue(admin_targets)
        self.assertEqual(crawl_data["urls_with_query"],
                         ["https://ex.com/list?id=1&sort=asc"])


if __name__ == "__main__":
    unittest.main()