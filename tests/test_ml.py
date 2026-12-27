import json
import tempfile
import unittest
from pathlib import Path

from core import FINDINGS, reset_run_state
import ml_engine as ml_mod
from tui import build_report_table
import vulnex


class TestMLEngine(unittest.TestCase):
    def setUp(self):
        reset_run_state()

    def test_finding_classifier_tp_vs_fp(self):
        clf = ml_mod.FindingClassifier()
        tp = {
            "sev": "CRITICAL",
            "title": "SQL Injection (error-based)",
            "detail": "SQL syntax error mysql_fetch on param id",
            "path": "/item?id=1",
            "confidence": "confirmed",
            "proof": {"dbms": "mysql", "snippet": "You have an error in your SQL syntax"},
        }
        fp = {
            "sev": "HIGH",
            "title": "Potensi SQL Injection",
            "detail": "403 Forbidden Cloudflare Ray ID attention required blocked",
            "path": "/login",
            "confidence": "suspected",
            "proof": {},
        }
        tp_res = clf.score_finding(tp)
        fp_res = clf.score_finding(fp)
        self.assertGreater(tp_res["tp_prob"], fp_res["tp_prob"])
        self.assertGreater(tp_res["ml_risk"], fp_res["ml_risk"])
        self.assertEqual(tp_res["ml_label"], "true_positive")
        self.assertEqual(fp_res["ml_label"], "likely_fp")

    def test_finding_classifier_incremental_save_load(self):
        with tempfile.TemporaryDirectory() as td:
            mpath = Path(td) / "model.json"
            clf = ml_mod.FindingClassifier(model_path=mpath)
            custom = {
                "sev": "MEDIUM",
                "title": "Custom GraphQL Leak",
                "detail": "schema introspection internal_secret_field exposed",
                "path": "/graphql",
                "confidence": "confirmed",
                "proof": {"field": "internal_secret_field"},
            }
            for _ in range(5):
                clf.partial_fit(custom, 1)
            self.assertTrue(clf.save())
            self.assertTrue(mpath.exists())

            clf2 = ml_mod.FindingClassifier(model_path=mpath)
            self.assertGreaterEqual(clf2.class_counts[1], clf.class_counts[1])
            self.assertGreater(clf2.predict_proba(custom), 0.7)

    def test_target_prioritizer_ranking(self):
        pr = ml_mod.TargetPrioritizer()
        targets = [
            {"url": "https://t/assets/app.css", "param": "", "method": "GET", "source": "crawl"},
            {"url": "https://t/about-us", "param": "", "method": "GET", "source": "crawl"},
            {"url": "https://t/api/users?id=1", "param": "id", "method": "GET", "source": "openapi"},
            {"url": "https://t/download?file=a.pdf", "param": "file", "method": "GET", "source": "form"},
        ]
        ranked = pr.rank_targets(targets)
        top_urls = [t["url"] for t in ranked[:2]]
        self.assertIn("https://t/api/users?id=1", top_urls)
        self.assertIn("https://t/download?file=a.pdf", top_urls)

        eps = ["https://t/robots.txt", "https://t/proxy?url=http://x", "https://t/admin/exec?cmd=id"]
        ranked_eps = pr.rank_endpoints(eps)
        self.assertNotEqual(ranked_eps[0], "https://t/robots.txt")

    def test_response_anomaly_detector(self):
        det = ml_mod.ResponseAnomalyDetector()
        normal_html = "<html><body><h1>Welcome</h1><p>Normal page content here.</p></body></html>"
        for _ in range(5):
            det.fit_sample(200, normal_html)

        norm_score = det.score_response(200, normal_html)
        self.assertFalse(norm_score["is_anomalous"])
        self.assertLess(norm_score["anomaly_score"], 0.5)

        err_body = "Fatal error: Uncaught exception SQL syntax error near '' at line 1\n" + ("X" * 2000)
        anom_score = det.score_response(500, err_body)
        self.assertTrue(anom_score["is_anomalous"])
        self.assertGreater(anom_score["anomaly_score"], norm_score["anomaly_score"])

    def test_secret_classifier(self):
        sc = ml_mod.SecretClassifier()
        real = sc.score_secret("AKIAIOSFODNN7REALKEY998877", context="aws_access_key")
        fake = sc.score_secret("your_api_key_placeholder", context="api_key")
        self.assertTrue(real["is_real_secret"])
        self.assertFalse(fake["is_real_secret"])
        self.assertGreater(real["prob"], fake["prob"])

    def test_vulnex_cli_and_report_integration(self):
        args = vulnex.parse_args(["https://example.com", "--no-ml", "--ml-filter-fp", "--ml-model", "/tmp/m.json"])
        self.assertFalse(args.ml)
        self.assertTrue(args.ml_filter_fp)
        self.assertEqual(args.ml_model, "/tmp/m.json")
        self.assertIn("ml", vulnex.ALL_MODULES)

        FINDINGS.append({
            "sev": "CRITICAL",
            "title": "SQL Injection (error-based)",
            "detail": "SQL syntax error mysql_fetch on param id",
            "path": "/item?id=1",
            "extra": {},
            "exploit": None,
            "tool": "",
            "fix": "",
            "confidence": "confirmed",
            "proof": {"dbms": "mysql"},
        })
        FINDINGS.append({
            "sev": "HIGH",
            "title": "Potensi SQL Injection",
            "detail": "403 Forbidden Cloudflare Ray ID attention required blocked",
            "path": "/login",
            "extra": {},
            "exploit": None,
            "tool": "",
            "fix": "",
            "confidence": "suspected",
            "proof": {},
        })
        summary = ml_mod.triage_findings(FINDINGS)
        self.assertEqual(summary["total"], 2)

        tbl = build_report_table()
        self.assertIsNotNone(tbl)

        with tempfile.TemporaryDirectory() as td:
            old_cwd = Path.cwd()
            try:
                import os
                os.chdir(td)
                jpath, mpath, hpath, spath = vulnex.save_report("https://example.com", {"ml_filter_fp": True})
                data = json.loads(Path(jpath).read_text(encoding="utf-8"))
                self.assertIn("ml_summary", data["extra"])
                self.assertEqual(data["extra"]["ml_filtered_count"], 1)
                self.assertEqual(len(data["findings"]), 1)
                self.assertIn("ML Triage:", Path(mpath).read_text(encoding="utf-8"))
                self.assertIn("<th>ML</th>", Path(hpath).read_text(encoding="utf-8"))
                sarif_data = json.loads(Path(spath).read_text(encoding="utf-8"))
                self.assertIn("ml", sarif_data["runs"][0]["results"][0]["properties"])
            finally:
                os.chdir(old_cwd)

    def test_js_secret_classifier_integration(self):
        import js_analyzer
        js = '''
        const fake_key = "abcdefabcdefabcdefab";
        const real_aws = "AKIAIOSFODNN7REALKEY";
        '''
        res = js_analyzer.analyze_js_text("https://example.com/app.js", js)
        kinds = [s["kind"] for s in res["secrets"]]
        self.assertIn("AWS Access Key", kinds)
        self.assertEqual(len(res["secrets"]), 1)
        self.assertIn("ml_prob", res["secrets"][0])
        self.assertIn("entropy", res["secrets"][0])

    def test_api_response_anomaly_detector_integration(self):
        import api as api_mod
        from unittest.mock import MagicMock

        det = ml_mod.ResponseAnomalyDetector()
        det.fit_sample(200, '{"status":"ok"}')

        r_500 = MagicMock()
        r_500.status_code = 500
        r_500.headers = {"Content-Type": "text/html"}
        r_500.content = b"Traceback (most recent call last): SQL syntax error near ''" + b"x" * 200
        r_500.text = r_500.content.decode()

        r_404 = MagicMock()
        r_404.status_code = 404
        r_404.headers = {"Content-Type": "text/plain"}
        r_404.content = b"Not Found"
        r_404.text = "Not Found"

        sess = MagicMock()
        sess.get.side_effect = lambda url, **kw: r_500 if url.endswith("/api/health") else r_404
        api_mod.discover_api("https://example.com", sess, threads=1, anom_det=det)
        titles = [f["title"] for f in FINDINGS]
        self.assertIn("Anomali respons HTTP / error leak (ML)", titles)

    def test_module_prioritizer_contextual(self):
        mp = ml_mod.ModulePrioritizer()
        plan_next = mp.plan({"stacks": ["nextjs"], "api_only": False, "waf": "cloudflare", "ratelimit": True}, ["Next.js"])
        self.assertIn("js", plan_next["boosted"])
        self.assertIn("framework", plan_next["boosted"])
        self.assertIn("wp", plan_next["deprioritized"])
        self.assertTrue(plan_next["waf_caution"])

        plan_wp = mp.plan({"stacks": ["wordpress"], "api_only": False, "waf": None, "ratelimit": False}, ["WordPress"])
        self.assertIn("wp", plan_wp["boosted"])

    def test_pii_classifier_indonesian_fields(self):
        pc = ml_mod.PIIClassifier()
        sample = {
            "status": "ok",
            "data": [
                {"no_ijz": "DN-01/2025/001234", "nm_ortu": "Budi Santoso", "nilai_rata": 89.5, "no_hp": "081234567890"}
            ],
        }
        res = pc.scan_json_pii(sample)
        self.assertTrue(res["has_pii"])
        self.assertIn("no_ijz", res["fields"])
        self.assertIn("no_hp", res["fields"])

        clean = {"status": "ok", "version": "1.0.0", "theme": "dark"}
        self.assertFalse(pc.scan_json_pii(clean)["has_pii"])

    def test_train_from_reports(self):
        with tempfile.TemporaryDirectory() as td:
            rdir = Path(td) / "reports"
            rdir.mkdir()
            mpath = Path(td) / "ml_model.json"
            rep = {
                "target": "https://example.com",
                "findings": [
                    {
                        "sev": "HIGH",
                        "title": "Kebocoran PII Publik (ML)",
                        "detail": "no_ijz, nm_ortu terbuka",
                        "path": "/api/graduation/check",
                        "confidence": "confirmed",
                        "proof": {"ml_pii_fields": ["no_ijz"]},
                    },
                    {
                        "sev": "LOW",
                        "title": "Soft 404",
                        "detail": "halaman identik baseline",
                        "path": "/random",
                        "confidence": "suspected",
                        "proof": {},
                        "ml": {"ml_label": "likely_fp"},
                    },
                ],
            }
            (rdir / "example_1.json").write_text(json.dumps(rep), encoding="utf-8")
            stats = ml_mod.train_from_reports(reports_dir=rdir, model_path=mpath)
            self.assertEqual(stats["reports"], 1)
            self.assertEqual(stats["tp_samples"], 1)
            self.assertEqual(stats["fp_samples"], 1)
            self.assertTrue(mpath.exists())


if __name__ == "__main__":
    unittest.main()
