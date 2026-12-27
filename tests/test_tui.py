import io
import types
import unittest
from unittest.mock import patch

from rich.console import Console

import core
import tui


class TestTui(unittest.TestCase):
    def setUp(self):
        self._orig_findings = list(core.FINDINGS)
        self._orig_logs = list(core.LOG_LINES)
        self._orig_tests = core.TESTS["n"]
        self._orig_mod_tests = dict(core.MODULE_TESTS)
        core.FINDINGS.clear()
        core.LOG_LINES.clear()
        core.TESTS["n"] = 0
        core.MODULE_TESTS.clear()

    def tearDown(self):
        core.FINDINGS[:] = self._orig_findings
        core.LOG_LINES[:] = self._orig_logs
        core.TESTS["n"] = self._orig_tests
        core.MODULE_TESTS.clear()
        core.MODULE_TESTS.update(self._orig_mod_tests)

    def _render(self, renderable, width=120):
        buf = io.StringIO()
        con = Console(file=buf, width=width, force_terminal=False, color_system=None)
        con.print(renderable)
        return buf.getvalue()

    def test_banner_renders_target_and_flags(self):
        opts = types.SimpleNamespace(
            threads=40, timeout=10, profile="generic",
            safe=True, only_vuln=False, token="abc", proxy=None,
            oob=True, brute=False, rate=0.5,
        )
        out = self._render(tui.banner("https://example.com", opts))
        self.assertIn("VULNEX", out)
        self.assertIn("https://example.com", out)
        self.assertIn("safe", out)
        self.assertIn("auth", out)
        self.assertIn("oob", out)

    def test_dashboard_responsive_wide_and_narrow(self):
        core.log("Scanning endpoints...", "cyan")
        core.TESTS["n"] = 120
        for w in (120, 72):
            with patch.object(tui, "console", Console(width=w, file=io.StringIO())):
                dash = tui.build_dashboard("https://example.com", "INJ: SQLi/XSS", 50, elapsed=4.2)
                out = self._render(dash, width=w)
                self.assertIn("STATUS", out)
                self.assertIn("AKTIVITAS", out)
                self.assertIn("50%", out)

    def test_report_table_empty_and_populated(self):
        out_empty = self._render(tui.build_report_table())
        self.assertIn("Tidak ada kerentanan", out_empty)

        core.add_finding("CRITICAL", "SQL Injection", "error-based", "/api/items", confidence="confirmed")
        core.add_finding("MEDIUM", "CORS Misconfiguration", "reflect origin", "/api/me", confidence="suspected")
        out_full = self._render(tui.build_report_table(), width=120)
        self.assertIn("SQL Injection", out_full)
        self.assertIn("CORS Misconfiguration", out_full)

    def test_summary_and_footer_render(self):
        core.add_finding("HIGH", "Open S3 Bucket", "listable", "/bucket", confidence="confirmed")
        core.TESTS["n"] = 45
        core.MODULE_TESTS["inj"] = 30
        core.MODULE_TESTS["s3"] = 15

        buf = io.StringIO()
        con = Console(file=buf, width=110, force_terminal=False, color_system=None)
        with patch.object(tui, "console", con):
            tui.print_summary("https://example.com", 3.5)
            tui.footer("https://example.com", "r.json", "r.md", "r.html", "r.sarif")
        out = buf.getvalue()
        self.assertIn("RINGKASAN", out)
        self.assertIn("HIGH", out)
        self.assertIn("TES PER MODUL", out)
        self.assertIn("SELANJUTNYA", out)

    def test_exploit_table_renders_menu(self):
        menu = [(1, {"sev": "HIGH", "title": "S3", "path": "/bucket"}, lambda *a: None, "read", "List bucket")]
        out = self._render(tui.exploit_table(menu=menu, interactive=True), width=110)
        self.assertIn("EKSPLOIT TERSEDIA", out)
        self.assertIn("READ", out)
        self.assertIn("List bucket", out)

    def test_textual_workbench_mounts_and_populates(self):
        import asyncio
        from tui_app import VulnexApp

        async def _run():
            app = VulnexApp()
            async with app.run_test() as pilot:
                await pilot.pause()
                app._sync_preset_ui("api")
                opts = app._build_opts("jwt-token-123")
                self.assertEqual(opts.token, "jwt-token-123")
                self.assertEqual(opts.modules, {"api", "authz", "abuse", "extra"})

                core.add_finding("CRITICAL", "SQL Injection", "error-based", "/api/login", confidence="confirmed")
                rows = core.merge_findings()
                app._populate_results("https://example.com", rows, 2.5, {})
                table = app.query_one("#res-table")
                self.assertEqual(table.row_count, 1)

        asyncio.run(_run())

    def test_tui_and_workbench_ml_display(self):
        import asyncio
        from tui_app import VulnexApp

        core.add_finding("CRITICAL", "SQL Injection", "error-based", "/api/login", confidence="confirmed")
        core.FINDINGS[0]["ml"] = {
            "tp_prob": 0.96,
            "ml_risk": 94,
            "ml_label": "true_positive",
            "ml_reasons": ["confirmed", "proof_present"],
        }
        buf = io.StringIO()
        con = Console(file=buf, width=120, force_terminal=False, color_system=None)
        with patch.object(tui, "console", con):
            tui.print_summary("https://example.com", 2.0)
        self.assertIn("ML Triage:", buf.getvalue())
        self.assertIn("94%", buf.getvalue())

        async def _run():
            app = VulnexApp()
            async with app.run_test() as pilot:
                await pilot.pause()
                opts = app._build_opts("")
                self.assertTrue(opts.ml)
                self.assertFalse(opts.ml_filter_fp)

                rows = core.merge_findings()
                app._populate_results("https://example.com", rows, 1.5, {})
                table = app.query_one("#res-table")
                self.assertIn("ML", [str(c.label) for c in table.columns.values()])
                app._show_finding_detail(rows[0])

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
