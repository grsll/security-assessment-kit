"""Regresi profil wordlist: default generik, kata industri hanya bila dipilih."""
import unittest

import brute
import core


class ProfileTest(unittest.TestCase):
    def tearDown(self):
        core.set_profile("generic")

    def test_generic_has_no_industry_words(self):
        core.set_profile("generic")
        for kind in ("api", "login", "dir", "bucket"):
            extra = core.profile_extra(kind)
            self.assertEqual(extra, [], f"generic tidak boleh menambah {kind}: {extra}")
        words = brute._wordlist(50)
        for w in ("moklet", "smktelkom", "siswa", "ppdb", "cart", "checkout"):
            self.assertNotIn(w, words, f"kata industri `{w}` bocor ke generic")

    def test_generic_has_common_admin(self):
        core.set_profile("generic")
        words = brute._wordlist(20)
        self.assertIn("admin", words)

    def test_school_profile(self):
        core.set_profile("school-id")
        api = core.profile_extra("api")
        self.assertIn("siswa", api)
        self.assertIn("ppdb", api)
        self.assertIn("siswa", brute._wordlist(400))

    def test_ecommerce_profile(self):
        core.set_profile("ecommerce")
        api = core.profile_extra("api")
        self.assertIn("cart", api)
        self.assertIn("checkout", api)
        self.assertNotIn("siswa", api)

    def test_saas_profile(self):
        core.set_profile("saas")
        api = core.profile_extra("api")
        self.assertIn("tenants", api)
        self.assertIn("billing", api)

    def test_all_profile_merges(self):
        core.set_profile("all")
        api = core.profile_extra("api")
        self.assertIn("siswa", api)
        self.assertIn("cart", api)
        self.assertIn("tenants", api)

    def test_unknown_profile_falls_back_empty(self):
        core.set_profile("tidak-ada")
        self.assertEqual(core.profile_extra("api"), [])

    def test_domain_words_derived(self):
        w = brute.domain_words("tokobaju.co.id")
        self.assertIn("tokobaju", w)
        self.assertIn("tokobaju2026", w)
        self.assertFalse(any("co" == x for x in w), "TLD tidak boleh jadi kata")

    def test_domain_words_school_generic(self):
        w = brute.domain_words("smktelkom-mlg.sch.id")
        self.assertIn("smktelkom", w)
        self.assertIn("smktelkommlg", w)
        self.assertIn("smktelkom2026", w)

    def test_no_hardcoded_school_in_api_paths(self):
        import api
        joined = " ".join(api.API_PATHS).lower()
        self.assertNotIn("moklet", joined)
        self.assertNotIn("smktelkom", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)