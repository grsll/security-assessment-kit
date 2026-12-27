"""Guard: semua pemanggilan fungsi internal di vulnex.py harus cocok dengan
signature modulnya. Ini menangkap bug seperti `check_http_methods(safe=...)`
saat signature-nya belum ditambah."""
import inspect
import re
import unittest

import api
import authz
import brute
import cache
import checks
import cve
import crypto
import crawler
import exploit
import framework
import oob
import race
import recon
import smuggling

MODULES = {
    "checks": checks, "api": api, "recon": recon, "authz": authz,
    "framework": framework, "crypto": crypto, "crawler": crawler,
    "exploit": exploit, "oob": oob, "race": race, "cache": cache,
    "cve": cve, "smuggling": smuggling, "brute": brute,
}

SRC = open("vulnex.py", encoding="utf-8").read()


def _calls(src):
    """Ambil (modul, fungsi, teks argumen) dari pemanggilan `mod.func(...)`."""
    out = []
    for mod in MODULES:
        for m in re.finditer(rf"\b{mod}\.(\w+)\(([^()]*(?:\([^()]*\)[^()]*)*)\)", src, re.S):
            out.append((mod, m.group(1), m.group(2)))
    return out


# nama yang dipanggil pada *instance* (variabel lokal bernama sama dengan modul)
INSTANCE_METHODS = {
    "oob": {"register", "poll", "wait", "close", "report", "new_url", "start"},
}


class CallSignatureTest(unittest.TestCase):
    def test_module_attributes_exist(self):
        """Menangkap `mod.func` yang tidak ada (mis. crawler.inject_query)."""
        problems = []
        for mod, fn, _args in _calls(SRC):
            if fn in INSTANCE_METHODS.get(mod, set()):
                continue
            if not hasattr(MODULES[mod], fn):
                problems.append(f"{mod}.{fn} tidak ada (AttributeError saat run)")
        self.assertEqual(problems, [], "\n".join(problems))

    def test_all_kwargs_known(self):
        problems = []
        for mod, fn, args in _calls(SRC):
            f = getattr(MODULES[mod], fn, None)
            if not callable(f) or inspect.isclass(f):
                continue
            try:
                sig = inspect.signature(f)
            except (TypeError, ValueError):
                continue
            for kw in re.findall(r"(\w+)\s*=", args):
                if kw not in sig.parameters:
                    problems.append(f"{mod}.{fn}() tidak punya parameter `{kw}`")
        self.assertEqual(problems, [], "\n".join(problems))

    def test_no_missing_required_positional(self):
        problems = []
        for mod, fn, args in _calls(SRC):
            f = getattr(MODULES[mod], fn, None)
            if not callable(f) or inspect.isclass(f):
                continue
            try:
                sig = inspect.signature(f)
            except (TypeError, ValueError):
                continue
            required = [p for p in sig.parameters.values()
                        if p.default is inspect.Parameter.empty
                        and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
            positional = 0
            if args.strip():
                depth, cur = 0, ""
                for ch in args:
                    if ch in "([{":
                        depth += 1
                    elif ch in ")]}":
                        depth -= 1
                    if ch == "," and depth == 0:
                        if cur.strip() and "=" not in cur:
                            positional += 1
                        cur = ""
                    else:
                        cur += ch
                if cur.strip() and "=" not in cur:
                    positional += 1
            if positional < len(required):
                problems.append(
                    f"{mod}.{fn}() butuh {len(required)} argumen posisi, dipanggil {positional}")
        self.assertEqual(problems, [], "\n".join(problems))

    def test_http_methods_accepts_safe(self):
        self.assertIn("safe", inspect.signature(checks.check_http_methods).parameters)
        self.assertIn("safe", inspect.signature(checks.check_nosqli).parameters)
        self.assertIn("safe", inspect.signature(checks.check_xxe).parameters)
        self.assertIn("cleanup", inspect.signature(checks.check_upload_bypass).parameters)

    def test_smoke_call_safe_mode(self):
        """Panggil langsung dengan safe=True: tidak boleh NameError."""
        import requests
        s = requests.Session()
        try:
            checks.check_http_methods("http://127.0.0.1:1/", s, timeout=1, safe=True)
        except NameError as e:
            self.fail(f"NameError pada check_http_methods(safe=True): {e}")
        except Exception:
            pass  # koneksi gagal = normal untuk port tertutup


if __name__ == "__main__":
    unittest.main(verbosity=2)