"""Machine Learning engine untuk VULNEX (pure Python, zero external ML deps).

Komponen:
1. FindingClassifier (Multinomial Naive Bayes + TF-IDF/n-gram + fitur terstruktur)
   -> menilai probabilitas true-positive (tp_prob) dan skor risiko (ml_risk 0-100),
      mendukung incremental online learning & persistensi ke JSON.
2. TargetPrioritizer (L2-regularized Logistic Regression via gradient descent)
   -> meranking URL/endpoint/parameter berdasarkan risiko injeksi & akses.
3. ResponseAnomalyDetector (Welford online mean/std + z-score anomaly detector)
   -> mendeteksi anomali respons HTTP terhadap baseline.
4. SecretClassifier (Shannon entropy + fitur karakter & konteks)
   -> membedakan secret/API key asli dari hash/placeholder/CSS token.
"""
import json
import math
import re
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qs, urlparse

_TOKEN_RE = re.compile(r"[a-z0-9_]{2,}")
_NUM_PATH_RE = re.compile(r"/\d+(?:/|$)")

_SQLI_PARAMS = frozenset({
    "id", "user_id", "uid", "pid", "item", "item_id", "cat", "category",
    "sort", "order", "orderby", "filter", "page", "limit", "offset", "account",
})
_LFI_PARAMS = frozenset({
    "file", "filename", "path", "filepath", "doc", "document", "template",
    "include", "inc", "dir", "folder", "download", "view", "read", "lang",
})
_SSRF_PARAMS = frozenset({
    "url", "uri", "redirect", "redirect_uri", "next", "dest", "destination",
    "callback", "webhook", "fetch", "link", "src", "source", "target", "proxy",
})
_CMD_PARAMS = frozenset({
    "cmd", "command", "exec", "execute", "run", "ping", "host", "ip", "shell",
    "cli", "daemon", "proc",
})
_XSS_PARAMS = frozenset({
    "q", "query", "search", "keyword", "term", "msg", "message", "name",
    "comment", "title", "body", "text", "input", "label",
})
_AUTH_PARAMS = frozenset({
    "token", "key", "api_key", "apikey", "secret", "auth", "session",
    "jwt", "role", "admin", "password", "passwd", "pwd", "access_token",
})
_SENSITIVE_PATHS = (
    "/api/", "/admin", "/v1/", "/v2/", "/graphql", "/upload", "/download",
    "/export", "/import", "/debug", "/actuator", "/auth", "/login",
    "/oauth", "/proxy", "/internal", "/console", "/webhook", "/reset",
)
_ERROR_TOKENS = (
    "sql syntax", "mysql", "postgresql", "sqlite", "ora-", "odbc",
    "traceback", "exception", "stack trace", "fatal error", "warning:",
    "syntaxerror", "undefined index", "nullpointerexception",
)
_PLACEHOLDER_HINTS = (
    "example", "changeme", "your_key", "your-api-key", "placeholder",
    "dummy", "test_key", "xxxx", "000000", "abcdef", "sample", "replace_me",
)

# Corpus latih bawaan: (label_is_tp, title, detail, path, sev, confidence, has_proof)
_DEFAULT_FINDING_CORPUS = [
    # True Positives (1)
    (1, "SQL Injection (error-based)", "SQL syntax error mysql_fetch on param id", "/item?id=1'", "CRITICAL", "confirmed", True),
    (1, "SQL Injection (time-based)", "Delay 5.1s konsisten multi-round pada param user_id", "/api/users?user_id=1", "CRITICAL", "confirmed", True),
    (1, "Reflected XSS", "Payload <img src=x onerror=alert(1)> terpantul unescaped di HTML", "/search?q=test", "HIGH", "confirmed", True),
    (1, "DOM XSS sink terdeteksi", "innerHTML menerima input dari location.search", "/app.js", "HIGH", "confirmed", True),
    (1, "Local File Inclusion (LFI)", "Isi /etc/passwd root:x:0:0 terbaca di respons", "/download?file=../../etc/passwd", "CRITICAL", "confirmed", True),
    (1, "Server-Side Request Forgery (SSRF)", "Callback OOB interactsh diterima dari target", "/proxy?url=http://oob", "CRITICAL", "confirmed", True),
    (1, "SSTI terkonfirmasi", "Ekspresi {{7*7}} dievaluasi menjadi 49", "/render?name=test", "CRITICAL", "confirmed", True),
    (1, "Command Injection", "Output uid=33(www-data) muncul di body", "/ping?host=127.0.0.1;id", "CRITICAL", "confirmed", True),
    (1, "File .env terekspos", "APP_KEY=base64: dan DB_PASSWORD= terbaca HTTP 200", "/.env", "CRITICAL", "confirmed", True),
    (1, "Git config terekspos", "[core] repositoryformatversion di /.git/config", "/.git/config", "HIGH", "confirmed", True),
    (1, "Spring Actuator terekspos", "/actuator/env mengembalikan environment & credentials", "/actuator/env", "CRITICAL", "confirmed", True),
    (1, "Flask debugger aktif", "/console Werkzeug debugger PIN bypass / RCE", "/console", "CRITICAL", "confirmed", True),
    (1, "Laravel debug/ignition terekspos", "/_ignition/health HTTP 200 aktif", "/_ignition/health", "CRITICAL", "confirmed", True),
    (1, "BOLA / IDOR terkonfirmasi", "Token user A dapat membaca objek milik user B (2-token diff)", "/api/orders/102", "HIGH", "confirmed", True),
    (1, "JWT alg=none diterima", "Server menerima token dengan header alg none tanpa signature", "/api/me", "CRITICAL", "confirmed", True),
    (1, "Secret ter-ekspos di JS bundle", "AWS Access Key AKIA... ditemukan di main.js", "/static/main.js", "HIGH", "confirmed", True),
    (1, "CORS misconfiguration", "Access-Control-Allow-Origin memantulkan Origin attacker + Credentials true", "/api/profile", "HIGH", "confirmed", True),
    (1, "Open Redirect", "Location header mengarah ke https://attacker.example/phish", "/redirect?next=https://attacker.example", "MEDIUM", "confirmed", True),
    (1, "XXE Injection", "Entity eksternal terbaca / callback OOB diterima", "/api/xml", "CRITICAL", "confirmed", True),
    (1, "Upload file berbahaya berhasil", "File canary vulnex_probe.html dapat diakses GET 200", "/uploads/vulnex_probe.html", "HIGH", "confirmed", True),

    # False Positives / Low-signal noise (0)
    (0, "Endpoint GraphQL terdeteksi", "POST /graphql 200 text/html SPA fallback bukan GraphQL aktif", "/graphql", "MEDIUM", "suspected", False),
    (0, "Potensi SQL Injection", "Respons 403 Forbidden Cloudflare Ray ID attention required blocked", "/login", "HIGH", "suspected", False),
    (0, "Directory ditemukan", "Soft-404 halaman HTML identik dengan baseline 200 OK", "/backup", "LOW", "suspected", False),
    (0, "Secret ter-ekspos di JS", "Nilai example_api_key placeholder dummy changeme di bundle", "/bundle.js", "MEDIUM", "suspected", False),
    (0, "WAF memblokir payload", "406 Not Acceptable ModSecurity blocked request", "/search?q=1", "INFO", "suspected", False),
    (0, "Rate limit terdeteksi", "Header X-RateLimit-Limit aktif pada endpoint", "/", "INFO", "confirmed", False),
    (0, "Header Permissions-Policy tidak ada", "Header keamanan opsional tidak ditemukan di root", "/", "INFO", "suspected", False),
    (0, "Path sensitif kemungkinan ada", "403 Access Denied generic nginx tanpa konten bocor", "/admin", "LOW", "suspected", False),
    (0, "Reflected input terdeteksi", "Payload di-escape HTML entities &lt;script&gt; aman", "/search?q=abc", "MEDIUM", "suspected", False),
    (0, "Error fingerprint", "404 Not Found standar framework tanpa stack trace", "/nonexistent", "INFO", "suspected", False),
    (0, "Time-based anomaly tidak konsisten", "Jitter jaringan tinggi, delay tidak berulang pada round 2", "/api/items", "HIGH", "suspected", False),
    (0, "Subdomain dari arsip", "Subdomain lama NXDOMAIN tidak aktif lagi", "", "LOW", "suspected", False),
    (0, "Cookie tanpa SameSite", "Cookie non-sensitif analytics _ga tanpa SameSite", "/", "INFO", "suspected", False),
    (0, "CORS wildcard publik", "Access-Control-Allow-Origin: * pada aset statis publik tanpa credentials", "/assets/data.json", "LOW", "suspected", False),
]


def shannon_entropy(text):
    """Hitung Shannon entropy (bit per karakter) dari string."""
    if not text:
        return 0.0
    n = len(text)
    counts = Counter(text)
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


def tokenize(text):
    """Ekstrak unigram + bigram kata/identifier untuk Naive Bayes."""
    if not text:
        return []
    words = _TOKEN_RE.findall(str(text).lower())
    if len(words) < 2:
        return words
    bigrams = [f"{words[i]}_{words[i + 1]}" for i in range(len(words) - 1)]
    return words + bigrams


def _sigmoid(x):
    if x >= 0:
        z = math.exp(-min(x, 60.0))
        return 1.0 / (1.0 + z)
    z = math.exp(max(x, -60.0))
    return z / (1.0 + z)


def _finding_tokens(finding):
    """Gabungkan fitur teks & fitur terstruktur dari sebuah finding dict."""
    title = str(finding.get("title") or "")
    detail = str(finding.get("detail") or "")
    path = str(finding.get("path") or "")
    sev = str(finding.get("sev") or "INFO").upper()
    conf = str(finding.get("confidence") or "suspected").lower()
    proof = finding.get("proof") or {}
    proof_str = json.dumps(proof, sort_keys=True) if isinstance(proof, dict) else str(proof)

    tokens = tokenize(f"{title} {detail} {path} {proof_str[:300]}")
    tokens.append(f"__sev_{sev}")
    tokens.append(f"__conf_{conf}")
    if proof:
        tokens.append("__has_proof_1")
    else:
        tokens.append("__has_proof_0")
    if finding.get("curl_poc"):
        tokens.append("__has_poc_1")
    return tokens


class FindingClassifier:
    """Multinomial Naive Bayes untuk klasifikasi True Positive vs False Positive."""

    def __init__(self, alpha=1.0, model_path=None):
        self.alpha = float(alpha)
        self.model_path = Path(model_path) if model_path else None
        self.class_counts = {0: 0, 1: 0}
        self.token_counts = {0: Counter(), 1: Counter()}
        self.total_tokens = {0: 0, 1: 0}
        self.vocab = set()
        self._fit_default_corpus()
        if self.model_path and self.model_path.exists():
            self.load(self.model_path)

    def _fit_default_corpus(self):
        for label, title, detail, path, sev, conf, has_proof in _DEFAULT_FINDING_CORPUS:
            f = {
                "title": title,
                "detail": detail,
                "path": path,
                "sev": sev,
                "confidence": conf,
                "proof": {"evidence": detail} if has_proof else {},
            }
            self.partial_fit(f, label)

    def partial_fit(self, finding, label):
        """Latih incremental satu contoh finding (label: 1=TP, 0=FP)."""
        y = 1 if int(label) == 1 else 0
        toks = _finding_tokens(finding)
        self.class_counts[y] += 1
        for t in toks:
            self.token_counts[y][t] += 1
            self.total_tokens[y] += 1
            self.vocab.add(t)

    def predict_proba(self, finding):
        """Kembalikan probabilitas True Positive [0.0, 1.0]."""
        total_docs = self.class_counts[0] + self.class_counts[1]
        if total_docs == 0:
            return 0.5
        v_size = max(1, len(self.vocab))
        toks = _finding_tokens(finding)

        log_p = {}
        for c in (0, 1):
            prior = math.log((self.class_counts[c] + self.alpha) / (total_docs + 2 * self.alpha))
            denom = self.total_tokens[c] + self.alpha * v_size
            ll = 0.0
            cnts = self.token_counts[c]
            for t in toks:
                if t in self.vocab:
                    ll += math.log((cnts.get(t, 0) + self.alpha) / denom)
            log_p[c] = prior + ll

        # Normalisasi log-sum-exp dengan temperature scaling agar probabilitas terkalibrasi
        diff = max(-20.0, min(20.0, (log_p[1] - log_p[0]) * 0.45))
        return round(_sigmoid(diff), 4)

    def score_finding(self, finding):
        """Evaluasi finding dan kembalikan skor ML + alasan ringkas."""
        tp_prob = self.predict_proba(finding)
        sev = str(finding.get("sev") or "INFO").upper()
        conf = str(finding.get("confidence") or "suspected").lower()
        sev_weight = {"CRITICAL": 1.0, "HIGH": 0.85, "MEDIUM": 0.6, "LOW": 0.35, "INFO": 0.15}.get(sev, 0.3)

        # Gabungkan probabilitas ML dengan bobot severity & bukti
        proof_bonus = 0.08 if finding.get("proof") else 0.0
        conf_bonus = 0.07 if conf == "confirmed" else 0.0
        adj_prob = min(0.99, max(0.01, tp_prob + proof_bonus + conf_bonus))
        ml_risk = int(round(min(100.0, max(0.0, (adj_prob * 0.7 + sev_weight * 0.3) * 100.0))))

        reasons = []
        blob = f"{finding.get('title', '')} {finding.get('detail', '')}".lower()
        if conf == "confirmed":
            reasons.append("confirmed")
        if finding.get("proof"):
            reasons.append("has_proof")
        if any(w in blob for w in ("soft-404", "waf", "403", "406", "cloudflare", "modsecurity", "placeholder", "fallback")):
            reasons.append("noise_pattern")
        if adj_prob >= 0.65:
            label = "true_positive"
        elif adj_prob <= 0.38:
            label = "likely_fp"
        else:
            label = "review"

        return {
            "tp_prob": round(adj_prob, 3),
            "ml_risk": ml_risk,
            "ml_label": label,
            "ml_reasons": reasons,
        }

    def save(self, path=None):
        p = Path(path) if path else self.model_path
        if not p:
            return False
        p.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "version": 1,
            "alpha": self.alpha,
            "class_counts": {str(k): v for k, v in self.class_counts.items()},
            "token_counts": {str(k): dict(v) for k, v in self.token_counts.items()},
            "total_tokens": {str(k): v for k, v in self.total_tokens.items()},
        }
        p.write_text(json.dumps(data), encoding="utf-8")
        return True

    def load(self, path=None):
        p = Path(path) if path else self.model_path
        if not p or not p.exists():
            return False
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            self.alpha = float(data.get("alpha", self.alpha))
            self.class_counts = {int(k): int(v) for k, v in data["class_counts"].items()}
            self.token_counts = {int(k): Counter(v) for k, v in data["token_counts"].items()}
            self.total_tokens = {int(k): int(v) for k, v in data["total_tokens"].items()}
            self.vocab = set(self.token_counts[0].keys()) | set(self.token_counts[1].keys())
            return True
        except Exception:
            return False


def _extract_target_features(target):
    """Ekstrak vektor fitur numerik (12 dimensi) dari target dict atau URL string."""
    if isinstance(target, str):
        url = target
        param = ""
        method = "GET"
        source = ""
    else:
        url = str(target.get("url") or "")
        param = str(target.get("param") or "").lower()
        method = str(target.get("method") or "GET").upper()
        source = str(target.get("source") or "").lower()

    parsed = urlparse(url)
    path = (parsed.path or "/").lower()
    qs = parse_qs(parsed.query, keep_blank_values=True)
    all_params = set(qs.keys())
    if param:
        all_params.add(param)
    low_params = {p.lower() for p in all_params}

    depth = len([seg for seg in path.split("/") if seg])
    return [
        1.0 if (low_params & _SQLI_PARAMS) else 0.0,
        1.0 if (low_params & _LFI_PARAMS) else 0.0,
        1.0 if (low_params & _SSRF_PARAMS) else 0.0,
        1.0 if (low_params & _CMD_PARAMS) else 0.0,
        1.0 if (low_params & _XSS_PARAMS) else 0.0,
        1.0 if (low_params & _AUTH_PARAMS) else 0.0,
        1.0 if any(sp in path for sp in _SENSITIVE_PATHS) else 0.0,
        1.0 if _NUM_PATH_RE.search(path) else 0.0,
        1.0 if method in ("POST", "PUT", "PATCH", "DELETE") else 0.0,
        min(len(low_params), 8) / 8.0,
        min(depth, 8) / 8.0,
        1.0 if source in ("openapi", "js", "form", "burp", "har") else 0.0,
    ]


class TargetPrioritizer:
    """Logistic Regression (L2-regularized) untuk prioritas endpoint & parameter berisiko tinggi."""

    def __init__(self):
        self.dim = 12
        self.weights = [0.0] * self.dim
        self.bias = 0.0
        self._train_default()

    def _train_default(self):
        # Dataset latih sintetis berlabel (fitur 12-dim -> risiko tinggi 1 / rendah 0)
        samples = [
            # High risk targets (1)
            ("https://t/api/users?id=1", "id", "GET", "openapi", 1),
            ("https://t/download?file=report.pdf", "file", "GET", "form", 1),
            ("https://t/proxy?url=https://a", "url", "GET", "js", 1),
            ("https://t/admin/exec?cmd=status", "cmd", "POST", "form", 1),
            ("https://t/search?q=hello", "q", "GET", "form", 1),
            ("https://t/api/v1/orders/42", "", "PUT", "openapi", 1),
            ("https://t/auth/callback?redirect_uri=x&token=y", "redirect_uri", "GET", "js", 1),
            ("https://t/api/upload", "file", "POST", "form", 1),
            ("https://t/graphql", "query", "POST", "js", 1),
            ("https://t/actuator/env", "", "GET", "openapi", 1),
            ("https://t/render?template=home", "template", "POST", "form", 1),
            ("https://t/api/users/10/profile?role=user", "role", "PATCH", "openapi", 1),
            # Low risk static/noise targets (0)
            ("https://t/assets/app.css", "", "GET", "", 0),
            ("https://t/images/logo.png", "", "GET", "", 0),
            ("https://t/robots.txt", "", "GET", "", 0),
            ("https://t/favicon.ico", "", "GET", "", 0),
            ("https://t/about-us", "", "GET", "", 0),
            ("https://t/blog/2025/welcome", "", "GET", "", 0),
            ("https://t/static/vendor/bundle.js", "", "GET", "", 0),
            ("https://t/contact", "", "GET", "", 0),
            ("https://t/privacy-policy", "", "GET", "", 0),
            ("https://t/terms", "", "GET", "", 0),
        ]
        X = []
        y = []
        for url, param, method, src, label in samples:
            X.append(_extract_target_features({"url": url, "param": param, "method": method, "source": src}))
            y.append(float(label))
        self.fit(X, y, epochs=220, lr=0.45, l2=0.01)

    def fit(self, X, y, epochs=200, lr=0.3, l2=0.01):
        n = len(X)
        if n == 0:
            return
        for _ in range(epochs):
            grad_w = [0.0] * self.dim
            grad_b = 0.0
            for xi, yi in zip(X, y):
                z = sum(w * v for w, v in zip(self.weights, xi)) + self.bias
                pred = _sigmoid(z)
                err = pred - yi
                for j in range(self.dim):
                    grad_w[j] += err * xi[j]
                grad_b += err
            for j in range(self.dim):
                self.weights[j] -= lr * ((grad_w[j] / n) + l2 * self.weights[j])
            self.bias -= lr * (grad_b / n)

    def score(self, target):
        feats = _extract_target_features(target)
        z = sum(w * v for w, v in zip(self.weights, feats)) + self.bias
        return round(_sigmoid(z), 4)

    def rank_targets(self, targets):
        """Urutkan list target dict berdasarkan skor risiko ML tertinggi."""
        if not targets:
            return []
        return sorted(targets, key=self.score, reverse=True)

    def rank_endpoints(self, endpoints):
        """Urutkan list URL endpoint berdasarkan skor risiko ML tertinggi."""
        if not endpoints:
            return []
        return sorted(endpoints, key=self.score, reverse=True)


class ResponseAnomalyDetector:
    """Detektor anomali respons HTTP berbasis Welford online mean/variance (Z-score)."""

    def __init__(self):
        self.n = 0
        self.means = [0.0] * 5  # [status, len, lines, entropy, error_hits]
        self.m2 = [0.0] * 5

    @staticmethod
    def _features(status_code, text, elapsed_ms=0.0):
        body = text or ""
        low = body[:8000].lower()
        err_hits = sum(1 for tok in _ERROR_TOKENS if tok in low)
        return [
            float(status_code or 0),
            float(len(body)),
            float(body.count("\n") + 1),
            shannon_entropy(body[:2048]),
            float(err_hits),
        ]

    def fit_sample(self, status_code, text, elapsed_ms=0.0):
        x = self._features(status_code, text, elapsed_ms)
        self.n += 1
        for i in range(5):
            delta = x[i] - self.means[i]
            self.means[i] += delta / self.n
            delta2 = x[i] - self.means[i]
            self.m2[i] += delta * delta2

    def score_response(self, status_code, text, elapsed_ms=0.0):
        x = self._features(status_code, text, elapsed_ms)
        signals = []
        if x[4] > 0:
            signals.append(f"error_tokens:{int(x[4])}")
        if self.n < 1:
            anom = min(1.0, x[4] * 0.35)
            return {"anomaly_score": round(anom, 3), "z_max": 0.0, "is_anomalous": anom >= 0.5, "signals": signals}

        z_scores = []
        names = ("status", "length", "lines", "entropy", "errors")
        for i in range(5):
            var = self.m2[i] / max(1, self.n - 1) if self.n > 1 else 0.0
            # Floor std agar baseline tunggal tetap sensitif pada perubahan bermakna
            floor_std = (1.0, max(64.0, self.means[1] * 0.12), 5.0, 0.4, 0.35)[i]
            std = max(math.sqrt(max(0.0, var)), floor_std)
            z = abs(x[i] - self.means[i]) / std
            z_scores.append(z)
            if z >= 2.5:
                signals.append(f"{names[i]}_z={z:.1f}")

        z_max = max(z_scores)
        rms_z = math.sqrt(sum(z * z for z in z_scores) / 5.0)
        anomaly_score = round(_sigmoid((rms_z - 1.8) * 1.1), 3)
        return {
            "anomaly_score": anomaly_score,
            "z_max": round(z_max, 2),
            "is_anomalous": anomaly_score >= 0.65 or z_max >= 3.0,
            "signals": signals,
        }


class SecretClassifier:
    """Klasifikasi kandidat secret/API key menggunakan Shannon entropy + fitur karakter."""

    def score_secret(self, value, context=""):
        s = str(value or "").strip()
        if not s:
            return {"is_real_secret": False, "prob": 0.0, "entropy": 0.0}
        low = s.lower()
        if any(p in low for p in _PLACEHOLDER_HINTS):
            return {"is_real_secret": False, "prob": 0.05, "entropy": round(shannon_entropy(s), 3)}

        ent = shannon_entropy(s)
        n = len(s)
        has_upper = any(c.isupper() for c in s)
        has_lower = any(c.islower() for c in s)
        has_digit = any(c.isdigit() for c in s)
        has_sym = any(not c.isalnum() for c in s)
        classes = sum((has_upper, has_lower, has_digit, has_sym))

        # Logistic linear combination
        z = -4.2 + 0.95 * ent + 0.65 * classes + min(n, 48) * 0.05
        if re.match(r"^(AKIA|AIza|sk_live_|ghp_|xox[baprs]-|eyJ)", s):
            z += 2.5
        if context and any(k in context.lower() for k in ("secret", "token", "api_key", "apikey", "password", "private")):
            z += 0.8
        prob = round(_sigmoid(z), 3)
        return {
            "is_real_secret": prob >= 0.6,
            "prob": prob,
            "entropy": round(ent, 3),
        }


class ModulePrioritizer:
    """Contextual Bandit / Prioritizer untuk menentukan prioritas & relevansi modul berdasar profil target."""

    _ALL = (
        "js", "api", "authz", "inj", "misconfig", "enum", "s3", "framework",
        "adaptive", "cve", "cache", "race", "extra", "wp", "crypto", "templates",
    )

    # Bobot kontekstual: stack/kondisi -> {modul: delta_skor}
    _CONTEXT_WEIGHTS = {
        "nextjs": {"js": 0.45, "api": 0.4, "framework": 0.45, "s3": 0.3, "authz": 0.35, "wp": -0.7},
        "react-spa": {"js": 0.45, "api": 0.4, "s3": 0.3, "authz": 0.3, "wp": -0.7},
        "wordpress": {"wp": 0.65, "cve": 0.4, "enum": 0.3, "inj": 0.25},
        "laravel": {"adaptive": 0.45, "templates": 0.35, "inj": 0.3, "wp": -0.7},
        "spring": {"adaptive": 0.45, "templates": 0.4, "api": 0.35, "wp": -0.7},
        "django": {"adaptive": 0.4, "authz": 0.35, "inj": 0.3, "wp": -0.7},
        "flask": {"adaptive": 0.45, "inj": 0.35, "wp": -0.7},
        "express": {"api": 0.45, "extra": 0.4, "js": 0.3, "wp": -0.7},
        "api_only": {"api": 0.5, "authz": 0.45, "enum": 0.4, "extra": 0.35, "wp": -0.8},
        "waf": {"inj": -0.2, "brute": -0.4, "cache": 0.25, "api": 0.2},
        "ratelimit": {"brute": -0.45, "race": 0.15},
    }

    def plan(self, prof, techs=None):
        """Hitung skor prioritas tiap modul dari profil target."""
        prof = prof or {}
        stacks = [str(s).lower() for s in (prof.get("stacks") or [])]
        scores = {m: 0.5 for m in self._ALL}

        for st in stacks:
            for mod, delta in self._CONTEXT_WEIGHTS.get(st, {}).items():
                if mod in scores:
                    scores[mod] += delta
        if prof.get("api_only"):
            for mod, delta in self._CONTEXT_WEIGHTS["api_only"].items():
                if mod in scores:
                    scores[mod] += delta
        if prof.get("waf"):
            for mod, delta in self._CONTEXT_WEIGHTS["waf"].items():
                if mod in scores:
                    scores[mod] += delta
        if prof.get("ratelimit"):
            for mod, delta in self._CONTEXT_WEIGHTS["ratelimit"].items():
                if mod in scores:
                    scores[mod] += delta
        if not any("wordpress" in s or "php" in s for s in stacks) and not any("wordpress" in str(t).lower() for t in (techs or [])):
            scores["wp"] = min(scores["wp"], 0.1)

        clamped = {m: round(max(0.05, min(0.99, s)), 3) for m, s in scores.items()}
        ordered = sorted(clamped.keys(), key=lambda m: clamped[m], reverse=True)
        boosted = [m for m in ordered if clamped[m] >= 0.7]
        deprioritized = [m for m in ordered if clamped[m] <= 0.2]
        return {
            "scores": clamped,
            "priority_order": ordered,
            "boosted": boosted,
            "deprioritized": deprioritized,
            "waf_caution": bool(prof.get("waf") or prof.get("ratelimit")),
        }


class PIIClassifier:
    """Detektor PII kontekstual pada JSON (kombinasi nama key/singkatan + pola nilai)."""

    _PII_KEY_TOKENS = frozenset({
        "nik", "nisn", "nis", "nim", "nip", "kk", "no_kk", "ktp", "sim", "paspor", "npwp", "bpjs",
        "ijazah", "ijz", "no_ijz", "sertifikat", "no_sertifikat", "ortu", "nm_ortu", "ibu", "ayah", "wali",
        "nama_ibu", "ibu_kandung", "tgl_lahir", "tgl_lhr", "tanggal_lahir", "tempat_lahir", "birth",
        "alamat", "address", "domisili", "hp", "no_hp", "telp", "telepon", "phone", "wa", "whatsapp",
        "email", "surel", "rekening", "norek", "no_rek", "gaji", "salary", "nilai", "nilai_rata",
        "ipk", "gpa", "password", "passwd", "pwd", "secret", "token", "siswa", "mahasiswa",
    })
    _PII_KEY_SUBSTR = (
        "nik", "nisn", "ijz", "ijazah", "sertif", "ortu", "lahir", "lhr",
        "alamat", "rek", "npwp", "bpjs", "ktp", "paspor", "nilai", "hp", "telp",
    )
    _EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
    _PHONE_RE = re.compile(r"^(?:\+62|62|08)\d{7,13}$")
    _ID_NUM_RE = re.compile(r"^\d{10,18}$")
    _DATE_RE = re.compile(r"^(?:\d{4}[-/]\d{2}[-/]\d{2}|\d{2}[-/]\d{2}[-/]\d{4})$")

    def score_pair(self, key, value):
        """Nilai probabilitas [0.0, 1.0] bahwa pasangan (key, value) adalah PII sensitif."""
        k = str(key or "").strip().lower()
        if not k or value is None or isinstance(value, (dict, list, bool)):
            return 0.0
        v = str(value).strip()
        if not v or len(v) > 200:
            return 0.0

        z = -2.4
        k_parts = set(_TOKEN_RE.findall(k))
        if k in self._PII_KEY_TOKENS or (k_parts & self._PII_KEY_TOKENS):
            z += 2.9
        elif any(sub in k for sub in self._PII_KEY_SUBSTR):
            z += 1.9

        if self._EMAIL_RE.match(v):
            z += 2.0
        elif self._PHONE_RE.match(re.sub(r"[\s-]", "", v)):
            z += 1.9
        elif self._ID_NUM_RE.match(v):
            z += 1.5
        elif re.match(r"^[A-Z]{1,5}[-/][A-Z0-9]{2,6}[-/][A-Z0-9/-]{4,}$", v, re.I):
            z += 1.2
        elif self._DATE_RE.match(v):
            z += 1.0
        elif re.match(r"^\d{1,3}(?:[.,]\d{1,2})?$", v) and ("nilai" in k or "ipk" in k or "gpa" in k):
            z += 1.3
        elif " " in v and len(v) >= 6 and any(w in k for w in ("nama", "nm_", "ortu", "wali", "siswa", "peserta")):
            z += 1.2

        return round(_sigmoid(z), 3)

    def scan_json_pii(self, data, threshold=0.65, max_items=40):
        """Pindai objek/list JSON dan kembalikan daftar field PII yang terdeteksi."""
        hits = {}

        def _walk(obj, depth=0):
            if depth > 4 or len(hits) >= 20:
                return
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if isinstance(v, (dict, list)):
                        _walk(v, depth + 1)
                    else:
                        p = self.score_pair(k, v)
                        if p >= threshold and k not in hits:
                            hits[k] = p
            elif isinstance(obj, list):
                for item in obj[:max_items]:
                    if isinstance(item, (dict, list)):
                        _walk(item, depth + 1)

        _walk(data)
        ordered = sorted(hits.items(), key=lambda kv: kv[1], reverse=True)
        return {
            "has_pii": bool(ordered),
            "fields": [k for k, _ in ordered],
            "scores": dict(ordered),
            "max_prob": ordered[0][1] if ordered else 0.0,
        }


def triage_findings(findings, model_path=None):
    """Tambahkan skor ML (`ml`: {tp_prob, ml_risk, ml_label, ml_reasons}) ke setiap finding."""
    clf = FindingClassifier(model_path=model_path)
    tp_n = 0
    fp_n = 0
    review_n = 0
    for f in findings or []:
        res = clf.score_finding(f)
        f["ml"] = res
        if res["ml_label"] == "true_positive":
            tp_n += 1
        elif res["ml_label"] == "likely_fp":
            fp_n += 1
        else:
            review_n += 1
    avg_risk = round(
        sum(f["ml"]["ml_risk"] for f in findings) / len(findings), 1
    ) if findings else 0.0
    return {
        "total": len(findings or []),
        "true_positive": tp_n,
        "review": review_n,
        "likely_fp": fp_n,
        "avg_risk": avg_risk,
    }


def reinforce_from_findings(findings, model_path=".workdir/ml_model.json"):
    """Online learning: perkuat model dari temuan `confirmed` yang memiliki `proof`."""
    if not findings:
        return 0
    clf = FindingClassifier(model_path=model_path)
    learned = 0
    for f in findings:
        if f.get("confidence") == "confirmed" and f.get("proof"):
            clf.partial_fit(f, 1)
            learned += 1
    if learned:
        clf.save(model_path)
    return learned


def train_from_reports(reports_dir=".workdir/reports", model_path=".workdir/ml_model.json"):
    """Latih ulang model lokal dari riwayat laporan JSON di .workdir/reports/."""
    rdir = Path(reports_dir)
    if not rdir.exists():
        return {"reports": 0, "tp_samples": 0, "fp_samples": 0}
    clf = FindingClassifier(model_path=model_path)
    reports = 0
    tp_n = 0
    fp_n = 0
    for jf in sorted(rdir.glob("*.json")):
        try:
            data = json.loads(jf.read_text(encoding="utf-8"))
        except Exception:
            continue
        findings = data.get("findings")
        if not isinstance(findings, list):
            continue
        reports += 1
        for f in findings:
            if not isinstance(f, dict):
                continue
            ml_lbl = (f.get("ml") or {}).get("ml_label")
            if f.get("confidence") == "confirmed" and f.get("proof"):
                clf.partial_fit(f, 1)
                tp_n += 1
            elif ml_lbl == "likely_fp":
                clf.partial_fit(f, 0)
                fp_n += 1
    if tp_n or fp_n:
        clf.save(model_path)
    return {"reports": reports, "tp_samples": tp_n, "fp_samples": fp_n}
