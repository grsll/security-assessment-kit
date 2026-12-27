# VULNEX v3.0

Web vulnerability scanner + exploit engine (TUI).

```bash
pip install -r requirements.txt
pip install -e .                         # opsional: pasang CLI `vulnex` & `celah`
python3 vulnex.py https://target.tld
python3 vulnex.py https://target.tld --only-vuln -q
python3 vulnex.py https://target.tld --exploit-menu
python3 vulnex.py -l targets.txt -q      # batch multi-target
python3 vulnex.py -r request.txt         # import Burp raw request / .har
python3 celah.py https://target.tld      # alias lama (VULNEX)
```

## Instal (sekali saja)
```bash
D="$HOME/Projects/tools pentest"
mkdir -p ~/.local/bin
printf '#!/usr/bin/env bash\nexec python3 "%s/vulnex.py" "\$@"\n' "$D" > ~/.local/bin/vulnex
printf '#!/usr/bin/env bash\nexec python3 "%s/vulnex.py" "\$@"\n' "$D" > ~/.local/bin/celah
chmod +x ~/.local/bin/vulnex ~/.local/bin/celah
```
Pastikan `~/.local/bin` ada di `$PATH`. Setelah itu:
```bash
vulnex https://target.tld            # dari direktori manapun
vulnex --version
vulnex <url> -q --safe               # ringkas + read-only
```
Output selalu jatuh ke `$(pwd)/.workdir/` (reports + loot) — sama seperti nuclei.

## Mode
| Flag | Fungsi |
|---|---|
| `--safe` | read-only (lewati PUT/POST mutator/S3 write/brute) |
| `--only-vuln` | hanya tahap injeksi/misconfig/API |
| `--no-ports` / `--no-dirs` / `--no-sensitive` | lewati tahap |
| `--brute` / `--brute-size` | brute-force login (XFF rotation) |
| `--token` / `--token-admin` / `--cookie` / `-H K:V` | authenticated scan, 2-token BOLA diff |
| `--proxy URL` / `--rate S` / `--jitter S` | kontrol trafik |
| `--exploit PILIHAN` / `--exploit-menu` | mesin exploit setelah scan |
| `-V` / `--version` | versi |
| `--oob` / `--oob-server URL` / `--oob-wait N` | OOB callback (interactsh) untuk blind SSRF/XXE/XSS |
| `--no-wayharvest` | matikan harvest arsip (default: Wayback+CommonCrawl aktif di tahap `crawl`) |
| `--wh-file FILE` | pakai JSON hasil harvest tersimpan (tanpa jaringan ke arsip) |
| `--wh-limit N` | batas URL dari arsip (default 3000) |
| `--guides` | panduan eksploitasi detail (bukan tabel ringkas) |
| `--modules A,B` / `--list-modules` | jalankan hanya modul terpilih |
| `--no-race` / `--no-cache` / `--no-cve` | matikan modul tertentu |
| `--no-upload-cleanup` | jangan coba hapus file upload setelah uji (default: dicoba) |
| `--loot-full` / `--loot-limit` / `--loot-n` / `--yes` | opsi exploit |
| `-l` / `--list FILE` | scan batch banyak target dari file atau `-` (stdin) |
| `-r` / `--request FILE` | import raw HTTP request (Burp) atau `.har` |
| `-w` / `--wordlist FILE` | custom wordlist untuk directory brute & brute login |
| `--scope REGEX` / `--exclude REGEX` | filter URL/domain masuk/keluar scope |
| `--resume` | lanjutkan scan dari checkpoint `.workdir/checkpoints/` |
| `--templates PATH` | tambah folder/file template JSON/YAML (built-in `templates/` otomatis aktif) |
| `--browser` | aktifkan headless DOM/SPA analyzer (Playwright jika terpasang, fallback static) |
| `--webhook URL` / `--no-db` | kirim ringkasan & temuan baru ke webhook; riwayat/diff tersimpan di `.workdir/vulnex.db` |
| `--tui` | buka interactive Textual TUI workbench |
| `--no-ml` / `--ml-filter-fp` | matikan ML engine atau pisahkan temuan *likely-FP* dari laporan utama |
| `--ml-model FILE` / `--ml-train` | pakai file model ML custom atau latih ulang model dari `.workdir/reports/` |

## Modul
- `crawler.py` — crawler + param miner + OpenAPI parser → umpan ke injeksi
- `wayharvest.py` — Wayback CDX + CommonCrawl → JSON feed crawl (juga CLI mandiri:
  `python3 wayharvest.py example.com -o .workdir/wayharvest/example.com.json`)
- `adaptive.py` — deteksi stack/auth/WAF → check spesifik
- `authz.py` — method matrix, alt-auth, BOLA 2-token diff
- `exploit.py` — 15 fungsi exploit → `.workdir/loot/<host>/`
- `checks.py` — SQLi/XSS/SSTI/LFI/CMDi/SSRF/XXE/NoSQLi/JWT aktif/dll
- `recon.py` — headers, port/banner, sensitive, dir brute, subdomain, soft-404 filter
- `oob.py` — interactsh client (RSA-OAEP + AES-GCM): blind SSRF / XXE / XSS
- `crypto.py` — TLS/cipher/sertifikat/hash klien
- `race.py` — race condition (burst paralel + analisis counter/id)
- `cache.py` — cache deception / poisoning
- `cve.py` — versi → CVE (NVD CPE, alias f5:nginx, fallback CIRCL)
- `sarif.py` — ekspor SARIF 2.1.0 untuk CI
- `js_analyzer.py` — ekstrak endpoint tersembunyi, secret/token, S3, dan `.js.map` dari JS bundle
- `req_import.py` — parser raw HTTP request / HAR & generator `curl_poc` di laporan
- `checkpoint.py` — simpan & pulihkan progres scan (`--resume`)
- `templates.py` + `templates/` — rule deteksi deklaratif YAML/JSON (Spring Actuator, metrics, phpinfo, Swagger, server-status, kubeconfig)
- `store.py` — riwayat scan & continuous diff di SQLite (`.workdir/vulnex.db`) + webhook alert
- `browser_dom.py` — headless SPA crawler & DOM XSS sink/source analyzer (`--browser`)
- `async_engine.py` — probe path paralel (`httpx` async jika tersedia, fallback thread pool)
- `ml_engine.py` — ML engine pure-Python (zero external deps): `FindingClassifier` (Naive Bayes + online learning), `TargetPrioritizer` (Logistic Regression), `ModulePrioritizer`, `ResponseAnomalyDetector` (Welford Z-score), `SecretClassifier` (Shannon entropy), dan `PIIClassifier` (deteksi PII kontekstual)
- `checks.py` / `api.py` — global WAF block guard (`is_waf_block`), context-aware XSS, multi-round time-based SQLi, dan baseline check pada XFF rate-limit
- laporan: `.workdir/reports/*.{html,md,json,sarif}` (HTML = deliverable pentest, lengkap dengan `curl_poc`)

## Wayharvest (Wayback + CommonCrawl → crawl)

```bash
vulnex https://target.tld                    # otomatis di tahap crawl
vulnex https://target.tld --no-wayharvest    # matikan harvest
vulnex https://target.tld --wh-file .workdir/wayharvest/target.tld_xxx.json
python3 wayharvest.py target.tld -o hasil.json           # mandiri, tanpa scan
```
Hasil: semua URL arsip (filter 2xx), URL berparameter, endpoint, file JS, path
menarik (`.env`, `.git`, admin, api, swagger, backup), param rahasia di URL, dan
subdomain. Temuan otomatis: *Path sensitif ter-arsip* (MED), *Secret ter-ekspos
di URL ter-arsip* (HIGH), *Subdomain dari arsip* (LOW). Source dicatat di JSON
(`notes: ["wayback:prefix:N", "cc:unreachable"]`) — kalau CommonCrawl tak
terjangkau, Wayback tetap dipakai.

## Test
```bash
python3 -m unittest discover -s tests   # regresi (presisi, sensitivitas, exploit, wayharvest)
```

## Output
- `.workdir/reports/<host>_<ts>.{html,md,json,sarif}` — laporan
- `.workdir/loot/<host>/` — hasil exploit (dump data)
- `.workdir/wayharvest/<host>_<ts>.json` — hasil harvest arsip (feed crawl ulang)

## OOB (blind vulnerability)

```bash
vulnex https://target.tld --oob --oob-wait 25
vulnex https://target.tld --oob --oob-server https://oast.pro
# self-host (paling andal): interactsh-server -> --oob-server http://ip:8080
```
Menyuntik domain unik ke parameter mirip-SSRF, entity XXE, dan form tulis publik
(blind XSS). Callback yang masuk otomatis jadi temuan **confirmed**.

Catatan: server publik (`oast.fun`) kadang tidak mengembalikan interaksi dari
lingkungan tertentu; bila `--oob` melaporkan "tidak ada callback", pakai server
sendiri. Modul diuji dengan 13 test lokal (protokol, RSA-OAEP, AES-GCM).

## Uji upload: file canary & pembersihan
Tool mengunggah 7 file `vulnex_probe.*` (html, html.png, png.php, svg, phtml, php5, `html;.png`)
berisi hanya `alert(document.domain)` + penanda `vulnex`. Setelah itu tool **mencoba menghapusnya**:
`DELETE <url file>` lalu `DELETE /api/uploads|media|files|attachments|images/{id}`, dan
memverifikasi dengan GET (404/403/410 = bersih). Bila gagal, URL sisa ditulis ke
`.workdir/loot/leftover_<host>.txt` untuk dihapus manual. Probe `.htaccess` sengaja tidak
dipakai (bisa merusak konfigurasi Apache). Matikan percobaan hapus: `--no-upload-cleanup`.

## Batasan (jujur)
- Temuan `suspected` butuh verifikasi manual; `confirmed` punya bukti di field `proof`.
- Blind vuln butuh egress target; server OOB publik kadang tak mengembalikan callback → self-host.
- Smuggling = timing-differential (bisa FP di jaringan lambat) → default OFF.
- CVE mapping butuh versi yang bocor.
- Pembersihan upload bergantung pada adanya endpoint DELETE di aplikasi; tidak dijamin.
# security-assessment-kit
