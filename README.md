# VULNEX v3.0

Web vulnerability scanner + exploit engine (TUI).

```bash
pip install -r requirements.txt
python3 vulnex.py https://target.tld
python3 vulnex.py https://target.tld --only-vuln -q
python3 vulnex.py https://target.tld --exploit-menu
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
| `--guides` | panduan eksploitasi detail (bukan tabel ringkas) |
| `--modules A,B` / `--list-modules` | jalankan hanya modul terpilih |
| `--no-race` / `--no-cache` / `--no-cve` | matikan modul tertentu |
| `--no-upload-cleanup` | jangan coba hapus file upload setelah uji (default: dicoba) |
| `--loot-full` / `--loot-limit` / `--loot-n` / `--yes` | opsi exploit |

## Modul
- `crawler.py` — crawler + param miner + OpenAPI parser → umpan ke injeksi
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
- `crawler.py` — crawler, param miner, OpenAPI parser, sitemap harvest
- laporan: `.workdir/reports/*.{html,md,json}` (HTML = deliverable pentest)

## Test
```bash
python3 -m unittest discover -s tests   # 24 regresi (presisi, sensitivitas, exploit)
```

## Output
- `.workdir/reports/<host>_<ts>.{html,md,json,sarif}` — laporan
- `.workdir/loot/<host>/` — hasil exploit (dump data)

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
