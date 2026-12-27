#!/usr/bin/env python3
import argparse
import asyncio
import json
import os
import re
import ssl
import sys
import time
from datetime import datetime
from urllib.parse import urlparse

from rich import box
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from core import (
    FINDINGS, LOG_LINES, MODULE_TESTS, SEV_BADGE, SEV_COLOR, SEV_ORDER, SEV_SHORT,
    TESTS, VERSION, badge, console,
    add_finding, get_params, log, make_session, merge_findings, normalize_url,
    reset_run_state, set_custom_wordlist, set_excludes, set_module, set_profile,
    set_rate, set_scope, set_tokens, tick,
)
from tui import (
    banner,
    build_dashboard,
    build_report_table,
    counts_inline,
    exploit_panels,
    exploit_table,
    footer,
    render_compare_table,
    render_modules_table,
    severity_bar,
    severity_counts,
    splash,
)
import recon
import checks
import checks_extra
import api
import authz
import brute as brute_mod
import framework
import adaptive
import crawler as crawler_mod
import wayharvest as wh_mod
import exploit as exploit_mod
import oob as oob_mod
import crypto as crypto_mod
import race as race_mod
import cve as cve_mod
import cache as cache_mod
import sarif as sarif_mod
import smuggling as smuggle_mod
import js_analyzer as js_mod
import req_import as req_imp
import checkpoint as ckpt_mod
import templates as tpl_mod
import store as store_mod
import browser_dom as dom_mod
import ml_engine as ml_mod
from pathlib import Path


def _wayfindings(wh, session=None, timeout=8):
    """Findings dari hasil harvest arsip + verifikasi pasif apakah path masih hidup (200)."""
    if not isinstance(wh, dict):
        return
    inter = wh.get("interesting") or []
    if inter:
        live_200 = []
        if session is not None:
            from core import is_soft404, req as _req
            for u in inter[:12]:
                r = _req(session, u, method="HEAD", allow_redirects=False, timeout=timeout)
                if r is not None and r.status_code == 405:
                    r = _req(session, u, method="GET", allow_redirects=False, timeout=timeout)
                if r is not None and r.status_code == 200 and not is_soft404(r):
                    live_200.append(u)
        sample = ", ".join((live_200 or inter)[:6])
        conf = "confirmed" if live_200 else "suspected"
        det = (
            f"{len(live_200)}/{min(len(inter), 12)} path arsip masih aktif (200 OK): {sample}"
            if live_200 else
            f"{len(inter)} path menarik pernah diarsipkan: {sample}"
        )
        add_finding("MEDIUM", "Path sensitif ter-arsip (Wayback/CC)",
                    det,
                    "", confidence=conf,
                    proof={"count": len(inter), "live_200": live_200, "sample": inter[:20]},
                    fix="Tinjau path arsip sensitif; pastikan endpoint admin/backup/config sudah dihapus atau dibatasi auth.")
    sec = wh.get("secrets") or []
    if sec:
        add_finding("HIGH", "Secret ter-ekspos di URL ter-arsip",
                    f"{len(sec)} URL arsip membawa parameter rahasia "
                    f"({', '.join(sorted({x['param'] for x in sec})[:8])})",
                    "", confidence="suspected",
                    proof={"count": len(sec), "sample": sec[:10]})
    subs = wh.get("subdomains") or []
    if subs:
        add_finding("LOW", "Subdomain dari arsip",
                    f"{len(subs)} subdomain terlihat di arsip: " + ", ".join(subs[:8]),
                    "", confidence="confirmed", proof={"subdomains": subs[:50]})


def _tkpath():
    cwd_tk = Path(".workdir") / "token.txt"
    if cwd_tk.exists():
        return cwd_tk
    return Path(__file__).resolve().parent / ".workdir" / "token.txt"


SHOW_GUIDES = {"on": False}

ALL_MODULES = ["subdomain", "ports", "dirs", "sensitive", "crawl", "js", "templates", "inj", "misconfig",
               "api", "abuse", "authz", "framework", "adaptive", "enum", "s3", "wp",
               "crypto", "race", "cache", "cve", "smuggle", "oob", "brute", "extra", "ml"]


def want(opts, name):
    mods = getattr(opts, "modules", None)
    if not mods:
        return True
    return name in mods


def stage(msg):
    if getattr(stage, "silent", False):
        log(f"==> {msg}", "bold white")
    elif getattr(stage, "quiet", False):
        console.print(f"[dim]==> {msg}[/dim]")
    else:
        log(f"==> {msg}", "bold white")


class _NullLive:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def update(self, *a, **k):
        pass



def _load_plugins(plugins_dir):
    import os, importlib.util
    if not os.path.isdir(plugins_dir):
        return
    for fname in sorted(os.listdir(plugins_dir)):
        if not fname.endswith(".py") or fname.startswith("_"):
            continue
        fpath = os.path.join(plugins_dir, fname)
        try:
            spec = importlib.util.spec_from_file_location(fname[:-3], fpath)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            if hasattr(mod, "register"):
                mod.register()
                log(f"[+] Plugin dimuat: {fname}", "green")
        except Exception as e:
            log(f"[!] Plugin gagal {fname}: {e}", "yellow")


def run_scan(url, opts, on_progress=None):
    url = normalize_url(url)
    host = urlparse(url).hostname
    if not host:
        console.print("[red]URL tidak valid[/red]")
        sys.exit(1)
    root = url.split("?")[0].rstrip("/")
    hdrs = {}
    for h in (getattr(opts, "header", []) or []) + (getattr(opts, "header_short", []) or []):
        if ":" in h:
            k, v = h.split(":", 1)
            hdrs[k.strip()] = v.strip()
    if getattr(opts, "cookie", None):
        hdrs["Cookie"] = opts.cookie
    tok = getattr(opts, "token", None)
    if not tok:
        try:
            tf = _tkpath()
            if tf.exists():
                t2 = tf.read_text().strip()
                if t2:
                    tok = t2
                    log("[+] memakai token dari .workdir/token.txt", "cyan")
        except Exception:
            pass
    if tok:
        hdrs["Authorization"] = "Bearer " + tok
    imported_reqs = []
    if getattr(opts, "request", None):
        try:
            imported_reqs = req_imp.load_requests(opts.request)
            if imported_reqs and not hdrs:
                for k, v in (imported_reqs[0].get("headers") or {}).items():
                    if k.lower() not in ("user-agent", "accept-encoding", "connection"):
                        hdrs.setdefault(k, v)
            log(f"[+] import {len(imported_reqs)} request dari {opts.request}", "cyan")
        except Exception as exc:
            log(f"[!] gagal import request {opts.request}: {exc}", "yellow")
    if hdrs:
        log(f"[+] {len(hdrs)} header tambahan aktif", "cyan")
    if getattr(opts, "rate", 0):
        set_rate(opts.rate, getattr(opts, "jitter", 0))
        log(f"[+] throttle {opts.rate}s (+jitter {getattr(opts,'jitter',0)}s)", "cyan")
    session = make_session(timeout=opts.timeout, proxy=getattr(opts, "proxy", None),
                           pool=max(40, opts.threads), delay=getattr(opts, "rate", 0.0),
                           jitter=getattr(opts, "jitter", 0.0), headers=hdrs)
    if getattr(opts, "login_user", None) and getattr(opts, "login_pass", None):
        import auth_login
        auth_login.auto_login(root, session, opts.login_user, opts.login_pass, timeout=opts.timeout)
    # Load plugins
    plugins_dir = getattr(opts, "plugins_dir", "plugins")
    if plugins_dir:
        _load_plugins(plugins_dir)
    set_tokens(tok, getattr(opts, "token_admin", None))
    set_excludes(getattr(opts, "exclude", None))
    set_scope(getattr(opts, "scope", None))
    if getattr(opts, "wordlist", None):
        wn = set_custom_wordlist(opts.wordlist)
        if wn:
            log(f"[+] custom wordlist dimuat: {wn} entri dari {opts.wordlist}", "cyan")
    set_profile(getattr(opts, "profile", "generic"))
    completed_stages = set()
    if getattr(opts, "resume", False):
        ck = ckpt_mod.load_checkpoint(url)
        if ck:
            completed_stages = set(ck.get("completed") or [])
            ckpt_mod.restore_findings(ck.get("findings") or [])
            log(f"[+] resume checkpoint: {len(completed_stages)} tahap, {len(FINDINGS)} temuan dipulihkan", "cyan")
    if getattr(opts, "profile", "generic") != "generic":
        log(f"[+] profil wordlist: {opts.profile}", "cyan")
    oob = None
    if getattr(opts, "oob", False):
        if getattr(opts, "oob_server", "") in ("local", "self", "127.0.0.1"):
            oob = oob_mod.LocalOOB(port=8999)
            oob.start()
        else:
            oob = oob_mod.OOB(base=opts.oob_server, timeout=opts.timeout, session=session)
            if not oob.register():
                oob = None
    stage.quiet = getattr(opts, "quiet", False)
    stage.silent = on_progress is not None
    scan_start = time.time()
    step = 0
    total_steps = 14
    if opts.ports:
        total_steps += 1
    if opts.dirs:
        total_steps += 1
    if opts.sensitive:
        total_steps += 1
    if opts.vuln:
        total_steps += 22
    if getattr(opts, "brute", False) and not getattr(opts, "safe", False):
        total_steps += 1
    if getattr(opts, "oob", False):
        total_steps += 1

    with (live := (_NullLive() if getattr(opts, "quiet", False) else Live(build_dashboard(url, "INIT", 0, 0.0), console=console, refresh_per_second=8))):

        def prog(name):
            nonlocal step
            step += 1
            pct = int(step / total_steps * 100)
            live.update(build_dashboard(url, name, pct, time.time() - scan_start))
            if on_progress is not None:
                on_progress(name, pct)

        def _mark_done(name):
            completed_stages.add(name)
            try:
                ckpt_mod.save_checkpoint(url, completed_stages, FINDINGS)
            except Exception:
                pass

        stage("RECON: headers, fingerprint, html, host-header")
        resp = recon.check_security_headers(url, session)
        fp = recon.tech_fingerprint(url, session, resp) or {}
        techs = fp.get("tech", [])
        prof = adaptive.build_profile(url, session, resp, timeout=opts.timeout)
        ml_plan = None
        anom_det = None
        if getattr(opts, "ml", True):
            ml_plan = ml_mod.ModulePrioritizer().plan(prof, techs)
            anom_det = ml_mod.ResponseAnomalyDetector()
            if resp is not None:
                anom_det.fit_sample(resp.status_code, resp.text or "")
            log(
                f"[ML] Prioritas modul: boost={','.join(ml_plan['boosted'][:5]) or '-'} | "
                f"skip/low={','.join(ml_plan['deprioritized'][:4]) or '-'}"
                + (" | WAF-caution" if ml_plan["waf_caution"] else ""),
                "cyan",
            )
        set_module("recon")
        recon.analyze_html(url, session, resp)
        recon.check_host_header(url, session)
        recon.check_mixed_content(url, session, resp)
        recon.robots_sitemap(root, session)
        checks.check_tls(url, session)
        if urlparse(url).scheme == "https" and want(opts, "crypto"):
            stage("CRYPTO: TLS / cipher / sertifikat / hash klien")
            crypto_mod.analyze_tls(host, timeout=opts.timeout)
            crypto_mod.check_weak_hash_usage(crypto_mod.collect_js_texts(url, session, timeout=opts.timeout))
            prog("CRYPTO")
        set_module("recon")
        recon.check_tor_like_404(url, session)
        if prof.get("html"):
            recon.check_upload_forms(url, session)
        prog("HEADERS")

        domain = urlparse(url).hostname
        if "." in domain and want(opts, "subdomain") and "SUBDOMAINS" not in completed_stages:
            stage("SUBDOMAIN ENUM")
            set_module("subdomain")
            recon.subdomain_enum(domain)
            _mark_done("SUBDOMAINS")
            prog("SUBDOMAINS")

        if opts.ports and want(opts, "ports") and "PORTS" not in completed_stages:
            stage("PORT SCAN + BANNER/PROTOCOL PROBE")
            set_module("ports")
            recon.port_scan(domain, threads=250)
            _mark_done("PORTS")
            prog("PORTS")

        if opts.sensitive and want(opts, "sensitive") and "SENSITIVE" not in completed_stages:
            stage("SENSITIVE FILES + BACKUP GENERATION")
            set_module("sensitive")
            recon.scan_sensitive(root, session, threads=opts.threads)
            _mark_done("SENSITIVE")
            prog("SENSITIVE")

        if opts.dirs and want(opts, "dirs") and "DIRECTORIES" not in completed_stages:
            stage("DIRECTORY BRUTEFORCE")
            set_module("dirs")
            recon.dir_bruteforce(root, session, threads=opts.threads, limit=opts.dir_limit)
            _mark_done("DIRECTORIES")
            prog("DIRECTORIES")

        if opts.vuln:
            api_endpoints, all_eps, targets, crawl_data, openapi_doc = [], [], [], {}, None
            if want(opts, "crawl"):
                stage("CRAWL + PARAM MINER + OPENAPI")
                wh_data = None
                if getattr(opts, "wh_file", None):
                    try:
                        wh_data = wh_mod.load(opts.wh_file)
                        log(f"Wayharvest: muat {opts.wh_file} -> "
                            f"{len(wh_data.get('urls') or [])} URL", "cyan")
                        _wayfindings(wh_data, session=session, timeout=opts.timeout)
                    except Exception as exc:
                        log(f"Wayharvest: gagal muat {opts.wh_file}: {exc}", "red")
                elif getattr(opts, "wayharvest", False):
                    stage("WAYHARVEST: WAYBACK + COMMONCRAWL")
                    wh_data = wh_mod.harvest(domain, limit=opts.wh_limit,
                                             timeout=max(opts.timeout * 3, 45),
                                             quiet=True)
                    host = urlparse(url).netloc.replace(":", "_")
                    out = Path(".workdir/wayharvest") / f"{host}_{time.strftime('%Y%m%d_%H%M%S')}.json"
                    wh_mod.save(wh_data, out)
                    log(f"Wayharvest: {len(wh_data.get('urls') or [])} URL, "
                        f"{len(wh_data.get('params') or [])} param, "
                        f"{len(wh_data.get('interesting') or [])} path menarik -> {out}", "cyan")
                    _wayfindings(wh_data, session=session, timeout=opts.timeout)
                    prog("WAYHARVEST")
                openapi_doc = crawler_mod.parse_openapi(root, session, timeout=opts.timeout)
                targets, crawl_data = crawler_mod.injection_targets(
                    root, session, url, openapi=openapi_doc, timeout=opts.timeout,
                    extra=wh_data)
                if imported_reqs:
                    for ir in imported_reqs:
                        for pname, pval, pkind in ir.get("params") or []:
                            targets.insert(0, {"url": ir["url"], "param": pname, "kind": pkind})
                prog("CRAWL")

            if oob:
                stage("OOB: suntik blind SSRF")
                oob_mod.blind_ssrf(root, targets, session, oob, timeout=opts.timeout)
                prog("OOB-SSRF")

            if want(opts, "api"):
                stage("API DISCOVERY + HARVEST DARI JS")
                set_module("api-discovery")
                api_endpoints = api.discover_api(root, session, threads=max(opts.threads, 30), anom_det=anom_det)
                harvested = recon.harvest_endpoints(url, session)
                all_eps = list(dict.fromkeys(api_endpoints + harvested))
                prog("API DISCOVERY")

            if want(opts, "js"):
                stage("JS BUNDLE & SOURCE MAP ANALYZER")
                js_res = js_mod.scan_js_bundles(
                    root, session,
                    page_html=resp.text if resp is not None else "",
                    crawl_pages=crawl_data.get("pages") if isinstance(crawl_data, dict) else None,
                    extra_wh=wh_data if want(opts, "crawl") else None,
                    timeout=opts.timeout,
                )
                if js_res.get("endpoints"):
                    all_eps = list(dict.fromkeys(all_eps + js_res["endpoints"]))
                _mark_done("JS")
                prog("JS")

            if getattr(opts, "browser", False) and want(opts, "crawl"):
                stage("BROWSER DOM / SPA ANALYZER")
                dom_res = dom_mod.crawl_spa(
                    url, session=session,
                    page_html=resp.text if resp is not None else "",
                    timeout=max(opts.timeout, 15),
                )
                if dom_res.get("endpoints"):
                    all_eps = list(dict.fromkeys(all_eps + dom_res["endpoints"]))
                prog("BROWSER-DOM")

            if getattr(opts, "ml", True):
                _prioritizer = ml_mod.TargetPrioritizer()
                if targets:
                    targets = _prioritizer.rank_targets(targets)
                if all_eps:
                    all_eps = _prioritizer.rank_endpoints(all_eps)
                if targets or all_eps:
                    log(f"[ML] Prioritasi target: {len(targets)} param, {len(all_eps)} endpoint diurutkan berdasar risiko", "cyan")

            if want(opts, "inj"):
                stage("VULN: SQLi / XSS / LFI")
                set_module("inj")
                checks.check_sqli(url, session)
                checks.check_xss(url, session)
                checks.check_lfi(url, session)
                prog("INJECTION")

            if want(opts, "inj"):
                stage("VULN: propagasi param ke injeksi")
                _hit = {"sqli": False, "xss": False, "ssti": False, "lfi": False, "cmdi": False, "ssrf": False}
                _prop_limit = 6 if (ml_plan and ml_plan.get("waf_caution")) else 10
                for t in targets[:_prop_limit]:
                    _base = t["url"].split("?")[0]
                    bu = checks.inject_query(_base, get_params(t["url"]), t["param"], "1")
                    if not _hit["sqli"]:
                        _hit["sqli"] = checks.check_sqli(bu, session)
                    if not _hit["xss"]:
                        _hit["xss"] = checks.check_xss(bu, session)
                    if not _hit["ssti"]:
                        _hit["ssti"] = checks.check_ssti(bu, session)
                    if not _hit["lfi"]:
                        _hit["lfi"] = checks.check_lfi(bu, session)
                    if not _hit["cmdi"]:
                        _hit["cmdi"] = checks.check_cmdi(bu, session)
                    if not _hit["ssrf"]:
                        _hit["ssrf"] = checks.check_ssrf(bu, session)
                    if all(_hit.values()):
                        break
                checks.check_post_injection(targets, session, timeout=opts.timeout, safe=getattr(opts, "safe", False))
                prog("PROPAGATION")

            if want(opts, "inj"):
                stage("VULN: SSTI / CMDi / SSRF / XXE")
                checks.check_ssti(url, session)
                checks.check_cmdi(url, session)
                checks.check_ssrf(url, session)
                checks.check_xxe(root, session, safe=getattr(opts, "safe", False))
                if oob:
                    oob_mod.blind_xxe(root, session, oob, timeout=opts.timeout)
                prog("SSTI/CMDi/SSRF/XXE")

            if want(opts, "misconfig"):
                stage("VULN: redirect / CORS / CRLF / host")
                checks.check_open_redirect(url, session)
                checks.check_cors(url, session)
                checks.check_crlf(root, session)
                prog("MISCONFIG")

            if want(opts, "inj"):
                stage("VULN: upload bypass (aktif)")
                if not getattr(opts, "safe", False) and crawl_data.get("forms"):
                    checks.check_upload_bypass(root, session, crawl_data["forms"],
                                              timeout=opts.timeout,
                                              cleanup=getattr(opts, "upload_cleanup", True))
                prog("UPLOAD")

            if want(opts, "inj"):
                stage("VULN: NoSQL / JSON injection")
                checks.check_nosqli(root, targets, session, timeout=opts.timeout,
                                safe=getattr(opts, "safe", False))
                prog("NOSQL")

            if want(opts, "misconfig"):
                stage("VULN: methods / WebDAV PUT / clickjacking / JWT")
                checks.check_http_methods(url, session, safe=getattr(opts, "safe", False))
                if not getattr(opts, "safe", False):
                    checks.check_webdav_write(root, session)
                checks.check_clickjacking(url, session)
                checks.check_jwt(url, session)
                checks.check_jwt_active(root, session, endpoints=all_eps, timeout=opts.timeout)
                prog("METHODS/JWT")

            if want(opts, "misconfig"):
                stage("VULN: GraphQL / CSRF / IDOR / rate-limit")
                checks.check_graphql(root, session)
                if prof.get("html"):
                    checks.check_csrf_pages(root, session)
                checks.check_idor(url, session)
                checks.check_waf_and_ratelimit(root, session)
                prog("GRAPHQL/CSRF/IDOR")

            if want(opts, "abuse"):
                stage("ABUSE: XFF bypass / timing enum / mutator publik")
                set_module("abuse")
                api.check_xff_ratelimit(root, session)
                api.check_login_timing(root, session)
                api.check_public_mutators(root, session, api_endpoints, safe=getattr(opts, "safe", False))
                if oob and not getattr(opts, "safe", False):
                    muts = [e for e in api_endpoints if api.MUTATOR_WORDS.search(e)]
                    oob_mod.blind_xss(root, session, muts, oob, timeout=opts.timeout)
                prog("ABUSE")

            if want(opts, "authz"):
                stage("AUTHZ MATRIX + ALT-AUTH BYPASS")
                authz.run_authz(root, session, all_eps, timeout=opts.timeout,
                                token_a=tok if tok else None, token_b=getattr(opts, "token_admin", None))
                prog("AUTHZ")

            if want(opts, "framework"):
                stage("FRAMEWORK: Next.js / header override / IP trust")
                framework.nextjs_checks(root, session, techs, all_eps, timeout=opts.timeout)
                framework.header_override(root, session, all_eps, timeout=opts.timeout)
                framework.ip_trust(root, session, timeout=opts.timeout)
                prog("FRAMEWORK")

            if want(opts, "adaptive"):
                stage("ADAPTIVE: stack-specific + key probe")
                adaptive.run_adaptive(root, session, prof, resp, timeout=opts.timeout)
                api.probe_key_params(root, session, resp.text if resp is not None else "", timeout=opts.timeout)
                prog("ADAPTIVE")

            if want(opts, "enum"):
                stage("ENUMERASI KUNCI + PII")
                api.check_enumeration(root, all_eps, session, limit=getattr(opts, "enum_limit", 500), timeout=opts.timeout)
                prog("ENUM")

            if want(opts, "race") and getattr(opts, "race", True) and not getattr(opts, "safe", False):
                stage("ADVANCED: race condition")
                race_mod.detect(root, session, all_eps, timeout=opts.timeout)
                prog("RACE")

            if want(opts, "cache") and getattr(opts, "cache", True):
                stage("ADVANCED: web cache deception / poisoning")
                cache_mod.detect_layer(root, session, timeout=opts.timeout)
                cache_mod.deception(root, session, all_eps, timeout=opts.timeout)
                cache_mod.poisoning(root, session, timeout=opts.timeout)
                prog("CACHE")

            if want(opts, "cve") and getattr(opts, "cve", True):
                stage("ADVANCED: CVE lookup dari versi")
                vers = cve_mod.collect_versions(
                    {k: v for k, v in (resp.headers.items() if resp is not None else [])},
                    resp.text if resp is not None else "",
                    crypto_mod.collect_js_texts(url, session, limit=3, timeout=opts.timeout))
                cve_mod.check(vers, session, timeout=opts.timeout)
                prog("CVE")

            if getattr(opts, "smuggle", False) and want(opts, "smuggle") and not getattr(opts, "safe", False):
                stage("ADVANCED: HTTP request smuggling")
                _pu = urlparse(url)
                smuggle_mod.check(domain,
                                  port=_pu.port or (443 if _pu.scheme == "https" else 80),
                                  tls=_pu.scheme == "https", timeout=opts.timeout)
                prog("SMUGGLE")

            if want(opts, "s3"):
                stage("S3 BUCKET ANON + ERROR FINGERPRINT")
                set_module("s3")
                api.check_s3(url, session, safe=getattr(opts, "safe", False))
                _js_s3 = (locals().get("js_res") or {}).get("s3") or []
                _seen_s3 = {url.rstrip("/")}
                for _s3u in _js_s3[:5]:
                    _cand = _s3u if str(_s3u).startswith(("http://", "https://")) else f"https://{_s3u}"
                    _base = _cand.rstrip("/")
                    if _base not in _seen_s3:
                        _seen_s3.add(_base)
                        api.check_s3(_cand, session, safe=getattr(opts, "safe", False))
                api.check_error_fingerprint(root, session)
                prog("S3/ERROR")

            if want(opts, "extra"):
                stage("EXTRA: Mass Assignment / Prototype Pollution / OAuth2 / WS")
                checks_extra.check_mass_assignment(root, all_eps, session, timeout=opts.timeout,
                                                   safe=getattr(opts, "safe", False))
                checks_extra.check_prototype_pollution(root, targets, session, timeout=opts.timeout,
                                                       safe=getattr(opts, "safe", False))
                checks_extra.check_oauth_oidc(root, session, timeout=opts.timeout)
                checks_extra.check_websocket(root, session, pages=crawl_data.get("pages") if isinstance(crawl_data, dict) else None,
                                             timeout=min(opts.timeout, 5))
                prog("EXTRA")

            if want(opts, "wp"):
                stage("VULN: basic-auth brute + WordPress")
                set_module("auth-wordpress")
                checks.check_basic_auth(root, session, ["/", "/admin", "/login", "/wp-admin/", "/manager/html", "/phpmyadmin/"], tries=14)
                body = resp.text if resp is not None else ""
                _wp_deprio = bool(ml_plan and "wp" in ml_plan.get("deprioritized", []) and not getattr(opts, "modules", None))
                if _wp_deprio:
                    log("[ML] Skip check_wp (stack non-WordPress)", "dim")
                elif "wp-content" in body or "wp-includes" in body or "wordpress" in body.lower():
                    checks.check_wp(root, session)
                prog("AUTH/WORDPRESS")

            if want(opts, "templates"):
                builtin_tpl = Path(__file__).resolve().parent / "templates"
                tpl_src = getattr(opts, "templates", None)
                if builtin_tpl.exists() or tpl_src:
                    stage("TEMPLATES: rule deklaratif")
                    if builtin_tpl.exists():
                        tpl_mod.run_templates(root, session, builtin_tpl, timeout=opts.timeout)
                    if tpl_src:
                        tpl_mod.run_templates(root, session, tpl_src, timeout=opts.timeout)
                    prog("TEMPLATES")

            if getattr(opts, "brute", False) and not getattr(opts, "safe", False):
                stage("BRUTE-FORCE LOGIN")
                brute_mod.run_brute(root, session, timeout=opts.timeout, size=getattr(opts, "brute_size", 800))
                prog("BRUTE")

        if oob:
            stage(f"OOB: menunggu callback {getattr(opts, 'oob_wait', 20)}s")
            hits = oob.wait(getattr(opts, "oob_wait", 20))
            oob.report(hits)
            oob.close()
            prog("OOB-WAIT")

        if getattr(opts, "ml", True) and FINDINGS:
            _ml_path = getattr(opts, "ml_model", None) or ".workdir/ml_model.json"
            _ml_sum = ml_mod.triage_findings(FINDINGS, model_path=_ml_path)
            _learned = ml_mod.reinforce_from_findings(FINDINGS, model_path=_ml_path)
            log(
                f"[ML] Triage: {_ml_sum['true_positive']} TP, {_ml_sum['review']} review, "
                f"{_ml_sum['likely_fp']} likely-FP (avg risk {_ml_sum['avg_risk']}%"
                + (f", +{_learned} learned" if _learned else "") + ")",
                "cyan",
            )

        try:
            ckpt_mod.save_checkpoint(url, completed_stages, FINDINGS, done=True)
        except Exception:
            pass
        elapsed = time.time() - scan_start
        live.update(build_dashboard(url, "SELESAI", 100, elapsed))

    return url, elapsed


def print_summary(url, elapsed):
    from tui import print_summary as _tui_print_summary
    _tui_print_summary(url, elapsed, show_guides=SHOW_GUIDES["on"])


def save_report(url, extra=None):
    os.makedirs("./.workdir/reports", exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    host = urlparse(url).netloc.replace(":", "_")
    merged = sorted(merge_findings(),
                    key=lambda x: (SEV_ORDER.get(x["sev"], 9), 0 if x.get("confidence") == "confirmed" else 1, x["title"]))
    for f in merged:
        if not f.get("curl_poc"):
            poc = req_imp.finding_curl_poc(url, f)
            if poc:
                f["curl_poc"] = poc
    extra_data = dict(extra or {})
    if any(isinstance(f.get("ml"), dict) for f in merged):
        ml_tp = sum(1 for f in merged if (f.get("ml") or {}).get("ml_label") == "true_positive")
        ml_fp = sum(1 for f in merged if (f.get("ml") or {}).get("ml_label") == "likely_fp")
        ml_rev = len(merged) - ml_tp - ml_fp
        avg_r = round(sum((f.get("ml") or {}).get("ml_risk", 0) for f in merged) / len(merged), 1)
        extra_data["ml_summary"] = {
            "total": len(merged),
            "true_positive": ml_tp,
            "review": ml_rev,
            "likely_fp": ml_fp,
            "avg_risk": avg_r,
        }
        if extra_data.pop("ml_filter_fp", False):
            kept = [f for f in merged if (f.get("ml") or {}).get("ml_label") != "likely_fp"]
            filtered = [f for f in merged if (f.get("ml") or {}).get("ml_label") == "likely_fp"]
            extra_data["ml_filtered_count"] = len(filtered)
            extra_data["ml_filtered_titles"] = [f"{f['sev']}:{f['title']}@{f['path']}" for f in filtered]
            merged = kept
    payload = {
        "target": url,
        "scanned_at": datetime.now().isoformat(),
        "counts": severity_counts(merged=True),
        "tests_run": TESTS["n"],
        "module_tests": dict(MODULE_TESTS),
        "findings": merged,
        "extra": extra_data,
    }
    jpath = "./.workdir/reports/" + host + "_" + ts + ".json"
    with open(jpath, "w") as fh:
        json.dump(payload, fh, indent=2)
    mpath = "./.workdir/reports/" + host + "_" + ts + ".md"
    has_ml = any(isinstance(f.get("ml"), dict) for f in merged)
    with open(mpath, "w") as fh:
        conf = sum(1 for f in merged if f.get("confidence") == "confirmed")
        fh.write(f"# Security Scan Report\n\n- Target: `{url}`\n- Waktu: {payload['scanned_at']}\n"
                 f"- Total tes: {TESTS['n']}\n- Skor: {payload['counts']}\n"
                 f"- Temuan: {len(merged)} ({conf} confirmed, {len(merged) - conf} suspected)\n")
        if extra_data.get("ml_summary"):
            ms = extra_data["ml_summary"]
            fh.write(f"- ML Triage: {ms['true_positive']} TP, {ms['review']} review, {ms['likely_fp']} likely-FP (avg risk {ms['avg_risk']}%)\n")
        fh.write("\n## Tes per modul\n\n| Modul | Request |\n|---|---|\n")
        for m, n in sorted(MODULE_TESTS.items(), key=lambda x: -x[1]):
            fh.write(f"| {m} | {n} |\n")
        if has_ml:
            fh.write("\n## Temuan\n\n| # | SEV | Conf | ML | Temuan | Detail | Path |\n|---|-----|------|----|--------|--------|------|\n")
        else:
            fh.write("\n## Temuan\n\n| # | SEV | Conf | Temuan | Detail | Path |\n|---|-----|------|--------|--------|------|\n")
        for i, f in enumerate(merged, 1):
            det = f["detail"] + (f" (x{f['count']})" if f.get("count", 1) > 1 else "")
            if has_ml:
                ml_info = f.get("ml") or {}
                ml_col = f"{ml_info['ml_risk']}%" if "ml_risk" in ml_info else "-"
                fh.write(f"| {i} | {f['sev']} | {f.get('confidence','suspected')} | {ml_col} | {f['title']} | {det} | `{f['path']}` |\n")
            else:
                fh.write(f"| {i} | {f['sev']} | {f.get('confidence','suspected')} | {f['title']} | {det} | `{f['path']}` |\n")
        fh.write("\n## Panduan Eksploitasi\n\n")
        for i, f in enumerate(merged, 1):
            if f.get("exploit"):
                fh.write(f"### {i}. [{f['sev']}] {f['title']}\n\n")
                if f["path"]:
                    fh.write(f"- Path: `{f['path']}`\n")
                if f.get("proof"):
                    fh.write(f"- Bukti: `{json.dumps(f['proof'])[:300]}`\n")
                if f.get("curl_poc"):
                    fh.write(f"- PoC curl: `{f['curl_poc']}`\n")
                for s in f["exploit"]:
                    fh.write(f"  - {s}\n")
                if f.get("tool"):
                    fh.write(f"- Tool: {f['tool']}\n")
                if f.get("fix"):
                    fh.write(f"- Fix: {f['fix']}\n")
                fh.write("\n")
    hpath = "./.workdir/reports/" + host + "_" + ts + ".html"
    try:
        _write_html(hpath, url, merged, payload, conf)
    except Exception as e:
        log(f"HTML report gagal: {e}", "yellow")
        hpath = None
    spath = "./.workdir/reports/" + host + "_" + ts + ".sarif"
    try:
        with open(spath, "w") as fh:
            json.dump(sarif_mod.build(url, merged, payload, VERSION), fh, indent=2)
    except Exception as e:
        log(f"SARIF gagal: {e}", "yellow")
        spath = None
    return jpath, mpath, hpath, spath


def _write_html(path, url, rows, payload, conf_n):
    import html as _h
    sev_color = {"CRITICAL": "#dc2626", "HIGH": "#ea580c", "MEDIUM": "#ca8a04",
                 "LOW": "#2563eb", "INFO": "#0891b2"}
    c = payload["counts"]
    cards = "".join(
        f'<div class="card" style="border-color:{sev_color[k]}">'
        f'<div class="n" style="color:{sev_color[k]}">{c.get(k, 0)}</div>'
        f'<div class="l">{k.title()}</div></div>'
        for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))

    has_ml = any(isinstance(f.get("ml"), dict) for f in rows)
    trs = []
    for i, f in enumerate(rows, 1):
        col = sev_color.get(f["sev"], "#666")
        conf = "✓" if f.get("confidence") == "confirmed" else "?"
        ml_td = ""
        if has_ml:
            ml_info = f.get("ml") or {}
            ml_val = f"{ml_info['ml_risk']}%" if "ml_risk" in ml_info else "-"
            ml_td = f'<td class="mono">{_h.escape(ml_val)}</td>'
        trs.append(
            f'<tr><td class="dim">{i}</td>'
            f'<td><span class="sev" style="background:{col}">{f["sev"][:4]}</span></td>'
            f'<td class="c">{conf}</td>'
            f'{ml_td}'
            f'<td class="mono">{f.get("cvss", "-")}</td>'
            f'<td><b>{_h.escape(f["title"])}</b></td>'
            f'<td>{_h.escape(f["detail"][:220])}</td>'
            f'<td class="mono">{_h.escape(f["path"])}</td></tr>')

    details = []
    for i, f in enumerate(rows, 1):
        if not (f.get("exploit") or f.get("proof") or f.get("fix")):
            continue
        col = sev_color.get(f["sev"], "#666")
        blocks = ""
        if f.get("proof"):
            blocks += f'<div class="k">Bukti</div><pre>{_h.escape(json.dumps(f["proof"], indent=1))}</pre>'
        if f.get("curl_poc"):
            blocks += f'<div class="k">PoC curl</div><pre>{_h.escape(f["curl_poc"])}</pre>'
        if f.get("exploit"):
            steps = "".join(f"<li>{_h.escape(st)}</li>" for st in f["exploit"])
            blocks += f'<div class="k">Langkah eksploitasi</div><ol>{steps}</ol>'
        if f.get("tool"):
            blocks += f'<div class="k">Tool</div><div class="mono">{_h.escape(f["tool"])}</div>'
        if f.get("fix"):
            blocks += f'<div class="k">Perbaikan</div><div>{_h.escape(f["fix"])}</div>'
        details.append(
            f'<div class="f"><div class="ft"><span class="sev" style="background:{col}">'
            f'{f["sev"]}</span> #{i} {_h.escape(f["title"])}'
            f'<span class="dim mono"> {_h.escape(f["path"])}</span></div>{blocks}</div>')

    mods = "".join(f"<tr><td>{_h.escape(m)}</td><td class=mono>{n}</td></tr>"
                   for m, n in sorted(payload.get("module_tests", {}).items(), key=lambda x: -x[1]) if n)
    html_doc = f"""<!doctype html><html lang="id"><head><meta charset="utf-8">
<title>VULNEX — {_h.escape(url)}</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{{color-scheme:dark}}
*{{box-sizing:border-box}}
body{{margin:0;background:#0b1020;color:#e6edf3;font:14px/1.55 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}}
.wrap{{max-width:1180px;margin:0 auto;padding:28px 20px 60px}}
header{{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap;border-bottom:1px solid #1f2a44;padding-bottom:14px}}
.brand{{font-weight:800;font-size:22px;letter-spacing:.5px;background:linear-gradient(90deg,#22d3ee,#a78bfa);-webkit-background-clip:text;background-clip:text;color:transparent}}
.tag{{color:#7c8aa5;font-size:12px;text-transform:uppercase;letter-spacing:.14em}}
.target{{margin:18px 0 6px;font-size:15px;color:#9fb0c9}}
.target b{{color:#e6edf3}}
.cards{{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:20px 0}}
.card{{background:#111832;border:1px solid #1f2a44;border-left:4px solid;border-radius:10px;padding:12px 14px}}
.card .n{{font-size:26px;font-weight:800;line-height:1}}
.card .l{{color:#7c8aa5;font-size:11px;text-transform:uppercase;letter-spacing:.12em;margin-top:4px}}
.meta{{display:flex;gap:18px;flex-wrap:wrap;color:#7c8aa5;font-size:12.5px;margin-bottom:22px}}
h2{{font-size:15px;text-transform:uppercase;letter-spacing:.12em;color:#9fb0c9;margin:30px 0 10px;border-bottom:1px solid #1f2a44;padding-bottom:8px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th{{text-align:left;color:#7c8aa5;font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.1em;padding:8px 10px;border-bottom:1px solid #1f2a44}}
td{{padding:9px 10px;border-bottom:1px solid #141d33;vertical-align:top}}
tr:hover td{{background:#0f1730}}
.sev{{display:inline-block;padding:2px 6px;border-radius:4px;color:#fff;font-weight:800;font-size:10px;letter-spacing:.06em}}
.dim{{color:#6b7a93}}
.c{{text-align:center}}
.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:#8fb6d9;word-break:break-all}}
.f{{background:#111832;border:1px solid #1f2a44;border-radius:10px;padding:14px 16px;margin:10px 0}}
.ft{{font-weight:700;margin-bottom:8px}}
.k{{color:#7c8aa5;font-size:11px;text-transform:uppercase;letter-spacing:.1em;margin:12px 0 4px}}
pre{{background:#0a1226;border:1px solid #1b2740;border-radius:8px;padding:10px;overflow:auto;font-size:12px;color:#a5d6ff}}
ol,ul{{margin:4px 0 0 20px;padding:0}} li{{margin:2px 0}}
footer{{margin-top:36px;color:#4f5d75;font-size:11.5px;border-top:1px solid #1f2a44;padding-top:12px}}
@media print{{body{{background:#fff;color:#111}} .card,.f,pre{{background:#fff;border-color:#ddd}} .brand{{color:#111}}}}
</style></head><body><div class="wrap">
<header><span class="brand">VULNEX</span><span class="tag">v{VERSION} · security report</span></header>
<div class="target">Target <b>{_h.escape(url)}</b></div>
<div class="cards">{cards}</div>
<div class="meta"><span>{len(rows)} temuan · {conf_n} confirmed</span><span>{payload['tests_run']} tes</span>
<span>{_h.escape(payload['scanned_at'][:19].replace('T',' '))}</span>{f"<span>ML: {payload['extra']['ml_summary']['true_positive']} TP · avg {payload['extra']['ml_summary']['avg_risk']}%</span>" if (payload.get('extra') or {}).get('ml_summary') else ''}</div>
<h2>Temuan</h2>
<input id="q" placeholder="Filter temuan (ketik kata kunci)..." style="width:100%;padding:8px 10px;margin:0 0 12px;background:#111832;border:1px solid #1f2a44;border-radius:8px;color:#e6edf3;font-size:13px">
<table id="tbl"><thead><tr><th>#</th><th>Sev</th><th>OK</th>{'<th>ML</th>' if has_ml else ''}<th>CVSS</th><th>Temuan</th><th>Detail</th><th>Lokasi</th></tr></thead>
<tbody>{''.join(trs)}</tbody></table>
<h2>Detail &amp; eksploitasi</h2>{''.join(details)}
<h2>Tes per modul</h2><table><tbody>{mods}</tbody></table>
<footer>Dibuat oleh VULNEX v{VERSION} · hasil uji otomatis, verifikasi manual disarankan untuk temuan <i>suspected</i>.</footer>
</div><script>
document.getElementById("q").addEventListener("input", function(e) {{
  var v = e.target.value.toLowerCase();
  document.querySelectorAll("#tbl tbody tr").forEach(function(tr) {{
    tr.style.display = tr.textContent.toLowerCase().includes(v) ? "" : "none";
  }});
  document.querySelectorAll(".f").forEach(function(div) {{
    div.style.display = div.textContent.toLowerCase().includes(v) ? "" : "none";
  }});
}});
</script></body></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html_doc)


def http_flood(url, seconds=10, concurrency=100, mode="get"):
    p = urlparse(url)
    host = p.hostname
    port = p.port or (443 if p.scheme == "https" else 80)
    path = p.path or "/"
    if p.query:
        path += "?" + p.query
    use_ssl = p.scheme == "https"
    stats = {"sent": 0, "ok": 0, "err": 0, "bytes": 0}

    async def worker(stop_evt):
        ctx = None
        if use_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        while not stop_evt.is_set():
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port, ssl=ctx, server_hostname=host if use_ssl else None),
                    timeout=5,
                )
                writer.write(
                    (f"{mode.upper()} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {__import__('core').UA}\r\n"
                     f"Accept: */*\r\nConnection: keep-alive\r\n\r\n").encode()
                )
                await asyncio.wait_for(writer.drain(), timeout=5)
                data = await asyncio.wait_for(reader.read(4096), timeout=5)
                stats["sent"] += 1
                stats["bytes"] += len(data)
                if data.startswith(b"HTTP/"):
                    stats["ok"] += 1
                writer.close()
            except Exception:
                stats["err"] += 1
            await asyncio.sleep(0.01)

    async def main():
        stop = asyncio.Event()
        tasks = [asyncio.create_task(worker(stop)) for _ in range(concurrency)]
        t0 = time.time()
        last = 0
        while time.time() - t0 < seconds:
            await asyncio.sleep(1)
            delta = stats["sent"] - last
            last = stats["sent"]
            console.print(
                f"[cyan]{time.time() - t0:.0f}s[/cyan] | [green]req:[/green] {stats['sent']} | "
                f"[green]rps:[/green] {delta}/s | [green]ok:[/green] {stats['ok']} | "
                f"[red]err:[/red] {stats['err']} | [cyan]byte:[/cyan] {stats['bytes']}"
            )
        stop.set()
        await asyncio.gather(*tasks, return_exceptions=True)
        return stats

    return asyncio.run(main())


def parse_args(argv=None):
    ap = argparse.ArgumentParser(prog="vulnex", description="VULNEX — web vulnerability scanner + exploit engine")
    ap.add_argument("-V", "--version", action="version", version=f"VULNEX v{VERSION}")
    ap.add_argument("--tui", action="store_true", help="Buka interactive Textual TUI workbench (ala noxint)")
    ap.add_argument("--guides", action="store_true", help="Tampilkan panduan eksploitasi detail (default: tabel ringkas)")
    ap.add_argument("--oob", action="store_true", help="Aktifkan OOB callback (interactsh) untuk blind SSRF/XXE/XSS")
    ap.add_argument("--oob-server", default="https://oast.fun", metavar="URL", help="Server interactsh (default oast.fun)")
    ap.add_argument("--oob-wait", type=int, default=20, metavar="DETIK", help="Lama menunggu callback OOB")
    ap.add_argument("--profile", default="generic", metavar="NAMA",
                    help="Profil wordlist: generic|school-id|ecommerce|saas|api-heavy|all")
    ap.add_argument("--modules", default=None, metavar="A,B",
                    help="Jalankan hanya modul terpilih (lihat --list-modules)")
    ap.add_argument("--list-modules", action="store_true", help="Tampilkan daftar modul lalu keluar")
    ap.add_argument("--no-race", dest="race", action="store_false", help="Lewati uji race condition")
    ap.add_argument("--no-cache", dest="cache", action="store_false", help="Lewati uji cache")
    ap.add_argument("--no-cve", dest="cve", action="store_false", help="Lewati lookup CVE")
    ap.add_argument("--no-upload-cleanup", dest="upload_cleanup", action="store_false",
                    help="Jangan coba hapus file upload setelah uji (default: coba hapus)")
    ap.add_argument("--wayharvest", dest="wayharvest", action="store_true",
                    help="Aktifkan harvest arsip (default: aktif)")
    ap.add_argument("--no-wayharvest", dest="wayharvest", action="store_false",
                    help="Lewati harvest Wayback+CommonCrawl")
    ap.add_argument("--wh-file", default=None, metavar="FILE",
                    help="Pakai hasil JSON wayharvest tersimpan (--wayharvest tidak perlu)")
    ap.add_argument("--wh-limit", type=int, default=3000,
                    help="Batas URL dari arsip (default 3000)")
    ap.set_defaults(wayharvest=True)
    ap.add_argument("--smuggle", action="store_true",
                    help="Uji HTTP request smuggling (mengirim request malformed; default OFF)")
    ap.add_argument("url", nargs="?", help="Target URL, contoh: https://example.com")
    ap.add_argument("-t", "--threads", type=int, default=40, help="Jumlah thread (default 40)")
    ap.add_argument("-T", "--timeout", type=int, default=10, help="Timeout per request (default 10s)")
    ap.add_argument("--dir-limit", type=int, default=350, help="Batas wordlist directory")
    ap.add_argument("--no-ports", dest="ports", action="store_false", help="Lewati port scan")
    ap.add_argument("--no-dirs", dest="dirs", action="store_false", help="Lewati directory bruteforce")
    ap.add_argument("--no-sensitive", dest="sensitive", action="store_false", help="Lewati sensitive file scan")
    ap.add_argument("--no-vuln", dest="vuln", action="store_false", help="Lewati vuln checks")
    ap.add_argument("--only-vuln", action="store_true", help="Hanya vuln checks")
    ap.add_argument("--safe", action="store_true", help="Mode read-only:lewati semua tes tulis (PUT/POST mutator/S3 upload)")
    ap.add_argument("-q", "--quiet", action="store_true", help="Output ringkas (tanpa live dashboard)")
    ap.add_argument("--flood", type=int, default=0, metavar="DETIK", help="Setelah scan, HTTP flood N detik")
    ap.add_argument("-c", "--concurrency", type=int, default=100, help="Concurrency flood (default 100)")
    ap.add_argument("--method", default="GET", choices=["GET", "POST", "HEAD"], help="Method flood")
    ap.add_argument("--exploit-limit", type=int, default=10, help="Maksimal panel panduan eksploit")
    ap.add_argument("--brute", action="store_true", help="Aktifkan brute-force login (default OFF)")
    ap.add_argument("--brute-size", type=int, default=800, help="Batas tebakan brute per user")
    ap.add_argument("--enum-limit", type=int, default=500, help="Batas scan enumerasi kunci ID")
    ap.add_argument("--exploit", default=None, metavar="PILIHAN",
                    help="Jalankan exploit setelah scan: 'all' | nomor/koma (1,3) | substring judul (mis 'S3,key'")
    ap.add_argument("--exploit-menu", action="store_true", help="Tampilkan menu interaktif exploit setelah scan")
    ap.add_argument("--loot-full", action="store_true", help="Exploit S3: ikut unduh semua objek")
    ap.add_argument("--loot-limit", type=int, default=1000, help="Batas sweep/brute exploit")
    ap.add_argument("--loot-n", type=int, default=5, help="Jumlah kiriman untuk exploit spam")
    ap.add_argument("--yes", action="store_true", help="Lewati konfirmasi exploit mode tulis")
    ap.add_argument("--header", action="append", default=[], metavar="K:V",
                    help="Header tambahan (ulang untuk banyak), mis -H 'X-Api-Key: abc'")
    ap.add_argument("-H", "--header-short", action="append", default=[], metavar="K:V", dest="header_short")
    ap.add_argument("--cookie", default=None, metavar="COOKIE", help="Cookie header penuh")
    ap.add_argument("--fail-on", default="high", choices=["none", "info", "low", "medium", "high", "critical"], help="Exit code 2 jika ada temuan >= level ini (default: high)")
    ap.add_argument("--login-user", default=None, metavar="USER", help="Auto-login username")
    ap.add_argument("--login-pass", default=None, metavar="PASS", help="Auto-login password")
    ap.add_argument("--plugins-dir", default="plugins", metavar="DIR", help="Direktori plugin Python (default: plugins)")
    ap.add_argument("--token", default=None, metavar="JWT", help="Bearer token (atau baca .workdir/token.txt)")
    ap.add_argument("--token-admin", default=None, metavar="JWT", help="Token kedua (admin) untuk diff BOLA/BAC")
    ap.add_argument("--proxy", default=None, metavar="URL", help="Proxy (mis http://127.0.0.1:8080 / socks5://..)")
    ap.add_argument("--rate", type=float, default=0.0, metavar="DETIK", help="Delay global antar request + jitter")
    ap.add_argument("--jitter", type=float, default=0.0, metavar="DETIK", help="Jitter acak untuk --rate")
    ap.add_argument("--exclude", action="append", default=[], metavar="REGEX",
                    help="Pola URL/path yang dilewati saat scan (ulang untuk banyak, mis /logout)")
    ap.add_argument("--scope", action="append", default=[], metavar="REGEX",
                    help="Pola URL/domain yang wajib masuk scope (ulang untuk banyak)")
    ap.add_argument("-r", "--request", default=None, metavar="FILE",
                    help="Import raw HTTP request (Burp) atau file .har")
    ap.add_argument("--resume", action="store_true",
                    help="Lanjutkan scan dari checkpoint terakhir (.workdir/checkpoints/)")
    ap.add_argument("-l", "--list", dest="target_list", default=None, metavar="FILE",
                    help="Scan batch banyak target dari file (atau '-' untuk stdin)")
    ap.add_argument("-w", "--wordlist", default=None, metavar="FILE",
                    help="Custom wordlist untuk directory & brute login")
    ap.add_argument("--templates", default=None, metavar="PATH",
                    help="File/folder template JSON/YAML untuk rule deteksi tambahan")
    ap.add_argument("--browser", action="store_true",
                    help="Aktifkan headless DOM/SPA analyzer (Playwright jika terpasang, fallback static)")
    ap.add_argument("--webhook", default=None, metavar="URL",
                    help="Kirim ringkasan & temuan baru ke webhook (Discord/Slack/JSON)")
    ap.add_argument("--no-db", dest="use_db", action="store_false",
                    help="Matikan penyimpanan riwayat & diff ke .workdir/vulnex.db")
    ap.set_defaults(use_db=True)
    ap.add_argument("--compare", default=None, metavar="JSON",
                    help="Bandingkan hasil scan dengan laporan JSON sebelumnya (diff temuan baru/selesai)")
    ap.add_argument("--no-ml", dest="ml", action="store_false",
                    help="Matikan ML target prioritization & finding triage")
    ap.set_defaults(ml=True)
    ap.add_argument("--ml-filter-fp", action="store_true",
                    help="Pisahkan temuan yang diprediksi likely-FP oleh ML dari daftar utama laporan")
    ap.add_argument("--ml-model", default=None, metavar="FILE",
                    help="Path file model ML JSON custom (default: .workdir/ml_model.json)")
    ap.add_argument("--ml-train", action="store_true",
                    help="Latih ulang model ML dari riwayat laporan JSON di .workdir/reports/")
    args = ap.parse_args(argv)
    if args.only_vuln:
        args.ports = False
        args.dirs = False
        args.sensitive = False
    return args


def _print_exploit_result(res):
    """Ringkas hasil exploit supaya tidak 'diam saja' setelah dijalankan."""
    if res is None:
        console.print("[yellow]hasil:[/yellow] tidak ada data (endpoint menolak/tidak cocok)")
        return
    if isinstance(res, tuple) and len(res) == 2:
        console.print(f"[green]hasil:[/green] kredensial valid -> {res[0]}:{res[1]}")
        return
    if isinstance(res, dict):
        if res.get("reason"):
            console.print(f"[yellow]hasil:[/yellow] gagal — {res['reason'][0] if res['reason'] else '-'}")
            return
        parts = []
        for k in ("keys", "records", "accepted", "entries", "hit", "user", "methods", "valid"):
            if k in res and res[k] not in (None, [], 0, False):
                v = res[k]
                parts.append(f"{k}={v if not isinstance(v, list) else len(v)}")
        if res.get("file"):
            parts.append(f"file={res['file']}")
        console.print("[green]hasil:[/green] " + (" · ".join(parts) if parts else "selesai"))
        return
    console.print(f"[green]hasil:[/green] {res}")


def exploit_flow(url, opts):
    menu = exploit_mod.build_menu(merge_findings())
    if not menu:
        console.print("[dim]Tidak ada temuan dengan exploit siap pakai.[/dim]")
        return
    sel = getattr(opts, "exploit", None)
    tty = sys.stdin.isatty()
    interactive = (getattr(opts, "exploit_menu", False) and tty) or (sel is None and not getattr(opts, "quiet", False) and tty)
    if not sel and not interactive:
        return
    if interactive and not sel:
        panel = exploit_table(menu=menu, interactive=True)
        if panel:
            console.print(panel)
        try:
            sel = console.input("[bold bright_cyan]› pilih nomor[/] [dim](koma, 'all', atau Enter untuk lewat)[/dim]: ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print("[dim]stdin tidak interaktif — lewati exploit.[/dim]")
            return
        if not sel:
            return
    ctx = {"root": url.split("?")[0].rstrip("/"), "session": make_session(timeout=opts.timeout),
           "timeout": opts.timeout}
    picks = []
    if sel.strip().lower() == "all":
        picks = menu
    else:
        for token in [t.strip() for t in sel.split(",") if t.strip()]:
            if token.isdigit() and 1 <= int(token) <= len(menu):
                picks.append(menu[int(token) - 1])
            else:
                for n, f, fn, mode, desc in menu:
                    if token.lower() in f["title"].lower():
                        picks.append((n, f, fn, mode, desc))
                        break
    if not picks:
        console.print("[red]Pilihan tidak cocok dengan menu.[/red]")
        return
    for n, f, fn, mode, desc in picks:
        if mode == "write" and not getattr(opts, "yes", False):
            if not sys.stdin.isatty():
                console.print(f"[yellow]dilewati[/yellow] '{desc}' (mode tulis butuh konfirmasi — pakai --yes)")
                continue
            try:
                ans = console.input(f"[yellow]'{desc}' menulis data target — jalankan? (y/N):[/yellow] ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                ans = ""
            if ans != "y":
                console.print("[dim]dilewati[/dim]")
                continue
        console.print(f"[bold]-> exploit #{n}[/bold] {desc} ({f['title']})")
        try:
            res = exploit_mod.run(ctx, f, fn, {"loot_full": opts.loot_full,
                                               "loot_limit": opts.loot_limit,
                                               "loot_n": opts.loot_n})
            _print_exploit_result(res)
        except Exception as e:
            console.print(f"[red]exploit gagal: {e}[/red]")
    console.print(f"[green]Loot:[/green] .workdir/loot/{url.split('//')[-1].split('/')[0].replace(':', '_')}/")


def _print_compare(old_path, current_merged):
    """Bandingkan temuan sekarang dengan laporan JSON sebelumnya."""
    render_compare_table(old_path, current_merged)


def main():
    args = parse_args()
    if getattr(args, "ml_train", False):
        _mpath = getattr(args, "ml_model", None) or ".workdir/ml_model.json"
        _res = ml_mod.train_from_reports(model_path=_mpath)
        console.print(
            f"[cyan]ML Train:[/cyan] {_res['reports']} laporan dipindai | "
            f"+{_res['tp_samples']} TP, +{_res['fp_samples']} FP -> {_mpath}"
        )
        if not getattr(args, "url", None) and not getattr(args, "target_list", None) and not getattr(args, "request", None):
            return
    if getattr(args, "list_modules", False):
        desc = {
            "subdomain": "enumerasi subdomain + wildcard DNS + takeover",
            "ports": "port scan + banner + service probe",
            "dirs": "directory bruteforce (filter soft-404)",
            "sensitive": "file sensitif + backup",
            "crawl": "crawler + param miner + OpenAPI + sitemap",
            "js": "ekstrak endpoint, secret, dan .js.map dari JS bundle",
            "templates": "rule deteksi deklaratif JSON/YAML (--templates)",
            "inj": "SQLi/XSS/LFI/SSTI/CMDi/SSRF/XXE/NoSQL/upload",
            "misconfig": "redirect/CORS/CRLF/methods/clickjacking",
            "api": "discovery API + PII + mutator publik",
            "abuse": "XFF bypass + timing enum",
            "authz": "matriks otorisasi + alt-auth + BOLA",
            "framework": "Next.js CVE + header override + IP trust",
            "adaptive": "profil stack + key probe",
            "enum": "enumerasi kunci ID",
            "s3": "bucket anonim (list/upload/delete)",
            "wp": "WordPress/xmlrpc/wp-json",
            "crypto": "TLS, cipher, sertifikat, hash klien",
            "race": "race condition / limit overrun",
            "cache": "cache deception / poisoning",
            "cve": "lookup CVE dari versi terdeteksi",
            "smuggle": "HTTP request smuggling (timing differential)",
            "oob": "blind SSRF/XXE/XSS via interactsh",
            "brute": "brute-force login (XFF rotation)",
            "extra": "Mass Assignment, Prototype Pollution, OAuth2/OIDC, WebSocket",
            "ml": "ML target prioritization, anomaly detection & finding triage",
        }
        render_modules_table(ALL_MODULES, desc)
        return
    if getattr(args, "tui", False):
        from tui_app import launch
        launch()
        return
    targets_batch = []
    if getattr(args, "target_list", None):
        if args.target_list == "-":
            raw_lines = sys.stdin.read().splitlines()
        else:
            raw_lines = Path(args.target_list).read_text(encoding="utf-8", errors="replace").splitlines()
        targets_batch = list(dict.fromkeys(
            normalize_url(ln.strip()) for ln in raw_lines
            if ln.strip() and not ln.strip().startswith("#")
        ))
        if not targets_batch:
            console.print("[red]Daftar target kosong[/red]")
            sys.exit(1)

    if not targets_batch:
        if not args.url and getattr(args, "request", None):
            try:
                reqs = req_imp.load_requests(args.request)
                if reqs:
                    args.url = reqs[0]["url"]
            except Exception as exc:
                console.print(f"[red]Gagal baca {args.request}: {exc}[/red]")
                sys.exit(1)
        if not args.url:
            splash()
            args.url = console.input("[bold #2ee6a8]Target URL[/]: ").strip()
            if not args.url:
                console.print("[red]Target wajib[/red]")
                sys.exit(1)
        targets_batch = [normalize_url(args.url)]

    SHOW_GUIDES["on"] = bool(getattr(args, "guides", False))
    any_high = False
    for idx, url in enumerate(targets_batch, 1):
        if idx > 1:
            reset_run_state()
        if len(targets_batch) > 1:
            console.print(f"\n[bold cyan]=== TARGET {idx}/{len(targets_batch)}: {url} ===[/bold cyan]")
        else:
            console.print(banner(url, args))
        final_url, elapsed = run_scan(url, args)
        print_summary(final_url, elapsed)
        merged = merge_findings()
        jpath, mpath, hpath, spath = save_report(
            final_url,
            {
                "duration": elapsed,
                "threads": args.threads,
                "ml_filter_fp": bool(getattr(args, "ml_filter_fp", False)),
            },
        )
        footer(final_url, jpath, mpath, hpath, spath)
        counts = severity_counts(merged=True)
        new_findings = []
        if getattr(args, "use_db", True):
            try:
                diff = store_mod.record_scan(final_url, merged, counts)
                new_findings = diff.get("new") or []
                if diff.get("had_previous"):
                    console.print(
                        f"[cyan]History DB:[/cyan] {len(new_findings)} temuan baru, "
                        f"{len(diff.get('resolved') or [])} selesai sejak scan sebelumnya"
                    )
            except Exception as exc:
                console.print(f"[yellow]DB history gagal: {exc}[/yellow]")
        if getattr(args, "webhook", None):
            ok = store_mod.send_webhook(args.webhook, final_url, counts, new_findings=new_findings)
            console.print(f"[cyan]Webhook:[/cyan] {'terkirim' if ok else 'gagal'}")
        if getattr(args, "compare", None):
            _print_compare(args.compare, merged)
        if len(targets_batch) == 1:
            exploit_flow(final_url, args)
        if counts["CRITICAL"] + counts["HIGH"]:
            any_high = True

    if len(targets_batch) == 1 and args.flood:
        final_url = targets_batch[0]
        console.print(Panel.fit(
            f"[bold red]HTTP FLOOD[/bold red] — {args.method} x {args.concurrency} koneksi selama {args.flood}s",
            border_style="red",
        ))
        stats = http_flood(final_url, seconds=args.flood, concurrency=args.concurrency, mode=args.method)
        console.print(
            f"[green]Selesai:[/green] {stats['sent']} request | {stats['ok']} ok | "
            f"{stats['err']} error | {stats['bytes']} byte"
        )

    fail_on = getattr(args, "fail_on", "high")
    if fail_on != "none":
        order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        thresh = order.get(fail_on, 3)
        all_counts = severity_counts(merged=True)
        trigger = any(all_counts.get(k, 0) > 0 for k, v in order.items() if v >= thresh)
        if trigger:
            sys.exit(2)
    elif any_high:
        sys.exit(2)


if __name__ == "__main__":
    main()