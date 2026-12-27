#!/usr/bin/env python3
"""Advanced one-target recon scanner (AUTHORIZED testing only).

One target in -> full recon report out, standard library only:
  1. Subdomain finder   DNS wordlist (+ optional crt.sh with --crtsh)
  2. httpx-style probe  live hosts, status, title, server, tech, TLS
  3. Endpoint discovery links/forms/scripts, robots, sitemap, API paths
  4. Tech fingerprint   server/framework/CMS/JS versions + outdated flags
  5. Security headers   graded A-F with a missing-implementation report
  6. OWASP Top 10       passive, safe indicators mapped to A01-A10
Safe GET/OPTIONS/DNS only: no exploitation, payloads, brute force or
login attempts. Findings are indicators to verify manually.
"""
import argparse
import concurrent.futures
import json
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

SUB_WORDS = "www api dev staging stage test admin portal app mail web blog shop store support help docs cdn static assets media img images files upload uploads login auth account accounts dashboard panel internal intranet vpn remote gateway proxy db database mysql redis elastic kibana grafana jenkins git gitlab ci cd jenkins2 beta alpha demo sandbox qa uat prod production secure ssl ftp ssh smtp pop3 imap ns1 ns2 mx autodiscover cpanel whm webmail phpmyadmin wordpress wp joomla drupal magento laravel django node java spring tomcat nginx apache iis cloud aws azure gcp s3 backup old new v1 v2 mobile m ios android rest graphql swagger openapi health status monitor metrics analytics tracking ads crm erp hr finance billing payment payments checkout cart order orders user users customer customers partner partners vendor employee staff".split()
COMMON_PATHS = ["/", "/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/login", "/register", "/admin", "/dashboard", "/search", "/api", "/api/v1", "/api/v1/users", "/api/users", "/api/docs", "/api/openapi.json", "/openapi.json", "/swagger", "/swagger-ui", "/swagger-ui.html", "/docs", "/graphql", "/health", "/api/health", "/actuator/health", "/.env", "/.git/HEAD", "/wp-login.php", "/phpinfo.php", "/server-status", "/backup.zip", "/config.php"]
HEADERS = {
    "Strict-Transport-Security": ("max-age=31536000; includeSubDomains", 20),
    "Content-Security-Policy": ("default-src 'self'", 25),
    "X-Content-Type-Options": ("nosniff", 10),
    "X-Frame-Options": ("DENY", 10),
    "Referrer-Policy": ("strict-origin-when-cross-origin", 10),
    "Permissions-Policy": ("camera=(), microphone=(), geolocation=()", 10),
    "Cross-Origin-Opener-Policy": ("same-origin", 5),
    "Cross-Origin-Resource-Policy": ("same-origin", 5),
    "X-XSS-Protection": ("0", 5),
}
# Minimum 'current' baselines: older detected versions get flagged.
BASELINE = {"nginx": "1.26", "apache": "2.4.62", "php": "8.2", "jquery": "3.7", "wordpress": "6.7", "openssl": "3.0", "tomcat": "10.1", "iis": "10.0"}
UA = {"User-Agent": "vapt-web-api-scanner/3.0 (authorized testing)"}


def ver_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4])


def fetch(url, timeout=5, method="GET", extra=None):
    start = time.time()
    hdrs = dict(UA)
    if extra:
        hdrs.update(extra)
    req = urllib.request.Request(url, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(300_000) if method == "GET" else b""
            return {"method": method, "url": url, "final_url": r.geturl(), "status": r.status, "headers": dict(r.headers), "cookies": r.headers.get_all("Set-Cookie") or [], "body": body.decode("utf-8", "ignore"), "size": len(body), "ms": int((time.time() - start) * 1000)}
    except urllib.error.HTTPError as e:
        body = e.read(80_000) if method == "GET" else b""
        return {"method": method, "url": url, "final_url": url, "status": e.code, "headers": dict(e.headers or {}), "cookies": (e.headers.get_all("Set-Cookie") if e.headers else []) or [], "body": body.decode("utf-8", "ignore"), "size": len(body), "ms": int((time.time() - start) * 1000)}
    except Exception as e:
        return {"method": method, "url": url, "final_url": url, "status": 0, "headers": {}, "cookies": [], "body": "", "size": 0, "error": str(e), "ms": int((time.time() - start) * 1000)}


def resolve(host):
    try:
        return host, socket.gethostbyname(host)
    except Exception:
        return host, None


def find_subdomains(domain, threads, use_crtsh, timeout):
    hosts = {domain, "www." + domain}
    candidates = [w + "." + domain for w in SUB_WORDS]
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        for host, ip in ex.map(resolve, candidates):
            if ip:
                hosts.add(host)
    if use_crtsh:
        r = fetch("https://crt.sh/?q=%25." + domain + "&output=json", timeout=15)
        for name in re.findall(r'"name_value"\s*:\s*"([^"]+)"', r["body"]):
            for part in name.split("\\n"):
                part = part.strip().lstrip("*.").lower()
                if part.endswith(domain):
                    hosts.add(part)
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        resolved = dict(ex.map(resolve, sorted(hosts)))
    return {h: ip for h, ip in resolved.items() if ip}


def tls_info(host, timeout):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                version = ss.version()
        expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (expiry - datetime.now(timezone.utc)).days
        issuer = dict(x[0] for x in cert.get("issuer", [])).get("organizationName", "?")
        return {"tls": version, "issuer": issuer, "expires_in_days": days}
    except Exception as e:
        return {"tls_error": str(e)}


def fingerprint(resp):
    h, body, tech = resp["headers"], resp["body"], {}
    blob = " ".join(str(v) for v in h.values()) + " " + " ".join(resp["cookies"])
    patterns = {
        "nginx": r"nginx/(\d+\.\d+\.\d+)", "apache": r"Apache/(\d+\.\d+\.\d+)",
        "php": r"PHP/(\d+\.\d+\.\d+)", "iis": r"Microsoft-IIS/(\d+\.\d+)",
        "tomcat": r"Apache-Coyote|Tomcat/(\d+\.\d+)", "openssl": r"OpenSSL/(\d+\.\d+\.\d+)",
        "wordpress": r"WordPress (\d+\.\d+(?:\.\d+)?)|wp-content|wp-includes",
        "jquery": r"jquery[-/](\d+\.\d+\.\d+)",
    }
    for name, pat in patterns.items():
        m = re.search(pat, blob + " " + body[:60000], re.I)
        if m:
            tech[name] = m.group(1) if m.groups() and m.group(1) else "detected"
    signatures = {"drupal": "Drupal|drupal.js", "joomla": "Joomla|/media/jui/", "laravel": "laravel_session|XSRF-TOKEN", "django": "csrftoken|__admin_media_prefix__", "react": "react|__NEXT_DATA__|_next/static", "angular": "ng-version|angular", "vue": "vue|__NUXT__", "asp.net": "ASP.NET|__VIEWSTATE|asp.net_sessionid", "express": "X-Powered-By: Express|connect.sid", "cloudflare": "cloudflare|cf-ray", "aws": "AmazonS3|CloudFront|x-amz-"}
    for name, pat in signatures.items():
        if re.search(pat, blob + " " + body[:60000], re.I):
            tech.setdefault(name, "detected")
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I)
    if gen:
        tech["generator"] = gen.group(1)
    outdated = []
    for name, version in tech.items():
        base = BASELINE.get(name)
        if base and version != "detected" and ver_tuple(version) < ver_tuple(base):
            outdated.append(name + " " + version + " (baseline " + base + "+, upgrade/check latest)")
    return tech, outdated


def probe(host, timeout):
    out = []
    for scheme in ("https", "http"):
        r = fetch(scheme + "://" + host + "/", timeout)
        if r["status"]:
            title = re.search(r"<title[^>]*>([^<]+)</title>", r["body"], re.I)
            tech, outdated = fingerprint(r)
            item = {"url": scheme + "://" + host, "status": r["status"], "title": (title.group(1).strip()[:80] if title else ""), "server": r["headers"].get("Server", ""), "size": r["size"], "ms": r["ms"], "tech": tech, "outdated": outdated, "redirect": r["final_url"] if r["final_url"].rstrip("/") != (scheme + "://" + host) else ""}
            if scheme == "https":
                item.update(tls_info(host, timeout))
            out.append(item)
    return out


def header_report(home):
    score, missing, present = 0, [], []
    for name, (fix, points) in HEADERS.items():
        value = home["headers"].get(name)
        if value:
            score += points
            present.append(name + ": " + value)
        else:
            missing.append({"header": name, "add": name + ": " + fix, "points_lost": points})
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return {"score": score, "grade": grade, "present": present, "missing": missing}


def owasp(base, home, results, tech, outdated, headers_rep):
    checks = []
    def add(cat, sev, detail):
        checks.append({"owasp": cat, "severity": sev, "detail": detail})
    by_path = {urlparse(r["url"]).path: r for r in results}
    if by_path.get("/admin", {}).get("status") == 200:
        add("A01 Broken Access Control", "medium", "/admin returns 200 without login - verify authorisation")
    if urlparse(home["final_url"]).scheme != "https":
        add("A02 Cryptographic Failures", "high", "Site does not end up on HTTPS")
    for c in home["cookies"]:
        miss = [x for x in ("secure", "httponly", "samesite") if x not in c.lower()]
        if miss:
            add("A02/A07 Crypto/Auth", "medium", "Cookie " + c.split("=")[0] + " missing " + ", ".join(miss))
    params = sorted({p for r in results for p in re.findall(r"[?&]([a-zA-Z_][\w-]*)=", r["url"] + " " + r["body"][:20000])})[:25]
    if params:
        add("A03 Injection (surface)", "info", "Parameters to test manually: " + ", ".join(params))
    forms = len(re.findall(r"<form", home["body"], re.I))
    if forms:
        add("A03/A04 Injection/Insecure Design", "info", str(forms) + " form(s) on homepage - check validation, CSRF tokens, rate limits")
    for p in ("/.env", "/.git/HEAD", "/phpinfo.php", "/backup.zip", "/config.php"):
        if by_path.get(p, {}).get("status") == 200:
            add("A05 Security Misconfiguration", "high", p + " returns 200 - possible exposed sensitive file")
    if headers_rep["missing"]:
        add("A05 Security Misconfiguration", "medium", "Missing " + str(len(headers_rep["missing"])) + " security header(s), grade " + headers_rep["grade"])
    cors = home["headers"].get("Access-Control-Allow-Origin")
    if cors == "*" and (home["headers"].get("Access-Control-Allow-Credentials") or "").lower() == "true":
        add("A05 Security Misconfiguration", "high", "CORS wildcard origin WITH credentials")
    for item in outdated:
        add("A06 Vulnerable/Outdated Components", "medium", item)
    if by_path.get("/login", {}).get("status") in (200, 301, 302):
        add("A07 Identification/Auth Failures", "info", "Login page found - check MFA, lockout, password policy manually")
    scripts = re.findall(r"<script[^>]+src=[\"'](https?://[^\"']+)[\"']([^>]*)", home["body"], re.I)
    no_sri = [s for s, attrs in scripts if "integrity" not in attrs]
    if no_sri:
        add("A08 Software/Data Integrity", "low", str(len(no_sri)) + " external script(s) without SRI integrity hash")
    if by_path.get("/.well-known/security.txt", {}).get("status") != 200:
        add("A09 Logging/Monitoring", "low", "No security.txt - add a vulnerability disclosure contact")
    ssrf = [p for p in params if p.lower() in ("url", "uri", "redirect", "next", "callback", "dest", "target", "host", "file", "path")]
    if ssrf:
        add("A10 SSRF (surface)", "info", "URL-like parameters to review: " + ", ".join(ssrf))
    for p in ("/swagger", "/swagger-ui", "/openapi.json", "/api/docs", "/graphql", "/actuator/health"):
        if by_path.get(p, {}).get("status") == 200:
            add("A04/A05 API Exposure", "info", p + " exposed (200) - check it should be public")
    return checks


def run(domain, timeout, threads, use_crtsh, do_subs):
    subs = find_subdomains(domain, threads, use_crtsh, timeout) if do_subs else {domain: resolve(domain)[1]}
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        probed = [item for group in ex.map(lambda h: probe(h, timeout), sorted(subs)) for item in group]
    base = "https://" + domain
    urls = [base + p for p in COMMON_PATHS]
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        results = list(ex.map(lambda u: fetch(u, timeout), urls))
    by_path = {urlparse(r["url"]).path: r for r in results}
    home = by_path.get("/", results[0])
    discovered = set()
    for src in (home["body"], by_path.get("/robots.txt", {}).get("body", ""), by_path.get("/sitemap.xml", {}).get("body", "")):
        for link in re.findall(r'(?:href|src|action)=["\']([^"\']+)', src):
            u = urljoin(base + "/", link).split("#")[0]
            if urlparse(u).netloc == domain:
                discovered.add(u)
    known = {r["url"] for r in results}
    extra = [u for u in sorted(discovered) if u not in known][:40]
    if extra:
        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
            results += list(ex.map(lambda u: fetch(u, timeout), extra))
    api_urls = [r["url"] for r in results if r["status"] and r["status"] < 500 and "/api" in urlparse(r["url"]).path][:10]
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        results += list(ex.map(lambda u: fetch(u, timeout, "OPTIONS", {"Origin": "https://example.com"}), [base + "/"] + api_urls))
    tech, outdated = fingerprint(home)
    headers_rep = header_report(home)
    missing_impl = [m["add"] for m in headers_rep["missing"]]
    if urlparse(home["final_url"]).scheme != "https":
        missing_impl.append("Force HTTPS redirect + HSTS")
    if by_path.get("/.well-known/security.txt", {}).get("status") != 200:
        missing_impl.append("Publish /.well-known/security.txt with a disclosure contact")
    for c in home["cookies"]:
        miss = [x for x in ("Secure", "HttpOnly", "SameSite") if x.lower() not in c.lower()]
        if miss:
            missing_impl.append("Cookie " + c.split("=")[0] + ": add " + ", ".join(miss))
    return {"target": domain, "subdomains": subs, "live_hosts": probed, "requests": [{k: v for k, v in r.items() if k not in ("body", "headers", "cookies")} for r in results], "endpoints": sorted({r["url"] for r in results if r["status"] and r["status"] != 404}), "tech": tech, "outdated": outdated, "security_headers": headers_rep, "owasp_top10": owasp(base, home, results, tech, outdated, headers_rep), "missing_implementation": missing_impl}


def render(rep):
    lines = ["Target: " + rep["target"], "", "== SUBDOMAINS (" + str(len(rep["subdomains"])) + ") =="]
    lines += ["  " + h + " -> " + str(ip) for h, ip in sorted(rep["subdomains"].items())] or ["  none"]
    lines += ["", "== LIVE HOSTS (httpx-style probe) =="]
    for item in rep["live_hosts"]:
        tech = ", ".join(k + " " + v for k, v in item["tech"].items())
        lines.append("  [" + str(item["status"]) + "] " + item["url"] + "  " + item["title"] + "  server=" + (item["server"] or "-") + "  " + str(item["size"]) + "B " + str(item["ms"]) + "ms  tech: " + (tech or "-"))
        if item.get("tls"):
            lines.append("        TLS " + item["tls"] + ", issuer " + item["issuer"] + ", expires in " + str(item["expires_in_days"]) + " days")
        for old in item["outdated"]:
            lines.append("        OUTDATED: " + old)
    lines += ["", "== ALL REQUESTS (" + str(len(rep["requests"])) + ") =="]
    for r in sorted(rep["requests"], key=lambda x: (x["url"], x["method"])):
        lines.append(r["method"].ljust(7) + str(r["status"] or "ERR").rjust(3) + str(r["ms"]).rjust(6) + "ms " + str(r["size"]).rjust(7) + "B  " + r["url"])
    lines += ["", "== ENDPOINTS FOUND (" + str(len(rep["endpoints"])) + ") =="]
    lines += ["  " + u for u in rep["endpoints"]] or ["  none"]
    lines += ["", "== TECH / VERSION FINGERPRINT =="]
    lines += ["  " + k + ": " + v for k, v in sorted(rep["tech"].items())] or ["  none detected"]
    lines += ["  OUTDATED: " + o for o in rep["outdated"]]
    sh = rep["security_headers"]
    lines += ["", "== SECURITY HEADERS: grade " + sh["grade"] + " (" + str(sh["score"]) + "/100) =="]
    lines += ["  OK      " + p for p in sh["present"]]
    lines += ["  MISSING " + m["header"] for m in sh["missing"]]
    lines += ["", "== OWASP TOP 10 (passive indicators - verify manually) =="]
    for sev in ("high", "medium", "low", "info"):
        for c in rep["owasp_top10"]:
            if c["severity"] == sev:
                lines.append("[" + sev.upper().ljust(6) + "] " + c["owasp"] + ": " + c["detail"])
    lines += ["", "== MISSING IMPLEMENTATION REPORT (fix list) =="]
    lines += ["  - " + m for m in rep["missing_implementation"]] or ["  Nothing missing from the checks above."]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Advanced one-target recon: subdomains, httpx-style probe, OWASP Top 10")
    ap.add_argument("target", nargs="?", help="e.g. example.com")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--timeout", type=float, default=5)
    ap.add_argument("--threads", type=int, default=30)
    ap.add_argument("--crtsh", action="store_true", help="also query crt.sh certificate transparency")
    ap.add_argument("--no-subdomains", action="store_true")
    ap.add_argument("-o", "--output", help="save report to file")
    args = ap.parse_args()
    target = args.target or input("Target domain you are authorized to test: ")
    domain = urlparse(target if "://" in target else "https://" + target).netloc.split(":")[0].lower()
    print("AUTHORIZED TESTING ONLY - only scan targets you own or have written permission for.", file=sys.stderr)
    started = time.time()
    rep = run(domain, args.timeout, args.threads, args.crtsh, not args.no_subdomains)
    rep["seconds"] = round(time.time() - started, 2)
    text = json.dumps(rep, indent=2) if args.json else render(rep) + "\n\nDone in " + str(rep["seconds"]) + "s"
    print(text)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
