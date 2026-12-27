#!/usr/bin/env python3
"""Mini bug-hunting setup for beginners (authorized testing only).

One target in -> fast results out:
  * discovers web + API endpoints (page links/forms/scripts, robots.txt,
    sitemap.xml and a small list of common web/API paths)
  * shows ALL requests it made (method, status, time, size, URL)
  * checks security headers, cookies, CORS, HTTPS, info leakage,
    exposed files (.env/.git), API docs and allowed methods (OPTIONS)
Standard library only. Safe GET/OPTIONS requests, no exploitation,
no brute force, no login attempts.
"""
import argparse
import concurrent.futures
import json
import re
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlparse

COMMON_PATHS = [
    "/", "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/login", "/register", "/admin", "/dashboard", "/search",
    "/api", "/api/", "/api/v1", "/api/v1/users", "/api/users",
    "/api/docs", "/api/openapi.json", "/openapi.json", "/swagger",
    "/swagger-ui", "/swagger-ui.html", "/docs", "/graphql",
    "/health", "/api/health", "/status", "/.env", "/.git/HEAD",
    "/wp-login.php", "/phpinfo.php", "/server-status", "/actuator/health",
]
EXPECTED_HEADERS = {
    "Strict-Transport-Security": "Enforces HTTPS (HSTS)",
    "Content-Security-Policy": "Mitigates XSS impact",
    "X-Content-Type-Options": "Should be 'nosniff'",
    "X-Frame-Options": "Clickjacking protection",
    "Referrer-Policy": "Limits referrer leakage",
    "Permissions-Policy": "Restricts browser features",
}
LEAKY = ["Server", "X-Powered-By", "X-AspNet-Version"]
UA = {"User-Agent": "vapt-web-api-scanner/2.0 (authorized testing)"}


def normalize(target):
    target = target.strip()
    if "://" not in target:
        target = "https://" + target
    p = urlparse(target)
    return f"{p.scheme}://{p.netloc}"


def fetch(url, timeout=5, method="GET", extra=None):
    start = time.time()
    headers = dict(UA)
    if extra:
        headers.update(extra)
    req = urllib.request.Request(url, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(200_000) if method == "GET" else b""
            return {"method": method, "url": url, "final_url": r.geturl(),
                    "status": r.status, "headers": dict(r.headers),
                    "cookies": r.headers.get_all("Set-Cookie") or [],
                    "body": body.decode("utf-8", "ignore"),
                    "size": len(body), "ms": int((time.time() - start) * 1000)}
    except urllib.error.HTTPError as e:
        body = e.read(50_000) if method == "GET" else b""
        return {"method": method, "url": url, "final_url": url, "status": e.code,
                "headers": dict(e.headers or {}),
                "cookies": (e.headers.get_all("Set-Cookie") if e.headers else []) or [],
                "body": body.decode("utf-8", "ignore"), "size": len(body),
                "ms": int((time.time() - start) * 1000)}
    except Exception as e:
        return {"method": method, "url": url, "final_url": url, "status": 0,
                "headers": {}, "cookies": [], "body": "", "size": 0,
                "error": str(e), "ms": int((time.time() - start) * 1000)}


def discover(base, home, robots, sitemap):
    found = set()
    host = urlparse(base).netloc
    for src in (home, robots, sitemap):
        for link in re.findall(r'(?:href|src|action)=["\']([^"\']+)|https?://[^\s<>"\']+', src):
            u = urljoin(base + "/", link).split("#")[0]
            if urlparse(u).netloc == host:
                found.add(u)
    for path in re.findall(r"(?:Disallow|Allow):\s*(/\S*)", robots):
        found.add(urljoin(base + "/", path))
    return sorted(found)


def check(base, home, results):
    f = []
    h = home["headers"]
    def add(sev, name, detail):
        f.append({"severity": sev, "check": name, "detail": detail})
    if urlparse(home["final_url"]).scheme != "https":
        add("high", "HTTPS", "Site does not end up on HTTPS")
    for name, why in EXPECTED_HEADERS.items():
        if h.get(name):
            add("info", name, h[name])
        else:
            add("medium", name, f"Missing - {why}")
    for name in LEAKY:
        if h.get(name):
            add("low", name, f"Discloses: {h[name]}")
    cors = h.get("Access-Control-Allow-Origin")
    if cors == "*" and (h.get("Access-Control-Allow-Credentials") or "").lower() == "true":
        add("high", "CORS", "Wildcard origin WITH credentials")
    elif cors:
        add("info", "CORS", f"Access-Control-Allow-Origin: {cors}")
    for c in home["cookies"]:
        missing = [x for x in ("secure", "httponly", "samesite") if x not in c.lower()]
        if missing:
            add("medium", "Cookie flags", f"{c.split('=')[0]} missing {', '.join(missing)}")
    for r in results:
        path = urlparse(r["url"]).path
        if r["status"] == 200 and path in ("/.env", "/.git/HEAD", "/phpinfo.php"):
            add("high", "Exposed file", f"{r['url']} returned 200 - check manually")
        if r["status"] == 200 and any(k in path for k in ("swagger", "openapi", "/docs", "graphql")):
            add("info", "API surface", f"{r['url']} (200) - API docs/endpoint exposed")
        allow = r["headers"].get("Allow") or r["headers"].get("Access-Control-Allow-Methods")
        if r["method"] == "OPTIONS" and allow:
            add("info", "Methods", f"{path}: {allow}")
            if any(m in allow.upper() for m in ("PUT", "DELETE", "TRACE")):
                add("low", "Methods", f"{path} allows {allow} - verify auth is required")
    return f


def run(base, timeout, threads):
    urls = [base + p for p in COMMON_PATHS]
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        results = list(ex.map(lambda u: fetch(u, timeout), urls))
    by_path = {urlparse(r["url"]).path: r for r in results}
    home = by_path.get("/", results[0])
    discovered = discover(base, home["body"],
                            by_path.get("/robots.txt", {}).get("body", ""),
                            by_path.get("/sitemap.xml", {}).get("body", ""))
    known = {r["url"] for r in results}
    extra_urls = [u for u in discovered if u not in known][:40]
    if extra_urls:
        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
            results += list(ex.map(lambda u: fetch(u, timeout), extra_urls))
    api_urls = [r["url"] for r in results
                if r["status"] and r["status"] < 500 and "/api" in urlparse(r["url"]).path][:10]
    opt_urls = [base + "/"] + api_urls
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        results += list(ex.map(lambda u: fetch(u, timeout, "OPTIONS",
                                                {"Origin": "https://example.com"}), opt_urls))
    endpoints = sorted({r["url"] for r in results if r["status"] and r["status"] != 404})
    return {"target": base, "requests": [{k: v for k, v in r.items()
                                           if k not in ("body", "headers", "cookies")}
                                          for r in results],
            "endpoints": endpoints, "findings": check(base, home, results)}


def main():
    ap = argparse.ArgumentParser(description="Mini bug-hunting setup: one target, fast web+API checks")
    ap.add_argument("target", nargs="?", help="e.g. example.com or https://example.com")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--timeout", type=float, default=5)
    ap.add_argument("--threads", type=int, default=20)
    ap.add_argument("-o", "--output", help="Save report to a file")
    args = ap.parse_args()
    target = args.target or input("Target (domain or URL you are authorized to test): ")
    print("Authorized testing only - only scan targets you own or have permission for.", file=sys.stderr)
    started = time.time()
    report = run(normalize(target), args.timeout, args.threads)
    report["seconds"] = round(time.time() - started, 2)
    if args.json:
        text = json.dumps(report, indent=2)
    else:
        lines = [f"Target: {report['target']}   ({report['seconds']}s, {len(report['requests'])} requests)",
                 "", "== ALL REQUESTS =="]
        for r in sorted(report["requests"], key=lambda x: (x["url"], x["method"])):
            lines.append(f"{r['method']:7} {r['status'] or 'ERR':>3} {r['ms']:>5}ms {r['size']:>7}B  {r['url']}")
        lines += ["", f"== ENDPOINTS FOUND ({len(report['endpoints'])}) =="]
        lines += ["  " + u for u in report["endpoints"]] or ["  none"]
        lines += ["", "== FINDINGS (web + API) =="]
        for sev in ("high", "medium", "low", "info"):
            for x in report["findings"]:
                if x["severity"] == sev:
                    lines.append(f"[{sev.upper():6}] {x['check']}: {x['detail']}")
            text = "\n".join(lines)
        print(text)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
            print(f"Saved to {args.output}", file=sys.stderr)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
