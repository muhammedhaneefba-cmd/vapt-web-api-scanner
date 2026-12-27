#!/usr/bin/env python3
"""Authorized web/API security header scanner.

Checks a single URL you own or are explicitly authorized to test for
common HTTP security headers, cookie flags, CORS and information
leakage. Uses only the Python standard library; no exploitation,
no brute force, one normal GET request.
"""
import argparse
import json
import ssl
import sys
import urllib.error
import urllib.request
from urllib.parse import urlparse

EXPECTED_HEADERS = {
    "Strict-Transport-Security": "Enforces HTTPS (HSTS).",
    "Content-Security-Policy": "Mitigates XSS / injection impact.",
    "X-Content-Type-Options": "Should be 'nosniff'.",
    "X-Frame-Options": "Clickjacking protection (or CSP frame-ancestors).",
    "Referrer-Policy": "Limits referrer leakage.",
    "Permissions-Policy": "Restricts browser features.",
    "Cross-Origin-Opener-Policy": "Cross-origin isolation.",
}
LEAKY_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version"]


def scan(url, timeout=10):
    if urlparse(url).scheme not in ("http", "https"):
        raise ValueError("URL must start with http:// or https://")
    req = urllib.request.Request(url, headers={"User-Agent": "vapt-web-api-scanner/1.0"})
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status, headers, final_url = resp.status, resp.headers, resp.geturl()
    except urllib.error.HTTPError as exc:  # still inspect headers on 4xx/5xx
        status, headers, final_url = exc.code, exc.headers, url
    findings = []
    if urlparse(final_url).scheme != "https":
        findings.append({"severity": "high", "check": "HTTPS", "detail": "Final URL is not HTTPS."})
    for name, why in EXPECTED_HEADERS.items():
        value = headers.get(name)
        if value:
            findings.append({"severity": "info", "check": name, "detail": value})
        else:
            findings.append({"severity": "medium", "check": name, "detail": f"Missing. {why}"})
    if (headers.get("X-Content-Type-Options") or "").lower() not in ("", "nosniff"):
        findings.append({"severity": "low", "check": "X-Content-Type-Options", "detail": "Value is not 'nosniff'."})
    for name in LEAKY_HEADERS:
        if headers.get(name):
            findings.append({"severity": "low", "check": name, "detail": f"Discloses: {headers[name]}"})
    cors = headers.get("Access-Control-Allow-Origin")
    if cors == "*" and (headers.get("Access-Control-Allow-Credentials") or "").lower() == "true":
        findings.append({"severity": "high", "check": "CORS", "detail": "Wildcard origin with credentials."})
    elif cors:
        findings.append({"severity": "info", "check": "CORS", "detail": f"Access-Control-Allow-Origin: {cors}"})
    for cookie in headers.get_all("Set-Cookie") or []:
        low = cookie.lower()
        missing = [f for f in ("secure", "httponly", "samesite") if f not in low]
        if missing:
            findings.append({"severity": "medium", "check": "Cookie flags", "detail": f"{cookie.split('=')[0]} missing: {', '.join(missing)}"})
    return {"url": url, "final_url": final_url, "status": status, "findings": findings}


def main():
    parser = argparse.ArgumentParser(description="Authorized web/API security header scanner")
    parser.add_argument("url", help="URL you own or are authorized to test, e.g. https://example.com")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument("--timeout", type=float, default=10)
    args = parser.parse_args()
    print("Only scan systems you own or have written authorization to test.", file=sys.stderr)
    try:
        result = scan(args.url, timeout=args.timeout)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"{result['final_url']}  HTTP {result['status']}")
        for f in result["findings"]:
            print(f"[{f['severity'].upper():6}] {f['check']}: {f['detail']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
