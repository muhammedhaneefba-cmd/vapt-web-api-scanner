# vapt-web-api-scanner

**Advanced one-target recon scanner** for authorised web/API security testing.
One target in -> full recon report out. Python 3 standard library only, nothing to install.

## Modules

| # | Module | What it does |
|---|--------|--------------|
| 1 | **Subdomain finder** | DNS wordlist (~150 common names) resolved concurrently; optional certificate-transparency lookup with `--crtsh` |
| 2 | **httpx-style probing** | Probes every live host over HTTPS + HTTP: status, page title, server, size, response time, redirect, TLS version, certificate issuer and expiry |
| 3 | **Endpoint discovery** | Homepage links/forms/scripts, `robots.txt`, `sitemap.xml`, common web + API paths (`/api/v1`, `/graphql`, `/swagger`, `/openapi.json`, `/admin`, ...) - and a table of **all requests** made |
| 4 | **Tech/version fingerprint** | nginx, Apache, PHP, IIS, Tomcat, OpenSSL, WordPress, jQuery, Drupal, Joomla, Laravel, Django, React, Angular, Vue, ASP.NET, Express, Cloudflare, AWS + generator meta; versions below current baselines are flagged **OUTDATED** |
| 5 | **Security headers** | 9 headers checked and graded **A-F (score /100)**: HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP, CORP, X-XSS-Protection |
| 6 | **OWASP Top 10 checks** | Passive indicators mapped to A01-A10: broken access control, cryptographic failures, injection surface (parameters/forms), insecure design, misconfiguration (exposed `.env`/`.git`, CORS), outdated components, auth surface, integrity (scripts without SRI), logging/disclosure (`security.txt`), SSRF surface |
| 7 | **Missing-implementation report** | Exact fix list: header lines to add, cookie flags, HTTPS/HSTS, `security.txt` |

Safe by design: `GET`/`OPTIONS`/DNS only. No exploitation, payloads, brute force or login attempts. Findings are indicators - verify manually before reporting.

## Kali Linux usage

```bash
git clone https://github.com/muhammedhaneefba-cmd/vapt-web-api-scanner.git
cd vapt-web-api-scanner

# One target = full recon scan
python3 vapt_scanner.py example.com

# Add certificate-transparency subdomains (crt.sh)
python3 vapt_scanner.py example.com --crtsh

# Save reports / tune speed
python3 vapt_scanner.py example.com -o report.txt
python3 vapt_scanner.py example.com --json -o report.json
python3 vapt_scanner.py example.com --threads 50 --timeout 3

# Skip subdomain enumeration
python3 vapt_scanner.py example.com --no-subdomains
python3 vapt_scanner.py --help
```

## Example output

```text
Target: example.com

== SUBDOMAINS (3) ==
  example.com -> 93.184.215.14
  www.example.com -> 93.184.215.14

== LIVE HOSTS (httpx-style probe) ==
  [200] https://example.com  Example Domain  server=-  1256B 182ms  tech: -
        TLS TLSv1.3, issuer DigiCert Inc, expires in 210 days

== ALL REQUESTS (42) ==
GET       200   182ms    1256B  https://example.com/
...

== SECURITY HEADERS: grade F (0/100) ==
  MISSING Strict-Transport-Security
  MISSING Content-Security-Policy

== OWASP TOP 10 (passive indicators - verify manually) ==
[MEDIUM] A05 Security Misconfiguration: Missing 9 security header(s), grade F
[LOW   ] A09 Logging/Monitoring: No security.txt - add a vulnerability disclosure contact

== MISSING IMPLEMENTATION REPORT (fix list) ==
  - Strict-Transport-Security: max-age=31536000; includeSubDomains
  - Content-Security-Policy: default-src 'self'
  - Publish /.well-known/security.txt with a disclosure contact
```

## Workflow

1. Confirm the target is yours or in scope (e.g. a bug-bounty program).
2. Run one scan; start from **LIVE HOSTS** and **ENDPOINTS FOUND** (your attack surface).
3. Triage **OWASP TOP 10** findings HIGH -> INFO and verify each manually (browser/Burp).
4. Use the **missing-implementation report** as the remediation checklist.
5. Keep evidence: `-o report.txt` or `--json`.

## Disclaimer

For authorised security testing and education only. Only scan systems you own or have written permission to test.
