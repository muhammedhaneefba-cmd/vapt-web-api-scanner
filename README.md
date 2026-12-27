# vapt-web-api-scanner

**Mini bug-hunting setup for beginners** - one target in, fast results out.
Python 3 standard library only: nothing to install, no `pip` needed.

Give it a single domain or URL and it will, in seconds (20 threads):

1. **Discover endpoints** - links, forms and scripts from the homepage, `robots.txt`, `sitemap.xml`, plus common web + API paths (`/api`, `/api/v1`, `/graphql`, `/swagger`, `/openapi.json`, `/login`, `/admin`, ...)
2. **Show ALL requests** - every request it made: method, status code, response time, size and URL
3. **Web checks** - HTTPS, security headers (HSTS, CSP, X-Frame-Options, ...), cookie flags (`Secure`/`HttpOnly`/`SameSite`), info-leaking headers, exposed files (`.env`, `.git/HEAD`, `phpinfo.php`)
4. **API checks** - API docs/OpenAPI/GraphQL exposure, CORS (wildcard + credentials), allowed methods via `OPTIONS` (flags `PUT`/`DELETE`/`TRACE`)

Safe `GET`/`OPTIONS` requests only. No exploitation, no brute force, no login attempts.

## Kali Linux usage

```bash
# 1. Clone
 git clone https://github.com/muhammedhaneefba-cmd/vapt-web-api-scanner.git
cd vapt-web-api-scanner

# 2. Run - one target is all you need (domain or full URL)
python3 vapt_scanner.py example.com

# ...or just run it and type the target when asked
python3 vapt_scanner.py
```


Useful options:

```bash
python3 vapt_scanner.py example.com --json            # JSON report
python3 vapt_scanner.py example.com -o report.txt     # save report to a file
python3 vapt_scanner.py example.com --threads 30      # faster (more threads)
python3 vapt_scanner.py example.com --timeout 3       # give up sooner per request
python3 vapt_scanner.py --help
```

## Example output

```text
Target: https://example.com   (2.41s, 48 requests)

== ALL REQUESTS ==
GET       200   182ms   1256B  https://example.com/
GET       200    95ms    110B  https://example.com/robots.txt
GET       404    88ms      0B  https://example.com/api
OPTIONS   200    90ms      0B  https://example.com/
...

== ENDPOINTS FOUND (3) ==
  https://example.com/
  https://example.com/robots.txt

== FINDINGS (web + API) ==
[MEDIUM] Content-Security-Policy: Missing - Mitigates XSS impact
[MEDIUM] Strict-Transport-Security: Missing - Enforces HTTPS (HSTS)
[INFO  ] Methods: /: GET, HEAD, OPTIONS
```

## Beginner workflow

1. Pick a target you own or a bug-bounty program that allows testing.
2. Run the scanner and read **ENDPOINTS FOUND** - that is your attack surface.
3. Work through **FINDINGS** from HIGH to LOW, then verify each one manually in the browser / Burp Suite before reporting.
4. Save evidence with `-o report.txt` or `--json`.

## Disclaimer

For authorized security testing and education only. Only scan systems you own or have written permission to test (e.g. an in-scope bug-bounty target).
