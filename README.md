# vapt-web-api-scanner

Authorized web/API security header scanner written in Python (standard library only, no dependencies).

It makes one normal GET request to a URL you own or are explicitly authorized to test and reports:

- Missing security headers: `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`
- Non-HTTPS final URL
- Information-leaking headers (`Server`, `X-Powered-By`, `X-AspNet-Version`)
- Risky CORS (`Access-Control-Allow-Origin: *` with credentials)
- Cookies missing `Secure`, `HttpOnly` or `SameSite` flags

## Usage

Requires Python 3.8+.

```bash
git clone https://github.com/muhammedhaneefba-cmd/vapt-web-api-scanner.git
cd vapt-web-api-scanner
python3 vapt_scanner.py https://example.com
```

Options:

```bash
python3 vapt_scanner.py https://example.com --json      # JSON output
python3 vapt_scanner.py https://example.com --timeout 5 # request timeout (seconds)
python3 vapt_scanner.py --help
```

Example output:

```text
https://example.com/  HTTP 200
[INFO  ] Strict-Transport-Security: max-age=31536000
[MEDIUM] Content-Security-Policy: Missing. Mitigates XSS / injection impact.
```

## Disclaimer

For authorized security testing and education only. Only scan systems you own or have written permission to test.
