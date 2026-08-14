# WebSweep

A lightweight, dependency-free web vulnerability scanner written in pure Python. WebSweep checks web applications for common misconfigurations and flaws using the standard library only.

## Features

- **Security header checks** — flags missing HSTS, X-Frame-Options, CSP, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy
- **Cookie flag checks** — detects cookies missing `HttpOnly` and `Secure`
- **Server info disclosure** — surfaces `Server` and `X-Powered-By` headers
- **robots.txt analysis** — reports `Disallow` entries
- **Sensitive file discovery** — concurrent probing for `.env`, `.git/config`, backups, config files, admin panels, and more
- **Reflected XSS detection** — sends payloads and checks for unencoded reflection
- **SQL injection probing** — error-based detection against common database error signatures
- **Path traversal detection** — tests Unix and Windows traversal payloads for file markers
- **Reports** to terminal or to text/JSON files
- Every check can be disabled individually

## Requirements

- Python 3.8+

No external packages required.

## Usage

```
py websweep.py <target-url> [options]
```

### Examples

```bash
# Run all checks
py websweep.py https://example.com

# Faster file discovery with a report
py websweep.py http://10.0.0.8 -t 50 -o report.txt

# Skip slow or noisy checks
py websweep.py http://10.0.0.8 --no-files --no-xss

# JSON report
py websweep.py https://example.com -f json -o report.json

# Route through a proxy (e.g. Burp Suite)
py websweep.py http://10.0.0.8 --proxy http://127.0.0.1:8080
```

### Options

| Option | Description |
| --- | --- |
| `target` | Target URL, e.g. `https://example.com` |
| `-t, --threads` | Max concurrent path probes (default: `20`) |
| `--timeout` | Network timeout in seconds (default: `5.0`) |
| `-f, --format` | Report format: `txt` or `json` (default: `txt`) |
| `-o, --output` | Save report to file |
| `--proxy` | Proxy URL, e.g. `http://127.0.0.1:8080` |
| `-ua, --user-agent` | Custom User-Agent header |
| `--no-headers` | Skip security header checks |
| `--no-cookies` | Skip cookie flag checks |
| `--no-files` | Skip sensitive file discovery |
| `--no-xss` | Skip reflected XSS checks |
| `--no-sqli` | Skip SQL injection checks |
| `--no-traversal` | Skip path traversal checks |
| `-V, --version` | Show version |

## Findings & Severity

Findings are tagged with a severity to help prioritize remediation:

- **HIGH** — sensitive file exposed, reflected XSS, SQL injection, path traversal
- **MEDIUM** — missing HSTS/X-Frame-Options/CSP, backup or admin exposure
- **LOW** — missing MIME/Referrer/Permissions headers, cookie flags, robots.txt entries
- **INFO** — server version disclosure, HSTS over HTTP

## Sample Output

```
[*] Scanning http://10.0.0.8/ ...
[*] Initial response: HTTP 200
[MEDIUM] Missing security header: Clickjacking protection - Missing Clickjacking protection header
[HIGH] Sensitive file or directory exposed - .env (HTTP 200)
[HIGH] Reflected XSS detected - payload reflected in response
[HIGH] SQL injection suspected - error pattern 'sql syntax' with payload 1'

========================================================
WebSweep completed
Findings     : 12
Elapsed time : 2.31s
========================================================
```

## License

MIT License. See [LICENSE](LICENSE).

## Disclaimer

Use WebSweep only against applications you own or have explicit written permission to test. Unauthorized vulnerability scanning may be illegal in your jurisdiction and is against the terms of service of most networks. You are responsible for how you use this tool.
