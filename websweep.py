#!/usr/bin/env python3
"""WebSweep - a lightweight, dependency-free web vulnerability scanner for common misconfigurations and flaws."""

import argparse
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

VERSION = "1.0.0"
DEFAULT_USER_AGENT = "WebSweep/%s" % VERSION
BODY_LIMIT = 524288

SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS", "medium"),
    "x-frame-options": ("Clickjacking protection", "medium"),
    "x-content-type-options": ("MIME sniffing protection", "low"),
    "content-security-policy": ("Content-Security-Policy", "medium"),
    "referrer-policy": ("Referrer-Policy", "low"),
    "permissions-policy": ("Permissions-Policy", "low"),
}

COMMON_FILES = [
    ("robots.txt", "low"),
    (".env", "high"),
    (".git/config", "high"),
    (".git/HEAD", "high"),
    ("backup.zip", "medium"),
    ("backup.tar.gz", "medium"),
    ("db.sql", "high"),
    ("config.php", "high"),
    ("config.json", "medium"),
    ("phpinfo.php", "high"),
    ("info.php", "medium"),
    (".htaccess", "low"),
    (".htpasswd", "high"),
    ("web.config", "low"),
    ("wp-config.php.bak", "high"),
    ("README.md", "low"),
    ("admin/", "low"),
    ("admin.php", "low"),
    ("login", "low"),
    ("wp-admin/", "low"),
    ("phpmyadmin/", "medium"),
    ("swagger/", "medium"),
    ("api/", "low"),
]

SQLI_PATTERNS = [
    "sql syntax",
    "mysql_fetch",
    "unclosed quotation mark",
    "you have an error in your sql",
    "warning: mysql",
    "pg_query",
    "postgresql",
    "ora-0",
    "oracle error",
    "microsoft ole db",
    "syntax error",
    "sqlite_error",
]

XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "\"><svg/onload=alert(1)>",
]

TRAVERSAL_PAYLOADS = {
    "../../../../../../etc/passwd": ["root:", "/bin/"],
    "..\\..\\..\\..\\..\\windows\\win.ini": ["[fonts]", "[extensions]"],
}

SQLI_PAYLOADS = [
    "1'",
    '1"',
    "1')",
    "1'--",
    "1' OR '1'='1",
]


def build_opener(proxy):
    if proxy:
        handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy})
    else:
        handler = urllib.request.ProxyHandler({})
    return urllib.request.build_opener(handler)


def http_get(url, timeout, opener, user_agent):
    req = urllib.request.Request(url, headers={"User-Agent": user_agent})
    try:
        resp = opener.open(req, timeout=timeout)
        status = resp.status
        headers = dict(resp.headers.items())
        body = resp.read(BODY_LIMIT)
        final_url = resp.geturl()
        return {"status": status, "headers": headers, "body": body, "url": final_url}
    except urllib.error.HTTPError as exc:
        headers = dict(exc.headers.items())
        try:
            body = exc.read(BODY_LIMIT)
        except OSError:
            body = b""
        return {"status": exc.code, "headers": headers, "body": body, "url": url}
    except (urllib.error.URLError, socket.timeout, OSError):
        return None


def with_param(url, key, value):
    parts = urllib.parse.urlparse(url)
    query = [(k, v) for k, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True) if k != key]
    query.append((key, value))
    return urllib.parse.urlunparse(parts._replace(query=urllib.parse.urlencode(query)))


def add_finding(findings, severity, title, detail=""):
    findings.append({"severity": severity, "title": title, "detail": detail})
    print("[%s] %s %s" % (severity.upper(), title, ("- " + detail) if detail else ""))


def check_headers(findings, response):
    headers = {k.lower(): v for k, v in response["headers"].items()}
    scheme = urllib.parse.urlparse(response["url"]).scheme
    for name, (label, severity) in SECURITY_HEADERS.items():
        if name in headers:
            continue
        detail = "Missing %s header" % label
        if name == "strict-transport-security" and scheme != "https":
            severity = "info"
            detail = "HSTS only applies over HTTPS"
        add_finding(findings, severity, "Missing security header: %s" % label, detail)
    if "server" in headers:
        add_finding(findings, "info", "Server header disclosure", headers["server"])
    if "x-powered-by" in headers:
        add_finding(findings, "low", "X-Powered-By disclosure", headers["x-powered-by"])


def check_cookies(findings, response):
    for value in response["headers"].get("Set-Cookie", "").splitlines():
        lower = value.lower()
        name = value.split(";", 1)[0].split("=", 1)[0]
        if "httponly" not in lower:
            add_finding(findings, "low", "Cookie missing HttpOnly flag", name)
        if "secure" not in lower:
            add_finding(findings, "low", "Cookie missing Secure flag", name)


def check_robots(findings, response, url, timeout, opener, user_agent):
    robots = urllib.parse.urljoin(url, "/robots.txt")
    result = http_get(robots, timeout, opener, user_agent)
    if result and result["status"] == 200 and b"disallow" in result["body"].lower():
        body = result["body"].decode("utf-8", errors="replace")
        lines = [line for line in body.splitlines() if line.lower().startswith("disallow")]
        add_finding(findings, "low", "robots.txt exposes paths", "; ".join(lines) if lines else "")


def check_common_files(findings, url, timeout, opener, user_agent, threads):
    def probe(item):
        path, severity = item
        full = urllib.parse.urljoin(url, path)
        result = http_get(full, timeout, opener, user_agent)
        if not result:
            return None
        if result["status"] in (200, 204):
            return (path, severity, result["status"])
        if result["status"] in (301, 302, 303, 307, 308):
            location = result["headers"].get("Location", "")
            if path.startswith(".") or path.endswith((".env", ".git", ".bak", ".zip", ".sql", ".php")):
                return (path, severity, result["status"])
        return None

    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(probe, item): item for item in COMMON_FILES}
        for future in as_completed(futures):
            outcome = future.result()
            if outcome:
                path, severity, status = outcome
                add_finding(findings, severity, "Sensitive file or directory exposed", "%s (HTTP %d)" % (path, status))


def check_xss(findings, url, timeout, opener, user_agent):
    for payload in XSS_PAYLOADS:
        result = http_get(with_param(url, "q", payload), timeout, opener, user_agent)
        if result and result["status"] == 200 and payload.encode("utf-8", errors="replace") in result["body"]:
            add_finding(findings, "high", "Reflected XSS detected", "payload reflected in response")
            return


def check_sqli(findings, url, timeout, opener, user_agent):
    for payload in SQLI_PAYLOADS:
        result = http_get(with_param(url, "q", payload), timeout, opener, user_agent)
        if not result or result["status"] != 200:
            continue
        body = result["body"].decode("utf-8", errors="replace").lower()
        for pattern in SQLI_PATTERNS:
            if pattern in body:
                add_finding(findings, "high", "SQL injection suspected", "error pattern '%s' with payload %s" % (pattern, payload))
                return


def check_traversal(findings, url, timeout, opener, user_agent):
    for payload, markers in TRAVERSAL_PAYLOADS.items():
        result = http_get(with_param(url, "q", payload), timeout, opener, user_agent)
        if not result or result["status"] != 200:
            continue
        body = result["body"]
        for marker in markers:
            if marker.encode("utf-8", errors="replace") in body:
                add_finding(findings, "high", "Path traversal detected", "marker '%s' present in response" % marker)
                return


def normalize_url(raw):
    raw = raw.strip()
    if "://" not in raw:
        raw = "http://" + raw
    parts = urllib.parse.urlparse(raw)
    path = parts.path.rstrip("/") + "/" if parts.path else "/"
    return urllib.parse.urlunparse((parts.scheme, parts.netloc, path, "", "", ""))


def write_txt(target, findings, started, elapsed):
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    sorted_findings = sorted(findings, key=lambda f: order.get(f["severity"], 4))
    lines = [
        "=" * 56,
        "WebSweep Report",
        "Target: %s" % target,
        "Generated: %s" % started.strftime("%Y-%m-%d %H:%M:%S"),
        "Findings: %d" % len(findings),
        "Elapsed: %.2fs" % elapsed,
        "=" * 56,
    ]
    for f in sorted_findings:
        lines.append("[%s] %s" % (f["severity"].upper(), f["title"]))
        if f["detail"]:
            lines.append("       %s" % f["detail"])
    lines.append("=" * 56)
    return "\n".join(lines)


def write_json(target, findings, started, elapsed):
    return json.dumps({
        "tool": "websweep",
        "version": VERSION,
        "target": target,
        "started": started.isoformat(timespec="seconds"),
        "elapsed_seconds": round(elapsed, 2),
        "findings": findings,
    }, indent=2)


def save_output(text, output):
    if not output:
        return None
    os.makedirs(os.path.dirname(os.path.abspath(output)), exist_ok=True)
    with open(output, "w", encoding="utf-8") as f:
        f.write(text)
    return output


def build_parser():
    parser = argparse.ArgumentParser(
        prog="websweep",
        description="Lightweight web vulnerability scanner for common misconfigurations and application flaws.",
        epilog="examples:\n"
        "  py websweep.py https://example.com\n"
        "  py websweep.py http://10.0.0.8 -t 50 -o report.txt\n"
        "  py websweep.py http://10.0.0.8 --no-files --no-xss\n"
        "  py websweep.py https://example.com -f json -o report.json",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target", help="target URL, e.g. https://example.com")
    parser.add_argument("-t", "--threads", type=int, default=20, help="max concurrent path probes (default: 20)")
    parser.add_argument("--timeout", type=float, default=5.0, help="network timeout in seconds (default: 5.0)")
    parser.add_argument("-f", "--format", choices=["txt", "json"], default="txt", help="report format (default: txt)")
    parser.add_argument("-o", "--output", help="save report to this file")
    parser.add_argument("--proxy", help="proxy URL, e.g. http://127.0.0.1:8080")
    parser.add_argument("-ua", "--user-agent", default=DEFAULT_USER_AGENT, help="custom User-Agent header")
    parser.add_argument("--no-headers", action="store_true", help="skip security header checks")
    parser.add_argument("--no-cookies", action="store_true", help="skip cookie flag checks")
    parser.add_argument("--no-files", action="store_true", help="skip sensitive file discovery")
    parser.add_argument("--no-xss", action="store_true", help="skip reflected XSS checks")
    parser.add_argument("--no-sqli", action="store_true", help="skip SQL injection checks")
    parser.add_argument("--no-traversal", action="store_true", help="skip path traversal checks")
    parser.add_argument("-V", "--version", action="version", version="%(prog)s " + VERSION)
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    if args.threads < 1:
        parser.error("threads must be at least 1")

    url = normalize_url(args.target)
    started = datetime.now()
    start_time = time.time()
    opener = build_opener(args.proxy)

    print("[*] Scanning %s ..." % url)
    probe = http_get(url, args.timeout, opener, args.user_agent)
    if not probe:
        sys.exit("error: unable to reach target: %s" % url)
    print("[*] Initial response: HTTP %d" % probe["status"])

    findings = []

    if not args.no_headers:
        check_headers(findings, probe)
    if not args.no_cookies:
        check_cookies(findings, probe)
    if not args.no_headers:
        check_robots(findings, probe, url, args.timeout, opener, args.user_agent)
    if not args.no_files:
        check_common_files(findings, url, args.timeout, opener, args.user_agent, args.threads)
    if not args.no_xss:
        check_xss(findings, url, args.timeout, opener, args.user_agent)
    if not args.no_sqli:
        check_sqli(findings, url, args.timeout, opener, args.user_agent)
    if not args.no_traversal:
        check_traversal(findings, url, args.timeout, opener, args.user_agent)

    elapsed = time.time() - start_time

    if args.format == "json":
        report = write_json(url, findings, started, elapsed)
    else:
        report = write_txt(url, findings, started, elapsed)

    saved = save_output(report, args.output)

    print("\n" + "=" * 56)
    print("WebSweep completed")
    print("Findings     : %d" % len(findings))
    print("Elapsed time : %.2fs" % elapsed)
    if saved:
        print("Report saved : %s" % saved)
    print("=" * 56)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted by user.")
        sys.exit(130)
    except ValueError as exc:
        sys.exit("error: %s" % exc)
