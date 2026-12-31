#!/usr/bin/env python3
"""Log File Analyzer - see how search bots crawl a site from its access logs.

Designed by Asad Sharif
"""
import argparse
import csv
import gzip
import re
import socket
import sys
from collections import Counter, defaultdict
from datetime import datetime
from urllib.parse import urlsplit

LINE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)(?: "(?P<ref>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?'
)
BOTS = {
    "googlebot": (re.compile(r"googlebot", re.I), (".googlebot.com", ".google.com")),
    "bingbot": (re.compile(r"bingbot", re.I), (".search.msn.com",)),
}


def parse_line(line):
    """Parse one Apache/Nginx combined-format line, or return None."""
    m = LINE.match(line)
    if not m:
        return None
    parts = m["request"].split()
    if len(parts) < 2:
        return None
    try:
        when = datetime.strptime(m["time"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    return {"ip": m["ip"], "date": when.date().isoformat(), "method": parts[0],
            "url": parts[1], "status": int(m["status"]), "ua": m["ua"] or ""}


def read_lines(paths):
    for path in paths:
        opener = gzip.open if str(path).endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            yield from f


def verify_ip(ip, suffixes):
    """Reverse DNS, then forward DNS: the check Google and Bing document."""
    try:
        host = socket.gethostbyaddr(ip)[0].rstrip(".").lower()
        if not host.endswith(suffixes):
            return False
        return ip in {info[4][0] for info in socket.getaddrinfo(host, None)}
    except OSError:
        return False


def section(url):
    """First folder of a URL path, e.g. /blog/post -> /blog/."""
    parts = urlsplit(url).path.split("/")
    return f"/{parts[1]}/" if len(parts) > 2 else "/"


def analyze(lines, bot="googlebot", verify=False, verifier=verify_ip):
    pattern, suffixes = BOTS[bot]
    report = {"parsed": 0, "skipped": 0, "hits": 0, "fake": 0, "statuses": Counter(),
              "days": Counter(), "sections": Counter(), "parameter_hits": 0,
              "urls": defaultdict(lambda: {"hits": 0, "statuses": Counter(), "last": ""})}
    checked = {}
    for line in lines:
        if not line.strip():
            continue
        hit = parse_line(line)
        if not hit:
            report["skipped"] += 1
            continue
        report["parsed"] += 1
        if not pattern.search(hit["ua"]):
            continue
        if verify:
            if hit["ip"] not in checked:
                checked[hit["ip"]] = verifier(hit["ip"], suffixes)
            if not checked[hit["ip"]]:
                report["fake"] += 1
                continue
        report["hits"] += 1
        report["statuses"][hit["status"]] += 1
        report["days"][hit["date"]] += 1
        report["sections"][section(hit["url"])] += 1
        report["parameter_hits"] += "?" in hit["url"]
        row = report["urls"][hit["url"]]
        row["hits"] += 1
        row["statuses"][hit["status"]] += 1
        row["last"] = max(row["last"], hit["date"])
    return report


def write_csv(report, path):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["url", "hits", "statuses", "last_crawled"])
        for url, row in sorted(report["urls"].items(), key=lambda x: (-x[1]["hits"], x[0])):
            codes = " ".join(f"{code}:{n}" for code, n in sorted(row["statuses"].items()))
            safe = "'" + url if url.startswith(("=", "+", "-", "@")) else url
            w.writerow([safe, row["hits"], codes, row["last"]])


def print_summary(report, bot, top):
    total = report["hits"]
    print(f"Lines parsed: {report['parsed']}  unreadable: {report['skipped']}")
    print(f"{bot} hits: {total}  unique URLs: {len(report['urls'])}")
    if report["fake"]:
        print(f"Unverified {bot} hits ignored: {report['fake']}")
    if not total:
        return

    def share(n):
        return f"{n:>7}  {n / total:6.1%}"

    print("\nStatus codes")
    for code, n in sorted(report["statuses"].items()):
        print(f"  {code}  {share(n)}")
    print(f"\nURLs with parameters: {share(report['parameter_hits']).strip()}")
    print("\nTop sections")
    for name, n in report["sections"].most_common(top):
        print(f"  {share(n)}  {name}")
    print("\nHits per day")
    for day, n in sorted(report["days"].items()):
        print(f"  {day}  {n}")
    errors = [(sum(n for c, n in r["statuses"].items() if c >= 400), u)
              for u, r in report["urls"].items()]
    errors = sorted((e for e in errors if e[0]), key=lambda e: (-e[0], e[1]))[:top]
    if errors:
        print("\nMost crawled error URLs")
        for n, url in errors:
            print(f"  {n:>7}  {url}")


def main():
    p = argparse.ArgumentParser(description="Analyze search bot activity in access logs.")
    p.add_argument("logs", nargs="+", help="access log files (.gz supported)")
    p.add_argument("--bot", choices=sorted(BOTS), default="googlebot")
    p.add_argument("--verify", action="store_true", help="confirm bot IPs through DNS (slower)")
    p.add_argument("--top", type=int, default=10)
    p.add_argument("-o", "--output", default="crawl_report.csv")
    args = p.parse_args()
    try:
        report = analyze(read_lines(args.logs), args.bot, args.verify)
    except OSError as exc:
        sys.exit(f"Cannot read log: {exc}")
    print_summary(report, args.bot, args.top)
    write_csv(report, args.output)
    print(f"\nReport saved to {args.output}")


if __name__ == "__main__":
    main()
