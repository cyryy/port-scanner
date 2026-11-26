#!/usr/bin/env python3
"""Multithreaded TCP connect port scanner.

For learning and for scanning systems you own or are authorised to test.
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465,
    587, 993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 5985, 6379,
    8000, 8080, 8443, 9200, 27017,
]


@dataclass
class PortResult:
    port: int
    state: str  # "open", "closed" or "filtered"
    service: str
    banner: str | None = None


def parse_ports(spec: str) -> list[int]:
    """Parse "22,80,8000-8100" (or "top") into a sorted list of unique ports."""
    if spec.strip().lower() == "top":
        return list(TOP_PORTS)
    ports: set[int] = set()
    for item in spec.replace(" ", "").split(","):
        if not item:
            continue
        if "-" in item:
            start_s, end_s = item.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(item))
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ValueError("ports must be between 1 and 65535")
    return sorted(ports)


def service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def grab_banner(sock: socket.socket, timeout: float) -> str | None:
    """Read what the service sends first (SSH, FTP, SMTP...). HTTP needs a nudge."""
    sock.settimeout(timeout)
    try:
        data = sock.recv(1024)
        if not data:
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = sock.recv(1024)
    except (socket.timeout, OSError):
        try:
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = sock.recv(1024)
        except (socket.timeout, OSError):
            return None
    text = data.decode("utf-8", errors="replace").strip()
    return text.splitlines()[0][:120] if text else None


def scan_port(ip: str, port: int, timeout: float, banner: bool) -> PortResult:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            code = sock.connect_ex((ip, port))
        except socket.timeout:
            return PortResult(port, "filtered", service_name(port))
        except OSError:
            return PortResult(port, "filtered", service_name(port))
        if code == 0:
            result = PortResult(port, "open", service_name(port))
            if banner:
                result.banner = grab_banner(sock, timeout)
            return result
        # ECONNREFUSED means a host answered with RST; anything else is treated as filtered.
        refused = {111, 10061}
        return PortResult(port, "closed" if code in refused else "filtered", service_name(port))


def scan(ip: str, ports: list[int], timeout: float, workers: int, banner: bool) -> list[PortResult]:
    results: list[PortResult] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(scan_port, ip, p, timeout, banner) for p in ports]
        for fut in as_completed(futures):
            results.append(fut.result())
    return sorted(results, key=lambda r: r.port)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Multithreaded TCP connect port scanner (authorised targets only).",
        epilog="examples:\n  %(prog)s scanme.nmap.org -p top\n  %(prog)s 192.168.1.10 -p 1-1024 --banner --json",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", help="hostname or IP address")
    p.add_argument("-p", "--ports", default="top", help='ports, e.g. "22,80,443", "1-1024" or "top" (default)')
    p.add_argument("-t", "--timeout", type=float, default=1.0, help="per-port timeout in seconds (default 1.0)")
    p.add_argument("-w", "--workers", type=int, default=100, help="concurrent threads (default 100)")
    p.add_argument("-b", "--banner", action="store_true", help="try to grab a service banner from open ports")
    p.add_argument("-a", "--all", action="store_true", help="also show closed and filtered ports")
    p.add_argument("--json", action="store_true", help="print results as JSON")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"error: invalid port specification: {exc}", file=sys.stderr)
        return 2
    try:
        ip = socket.getaddrinfo(args.target, None)[0][4][0]
    except socket.gaierror:
        print(f"error: could not resolve {args.target}", file=sys.stderr)
        return 2

    started = datetime.now(timezone.utc)
    try:
        results = scan(ip, ports, args.timeout, max(1, args.workers), args.banner)
    except KeyboardInterrupt:
        print("\nscan interrupted", file=sys.stderr)
        return 130
    elapsed = (datetime.now(timezone.utc) - started).total_seconds()
    shown = results if args.all else [r for r in results if r.state == "open"]

    if args.json:
        print(json.dumps({
            "target": args.target, "ip": ip, "started": started.isoformat(),
            "seconds": round(elapsed, 2), "ports_scanned": len(ports),
            "results": [asdict(r) for r in shown],
        }, indent=2))
        return 0

    print(f"Scanning {args.target} ({ip}): {len(ports)} ports, {args.workers} threads")
    if not shown:
        print("No open ports found.")
    else:
        print(f"{'PORT':<8}{'STATE':<10}{'SERVICE':<14}BANNER")
        for r in shown:
            print(f"{str(r.port) + '/tcp':<8}{r.state:<10}{r.service:<14}{r.banner or ''}")
    open_count = sum(r.state == "open" for r in results)
    print(f"\nDone in {elapsed:.2f}s: {open_count} open, {len(results) - open_count} closed/filtered.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
