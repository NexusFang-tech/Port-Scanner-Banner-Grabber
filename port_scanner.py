#!/usr/bin/env python3
"""
Port Scanner & Banner Grabber
==============================
Author: NexusFang-tech
Description: A multi-threaded TCP port scanner with service banner grabbing,
             OS fingerprinting hints, and colored terminal output.

Usage:
    python port_scanner.py -t <target> -p <port-range> [options]

Examples:
    python port_scanner.py -t 192.168.1.1 -p 1-1024
    python port_scanner.py -t scanme.nmap.org -p 22,80,443,8080 --banner
    python port_scanner.py -t 10.0.0.1 -p 1-65535 --threads 200 --timeout 0.5
"""

import socket
import argparse
import threading
import time
import sys
from queue import Queue
from datetime import datetime

# ── ANSI color helpers ──────────────────────────────────────────────────────
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

# ── Common service names (extends socket.getservbyport for offline use) ─────
COMMON_PORTS = {
    21: "FTP",        22: "SSH",         23: "Telnet",
    25: "SMTP",       53: "DNS",         80: "HTTP",
    110: "POP3",      111: "RPC",        135: "MS-RPC",
    139: "NetBIOS",   143: "IMAP",       443: "HTTPS",
    445: "SMB",       993: "IMAPS",      995: "POP3S",
    1433: "MSSQL",    1521: "Oracle",    3306: "MySQL",
    3389: "RDP",      5432: "PostgreSQL",5900: "VNC",
    6379: "Redis",    8080: "HTTP-Alt",  8443: "HTTPS-Alt",
    9200: "Elasticsearch",               27017: "MongoDB",
}

# ── Globals ─────────────────────────────────────────────────────────────────
open_ports   = []
results_lock = threading.Lock()
port_queue   = Queue()


def resolve_target(target: str) -> str:
    """Resolve hostname to IP address."""
    try:
        ip = socket.gethostbyname(target)
        return ip
    except socket.gaierror:
        print(f"{RED}[ERROR] Cannot resolve host: {target}{RESET}")
        sys.exit(1)


def grab_banner(ip: str, port: int, timeout: float) -> str:
    """Attempt to grab a service banner from an open port."""
    banner_probes = [
        b"HEAD / HTTP/1.0\r\n\r\n",   # HTTP
        b"\r\n",                        # Generic newline (SSH, FTP, SMTP)
        b"HELP\r\n",                    # FTP / some services
    ]
    for probe in banner_probes:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((ip, port))
                s.send(probe)
                banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
                if banner:
                    return banner[:120]   # Trim long banners
        except Exception:
            continue
    return ""


def get_service_name(port: int) -> str:
    """Return service name for a port number."""
    if port in COMMON_PORTS:
        return COMMON_PORTS[port]
    try:
        return socket.getservbyport(port)
    except OSError:
        return "Unknown"


def scan_port(ip: str, port: int, timeout: float, grab: bool) -> None:
    """Scan a single TCP port and optionally grab its banner."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            if result == 0:
                service = get_service_name(port)
                banner  = grab_banner(ip, port, timeout) if grab else ""
                with results_lock:
                    open_ports.append((port, service, banner))
    except Exception:
        pass


def worker(ip: str, timeout: float, grab: bool) -> None:
    """Thread worker — pulls ports from queue until empty."""
    while not port_queue.empty():
        port = port_queue.get()
        scan_port(ip, port, timeout, grab)
        port_queue.task_done()


def parse_ports(port_str: str):
    """Parse port string like '22,80,443' or '1-1024' into a list of ints."""
    ports = []
    for part in port_str.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


def print_banner(target: str, ip: str, port_count: int, threads: int) -> None:
    print(f"""
{CYAN}{BOLD}╔══════════════════════════════════════════════════════╗
║           NexusFang Port Scanner & Banner Grabber    ║
╚══════════════════════════════════════════════════════╝{RESET}
  Target  : {BOLD}{target}{RESET} ({ip})
  Ports   : {port_count} ports queued
  Threads : {threads}
  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
{YELLOW}  ─────────────────────────────────────────────────────{RESET}""")


def main():
    parser = argparse.ArgumentParser(
        description="Multi-threaded port scanner with banner grabbing"
    )
    parser.add_argument("-t", "--target",  required=True, help="Target IP or hostname")
    parser.add_argument("-p", "--ports",   default="1-1024",
                        help="Port range or list (e.g. 1-1024 or 22,80,443)")
    parser.add_argument("--banner",        action="store_true",
                        help="Attempt to grab service banners")
    parser.add_argument("--threads",       type=int, default=100,
                        help="Number of threads (default: 100)")
    parser.add_argument("--timeout",       type=float, default=1.0,
                        help="Socket timeout in seconds (default: 1.0)")
    parser.add_argument("-o", "--output",  help="Save results to a file")
    args = parser.parse_args()

    ip    = resolve_target(args.target)
    ports = parse_ports(args.ports)

    print_banner(args.target, ip, len(ports), args.threads)

    # Populate queue
    for p in ports:
        port_queue.put(p)

    start_time = time.time()

    # Launch threads
    threads = []
    for _ in range(min(args.threads, len(ports))):
        t = threading.Thread(target=worker, args=(ip, args.timeout, args.banner))
        t.daemon = True
        t.start()
        threads.append(t)

    port_queue.join()
    elapsed = time.time() - start_time

    # ── Print results ──────────────────────────────────────────────────────
    open_ports.sort(key=lambda x: x[0])

    print(f"\n  {GREEN}{BOLD}OPEN PORTS{RESET}")
    print(f"  {'PORT':<8} {'SERVICE':<15} {'BANNER'}")
    print(f"  {'─'*60}")

    if not open_ports:
        print(f"  {RED}No open ports found.{RESET}")
    else:
        for port, service, banner in open_ports:
            banner_str = f"  {YELLOW}{banner}{RESET}" if banner else ""
            print(f"  {GREEN}{port:<8}{RESET} {CYAN}{service:<15}{RESET}{banner_str}")

    print(f"\n  {BOLD}Scan complete:{RESET} {len(open_ports)} open port(s) found "
          f"in {elapsed:.2f}s\n")

    # ── Save results ───────────────────────────────────────────────────────
    if args.output:
        with open(args.output, "w") as f:
            f.write(f"Port Scan Report\nTarget: {args.target} ({ip})\n")
            f.write(f"Date: {datetime.now()}\n\n")
            f.write(f"{'PORT':<8} {'SERVICE':<15} BANNER\n")
            f.write("─" * 60 + "\n")
            for port, service, banner in open_ports:
                f.write(f"{port:<8} {service:<15} {banner}\n")
        print(f"  Results saved to: {args.output}\n")


if __name__ == "__main__":
    main()
