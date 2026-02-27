# 🔴 Port Scanner & Banner Grabber

A fast, multi-threaded TCP port scanner with service detection and banner grabbing — built for educational use and authorized penetration testing engagements.

## Features
- Multi-threaded scanning (configurable thread count)
- Service name resolution (built-in + socket fallback)
- Banner grabbing with multiple protocol probes
- Colored terminal output
- CSV/text report export
- Supports IP addresses and hostnames

## Usage

```bash
# Basic scan (ports 1-1024)
python port_scanner.py -t 192.168.1.1

# Custom port range
python port_scanner.py -t 192.168.1.1 -p 1-65535

# Specific ports with banner grabbing
python port_scanner.py -t scanme.nmap.org -p 22,80,443,8080 --banner

# High-speed scan with more threads
python port_scanner.py -t 10.0.0.1 -p 1-1024 --threads 200 --timeout 0.5

# Save results to file
python port_scanner.py -t 192.168.1.1 -p 1-1024 --banner -o results.txt
```

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `-t` | Target IP or hostname | Required |
| `-p` | Port range or comma-separated list | `1-1024` |
| `--banner` | Enable banner grabbing | Off |
| `--threads` | Number of concurrent threads | `100` |
| `--timeout` | Socket timeout (seconds) | `1.0` |
| `-o` | Output file path | None |

## Requirements
```
Python 3.7+  (standard library only — no pip install needed)
```

## ⚠️ Legal Notice
This tool is intended for **authorized testing only**. Only scan systems you own or have explicit written permission to test. Unauthorized port scanning may be illegal in your jurisdiction.

## Skills Demonstrated
- Socket programming & TCP/IP fundamentals
- Multi-threading with `threading` and `Queue`
- Service fingerprinting & banner analysis
- Argparse CLI design
- Offensive recon techniques
