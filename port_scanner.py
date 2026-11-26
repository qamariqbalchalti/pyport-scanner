#!/usr/bin/env python3
"""
PyPort Scanner
--------------
A beginner-friendly TCP port scanner written in pure Python (no libraries).

It tries to open a TCP connection to a list of ports on ONE target host and
reports which ports are open, together with the well-known service name.

====================================================================
  ETHICAL & LEGAL USE ONLY
  Only scan systems that you own, or systems you have explicit,
  written permission to test. Scanning other people's systems
  without permission can be illegal in your country and can get
  your network access terminated. This tool exists for learning
  how networks and defensive security work.
====================================================================

Author: Qamar Iqbal (Cyber Security Student)
Usage:
    python port_scanner.py                      # scans 127.0.0.1 (your own PC)
    python port_scanner.py 192.168.1.1          # scan a host on your network
    python port_scanner.py scanme.nmap.org      # a host that permits scanning
    python port_scanner.py 127.0.0.1 1-1024     # custom port range
"""

import socket
import sys
import threading
from datetime import datetime

# Well-known TCP ports and the services that usually run on them.
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 993: "IMAPS", 995: "POP3S", 1723: "PPTP",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}

TIMEOUT = 0.5          # seconds to wait for each port
THREADS = 100          # how many ports to check at the same time

open_ports = []
lock = threading.Lock()


def scan_port(target_ip: str, port: int) -> None:
    """Try one TCP connection. If it succeeds, the port is open."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(TIMEOUT)
    try:
        result = sock.connect_ex((target_ip, port))
        if result == 0:
            service = COMMON_PORTS.get(port, "unknown")
            with lock:
                open_ports.append((port, service))
            print(f"  [+] Port {port:<6} OPEN   ({service})")
    except socket.error:
        pass
    finally:
        sock.close()


def parse_ports(spec: str | None) -> list[int]:
    """'1-1024' -> range list. No spec -> the common-ports list."""
    if spec is None:
        return sorted(COMMON_PORTS)
    if "-" in spec:
        start, end = spec.split("-", 1)
        return list(range(int(start), int(end) + 1))
    return [int(p) for p in spec.split(",")]


def main() -> None:
    print("=" * 58)
    print(" PyPort Scanner - by Qamar Iqbal")
    print(" For learning only: scan your OWN systems, or systems")
    print(" you have explicit permission to test.")
    print("=" * 58)

    target = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port_spec = sys.argv[2] if len(sys.argv) > 2 else None

    # Resolve the hostname to an IP address first.
    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        print(f"[!] Could not resolve host: {target}")
        sys.exit(1)

    ports = parse_ports(port_spec)

    print(f"\n Target : {target} ({target_ip})")
    print(f" Ports  : {len(ports)} port(s)")
    print(f" Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    threads = []
    for port in ports:
        t = threading.Thread(target=scan_port, args=(target_ip, port))
        threads.append(t)
        t.start()
        # Keep at most THREADS running at once.
        while threading.active_count() > THREADS:
            pass
    for t in threads:
        t.join()

    print("\n--------------------------------------------------")
    if open_ports:
        print(f" Done. {len(open_ports)} open port(s) found:")
        for port, service in sorted(open_ports):
            print(f"   - {port}/tcp  {service}")
    else:
        print(" Done. No open ports found in the scanned range.")
    print("--------------------------------------------------")
    print(" Defensive tip: every open port is a door. Close the ones")
    print(" you do not need, and keep the rest patched and firewalled.")


if __name__ == "__main__":
    main()
