# 🛡️ PyPort Scanner

A beginner-friendly **TCP port scanner** written in pure Python — no libraries to install. It checks which ports are open on a target host and names the service that usually runs on each one.

Built as a learning project by **Qamar Iqbal**, Cyber Security student at COMSATS University Islamabad, while studying how networks work and how defenders find exposed services before attackers do. I post one practical security tip every day on [LinkedIn](https://www.linkedin.com/in/qamar-iqbal-chalti/).

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-green)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

## ⚠️ Ethical & legal use — read this first

> Only scan systems that **you own**, or systems you have **explicit written permission** to test. Scanning other people's systems without permission can be illegal and can get your internet access terminated. This project exists purely for **education and defence** — understanding your own network's exposure.

Good legal practice targets: your own computer (`127.0.0.1`), your home router, a lab VM, or `scanme.nmap.org` (a host provided by the Nmap project that permits scanning).

## ✨ Features

- Pure standard-library Python (`socket` + `threading`) — nothing to install
- Scans a curated list of **well-known ports** by default, or any custom range
- **Multi-threaded** — up to 100 ports checked in parallel, so scans finish fast
- Labels each open port with its usual service (SSH, HTTPS, MySQL, RDP…)
- Ends with a **defensive tip**: every open port is a door — close what you don't need

## 🚀 How to run

```bash
# Scan your own computer (default)
python port_scanner.py

# Scan your home router's well-known ports
python port_scanner.py 192.168.1.1

# Scan a custom port range on your own machine
python port_scanner.py 127.0.0.1 1-1024
```

## 📸 Example output

```
==========================================================
 PyPort Scanner - by Qamar Iqbal
 For learning only: scan your OWN systems, or systems
 you have explicit permission to test.
==========================================================

 Target : 127.0.0.1 (127.0.0.1)
 Ports  : 20 port(s)
 Started: 2026-11-26 21:50:12

  [+] Port 135    OPEN   (unknown)
  [+] Port 445    OPEN   (SMB)

--------------------------------------------------
 Done. 2 open port(s) found:
   - 135/tcp  unknown
   - 445/tcp  SMB
--------------------------------------------------
 Defensive tip: every open port is a door. Close the ones
 you do not need, and keep the rest patched and firewalled.
```

## 🧠 What I learned building this

- How TCP connections actually work (the three-way handshake behind `connect()`)
- Why a simple **connect scan** is the easiest scan to understand — and to detect
- How **threading** turns a slow sequential scan into a fast parallel one
- The defender's view: an open-port list is your **attack surface** — audit it regularly

## 🔭 Ideas to extend it

- UDP scanning
- Banner grabbing to identify the exact service version
- Saving results to a report file
- Comparing two scans to spot newly opened ports

## 📄 License

MIT — free to use, learn from, and improve. Use it responsibly.
