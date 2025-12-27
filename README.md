# MDS-Suite: Mobile Defense System (v1.1)

![Status](https://img.shields.io/badge/Status-Operational-green) ![Version](https://img.shields.io/badge/Version-1.1-blue) ![Python](https://img.shields.io/badge/Python-3.10%2B-yellow) ![License](https://img.shields.io/badge/License-Proprietary%2FConfidential-red)

**MDS-Suite** (Mobile Defense System) is a comprehensive cyber defense framework designed for **SIGINT**, **Forensics**, and **Threat Hunting** on mobile environments. It combines defensive capabilities (Deep Packet Inspection, Memory Forensics, Device Hardening) with an integrated **Red Team** module for active security validation.

---

## 🏗️ Architecture

The system is built on a modular architecture orchestrated by a central CLI (`main_defense.py`).

```mermaid
graph TD
    CLI[main_defense.py] -->|Orchestrates| Net[NetSentinel]
    CLI -->|Orchestrates| Audit[DeviceAuditor]
    CLI -->|Orchestrates| C2[C2Hunter]
    CLI -->|Orchestrates| Mem[MemForensics]
    CLI -->|Orchestrates| Red[RedTeam]

    Net -->|SIGINT| Traffic[Network Traffic]
    Audit -->|ADB| Device[Mobile Device]
    C2 -->|Analyse| Logs[Firewall/Pcap Logs]
    Mem -->|Forensics| RAM[Memory Dump]
    Red -->|Attack| Target[Target Infrastructure]
```

## 🚀 Key Features

### 🛡️ Defensive Modules
*   **NetSentinel (SIGINT):** Real-time detection of Zero-Click exploits, Binary SMS, and malicious WAP Push messages. Supports live monitoring and PCAP analysis.
*   **DeviceAuditor (Hardening):** Automated ADB-based forensic audit. Checks `dm-verity`, SELinux status, hidden root binaries, and dangerous app permissions.
*   **C2Hunter (Threat Hunting):** Statistical analysis of network logs to detect Command & Control (C2) beaconing patterns using Jitter and Delta-T heuristics.
*   **MemForensics (Deep Dive):** Integrated wrapper for **Volatility 3** to detect kernel hooks, hidden processes (DKOM), and rootkits in RAM dumps.

### ⚔️ Offensive Module (Red Team)
*   **Active Verification:** Simulates real-world attacks to validate defensive measures.
    *   **Recon:** Port scanning and banner grabbing.
    *   **Exploit Simulation:** Injection of specific Threat Signatures (Pegasus PDU, Malformed packets) to test NetSentinel.
    *   **Beacon Simulation:** Generates synthetic C2 traffic to test C2Hunter.
    *   **Bait Planting:** Attempts to plant files with insecure permissions to test DeviceAuditor.

---

## 🛠️ Installation & Prerequisites

### System Requirements
*   **OS:** Windows 10/11, Linux (Debian/Kali), or macOS.
*   **Python:** 3.10 or higher.
*   **Drivers:** minimal ADB drivers installed.

### Dependencies
Install the required Python libraries:

```bash
pip install pandas numpy scapy
```

*Optional Tools:*
*   **ADB Platform Tools:** Required for `audit` and `verify` modules.
*   **Volatility 3:** Required for `forensics` module.
*   **Npcap (Windows):** Required for packet injection in `verify` module.

---

## 📖 Usage Guide

All operations are managed through the `main_defense.py` CLI.

### 1. Case Management
Start every operation by defining a Case ID. Evidence is automatically saved to `evidence/{CASE_ID}/`.

```bash
# General Syntax
python main_defense.py <MODULE> [OPTIONS] --case-id <NAME>
```

### 2. Network Defense (NetSentinel)
Monitor network traffic for threats.

```bash
# Live Monitoring (Select Interface Interactivaly or specify -i)
python main_defense.py network -i Wi-Fi

# Analyze Offline PCAP
python main_defense.py network -f capture.pcap
```

### 3. Device Audit (DeviceAuditor)
Perform a physical security audit of a connected Android device.

```bash
# Requires USB Debugging enabled
python main_defense.py audit --case-id TARGET_01
```

### 4. C2 Threat Hunting (C2Hunter)
Analyze firewall or proxy logs for beaconing behavior.

```bash
# Analyze CSV logs
python main_defense.py c2 firewall_logs.csv
```

### 5. Memory Forensics (MemForensics)
Analyze a RAM dump image.

```bash
# Check for Direct Kernel Object Manipulation (DKOM)
python main_defense.py forensics memory_dump.mem --check dkom
```

### 6. Red Team Verification (New!)
Validate your defenses by simulating attacks.

```bash
# Full Validation Suite
python main_defense.py verify <TARGET_IP> --test all

# Specific Tests
python main_defense.py verify <TARGET_IP> --test c2      # Test Beacon detection
python main_defense.py verify <TARGET_IP> --test flood   # Test DoS resilience
```

---

## 📂 Project Structure

```text
C:\dev\ngrok\
├── mds_suite/              # Source Code
│   ├── main_defense.py     # Main CLI Entry Point
│   ├── net_sentinel.py     # Network Analysis Module
│   ├── device_auditor.py   # ADB Forensics Module
│   ├── c2_hunter.py        # C2 Detection Module
│   ├── mem_forensics.py    # Volatility Wrapper
│   └── red_team.py         # Offensive Validation Module
├── evidence/               # Output Directory for Case Data
├── requirements.txt        # Dependency List
└── README.md               # This File
```

---

## ⚠️ Legal Disclaimer

**MDS-Suite** is intended for **authorized defensive and educational purposes only**. The Red Team module includes capabilities that simulate malicious behavior. 
*   **DO NOT** use this tool on networks or devices you do not own or have explicit permission to test.
*   The authors are not responsible for any misuse or damage caused by this software.

---
*Developed for Advanced Mobile Security Operations.*
