# NetAutomate: Network Configuration & Operations Automation

> Automated config backups, SNMP/NetFlow health monitoring, and security baseline compliance checks for Cisco and Juniper network fleets.

---

## Overview

NetAutomate automates three core network operations tasks:

1. **Config Backups** — pulls running configs from Cisco (IOS/IOS-XE/IOS-XR) and Juniper (JunOS) devices and saves timestamped backups locally
2. **SNMP Health Monitoring** — polls devices via SNMP to collect CPU load, memory, uptime, and interface counts — flags anomalies automatically
3. **Compliance Checks** — validates device configs against 10 security baseline rules (SSH v2, Telnet disabled, AAA, logging, NTP, etc.) and generates remediation guidance for any misconfigurations

---

## Architecture

```
devices.json (inventory)
        │
        ▼
┌────────────────────────┐
│  netautomate.py        │
│  ├── ConfigBackup      │  → timestamped .cfg files in backups/
│  ├── SNMPMonitor       │  → health metrics + alerts
│  └── ComplianceChecker │  → baseline findings + remediation
└────────────────────────┘
        │
        ▼
  netautomate_report.txt  (human-readable ops report)
  results.json            (machine-readable raw output)

playbooks/
  network_ops.yml         (Ansible: backup + compliance via SSH)
inventory/
  hosts.ini               (Ansible inventory)
```

---

## Security Baseline Rules (10 checks)

| Rule ID | Check | Severity |
|---|---|---|
| B001 | SSH v2 Enabled | Critical |
| B002 | Telnet Disabled | Critical |
| B003 | SNMP Community String Hardened | High |
| B004 | Logging / Syslog Configured | High |
| B005 | NTP Configured | Medium |
| B006 | Login Banner Configured | Medium |
| B007 | AAA Authentication Enabled | High |
| B008 | Password Encryption Enabled | High |
| B009 | CDP/LLDP Restricted on Edge | Low |
| B010 | IP Source Route Disabled | Medium |

---

## Requirements

```bash
pip install -r requirements.txt
```

For real device connectivity (optional):
```bash
pip install netmiko napalm pysnmp
```

---

## Setup

```bash
git clone https://github.com/<your-username>/netautomate.git
cd netautomate
pip install -r requirements.txt
```

Edit `devices.json` with your actual device IPs and credentials.

---

## Usage

### Run all three tasks (backup + SNMP + compliance)
```bash
python netautomate.py
```

### Use your own device inventory
```bash
python netautomate.py --devices devices.json --output report.txt
```

### Skip SNMP polling (no SNMP access)
```bash
python netautomate.py --skip-snmp
```

### Save raw JSON output too
```bash
python netautomate.py --json-out results.json --output report.txt
```

### Run Ansible playbook (real SSH connectivity required)
```bash
ansible-playbook -i inventory/hosts.ini playbooks/network_ops.yml
```

---

## Sample Output

```
======================================================================
  NetAutomate — Network Operations Report
  Generated : 2026-01-15 10:00:00 UTC
  Devices   : 3 total | 3 backed up successfully
  Avg Compliance Score: 80%
======================================================================

BACKUP STATUS
----------------------------------------
  ✓ SUCCESS  core-rtr-01  →  core-rtr-01_20260115_100000.cfg
  ✓ SUCCESS  edge-rtr-02  →  edge-rtr-02_20260115_100001.conf
  ✓ SUCCESS  dist-sw-01   →  dist-sw-01_20260115_100002.cfg

SNMP HEALTH
----------------------------------------
  [OK]       core-rtr-01 (192.168.1.1)   CPU: 23%   Alerts: None
  [WARNING]  edge-rtr-02 (192.168.1.2)   CPU: 78%   Alerts: High CPU: 78%
  [OK]       dist-sw-01 (192.168.1.10)   CPU: 12%   Alerts: None

COMPLIANCE RESULTS
----------------------------------------
  core-rtr-01 (CISCO) — Score: 90% [LOW]
  Passed: 9/10   Failed: 1/10
  Misconfigurations:
    [LOW] B009: CDP/LLDP Restricted
      Fix: Disable CDP on edge interfaces: `no cdp enable`
...
```

---

## Project Structure

```
netautomate/
├── netautomate.py           # Main Python automation engine
├── devices.json             # Device inventory (edit with your fleet)
├── requirements.txt         # Python dependencies
├── README.md                # This file
├── .gitignore               # Protects credentials and backups
├── playbooks/
│   └── network_ops.yml      # Ansible: backup + compliance playbooks
└── inventory/
    └── hosts.ini            # Ansible inventory file
```

---

## Production Notes

In production, replace the simulated config retrieval in `ConfigBackup` with real SSH connectivity using:

```python
# Using Netmiko
from netmiko import ConnectHandler
connection = ConnectHandler(device_type='cisco_ios', host=device['ip'], username='admin', password='secret')
config = connection.send_command('show running-config')
```

Or use **NAPALM** for vendor-agnostic multi-platform support:

```python
from napalm import get_network_driver
driver = get_network_driver('ios')
device = driver(hostname=ip, username='admin', password='secret')
device.open()
config = device.get_config()['running']
```

---

## Author

**Krutika Jagdale**
M.S. Cybersecurity — University of Colorado Denver
CCNA | CompTIA Network+ | AWS Solutions Architect | RHCSA
[LinkedIn](https://www.linkedin.com/) | krutikarajeshjagdale@gmail.com

---

## License

MIT License — free to use, modify, and distribute.
