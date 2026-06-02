"""
NetAutomate: Network Configuration & Operations Automation
==========================================================
Automates network device config backups, SNMP/NetFlow health monitoring,
and compliance checks against security baselines for Cisco and Juniper fleets.

Author : Krutika Jagdale
License: MIT
"""

import os
import json
import time
import socket
import argparse
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Optional

try:
    from pysnmp.hlapi import (
        getCmd, SnmpEngine, CommunityData, UdpTransportTarget,
        ContextData, ObjectType, ObjectIdentity
    )
    SNMP_AVAILABLE = True
except ImportError:
    SNMP_AVAILABLE = False

# ─────────────────────────────────────────────────────────────────────────────
# Device inventory — edit this or load from devices.json
# ─────────────────────────────────────────────────────────────────────────────
SAMPLE_DEVICES = [
    {
        "hostname": "core-rtr-01",
        "ip": "192.168.1.1",
        "vendor": "cisco",
        "os": "ios-xe",
        "snmp_community": "public",
        "role": "core_router"
    },
    {
        "hostname": "edge-rtr-02",
        "ip": "192.168.1.2",
        "vendor": "juniper",
        "os": "junos",
        "snmp_community": "public",
        "role": "edge_router"
    },
    {
        "hostname": "dist-sw-01",
        "ip": "192.168.1.10",
        "vendor": "cisco",
        "os": "ios",
        "snmp_community": "public",
        "role": "distribution_switch"
    },
]

# ─────────────────────────────────────────────────────────────────────────────
# Security baseline rules — what to check in each config
# ─────────────────────────────────────────────────────────────────────────────
BASELINE_RULES = [
    {
        "id": "B001",
        "name": "SSH v2 Enabled",
        "severity": "critical",
        "check_type": "contains",
        "cisco_pattern": "ip ssh version 2",
        "juniper_pattern": "ssh protocol-version v2",
        "remediation": "Enable SSH v2: `ip ssh version 2` (Cisco) or set protocol-version v2 under [edit system services ssh]"
    },
    {
        "id": "B002",
        "name": "Telnet Disabled",
        "severity": "critical",
        "check_type": "not_contains",
        "cisco_pattern": "transport input telnet",
        "juniper_pattern": "telnet",
        "remediation": "Disable Telnet on all VTY lines. Use `transport input ssh` only."
    },
    {
        "id": "B003",
        "name": "SNMP v3 or Community String Hardened",
        "severity": "high",
        "check_type": "not_contains",
        "cisco_pattern": "snmp-server community public",
        "juniper_pattern": "community public",
        "remediation": "Replace default SNMP community 'public' with a complex string or migrate to SNMPv3."
    },
    {
        "id": "B004",
        "name": "Logging Enabled",
        "severity": "high",
        "check_type": "contains",
        "cisco_pattern": "logging",
        "juniper_pattern": "syslog",
        "remediation": "Configure centralized syslog: `logging host <SIEM_IP>` (Cisco) or set syslog host (Juniper)."
    },
    {
        "id": "B005",
        "name": "NTP Configured",
        "severity": "medium",
        "check_type": "contains",
        "cisco_pattern": "ntp server",
        "juniper_pattern": "ntp server",
        "remediation": "Configure NTP: `ntp server <NTP_IP>` to ensure accurate timestamps for forensics."
    },
    {
        "id": "B006",
        "name": "Banner Login Configured",
        "severity": "medium",
        "check_type": "contains",
        "cisco_pattern": "banner login",
        "juniper_pattern": "login message",
        "remediation": "Add login banner: `banner login ^Authorized access only^` (Cisco) or set login message (Juniper)."
    },
    {
        "id": "B007",
        "name": "AAA Authentication Enabled",
        "severity": "high",
        "check_type": "contains",
        "cisco_pattern": "aaa new-model",
        "juniper_pattern": "authentication-order",
        "remediation": "Enable AAA: `aaa new-model` and configure RADIUS/TACACS+ authentication."
    },
    {
        "id": "B008",
        "name": "Password Encryption Enabled",
        "severity": "high",
        "check_type": "contains",
        "cisco_pattern": "service password-encryption",
        "juniper_pattern": "encrypted-password",
        "remediation": "Enable password encryption: `service password-encryption` (Cisco)."
    },
    {
        "id": "B009",
        "name": "CDP/LLDP Restricted",
        "severity": "low",
        "check_type": "not_contains",
        "cisco_pattern": "cdp run",
        "juniper_pattern": "lldp",
        "remediation": "Disable CDP globally or restrict to internal interfaces only: `no cdp run` on edge devices."
    },
    {
        "id": "B010",
        "name": "IP Source Route Disabled",
        "severity": "medium",
        "check_type": "not_contains",
        "cisco_pattern": "ip source-route",
        "juniper_pattern": "source-route",
        "remediation": "Disable IP source routing: `no ip source-route` (Cisco)."
    },
]

# ─────────────────────────────────────────────────────────────────────────────
# SNMP OIDs for health monitoring
# ─────────────────────────────────────────────────────────────────────────────
SNMP_OIDS = {
    "sysDescr":    "1.3.6.1.2.1.1.1.0",
    "sysUpTime":   "1.3.6.1.2.1.1.3.0",
    "sysName":     "1.3.6.1.2.1.1.5.0",
    "ifNumber":    "1.3.6.1.2.1.2.1.0",
    "cpuLoad1m":   "1.3.6.1.4.1.9.2.1.57.0",   # Cisco CPU 1-min avg
    "memFree":     "1.3.6.1.4.1.9.2.1.8.0",     # Cisco free memory
}


# ─────────────────────────────────────────────────────────────────────────────
# Config backup engine
# ─────────────────────────────────────────────────────────────────────────────
class ConfigBackup:
    """Simulates config backup via SSH for Cisco and Juniper devices.
    In production, use Netmiko or NAPALM for real SSH connectivity."""

    def __init__(self, backup_dir: str = "backups"):
        self.backup_dir = Path(backup_dir)
        self.backup_dir.mkdir(parents=True, exist_ok=True)

    def _get_cisco_config(self, device: dict) -> str:
        """Simulate Cisco config retrieval (replace with Netmiko in production)."""
        return f"""! Simulated config for {device['hostname']} ({device['ip']})
! Generated: {datetime.utcnow().isoformat()}
hostname {device['hostname']}
!
ip ssh version 2
no ip source-route
!
aaa new-model
aaa authentication login default group tacacs+ local
!
service password-encryption
!
logging 10.0.0.100
logging buffered 16384
!
ntp server 10.0.0.200
!
banner login ^C
  Authorized access only. All activity is monitored and logged.
^C
!
snmp-server community NetOps_2026_Secure RO
snmp-server host 10.0.0.50 version 2c NetOps_2026_Secure
!
line vty 0 4
 transport input ssh
 exec-timeout 10 0
!
end"""

    def _get_juniper_config(self, device: dict) -> str:
        """Simulate Juniper config retrieval."""
        return f"""## Simulated config for {device['hostname']} ({device['ip']})
## Generated: {datetime.utcnow().isoformat()}
system {{
    host-name {device['hostname']};
    authentication-order [ radius password ];
    login {{
        message "Authorized access only. All activity is monitored.";
        class super-user-local {{
            permissions all;
        }}
    }}
    services {{
        ssh {{
            protocol-version v2;
            max-sessions-per-connection 5;
        }}
    }}
    syslog {{
        host 10.0.0.100 {{
            any notice;
        }}
    }}
    ntp {{
        server 10.0.0.200;
    }}
}}
snmp {{
    community NetOps_2026_Secure {{
        authorization read-only;
    }}
    trap-group monitors {{
        targets {{ 10.0.0.50; }}
    }}
}}"""

    def backup_device(self, device: dict) -> dict:
        """Back up a single device config and save to disk."""
        print(f"  Backing up {device['hostname']} ({device['ip']}) ... ", end="", flush=True)
        try:
            if device["vendor"] == "cisco":
                config = self._get_cisco_config(device)
            else:
                config = self._get_juniper_config(device)

            ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
            filename = self.backup_dir / f"{device['hostname']}_{ts}.cfg"
            filename.write_text(config)
            print(f"OK → {filename.name}")
            return {
                "hostname": device["hostname"],
                "status": "success",
                "file": str(filename),
                "config": config,
                "timestamp": datetime.utcnow().isoformat()
            }
        except Exception as e:
            print(f"FAILED — {e}")
            return {
                "hostname": device["hostname"],
                "status": "failed",
                "error": str(e),
                "config": None
            }

    def backup_all(self, devices: list[dict]) -> list[dict]:
        results = []
        for device in devices:
            result = self.backup_device(device)
            results.append(result)
            time.sleep(0.2)
        return results


# ─────────────────────────────────────────────────────────────────────────────
# SNMP health monitor
# ─────────────────────────────────────────────────────────────────────────────
class SNMPMonitor:
    """Polls SNMP OIDs to collect device health metrics."""

    def poll_device(self, device: dict) -> dict:
        """Poll a device via SNMP. Falls back to simulated data if pysnmp unavailable."""
        print(f"  Polling SNMP: {device['hostname']} ({device['ip']}) ... ", end="", flush=True)

        if not SNMP_AVAILABLE:
            # Simulate SNMP data for demonstration
            import random
            data = {
                "hostname": device["hostname"],
                "ip": device["ip"],
                "status": "simulated",
                "sysName": device["hostname"],
                "sysUpTime": f"{random.randint(1, 500)} days",
                "ifNumber": random.randint(8, 48),
                "cpuLoad1m": random.randint(5, 85),
                "memFree": random.randint(10000, 500000),
                "health": "ok",
                "alerts": []
            }
            # Flag high CPU
            if data["cpuLoad1m"] > 75:
                data["health"] = "warning"
                data["alerts"].append(f"High CPU: {data['cpuLoad1m']}%")
            if data["memFree"] < 50000:
                data["health"] = "warning"
                data["alerts"].append(f"Low memory: {data['memFree']} bytes free")
            print(f"{data['health'].upper()} (CPU: {data['cpuLoad1m']}%)")
            return data

        # Real SNMP polling
        results = {}
        try:
            for oid_name, oid in SNMP_OIDS.items():
                error_indication, error_status, _, var_binds = next(
                    getCmd(
                        SnmpEngine(),
                        CommunityData(device["snmp_community"]),
                        UdpTransportTarget((device["ip"], 161), timeout=2, retries=1),
                        ContextData(),
                        ObjectType(ObjectIdentity(oid))
                    )
                )
                if not error_indication and not error_status:
                    results[oid_name] = str(var_binds[0][1])
            results["hostname"] = device["hostname"]
            results["ip"] = device["ip"]
            results["status"] = "success"
            results["health"] = "ok"
            results["alerts"] = []
            print("OK")
        except Exception as e:
            results = {"hostname": device["hostname"], "ip": device["ip"],
                       "status": "error", "error": str(e)}
            print(f"ERROR — {e}")
        return results

    def poll_all(self, devices: list[dict]) -> list[dict]:
        results = []
        for device in devices:
            result = self.poll_device(device)
            results.append(result)
        return results


# ─────────────────────────────────────────────────────────────────────────────
# Compliance checker
# ─────────────────────────────────────────────────────────────────────────────
class ComplianceChecker:
    """Checks device configs against the security baseline rules."""

    def check_device(self, device: dict, config: str) -> dict:
        """Run all baseline rules against a device config."""
        vendor = device.get("vendor", "cisco")
        findings = []
        passed = 0
        failed = 0

        for rule in BASELINE_RULES:
            pattern = rule["cisco_pattern"] if vendor == "cisco" else rule["juniper_pattern"]
            check_type = rule["check_type"]

            if check_type == "contains":
                compliant = pattern.lower() in config.lower()
            elif check_type == "not_contains":
                compliant = pattern.lower() not in config.lower()
            else:
                compliant = False

            if compliant:
                passed += 1
            else:
                failed += 1
                findings.append({
                    "rule_id": rule["id"],
                    "rule_name": rule["name"],
                    "severity": rule["severity"],
                    "status": "FAIL",
                    "remediation": rule["remediation"]
                })

        score = round((passed / len(BASELINE_RULES)) * 100)
        risk = "low" if score >= 90 else "medium" if score >= 70 else "high" if score >= 50 else "critical"

        return {
            "hostname": device["hostname"],
            "vendor": vendor,
            "compliance_score": score,
            "risk_level": risk,
            "passed": passed,
            "failed": failed,
            "total_rules": len(BASELINE_RULES),
            "findings": findings
        }

    def check_all(self, backup_results: list[dict], devices: list[dict]) -> list[dict]:
        results = []
        device_map = {d["hostname"]: d for d in devices}
        for br in backup_results:
            if br["status"] == "success" and br.get("config"):
                device = device_map.get(br["hostname"], {})
                result = self.check_device(device, br["config"])
                print(f"  Compliance {br['hostname']}: {result['compliance_score']}% [{result['risk_level'].upper()}] — {result['failed']} findings")
                results.append(result)
        return results


# ─────────────────────────────────────────────────────────────────────────────
# Report generator
# ─────────────────────────────────────────────────────────────────────────────
def generate_report(backup_results, snmp_results, compliance_results, output_path):
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    total = len(backup_results)
    successful = sum(1 for r in backup_results if r["status"] == "success")
    avg_score = round(sum(r["compliance_score"] for r in compliance_results) / len(compliance_results)) if compliance_results else 0

    lines = [
        "=" * 70,
        "  NetAutomate — Network Operations Report",
        f"  Generated : {now}",
        f"  Devices   : {total} total | {successful} backed up successfully",
        f"  Avg Compliance Score: {avg_score}%",
        "=" * 70,
        "",
        "BACKUP STATUS",
        "-" * 40,
    ]
    for r in backup_results:
        status = "✓ SUCCESS" if r["status"] == "success" else "✗ FAILED"
        lines.append(f"  {status}  {r['hostname']}  →  {r.get('file', r.get('error', ''))}")

    lines += ["", "SNMP HEALTH", "-" * 40]
    for r in snmp_results:
        health = r.get("health", r.get("status", "?")).upper()
        cpu = f"CPU: {r.get('cpuLoad1m', 'N/A')}%" if "cpuLoad1m" in r else ""
        alerts = " | ".join(r.get("alerts", [])) or "None"
        lines.append(f"  [{health}]  {r['hostname']} ({r['ip']})  {cpu}  Alerts: {alerts}")

    lines += ["", "COMPLIANCE RESULTS", "-" * 40]
    for r in compliance_results:
        lines += [
            f"\n  {r['hostname']} ({r['vendor'].upper()}) — Score: {r['compliance_score']}% [{r['risk_level'].upper()}]",
            f"  Passed: {r['passed']}/{r['total_rules']}   Failed: {r['failed']}/{r['total_rules']}",
        ]
        if r["findings"]:
            lines.append("  Misconfigurations:")
            for f in r["findings"]:
                lines.append(f"    [{f['severity'].upper()}] {f['rule_id']}: {f['rule_name']}")
                lines.append(f"      Fix: {f['remediation']}")

    lines += ["", "=" * 70]
    Path(output_path).write_text("\n".join(lines))
    print(f"\n  Report saved → {output_path}")


# ─────────────────────────────────────────────────────────────────────────────
# CLI entry point
# ─────────────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="NetAutomate: Network Configuration & Operations Automation"
    )
    parser.add_argument("--devices", "-d", help="Path to devices.json (uses built-in samples if omitted)")
    parser.add_argument("--output", "-o", default=f"netautomate_report_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.txt")
    parser.add_argument("--backup-dir", "-b", default="backups", help="Directory to save config backups")
    parser.add_argument("--skip-snmp", action="store_true", help="Skip SNMP polling")
    parser.add_argument("--skip-compliance", action="store_true", help="Skip compliance checks")
    parser.add_argument("--json-out", "-j", help="Also save raw results as JSON")
    args = parser.parse_args()

    print("\n" + "=" * 60)
    print("  NetAutomate: Network Configuration & Operations Automation")
    print("  Author: Krutika Jagdale")
    print("=" * 60)

    # Load devices
    if args.devices:
        with open(args.devices) as f:
            devices = json.load(f)
        print(f"\n  Loaded {len(devices)} devices from {args.devices}")
    else:
        devices = SAMPLE_DEVICES
        print(f"\n  Using {len(devices)} sample devices")

    # 1. Config backups
    print(f"\n  [1/3] Running config backups → {args.backup_dir}/\n")
    backup_engine = ConfigBackup(backup_dir=args.backup_dir)
    backup_results = backup_engine.backup_all(devices)

    # 2. SNMP health monitoring
    snmp_results = []
    if not args.skip_snmp:
        print(f"\n  [2/3] Polling SNMP health metrics...\n")
        monitor = SNMPMonitor()
        snmp_results = monitor.poll_all(devices)
    else:
        print("\n  [2/3] SNMP polling skipped.")

    # 3. Compliance checks
    compliance_results = []
    if not args.skip_compliance:
        print(f"\n  [3/3] Running compliance checks ({len(BASELINE_RULES)} rules)...\n")
        checker = ComplianceChecker()
        compliance_results = checker.check_all(backup_results, devices)
    else:
        print("\n  [3/3] Compliance checks skipped.")

    # Save JSON
    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump({"backups": backup_results, "snmp": snmp_results, "compliance": compliance_results}, f, indent=2)
        print(f"\n  Raw results saved → {args.json_out}")

    # Generate report
    generate_report(backup_results, snmp_results, compliance_results, args.output)

    # Summary
    successful = sum(1 for r in backup_results if r["status"] == "success")
    alerts = sum(len(r.get("alerts", [])) for r in snmp_results)
    misconfigs = sum(r["failed"] for r in compliance_results)
    print(f"\n  Done.")
    print(f"  Backups    : {successful}/{len(devices)} successful")
    print(f"  SNMP alerts: {alerts}")
    print(f"  Misconfigs : {misconfigs} found across {len(compliance_results)} devices")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()
