"""
os_audit.py - Operating System Security Audit Module
Part of: Lightweight Python IDS/IPS & Threat Simulation Framework
Role: Blue Team | Layer: Host-Based Audit

Responsibilities:
  - Enumerate local users, groups, and running services
  - Probe configured hosts/ports for connectivity (Scapy TCP SYN + ICMP)
  - Detect security misconfigurations (world-writable files, SUID binaries,
    failed login history, open listening ports)
  - Export a structured JSON audit report (SIEM-ready / Wazuh / Splunk)

Usage:
    sudo python os_audit.py
    sudo python os_audit.py --config ./config.yaml --output ./reports
    sudo python os_audit.py --output ./reports --no-network-probe
"""

import argparse
import json
import logging
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from scapy.layers.inet import IP, ICMP, TCP
from scapy.sendrecv import sr1

from alert_logger import log_event


# Module logger

logger = logging.getLogger("os_audit")


#Configuration loader

def load_config(config_path: str) -> dict:
    path = Path(config_path)
    if not path.exists():
        logger.error("Config file not found: %s", path)
        sys.exit(1)
    with path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)



# Safe subprocess runner - CWE-78 eliminated


def _run_command(command: list[str], timeout: int = 30) -> dict[str, Any]:
    """
    Returns a dict with stdout, stderr, and returncode for structured logging.
    """
    try:
        result = subprocess.run(
            command,    # list, not a string - shell injection impossible
            shell=False,   # explicit; never change this to True
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {
            "command": command,
            "stdout": result.stdout.strip(),
            "stderr": result.stderr.strip(),
            "returncode": result.returncode,
            "error": None,
        }
    except FileNotFoundError:
        return {
            "command": command,
            "stdout": "",
            "stderr": "",
            "returncode": -1,
            "error": f"Command not found: {command[0]}",
        }
    except subprocess.TimeoutExpired:
        return {
            "command": command,
            "stdout": "",
            "stderr": "",
            "returncode": -1,
            "error": f"Command timed out after {timeout}s",
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "command": command,
            "stdout": "",
            "stderr": "",
            "returncode": -1,
            "error": str(exc),
        }



# Audit modules - Each returns a structured dict


def audit_users() -> dict[str, Any]:
    result = _run_command(["cut", "-d:", "-f1", "/etc/passwd"])
    users = [u for u in result["stdout"].splitlines() if u]
    return {
        "users": users,
        "count": len(users),
        "error": result["error"],
    }


def audit_groups() -> dict[str, Any]:
    """List local groups from /etc/group."""
    result = _run_command(["cut", "-d:", "-f1", "/etc/group"])
    groups = [g for g in result["stdout"].splitlines() if g]
    return {
        "groups": groups,
        "count": len(groups),
        "error": result["error"],
    }


def audit_services() -> dict[str, Any]:
    """List running systemd services."""
    result = _run_command(
        ["systemctl", "list-units", "--type=service", "--state=running",
         "--no-pager", "--plain"]
    )
    services = [
        line.split()[0]
        for line in result["stdout"].splitlines()
        if line.strip() and ".service" in line
    ]
    return {
        "running_services": services,
        "count": len(services),
        "error": result["error"],
    }


def audit_listening_ports() -> dict[str, Any]:
    result = _run_command(["ss", "-tlnup"])
    lines = [l for l in result["stdout"].splitlines() if "LISTEN" in l or "udp" in l.lower()]
    return {
        "listening_sockets": lines,
        "count": len(lines),
        "raw_output": result["stdout"],
        "error": result["error"],
    }


def audit_suid_binaries() -> dict[str, Any]:
    """
    Result feeds directly into the JSON report for analyst review.
    """
    result = _run_command(
        ["find", "/", "-perm", "/6000", "-type", "f", "-not", "-path", "*/proc/*"],
        timeout=60,
    )
    binaries = [b for b in result["stdout"].splitlines() if b]
    return {
        "suid_sgid_binaries": binaries,
        "count": len(binaries),
        "error": result["error"],
    }


def audit_world_writable() -> dict[str, Any]:
    result = _run_command(
        ["find", "/", "-xdev", "-perm", "-0002", "-type", "f",
         "-not", "-path", "*/proc/*", "-not", "-path", "*/sys/*"],
        timeout=60,
    )
    files = [f for f in result["stdout"].splitlines() if f]
    return {
        "world_writable_files": files,
        "count": len(files),
        "error": result["error"],
    }


def audit_failed_logins() -> dict[str, Any]:
    # Try Debian/Ubuntu path first, then RHEL/CentOS
    for log_path in ["/var/log/auth.log", "/var/log/secure"]:
        if Path(log_path).exists():
            result = _run_command(["grep", "-i", "failed", log_path])
            lines = [l for l in result["stdout"].splitlines() if l]
            return {
                "source_file": log_path,
                "failed_login_lines": lines[-50:],   # Last 50 entries
                "total_found": len(lines),
                "error": result["error"],
            }
    return {
        "source_file": None,
        "failed_login_lines": [],
        "total_found": 0,
        "error": "Auth log not found at /var/log/auth.log or /var/log/secure",
    }



# Network connectivity probe (Scapy) 
def audit_network_probe(probe_hosts: list[str], probe_ports: list[int]) -> dict[str, Any]:
    """
    TCP SYN probes and ICMP echo are performed via Scapy for fine-grained
    control over packet construction  useful to verify that the IDS is
    capturing and classifying traffic correctly.
    """
    results: dict[str, Any] = {
        "tcp_probes": [],
        "icmp_probes": [],
    }

    # TCP SYN probes
    for host in probe_hosts:
        for port in probe_ports:
            try:
                pkt = IP(dst=host) / TCP(dport=port, flags="S")
                response = sr1(pkt, timeout=2, verbose=0)
                state = "open" if response else "filtered/closed"
            except Exception as exc:  # noqa: BLE001
                state = f"error: {exc}"
            results["tcp_probes"].append({
                "host": host,
                "port": port,
                "state": state,
            })

    # ICMP echo probes
    for host in probe_hosts:
        try:
            pkt = IP(dst=host) / ICMP()
            response = sr1(pkt, timeout=2, verbose=0)
            reachable = response is not None
        except Exception as exc:  # noqa: BLE001
            reachable = False
            host = f"{host} (error: {exc})"
        results["icmp_probes"].append({
            "host": host,
            "reachable": reachable,
        })

    return results



# JSON report exporter


def save_report(report: dict[str, Any], output_dir: Path) -> Path:
    """
    Export audit results as a structured JSON file.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = output_dir / f"os_audit_{timestamp}.json"
    filename.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    logger.info("Audit report saved: %s", filename)
    return filename



# CLI


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Blue Team  OS Security Audit Module",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sudo python os_audit.py\n"
            "  sudo python os_audit.py --output ./reports\n"
            "  sudo python os_audit.py --no-network-probe\n"
        ),
    )
    parser.add_argument(
        "--config",
        default="config.yaml",
        help="Path to config.yaml (default: ./config.yaml)",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Output directory for JSON reports (overrides config.yaml)",
    )
    # allow disabling the Scapy network probe in environments where
    # raw socket access is restricted or the probe would trigger IDS alerts.
    parser.add_argument(
        "--no-network-probe",
        action="store_true",
        help="Skip Scapy TCP/ICMP probe section. "
             "Useful in environments where raw sockets are unavailable.",
    )
    parser.add_argument(
        "--skip-fs-audit",
        action="store_true",
        help=" Skip SUID and world-writable file scans (can be slow on large disks).",
    )
    return parser.parse_args()



# Entry point

def main() -> None:
    args = _parse_args()
    cfg = load_config(args.config)

    audit_cfg = cfg.get("audit", {})
    output_dir = Path(args.output or audit_cfg.get("output_dir", "./reports"))
    probe_hosts: list[str] = audit_cfg.get("probe_hosts", ["8.8.8.8"])
    probe_ports: list[int] = [int(p) for p in audit_cfg.get("probe_ports", [22, 80, 443])]

    print("\n" + "=" * 55)
    print("  OS_AUDIT  Blue Team Host Audit")
    print("=" * 55)

    log_event("info", "os_audit", "OS audit started.")

    report: dict[str, Any] = {
        "metadata": {
            "tool": "os_audit",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "hostname": _run_command(["hostname"])["stdout"],
            "kernel": _run_command(["uname", "-r"])["stdout"],
            "os_release": _run_command(["cat", "/etc/os-release"])["stdout"],
        },
        "users": {},
        "groups": {},
        "services": {},
        "listening_ports": {},
        "suid_binaries": {},
        "world_writable_files": {},
        "failed_logins": {},
        "network_probe": {},
    }

    print("  [*] Auditing users...")
    report["users"] = audit_users()

    print("  [*] Auditing groups...")
    report["groups"] = audit_groups()


    print("  [*] Auditing running services...")
    report["services"] = audit_services()

    print("  [*] Auditing listening ports (ss)...")
    report["listening_ports"] = audit_listening_ports()

    print("  [*] Checking failed login attempts...")
    report["failed_logins"] = audit_failed_logins()

    if not args.skip_fs_audit:
        print("  [*] Scanning for SUID/SGID binaries (may take a moment)...")
        report["suid_binaries"] = audit_suid_binaries()

        print("  [*] Scanning for world-writable files (may take a moment)...")
        report["world_writable_files"] = audit_world_writable()
    else:
        print("  [!] Filesystem audit skipped (--skip-fs-audit)")

    if not args.no_network_probe:
        if os.geteuid() != 0:
            print("  [!] Network probe requires root - skipping (run with sudo).")
            report["network_probe"]["error"] = "root privileges required for raw sockets"
        else:
            print(f"  [*] Running network probe -> hosts={probe_hosts}, ports={probe_ports}")
            report["network_probe"] = audit_network_probe(probe_hosts, probe_ports)
    else:
        print("  [!] Network probe skipped (--no-network-probe)")

    # Save report
    report_path = save_report(report, output_dir)
    log_event("info", "os_audit", f"Audit complete. Report: {report_path}")

    print("\n" + "=" * 55)
    print(f"  AUDIT COMPLETE")
    print(f"  Report saved -> {report_path}")
    print(f"  Users found  : {report['users'].get('count', 'N/A')}")
    print(f"  Services     : {report['services'].get('count', 'N/A')}")
    print(f"  SUID bins    : {report['suid_binaries'].get('count', 'N/A') if not args.skip_fs_audit else 'skipped'}")
    print("=" * 55 + "\n")


if __name__ == "__main__":
    main()
