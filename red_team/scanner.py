"""
scanner.py - Active Network Reconnaissance Module
Part of: Lightweight Python IDS/IPS & Threat Simulation Framework
Role: Red Team | Layer: Reconnaissance

Usage:
    sudo python scanner.py --target 10.0.0.4
    sudo python scanner.py --target 10.0.0.0/24 --ports 22,80,443 --output json
    sudo python scanner.py --target example.com --timing T3 --output html
"""

import argparse
import json
import logging
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


# Logging setup

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
logger = logging.getLogger(__name__)


# Constants - no hardcoded paths or values
VALID_IP_RE = re.compile(
    r"^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$"   # IPv4 or CIDR
)
VALID_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)
VALID_TIMING_RE = re.compile(r"^T[0-5]$")
VALID_PORTS_RE = re.compile(r"^[\d,\-]+$")   # e.g. 22,80,443 or 1-1024




# Input validation  CWE-78 prevention (Command Injection)


def validate_target(target: str) -> str:
    """
    Strict allowlist validation  only well-formed IPv4, CIDR,
    or hostname patterns are accepted. Any shell metacharacter causes an
    immediate exit before the value reaches subprocess.
    """
    target = target.strip()
    if VALID_IP_RE.match(target):
        # Extra range check for each octet
        base_ip = target.split("/")[0]
        if any(int(o) > 255 for o in base_ip.split(".")):
            logger.error("IP octet out of range in: '%s'", target)
            sys.exit(1)
        return target
    if VALID_DOMAIN_RE.match(target):
        return target
    logger.error(
        "Invalid target: '%s'. Only IPv4, CIDR, or hostnames are accepted. "
        "Shell metacharacters are not allowed.",
        target,
    )
    sys.exit(1)


def validate_ports(ports: str) -> str:
    """Ensure port specification contains only digits, commas, dashes."""
    if not VALID_PORTS_RE.match(ports):
        logger.error("Invalid port specification: '%s'", ports)
        sys.exit(1)
    return ports


def validate_timing(timing: str) -> str:
    """Timing template must be T0–T5."""
    if not VALID_TIMING_RE.match(timing):
        logger.error("Invalid timing template: '%s'. Use T0-T5.", timing)
        sys.exit(1)
    return timing



# Nmap discovery  cross-platform

def find_nmap() -> str:
    """
    Works on Linux, macOS, and Windows without modification.
    """
    nmap_path = shutil.which("nmap")
    if nmap_path is None:
        logger.error(
            "nmap not found in PATH. Install it with: "
            "apt install nmap | brew install nmap | https://nmap.org/download"
        )
        sys.exit(1)
    logger.info("nmap binary found at: %s", nmap_path)
    return nmap_path



# Scan execution

def run_scan(
    nmap_path: str,
    target: str,
    ports: str,
    timing: str,
    extra_flags: list[str],
) -> str:
    """
    Execute nmap with -oX - (XML to stdout) so we can parse it in Python
    without writing intermediate temp files.

    Command is always a list  shell=False is the default and
    is never overridden. This eliminates the shell injection surface entirely.
    It use -sV for service version detection, -O for OS fingerprinting
    (requires root), --open to suppress closed/filtered noise.
    """
    command: list[str] = [
        nmap_path,
        "-sS",   # SYN stealth scan
        "-sV",  # Service version detection
        "-p", ports,
        timing,
        "--open", # Only report open ports  reduces output noise
        "-oX", "-",  #  XML output to stdout for parsing
        *extra_flags,
        target,
    ]
    logger.info("Executing: %s", " ".join(command))

    try:
        result = subprocess.run(
            command,  # list  no shell=True, no injection risk
            capture_output=True,
            text=True,
            timeout=600,# 10-minute hard timeout.
        )
    except subprocess.TimeoutExpired:
        logger.error("Scan timed out after 600 seconds.")
        sys.exit(1)
    except FileNotFoundError:
        logger.error("nmap binary not found at: %s", nmap_path)
        sys.exit(1)

    if result.returncode != 0:
        logger.error("nmap returned non-zero exit code %d", result.returncode)
        logger.error("stderr: %s", result.stderr.strip())
        sys.exit(1)

    return result.stdout



# XML -> structured dict parser

def parse_nmap_xml(xml_data: str, target: str) -> dict[str, Any]:
    """
    This replaces raw stdout printing with structured, machine-readable data.
    """
    try:
        root = ET.fromstring(xml_data)
    except ET.ParseError as exc:
        logger.error("Failed to parse nmap XML output: %s", exc)
        sys.exit(1)

    scan_info: dict[str, Any] = {
        "metadata": {
            "tool": "nmap",
            "version": root.attrib.get("version", "unknown"),
            "scan_timestamp": datetime.now(timezone.utc).isoformat(),
            "target": target,
            "command_line": root.attrib.get("args", ""),
        },
        "hosts": [],
    }

    for host in root.findall("host"):
        host_data: dict[str, Any] = {
            "status": host.findtext("status[@state]") or host.find("status").attrib.get("state", "unknown"),  # type: ignore[union-attr]
            "addresses": {},
            "hostnames": [],
            "ports": [],
            "os_matches": [],
        }

        # Addresses (IPv4, IPv6, MAC)
        for addr in host.findall("address"):
            addr_type = addr.attrib.get("addrtype", "unknown")
            host_data["addresses"][addr_type] = addr.attrib.get("addr", "")
            if addr_type == "mac" and addr.attrib.get("vendor"):
                host_data["addresses"]["mac_vendor"] = addr.attrib["vendor"]

        # Hostnames
        for hn in host.findall("hostnames/hostname"):
            host_data["hostnames"].append(hn.attrib.get("name", ""))

        # Ports & services
        for port in host.findall("ports/port"):
            state_el = port.find("state")
            service_el = port.find("service")
            port_data: dict[str, Any] = {
                "port": int(port.attrib.get("portid", 0)),
                "protocol": port.attrib.get("protocol", ""),
                "state": state_el.attrib.get("state", "") if state_el is not None else "",
                "service": service_el.attrib.get("name", "") if service_el is not None else "",
                "product": service_el.attrib.get("product", "") if service_el is not None else "",
                "version": service_el.attrib.get("version", "") if service_el is not None else "",
                "extra_info": service_el.attrib.get("extrainfo", "") if service_el is not None else "",
            }
            # CPE extraction for CVE correlation downstream
            for cpe in port.findall("service/cpe"):
                port_data.setdefault("cpe", []).append(cpe.text)
            host_data["ports"].append(port_data)

        # OS fingerprinting
        for osmatch in host.findall("os/osmatch"):
            host_data["os_matches"].append({
                "name": osmatch.attrib.get("name", ""),
                "accuracy": osmatch.attrib.get("accuracy", ""),
            })

        scan_info["hosts"].append(host_data)

    return scan_info



# Report exporters

def export_json(scan_data: dict[str, Any], output_dir: Path) -> Path:
    """Export scan results as structured JSON (SIEM-ready)."""
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target_safe = scan_data["metadata"]["target"].replace("/", "_").replace(".", "-")
    filename = output_dir / f"scan_{target_safe}_{timestamp}.json"
    output_dir.mkdir(parents=True, exist_ok=True)
    filename.write_text(json.dumps(scan_data, indent=2), encoding="utf-8")
    logger.info("JSON report saved: %s", filename)
    return filename


def export_html(scan_data: dict[str, Any], output_dir: Path) -> Path:
    """
    Generate a self-contained HTML report, human-readable, zero external dependencies.
    """
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target_safe = scan_data["metadata"]["target"].replace("/", "_").replace(".", "-")
    filename = output_dir / f"scan_{target_safe}_{timestamp}.html"
    output_dir.mkdir(parents=True, exist_ok=True)

    meta = scan_data["metadata"]
    rows = ""
    for host in scan_data["hosts"]:
        ip = host["addresses"].get("ipv4", "N/A")
        mac = host["addresses"].get("mac", "")
        vendor = host["addresses"].get("mac_vendor", "")
        os_info = ", ".join(
            f"{m['name']} ({m['accuracy']}%)" for m in host["os_matches"]
        ) or "Unknown"

        for p in host["ports"]:
            cpe_list = ", ".join(p.get("cpe", [])) or ""
            rows += (
                f"<tr>"
                f"<td>{ip}</td>"
                f"<td>{mac} {vendor}</td>"
                f"<td><span class='port'>{p['port']}/{p['protocol']}</span></td>"
                f"<td><span class='open'>{p['state']}</span></td>"
                f"<td>{p['service']} {p['product']} {p['version']}</td>"
                f"<td class='cpe'>{cpe_list}</td>"
                f"<td>{os_info}</td>"
                f"</tr>\n"
            )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Nmap Scan Report  {meta['target']}</title>
<style>
  body {{ font-family: 'Courier New', monospace; background: #0d1117; color: #c9d1d9; margin: 2rem; }}
  h1 {{ color: #58a6ff; }} h2 {{ color: #8b949e; font-size: 0.9rem; }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
  th {{ background: #161b22; color: #58a6ff; padding: 8px 12px; text-align: left; }}
  td {{ padding: 6px 12px; border-bottom: 1px solid #21262d; font-size: 0.85rem; }}
  tr:hover {{ background: #161b22; }}
  .open {{ color: #3fb950; font-weight: bold; }}
  .port {{ color: #d29922; }}
  .cpe {{ color: #8b949e; font-size: 0.75rem; }}
  .meta {{ background: #161b22; padding: 1rem; border-radius: 6px; margin-bottom: 1rem; }}
  .meta span {{ color: #58a6ff; }}
</style>
</head>
<body>
<h1>&#128269; Network Scan Report</h1>
<div class="meta">
  <p><span>Target:</span> {meta['target']}</p>
  <p><span>Timestamp:</span> {meta['scan_timestamp']}</p>
  <p><span>nmap version:</span> {meta['version']}</p>
  <p><span>Command:</span> {meta['command_line']}</p>
</div>
<table>
  <thead>
    <tr>
      <th>IP Address</th><th>MAC / Vendor</th><th>Port</th>
      <th>State</th><th>Service / Version</th><th>CPE</th><th>OS Match</th>
    </tr>
  </thead>
  <tbody>
    {rows if rows else '<tr><td colspan="7" style="color:#da3633">No open ports found.</td></tr>'}
  </tbody>
</table>
<p style="margin-top:2rem;color:#484f58;font-size:0.75rem">
  Generated by IDS/IPS Framework  Red Team Scanner
</p>
</body>
</html>"""

    filename.write_text(html, encoding="utf-8")
    logger.info("HTML report saved: %s", filename)
    return filename



# CLI entry point


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Red Team  Active Reconnaissance Scanner (nmap wrapper)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sudo python scanner.py --target 10.0.0.4\n"
            "  sudo python scanner.py --target 10.0.0.0/24 --ports 22,80,443 --output html\n"
            "  sudo python scanner.py --target example.com --timing T3 --output both\n\n"
            "WARNING: Only scan systems you own or have explicit permission to test."
        ),
    )
    parser.add_argument("--target", required=True, help="Target IP, CIDR, or hostname")
    parser.add_argument(
        "--ports",
        default="1-1024",
        help="Port range or list (default: 1-1024). Examples: 22,80,443 | 1-65535",
    )
    parser.add_argument(
        "--timing",
        default="T4",
        help="nmap timing template T0-T5 (default: T4)",
    )
    parser.add_argument(
        "--output",
        choices=["json", "html", "both"],
        default="json",
        help="Report format (default: json)",
    )
    parser.add_argument(
        "--output-dir",
        default="./reports",
        help="Directory for output reports (default: ./reports)",
    )
    # while keeping all user-controlled values validated before they are used.
    parser.add_argument(
        "--os-detect",
        action="store_true",
        help="Enable OS detection (-O). Requires root.",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()

    target = validate_target(args.target)
    ports = validate_ports(args.ports)
    timing = validate_timing(args.timing)
    output_dir = Path(args.output_dir)

    extra: list[str] = []
    if args.os_detect:
        extra.append("-O")

    nmap_bin = find_nmap()
    raw_xml = run_scan(nmap_bin, target, ports, timing, extra)
    scan_data = parse_nmap_xml(raw_xml, target)

    host_count = len(scan_data["hosts"])
    open_ports = sum(len(h["ports"]) for h in scan_data["hosts"])
    logger.info("Scan complete - hosts: %d | open ports: %d", host_count, open_ports)

    if args.output in ("json", "both"):
        export_json(scan_data, output_dir)
    if args.output in ("html", "both"):
        export_html(scan_data, output_dir)
