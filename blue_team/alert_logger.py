"""
alert_logger.py - Security Event Logger & Automated IP Blocker
Part of: Lightweight Python IDS/IPS & Threat Simulation Framework
Role: Blue Team | Layer: Response & Logging

Responsibilities:
  - Receive security events from auto_responder.py, sniffer_defense.py, os_audit.py
  - Persist every event as a structured JSON line (SIEM-ready / Wazuh / Splunk)
  - Rotate log files automatically at midnight (TimedRotatingFileHandler)
  - Block attacker IPs via UFW when called with root privileges
"""

import json
import logging
import os
import re
import shutil
import subprocess
import threading
from datetime import datetime, timezone
from logging.handlers import TimedRotatingFileHandler
from pathlib import Path
from typing import Optional

import yaml


# Load configuration
_CONFIG_PATH = Path(__file__).parent / "config.yaml"

def _load_config() -> dict:
    if not _CONFIG_PATH.exists():
        raise FileNotFoundError(f"Configuration file not found: {_CONFIG_PATH}")
    with _CONFIG_PATH.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)
_cfg = _load_config()
_log_cfg = _cfg.get("logging", {})

LOG_DIR = Path(_log_cfg.get("log_dir", "./logs"))
LOG_PREFIX = _log_cfg.get("log_prefix", "security_events")
ROTATION_INTERVAL = _log_cfg.get("rotation_interval", "midnight")
BACKUP_COUNT = int(_log_cfg.get("backup_count", 30))
CONSOLE_LEVEL = _log_cfg.get("console_level", "INFO").upper()
FILE_LEVEL = _log_cfg.get("file_level", "DEBUG").upper()



# Logger setup - TimedRotatingFileHandler replaces the manual date-in-filename
# approach. The handler creates a new file automatically at midnight without
# any extra code, and keeps BACKUP_COUNT days of history.

LOG_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = LOG_DIR / f"{LOG_PREFIX}.log"

_logger = logging.getLogger("AlertLogger")
_logger.setLevel(logging.DEBUG)


# The old manual LOG_FECHA = datetime.now().strftime(...) evaluated once at
# import time; if the process ran past midnight it kept writing to the old file.
_file_handler = TimedRotatingFileHandler(
    filename=str(LOG_FILE),
    when=ROTATION_INTERVAL,
    backupCount=BACKUP_COUNT,
    encoding="utf-8",
    utc=True,
)
_file_handler.setLevel(getattr(logging, FILE_LEVEL, logging.DEBUG))
_console_handler = logging.StreamHandler()
_console_handler.setLevel(getattr(logging, CONSOLE_LEVEL, logging.INFO))

# Plain formatter for console readability; JSON written manually per event.
_plain_fmt = logging.Formatter(
    fmt="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
_file_handler.setFormatter(_plain_fmt)
_console_handler.setFormatter(_plain_fmt)

_logger.addHandler(_file_handler)
_logger.addHandler(_console_handler)




# Blocked IPs registry - thread-safe
# Persists for the life of the process to avoid duplicate UFW calls.

_blocked_ips: set[str] = set()
_block_lock = threading.Lock()
_JSON_LOG_FILE = LOG_DIR / f"{LOG_PREFIX}.jsonl"




# Input validation -prevent IP injection into UFW command
_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

def _is_valid_ip(ip: str) -> bool:
    """
    Validate IP format before passing to subprocess.
    Prevents command injection via malformed IP strings (CWE-78).
    """
    if not _IP_RE.match(ip):
        return False
    return all(0 <= int(o) <= 255 for o in ip.split("."))




# JSON event writer - SIEM-ready structured output

def _write_json_event(
    level: str,
    source: str,
    message: str,
    ip: Optional[str],
    attack_type: Optional[str],
) -> None:
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "level": level.upper(),
        "source": source,
        "message": message,
        "src_ip": ip,
        "attack_type": attack_type,
    }
    try:
        with _JSON_LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
    except OSError as exc:
        _logger.error("Failed to write JSON event log: %s", exc)




# Public API

def log_event(
    level: str,
    source: str,
    message: str,
    ip: Optional[str] = None,
    attack_type: Optional[str] = None,
) -> None:
    """
    Record a security event to both the rotating plain log and the JSONL file.

    Args:
        level:   Severity - "info" | "warning" | "error" | "critical"
        source:  Module name originating the event (e.g. "sniffer_defense")
        message: Human-readable description
        ip:      Source IP address involved (optional)
        attack_type: Attack classification string (e.g. "SYN_FLOOD", optional)
    """
    ip_tag = f" | src_ip={ip}" if ip else ""
    atk_tag = f" | attack={attack_type}" if attack_type else ""
    full_msg = f"[{source.upper()}]{ip_tag}{atk_tag} | {message}"

    level_lower = level.lower()
    if level_lower == "critical":
        _logger.critical(full_msg)
    elif level_lower == "error":
        _logger.error(full_msg)
    elif level_lower == "warning":
        _logger.warning(full_msg)
    else:
        _logger.info(full_msg)

    _write_json_event(level, source, message, ip, attack_type)


def block_ip(ip: str, reason: str = "Suspicious activity detected") -> bool:
    """
    Block an IP address using UFW.
    Returns True if the block was applied, False otherwise.
    Idempotent - calling it twice for the same IP within a session is safe.
    Security notes:
      -Requires root privileges (EUID 0).
      -IP is validated with a strict regex before being passed to subprocess.
      -UFW is called as a list (shell=False) - no shell injection surface.
    """
    # Root check.
    if os.geteuid() != 0:
        log_event(
            "warning", "alert_logger",
            f"Cannot block {ip}: root privileges required.",
            ip=ip, attack_type=reason,
        )
        return False

    # IP validation before it touches subprocess.
    if not _is_valid_ip(ip):
        log_event(
            "error", "alert_logger",
            f"Refused to block invalid IP format: '{ip}'",
            ip=ip,
        )
        return False

    with _block_lock:
        if ip in _blocked_ips:
            log_event(
                "info", "alert_logger",
                f"IP already blocked in this session - skipping UFW call.",
                ip=ip, attack_type=reason,
            )
            return False


        ufw_path = shutil.which("ufw")
        if ufw_path is None:
            log_event(
                "error", "alert_logger",
                "UFW binary not found. Install with: sudo apt install ufw",
                ip=ip,
            )
            return False

        try:
            subprocess.run(
                [ufw_path, "deny", "from", ip, "to", "any"],
                check=True,
                capture_output=True,
                text=True,
            )
            _blocked_ips.add(ip)
            log_event(
                "critical", "alert_logger",
                f"IP BLOCKED via UFW. Reason: {reason}",
                ip=ip, attack_type=reason,
            )
            return True

        except subprocess.CalledProcessError as exc:
            log_event(
                "error", "alert_logger",
                f"UFW command failed (exit {exc.returncode}): {exc.stderr.strip()}",
                ip=ip,
            )
            return False


def receive_event(
    source: str,
    attack_type: str,
    ip: Optional[str] = None,
    block: bool = False,
) -> None:
    """
    Primary entry point for other modules to report a detected security event.

    Attack severity classification is centralised here so individual modules
    do not each need to maintain their own severity mappings.

    Usage from sniffer_defense.py:
        from alert_logger import receive_event
        receive_event("sniffer_defense", "SYN_FLOOD", ip="192.168.1.50", block=True)

    Usage from os_audit.py:
        from alert_logger import receive_event
        receive_event("os_audit", "OPEN_PORT_ANOMALY", ip=None, block=False)
    """
    # Sets are O(1) lookup - better than chained if/elif for new types
    CRITICAL_ATTACKS: set[str] = {
        "SYN_FLOOD", "ARP_SPOOFING", "BRUTE_FORCE_SSH", "DOS", "XMAS_SCAN",
    }
    WARNING_ATTACKS: set[str] = {
        "PORT_SCAN", "ACK_SCAN", "ICMP_FLOOD", "UNUSUAL_PORT", "UDP_FLOOD",
    }

    attack_upper = attack_type.upper()

    if attack_upper in CRITICAL_ATTACKS:
        level = "critical"
        message = f"Critical attack detected: {attack_type}"
    elif attack_upper in WARNING_ATTACKS:
        level = "warning"
        message = f"Suspicious activity detected: {attack_type}"
    else:
        level = "info"
        message = f"Security event recorded: {attack_type}"

    log_event(level, source, message, ip=ip, attack_type=attack_type)

    if block and ip:
        block_ip(ip, reason=attack_type)


def get_blocked_ips() -> frozenset[str]:
    """
    Read-only view of the current in-session blocked IP set.
    Used by auto_responder and sniffer_defense to check state without
    importing the private _blocked_ips set directly.
    """
    with _block_lock:
        return frozenset(_blocked_ips)
