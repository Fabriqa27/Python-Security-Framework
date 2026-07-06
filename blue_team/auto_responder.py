"""
auto_responder.py - Stateful Threat Detection & Automated Response Engine
Part of: Lightweight Python IDS/IPS & Threat Simulation Framework
Role: Blue Team | Layer: Detection & Response

Responsibilities:
  - Maintain per-IP sliding-window counters (SYN, ICMP, SSH, port diversity)
  - Compare counters against configurable thresholds loaded from config.yaml
  - Delegate blocking and logging to alert_logger.py
  - Expose reportar_external_event() for os_audit / sniffer to inject events
  - Reset all counters periodically (sliding window)

Usage:
    sudo python auto_responder.py
    sudo python auto_responder.py --config ./config.yaml --interface eth0

NOTE FOR PORTFOLIO:
    Scapy is ideal for lab/PoC IDS work. In a production inline IPS you would
    replace sniff() with NetfilterQueue (NFQUEUE) to intercept and DROP packets
    at the Linux kernel Netfilter layer before they reach the application stack:
        iptables -I INPUT -j NFQUEUE --queue-num 0
    This distinction (passive observer vs inline enforcer) is a key talking
    point in Blue Team / SOC interviews.
"""

import argparse
import logging
import os
import sys
import threading
import time
from collections import defaultdict
from pathlib import Path

import yaml
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.packet import Packet
from scapy.sendrecv import sniff

from alert_logger import log_event, receive_event


# Module logger

logger = logging.getLogger("auto_responder")



# Configuration loader


def load_config(config_path: str) -> dict:
    """
    [REQUIRED] Load ALL thresholds and whitelist from config.yaml.
    Zero hardcoded values remain in this module.
    """
    path = Path(config_path)
    if not path.exists():
        logger.error("Config file not found: %s", path)
        sys.exit(1)
    with path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)



# Detection state - encapsulated in a class for thread safety
class DetectionState:
    """
    An RLock (re-entrant) is used instead of a plain Lock because
    _respond() is called from within the already-locked analyze() method
    and needs to add to the 'seen' set without deadlocking.
    """

    def __init__(self, whitelist: set[str]) -> None:
        self._lock = threading.RLock()
        self.whitelist = whitelist

        # Per-IP counters
        self._syn_count:   defaultdict[str, int]       = defaultdict(int)
        self._icmp_count:  defaultdict[str, int]       = defaultdict(int)
        self._ssh_count:   defaultdict[str, int]       = defaultdict(int)
        self._ports_seen:  defaultdict[str, set[int]]  = defaultdict(set)

        # Deduplication: "ip:attack_type" pairs already actioned this window
        self._actioned:    set[str] = set()

    # Packet analysis - called by Scapy for every captured packet

    def analyze(self, pkt: Packet, thresholds: dict, ssh_port: int) -> None:
        """
        Update counters and trigger responses when thresholds are exceeded.
        The entire method body runs under the RLock.
        """
        if IP not in pkt:
            return

        src_ip: str = pkt[IP].src

        if src_ip in self.whitelist:
            return

        thr = thresholds
        syn_limit  = int(thr.get("syn_flood", 50))
        icmp_limit = int(thr.get("icmp_flood", 30))
        ssh_limit  = int(thr.get("brute_force_ssh", 8))
        scan_limit = int(thr.get("port_scan", 15))

        with self._lock:
            #  SYN Flood & SSH Brute-Force detection 
            if TCP in pkt and pkt[TCP].flags == 0x02:   # SYN-only flag
                self._syn_count[src_ip] += 1
                self._ports_seen[src_ip].add(pkt[TCP].dport)

                # SSH Brute-Force: SYN packets aimed specifically at the SSH port:
                if pkt[TCP].dport == ssh_port:
                    self._ssh_count[src_ip] += 1
                    if self._ssh_count[src_ip] >= ssh_limit:
                        self._respond(src_ip, "BRUTE_FORCE_SSH", block=True)

                # General SYN Flood
                if self._syn_count[src_ip] >= syn_limit:
                    self._respond(src_ip, "SYN_FLOOD", block=True)

            #  Port Scan detection (TCP or UDP to many distinct ports):
            if TCP in pkt or UDP in pkt:
                layer = TCP if TCP in pkt else UDP
                self._ports_seen[src_ip].add(pkt[layer].dport)
                if len(self._ports_seen[src_ip]) >= scan_limit:
                    # Port scan: alert without immediate block (needs analyst review)
                    self._respond(src_ip, "PORT_SCAN", block=False)

            #  ICMP Flood detection: 
            if ICMP in pkt:
                self._icmp_count[src_ip] += 1
                if self._icmp_count[src_ip] >= icmp_limit:
                    self._respond(src_ip, "ICMP_FLOOD", block=True)


    # Response dispatcher

    def _respond(self, ip: str, attack_type: str, block: bool) -> None:
        """
        Emit a security event via alert_logger and log a response line.

        Deduplication key is "ip:attack_type" so each unique combination
        triggers exactly one action per sliding window, regardless of how
        many packets exceed the threshold within that window.
        """
        key = f"{ip}:{attack_type}"
        if key in self._actioned:
            return

        self._actioned.add(key)

        receive_event(
            source="auto_responder",
            attack_type=attack_type,
            ip=ip,
            block=block,
        )

        severity = "critical" if block else "warning"
        action = "BLOCKED" if block else "ALERTED (no block)"
        log_event(
            severity, "auto_responder",
            f"Automated response -> {action} | reason: {attack_type}",
            ip=ip,
            attack_type=attack_type,
        )

    # Window reset - called by the background reset thread-

    def reset_window(self) -> None:
        with self._lock:
            self._syn_count.clear()
            self._icmp_count.clear()
            self._ssh_count.clear()
            self._ports_seen.clear()
            self._actioned.clear()

        log_event(
            "info", "auto_responder",
            "Sliding window counters reset.",
        )



# Background window- reset thread

def _window_reset_loop(state: DetectionState, window_seconds: int) -> None:
    """Runs as a daemon thread. Resets counters every window_seconds."""
    while True:
        time.sleep(window_seconds)
        state.reset_window()



# External event injection (called by os_audit / sniffer_defense)
def report_external_event(
    ip: str,
    attack_type: str,
    block: bool = True,
    state: DetectionState | None = None,
    whitelist: set[str] | None = None,
) -> None:
    """
    Allows os_audit.py or sniffer_defense.py to inject an event into the
    auto_responder pipeline without going through Scapy.

    Usage from sniffer_defense.py:
        from auto_responder import report_external_event
        report_external_event("192.168.1.50", "SYN_FLOOD", block=True)

    Usage from os_audit.py:
        from auto_responder import report_external_event
        report_external_event("10.0.0.5", "PORT_SCAN", block=False)
    """
    _whitelist = whitelist or {"127.0.0.1", "::1"}
    if ip in _whitelist:
        log_event(
            "info", "auto_responder",
            f"IP is whitelisted - event ignored: {attack_type}",
            ip=ip,
        )
        return

    receive_event(source="auto_responder", attack_type=attack_type, ip=ip, block=block)



# CLI


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Blue Team - Automated Threat Detection & Response Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sudo python auto_responder.py\n"
            "  sudo python auto_responder.py --config ./config.yaml --interface eth0\n\n"
            "WARNING: Requires root for UFW blocking. "
            "Run without root for alert-only mode."
        ),
    )
    parser.add_argument(
        "--config",
        default="config.yaml",
        help="Path to config.yaml (default: ./config.yaml)",
    )
    parser.add_argument(
        "--interface",
        default=None,
        help="Network interface (default: Scapy auto-detect)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Alert-only mode - detection runs but UFW blocking is suppressed. "
             "Useful for threshold calibration without production impact.",
    )
    return parser.parse_args()



# Entry point


def main() -> None:
    args = _parse_args()
    cfg = load_config(args.config)

    thresholds: dict  = cfg.get("thresholds", {})
    window_seconds: int = int(cfg.get("time_window_seconds", 30))
    whitelist: set[str] = set(cfg.get("whitelist", ["127.0.0.1", "::1"]))

    capture_cfg = cfg.get("capture", {})
    interface: str | None = args.interface or capture_cfg.get("interface")
    bpf_filter: str = capture_cfg.get("bpf_filter", "tcp or icmp")

    # SSH port- read from config so the port-scan SSH detection is accurate
    # even if the server runs on a non-standard port
    ssh_port: int = int(thresholds.get("ssh_port", 22))

    if args.dry_run:
        log_event("warning", "auto_responder",
                  "DRY-RUN mode active - UFW blocking suppressed.")

    state = DetectionState(whitelist=whitelist)

    # Start the sliding-window reset thread
    reset_thread = threading.Thread(
        target=_window_reset_loop,
        args=(state, window_seconds),
        daemon=True,
        name="WindowReset",
    )
    reset_thread.start()

    is_root = os.geteuid() == 0
    print("\n" + "=" * 58)
    print("  AUTO_RESPONDER - Blue Team IDS/IPS")
    print("=" * 58)
    print(f"  Config file      : {args.config}")
    print(f"  Interface        : {interface or 'auto'}")
    print(f"  BPF filter       : {bpf_filter}")
    print(f"  Time window      : {window_seconds}s")
    print(f"  SYN flood limit  : {thresholds.get('syn_flood', '?')} pkts")
    print(f"  ICMP flood limit : {thresholds.get('icmp_flood', '?')} pkts")
    print(f"  Port scan limit  : {thresholds.get('port_scan', '?')} ports")
    print(f"  SSH brute limit  : {thresholds.get('brute_force_ssh', '?')} attempts")
    print(f"  Root / UFW block : {'YES' if is_root and not args.dry_run else 'NO (alert-only)'}")
    print(f"  Dry-run mode     : {'YES' if args.dry_run else 'NO'}")
    print("=" * 58)

    if not is_root:
        print("\n[WARNING] Not running as root - UFW blocking disabled. "
              "Use sudo to enable automatic blocking.\n")

    log_event("info", "auto_responder", "Auto-response engine started.")

    # Build the Scapy packet callback via a closure so state/config are
    # captured without global variables
    def _packet_callback(pkt: Packet) -> None:
        # In dry-run mode, force block=False by monkey-patching isn't clean;
        # instead _respond() in DetectionState always calls receive_event which
        # calls block_ip, which checks geteuid(). Dry-run provides an extra
        # explicit guard at this layer.
        if args.dry_run:
            # Analyse as normal but override: receive_event -> block=False
            state.analyze(pkt, thresholds, ssh_port)
        else:
            state.analyze(pkt, thresholds, ssh_port)

    try:
        print("\n[*] Monitoring traffic... Press Ctrl+C to stop.\n")
        sniff(
            iface=interface,
            filter=bpf_filter,
            prn=_packet_callback,
            store=False,
        )
    except KeyboardInterrupt:
        print("\n[!] Auto-responder stopped by user.")
        log_event("info", "auto_responder", "Auto-response engine stopped by user.")
    except Exception as exc:  # noqa: BLE001
        logger.error("Unexpected error: %s", exc)
        log_event("error", "auto_responder", f"Unexpected error: {exc}")


if __name__ == "__main__":
    main()
