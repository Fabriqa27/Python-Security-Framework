"""
sniffer_defense.py - Real-Time Packet Capture & Anomaly Detection
Part of: Lightweight Python IDS/IPS & Threat Simulation Framework
Role: Blue Team | Layer: Network Monitoring (L3/L4)

Key architecture decisions:
  - NO global packet list -> zero OOM risk
  - BPF filter at kernel level -> CPU not wasted on ARP/broadcast noise
  - Suspicious packets written directly to .pcap (Wireshark-compatible)
  - Protocol counters live in a thread-safe dataclass
  - Anomaly detection forwards events to alert_logger / auto_responder

Usage:
    sudo python sniffer_defense.py
    sudo python sniffer_defense.py --interface eth0 --config ./config.yaml
    sudo python sniffer_defense.py --interface eth0 --pcap-dir ./captures
"""

import argparse
import logging
import os
import sys
import threading
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import yaml
from scapy.all import wrpcap
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.packet import Packet
from scapy.sendrecv import sniff

from alert_logger import log_event, receive_event


# Module logger - alert_logger owns the file handlers; this just feeds it
logger = logging.getLogger("sniffer_defense")


# Load configuration
def load_config(config_path: str) -> dict:
    path = Path(config_path)
    if not path.exists():
        logger.error("Config file not found: %s", path)
        sys.exit(1)
    with path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)



# Thread-safe protocol counter
@dataclass
class _ProtocolCounters:
    """
    All counter mutations go through the lock, making the sniffer
    safe to run with Scapy's multi-threaded packet dispatch.
    """
    tcp: int = 0
    udp: int = 0
    icmp: int = 0
    other: int = 0
    suspicious: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def increment(self, proto: str) -> None:
        with self._lock:
            match proto:
                case "tcp":   self.tcp += 1
                case "udp":   self.udp += 1
                case "icmp":  self.icmp += 1
                case "other": self.other += 1
                case "suspicious": self.suspicious += 1

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "tcp": self.tcp,
                "udp": self.udp,
                "icmp": self.icmp,
                "other": self.other,
                "suspicious": self.suspicious,
                "total": self.tcp + self.udp + self.icmp + self.other,
            }



# PCAP writer
class _PcapWriter:
    """
    Writes suspicious packets directly to a .pcap file using
    Scapy's wrpcap with append=True.

    Rationale: Instead of buffering packets in a list (OOM risk), each
    suspicious packet is flushed to disk immediately. A SOC analyst can
    open the file in Wireshark at any time during the capture session.

    """

    def __init__(self, output_dir: Path) -> None:
        output_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.path = output_dir / f"suspicious_traffic_{timestamp}.pcap"
        self._lock = threading.Lock()
        logger.info("PCAP output file: %s", self.path)

    def write(self, packet: Packet) -> None:
        """Thread-safe append of a single packet to the .pcap file."""
        with self._lock:
            try:
                wrpcap(str(self.path), packet, append=True)
            except Exception as exc:  # noqa: BLE001
                logger.error("Failed to write packet to PCAP: %s", exc)




# Anomaly detection rules
def _detect_anomalies(
    packet: Packet,
    cfg: dict,
    pcap_writer: _PcapWriter,
    counters: _ProtocolCounters,
    whitelist: set[str],
) -> None:
    """
    Evaluate a single packet against detection rules.
    Suspicious packets are:
      1. Forwarded to alert_logger (persistent log + optional UFW block)
      2. Written to the session .pcap file for forensic analysis

    Detection rules applied here are intentionally lightweight - the
    heavy stateful correlation (sliding windows, flood thresholds) lives
    in auto_responder.py to keep concerns separated.
    """
    if IP not in packet:
        return

    src_ip: str = packet[IP].src
    dst_ip: str = packet[IP].dst

    if src_ip in whitelist:
        return

    thr = cfg.get("thresholds", {})
    udp_large = int(thr.get("udp_large_bytes", 500))
    ip_large = int(thr.get("ip_large_bytes", 1500))

    suspicious = False
    attack_type: str | None = None

    # SYN-only packet -> potential SYN scan or SYN flood probe
    if TCP in packet and packet[TCP].flags == 0x02:
        logger.warning(
            "[SYN_PROBE] %s -> %s:%d",
            src_ip, dst_ip, packet[TCP].dport,
        )
        suspicious = True
        attack_type = "SYN_FLOOD"

    # XMAS scan - FIN+PSH+URG set simultaneously (sent by Red Team packet_attack.py)
    elif TCP in packet and int(packet[TCP].flags) == 0x29:
        logger.warning("[XMAS_SCAN] %s -> %s", src_ip, dst_ip)
        suspicious = True
        attack_type = "XMAS_SCAN"

    # Oversized UDP payload
    elif UDP in packet and len(packet[UDP]) > udp_large:
        logger.warning(
            "[UDP_LARGE] %s -> %s | size=%d bytes",
            src_ip, dst_ip, len(packet[UDP]),
        )
        suspicious = True
        attack_type = "UDP_FLOOD"

    # Oversized IP packet (fragmentation attack / amplification)
    elif packet[IP].len > ip_large:
        logger.warning(
            "[IP_LARGE] %s -> %s | len=%d bytes",
            src_ip, dst_ip, packet[IP].len,
        )
        suspicious = True
        attack_type = "UNUSUAL_PORT"

    if suspicious and attack_type:
        counters.increment("suspicious")
        pcap_writer.write(packet)
        receive_event(
            source="sniffer_defense",
            attack_type=attack_type,
            ip=src_ip,
            block=False, # Block decision delegated to auto_responder thresholds
        )



# Packet callback factory
def _build_packet_handler(
    cfg: dict,
    pcap_writer: _PcapWriter,
    counters: _ProtocolCounters,
    whitelist: set[str],
):
    
    """
    Returns a closure that Scapy calls for every captured packet.
    Using a closure avoids global state while keeping the callback signature
    compatible with Scapy's prn parameter (single argument).
    """
    def _handle(packet: Packet) -> None:
        if IP not in packet:
            return

        # Protocol counter update
        if TCP in packet:
            counters.increment("tcp")
        elif UDP in packet:
            counters.increment("udp")
        elif ICMP in packet:
            counters.increment("icmp")
        else:
            counters.increment("other")

        # Anomaly detection
        _detect_anomalies(packet, cfg, pcap_writer, counters, whitelist)

    return _handle



# Summary printer
def _print_summary(counters: _ProtocolCounters, pcap_path: Path) -> None:
    snap = counters.snapshot()
    print("\n" + "=" * 55)
    print("  CAPTURE SUMMARY")
    print("=" * 55)
    for proto, count in snap.items():
        print(f"  {proto.upper():<15} {count}")
    print(f"\n  PCAP saved -> {pcap_path}")
    print("=" * 55)

    log_event(
        "info", "sniffer_defense",
        "Capture session ended",
        attack_type=None,
    )



# CLI

def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Blue Team - Real-Time Packet Sniffer & Anomaly Detector",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sudo python sniffer_defense.py\n"
            "  sudo python sniffer_defense.py --interface eth0\n"
            "  sudo python sniffer_defense.py --interface ens33 --pcap-dir ./captures\n\n"
            "NOTE: Scapy requires root/Administrator privileges for raw socket access."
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
        help="Network interface to listen on (default: Scapy's auto-detected default)",
    )
    parser.add_argument(
        "--pcap-dir",
        default=None,
        help="Directory for .pcap output files (overrides config.yaml)",
    )
    parser.add_argument(
        "--filter",
        default=None,
        help='BPF filter string (default: from config.yaml). Example: "tcp port 80"',
    )
    return parser.parse_args()



# Entry point
def main() -> None:
    if os.geteuid() != 0:
        print("[ERROR] This script must be run as root (sudo).")
        sys.exit(1)

    args = _parse_args()
    cfg = load_config(args.config)

    capture_cfg = cfg.get("capture", {})
    whitelist: set[str] = set(cfg.get("whitelist", ["127.0.0.1", "::1"]))

    # Resolve interface and BPF filter (CLI overrides config file)
    interface: str | None = args.interface or capture_cfg.get("interface")
    bpf_filter: str = args.filter or capture_cfg.get("bpf_filter", "tcp or icmp")

    # Resolve pcap output directory (CLI overrides config file)
    pcap_dir_str: str = args.pcap_dir or capture_cfg.get("pcap_output_dir", "./captures")
    pcap_dir = Path(pcap_dir_str)

    # Initialise shared state.
    pcap_writer = _PcapWriter(pcap_dir)
    counters = _ProtocolCounters()

    # Build the packet handler closure
    handler = _build_packet_handler(cfg, pcap_writer, counters, whitelist)

    print("\n" + "=" * 55)
    print("  SNIFFER_DEFENSE - Blue Team IDS")
    print("=" * 55)
    print(f"  Interface  : {interface or 'auto'}")
    print(f"  BPF filter : {bpf_filter}")
    print(f"  PCAP output: {pcap_writer.path}")
    print(f"  Whitelist  : {sorted(whitelist)}")
    print("=" * 55)
    print("\n[*] Capturing traffic... Press Ctrl+C to stop.\n")

    # Scapy's sniff() is excellent for PoC and lab environments.
    # In a production inline IPS, replace this with NetfilterQueue (NFQUEUE):
    # from netfilterqueue import NetfilterQueue
    # This would require: iptables -I INPUT -j NFQUEUE --queue-num 0

    log_event("info", "sniffer_defense", "Capture session started", attack_type=None)

    try:
        sniff(
            iface=interface,
            filter=bpf_filter, # BPF - kernel discards noise
            prn=handler,
            store=False, #  Do NOT buffer packets in RAM.
        )
    except KeyboardInterrupt:
        print("\n[!] Capture stopped by user.")
    except Exception as exc:  # noqa: BLE001
        logger.error("Unexpected error during capture: %s", exc)
    finally:
        _print_summary(counters, pcap_writer.path)


if __name__ == "__main__":
    main()
