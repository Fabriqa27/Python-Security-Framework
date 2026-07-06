#!/usr/bin/env bash
# firewall_hardening.sh - UFW Firewall Configuration & Hardening
# Part of: Lightweight Python IDS/IPS & Threat Simulation Framework
# Role: Blue Team | Layer: Network Perimeter
#
# Usage:
#   sudo ./firewall_hardening.sh
#   sudo ./firewall_hardening.sh --http --https    # enable web ports
#   sudo ./firewall_hardening.sh --dry-run         # preview rules, no changes
#
# Requirements: UFW installed, root/sudo privileges


set -euo pipefail
# set -e : exit immediately on any command failure
# set -u : treat unset variables as errors
# set -o pipefail : a pipeline fails if any command in it fails


# Colour helpers - degrade gracefully on non-ANSI terminals
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

info()    { echo -e "${CYAN}[INFO]${RESET}  $*"; }
ok()      { echo -e "${GREEN}[OK]${RESET}    $*"; }
warn()    { echo -e "${YELLOW}[WARN]${RESET}  $*"; }
err()     { echo -e "${RED}[ERROR]${RESET} $*" >&2; }
section() { echo -e "\n${BOLD}$*${RESET}"; }



# Parse optional flags
DRY_RUN=false
ALLOW_HTTP=false
ALLOW_HTTPS=false

for arg in "$@"; do
    case "$arg" in
        --dry-run)  DRY_RUN=true  ;;
        --http)     ALLOW_HTTP=true  ;;
        --https)    ALLOW_HTTPS=true ;;
        *)
            err "Unknown argument: $arg"
            echo "Usage: $0 [--dry-run] [--http] [--https]"
            exit 1
            ;;
    esac
done


# Root check

if [[ "$EUID" -ne 0 ]]; then
    err "This script must be run as root (sudo)."
    exit 1
fi


# UFW presence check

if ! command -v ufw &>/dev/null; then
    err "UFW not found."
    info "Install with: sudo apt update && sudo apt install -y ufw"
    exit 1
fi


# Dry-run wrapper
# In --dry-run mode, every UFW command is printed but NOT executed.
# Allows administrators to audit the rule set before applying it.

ufw_exec() {
    if [[ "$DRY_RUN" == true ]]; then
        echo "  [DRY-RUN] ufw $*"
    else
        ufw "$@"
    fi
}

#
# iptables-save captures the FULL current ruleset (UFW, Docker,
# custom chains) to a timestamped file before any modification is made.
# Restore with: sudo iptables-restore < /root/firewall_backups/backup_<date>.bak
BACKUP_DIR="/root/firewall_backups"
BACKUP_FILE="${BACKUP_DIR}/firewall_backup_$(date +%Y%m%dT%H%M%S).bak"

section "Creating iptables Backup:"


if [[ "$DRY_RUN" == false ]]; then
    mkdir -p "$BACKUP_DIR"
    if iptables-save > "$BACKUP_FILE" 2>/dev/null; then
        ok "Backup saved -> ${BACKUP_FILE}"
        info "Restore with: sudo iptables-restore < ${BACKUP_FILE}"
    else
        warn "iptables-save failed - proceeding without backup."
        warn "Ensure iptables is installed: sudo apt install iptables"
    fi
else
    info "[DRY-RUN] Would save iptables backup to: ${BACKUP_FILE}"
fi




# This block reads the Port directive from sshd_config and falls back to 22
# only if the directive is absent or the file is unreadable.
section "=== Detecting SSH Port ==="

SSHD_CONFIG="/etc/ssh/sshd_config"
SSH_PORT=22   # safe default

if [[ -f "$SSHD_CONFIG" ]]; then
    # awk reads lines where the first non-comment token is "Port",
    # prints the second field, and takes only the last match.
    DETECTED_PORT=$(awk '
        /^[[:space:]]*Port[[:space:]]+[0-9]+/ {
            port = $2
        }
        END { if (port) print port }
    ' "$SSHD_CONFIG")

    if [[ -n "$DETECTED_PORT" ]] && [[ "$DETECTED_PORT" =~ ^[0-9]+$ ]]; then
        SSH_PORT="$DETECTED_PORT"
        ok "SSH port detected from sshd_config: ${SSH_PORT}"
    else
        warn "Could not parse SSH port from ${SSHD_CONFIG} - using default: ${SSH_PORT}"
    fi
else
    warn "${SSHD_CONFIG} not found - using default SSH port: ${SSH_PORT}"
fi


# Disable and reset UFW
section "Resetting UFW:"

info "Disabling UFW for safe reconfiguration..."
ufw_exec --force disable

info "Resetting all rules..."
ufw_exec --force reset


# Default policies

section "Applying Default Policies:"

ufw_exec default deny incoming
ok "DEFAULT DENY  <- all inbound traffic"

ufw_exec default allow outgoing
ok "DEFAULT ALLOW -> all outbound traffic"

ufw_exec default deny routed
ok "DEFAULT DENY  ↔ forwarded/routed traffic"


# Essential rules

section "=== Allowing Essential Services ==="

# 'limit' enforces UFW's built-in rate-limit: >6 connections in 30s -> block.
ufw_exec limit "${SSH_PORT}/tcp" comment "SSH rate-limited (port auto-detected from sshd_config)"
ok "Port ${SSH_PORT}/TCP  (SSH) - allowed with rate-limiting"

# Loopback  required for inter-process communication on localhost
ufw_exec allow in on lo comment "Loopback interface"
ok "Loopback interface (lo) - allowed"

# Optional web ports (only when flags are passed)
if [[ "$ALLOW_HTTP" == true ]]; then
    ufw_exec allow 80/tcp comment "HTTP"
    ok "Port 80/TCP  (HTTP)  - allowed"
fi

if [[ "$ALLOW_HTTPS" == true ]]; then
    ufw_exec allow 443/tcp comment "HTTPS"
    ok "Port 443/TCP (HTTPS) - allowed"
fi


# Security hardening rules

section "Applying Hardening Rules "

# ICMP rate-limiting - allows diagnostic pings but resists ICMP flood
ufw_exec limit from any proto icmp comment "ICMP rate-limit (anti-flood)"
ok "ICMP - rate-limited"

# These are the exact packet types sent by Red Team packet_attack.py (--mode malformed).
# UFW/iptables drops them silently; they never reach the application layer.
if [[ "$DRY_RUN" == false ]]; then
    iptables -A INPUT -m conntrack --ctstate INVALID -j DROP
    ok "Invalid/malformed packets (INVALID state) - dropped at iptables level"
else
    info "[DRY-RUN] Would add: iptables -A INPUT -m conntrack --ctstate INVALID -j DROP"
fi

if [[ "$DRY_RUN" == false ]]; then
    iptables -A INPUT -p tcp ! --syn -m conntrack --ctstate NEW -j DROP
    ok "New TCP without SYN  dropped"
else
    info "[DRY-RUN] Would add: iptables -A INPUT -p tcp ! --syn -m conntrack --ctstate NEW -j DROP"
fi


# UFW logging
section "Configuring Logging:"

ufw_exec logging medium
ok "UFW logging enabled (level: medium) -> /var/log/ufw.log"


# Enable UFW

section "Activating Firewall:"

ufw_exec --force enable
ok "UFW activated and running"


# Status summary

section ":Final Firewall Status:"

if [[ "$DRY_RUN" == false ]]; then
    ufw status verbose
else
    info "[DRY-RUN] Skipping status display - no changes were made."
fi

echo ""
section "Security Summary:"
echo "  Inbound traffic   : DENIED by default"
echo "  Outbound traffic  : ALLOWED"
echo "  SSH (port ${SSH_PORT})    : ALLOWED - rate-limited (anti-brute-force)"
echo "  ICMP              : RATE-LIMITED (anti-flood)"
echo "  INVALID packets   : DROPPED (iptables)"
[[ "$ALLOW_HTTP"  == true ]] && echo "  HTTP  (port 80)   : ALLOWED"
[[ "$ALLOW_HTTPS" == true ]] && echo "  HTTPS (port 443)  : ALLOWED"
echo "  UFW logging       : ACTIVE -> /var/log/ufw.log"
echo "  Backup            : ${BACKUP_FILE}"
echo ""
info "Review UFW logs  : sudo tail -f /var/log/ufw.log"
info "Check UFW status : sudo ufw status verbose"
info "Restore backup   : sudo iptables-restore < ${BACKUP_FILE}"

if [[ "$DRY_RUN" == true ]]; then
    warn "DRY-RUN mode -- no rules were applied. Re-run without --dry-run to apply."
fi

exit 0
