#!/usr/bin/env bash
# Linux PMTU / MTU Diagnostic & Hardening Notes for Hybrid PQC ClientHello
# Hybrid X25519MLKEM768 ClientHello is ~1529-1600+ bytes (exceeds single 1500-byte Ethernet frame).
# SecP384r1MLKEM1024 + ML-DSA-87 chains span multiple TCP segments (cert chain ~12-18 KB).
set -euo pipefail

# Inspect interface MTU and TCP PMTU probing state:
ip link show
sysctl net.ipv4.tcp_mtu_probing
sysctl net.ipv4.ip_no_pmtu_disc

# Recommended baseline when middleboxes drop ICMP Fragmentation Needed:
# net.ipv4.tcp_mtu_probing = 1
# net.ipv4.ip_no_pmtu_disc = 0

# Verify no silent firewall drops with PQCMap:
# pqcmap scan --probe-pqc --timeout 6s tls://target.internal:443
