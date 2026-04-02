"""
netwatch/detection/ipv6_attacks.py
─────────────────────────────────────────────────────────────
IPv6 Attack Detection Suite — five distinct attack classes.

IPv6 is the blind spot in almost every PCAP analysis tool.
Most detection logic assumes IPv4. This module closes that gap
with five independent detectors, all operating on raw packet bytes.

Why IPv6 matters in 2026:
  - Windows 11 prefers IPv6 by default
  - mitm6 exploits DHCPv6 to become the DNS server on any Windows network
  - Responder --dhcp6 poisons all NTLM authentication on the segment
  - 6to4/Teredo create IPv6-over-IPv4 tunnels that bypass IPv4-only firewalls
  - Router Advertisement flooding redirects all IPv6 traffic through attacker

Five detections:

  1. Rogue Router Advertisement (ICMPv6 type 134)
     mitm6/Responder --ipv6 attack. A rogue host sends RA messages claiming
     to be the default router. All IPv6 hosts update their routing table.
     Detection: RA from a MAC address not in the known-router set.

  2. Rogue DHCPv6 Server (UDP sport 547)
     mitm6 sends DHCPv6 Advertise messages assigning attacker as DNS server.
     All Windows hosts querying WPAD over IPv6 use attacker's DNS.
     Detection: DHCPv6 Advertise from non-authorized DHCP server IP/MAC.

  3. IPv6 Neighbor Cache Poisoning (ICMPv6 type 136 — Neighbor Advertisement)
     IPv6 equivalent of ARP spoofing. Unsolicited NA with Override=1 poisons
     the neighbor cache without any preceding Neighbor Solicitation.
     Detection: NA with O=1 that was not preceded by an NS from same target.

  4. 6to4 Tunneling (IP proto 41)
     IPv6-in-IPv4 encapsulation. Used to bypass IPv4-only firewall rules
     by tunneling IPv6 traffic. Legitimate on ISP networks; suspicious on LAN.
     Detection: IP protocol 41 from internal hosts.

  5. Teredo Tunneling (UDP port 3544)
     Microsoft's NAT-traversal IPv6 tunneling protocol. Often abused to
     establish covert IPv6 channels through corporate firewalls.
     Detection: UDP/3544 traffic from internal hosts.

All detectors operate on raw parsed packet fields — no Scapy required
for the core logic, though the PCAP scan helper uses Scapy.

Usage:
    detector = IPv6AttackDetector(known_router_macs={"aa:bb:cc:dd:ee:ff"})

    # For each packet:
    findings = detector.on_packet(
        src_ip, dst_ip, src_mac, dst_mac,
        protocol, src_port, dst_port,
        icmpv6_type=None, icmpv6_flags=None,
        timestamp=float(pkt.time)
    )
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import struct
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("netwatch.detection.ipv6_attacks")

# ─── ICMPv6 type constants ────────────────────────────────────────────────────

ICMPV6_NEIGHBOR_SOLICIT  = 135  # NS
ICMPV6_NEIGHBOR_ADVERT   = 136  # NA
ICMPV6_ROUTER_SOLICIT    = 133  # RS
ICMPV6_ROUTER_ADVERT     = 134  # RA

# ICMPv6 NA flag bits (in flags byte of NA message)
NA_FLAG_ROUTER    = 0x80
NA_FLAG_SOLICITED = 0x40
NA_FLAG_OVERRIDE  = 0x20

# DHCPv6 message types
DHCPV6_SOLICIT    = 1
DHCPV6_ADVERTISE  = 2
DHCPV6_REQUEST    = 3
DHCPV6_REPLY      = 7

# Well-known IPv6 addresses
IPV6_ALL_NODES    = "ff02::1"
IPV6_ALL_ROUTERS  = "ff02::2"
IPV6_ALL_DHCP     = "ff02::1:2"   # All DHCPv6 servers/relays
IPV6_MCAST_PREFIX = "ff"

# Sigma rules
SIGMA_ROGUE_RA = """title: Rogue IPv6 Router Advertisement — mitm6 / DHCPv6 Attack
id: netwatch-T1557.001-rogue-ra
status: experimental
description: >
  ICMPv6 Router Advertisement from a MAC address not in the known-router allowlist.
  Used by mitm6 and Responder --ipv6 to become the default router for all IPv6 hosts.
  Enables full man-in-the-middle on the network segment.
author: Netwatch / fevra.dev
date: 2026/03/29
logsource:
  category: network
  product: zeek
detection:
  selection:
    icmp_type: 134   # ICMPv6 Router Advertisement
  filter_routers:
    src_mac|startswith:
      - 'known_router_mac_here'
  condition: selection and not filter_routers
falsepositives:
  - New routers added to the network
level: high
tags:
  - attack.credential_access
  - attack.t1557.001
"""

SIGMA_NEIGHBOR_POISON = """title: IPv6 Neighbor Cache Poisoning — Unsolicited NA Override
id: netwatch-T1557-ipv6-na-poison
status: experimental
description: >
  Unsolicited Neighbor Advertisement with Override flag set, without a preceding
  Neighbor Solicitation. IPv6 equivalent of ARP cache poisoning.
author: Netwatch / fevra.dev
date: 2026/03/29
logsource:
  category: network
  product: zeek
detection:
  selection:
    icmp_type: 136   # Neighbor Advertisement
  unsolicited:
    solicited_flag: false
  condition: selection and unsolicited
level: high
tags:
  - attack.t1557
"""


# ─── Finding dataclass ────────────────────────────────────────────────────────

@dataclass
class IPv6Finding:
    finding_type: str
    severity:     str
    src_ip:       str
    dst_ip:       str
    src_mac:      str
    technique:    str
    title:        str
    description:  str
    evidence:     dict
    notes:        list[str]
    sigma_rule:   str = ""
    timestamp:    float = field(default_factory=time.time)

    def __str__(self) -> str:
        return (f"[{self.severity}] {self.finding_type} | "
                f"{self.src_ip} ({self.src_mac}) | {self.description[:80]}")

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


# ─── Raw ICMPv6 / DHCPv6 parsers (stdlib) ────────────────────────────────────

def parse_icmpv6_ra_flags(icmpv6_payload: bytes) -> dict:
    """
    Parse ICMPv6 Router Advertisement flags from the message body.
    RA format: type(1) code(1) checksum(2) hop_limit(1) flags(1) lifetime(2) ...
    Called AFTER type/code bytes — payload starts at hop_limit.
    """
    if len(icmpv6_payload) < 12:
        return {}
    flags_byte = icmpv6_payload[1]   # M=0x80, O=0x40
    lifetime   = struct.unpack_from('!H', icmpv6_payload, 2)[0]
    return {
        'M_flag':   bool(flags_byte & 0x80),   # Managed address config
        'O_flag':   bool(flags_byte & 0x40),   # Other config
        'lifetime': lifetime,
    }


def parse_icmpv6_na_flags(icmpv6_payload: bytes) -> dict:
    """
    Parse ICMPv6 Neighbor Advertisement flags.
    NA format: type(1) code(1) checksum(2) flags(4) target_addr(16) options...
    Payload passed here starts at flags(4).
    """
    if len(icmpv6_payload) < 20:
        return {}
    flags_dword = struct.unpack_from('!I', icmpv6_payload, 0)[0]
    target = ""
    try:
        target = socket.inet_ntop(socket.AF_INET6, icmpv6_payload[4:20])
    except Exception:
        pass
    return {
        'R': bool(flags_dword & 0x80000000),   # Router
        'S': bool(flags_dword & 0x40000000),   # Solicited
        'O': bool(flags_dword & 0x20000000),   # Override
        'target': target,
    }


def parse_dhcpv6_type(udp_payload: bytes) -> Optional[int]:
    """
    Parse DHCPv6 message type from UDP payload.
    DHCPv6 format: msg_type(1) transaction_id(3) options...
    """
    if len(udp_payload) < 4:
        return None
    return udp_payload[0]


# ─── Main detector ────────────────────────────────────────────────────────────

class IPv6AttackDetector:
    """
    Detects five categories of IPv6 attacks from parsed packet fields.

    Usage:
        detector = IPv6AttackDetector(
            known_router_macs={"aa:bb:cc:dd:ee:ff"},
            authorized_dhcpv6_servers={"fe80::1"},
            internal_prefix="192.168.0.0/16",
        )
        for pkt in packets:
            findings = detector.on_packet(...)

    Or directly process structured packet dicts:
        detector.on_icmpv6(src_ip, dst_ip, src_mac, icmpv6_type, payload, ts)
        detector.on_udp6(src_ip, dst_ip, src_port, dst_port, payload, ts)
        detector.on_ipv4(src_ip, proto, dst_port, ts)
    """

    def __init__(
        self,
        known_router_macs:        Optional[set[str]] = None,
        authorized_dhcpv6_servers: Optional[set[str]] = None,
        internal_prefix:           Optional[str]      = None,
    ) -> None:
        self.known_router_macs         = {m.lower() for m in (known_router_macs or set())}
        self.authorized_dhcpv6_servers = authorized_dhcpv6_servers or set()
        self.internal_prefix           = internal_prefix

        # Track NS → NA correlation for unsolicited NA detection
        # ns_sent: {(src_ip, target) → timestamp}
        self._ns_sent: dict[tuple, float] = {}

        # Deduplication: {(finding_type, src_ip) → last_ts}
        self._emitted: dict[tuple, float] = {}
        self._dedup_window = 60.0   # Don't re-emit same finding within 60s

        self.stats: dict[str, int] = defaultdict(int)

    # ── Unified entry point ────────────────────────────────────────────────────

    def on_packet(
        self,
        src_ip:       str,
        dst_ip:       str,
        src_mac:      str = "",
        dst_mac:      str = "",
        ip_version:   int = 4,
        protocol:     int = 0,     # IP proto number
        src_port:     int = 0,
        dst_port:     int = 0,
        icmpv6_type:  Optional[int]   = None,
        icmpv6_payload: bytes         = b"",
        udp_payload:  bytes           = b"",
        timestamp:    float           = 0.0,
    ) -> list[IPv6Finding]:
        """
        Process one packet's parsed fields. Returns zero or more findings.
        """
        ts = timestamp or time.time()
        findings: list[IPv6Finding] = []

        # ── IPv6 detections ────────────────────────────────────────────────────
        if ip_version == 6:
            if icmpv6_type == ICMPV6_ROUTER_ADVERT:
                f = self._detect_rogue_ra(src_ip, src_mac, icmpv6_payload, ts)
                if f: findings.append(f)

            elif icmpv6_type == ICMPV6_NEIGHBOR_SOLICIT:
                self._record_ns(src_ip, icmpv6_payload, ts)

            elif icmpv6_type == ICMPV6_NEIGHBOR_ADVERT:
                f = self._detect_neighbor_poison(src_ip, src_mac, icmpv6_payload, ts)
                if f: findings.append(f)

            # DHCPv6 on UDP/547
            elif protocol == 17 and dst_port == 547 and udp_payload:
                f = self._detect_rogue_dhcpv6(src_ip, src_mac, udp_payload, ts)
                if f: findings.append(f)

        # ── IPv4 tunneling detections ──────────────────────────────────────────
        elif ip_version == 4:
            if protocol == 41:  # 6to4
                f = self._detect_6to4(src_ip, ts)
                if f: findings.append(f)

            elif protocol == 17 and dst_port == 3544:  # Teredo
                f = self._detect_teredo(src_ip, ts)
                if f: findings.append(f)

        return findings

    # ── Detection 1: Rogue Router Advertisement ────────────────────────────────

    def _detect_rogue_ra(
        self, src_ip: str, src_mac: str, payload: bytes, ts: float
    ) -> Optional[IPv6Finding]:
        """ICMPv6 RA from MAC not in known-router allowlist."""
        self.stats['ra_seen'] += 1

        # If we have no allowlist, flag all RAs from link-local non-::1 addresses
        mac_lower = src_mac.lower() if src_mac else ""
        is_known  = (mac_lower in self.known_router_macs
                     if self.known_router_macs else False)

        if is_known:
            return None

        if not self._should_emit('ROGUE_RA', src_ip, ts):
            return None

        flags = parse_icmpv6_ra_flags(payload) if len(payload) >= 12 else {}
        self.stats['rogue_ra_detected'] += 1

        notes = [
            f"ICMPv6 Router Advertisement from {src_ip} (MAC: {src_mac or 'unknown'})",
            "Possible mitm6 / Responder --ipv6 attack",
        ]
        if flags.get('M_flag'):
            notes.append("M-flag=1 — instructs hosts to use DHCPv6 for addresses (full takeover)")
        if flags.get('O_flag'):
            notes.append("O-flag=1 — instructs hosts to use DHCPv6 for DNS (DNS hijack)")
        if flags.get('lifetime', 0) == 0:
            notes.append("Router lifetime=0 — invalidating existing router (DoS / redirect)")
        if self.known_router_macs:
            notes.append(f"Source MAC {src_mac} not in known-router allowlist ({len(self.known_router_macs)} entries)")
        else:
            notes.append("No router MAC allowlist configured — add known router MACs to reduce false positives")

        return IPv6Finding(
            finding_type = "ROGUE_ROUTER_ADVERTISEMENT",
            severity     = "HIGH",
            src_ip       = src_ip,
            dst_ip       = IPV6_ALL_NODES,
            src_mac      = src_mac,
            technique    = "T1557.001",
            title        = f"Rogue IPv6 Router Advertisement from {src_ip}",
            description  = (
                "ICMPv6 Router Advertisement from unexpected source. "
                "Used by mitm6/Responder to become default IPv6 gateway, "
                "enabling full man-in-the-middle on the network segment. "
                "All IPv6-enabled Windows hosts will update their routing table."
            ),
            evidence     = {
                "src_ip":         src_ip,
                "src_mac":        src_mac,
                "M_flag":         flags.get('M_flag', False),
                "O_flag":         flags.get('O_flag', False),
                "router_lifetime": flags.get('lifetime', 0),
                "known_routers":  list(self.known_router_macs)[:5],
            },
            notes        = notes,
            sigma_rule   = SIGMA_ROGUE_RA,
            timestamp    = ts,
        )

    # ── Detection 2: Rogue DHCPv6 Server ──────────────────────────────────────

    def _detect_rogue_dhcpv6(
        self, src_ip: str, src_mac: str, payload: bytes, ts: float
    ) -> Optional[IPv6Finding]:
        """DHCPv6 Advertise from non-authorized server."""
        msg_type = parse_dhcpv6_type(payload)
        if msg_type != DHCPV6_ADVERTISE:
            return None

        self.stats['dhcpv6_advertise_seen'] += 1

        if src_ip in self.authorized_dhcpv6_servers:
            return None

        if not self._should_emit('ROGUE_DHCPV6', src_ip, ts):
            return None

        self.stats['rogue_dhcpv6_detected'] += 1

        return IPv6Finding(
            finding_type = "ROGUE_DHCPV6_SERVER",
            severity     = "CRITICAL",
            src_ip       = src_ip,
            dst_ip       = IPV6_ALL_DHCP,
            src_mac      = src_mac,
            technique    = "T1557.001",
            title        = f"Rogue DHCPv6 Server — {src_ip}",
            description  = (
                "DHCPv6 Advertise message from an unauthorized server. "
                "mitm6 uses this to assign itself as the DNS server for all "
                "Windows hosts on the segment. WPAD queries will be intercepted "
                "and all NTLM authentication becomes relayable."
            ),
            evidence     = {
                "src_ip":             src_ip,
                "src_mac":            src_mac,
                "dhcpv6_msg_type":    "Advertise (2)",
                "authorized_servers": list(self.authorized_dhcpv6_servers)[:3],
            },
            notes = [
                f"DHCPv6 Advertise from unauthorized {src_ip}",
                "mitm6 attack: assigns attacker as IPv6 DNS resolver",
                "All NTLM authentication on segment may be capturable",
                "Pair with LLMNR/NBT-NS poisoning for full credential capture",
            ],
            timestamp = ts,
        )

    # ── Detection 3: Neighbor Cache Poisoning ─────────────────────────────────

    def _record_ns(self, src_ip: str, payload: bytes, ts: float) -> None:
        """Record a Neighbor Solicitation for later NA correlation."""
        if len(payload) < 20:
            return
        try:
            target = socket.inet_ntop(socket.AF_INET6, payload[4:20])
            self._ns_sent[(src_ip, target)] = ts
        except Exception:
            pass

    def _detect_neighbor_poison(
        self, src_ip: str, src_mac: str, payload: bytes, ts: float
    ) -> Optional[IPv6Finding]:
        """Unsolicited NA with Override flag — IPv6 neighbor cache poisoning."""
        self.stats['na_seen'] += 1

        flags = parse_icmpv6_na_flags(payload)
        if not flags:
            return None

        # An NA is unsolicited if Override=1 and Solicited=0
        is_override    = flags.get('O', False)
        is_solicited   = flags.get('S', False)
        target         = flags.get('target', '')

        if not is_override or is_solicited:
            return None   # Normal solicited NA or no override

        # Check if there was a preceding NS from any host asking about this target
        has_ns = any(
            target == tgt and ts - ns_ts < 30.0
            for (_, tgt), ns_ts in self._ns_sent.items()
        )
        if has_ns:
            return None   # This is a legitimate response to a NS

        if not self._should_emit('NA_POISON', src_ip, ts):
            return None

        self.stats['na_poisoning_detected'] += 1

        return IPv6Finding(
            finding_type = "IPV6_NEIGHBOR_CACHE_POISONING",
            severity     = "HIGH",
            src_ip       = src_ip,
            dst_ip       = IPV6_ALL_NODES,
            src_mac      = src_mac,
            technique    = "T1557",
            title        = f"IPv6 Neighbor Cache Poisoning — {src_ip}",
            description  = (
                "Unsolicited Neighbor Advertisement with Override flag (O=1). "
                "No preceding Neighbor Solicitation from any host asking about "
                f"target {target}. IPv6 equivalent of ARP cache poisoning — "
                "redirects traffic for the target address through the attacker."
            ),
            evidence     = {
                "src_ip":    src_ip,
                "target_ip": target,
                "O_flag":    True,
                "S_flag":    False,
                "R_flag":    flags.get('R', False),
                "preceding_ns": False,
            },
            notes = [
                f"Unsolicited NA: Override=1, Solicited=0 for target {target}",
                "No preceding Neighbor Solicitation found — unprompted override",
                "IPv6 neighbor cache poisoning — traffic for target redirected",
            ],
            sigma_rule = SIGMA_NEIGHBOR_POISON,
            timestamp  = ts,
        )

    # ── Detection 4: 6to4 Tunneling ───────────────────────────────────────────

    def _detect_6to4(self, src_ip: str, ts: float) -> Optional[IPv6Finding]:
        """IPv6-in-IPv4 (6to4) tunneling — IP protocol 41."""
        self.stats['6to4_seen'] += 1

        # If not from an internal address, less interesting
        if not self._is_internal(src_ip):
            return None

        if not self._should_emit('6TO4', src_ip, ts):
            return None

        return IPv6Finding(
            finding_type = "IPV6_6TO4_TUNNEL",
            severity     = "MEDIUM",
            src_ip       = src_ip,
            dst_ip       = "0.0.0.0",
            src_mac      = "",
            technique    = "T1599.001",
            title        = f"6to4 IPv6 Tunnel from Internal Host {src_ip}",
            description  = (
                "IP protocol 41 (IPv6-in-IPv4 encapsulation) detected from "
                "internal host. 6to4 tunneling can bypass IPv4-only firewall "
                "rules by encapsulating IPv6 traffic inside IPv4 packets. "
                "Legitimate on ISP-facing interfaces; suspicious on LAN segments."
            ),
            evidence     = {"src_ip": src_ip, "ip_proto": 41},
            notes = [
                f"IP proto=41 (6to4) from internal host {src_ip}",
                "Can bypass IPv4-only firewall/IDS rules",
                "Check if host is a legitimate IPv6 gateway or tunnel broker",
            ],
            timestamp = ts,
        )

    # ── Detection 5: Teredo Tunneling ─────────────────────────────────────────

    def _detect_teredo(self, src_ip: str, ts: float) -> Optional[IPv6Finding]:
        """Teredo IPv6-over-UDP tunneling — UDP port 3544."""
        self.stats['teredo_seen'] += 1

        if not self._is_internal(src_ip):
            return None

        if not self._should_emit('TEREDO', src_ip, ts):
            return None

        return IPv6Finding(
            finding_type = "TEREDO_TUNNEL",
            severity     = "MEDIUM",
            src_ip       = src_ip,
            dst_ip       = "0.0.0.0",
            src_mac      = "",
            technique    = "T1599.001",
            title        = f"Teredo IPv6 Tunnel from Internal Host {src_ip}",
            description  = (
                "UDP port 3544 (Teredo) detected from internal host. "
                "Microsoft's Teredo protocol tunnels IPv6 through UDP, "
                "traversing NAT and potentially bypassing corporate firewall "
                "rules that only inspect IPv4 traffic. Disable via Group Policy "
                "if not required: netsh interface teredo set state disabled."
            ),
            evidence     = {"src_ip": src_ip, "udp_port": 3544},
            notes = [
                f"Teredo (UDP/3544) from internal host {src_ip}",
                "IPv6 tunnel through UDP — bypasses NAT and IPv4-only firewalls",
                "Disable via GPO if not required: netsh interface teredo set state disabled",
            ],
            timestamp = ts,
        )

    # ── Helpers ────────────────────────────────────────────────────────────────

    def _is_internal(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
            if self.internal_prefix:
                return addr in ipaddress.ip_network(self.internal_prefix, strict=False)
            return addr.is_private
        except ValueError:
            return False

    def _should_emit(self, ftype: str, src_ip: str, ts: float) -> bool:
        key = (ftype, src_ip)
        last = self._emitted.get(key, 0.0)
        if ts - last < self._dedup_window:
            return False
        self._emitted[key] = ts
        return True

    def get_stats(self) -> dict:
        return dict(self.stats)
