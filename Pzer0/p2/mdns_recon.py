"""
netwatch/detection/mdns_recon.py

mDNS / LLMNR / SSDP Reconnaissance Detection
──────────────────────────────────────────────
Pure Python — zero external dependencies.

Detects adversarial use of multicast service discovery protocols:

  1. mDNS (Multicast DNS, RFC 6762)
       Port 5353 UDP to 224.0.0.251
       BloodHound/Responder-style enumeration: >100 queries/minute from
       a single source querying ALL service types sequentially
       (_smb, _rdp, _ssh, _ftp, _http, _ldap, _kerberos, _rdp)

  2. LLMNR (Link-Local Multicast Name Resolution, RFC 4795)
       Port 5355 UDP to 224.0.0.252
       Responder poisoning precursor: queries for non-existent hostnames
       Flood pattern: >10 LLMNR queries from one source in 60 seconds

  3. SSDP (Simple Service Discovery Protocol, DLNA/UPnP)
       Port 1900 UDP to 239.255.255.250
       M-SEARCH with ST: ssdp:all = "give me EVERYTHING" (attacker)
       vs ST: urn:schemas-upnp-org:... = specific type (legitimate)

  4. NBT-NS (NetBIOS Name Service)
       Port 137 UDP, broadcast
       Responder uses NBT-NS poisoning alongside LLMNR
       Flood: >5 NBT-NS broadcasts in 30 seconds from one source

Background:
    Responder (lgandx/Responder), Inveigh (Kevin Robertson), and
    BloodHound (with Sharphound collector) all generate characteristic
    multicast traffic:

    Responder pattern:
      - Listens on all four protocols simultaneously (mDNS, LLMNR, NBT-NS, SSDP)
      - Automatically responds to queries with attacker IP
      - Captures NTLMv2 hashes from clients that follow the poisoned response
      - Network tell: queries for obviously-fake hostnames (test-machine, wpad,
        isatap) mixed with rapid bursts for real hostnames

    BloodHound mDNS enumeration:
      - Queries all service types in sequence to discover network services
      - Typically generates 50-200 mDNS queries within 30 seconds
      - Queries: _smb._tcp.local, _rdp._tcp.local, _ssh._tcp.local,
                 _ftp._tcp.local, _http._tcp.local, _ldap._tcp.local,
                 _kerberos._tcp.local, _wsman._tcp.local

    SSDP catch-all attack:
      - M-SEARCH * HTTP/1.1 with ST: ssdp:all
      - Normal devices query specific service types (e.g., ST: urn:schemas-upnp...)
      - ST: ssdp:all requests ALL device types simultaneously = enumeration

MITRE ATT&CK:
    T1046   — Network Service Discovery
    T1557.001 — LLMNR/NBT-NS Poisoning (Adversary-in-the-Middle)
    T1135   — Network Share Discovery

Usage:
    from netwatch.detection.mdns_recon import MDNSReconDetector

    detector = MDNSReconDetector()

    findings = detector.on_mdns(
        src_ip="192.168.1.50",
        dst_ip="224.0.0.251",
        udp_payload=raw_bytes,
        timestamp=1711123456.0,
    )

    findings += detector.on_llmnr(
        src_ip="192.168.1.50",
        dst_ip="224.0.0.252",
        udp_payload=raw_bytes,
        timestamp=1711123456.0,
    )

    findings += detector.on_ssdp(
        src_ip="192.168.1.50",
        dst_ip="239.255.255.250",
        payload=raw_bytes,
        timestamp=1711123456.0,
    )
"""

from __future__ import annotations

import logging
import re
import struct
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("netwatch.detection.mdns")


# ─── Multicast addresses and ports ────────────────────────────────────────────

MDNS_MULTICAST_ADDR   = "224.0.0.251"
MDNS_PORT             = 5353

LLMNR_MULTICAST_ADDR  = "224.0.0.252"
LLMNR_PORT            = 5355

SSDP_MULTICAST_ADDR   = "239.255.255.250"
SSDP_PORT             = 1900

NBTNS_PORT            = 137
NBTNS_BROADCAST       = "255.255.255.255"


# ─── Service types that BloodHound/Sharphound queries ─────────────────────────

BLOODHOUND_SERVICE_TYPES: set[bytes] = {
    b"_smb._tcp.local",
    b"_rdp._tcp.local",
    b"_ssh._tcp.local",
    b"_ftp._tcp.local",
    b"_http._tcp.local",
    b"_https._tcp.local",
    b"_ldap._tcp.local",
    b"_kerberos._tcp.local",
    b"_kerberos._udp.local",
    b"_gc._tcp.local",          # Global Catalog
    b"_wsman._tcp.local",       # WS-Management / WinRM
    b"_wsmans._tcp.local",      # WinRM over TLS
    b"_msdcs.local",            # Microsoft Domain Controllers
}

# Number of distinct BloodHound service types seen → escalation
BLOODHOUND_SERVICE_MIN = 4    # 4+ types = suspicious
BLOODHOUND_SERVICE_HIGH = 6   # 6+ types = HIGH

# Rate thresholds
MDNS_RATE_THRESHOLD   = 30    # queries/minute from single source
MDNS_RATE_CRITICAL    = 100   # queries/minute (aggressive scan)
LLMNR_RATE_THRESHOLD  = 10    # queries in 60 seconds
NBTNS_RATE_THRESHOLD  = 5     # broadcasts in 30 seconds


# ─── DNS/mDNS/LLMNR wire format parser ────────────────────────────────────────

def _parse_dns_name(data: bytes, offset: int, max_depth: int = 10) -> tuple[bytes, int]:
    """
    Parse a DNS/mDNS label-encoded name from bytes.

    Returns (name_bytes, new_offset).
    Handles compression pointers (RFC 1035 §4.1.4).
    """
    labels: list[bytes] = []
    original_offset = offset
    jumped = False
    depth  = 0

    while offset < len(data) and depth < max_depth:
        length = data[offset]

        if length == 0:
            offset += 1
            break

        if length & 0xC0 == 0xC0:
            # Compression pointer
            if offset + 1 >= len(data):
                break
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                original_offset = offset + 2
            offset = ptr
            jumped = True
            depth += 1
            continue

        offset += 1
        if offset + length > len(data):
            break
        labels.append(data[offset:offset + length].lower())
        offset += length

    name = b".".join(labels)
    end_offset = original_offset if jumped else offset
    return name, end_offset


def extract_mdns_questions(data: bytes) -> list[bytes]:
    """
    Extract question names from a mDNS/DNS packet.

    Returns list of lowercase FQDN bytes (e.g., b"_smb._tcp.local").
    """
    names: list[bytes] = []
    if len(data) < 12:
        return names

    try:
        # DNS header: ID(2) FLAGS(2) QDCOUNT(2) ANCOUNT(2) NSCOUNT(2) ARCOUNT(2)
        flags   = struct.unpack_from("!H", data, 2)[0]
        qdcount = struct.unpack_from("!H", data, 4)[0]
        qr_bit  = (flags >> 15) & 1     # 0 = query, 1 = response

        if qr_bit != 0:
            return names  # only interested in queries

        offset = 12
        for _ in range(min(qdcount, 10)):
            name, offset = _parse_dns_name(data, offset)
            if name:
                names.append(name)
            offset += 4  # skip QTYPE + QCLASS
    except (struct.error, IndexError):
        pass

    return names


def extract_llmnr_query(data: bytes) -> Optional[bytes]:
    """
    Extract the query name from an LLMNR packet (RFC 4795).

    LLMNR uses the same header format as DNS.
    Returns lowercase name bytes or None.
    """
    if len(data) < 12:
        return None
    try:
        flags  = struct.unpack_from("!H", data, 2)[0]
        qr_bit = (flags >> 15) & 1
        if qr_bit != 0:
            return None

        qdcount = struct.unpack_from("!H", data, 4)[0]
        if qdcount == 0:
            return None

        name, _ = _parse_dns_name(data, 12)
        return name if name else None
    except (struct.error, IndexError):
        return None


def is_ssdp_catch_all(payload: bytes) -> tuple[bool, str]:
    """
    Detect SSDP M-SEARCH with ST: ssdp:all.

    Returns (is_catch_all: bool, st_value: str).
    """
    try:
        text = payload.decode("ascii", errors="replace").upper()
    except Exception:
        return False, ""

    if "M-SEARCH" not in text:
        return False, ""

    # Extract ST: header (must be a line starting with ST:, not part of HOST:)
    st_match = re.search(r"(?m)^ST:\s*([^\r\n]+)", text)
    st_value = st_match.group(1).strip().lower() if st_match else ""

    is_catch_all = "ssdp:all" in st_value or st_value == "*"
    return is_catch_all, st_value


# ─── Findings ─────────────────────────────────────────────────────────────────

@dataclass
class MDNSFinding:
    finding_type:  str
    severity:      str
    src_ip:        str
    dst_ip:        str
    proto:         str       # mDNS | LLMNR | SSDP | NBT-NS
    title:         str
    description:   str
    technique:     str
    evidence:      dict = field(default_factory=dict)
    chain:         list[str] = field(default_factory=list)
    timestamp:     float = field(default_factory=time.time)

    def __str__(self) -> str:
        return (f"[{self.severity}] {self.proto}/{self.finding_type} | "
                f"{self.src_ip} → {self.dst_ip} | {self.description[:70]}")

    def to_dict(self) -> dict:
        return {
            "finding_type": self.finding_type,
            "severity":     self.severity,
            "src_ip":       self.src_ip,
            "proto":        self.proto,
            "title":        self.title,
            "description":  self.description,
            "technique":    self.technique,
            "evidence":     self.evidence,
            "chain":        self.chain,
            "timestamp":    self.timestamp,
        }


# ─── Per-source state ─────────────────────────────────────────────────────────

@dataclass
class HostDiscoveryState:
    src_ip: str
    # mDNS query timestamps
    mdns_times:    deque = field(default_factory=lambda: deque(maxlen=500))
    # All mDNS names queried
    mdns_names:    list[bytes] = field(default_factory=list)
    # mDNS service types queried (from _service._proto.local pattern)
    mdns_services: set[bytes] = field(default_factory=set)
    # LLMNR query timestamps
    llmnr_times:   deque = field(default_factory=lambda: deque(maxlen=200))
    # LLMNR names queried (for fictitious name detection)
    llmnr_names:   list[bytes] = field(default_factory=list)
    # NBT-NS query timestamps
    nbtns_times:   deque = field(default_factory=lambda: deque(maxlen=100))
    # SSDP M-SEARCH catch-all count
    ssdp_catchall: int = 0
    # Dedup
    emitted: set[str] = field(default_factory=set)

    def mdns_rate_per_minute(self, now: float = 0.0) -> float:
        now = now or time.time()
        recent = [t for t in self.mdns_times if now - t <= 60.0]
        return len(recent) / 1.0  # per minute

    def llmnr_count_60s(self, now: float = 0.0) -> int:
        now = now or time.time()
        return sum(1 for t in self.llmnr_times if now - t <= 60.0)

    def nbtns_count_30s(self, now: float = 0.0) -> int:
        now = now or time.time()
        return sum(1 for t in self.nbtns_times if now - t <= 30.0)

    def bloodhound_service_count(self) -> int:
        """Count how many BloodHound-specific service types have been queried."""
        return len(self.mdns_services & BLOODHOUND_SERVICE_TYPES)


# ─── Main detector ─────────────────────────────────────────────────────────────

class MDNSReconDetector:
    """
    Stateful multicast reconnaissance detector.

    Tracks mDNS, LLMNR, SSDP, and NBT-NS activity per source IP
    and identifies patterns consistent with BloodHound collection,
    Responder poisoning setup, or SSDP enumeration.

    Call on_mdns(), on_llmnr(), on_ssdp(), on_nbtns() for each
    packet of the corresponding type.
    """

    def __init__(
        self,
        mdns_rate_threshold:  int = MDNS_RATE_THRESHOLD,
        llmnr_threshold:      int = LLMNR_RATE_THRESHOLD,
        bloodhound_min:       int = BLOODHOUND_SERVICE_MIN,
    ):
        self._mdns_thresh    = mdns_rate_threshold
        self._llmnr_thresh   = llmnr_threshold
        self._bh_min         = bloodhound_min
        self._hosts: dict[str, HostDiscoveryState] = {}
        self.stats: dict[str, int] = defaultdict(int)

    # ── Public API ─────────────────────────────────────────────────────────────

    def on_mdns(
        self,
        src_ip:      str,
        dst_ip:      str,
        udp_payload: bytes,
        timestamp:   float = 0.0,
    ) -> list[MDNSFinding]:
        """Process an mDNS packet (port 5353, dst 224.0.0.251)."""
        ts    = timestamp or time.time()
        host  = self._get_host(src_ip)
        names = extract_mdns_questions(udp_payload)

        if not names:
            return []

        self.stats["mdns_queries"] += 1
        host.mdns_times.append(ts)
        host.mdns_names.extend(names[:5])

        # Track service types
        for name in names:
            # Service pointer format: _service._proto.local
            if name.startswith(b"_") and b"._" in name:
                # Normalize: _smb._tcp.local → keep as is
                host.mdns_services.add(name)

        findings: list[MDNSFinding] = []
        findings.extend(self._check_mdns_rate(host, src_ip, dst_ip, ts))
        findings.extend(self._check_bloodhound_mdns(host, src_ip, dst_ip, ts))
        return findings

    def on_llmnr(
        self,
        src_ip:      str,
        dst_ip:      str,
        udp_payload: bytes,
        timestamp:   float = 0.0,
    ) -> list[MDNSFinding]:
        """Process an LLMNR packet (port 5355, dst 224.0.0.252)."""
        ts   = timestamp or time.time()
        host = self._get_host(src_ip)

        name = extract_llmnr_query(udp_payload)
        if name is None:
            return []

        self.stats["llmnr_queries"] += 1
        host.llmnr_times.append(ts)
        host.llmnr_names.append(name[:64])

        findings: list[MDNSFinding] = []
        findings.extend(self._check_llmnr_flood(host, src_ip, dst_ip, ts))
        findings.extend(self._check_responder_names(host, src_ip, dst_ip, ts))
        return findings

    def on_ssdp(
        self,
        src_ip:   str,
        dst_ip:   str,
        payload:  bytes,
        timestamp: float = 0.0,
    ) -> list[MDNSFinding]:
        """Process an SSDP packet (port 1900, dst 239.255.255.250)."""
        ts   = timestamp or time.time()
        host = self._get_host(src_ip)

        is_catch_all, st_value = is_ssdp_catch_all(payload)
        if not is_catch_all:
            return []

        self.stats["ssdp_catchall_count"] += 1
        host.ssdp_catchall += 1

        dedup = f"SSDP_{src_ip}"
        if dedup in host.emitted:
            return []
        host.emitted.add(dedup)

        return [MDNSFinding(
            finding_type="SSDP_CATCHALL_SCAN",
            severity="MEDIUM",
            src_ip=src_ip, dst_ip=dst_ip, proto="SSDP",
            title="SSDP M-SEARCH ST: ssdp:all — Network Device Enumeration",
            description=(
                f"SSDP M-SEARCH from {src_ip} with ST: ssdp:all — "
                "requesting all UPnP device types simultaneously. "
                "Legitimate UPnP clients query specific device types "
                "(e.g., ST: urn:schemas-upnp-org:device:MediaRenderer:1). "
                "ST: ssdp:all is used by network scanners and BloodHound "
                "to enumerate ALL discoverable devices on the subnet."
            ),
            technique="T1046",
            evidence={
                "st_value":         st_value,
                "catchall_count":   host.ssdp_catchall,
                "legitimate_format": "ST: urn:schemas-upnp-org:...",
            },
            chain=["→ All UPnP devices will respond, revealing topology"],
            timestamp=ts,
        )]

    def on_nbtns(
        self,
        src_ip:      str,
        dst_ip:      str,
        udp_payload: bytes,
        timestamp:   float = 0.0,
    ) -> list[MDNSFinding]:
        """Process a NetBIOS Name Service packet (port 137)."""
        ts   = timestamp or time.time()
        host = self._get_host(src_ip)

        # NBT-NS query: OPCODE = 0 in FLAGS word (bits 11-14)
        if len(udp_payload) < 12:
            return []
        try:
            flags  = struct.unpack_from("!H", udp_payload, 2)[0]
            opcode = (flags >> 11) & 0xF
            qr_bit = (flags >> 15) & 1
            if qr_bit != 0 or opcode != 0:
                return []  # not a query
        except struct.error:
            return []

        self.stats["nbtns_queries"] += 1
        host.nbtns_times.append(ts)
        count_30s = host.nbtns_count_30s(ts)

        if count_30s >= NBTNS_RATE_THRESHOLD:
            dedup = f"NBTNS_{src_ip}"
            if dedup in host.emitted:
                return []
            host.emitted.add(dedup)
            self.stats["nbtns_findings"] += 1

            return [MDNSFinding(
                finding_type="NBTNS_FLOOD",
                severity="HIGH",
                src_ip=src_ip, dst_ip=dst_ip, proto="NBT-NS",
                title="NBT-NS Flood — Responder Poisoning Precursor",
                description=(
                    f"{count_30s} NBT-NS broadcast queries from {src_ip} "
                    f"in 30 seconds. "
                    "Responder listens on NBT-NS alongside LLMNR and mDNS. "
                    "High-rate NBT-NS queries are a fingerprint of Responder, "
                    "Inveigh, or MetaSploit's LLMNR/NBT-NS spoofer. "
                    "These tools capture NTLMv2 hashes from clients that "
                    "follow the poisoned responses."
                ),
                technique="T1557.001",
                evidence={
                    "queries_30s": count_30s,
                    "threshold":   NBTNS_RATE_THRESHOLD,
                },
                chain=[
                    "→ Responder/Inveigh poisoning NBT-NS responses",
                    "→ Clients authenticate to attacker IP",
                    "→ NTLMv2 hashes captured for offline cracking",
                    "→ Or NTLM relay to SMB/LDAP target",
                ],
                timestamp=ts,
            )]

        return []

    # ── Detection sub-checks ───────────────────────────────────────────────────

    def _check_mdns_rate(
        self,
        host: HostDiscoveryState,
        src_ip: str, dst_ip: str, ts: float,
    ) -> list[MDNSFinding]:
        """High-rate mDNS = automated scanner."""
        rate = host.mdns_rate_per_minute(ts)

        if rate < self._mdns_thresh:
            return []

        sev   = "CRITICAL" if rate >= MDNS_RATE_CRITICAL else "HIGH"
        dedup = f"MDNS_RATE_{src_ip}"
        if dedup in host.emitted:
            return []
        host.emitted.add(dedup)
        self.stats["mdns_rate_findings"] += 1

        return [MDNSFinding(
            finding_type="MDNS_RATE_FLOOD",
            severity=sev,
            src_ip=src_ip, dst_ip=dst_ip, proto="mDNS",
            title="mDNS Query Flood — Automated Network Scanner",
            description=(
                f"{rate:.0f} mDNS queries/minute from {src_ip} "
                f"(threshold: {self._mdns_thresh}). "
                "Legitimate mDNS is event-driven (<10 queries/minute). "
                "High-rate mDNS indicates BloodHound, nmap -sV, or a "
                "custom discovery scanner enumerating local network services."
            ),
            technique="T1046",
            evidence={
                "rate_per_minute": round(rate, 1),
                "threshold":       self._mdns_thresh,
                "total_queries":   len(host.mdns_times),
                "sample_names":    [n.decode("ascii","replace")
                                    for n in host.mdns_names[-5:]],
            },
            timestamp=ts,
        )]

    def _check_bloodhound_mdns(
        self,
        host: HostDiscoveryState,
        src_ip: str, dst_ip: str, ts: float,
    ) -> list[MDNSFinding]:
        """BloodHound mDNS: queries all AD-relevant service types."""
        bh_count = host.bloodhound_service_count()

        if bh_count < self._bh_min:
            return []

        sev   = "CRITICAL" if bh_count >= BLOODHOUND_SERVICE_HIGH else "HIGH"
        dedup = f"BLOODHOUND_MDNS_{src_ip}"

        # Allow re-escalation to CRITICAL
        if dedup in host.emitted and sev != "CRITICAL":
            return []
        host.emitted.add(dedup)
        self.stats["bloodhound_findings"] += 1

        bh_services_seen = host.mdns_services & BLOODHOUND_SERVICE_TYPES
        all_services     = [s.decode("ascii","replace") for s in bh_services_seen]

        return [MDNSFinding(
            finding_type="BLOODHOUND_MDNS_ENUM",
            severity=sev,
            src_ip=src_ip, dst_ip=dst_ip, proto="mDNS",
            title="BloodHound/SharpHound mDNS Service Enumeration",
            description=(
                f"{bh_count} BloodHound-specific mDNS service types queried "
                f"from {src_ip}: {', '.join(sorted(all_services)[:5])}. "
                "BloodHound's SharpHound collector queries _smb, _rdp, _ssh, "
                "_ldap, _kerberos, _gc, _wsman and other AD-relevant types "
                "to build its network topology graph for attack path analysis."
            ),
            technique="T1046",
            evidence={
                "bloodhound_services":    all_services,
                "bloodhound_type_count":  bh_count,
                "threshold":              self._bh_min,
                "all_bloodhound_types":   [s.decode("ascii","replace")
                                           for s in BLOODHOUND_SERVICE_TYPES],
            },
            chain=[
                "→ SharpHound building AD attack path graph",
                "→ Data will be imported into BloodHound for path analysis",
                "→ Kerberoasting or ACL abuse attacks likely to follow",
            ],
            timestamp=ts,
        )]

    def _check_llmnr_flood(
        self,
        host: HostDiscoveryState,
        src_ip: str, dst_ip: str, ts: float,
    ) -> list[MDNSFinding]:
        """High-rate LLMNR = Responder or similar tool."""
        count_60s = host.llmnr_count_60s(ts)

        if count_60s < self._llmnr_thresh:
            return []

        dedup = f"LLMNR_FLOOD_{src_ip}"
        if dedup in host.emitted:
            return []
        host.emitted.add(dedup)
        self.stats["llmnr_flood_findings"] += 1

        return [MDNSFinding(
            finding_type="LLMNR_FLOOD",
            severity="HIGH",
            src_ip=src_ip, dst_ip=dst_ip, proto="LLMNR",
            title="LLMNR Flood — Responder/Inveigh Poisoning Setup",
            description=(
                f"{count_60s} LLMNR queries from {src_ip} in 60 seconds "
                f"(threshold: {self._llmnr_thresh}). "
                "Responder, Inveigh, and Metasploit's LLMNR poisoner all "
                "generate a flood of LLMNR queries to probe the network. "
                "When a client queries an unresolvable name via LLMNR, "
                "these tools respond with their own IP, capturing NTLM hashes."
            ),
            technique="T1557.001",
            evidence={
                "queries_60s":  count_60s,
                "threshold":    self._llmnr_thresh,
                "sample_names": [n.decode("ascii","replace")
                                 for n in host.llmnr_names[-5:]],
            },
            chain=[
                "→ Responder poisons LLMNR responses → victim authenticates to attacker",
                "→ NTLMv2 hash captured → offline cracking (hashcat -m 5600)",
                "→ Or NTLM relay to SMB/LDAP/HTTP → lateral movement",
            ],
            timestamp=ts,
        )]

    def _check_responder_names(
        self,
        host: HostDiscoveryState,
        src_ip: str, dst_ip: str, ts: float,
    ) -> list[MDNSFinding]:
        """
        Detect queries for Responder-bait hostnames.

        Attackers configure Responder to respond to:
          - wpad (Web Proxy Auto-Discovery)
          - isatap (ISATAP router discovery)
          - teredo, 6to4.ipv6 (IPv6 tunneling)
          - Any hostname not resolvable by DNS

        These names appearing in LLMNR traffic from non-AD hosts
        is a strong Responder precursor indicator.
        """
        RESPONDER_BAIT_NAMES: set[bytes] = {
            b"wpad", b"isatap", b"teredo", b"6to4",
            b"directaccess", b"acsserver", b"wpad.domain",
        }

        for name in host.llmnr_names[-10:]:
            name_lower = name.lower().split(b".")[0]   # first label only
            if name_lower in RESPONDER_BAIT_NAMES:
                dedup = f"RESPONDER_BAIT_{src_ip}_{name_lower.decode()}"
                if dedup in host.emitted:
                    continue
                host.emitted.add(dedup)
                self.stats["responder_bait_findings"] += 1

                return [MDNSFinding(
                    finding_type="LLMNR_RESPONDER_BAIT",
                    severity="HIGH",
                    src_ip=src_ip, dst_ip=dst_ip, proto="LLMNR",
                    title=f"LLMNR Query for Responder-Bait Hostname: {name_lower.decode()}",
                    description=(
                        f"LLMNR query for '{name_lower.decode()}' from {src_ip}. "
                        "This hostname is a known Responder/Inveigh bait target. "
                        "WPAD, ISATAP, and DirectAccess names are not normally "
                        "present in LLMNR traffic in configured networks. "
                        "Their appearance indicates either a misconfigured client "
                        "being exploited by Responder, or the attacker themselves "
                        "scanning for such clients."
                    ),
                    technique="T1557.001",
                    evidence={
                        "bait_name":    name_lower.decode("ascii","replace"),
                        "full_name":    name.decode("ascii","replace"),
                        "bait_names":   [n.decode() for n in RESPONDER_BAIT_NAMES],
                    },
                    chain=[
                        f"→ Responder responds to {name_lower.decode()} queries",
                        "→ Client authenticates to attacker IP with NTLM",
                        "→ Hash captured or relayed",
                    ],
                    timestamp=ts,
                )]

        return []

    def _get_host(self, src_ip: str) -> HostDiscoveryState:
        if src_ip not in self._hosts:
            self._hosts[src_ip] = HostDiscoveryState(src_ip=src_ip)
        return self._hosts[src_ip]
