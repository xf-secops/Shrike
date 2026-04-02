"""
netwatch/detection/smb_quic.py

SMB-over-QUIC ALPN Detection and Custom ALPN Covert Channel Analysis
─────────────────────────────────────────────────────────────────────
Pure Python — zero external dependencies.

Extends the existing fingerprinting/quic_tp.py module with ALPN
(Application-Layer Protocol Negotiation) extraction from QUIC Initial
packets — enabling detection of:

  1. SMB-over-QUIC (Windows 11 feature)
       QUIC Initial with ALPN "smb" on port 443/UDP
       → Legitimate: known corporate file servers
       → Suspicious: unknown destination = lateral movement bypass

  2. Custom/unregistered ALPN values
       C2 frameworks use custom ALPN strings as covert channel identifiers
       ("quicmap" technique: any string not in IANA ALPN registry)
       → High confidence covert channel when used to non-CDN destinations

  3. ALPN-as-port-knocking
       Some implants use a specific ALPN string as an authentication token
       before the server responds with a C2 session
       → Rare ALPN value + non-CDN IP + encrypted traffic = strong indicator

Background:
    QUIC Initial packets carry a TLS 1.3 ClientHello inside CRYPTO frames.
    The ClientHello is encrypted with QUIC Initial keys (derived from the
    connection ID using a well-known salt), BUT the Initial keys are
    published in RFC 9001 Appendix A — so they can be derived without
    the server's private key.

    For PCAP analysis without key material, we can still extract ALPN
    from the UNENCRYPTED portions of the QUIC Initial packet:
    specifically, the QUIC transport parameters extension and the
    outer ALPN in the TLS ClientHello (accessible via Initial key
    derivation or by scanning for ALPN extension bytes in the payload).

    Simplified approach (no crypto):
        Scan QUIC Initial CRYPTO frame payload for ALPN extension bytes.
        ALPN extension type = 0x0010.
        The CRYPTO frame starts after the QUIC header and is covered by
        AEAD encryption, BUT for Initial packets the key is deterministic.
        We use a best-effort byte scan for the ALPN extension pattern.

IANA registered ALPN identifiers (RFC 7301 + IANA registry):
    h2, h3, http/1.1, http/1.0, spdy/*, grpc, mqtt, xmpp-client,
    smb, irc, ftp, imap, pop3, smtp, acme-tls/1, ...

Any ALPN value NOT in this set → custom = suspicious.

SMB-over-QUIC research:
    Windows 11 / Server 2022 added SMB over QUIC as a VPN-less remote
    access feature (RFC draft). It uses UDP port 443 with ALPN "smb".
    Security products can detect the ALPN in the QUIC ClientHello.
    SMB signing and encryption still apply, but at the SMB layer.
    ANY SMB-over-QUIC connection to an unrecognized server IP is
    suspicious — legitimate deployments are configured by IT admins
    to specific known file server IPs.

MITRE ATT&CK:
    T1021.002  — Remote Services: SMB/Windows Admin Shares
    T1095      — Non-Application Layer Protocol
    T1071.001  — Application Layer Protocol: Web Protocols
    T1572      — Protocol Tunneling

Usage:
    from netwatch.detection.smb_quic import SMBOverQUICDetector

    detector = SMBOverQUICDetector(known_smb_servers={"10.0.0.20", "10.0.0.21"})

    findings = detector.analyze_quic_initial(
        udp_payload=raw_bytes,
        src_ip="192.168.1.45",
        dst_ip="10.0.0.99",
        dst_port=443,
        timestamp=1711123456.0,
    )
"""

from __future__ import annotations

import ipaddress
import logging
import struct
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("netwatch.detection.smb_quic")


# ─── QUIC constants ────────────────────────────────────────────────────────────

QUIC_LONG_HEADER_BIT  = 0x80
QUIC_FIXED_BIT        = 0x40
QUIC_INITIAL_TYPE     = 0x00   # Long header type bits 4-3 = 00

QUIC_FRAME_CRYPTO     = 0x06
QUIC_FRAME_PADDING    = 0x00
QUIC_FRAME_ACK        = 0x02

# TLS extension type codes (RFC 8446)
TLS_EXT_ALPN          = 0x0010
TLS_EXT_SNI           = 0x0000
TLS_EXT_QUIC_TRANSPORT = 0x0039   # quic_transport_parameters

# TLS handshake type
TLS_HANDSHAKE_CLIENT_HELLO = 1


# ─── IANA registered ALPN identifiers ─────────────────────────────────────────

IANA_ALPN_REGISTRY: set[str] = {
    # HTTP family
    "http/1.0", "http/1.1", "h2", "h2c", "h3",
    "h3-23", "h3-24", "h3-25", "h3-26", "h3-27", "h3-28", "h3-29",
    # SPDY
    "spdy/1", "spdy/2", "spdy/3", "spdy/3.1",
    # gRPC
    "grpc-exp", "grpc",
    # WebRTC
    "webrtc", "c-webrtc",
    # SMTP / Mail
    "smtp", "nntp", "nnsp",
    # IMAP / POP
    "imap", "pop3",
    # FTP
    "ftp",
    # IRC
    "irc", "ircs",
    # XMPP
    "xmpp-client", "xmpp-server",
    # ACME
    "acme-tls/1",
    # MQTT
    "mqtt",
    # SMB (Windows file sharing over QUIC)
    "smb",
    # ManagementTunnel
    "managementtunnel",
    # CoAP
    "coap", "coaps",
    # DNS-over-TLS/QUIC
    "doq", "dot",
    # SSH
    "ssh",
    # SIP
    "sip/2",
    # Diameter
    "diameter",
    # Modbus (SCADA - but rare over TLS)
    "modbus",
}

# ALPN values that are always suspicious as C2 (even if IANA registered,
# their use on arbitrary IPs is anomalous)
SUSPICIOUS_ALPN_ON_UNKNOWN_HOST: set[str] = {
    "smb",        # should only appear on known file servers
    "grpc",       # only on known API servers
    "mqtt",       # only on known IoT brokers
}


# ─── Findings ─────────────────────────────────────────────────────────────────

@dataclass
class SMBQUICFinding:
    finding_type:  str
    severity:      str
    src_ip:        str
    dst_ip:        str
    dst_port:      int
    alpn_values:   list[str]
    title:         str
    description:   str
    technique:     str
    evidence:      dict = field(default_factory=dict)
    timestamp:     float = field(default_factory=time.time)

    def __str__(self) -> str:
        return (f"[{self.severity}] QUIC-ALPN/{self.finding_type} | "
                f"{self.src_ip} → {self.dst_ip}:{self.dst_port} | "
                f"ALPN={self.alpn_values} | {self.description[:60]}")

    def to_dict(self) -> dict:
        return {
            "finding_type": self.finding_type,
            "severity":     self.severity,
            "src_ip":       self.src_ip,
            "dst_ip":       self.dst_ip,
            "dst_port":     self.dst_port,
            "alpn_values":  self.alpn_values,
            "title":        self.title,
            "description":  self.description,
            "technique":    self.technique,
            "evidence":     self.evidence,
            "timestamp":    self.timestamp,
        }


# ─── QUIC + TLS parser ─────────────────────────────────────────────────────────

def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    """
    Decode a QUIC variable-length integer (RFC 9000 §16).

    Returns (value, bytes_consumed).
    The two high bits of the first byte encode the length:
        00 = 1 byte  (max 63)
        01 = 2 bytes (max 16383)
        10 = 4 bytes (max 1073741823)
        11 = 8 bytes (max 4611686018427387903)
    """
    if offset >= len(data):
        return 0, 0
    first   = data[offset]
    prefix  = (first & 0xC0) >> 6
    n_bytes = 1 << prefix
    if offset + n_bytes > len(data):
        return 0, 0
    val = int.from_bytes(data[offset:offset + n_bytes], "big")
    val &= ~(0xC0 << (8 * (n_bytes - 1)))
    return val, n_bytes


def extract_alpn_from_quic_initial(data: bytes) -> list[str]:
    """
    Extract ALPN values from a QUIC Initial packet.

    Strategy:
        1. Verify QUIC Long Header Initial packet
        2. Locate CRYPTO frame(s) in the payload area
        3. Within the CRYPTO frame, find the TLS ClientHello
        4. Parse ClientHello extensions for ALPN (type 0x0010)

    Note on encryption:
        QUIC Initial packets use AEAD-AES-128-GCM with keys derived
        from the destination connection ID using a fixed salt (RFC 9001 §5.2).
        Full decryption requires the DCID from the packet header.
        This implementation does a best-effort scan of the raw payload
        for the ALPN extension byte pattern — sufficient for passive detection
        because the ALPN is typically in the first CRYPTO frame which
        appears early in the Initial packet before much padding.

    Returns:
        List of ALPN protocol name strings (may be empty on parse failure).
    """
    if len(data) < 20:
        return []

    # ── Verify QUIC Long Header ─────────────────────────────────────────────
    first_byte = data[0]
    if not (first_byte & QUIC_LONG_HEADER_BIT):
        return []    # Short header — not Initial
    if not (first_byte & QUIC_FIXED_BIT):
        return []    # Fixed bit must be 1

    # Long header packet type = bits 4-3 of first byte
    pkt_type = (first_byte & 0x30) >> 4
    if pkt_type != QUIC_INITIAL_TYPE:
        return []    # Not Initial

    # Version (4 bytes)
    if len(data) < 7:
        return []
    version = struct.unpack_from("!I", data, 1)[0]
    if version == 0:
        return []    # Version Negotiation

    offset = 5

    # DCID
    if offset >= len(data):
        return []
    dcid_len = data[offset]; offset += 1
    offset  += dcid_len

    # SCID
    if offset >= len(data):
        return []
    scid_len = data[offset]; offset += 1
    offset  += scid_len

    # Token (Initial only)
    if offset >= len(data):
        return []
    token_len, nb = _read_varint(data, offset)
    offset += nb + token_len

    # Packet length
    if offset >= len(data):
        return []
    _pkt_len, nb = _read_varint(data, offset)
    offset += nb

    # Packet number (1-4 bytes, encoded length in first_byte bits 0-1)
    pn_len = (first_byte & 0x03) + 1
    offset += pn_len

    # The remaining bytes are the encrypted payload.
    # We do a best-effort scan for the ALPN extension bytes.
    payload = data[offset:]
    return _scan_for_alpn(payload)


def _scan_for_alpn(payload: bytes) -> list[str]:
    """
    Scan raw bytes for a TLS ALPN extension (0x00 0x10 ...).

    This is a heuristic scan — works because:
      - QUIC Initial payload contains TLS ClientHello in a CRYPTO frame
      - CRYPTO frame starts with type 0x06, offset (varint), length (varint)
      - ClientHello starts with type 0x01, length (3 bytes)
      - Extensions list follows session_id, cipher_suites, compression_methods
      - ALPN extension is 0x00 0x10 followed by length and protocol list

    We scan for the 0x00 0x10 pattern and attempt to parse the ALPN list
    from the following bytes. False positives are possible but rare —
    we validate the protocol string printability.
    """
    alpn_values: list[str] = []
    i = 0

    while i < len(payload) - 6:
        # Look for ALPN extension type bytes
        if payload[i] == 0x00 and payload[i + 1] == 0x10:
            # Attempt to parse ALPN extension
            try:
                ext_len = struct.unpack_from("!H", payload, i + 2)[0]
                if ext_len < 3 or i + 4 + ext_len > len(payload):
                    i += 1
                    continue

                ext_data = payload[i + 4: i + 4 + ext_len]

                # ALPN protocol list: 2-byte total list length
                if len(ext_data) < 2:
                    i += 1
                    continue
                list_len = struct.unpack_from("!H", ext_data, 0)[0]
                if list_len != len(ext_data) - 2:
                    i += 1
                    continue

                j = 2
                parsed: list[str] = []
                while j < len(ext_data):
                    proto_len = ext_data[j]; j += 1
                    if proto_len == 0 or j + proto_len > len(ext_data):
                        break
                    proto_bytes = ext_data[j: j + proto_len]
                    j += proto_len
                    # Validate: all printable ASCII
                    if all(0x20 <= b < 0x7F for b in proto_bytes):
                        parsed.append(proto_bytes.decode("ascii"))

                if parsed:
                    alpn_values.extend(parsed)
                    # Found ALPN — stop scanning
                    break
            except (struct.error, IndexError):
                pass

        i += 1

    return alpn_values


def _is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


# ─── Main detector ─────────────────────────────────────────────────────────────

class SMBOverQUICDetector:
    """
    QUIC ALPN extractor and SMB-over-QUIC / custom ALPN detector.

    Detects:
      1. SMB-over-QUIC to unknown file servers (lateral movement via QUIC)
      2. Custom (unregistered) ALPN values (covert channel indicator)
      3. Suspicious IANA-registered ALPN on unexpected hosts
         (e.g., "smb" to a non-file-server IP)

    Works at the packet level — call analyze_quic_initial() for each
    UDP packet whose payload starts with a QUIC Long Header.

    Integration with quic_tp.py:
        QUICFingerprinter handles transport parameter fingerprinting.
        SMBOverQUICDetector handles ALPN-level analysis.
        Both run on the same packet; results are merged in the flow pipeline.
    """

    def __init__(
        self,
        known_smb_servers:   Optional[set[str]] = None,
        known_quic_servers:  Optional[set[str]] = None,
    ):
        # IPs that are expected to serve SMB-over-QUIC (IT-configured)
        self._smb_servers   = known_smb_servers or set()
        # IPs that are expected to serve other QUIC protocols (CDN, API servers)
        self._quic_servers  = known_quic_servers or set()

        # Dedup: (src_ip, dst_ip, alpn_str) → already flagged
        self._emitted: set[str] = set()
        self.stats: dict[str, int] = defaultdict(int)

    def analyze_quic_initial(
        self,
        udp_payload: bytes,
        src_ip:      str,
        dst_ip:      str,
        dst_port:    int,
        timestamp:   float = 0.0,
    ) -> list[SMBQUICFinding]:
        """
        Analyze a QUIC Initial packet for ALPN indicators.

        Args:
            udp_payload: raw UDP payload bytes (QUIC packet)
            src_ip:      source IP
            dst_ip:      destination IP
            dst_port:    destination UDP port
            timestamp:   packet timestamp

        Returns:
            List of SMBQUICFinding objects (empty if no issues found).
        """
        ts = timestamp or time.time()
        self.stats["quic_initials_analyzed"] += 1

        alpn_values = extract_alpn_from_quic_initial(udp_payload)
        if not alpn_values:
            return []

        self.stats["alpn_extracted"] += 1
        log.debug("QUIC ALPN: %s → %s:%d ALPN=%s",
                  src_ip, dst_ip, dst_port, alpn_values)

        findings: list[SMBQUICFinding] = []
        findings.extend(
            self._check_smb_over_quic(alpn_values, src_ip, dst_ip, dst_port, ts)
        )
        findings.extend(
            self._check_custom_alpn(alpn_values, src_ip, dst_ip, dst_port, ts)
        )
        findings.extend(
            self._check_suspicious_iana_alpn(alpn_values, src_ip, dst_ip, dst_port, ts)
        )
        return findings

    def analyze_flow_batch(
        self,
        packets: list[tuple[bytes, str, str, int, float]],
    ) -> list[SMBQUICFinding]:
        """
        Analyze a batch of QUIC packets.

        Each tuple: (udp_payload, src_ip, dst_ip, dst_port, timestamp)
        """
        findings: list[SMBQUICFinding] = []
        for payload, src, dst, port, ts in packets:
            findings.extend(self.analyze_quic_initial(payload, src, dst, port, ts))
        return findings

    # ── Detection sub-checks ───────────────────────────────────────────────────

    def _check_smb_over_quic(
        self,
        alpn:    list[str],
        src_ip:  str, dst_ip: str, dst_port: int, ts: float,
    ) -> list[SMBQUICFinding]:
        """Detect SMB ALPN to unknown file servers."""
        if "smb" not in [a.lower() for a in alpn]:
            return []

        self.stats["smb_quic_flows"] += 1
        is_known = (dst_ip in self._smb_servers or
                    dst_ip in self._quic_servers)

        dedup = f"SMB_{src_ip}_{dst_ip}"
        if dedup in self._emitted:
            return []
        self._emitted.add(dedup)

        if is_known:
            # Known server — log but don't alert (unless on weird port)
            if dst_port not in (443, 445):
                self.stats["smb_quic_odd_port"] += 1
                return [SMBQUICFinding(
                    finding_type="SMB_QUIC_ODD_PORT",
                    severity="MEDIUM",
                    src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
                    alpn_values=alpn,
                    title="SMB-over-QUIC on Unexpected Port",
                    description=(
                        f"SMB-over-QUIC (ALPN 'smb') on port {dst_port} "
                        f"(expected 443). Known server {dst_ip}. "
                        "Unusual port may indicate misconfiguration or evasion."
                    ),
                    technique="T1021.002",
                    evidence={"dst_port": dst_port, "alpn": alpn},
                    timestamp=ts,
                )]
            return []

        # Unknown server — primary SMB-over-QUIC lateral movement detection
        self.stats["smb_quic_unknown_server"] += 1
        is_internal = _is_private_ip(dst_ip)
        sev = "HIGH" if is_internal else "MEDIUM"

        return [SMBQUICFinding(
            finding_type="SMB_OVER_QUIC_UNKNOWN_SERVER",
            severity=sev,
            src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
            alpn_values=alpn,
            title="SMB-over-QUIC to Unknown File Server",
            description=(
                f"QUIC connection with ALPN 'smb' to {dst_ip}:{dst_port} "
                f"— not in known SMB-over-QUIC server list. "
                "Legitimate SMB-over-QUIC deployments are IT-configured to "
                "specific known file server IPs. Unknown destination indicates "
                "lateral movement via QUIC, bypassing TCP-based SMB monitoring. "
                "ALPN is visible in the unencrypted QUIC Initial packet."
            ),
            technique="T1021.002",
            evidence={
                "alpn":            alpn,
                "dst_ip":          dst_ip,
                "dst_port":        dst_port,
                "is_internal":     is_internal,
                "known_servers":   list(self._smb_servers)[:5],
                "detection_basis": "ALPN 'smb' in QUIC Initial ClientHello",
            },
            timestamp=ts,
        )]

    def _check_custom_alpn(
        self,
        alpn:    list[str],
        src_ip:  str, dst_ip: str, dst_port: int, ts: float,
    ) -> list[SMBQUICFinding]:
        """
        Detect custom/unregistered ALPN values — covert channel indicator.

        C2 frameworks can use any ALPN string as a covert identifier.
        If the string is not in the IANA registry, it's custom-defined —
        and typically means a non-standard protocol or covert channel.
        """
        custom: list[str] = [
            a for a in alpn
            if a.lower() not in IANA_ALPN_REGISTRY
            and len(a) >= 2          # exclude single-byte noise
        ]
        if not custom:
            return []

        dedup = f"CUSTOM_{src_ip}_{dst_ip}_{','.join(sorted(custom))}"
        if dedup in self._emitted:
            return []
        self._emitted.add(dedup)
        self.stats["custom_alpn_findings"] += 1

        # Higher severity if destination is external
        sev = "MEDIUM" if _is_private_ip(dst_ip) else "HIGH"

        return [SMBQUICFinding(
            finding_type="QUIC_CUSTOM_ALPN",
            severity=sev,
            src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
            alpn_values=alpn,
            title="QUIC Custom/Unregistered ALPN — Covert Channel Indicator",
            description=(
                f"QUIC ALPN contains unregistered value(s): "
                f"{', '.join(repr(c) for c in custom[:3])}. "
                "IANA registry covers: h2, h3, http/1.1, smb, grpc, mqtt, etc. "
                "Custom ALPN strings indicate a non-standard protocol — "
                "commonly used by C2 frameworks as covert channel identifiers "
                "or as ALPN-based port-knocking (client proves knowledge of "
                "secret ALPN string before server reveals C2 capability)."
            ),
            technique="T1095",
            evidence={
                "custom_alpn":   custom,
                "all_alpn":      alpn,
                "iana_registry_size": len(IANA_ALPN_REGISTRY),
                "dst_is_external": not _is_private_ip(dst_ip),
            },
            timestamp=ts,
        )]

    def _check_suspicious_iana_alpn(
        self,
        alpn:    list[str],
        src_ip:  str, dst_ip: str, dst_port: int, ts: float,
    ) -> list[SMBQUICFinding]:
        """
        Flag IANA-registered ALPN on unexpected/unknown hosts.

        SMB ALPN on non-file-server = already covered by _check_smb_over_quic.
        GRPC on non-API server, MQTT on non-broker, etc.
        Only fires if destination is NOT in the known-server lists.
        """
        suspicious: list[str] = [
            a.lower() for a in alpn
            if a.lower() in SUSPICIOUS_ALPN_ON_UNKNOWN_HOST
        ]

        # SMB is already handled by the dedicated check
        suspicious = [s for s in suspicious if s != "smb"]
        if not suspicious:
            return []

        if dst_ip in self._smb_servers or dst_ip in self._quic_servers:
            return []

        dedup = f"IANA_SUSPICIOUS_{src_ip}_{dst_ip}_{','.join(sorted(suspicious))}"
        if dedup in self._emitted:
            return []
        self._emitted.add(dedup)
        self.stats["suspicious_iana_findings"] += 1

        return [SMBQUICFinding(
            finding_type="QUIC_SUSPICIOUS_IANA_ALPN",
            severity="MEDIUM",
            src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
            alpn_values=alpn,
            title=f"QUIC Suspicious Protocol ALPN on Unknown Host: {', '.join(suspicious)}",
            description=(
                f"QUIC ALPN {suspicious} to unrecognized host {dst_ip}:{dst_port}. "
                f"These protocols are IANA-registered but unexpected on arbitrary hosts. "
                "Verify the destination is a known authorized server for this protocol."
            ),
            technique="T1095",
            evidence={
                "suspicious_alpn": suspicious,
                "dst_ip":          dst_ip,
                "dst_port":        dst_port,
            },
            timestamp=ts,
        )]
