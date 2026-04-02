"""
netwatch/detection/quic_alpn.py
─────────────────────────────────────────────────────────────
QUIC ALPN (Application-Layer Protocol Negotiation) Detection.

QUIC Initial packets carry a TLS ClientHello inside CRYPTO frames.
That ClientHello contains the ALPN extension (type 0x0010) which
declares what application protocol the QUIC connection will carry.

This module parses the ALPN extension from raw QUIC Initial packets
and detects two threat classes:

  1. SMB-over-QUIC (ALPN='smb')
     Windows Server 2022+ supports SMB transport over QUIC/UDP.
     Legitimate use: roaming clients connecting to file servers on UDP/443.
     Threat use: lateral movement that bypasses TCP/445 firewall rules
     and SMB-specific detection signatures.

  2. Unknown/custom ALPN values
     Legitimate QUIC carries: 'h3', 'h3-29', 'h3-Q050', 'doq', 'spdy/3.1'
     A C2 framework using QUIC with a custom ALPN (e.g., 'c2channel',
     'mytunnel', 'xmpp') is effectively fingerprinting itself.
     Many C2 QUIC implementations forget to set a realistic ALPN.

QUIC CRYPTO frame → TLS ClientHello → Extensions → ALPN extension parsing
is a pure-stdlib implementation operating on raw bytes.

MITRE:
  T1021.002 — Remote Services: SMB/Windows Admin Shares (SMB-over-QUIC)
  T1095     — Non-Application Layer Protocol (unknown ALPN = custom protocol)

Usage:
    detector = QUICALPNDetector(known_smb_servers={'10.0.0.5'})
    findings = detector.on_quic_initial(raw_bytes, src_ip, dst_ip, dst_port, ts)
"""

from __future__ import annotations

import logging
import struct
import time
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("netwatch.detection.quic_alpn")

# ─── QUIC constants ───────────────────────────────────────────────────────────

QUIC_INITIAL_FLAG    = 0xC0   # Long header + packet type Initial = 0xC0|0x00
QUIC_LONG_HEADER_BIT = 0x80
QUIC_INITIAL_TYPE    = 0x00   # bits 4-5 of first byte in long header

QUIC_FRAME_CRYPTO    = 0x06
QUIC_FRAME_PADDING   = 0x00
QUIC_FRAME_PING      = 0x01
QUIC_FRAME_ACK       = 0x02

# TLS constants
TLS_HANDSHAKE        = 0x16
TLS_CLIENT_HELLO     = 0x01
TLS_EXT_ALPN         = 0x0010
TLS_EXT_SNI          = 0x0000
TLS_EXT_SUPPORTED_VERSIONS = 0x002B

# Known legitimate QUIC ALPN values
KNOWN_QUIC_ALPNS: set[str] = {
    'h3',          # HTTP/3
    'h3-29',       # HTTP/3 draft-29
    'h3-Q050',     # QUIC+SPDY draft
    'h3-T051',
    'h3-T050',
    'doq',         # DNS-over-QUIC
    'doq-i02',
    'spdy/1',
    'spdy/2',
    'spdy/3',
    'spdy/3.1',
    'http/1.1',    # Some QUIC implementations carry HTTP/1.1
    'hq-interop',  # QUIC interoperability testing
    'perf',        # Performance testing
}

# Suspicious ALPNs with their findings
SUSPICIOUS_ALPNS: dict[str, tuple[str, str, str]] = {
    # alpn → (finding_type, severity, mitre)
    'smb':    ('SMB_OVER_QUIC',      'HIGH',   'T1021.002'),
    'cifs':   ('SMB_OVER_QUIC',      'HIGH',   'T1021.002'),
    'c2':     ('CUSTOM_QUIC_C2',     'CRITICAL','T1095'),
    'covert': ('CUSTOM_QUIC_C2',     'CRITICAL','T1095'),
}

SIGMA_SMB_QUIC = """title: SMB-over-QUIC — Lateral Movement on UDP/443
id: netwatch-T1021.002-smb-over-quic
status: experimental
description: >
  QUIC Initial packet with ALPN='smb' from an unexpected source.
  SMB-over-QUIC is a Windows Server 2022+ feature that allows SMB
  transport over UDP port 443, bypassing TCP/445 firewall rules.
author: Netwatch / fevra.dev
date: 2026/03/29
logsource:
  category: network
  product: zeek
detection:
  selection:
    proto: udp
    dst_port: 443
    quic.alpn: smb
  condition: selection
level: high
tags:
  - attack.lateral_movement
  - attack.t1021.002
"""

SIGMA_UNKNOWN_ALPN = """title: Unknown QUIC ALPN — Possible Custom C2 Transport
id: netwatch-T1095-unknown-quic-alpn
status: experimental
description: >
  QUIC connection with an ALPN value not in the known legitimate set.
  C2 frameworks using QUIC as a transport often forget to set h3 as
  the ALPN or use a custom value that fingerprints the implementation.
author: Netwatch / fevra.dev
date: 2026/03/29
logsource:
  category: network
  product: zeek
detection:
  selection:
    proto: udp
    dst_port: 443
  filter_known:
    quic.alpn|in:
      - h3
      - h3-29
      - doq
  condition: selection and not filter_known
level: medium
tags:
  - attack.command_and_control
  - attack.t1095
"""


# ─── Finding ──────────────────────────────────────────────────────────────────

@dataclass
class QUICALPNFinding:
    finding_type: str
    severity:     str
    src_ip:       str
    dst_ip:       str
    dst_port:     int
    alpn:         str
    sni:          str
    title:        str
    description:  str
    evidence:     dict
    technique:    str
    notes:        list[str]
    sigma_rule:   str = ""
    timestamp:    float = field(default_factory=time.time)

    def __str__(self) -> str:
        return (f"[{self.severity}] {self.finding_type} | "
                f"{self.src_ip}→{self.dst_ip}:{self.dst_port} | "
                f"ALPN={self.alpn!r}")

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


# ─── QUIC Initial parser ──────────────────────────────────────────────────────

def _read_quic_varint(data: bytes, offset: int) -> tuple[int, int]:
    """
    Read a QUIC variable-length integer.
    Returns (value, new_offset).
    QUIC varints: 2-bit prefix determines total length.
    """
    if offset >= len(data):
        return 0, offset
    first = data[offset]
    prefix = (first & 0xC0) >> 6

    if prefix == 0:   # 6-bit, 1 byte
        return first & 0x3F, offset + 1
    elif prefix == 1:  # 14-bit, 2 bytes
        if offset + 1 >= len(data):
            return 0, offset
        val = ((first & 0x3F) << 8) | data[offset + 1]
        return val, offset + 2
    elif prefix == 2:  # 30-bit, 4 bytes
        if offset + 3 >= len(data):
            return 0, offset
        val = ((first & 0x3F) << 24 | data[offset+1] << 16 |
               data[offset+2] << 8 | data[offset+3])
        return val, offset + 4
    else:              # 62-bit, 8 bytes
        if offset + 7 >= len(data):
            return 0, offset
        val = ((first & 0x3F) << 56 | data[offset+1] << 48 |
               data[offset+2] << 40 | data[offset+3] << 32 |
               data[offset+4] << 24 | data[offset+5] << 16 |
               data[offset+6] << 8  | data[offset+7])
        return val, offset + 8


def extract_crypto_frames(quic_payload: bytes) -> list[bytes]:
    """
    Extract CRYPTO frame data from a QUIC packet payload (after header removal).
    Returns list of TLS record byte sequences.
    """
    # Skip QUIC long header fields to reach the packet payload
    # Long header: flags(1) + version(4) + dcid_len(1) + dcid + scid_len(1) + scid
    # + token_len(varint) + length(varint) + packet_number(1-4) + frames
    crypto_data = []
    offset = 0

    if len(quic_payload) < 6:
        return []

    try:
        # flags already consumed by caller
        # Skip version (4 bytes)
        offset += 4

        # DCID
        dcid_len = quic_payload[offset]; offset += 1
        offset += dcid_len

        # SCID
        if offset >= len(quic_payload):
            return []
        scid_len = quic_payload[offset]; offset += 1
        offset += scid_len

        # Token (only in Initial packets)
        token_len, offset = _read_quic_varint(quic_payload, offset)
        offset += token_len

        # Remaining length
        pkt_len, offset = _read_quic_varint(quic_payload, offset)

        # Packet number (1-4 bytes, protected — just skip 1 byte)
        offset += 1

        # Parse frames
        frame_end = min(offset + pkt_len, len(quic_payload))
        while offset < frame_end:
            ftype, offset = _read_quic_varint(quic_payload, offset)
            if ftype == QUIC_FRAME_CRYPTO:
                # CRYPTO frame: offset(varint) + length(varint) + data
                _crypto_off, offset = _read_quic_varint(quic_payload, offset)
                crypto_len, offset = _read_quic_varint(quic_payload, offset)
                if offset + crypto_len <= len(quic_payload):
                    crypto_data.append(quic_payload[offset:offset + crypto_len])
                    offset += crypto_len
                else:
                    break
            elif ftype == QUIC_FRAME_PADDING:
                # Padding frames — skip runs of 0x00
                while offset < frame_end and quic_payload[offset] == 0x00:
                    offset += 1
            else:
                # Unknown/other frames — skip conservatively
                break

    except (IndexError, struct.error):
        pass

    return crypto_data


def extract_alpn_from_tls_hello(tls_data: bytes) -> tuple[list[str], str]:
    """
    Parse a TLS ClientHello and extract ALPN protocol list and SNI.
    Returns (alpn_list, sni_hostname).
    """
    alpns: list[str] = []
    sni   = ""

    if len(tls_data) < 6:
        return alpns, sni

    try:
        # TLS ClientHello: msg_type(1) + length(3) + client_version(2) +
        #                  random(32) + session_id(1+N) + cipher_suites(2+N) +
        #                  compression(1+N) + extensions(2+N)
        if tls_data[0] != TLS_CLIENT_HELLO:
            return alpns, sni

        # Skip to extensions
        offset = 4  # Skip type + 3-byte length

        # client_version
        offset += 2

        # random (32 bytes)
        offset += 32

        # session_id
        if offset >= len(tls_data):
            return alpns, sni
        sid_len = tls_data[offset]; offset += 1 + sid_len

        # cipher_suites
        if offset + 2 > len(tls_data):
            return alpns, sni
        cs_len = struct.unpack_from('!H', tls_data, offset)[0]
        offset += 2 + cs_len

        # compression methods
        if offset >= len(tls_data):
            return alpns, sni
        comp_len = tls_data[offset]; offset += 1 + comp_len

        # Extensions
        if offset + 2 > len(tls_data):
            return alpns, sni
        ext_total = struct.unpack_from('!H', tls_data, offset)[0]
        offset += 2
        ext_end = offset + ext_total

        while offset + 4 <= ext_end:
            ext_type = struct.unpack_from('!H', tls_data, offset)[0]
            ext_len  = struct.unpack_from('!H', tls_data, offset + 2)[0]
            ext_data = tls_data[offset + 4: offset + 4 + ext_len]
            offset  += 4 + ext_len

            if ext_type == TLS_EXT_ALPN and len(ext_data) >= 4:
                # ALPN: alpn_list_len(2) + [proto_len(1) + proto_bytes]*
                alpn_list_len = struct.unpack_from('!H', ext_data, 0)[0]
                p = 2
                while p < 2 + alpn_list_len:
                    proto_len = ext_data[p]; p += 1
                    proto = ext_data[p:p + proto_len].decode('ascii', 'replace')
                    alpns.append(proto)
                    p += proto_len

            elif ext_type == TLS_EXT_SNI and len(ext_data) >= 5:
                # SNI: list_len(2) + name_type(1) + name_len(2) + name
                name_type = ext_data[2]
                if name_type == 0:  # host_name
                    name_len = struct.unpack_from('!H', ext_data, 3)[0]
                    sni = ext_data[5:5 + name_len].decode('ascii', 'replace')

    except (IndexError, struct.error):
        pass

    return alpns, sni


def extract_alpn_from_quic_initial(data: bytes) -> tuple[list[str], str]:
    """
    Top-level: extract ALPN from a raw QUIC Initial packet.
    Returns (alpn_list, sni). Both may be empty.
    """
    if not data or len(data) < 5:
        return [], ""

    # Must be a long header Initial packet
    first_byte = data[0]
    if not (first_byte & QUIC_LONG_HEADER_BIT):
        return [], ""   # Short header — not Initial

    # Extract CRYPTO frame data (TLS handshake)
    crypto_fragments = extract_crypto_frames(data[1:])

    # Reassemble TLS record from CRYPTO frames
    tls_data = b''.join(crypto_fragments)
    if not tls_data:
        return [], ""

    return extract_alpn_from_tls_hello(tls_data)


# ─── Detector ─────────────────────────────────────────────────────────────────

class QUICALPNDetector:
    """
    Detects SMB-over-QUIC and unknown QUIC ALPN values from raw packet bytes.

    Usage:
        detector = QUICALPNDetector(known_smb_servers={'10.0.0.5'})
        for pkt in udp_port_443_packets:
            findings = detector.on_quic_initial(
                raw=bytes(pkt[UDP].payload),
                src_ip=pkt[IP].src, dst_ip=pkt[IP].dst,
                dst_port=pkt[UDP].dport, timestamp=float(pkt.time)
            )
    """

    def __init__(
        self,
        known_smb_servers: Optional[set[str]] = None,
        alert_unknown_alpn: bool = True,
    ) -> None:
        self.known_smb_servers = known_smb_servers or set()
        self.alert_unknown = alert_unknown_alpn
        self._emitted: dict[str, float] = {}
        self._dedup_s = 300.0
        self.stats: dict[str, int] = {}

    def on_quic_initial(
        self,
        raw:       bytes,
        src_ip:    str,
        dst_ip:    str,
        dst_port:  int,
        timestamp: float = 0.0,
    ) -> list[QUICALPNFinding]:
        ts = timestamp or time.time()
        findings: list[QUICALPNFinding] = []

        alpns, sni = extract_alpn_from_quic_initial(raw)
        if not alpns:
            return []

        self.stats['quic_parsed'] = self.stats.get('quic_parsed', 0) + 1

        for alpn in alpns:
            # Check explicit suspicious list
            if alpn.lower() in SUSPICIOUS_ALPNS:
                ftype, severity, mitre = SUSPICIOUS_ALPNS[alpn.lower()]

                # SMB-over-QUIC to known file server = lower severity
                if 'SMB' in ftype and dst_ip in self.known_smb_servers:
                    severity = 'MEDIUM'
                    extra_note = f'Destination {dst_ip} is a known SMB server — may be legitimate'
                else:
                    extra_note = f'SMB lateral movement over UDP/443 — bypasses TCP/445 firewall rules'

                key = f'{ftype}_{src_ip}_{dst_ip}'
                if self._dedup(key, ts):
                    continue

                self.stats[ftype] = self.stats.get(ftype, 0) + 1
                findings.append(QUICALPNFinding(
                    finding_type = ftype,
                    severity     = severity,
                    src_ip       = src_ip, dst_ip=dst_ip, dst_port=dst_port,
                    alpn         = alpn, sni=sni,
                    title        = f'QUIC ALPN={alpn!r} — {ftype.replace("_"," ")}',
                    description  = (
                        f'QUIC Initial packet with ALPN={alpn!r} from {src_ip} '
                        f'to {dst_ip}:{dst_port}. {extra_note}.'
                    ),
                    evidence     = {
                        'alpn': alpn, 'all_alpns': alpns, 'sni': sni,
                        'src_ip': src_ip, 'dst_ip': dst_ip,
                        'is_known_smb_server': dst_ip in self.known_smb_servers,
                    },
                    technique = mitre, notes=[extra_note, f'SNI: {sni}' if sni else 'No SNI'],
                    sigma_rule = SIGMA_SMB_QUIC if 'SMB' in ftype else SIGMA_UNKNOWN_ALPN,
                    timestamp  = ts,
                ))

            # Unknown ALPN (not in known-good set)
            elif alpn not in KNOWN_QUIC_ALPNS and self.alert_unknown:
                key = f'UNKNOWN_ALPN_{src_ip}_{alpn}'
                if self._dedup(key, ts):
                    continue

                self.stats['unknown_alpn'] = self.stats.get('unknown_alpn', 0) + 1
                findings.append(QUICALPNFinding(
                    finding_type = 'UNKNOWN_QUIC_ALPN',
                    severity     = 'HIGH',
                    src_ip       = src_ip, dst_ip=dst_ip, dst_port=dst_port,
                    alpn         = alpn, sni=sni,
                    title        = f'Non-Standard QUIC ALPN: {alpn!r}',
                    description  = (
                        f'QUIC connection with ALPN={alpn!r} — not in known-legitimate list. '
                        'C2 frameworks using QUIC transport often use custom ALPN values '
                        'or fail to set h3 to blend with HTTP/3 traffic. '
                        f'Known legitimate values: h3, h3-29, doq. SNI: {sni or "(absent)"}'
                    ),
                    evidence     = {
                        'alpn': alpn, 'all_alpns': alpns, 'sni': sni,
                        'known_alpns_sample': sorted(KNOWN_QUIC_ALPNS)[:6],
                    },
                    technique = 'T1095', notes=[
                        f'Unknown ALPN: {alpn!r}',
                        f'Known legitimate: h3, h3-29, doq (and {len(KNOWN_QUIC_ALPNS)-3} others)',
                        f'SNI: {sni or "(absent)"}',
                    ],
                    sigma_rule = SIGMA_UNKNOWN_ALPN,
                    timestamp  = ts,
                ))

        return findings

    def _dedup(self, key: str, ts: float) -> bool:
        last = self._emitted.get(key, 0.0)
        if ts - last < self._dedup_s:
            return True
        self._emitted[key] = ts
        return False
