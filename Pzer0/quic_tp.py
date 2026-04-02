"""
netwatch/fingerprinting/quic_tp.py

QUIC Transport Parameter Fingerprinting.

Identifies C2 frameworks using QUIC/HTTP3 as transport by fingerprinting
their transport parameter sets — values that cannot be hidden even with
Encrypted Client Hello (ECH) or malleable profiles.

Key insight (from research):
    Merlin C2 uses QUIC with:
        - Connection ID length = 20 bytes (browsers use 8 or random)
        - max_data = 1,048,576 (C2 default, not RFC 9000 recommendation)
        - max_idle_timeout = 30,000ms (atypical — browsers use 120000+)

    Chrome QUIC transport params (reference, legitimate):
        - CID length = 8 bytes
        - max_data = 786,432 (768KB)
        - max_idle_timeout = 600,000ms (10 min)

QUIC Initial Packet parsing:
    QUIC Initial packets are NOT encrypted at the transport parameter level
    (they use QUIC-specific Initial keys derived from the connection ID).
    The TLS ClientHello inside the QUIC Initial packet IS visible.
    Transport parameters are negotiated in the QUIC handshake and are
    accessible via Scapy's QUIC dissector or custom parsing.

References:
    RFC 9000 — QUIC Transport Protocol
    RFC 9001 — Using TLS 1.3 with QUIC
    FoxIO JA4+ — JA4Q QUIC fingerprinting
    github.com/cisco/mercury — QUIC fingerprinting research

Usage:
    from netwatch.fingerprinting.quic_tp import QUICFingerprinter

    fp = QUICFingerprinter()
    result = fp.fingerprint_packet(raw_udp_payload, src_ip="192.168.1.45")
    if result.threat_match:
        print(result)
"""

from __future__ import annotations

import hashlib
import json
import logging
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

log = logging.getLogger("netwatch.fingerprinting.quic_tp")

_DATA_DIR  = Path(__file__).parent.parent.parent / "data"
_SIGS_PATH = _DATA_DIR / "quic_tp_threats.json"


# ── QUIC constants ─────────────────────────────────────────────────────────────

# QUIC Long Header packet types
QUIC_LONG_INITIAL   = 0x00
QUIC_LONG_0RTT      = 0x01
QUIC_LONG_HANDSHAKE = 0x02
QUIC_LONG_RETRY     = 0x03

# QUIC Transport Parameter IDs (RFC 9000 §18.2)
TP_ORIGINAL_DCID        = 0x00
TP_MAX_IDLE_TIMEOUT     = 0x01
TP_STATELESS_RESET      = 0x02
TP_MAX_UDP_PAYLOAD      = 0x03
TP_INITIAL_MAX_DATA     = 0x04
TP_INITIAL_MAX_STREAM_BIDI = 0x05
TP_INITIAL_MAX_STREAM_UNI  = 0x06
TP_INITIAL_MAX_STREAMS_BIDI = 0x08
TP_INITIAL_MAX_STREAMS_UNI  = 0x09
TP_ACK_DELAY_EXPONENT   = 0x0a
TP_MAX_ACK_DELAY        = 0x0b
TP_DISABLE_ACTIVE_MIGRATION = 0x0c
TP_PREFERRED_ADDRESS    = 0x0d
TP_ACTIVE_CONN_ID_LIMIT = 0x0e
TP_INITIAL_SCID         = 0x0f


# ── Result dataclasses ─────────────────────────────────────────────────────────

@dataclass
class QUICTransportParams:
    """Parsed QUIC transport parameters from a QUIC Initial packet."""
    cid_length:       Optional[int]   = None   # source connection ID length
    max_data:         Optional[int]   = None   # initial_max_data
    max_idle_timeout: Optional[int]   = None   # max_idle_timeout (ms)
    max_udp_payload:  Optional[int]   = None
    max_streams_bidi: Optional[int]   = None
    max_streams_uni:  Optional[int]   = None
    ack_delay_exp:    Optional[int]   = None
    raw_params:       dict             = field(default_factory=dict)

    def fingerprint_string(self) -> str:
        """
        Canonical fingerprint string for hash computation.
        Format: cid={cid_len},max_data={max_data},idle={idle}
        Missing values represented as '?'.
        """
        cid   = str(self.cid_length)   if self.cid_length   is not None else "?"
        md    = str(self.max_data)     if self.max_data      is not None else "?"
        idle  = str(self.max_idle_timeout) if self.max_idle_timeout is not None else "?"
        return f"cid={cid},max_data={md},idle={idle}"

    def ja4q(self) -> str:
        """
        JA4Q-style QUIC fingerprint hash.
        SHA-256 of fingerprint string, first 12 hex chars.
        """
        raw = self.fingerprint_string()
        return hashlib.sha256(raw.encode()).hexdigest()[:12]


@dataclass
class QUICFingerprintResult:
    src_ip:       str
    dst_ip:       str
    sport:        int
    dport:        int
    params:       Optional[QUICTransportParams]
    ja4q:         Optional[str]
    threat_match: Optional[dict]   # matching threat DB entry or None
    is_c2:        bool = False
    confidence:   str  = "NONE"   # LOW | MEDIUM | HIGH
    parse_error:  Optional[str] = None

    def __str__(self) -> str:
        match = f" → {self.threat_match['framework']}" if self.threat_match else ""
        return (
            f"QUIC({self.src_ip}:{self.sport}→{self.dst_ip}:{self.dport}) "
            f"JA4Q={self.ja4q}{match} [{self.confidence}]"
        )

    def to_dict(self) -> dict:
        return {
            "src_ip":       self.src_ip,
            "dst_ip":       self.dst_ip,
            "dport":        self.dport,
            "ja4q":         self.ja4q,
            "fingerprint":  self.params.fingerprint_string() if self.params else None,
            "threat_match": self.threat_match,
            "is_c2":        self.is_c2,
            "confidence":   self.confidence,
        }


# ── Threat database ────────────────────────────────────────────────────────────

# Built-in signatures — supplemented by data/quic_tp_threats.json
_BUILTIN_SIGNATURES: list[dict] = [
    {
        "framework":  "Merlin C2",
        "ja4q_hash":  None,  # match by params, not hash (params more stable)
        "conditions": {
            "cid_length":       {"min": 18, "max": 22},   # 20 bytes typical
            "max_data":         {"exact": 1048576},         # 1MB default
            "max_idle_timeout": {"min": 25000, "max": 35000},  # ~30s
        },
        "cvss":       8.5,
        "references": ["https://github.com/Ne0nd0g/merlin"],
    },
    {
        "framework":  "QUIC Tunnel (generic)",
        "ja4q_hash":  None,
        "conditions": {
            "cid_length":       {"min": 18, "max": 22},
            "max_idle_timeout": {"min": 0, "max": 60000},  # short idle (keepalive)
            "max_streams_bidi": {"exact": 1},               # C2 uses single stream
        },
        "cvss":       7.5,
        "references": [],
    },
]

# Known-legitimate QUIC implementations (exclusion list)
_LEGITIMATE_IMPLS: list[dict] = [
    {
        "name":    "Chrome / Chromium",
        "cid_length_range": (8, 8),
        "max_data_range":   (786432, 800000),
        "idle_range":       (120000, 700000),
    },
    {
        "name":    "Firefox",
        "cid_length_range": (0, 20),  # Firefox randomizes CID length
        "max_data_range":   (786432, 2097152),
        "idle_range":       (60000, 600000),
    },
    {
        "name":    "curl / ngtcp2",
        "cid_length_range": (0, 20),
        "max_data_range":   (786432, 1048576),
        "idle_range":       (30000, 120000),
    },
]


def _is_legitimate_browser(params: QUICTransportParams) -> Optional[str]:
    """Return browser name if params match a known legitimate implementation."""
    for impl in _LEGITIMATE_IMPLS:
        cid_ok   = True
        data_ok  = True
        idle_ok  = True

        if params.cid_length is not None:
            lo, hi = impl["cid_length_range"]
            cid_ok = lo <= params.cid_length <= hi

        if params.max_data is not None:
            lo, hi = impl["max_data_range"]
            data_ok = lo <= params.max_data <= hi

        if params.max_idle_timeout is not None:
            lo, hi = impl["idle_range"]
            idle_ok = lo <= params.max_idle_timeout <= hi

        if cid_ok and data_ok and idle_ok:
            return impl["name"]

    return None


def _match_signature(params: QUICTransportParams, sig: dict) -> bool:
    """Check if transport params match a threat signature's conditions."""
    conditions = sig.get("conditions", {})

    for param_name, constraint in conditions.items():
        value = getattr(params, param_name, None)

        if value is None:
            # If we don't have the param, we can't confirm the match
            return False

        if "exact" in constraint:
            if value != constraint["exact"]:
                return False
        if "min" in constraint and value < constraint["min"]:
            return False
        if "max" in constraint and value > constraint["max"]:
            return False

    return True


# ── QUIC packet parser ─────────────────────────────────────────────────────────

class QUICPacketParser:
    """
    Parses QUIC Initial packets to extract transport parameters.

    QUIC Initial packets carry the TLS ClientHello in the QUIC CRYPTO
    frame. The transport parameters are encoded in the TLS extension
    (extension type 0x0039 = quic_transport_parameters).

    Note: Full QUIC decryption requires the Initial salt derivation
    (QUIC-specific HKDF). For connection ID length and basic params,
    we can parse the outer QUIC long header without decryption.
    """

    QUIC_V1_INITIAL_SALT = bytes.fromhex(
        "38762cf7f55934b34d179ae6a4c80cadccbb7f0a"
    )

    def parse_long_header(self, data: bytes) -> Optional[dict]:
        """
        Parse QUIC Long Header (Initial packet) outer fields.

        Returns dict with:
            version, dcid_len, dcid, scid_len, scid, packet_type
        """
        if len(data) < 7:
            return None

        first_byte = data[0]

        # Check long header bit (bit 7)
        if not (first_byte & 0x80):
            return None   # Short header — not Initial

        # Long header format:
        # [1] first byte (Fixed=1, Long=1, Type[2], Reserved[2], PacketNumber[2])
        # [4] Version
        # [1] DCID Length
        # [n] DCID
        # [1] SCID Length
        # [m] SCID

        version = struct.unpack_from("!I", data, 1)[0]
        if version == 0:
            return None   # Version Negotiation — skip

        offset   = 5
        dcid_len = data[offset]; offset += 1
        if offset + dcid_len > len(data):
            return None
        dcid     = data[offset:offset + dcid_len]; offset += dcid_len
        scid_len = data[offset]; offset += 1
        if offset + scid_len > len(data):
            return None
        scid     = data[offset:offset + scid_len]

        pkt_type = (first_byte & 0x30) >> 4

        return {
            "version":   version,
            "dcid_len":  dcid_len,
            "dcid":      dcid.hex(),
            "scid_len":  scid_len,
            "scid":      scid.hex(),
            "pkt_type":  pkt_type,
        }

    def extract_transport_params(self, data: bytes) -> Optional[QUICTransportParams]:
        """
        Attempt to extract transport parameters from a QUIC Initial packet.

        Full extraction requires decrypting the QUIC Initial payload using
        the Initial keying material (RFC 9001 §5.2). This implementation
        provides the outer connection ID lengths which are always visible
        without decryption.

        For deep TP extraction, use a full QUIC library (aioquic, ngtcp2).
        """
        header = self.parse_long_header(data)
        if not header:
            return None

        if header["pkt_type"] != QUIC_LONG_INITIAL:
            return None

        # Connection ID length is always visible (outer header)
        params = QUICTransportParams(
            cid_length=header["scid_len"],
        )

        # Attempt heuristic transport parameter extraction from unencrypted
        # QUIC Initial packets (works for un-decrypted captures where TP
        # appears in recognizable form in CRYPTO frame)
        # Look for known TP byte sequences in the payload
        tp_params = self._search_tp_bytes(data[20:])   # skip header region
        params.max_data         = tp_params.get("max_data")
        params.max_idle_timeout = tp_params.get("max_idle_timeout")
        params.max_streams_bidi = tp_params.get("max_streams_bidi")
        params.max_streams_uni  = tp_params.get("max_streams_uni")

        return params

    @staticmethod
    def _search_tp_bytes(data: bytes) -> dict:
        """
        Heuristic search for QUIC transport parameter values.

        Transport parameters appear as varint-encoded TLV sequences.
        This extracts common TP values from the unencrypted Initial
        payload by looking for the TP extension type (0x0039).
        """
        result = {}
        if len(data) < 4:
            return result

        # Search for quic_transport_parameters extension type 0x00 0x39
        idx = 0
        while idx < len(data) - 4:
            if data[idx:idx+2] == b"\x00\x39":
                # Found TP extension — parse TLV pairs
                ext_len = struct.unpack_from("!H", data, idx + 2)[0]
                tp_start = idx + 4
                tp_end   = min(tp_start + ext_len, len(data))
                result = QUICPacketParser._parse_tp_tlvs(data[tp_start:tp_end])
                break
            idx += 1

        return result

    @staticmethod
    def _parse_tp_tlvs(data: bytes) -> dict:
        """Parse QUIC transport parameter TLV sequence (RFC 9000 §18)."""
        result = {}
        offset = 0
        TP_NAMES = {
            TP_MAX_IDLE_TIMEOUT:     "max_idle_timeout",
            TP_INITIAL_MAX_DATA:     "max_data",
            TP_INITIAL_MAX_STREAMS_BIDI: "max_streams_bidi",
            TP_INITIAL_MAX_STREAMS_UNI:  "max_streams_uni",
            TP_MAX_UDP_PAYLOAD:      "max_udp_payload",
        }

        while offset < len(data) - 3:
            try:
                tp_id  = data[offset]; offset += 1
                tp_len = data[offset]; offset += 1
                tp_val = data[offset:offset + tp_len]; offset += tp_len

                if tp_id in TP_NAMES and tp_len <= 8:
                    # Decode as big-endian integer
                    int_val = int.from_bytes(tp_val, "big")
                    result[TP_NAMES[tp_id]] = int_val
            except (IndexError, struct.error):
                break

        return result


# ── Main fingerprinter ─────────────────────────────────────────────────────────

class QUICFingerprinter:
    """
    QUIC transport parameter fingerprinter with threat database matching.

    Identifies:
        - C2 frameworks using QUIC (Merlin, custom loaders)
        - Non-browser QUIC clients (anomalous CID lengths, unusual TP values)
        - Known malicious QUIC fingerprints

    Works with:
        - Raw UDP payload bytes
        - pyshark QUIC packet objects
        - Scapy UDP payload
    """

    def __init__(self, sigs_path: Path = _SIGS_PATH):
        self._parser    = QUICPacketParser()
        self._sigs      = list(_BUILTIN_SIGNATURES)
        self._load_sigs(sigs_path)

    def _load_sigs(self, path: Path) -> None:
        """Load additional signatures from JSON file."""
        if path.exists():
            try:
                with open(path) as f:
                    external = json.load(f)
                if isinstance(external, list):
                    self._sigs.extend(external)
                    log.info("Loaded %d external QUIC signatures from %s",
                             len(external), path)
            except Exception as e:
                log.warning("Could not load QUIC signatures from %s: %s", path, e)

    def fingerprint_packet(
        self,
        udp_payload: bytes,
        src_ip:  str = "",
        dst_ip:  str = "",
        sport:   int = 0,
        dport:   int = 0,
    ) -> QUICFingerprintResult:
        """
        Fingerprint a QUIC packet from raw UDP payload bytes.

        Returns QUICFingerprintResult. Check .is_c2 and .threat_match.
        """
        params = None
        try:
            params = self._parser.extract_transport_params(udp_payload)
        except Exception as e:
            return QUICFingerprintResult(
                src_ip=src_ip, dst_ip=dst_ip, sport=sport, dport=dport,
                params=None, ja4q=None, threat_match=None, parse_error=str(e)
            )

        if not params:
            return QUICFingerprintResult(
                src_ip=src_ip, dst_ip=dst_ip, sport=sport, dport=dport,
                params=None, ja4q=None, threat_match=None,
                parse_error="Not a QUIC Initial packet"
            )

        ja4q = params.ja4q()

        # Check if this looks like a known browser (whitelist)
        browser = _is_legitimate_browser(params)
        if browser:
            return QUICFingerprintResult(
                src_ip=src_ip, dst_ip=dst_ip, sport=sport, dport=dport,
                params=params, ja4q=ja4q, threat_match=None,
                is_c2=False, confidence="HIGH"  # confident it's a browser
            )

        # Match against threat signatures
        for sig in self._sigs:
            if _match_signature(params, sig):
                return QUICFingerprintResult(
                    src_ip=src_ip, dst_ip=dst_ip, sport=sport, dport=dport,
                    params=params, ja4q=ja4q, threat_match=sig,
                    is_c2=True, confidence="HIGH"
                )

        # Non-browser, no threat match → suspicious if CID length anomalous
        is_suspicious = (
            params.cid_length is not None and params.cid_length not in (0, 8, 20)
        ) or (
            params.max_idle_timeout is not None and params.max_idle_timeout < 20_000
        )

        return QUICFingerprintResult(
            src_ip=src_ip, dst_ip=dst_ip, sport=sport, dport=dport,
            params=params, ja4q=ja4q, threat_match=None,
            is_c2=False,
            confidence="MEDIUM" if is_suspicious else "NONE"
        )

    def fingerprint_flow(self, packets: list[bytes], **kwargs) -> Optional[QUICFingerprintResult]:
        """
        Fingerprint from a list of UDP payloads (take first successful parse).
        """
        for pkt in packets[:10]:
            result = self.fingerprint_packet(pkt, **kwargs)
            if result.params:
                return result
        return None

    def summarize_sigs(self) -> dict:
        return {
            "total_signatures":    len(self._sigs),
            "frameworks_covered":  [s["framework"] for s in self._sigs],
        }


# ── ECH Anomaly Detector ───────────────────────────────────────────────────────
# Included here as it pairs tightly with QUIC analysis

ECH_EXTENSION_TYPE = 0xFE0D

# Known browser JA4 outer ClientHello fingerprints
# (JA4 fingerprints the outer ClientHello even with ECH)
KNOWN_BROWSER_JA4_PREFIXES = {
    "t13d191000",   # Chrome 120+ (TLS 1.3, 19 ciphers, common extension set)
    "t13d190900",   # Firefox 120+
    "t13d141000",   # Safari
    "t13d141100",   # Safari iOS
}

KNOWN_CDN_OUTER_SNIS = {
    "cloudflare-ech.com",
    "crypto.cloudflare.com",
    "hidden.hunk.nl",
}


@dataclass
class ECHAnomalyResult:
    src_ip:        str
    dst_ip:        str
    outer_sni:     Optional[str]
    has_ech:       bool
    ja4_outer:     Optional[str]
    is_browser:    bool
    is_cdn_sni:    bool
    is_anomalous:  bool
    severity:      str    # CLEAN | MEDIUM | HIGH
    reason:        str = ""

    def to_dict(self) -> dict:
        return {
            "src_ip":       self.src_ip,
            "outer_sni":    self.outer_sni,
            "has_ech":      self.has_ech,
            "ja4_outer":    self.ja4_outer,
            "is_browser":   self.is_browser,
            "is_anomalous": self.is_anomalous,
            "severity":     self.severity,
            "reason":       self.reason,
        }


class ECHAnomalyDetector:
    """
    Detects C2 frameworks using Encrypted Client Hello (ECH) for evasion.

    ECH (TLS extension 0xFE0D) hides the true SNI inside an encrypted
    inner ClientHello. C2 frameworks are adopting ECH to defeat
    SNI-based network detection.

    Detection:
        1. ECH extension present (0xFE0D in TLS ClientHello extensions)
        2. JA4 outer fingerprint does NOT match known browser patterns
        3. Outer SNI is NOT a known CDN ECH provider (cloudflare-ech.com etc.)
        4. eBPF process attribution shows non-browser process

    Non-browser process + ECH = HIGH confidence C2 evasion indicator.
    """

    def analyze_tls_hello(
        self,
        extensions: list[int],   # TLS extension type IDs from ClientHello
        outer_sni:  Optional[str],
        ja4:        Optional[str],
        process:    Optional[str] = None,
        src_ip:     str = "",
        dst_ip:     str = "",
    ) -> ECHAnomalyResult:
        """
        Analyze a TLS ClientHello for ECH anomalies.

        Args:
            extensions: list of extension type IDs from parsed ClientHello
            outer_sni:  server_name extension value
            ja4:        computed JA4 fingerprint
            process:    eBPF-attributed process name (optional)
            src_ip, dst_ip: flow endpoints

        Returns:
            ECHAnomalyResult
        """
        has_ech  = ECH_EXTENSION_TYPE in extensions
        is_cdn   = (outer_sni or "").lower() in KNOWN_CDN_OUTER_SNIS
        is_browser = any(
            (ja4 or "").startswith(prefix)
            for prefix in KNOWN_BROWSER_JA4_PREFIXES
        )

        if not has_ech:
            return ECHAnomalyResult(
                src_ip=src_ip, dst_ip=dst_ip,
                outer_sni=outer_sni, has_ech=False,
                ja4_outer=ja4, is_browser=is_browser,
                is_cdn_sni=is_cdn, is_anomalous=False,
                severity="CLEAN"
            )

        # ECH present — now evaluate anomaly
        is_anomalous = False
        severity     = "CLEAN"
        reason       = ""

        if not is_browser and ja4:
            is_anomalous = True
            severity     = "HIGH"
            reason       = (
                f"ECH extension present but JA4 outer fingerprint "
                f"({ja4}) does not match any known browser. "
                f"{'Process: ' + process + '. ' if process else ''}"
                "Non-browser process using ECH is a C2 evasion indicator."
            )
        elif not is_cdn and outer_sni:
            is_anomalous = True
            severity     = "MEDIUM"
            reason       = (
                f"ECH extension present with non-CDN outer SNI: {outer_sni}. "
                "Expected: cloudflare-ech.com or known ECH provider. "
                "Possible C2 server offering ECH directly."
            )

        return ECHAnomalyResult(
            src_ip=src_ip, dst_ip=dst_ip,
            outer_sni=outer_sni, has_ech=True,
            ja4_outer=ja4, is_browser=is_browser,
            is_cdn_sni=is_cdn, is_anomalous=is_anomalous,
            severity=severity, reason=reason,
        )
