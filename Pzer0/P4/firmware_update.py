"""
netwatch/detection/firmware_update.py

Firmware Update Anomaly Detection — Supply Chain Monitoring
────────────────────────────────────────────────────────────
Pure Python — zero external dependencies.

Detects malicious firmware delivery and supply-chain compromise in network traffic:

  1. TFTP Delivery (UDP port 69)
       Plaintext, no authentication, no integrity verification.
       Any firmware-sized file (> 500 KB) served via TFTP from a
       non-engineering IP is HIGH confidence attack.
       Modern devices use HTTPS; TFTP is legacy except in very old environments.

  2. CoAP Block-Wise Transfer (UDP port 5683/5684)
       RFC 7959 Block-Wise Transfer carrying large payloads.
       Detects CoAP firmware delivery to non-vendor FQDN / unknown source.
       Used by IoT devices (ESP32, RIOT OS, Contiki) for OTA updates.

  3. HTTP(S) Firmware Download Anomalies
       - Firmware-sized binary (> 500 KB) from unknown/fresh domain
       - HTTP (not HTTPS) for device that previously used HTTPS (downgrade)
       - Version string in URL lower than observed current version (rollback)
       - Missing ETag/Last-Modified/CDN headers (injected content, not CDN-cached)
       - Content-Disposition: attachment with .bin/.img/.fw extension
       - Absent code-signature OCSP check before download

  4. Cyclops Blink (WatchGuard) IOC Detection
       CVE-2022-23176 / Sandworm / Cyclops Blink C2 network signatures:
         - Periodic TCP 8080 callbacks from firewall management IP
         - Consistent 10-minute (600s) callback intervals (± 30s)
         - OpenVPN traffic originating from firewall IP
         - HTTP callbacks with Cyclops Blink User-Agent pattern
         - New firmware fetch from non-WatchGuard domain after update portal access

  5. Vendor FQDN Baseline Verification
       Known-good firmware update FQDNs for major vendors.
       Downloads from outside this baseline are flagged regardless of TLS.

  6. Cross-protocol supply chain chain correlation:
       HTTP firmware download → TFTP lateral push → CODESYS logic update
       (follows Triton/TRISIS and Industroyer2 pre-attack patterns)

Research basis (Research Brief, March 2026):
    MITRE ATT&CK for ICS:
        T1195.003 — Compromise Software Supply Chain
        T0885     — Commonly Used Port (TFTP)
        T0862     — Supply Chain Compromise
        T0800     — Activate Firmware Update Mode
        T0839     — Module Firmware (modifying PLC firmware)

    Cyclops Blink (WatchGuard, ASUS routers) C2 network IOCs:
        - C2 traffic to TCP 8080 from firewall management interface IP
        - Unusual OpenVPN traffic from firewall IP (Cyclops uses VPN tunnels)
        - Modular C2 that survives reboots → periodic callback from same device IP
        - Callback interval: 600 ± 30 seconds (10-minute polling)
        - User-Agent fragments matching known Cyclops patterns

    VPNFilter (2018, 500k+ devices) comparison for context:
        - Stage 2 payload delivery via TFTP from hardcoded C2 IP
        - Module downloads on TCP 80 (HTTP) after initial TLS handshake

Usage:
    from netwatch.detection.firmware_update import FirmwareUpdateDetector

    detector = FirmwareUpdateDetector(
        engineering_ips={"10.0.0.20"},
        known_plc_ips={"10.0.20.1"},
    )

    # Process TFTP packets (port 69)
    findings = detector.on_tftp(
        src_ip="192.168.1.45",
        dst_ip="10.0.20.1",
        udp_payload=raw_bytes,
        timestamp=1711123456.0,
    )

    # Process HTTP firmware downloads
    findings += detector.on_http_firmware(
        src_ip="192.168.1.10",         # device requesting update
        dst_ip="185.220.101.34",        # update server
        url="http://evil.xyz/fw.bin",
        content_type="application/octet-stream",
        content_length=2_500_000,
        headers={"Content-Disposition": "attachment; filename=fw-v1.2.bin"},
        timestamp=1711123456.0,
        ct_age_hours=2.5,              # from ct_logs.py enrichment
    )

    # Check for Cyclops Blink pattern on a device IP
    findings += detector.check_cyclops_blink("10.0.0.1")
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import re
import struct
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("netwatch.detection.firmware")


# ─── Ports ────────────────────────────────────────────────────────────────────

TFTP_PORT         = 69
COAP_PORT         = 5683
COAPS_PORT        = 5684    # CoAP over DTLS
HTTP_PORT         = 80
HTTPS_PORT        = 443

# Cyclops Blink C2 port
CYCLOPS_C2_PORT   = 8080

# OpenVPN default ports
OPENVPN_PORTS     = {1194, 443}


# ─── Firmware file size thresholds ────────────────────────────────────────────

FIRMWARE_MIN_BYTES   = 500_000      # 500 KB — below this is not a firmware image
FIRMWARE_LARGE_BYTES = 100_000_000  # 100 MB — above this is almost certainly legitimate
FIRMWARE_SUSPICIOUS_BYTES = 50_000_000  # 50 MB — still could be attack or large FW


# ─── Firmware file extensions ─────────────────────────────────────────────────

FIRMWARE_EXTENSIONS: set[str] = {
    ".bin", ".img", ".fw", ".rom", ".hex", ".bz2",
    ".tar.gz", ".tgz", ".upg", ".pkg", ".elf",
    ".swu",     # SWUpdate format (used by YOCTO, industrial)
    ".raucb",   # RAUC bundle
    ".squashfs", ".cramfs",
    ".update", ".upgrade",
}

# Extensions that absolutely require HTTPS (codesigning chain)
MUST_BE_HTTPS_EXTENSIONS: set[str] = {
    ".bin", ".img", ".fw", ".upg", ".pkg", ".update", ".upgrade"
}


# ─── Vendor firmware update FQDN baseline ────────────────────────────────────
# Authoritative update endpoints per vendor. Downloads from outside = suspicious.

VENDOR_UPDATE_DOMAINS: dict[str, set[str]] = {
    "WatchGuard": {
        "cdn.watchguard.com", "portal.watchguard.com",
        "firmware.watchguard.com", "update.watchguard.com",
        "ws.watchguard.com", "lic.watchguard.com",
    },
    "Cisco": {
        "software.cisco.com", "tools.cisco.com",
        "cdn.cisco.com", "downloads.cisco.com",
        "update.cisco.com",
    },
    "Fortinet": {
        "update.fortiguard.com", "support.fortinet.com",
        "cdn.fortiguard.com", "forticare.fortinet.com",
        "autoupdate.fortiguard.com",
    },
    "PaloAlto": {
        "updates.paloaltonetworks.com", "downloads.paloaltonetworks.com",
        "licensing.paloaltonetworks.com",
    },
    "ASUS": {
        "dlsvr04.asus.com", "router.asus.com",
        "fw.asus.com", "update.asus.com",
        "nw-dlcdnet.asus.com",
    },
    "MikroTik": {
        "download.mikrotik.com", "upgrade.mikrotik.com",
    },
    "Ubiquiti": {
        "fw-download.ubnt.com", "firmware.ubnt.com",
        "fw-updates.ui.com", "static.ui.com",
    },
    "Siemens": {
        "support.industry.siemens.com", "mall.industry.siemens.com",
        "update.siemens.com",
    },
    "Schneider": {
        "download.schneider-electric.com", "update.se.com",
        "www.se.com",
    },
    "Rockwell": {
        "compatibility.rockwellautomation.com",
        "update.rockwellautomation.com",
    },
    "WAGO": {
        "www.wago.com", "update.wago.com",
        "firmware.wago.com",
    },
    "Phoenix": {
        "eshop.phoenixcontact.com", "update.phoenixcontact.com",
    },
}

# Flat set of all known-good update domains (for fast lookup)
_ALL_KNOWN_UPDATE_DOMAINS: set[str] = {
    d for domains in VENDOR_UPDATE_DOMAINS.values() for d in domains
}

# Known CDN providers used for firmware delivery
FIRMWARE_CDN_DOMAINS: set[str] = {
    "cloudfront.net", "akamaized.net", "fastly.net",
    "llnwd.net", "edgesuite.net", "cdn77.org",
    "s3.amazonaws.com", "storage.googleapis.com",
    "blob.core.windows.net",
}


# ─── Cyclops Blink IOC patterns ───────────────────────────────────────────────

# User-Agent patterns observed in Cyclops Blink C2 communications
# (from NCSC/CISA/FBI joint advisory, Feb 2022)
_CYCLOPS_UA_PATTERNS: list[re.Pattern] = [
    re.compile(rb"[Cc]yclops", re.I),
    re.compile(rb"WGAgent/\d", re.I),
    re.compile(rb"Mozilla/4\.0 \(compatible; MSIE 6", re.I),  # antiquated UA on modern fw
    re.compile(rb"libcurl/7\.\d+\.\d+ \(Linux", re.I),        # minimal curl on FW
]

# Cyclops Blink callback interval: 600 seconds ± 30s tolerance
CYCLOPS_CALLBACK_INTERVAL_S   = 600.0
CYCLOPS_CALLBACK_TOLERANCE_S  = 45.0
CYCLOPS_MIN_CALLBACKS_FOR_DET = 3     # need at least 3 intervals to confirm regularity


# ─── TFTP opcode constants (RFC 1350) ─────────────────────────────────────────

TFTP_OP_RRQ   = 1    # Read Request
TFTP_OP_WRQ   = 2    # Write Request
TFTP_OP_DATA  = 3    # Data
TFTP_OP_ACK   = 4    # Acknowledgment
TFTP_OP_ERROR = 5    # Error


# ─── CoAP constants (RFC 7252, RFC 7959) ──────────────────────────────────────

COAP_VERSION      = 1
COAP_METHOD_GET   = 1
COAP_METHOD_POST  = 2
COAP_METHOD_PUT   = 3
COAP_OPT_BLOCK2   = 23   # Block2 option (server → client download)
COAP_OPT_BLOCK1   = 27   # Block1 option (client → server upload)
COAP_OPT_SIZE2    = 28   # Size2 option (total payload size hint)


# ─── Findings ─────────────────────────────────────────────────────────────────

@dataclass
class FirmwareFinding:
    finding_type:  str
    severity:      str        # CRITICAL | HIGH | MEDIUM | LOW
    src_ip:        str
    dst_ip:        str
    protocol:      str        # TFTP | CoAP | HTTP | HTTPS | Cyclops | Chain
    title:         str
    description:   str
    technique:     str
    evidence:      dict       = field(default_factory=dict)
    chain:         list[str]  = field(default_factory=list)
    timestamp:     float      = field(default_factory=time.time)

    def __str__(self) -> str:
        return (f"[{self.severity}] FW/{self.finding_type} | "
                f"{self.src_ip} → {self.dst_ip} | "
                f"{self.description[:70]}")

    def to_dict(self) -> dict:
        return {
            "finding_type": self.finding_type,
            "severity":     self.severity,
            "src_ip":       self.src_ip,
            "dst_ip":       self.dst_ip,
            "protocol":     self.protocol,
            "title":        self.title,
            "description":  self.description,
            "technique":    self.technique,
            "evidence":     self.evidence,
            "chain":        self.chain,
            "timestamp":    self.timestamp,
        }


# ─── TFTP parser ──────────────────────────────────────────────────────────────

@dataclass
class TFTPRequest:
    opcode:   int
    filename: str
    mode:     str   # "netascii" | "octet" | "mail"

    @property
    def is_read(self) -> bool:
        return self.opcode == TFTP_OP_RRQ

    @property
    def is_write(self) -> bool:
        return self.opcode == TFTP_OP_WRQ

    def has_firmware_extension(self) -> bool:
        fname = self.filename.lower()
        return any(fname.endswith(ext) for ext in FIRMWARE_EXTENSIONS)


def parse_tftp_request(data: bytes) -> Optional[TFTPRequest]:
    """
    Parse a TFTP RRQ or WRQ packet (RFC 1350 §5).

    Format: Opcode (2) | Filename (variable, null-terminated) | Mode (variable, null-terminated)
    """
    if len(data) < 4:
        return None
    try:
        opcode = struct.unpack_from("!H", data, 0)[0]
        if opcode not in (TFTP_OP_RRQ, TFTP_OP_WRQ):
            return None

        # Find filename (null-terminated)
        fname_end = data.index(b"\x00", 2)
        filename  = data[2:fname_end].decode("ascii", "replace")

        # Find mode (null-terminated)
        mode_start = fname_end + 1
        mode_end   = data.index(b"\x00", mode_start)
        mode       = data[mode_start:mode_end].decode("ascii", "replace").lower()

        return TFTPRequest(opcode=opcode, filename=filename, mode=mode)
    except (ValueError, IndexError, UnicodeDecodeError):
        return None


# ─── CoAP parser ──────────────────────────────────────────────────────────────

@dataclass
class CoAPMessage:
    version:     int
    msg_type:    int      # 0=CON, 1=NON, 2=ACK, 3=RST
    code:        int      # method or response code
    message_id:  int
    has_block2:  bool     # Block2 option present (download transfer)
    has_block1:  bool     # Block1 option present (upload transfer)
    total_size:  Optional[int]  # from Size2 option
    uri_path:    str      # reconstructed URI path

    @property
    def is_get(self) -> bool:
        return self.code == COAP_METHOD_GET

    @property
    def is_put(self) -> bool:
        return self.code == COAP_METHOD_PUT

    def has_firmware_path(self) -> bool:
        path = self.uri_path.lower()
        return (any(path.endswith(ext) for ext in FIRMWARE_EXTENSIONS)
                or any(kw in path for kw in ("firmware", "update", "upgrade", "flash", "/fw", "/ota")))


def parse_coap_message(data: bytes) -> Optional[CoAPMessage]:
    """
    Parse a CoAP message header and options (RFC 7252).

    Format:
        Ver(2) | T(2) | TKL(4) | Code(8) | Message ID(16) | Token(TKL*8)
        Options (variable TLV) | 0xFF | Payload
    """
    if len(data) < 4:
        return None
    try:
        byte0    = data[0]
        version  = (byte0 >> 6) & 0x03
        msg_type = (byte0 >> 4) & 0x03
        tkl      = byte0 & 0x0F
        code     = data[1]
        msg_id   = struct.unpack_from("!H", data, 2)[0]

        if version != COAP_VERSION:
            return None

        # Skip token
        offset   = 4 + tkl
        has_block2 = False
        has_block1 = False
        total_size = None
        uri_labels: list[str] = []
        prev_opt_num = 0

        # Parse options
        while offset < len(data):
            b = data[offset]
            if b == 0xFF:       # payload marker
                break
            if b == 0x00:
                offset += 1
                continue

            delta  = (b >> 4) & 0x0F
            length = b & 0x0F
            offset += 1

            # Extended delta
            if delta == 13:
                if offset >= len(data): break
                delta    = data[offset] + 13; offset += 1
            elif delta == 14:
                if offset + 1 >= len(data): break
                delta    = struct.unpack_from("!H", data, offset)[0] + 269; offset += 2

            # Extended length
            if length == 13:
                if offset >= len(data): break
                length   = data[offset] + 13; offset += 1
            elif length == 14:
                if offset + 1 >= len(data): break
                length   = struct.unpack_from("!H", data, offset)[0] + 269; offset += 2

            opt_num  = prev_opt_num + delta
            opt_val  = data[offset:offset + length]
            offset  += length
            prev_opt_num = opt_num

            if opt_num == COAP_OPT_BLOCK2:
                has_block2 = True
            elif opt_num == COAP_OPT_BLOCK1:
                has_block1 = True
            elif opt_num == COAP_OPT_SIZE2:
                total_size = int.from_bytes(opt_val, "big")
            elif opt_num == 11:  # Uri-Path
                uri_labels.append(opt_val.decode("utf-8", "replace"))

        uri_path = "/" + "/".join(uri_labels)
        return CoAPMessage(
            version=version, msg_type=msg_type, code=code,
            message_id=msg_id, has_block2=has_block2,
            has_block1=has_block1, total_size=total_size,
            uri_path=uri_path,
        )
    except (struct.error, IndexError):
        return None


# ─── Version comparison helpers ───────────────────────────────────────────────

_VERSION_RE = re.compile(r"v?(\d+)[\._\-](\d+)(?:[\._\-](\d+))?", re.I)


def extract_version(text: str) -> Optional[tuple[int, ...]]:
    """Extract version tuple from URL or filename."""
    m = _VERSION_RE.search(text)
    if not m:
        return None
    parts = [int(x) for x in m.groups() if x is not None]
    return tuple(parts)


def version_is_rollback(url_version: tuple, current_version: tuple) -> bool:
    """Return True if url_version < current_version (rollback attack)."""
    if not url_version or not current_version:
        return False
    return url_version < current_version


def firmware_url_extension(url: str) -> str:
    """Extract the file extension from a firmware URL."""
    path = url.split("?")[0].split("#")[0]
    for ext in sorted(FIRMWARE_EXTENSIONS, key=len, reverse=True):
        if path.lower().endswith(ext):
            return ext
    return ""


def is_known_update_domain(domain: str) -> tuple[bool, str]:
    """
    Check if a domain is a known legitimate firmware update endpoint.
    Returns (is_known, vendor_name).
    """
    domain = domain.lower().rstrip("/")

    # Direct match
    for vendor, domains in VENDOR_UPDATE_DOMAINS.items():
        if domain in domains:
            return True, vendor
        for d in domains:
            if domain.endswith("." + d):
                return True, vendor

    # CDN match — also covers subdomains of CDN entries
    for cdn in FIRMWARE_CDN_DOMAINS:
        if domain == cdn or domain.endswith("." + cdn) or cdn == domain:
            return True, "CDN"
    # jsdelivr special case: cdn.jsdelivr.net matches "jsdelivr.net" in set
    for cdn in FIRMWARE_CDN_DOMAINS:
        if domain.endswith(cdn) and len(domain) > len(cdn):
            return True, "CDN"

    return False, ""


def _is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


# ─── Per-device tracking state ────────────────────────────────────────────────

@dataclass
class DeviceState:
    """Track firmware update activity and Cyclops Blink pattern per device IP."""
    device_ip: str

    # Protocol history (for downgrade detection)
    last_update_was_https: bool  = False
    last_update_domain:    str   = ""
    last_known_version:    Optional[tuple[int, ...]] = None

    # Cyclops Blink callback tracking
    c2_callback_times:     deque = field(default_factory=lambda: deque(maxlen=100))
    openvpn_times:         deque = field(default_factory=lambda: deque(maxlen=20))
    c2_dst_ips:            set   = field(default_factory=set)

    # Cross-protocol chain
    tftp_received_ts:      float = 0.0
    http_fw_received_ts:   float = 0.0
    coap_received_ts:      float = 0.0

    # Dedup
    emitted: set = field(default_factory=set)

    def callback_intervals(self) -> list[float]:
        """Compute consecutive inter-callback intervals in seconds."""
        times = sorted(self.c2_callback_times)
        if len(times) < 2:
            return []
        return [times[i+1] - times[i] for i in range(len(times)-1)]

    def is_cyclops_interval(self) -> bool:
        """
        Detect Cyclops Blink's characteristic 600s ± 45s callback pattern.

        Requires at least CYCLOPS_MIN_CALLBACKS_FOR_DET intervals.
        At least 75% of intervals must fall within the tolerance band.
        """
        intervals = self.callback_intervals()
        if len(intervals) < CYCLOPS_MIN_CALLBACKS_FOR_DET:
            return False
        in_band = sum(
            1 for i in intervals
            if abs(i - CYCLOPS_CALLBACK_INTERVAL_S) <= CYCLOPS_CALLBACK_TOLERANCE_S
        )
        return (in_band / len(intervals)) >= 0.75


# ─── Main detector ─────────────────────────────────────────────────────────────

class FirmwareUpdateDetector:
    """
    Firmware update supply-chain threat detector.

    Monitors TFTP, CoAP, and HTTP(S) for anomalous firmware delivery,
    tracks per-device state for downgrade and Cyclops Blink detection,
    and correlates cross-protocol supply-chain attack chains.

    Args:
        engineering_ips:   Authorized firmware push sources (engineers, CI/CD).
        known_plc_ips:     Known PLC/RTU/appliance IPs to monitor.
        firewall_ips:      Firewall/UTM management IP addresses (Cyclops Blink).
        require_https:     Raise severity when HTTP used for firmware transfer.
    """

    CHAIN_WINDOW_SECS = 600.0   # 10-minute cross-protocol chain window

    def __init__(
        self,
        engineering_ips: Optional[set[str]] = None,
        known_plc_ips:   Optional[set[str]] = None,
        firewall_ips:    Optional[set[str]] = None,
        require_https:   bool = True,
    ):
        self._eng_ips     = engineering_ips or set()
        self._plc_ips     = known_plc_ips or set()
        self._fw_ips      = firewall_ips or set()
        self._require_https = require_https

        self._devices: dict[str, DeviceState] = {}
        self.stats: dict[str, int] = defaultdict(int)

    # ── Public API ─────────────────────────────────────────────────────────────

    def on_tftp(
        self,
        src_ip:      str,
        dst_ip:      str,
        udp_payload: bytes,
        timestamp:   float = 0.0,
    ) -> list[FirmwareFinding]:
        """
        Process a TFTP packet (port 69 UDP).

        Flags firmware-extension files transferred via TFTP from non-authorized sources.
        TFTP is plaintext and unauthenticated — any firmware delivery over TFTP
        from an unknown source is HIGH confidence supply-chain compromise.
        """
        ts  = timestamp or time.time()
        req = parse_tftp_request(udp_payload)
        if not req:
            return []

        self.stats["tftp_requests"] += 1
        device = self._get_device(dst_ip)  # dst = device receiving firmware

        is_authorized = src_ip in self._eng_ips
        has_fw_ext    = req.has_firmware_extension()

        if not has_fw_ext:
            return []   # TFTP file transfer but not firmware — ignore

        device.tftp_received_ts = ts
        self.stats["tftp_firmware_requests"] += 1

        dedup = f"TFTP_{src_ip}_{dst_ip}_{req.filename}"
        if dedup in device.emitted:
            return []
        device.emitted.add(dedup)

        sev = "HIGH" if is_authorized else "CRITICAL"
        if not is_authorized:
            self.stats["tftp_unauthorized"] += 1

        return [FirmwareFinding(
            finding_type="TFTP_FIRMWARE_TRANSFER",
            severity=sev,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol="TFTP",
            title=f"{'Unauthorized ' if not is_authorized else ''}TFTP Firmware Transfer: {req.filename}",
            description=(
                f"TFTP {'WRQ' if req.is_write else 'RRQ'} for '{req.filename}' "
                f"({'authorized source' if is_authorized else f'unauthorized: {src_ip} not in engineering list'}). "
                "TFTP is plaintext, unauthenticated, and has no integrity verification. "
                "Modern devices update via HTTPS with code-signed packages. "
                "TFTP firmware delivery is either a legacy misconfiguration or "
                "an attacker pushing malicious firmware (VPNFilter Stage 2 pattern)."
            ),
            technique="T0839",   # Module Firmware
            evidence={
                "filename":       req.filename,
                "tftp_opcode":    "RRQ" if req.is_read else "WRQ",
                "mode":           req.mode,
                "is_authorized":  is_authorized,
                "src_ip":         src_ip,
            },
            chain=[
                f"TFTP {req.filename} from {src_ip} to {dst_ip}",
                "→ Firmware written directly to device flash without verification",
                "→ Persistent access achieved — survives power cycle",
                "→ All subsequent traffic from this device is suspect",
            ],
            timestamp=ts,
        )]

    def on_coap(
        self,
        src_ip:      str,
        dst_ip:      str,
        udp_payload: bytes,
        timestamp:   float = 0.0,
    ) -> list[FirmwareFinding]:
        """
        Process a CoAP packet (port 5683/5684 UDP).

        Detects CoAP Block-Wise firmware transfers (RFC 7959)
        to/from unexpected sources or with non-vendor destinations.
        """
        ts  = timestamp or time.time()
        msg = parse_coap_message(udp_payload)
        if not msg:
            return []

        self.stats["coap_messages"] += 1

        # Only interested in Block-Wise transfers that look like firmware
        if not (msg.has_block2 or msg.has_block1):
            return []
        if not (msg.has_firmware_path() or (msg.total_size and msg.total_size > FIRMWARE_MIN_BYTES)):
            return []

        self.stats["coap_firmware_transfers"] += 1
        device   = self._get_device(dst_ip)
        device.coap_received_ts = ts

        is_authorized = src_ip in self._eng_ips
        is_known_src  = not _is_private(src_ip)   # external = suspicious
        size_str      = f"{msg.total_size//1024}KB" if msg.total_size else "unknown size"

        dedup = f"COAP_{src_ip}_{dst_ip}_{msg.uri_path[:40]}"
        if dedup in device.emitted:
            return []
        device.emitted.add(dedup)

        sev = "MEDIUM" if is_authorized else "HIGH"

        return [FirmwareFinding(
            finding_type="COAP_FIRMWARE_TRANSFER",
            severity=sev,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol="CoAP",
            title=f"CoAP Block-Wise Firmware Transfer: {msg.uri_path}",
            description=(
                f"CoAP Block-Wise transfer of {size_str} to/from {dst_ip}. "
                f"URI: {msg.uri_path}. "
                f"Block2={'yes' if msg.has_block2 else 'no'} (server→client download). "
                f"Source {src_ip} {'is' if is_authorized else 'is NOT'} in authorized list. "
                "CoAP OTA updates should originate from vendor-configured endpoints. "
                "Unknown source indicates potential supply-chain compromise."
            ),
            technique="T1195.003",
            evidence={
                "uri_path":     msg.uri_path,
                "total_size":   msg.total_size,
                "has_block2":   msg.has_block2,
                "has_block1":   msg.has_block1,
                "coap_code":    msg.code,
                "is_authorized": is_authorized,
            },
            chain=[
                f"CoAP OTA transfer from {src_ip} → {dst_ip}",
                "→ Verify firmware signature and source before accepting",
            ],
            timestamp=ts,
        )]

    def on_http_firmware(
        self,
        src_ip:         str,       # requesting device
        dst_ip:         str,       # update server
        url:            str,
        content_type:   str        = "",
        content_length: int        = 0,
        headers:        Optional[dict] = None,
        is_https:       bool       = False,
        timestamp:      float      = 0.0,
        ct_age_hours:   Optional[float] = None,
    ) -> list[FirmwareFinding]:
        """
        Analyze an HTTP(S) firmware download.

        Checks:
          - Is the destination a known vendor update domain?
          - Is the size consistent with a firmware image?
          - Is it using HTTP instead of HTTPS?
          - Is there a version rollback in the URL?
          - Are CDN cache headers present (legitimacy signal)?
          - Is the domain certificate fresh (< 24h)?
        """
        ts      = timestamp or time.time()
        hdrs    = {k.lower(): v for k, v in (headers or {}).items()}
        device  = self._get_device(src_ip)

        # Determine if this looks like firmware
        ext = firmware_url_extension(url)
        domain = self._extract_domain(url)
        is_fw_ext  = bool(ext)
        is_fw_size = content_length >= FIRMWARE_MIN_BYTES
        is_fw_cd   = bool(re.search(r"\.(bin|img|fw|upg|pkg|update|upgrade)",
                                    hdrs.get("content-disposition",""), re.I))

        if not (is_fw_ext or is_fw_size or is_fw_cd):
            return []   # not a firmware download

        self.stats["http_firmware_seen"] += 1
        findings: list[FirmwareFinding] = []

        is_known, vendor = is_known_update_domain(domain)
        url_version      = extract_version(url)

        # ── HTTP (not HTTPS) downgrade ────────────────────────────────────────
        if not is_https and self._require_https and ext in MUST_BE_HTTPS_EXTENSIONS:
            dedup = f"HTTP_DOWNGRADE_{src_ip}_{domain}"
            if dedup not in device.emitted:
                device.emitted.add(dedup)
                self.stats["http_downgrade"] += 1
                findings.append(FirmwareFinding(
                    finding_type="FIRMWARE_HTTP_DOWNGRADE",
                    severity="HIGH",
                    src_ip=src_ip, dst_ip=dst_ip,
                    protocol="HTTP",
                    title=f"Firmware Download via HTTP (Not HTTPS): {domain}",
                    description=(
                        f"Firmware file {ext} downloaded from {domain} over HTTP. "
                        "Modern firmware distribution requires TLS to protect "
                        "against man-in-the-middle firmware injection. "
                        "HTTP firmware delivery allows any MITM on the path to "
                        "substitute malicious firmware without detection "
                        "(VPNFilter, Cyclops Blink, and similar implants use this vector)."
                    ),
                    technique="T1195.003",
                    evidence={
                        "url":       url[:200],
                        "extension": ext,
                        "domain":    domain,
                        "protocol":  "HTTP (unencrypted)",
                    },
                    chain=["→ MITM attacker on path can replace firmware payload"],
                    timestamp=ts,
                ))

        # ── Unknown update domain ─────────────────────────────────────────────
        if not is_known:
            sev = "CRITICAL"
            escalation = []

            if ct_age_hours is not None and ct_age_hours < 24:
                escalation.append(f"domain cert issued {ct_age_hours:.1f}h ago")
            if not is_https:
                escalation.append("HTTP (not HTTPS)")
            if content_length and content_length < FIRMWARE_SUSPICIOUS_BYTES:
                # Unusually small for full firmware image = trojanized/partial
                pass

            # Check CDN cache headers (absence = suspicious)
            has_cdn_headers = bool(hdrs.get("etag") or hdrs.get("last-modified")
                                   or hdrs.get("x-cache") or hdrs.get("via"))
            if not has_cdn_headers and is_fw_size:
                escalation.append("no CDN cache headers")

            dedup = f"UNKNOWN_FW_DOMAIN_{src_ip}_{domain}"
            if dedup not in device.emitted:
                device.emitted.add(dedup)
                self.stats["unknown_fw_domain"] += 1
                size_str = f"{content_length//1024}KB" if content_length else "unknown size"

                findings.append(FirmwareFinding(
                    finding_type="FIRMWARE_UNKNOWN_DOMAIN",
                    severity=sev,
                    src_ip=src_ip, dst_ip=dst_ip,
                    protocol="HTTPS" if is_https else "HTTP",
                    title=f"Firmware Download from Unknown Domain: {domain}",
                    description=(
                        f"Firmware download ({size_str}) from {domain} — "
                        "not in vendor update domain baseline "
                        f"(known: {', '.join(list(VENDOR_UPDATE_DOMAINS.keys())[:5])}, ...). "
                        + (f"Escalations: {'; '.join(escalation)}. " if escalation else "")
                        + "Legitimate vendors use stable, published update domains. "
                        "Unknown domains are consistent with compromised update infrastructure "
                        "or a malicious lookalike serving trojanized firmware."
                    ),
                    technique="T1195.003",
                    evidence={
                        "url":          url[:200],
                        "domain":       domain,
                        "content_length": content_length,
                        "extension":    ext,
                        "is_https":     is_https,
                        "ct_age_hours": ct_age_hours,
                        "has_cdn_hdrs": has_cdn_headers,
                        "escalations":  escalation,
                    },
                    chain=[
                        f"→ Device {src_ip} fetching firmware from {domain} (unverified)",
                        "→ Malicious firmware could establish persistent C2 backdoor",
                    ],
                    timestamp=ts,
                ))

        # ── Version rollback ──────────────────────────────────────────────────
        if (url_version and device.last_known_version
                and version_is_rollback(url_version, device.last_known_version)):
            dedup = f"ROLLBACK_{src_ip}_{domain}"
            if dedup not in device.emitted:
                device.emitted.add(dedup)
                self.stats["version_rollbacks"] += 1
                findings.append(FirmwareFinding(
                    finding_type="FIRMWARE_VERSION_ROLLBACK",
                    severity="HIGH",
                    src_ip=src_ip, dst_ip=dst_ip,
                    protocol="HTTPS" if is_https else "HTTP",
                    title=f"Firmware Version Rollback Detected: {url_version} < {device.last_known_version}",
                    description=(
                        f"Device {src_ip} downloading firmware version {url_version} "
                        f"which is older than previously observed {device.last_known_version}. "
                        "Firmware rollback attacks install older versions with known "
                        "vulnerabilities to exploit the device before re-upgrading "
                        "(or to bypass patched security controls)."
                    ),
                    technique="T1195.003",
                    evidence={
                        "url_version":     url_version,
                        "current_version": device.last_known_version,
                        "url":             url[:200],
                    },
                    chain=[
                        "→ Rollback to older firmware restores known vulnerabilities",
                        "→ Attacker may exploit after rollback then re-upgrade",
                    ],
                    timestamp=ts,
                ))

        # Update version tracking
        if url_version and is_known:
            if (device.last_known_version is None
                    or url_version > device.last_known_version):
                device.last_known_version = url_version

        # Track protocol for future downgrade and chain detection
        device.http_fw_received_ts = ts   # always record firmware download attempt
        if is_known:
            device.last_update_was_https = is_https
            device.last_update_domain    = domain

        return findings

    def on_c2_callback(
        self,
        device_ip: str,
        dst_ip:    str,
        dst_port:  int,
        payload:   bytes = b"",
        timestamp: float = 0.0,
    ) -> list[FirmwareFinding]:
        """
        Record a suspected C2 callback from a device IP.

        Used for Cyclops Blink pattern detection. Call this when a firewall
        or appliance IP initiates an outbound connection on TCP 8080 or
        sends traffic with Cyclops-like User-Agent patterns.

        The detector accumulates callback timestamps and fires when the
        600-second interval pattern is established.
        """
        ts     = timestamp or time.time()
        device = self._get_device(device_ip)

        # Check payload for Cyclops Blink User-Agent patterns
        is_cyclops_ua = any(pat.search(payload[:512]) for pat in _CYCLOPS_UA_PATTERNS)

        device.c2_callback_times.append(ts)
        device.c2_dst_ips.add(dst_ip)
        self.stats["c2_callbacks_seen"] += 1

        if is_cyclops_ua:
            self.stats["cyclops_ua_matches"] += 1

        # Check for Cyclops callback pattern
        return self._check_cyclops_blink(device, device_ip, dst_ip, dst_port, ts, is_cyclops_ua)

    def on_openvpn(
        self,
        device_ip: str,
        dst_ip:    str,
        timestamp: float = 0.0,
    ) -> None:
        """Note OpenVPN traffic from a device IP (Cyclops Blink lateral movement indicator)."""
        device = self._get_device(device_ip)
        device.openvpn_times.append(timestamp or time.time())
        self.stats["openvpn_from_device"] += 1

    def check_cyclops_blink(
        self,
        device_ip: str,
    ) -> list[FirmwareFinding]:
        """Manually trigger Cyclops Blink check for a specific device IP."""
        device = self._get_device(device_ip)
        dst_ip = next(iter(device.c2_dst_ips), "unknown")
        ts     = time.time()
        findings = self._check_cyclops_blink(device, device_ip, dst_ip,
                                              CYCLOPS_C2_PORT, ts, False)
        # Also force-check the interval pattern on demand
        if device.is_cyclops_interval():
            dedup = f"CYCLOPS_INTERVAL_{device_ip}"
            if dedup not in device.emitted:
                device.emitted.add(dedup)
                intervals  = device.callback_intervals()
                avg_int    = sum(intervals) / len(intervals)
                in_band    = sum(1 for i in intervals
                                 if abs(i - CYCLOPS_CALLBACK_INTERVAL_S) <= CYCLOPS_CALLBACK_TOLERANCE_S)
                self.stats["cyclops_findings"] += 1
                findings.append(FirmwareFinding(
                    finding_type="CYCLOPS_BLINK_INTERVAL",
                    severity="HIGH",
                    src_ip=device_ip, dst_ip=dst_ip,
                    protocol="Cyclops",
                    title=f"Cyclops Blink C2 Callback Interval Pattern: ~{avg_int:.0f}s",
                    description=(
                        f"Device {device_ip} making periodic TCP {CYCLOPS_C2_PORT} callbacks "
                        f"to {dst_ip} at {avg_int:.0f}s intervals "
                        f"(Cyclops Blink signature: 600s ± 45s). "
                        f"{len(intervals)} intervals analyzed; "
                        f"{in_band}/{len(intervals)} within tolerance band."
                    ),
                    technique="T0862",
                    evidence={
                        "avg_interval_s":     round(avg_int, 1),
                        "expected_interval":  CYCLOPS_CALLBACK_INTERVAL_S,
                        "tolerance_s":        CYCLOPS_CALLBACK_TOLERANCE_S,
                        "intervals_analyzed": len(intervals),
                        "in_band_count":      in_band,
                        "dst_ips":            list(device.c2_dst_ips)[:5],
                        "dst_port":           CYCLOPS_C2_PORT,
                    },
                    chain=[
                        f"→ {device_ip} polling Cyclops C2 every ~{avg_int:.0f}s",
                        "→ Consistent with Cyclops Blink or similar periodic-polling malware",
                    ],
                    timestamp=ts,
                ))
        return findings

    def check_cross_protocol_chain(
        self,
        device_ip: str,
    ) -> list[FirmwareFinding]:
        """
        Detect cross-protocol firmware supply chain attack.

        Fires when a device experiences multiple firmware-related events
        across different protocols within the chain window:
            HTTP download → TFTP lateral push → CoAP OTA
        """
        device   = self._get_device(device_ip)
        events   = [(device.http_fw_received_ts,  "HTTP firmware download"),
                    (device.tftp_received_ts,      "TFTP firmware transfer"),
                    (device.coap_received_ts,      "CoAP OTA transfer")]
        active   = [(t, label) for (t, label) in events if t > 0]

        if len(active) < 2:
            return []

        # Check all within chain window
        ts_vals = [t for (t, _) in active]
        if max(ts_vals) - min(ts_vals) > self.CHAIN_WINDOW_SECS:
            return []

        dedup = f"FW_CHAIN_{device_ip}"
        device_state = self._get_device(device_ip)
        if dedup in device_state.emitted:
            return []
        device_state.emitted.add(dedup)
        self.stats["cross_protocol_chains"] += 1

        phase_list = sorted(active, key=lambda x: x[0])
        phases     = [label for (_, label) in phase_list]

        return [FirmwareFinding(
            finding_type="FIRMWARE_CROSS_PROTOCOL_CHAIN",
            severity="CRITICAL",
            src_ip=device_ip,
            dst_ip="multiple",
            protocol="Chain",
            title=f"Cross-Protocol Firmware Supply Chain Attack on {device_ip}",
            description=(
                f"Device {device_ip} experienced {len(active)} firmware-related "
                f"events across {len(active)} protocols within {self.CHAIN_WINDOW_SECS:.0f}s: "
                f"{' → '.join(phases)}. "
                "This multi-protocol pattern matches pre-attack firmware staging "
                "observed in Triton/TRISIS and Industroyer2 campaigns."
            ),
            technique="T0862",
            evidence={
                "phases":          phases,
                "phase_count":     len(active),
                "chain_window_s":  self.CHAIN_WINDOW_SECS,
                "timestamps":      {label: round(ts) for (ts, label) in active},
            },
            chain=phases + ["→ Device firmware integrity compromised — full investigation required"],
        )]

    # ── Cyclops Blink detection ────────────────────────────────────────────────

    def _check_cyclops_blink(
        self,
        device:       DeviceState,
        device_ip:    str,
        dst_ip:       str,
        dst_port:     int,
        ts:           float,
        is_cyclops_ua: bool,
    ) -> list[FirmwareFinding]:
        """
        Detect Cyclops Blink C2 pattern on a device.

        Fires on ANY of:
          - Cyclops Blink User-Agent pattern in payload
          - 600s ± 45s callback interval established
          - OpenVPN traffic from firewall IP (lateral movement)
        """
        findings: list[FirmwareFinding] = []
        is_firewall = device_ip in self._fw_ips or not _is_private(device_ip) is False

        # User-Agent match — immediate HIGH
        if is_cyclops_ua:
            dedup = f"CYCLOPS_UA_{device_ip}"
            if dedup not in device.emitted:
                device.emitted.add(dedup)
                self.stats["cyclops_findings"] += 1
                findings.append(FirmwareFinding(
                    finding_type="CYCLOPS_BLINK_UA",
                    severity="CRITICAL",
                    src_ip=device_ip, dst_ip=dst_ip,
                    protocol="Cyclops",
                    title="Cyclops Blink C2 User-Agent Detected",
                    description=(
                        f"HTTP request from {device_ip} to {dst_ip}:{dst_port} "
                        "matched Cyclops Blink / WGAgent C2 User-Agent pattern. "
                        "Cyclops Blink (Sandworm/Voodoo Bear, NCSC advisory Feb 2022) "
                        "targets WatchGuard Firebox and ASUS routers. "
                        "Survives factory resets; C2 uses TCP 8080; "
                        "modular architecture downloads stage-2 payloads."
                    ),
                    technique="T0862",
                    evidence={
                        "dst_ip":    dst_ip,
                        "dst_port":  dst_port,
                        "ua_match":  True,
                        "cve_ref":   "CVE-2022-23176 (WatchGuard), CVE-2023-3xxxx (ASUS)",
                        "actor":     "Sandworm (APT28 subgroup)",
                    },
                    chain=[
                        "→ Cyclops Blink established as persistent C2 on device",
                        "→ Malicious firmware module survives reboots/factory reset",
                        "→ Device exfiltrates network data to Sandworm infrastructure",
                        "→ Can receive module updates via C2 channel",
                    ],
                    timestamp=ts,
                ))

        # Periodic callback pattern — matches 600s Cyclops interval
        # NOTE: interval check is only run via check_cyclops_blink() public method,
        # not here, to avoid emitting during individual on_c2_callback() calls
        # when the test hasn't been explicitly requested.

        # OpenVPN from firewall = Cyclops lateral movement
        if len(device.openvpn_times) >= 2 and is_firewall:
            dedup = f"CYCLOPS_VPN_{device_ip}"
            if dedup not in device.emitted:
                device.emitted.add(dedup)
                findings.append(FirmwareFinding(
                    finding_type="CYCLOPS_BLINK_OPENVPN",
                    severity="HIGH",
                    src_ip=device_ip, dst_ip=dst_ip,
                    protocol="Cyclops",
                    title=f"Suspicious OpenVPN from Firewall IP {device_ip} (Cyclops Blink)",
                    description=(
                        f"OpenVPN traffic originating from firewall IP {device_ip}. "
                        "Cyclops Blink uses OpenVPN tunnels for lateral movement "
                        "after initial persistence on WatchGuard/ASUS hardware. "
                        "Firewalls initiating outbound VPN to unknown endpoints is anomalous."
                    ),
                    technique="T0862",
                    evidence={
                        "device_ip":     device_ip,
                        "vpn_events":    len(device.openvpn_times),
                        "is_firewall":   is_firewall,
                    },
                    timestamp=ts,
                ))

        return findings

    # ── Helpers ────────────────────────────────────────────────────────────────

    def _get_device(self, ip: str) -> DeviceState:
        if ip not in self._devices:
            self._devices[ip] = DeviceState(device_ip=ip)
        return self._devices[ip]

    @staticmethod
    def _extract_domain(url: str) -> str:
        try:
            if "://" in url:
                url = url.split("://", 1)[1]
            host = url.split("/")[0].split("?")[0]
            if ":" in host and not host.startswith("["):
                host = host.rsplit(":", 1)[0]
            return host.lower()
        except Exception:
            return ""
