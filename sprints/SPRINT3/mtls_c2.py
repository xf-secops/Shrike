"""
netwatch/detection/mtls_c2.py
─────────────────────────────────────────────────────────────
Mutual TLS (mTLS) C2 detection — Sliver and custom implant fingerprinting.

Background:
  Sliver is the #1 open-source C2 framework in active red team and threat
  actor use as of 2025–2026. Its PRIMARY transport is mutual TLS on port 443.

  mTLS means both the server (C2) AND the client (implant) present X.509
  certificates during the TLS handshake. This is the authentication mechanism
  — the implant's certificate proves its identity to the C2 server.

  In normal enterprise HTTPS:
    - Servers present certificates (always)
    - Clients NEVER present certificates (browser HTTPS = server-auth only)

  In Sliver mTLS:
    - Server sends CertificateRequest message (TLS type 13)
    - Client (implant) responds with its embedded certificate
    - Certificate is generated per-implant by Sliver's CA
    - CA is generated once when Sliver server is first started

Sliver certificate fingerprints (from source analysis + captures):
  - CN: random hex string (e.g. "a3f9c2d1e8b47612") — NOT a hostname
  - Issuer: Sliver-generated CA (never submitted to CT logs)
  - No Subject Alternative Names (enterprise certs always have SANs)
  - Validity: typically 1 year from generation
  - Key: RSA 2048 or ECDSA P-256

Detection signals (requires parsed TLS handshake from PCAP):
  1. Server sent CertificateRequest (type 13) — rare outside enterprise mTLS
  2. Client responded with Certificate (type 11) — not a browser
  3. Client cert is self-signed OR CA is unknown
  4. CN matches hex/UUID pattern (Sliver implant generator)
  5. No Subject Alternative Names
  6. CA fingerprint absent from Certificate Transparency logs

TLS handshake parsing:
  We parse the raw TLS record layer from PCAP without decryption.
  The Certificate message (type 11) and CertificateRequest (type 13)
  are visible in plaintext during the TLS 1.2 handshake.
  TLS 1.3 encrypts Certificate messages — but the ClientHello still
  reveals mTLS intent via the post_handshake_auth extension (0x0031).

Usage:
    analyzer = MTLSAnalyzer()
    findings = analyzer.on_tls_data(raw_bytes, src_ip, dst_ip, dst_port, ts)
    for f in findings:
        print(f)
"""

from __future__ import annotations

import datetime
import ipaddress
import logging
import re
import struct
import time
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("netwatch.detection.mtls_c2")

# ─── TLS constants ────────────────────────────────────────────────────────────

# TLS record types
TLS_CHANGE_CIPHER = 20
TLS_ALERT         = 21
TLS_HANDSHAKE     = 22
TLS_APPLICATION   = 23

# TLS handshake message types
HS_HELLO_REQUEST       = 0
HS_CLIENT_HELLO        = 1
HS_SERVER_HELLO        = 2
HS_CERTIFICATE         = 11
HS_CERT_REQUEST        = 13
HS_SERVER_HELLO_DONE   = 14
HS_CERT_VERIFY         = 15
HS_CLIENT_KEY_EXCHANGE = 16
HS_FINISHED            = 20

# TLS versions
TLS_10 = 0x0301
TLS_11 = 0x0302
TLS_12 = 0x0303
TLS_13 = 0x0304

# TLS 1.3 extension: post_handshake_auth (indicates client will send cert)
EXT_POST_HANDSHAKE_AUTH = 0x0031
EXT_SUPPORTED_VERSIONS  = 0x002B

# Sigma rule
SIGMA_MTLS_C2 = """title: mTLS C2 Implant — Client Certificate Fingerprinting
id: netwatch-T1573.002-mtls-c2-sliver
status: experimental
description: >
  Detects Sliver C2 and custom implants using mutual TLS.
  Client certificate with hex/UUID Common Name and no Subject Alternative Names
  indicates a machine-generated implant certificate rather than a human user cert.
  Cross-reference: Sliver CA certificates are never submitted to CT logs.
author: Netwatch / fevra.dev
date: 2026/03/29
logsource:
  category: network
  product: zeek
detection:
  mtls_session:
    ssl.established: true
    ssl.cert_subject|re: 'CN=[0-9a-f]{8,}'
  no_sans:
    ssl.cert_subject|not|contains: DNS:
  condition: mtls_session and no_sans
falsepositives:
  - Legitimate enterprise mTLS with machine certificates
  - IoT device mutual authentication
level: high
tags:
  - attack.command_and_control
  - attack.t1573.002
"""

# Well-known enterprise CA fingerprints (SHA-256 of SubjectPublicKeyInfo)
# These would be populated from the environment's CA infrastructure
KNOWN_ENTERPRISE_CA_PATTERNS = [
    # Common enterprise CA CN patterns
    re.compile(r'DigiCert', re.I),
    re.compile(r'Entrust', re.I),
    re.compile(r'GlobalSign', re.I),
    re.compile(r'Comodo|Sectigo', re.I),
    re.compile(r'Let.s Encrypt', re.I),
    re.compile(r'Intermediate CA', re.I),
    re.compile(r'Enterprise.*CA|CA.*Enterprise', re.I),
    re.compile(r'Internal.*CA|CA.*Internal', re.I),
]

# Sliver hex CN pattern (implant generator output)
RE_HEX_CN    = re.compile(r'^[0-9a-f]{8,32}$', re.I)
RE_UUID_CN   = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.I)
# Legitimate CN patterns (hostnames, email, names)
RE_HOSTNAME  = re.compile(r'^[a-z0-9][a-z0-9\-\.]+\.[a-z]{2,}$', re.I)
RE_EMAIL     = re.compile(r'^[^@]+@[^@]+\.[^@]+$')


# ─── Data structures ──────────────────────────────────────────────────────────

@dataclass
class ParsedCert:
    """Parsed fields from a DER-encoded X.509 certificate."""
    subject_cn:   str = ""
    issuer_cn:    str = ""
    not_before:   Optional[datetime.datetime] = None
    not_after:    Optional[datetime.datetime] = None
    sans:         list[str] = field(default_factory=list)
    key_type:     str = ""    # RSA/ECDSA
    key_bits:     int = 0
    serial:       str = ""
    sha256:       str = ""    # cert fingerprint
    raw_der:      bytes = b""

    @property
    def is_self_signed(self) -> bool:
        return bool(self.subject_cn and self.subject_cn == self.issuer_cn)

    @property
    def age_days(self) -> int:
        if self.not_before is None:
            return -1
        now = datetime.datetime.now(datetime.timezone.utc)
        nb  = self.not_before
        if nb.tzinfo is None:
            nb = nb.replace(tzinfo=datetime.timezone.utc)
        return (now - nb).days

    @property
    def validity_days(self) -> int:
        if self.not_before is None or self.not_after is None:
            return -1
        na, nb = self.not_after, self.not_before
        if na.tzinfo is None: na = na.replace(tzinfo=datetime.timezone.utc)
        if nb.tzinfo is None: nb = nb.replace(tzinfo=datetime.timezone.utc)
        return (na - nb).days

    @property
    def has_sans(self) -> bool:
        return bool(self.sans)


@dataclass
class MTLSSession:
    """State for one tracked TLS connection."""
    src_ip:            str
    dst_ip:            str
    dst_port:          int
    timestamp:         float
    tls_version:       int = 0
    cert_requested:    bool = False     # server sent CertificateRequest
    client_cert:       Optional[ParsedCert] = None
    post_handshake_auth: bool = False   # TLS 1.3 extension
    findings_emitted:  set = field(default_factory=set)


@dataclass
class MTLSFinding:
    """Detection result for mTLS C2."""
    finding_type: str
    severity:     str
    src_ip:       str
    dst_ip:       str
    dst_port:     int
    title:        str
    description:  str
    evidence:     dict
    indicators:   list[str]
    sigma_rule:   str = ""
    technique:    str = "T1573.002"
    timestamp:    float = field(default_factory=time.time)

    def __str__(self) -> str:
        return (f"[{self.severity}] {self.finding_type} | "
                f"{self.src_ip}→{self.dst_ip}:{self.dst_port} | "
                f"{'; '.join(self.indicators[:2])}")

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


# ─── X.509 parser ─────────────────────────────────────────────────────────────

def parse_x509_der(der: bytes) -> Optional[ParsedCert]:
    """
    Parse an X.509 DER certificate using the cryptography library.
    Falls back to a minimal struct-based parser if unavailable.
    """
    try:
        return _parse_with_cryptography(der)
    except ImportError:
        return _parse_minimal(der)
    except Exception as e:
        log.debug("cert parse error: %s", e)
        return None


def _parse_with_cryptography(der: bytes) -> ParsedCert:
    """Full X.509 parsing using the cryptography library."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, ec
    from cryptography.x509.oid import NameOID, ExtensionOID
    import hashlib

    cert = x509.load_der_x509_certificate(der)

    # Subject CN
    try:
        subject_cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    except (IndexError, Exception):
        subject_cn = ""

    # Issuer CN
    try:
        issuer_cn = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    except (IndexError, Exception):
        issuer_cn = ""

    # SANs
    sans = []
    try:
        san_ext = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        )
        for name in san_ext.value:
            if hasattr(name, 'value'):
                sans.append(str(name.value))
    except x509.ExtensionNotFound:
        pass

    # Key type and size
    pub_key = cert.public_key()
    key_type = type(pub_key).__name__
    key_bits = 0
    if isinstance(pub_key, rsa.RSAPublicKey):
        key_type = "RSA"
        key_bits = pub_key.key_size
    elif isinstance(pub_key, ec.EllipticCurvePublicKey):
        key_type = f"ECDSA-{pub_key.curve.name}"
        key_bits = pub_key.key_size

    # Cert fingerprint
    sha256 = hashlib.sha256(der).hexdigest()

    return ParsedCert(
        subject_cn=str(subject_cn),
        issuer_cn=str(issuer_cn),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        sans=sans,
        key_type=key_type,
        key_bits=key_bits,
        serial=str(cert.serial_number),
        sha256=sha256,
        raw_der=der,
    )


def _parse_minimal(der: bytes) -> Optional[ParsedCert]:
    """
    Minimal X.509 parser using struct/BER when cryptography is unavailable.
    Extracts Subject CN, Issuer CN, and basic validity info.
    """
    if not der or der[0] != 0x30:
        return None

    cert = ParsedCert(raw_der=der)

    # Search for Common Name OID: 55 04 03
    CN_OID = b'\x55\x04\x03'
    idx = 0
    cn_values = []

    while idx < len(der) - 10:
        pos = der.find(CN_OID, idx)
        if pos == -1:
            break
        # After OID: should be value (UTF8String 0x0C or PrintableString 0x13)
        vpos = pos + 3
        if vpos + 2 < len(der):
            vtag = der[vpos]
            vlen = der[vpos + 1]
            if vtag in (0x0C, 0x13, 0x1A, 0x1E) and vpos + 2 + vlen <= len(der):
                try:
                    cn_values.append(der[vpos + 2: vpos + 2 + vlen].decode('utf-8', 'replace'))
                except Exception:
                    pass
        idx = pos + 3

    if len(cn_values) >= 2:
        cert.subject_cn = cn_values[-1]  # Last CN = subject
        cert.issuer_cn  = cn_values[0]   # First CN = issuer
    elif cn_values:
        cert.subject_cn = cn_values[0]

    import hashlib
    cert.sha256 = hashlib.sha256(der).hexdigest()
    return cert


# ─── TLS handshake parser ─────────────────────────────────────────────────────

def parse_tls_records(data: bytes) -> list[tuple[int, int, bytes]]:
    """
    Parse TLS record layer from raw TCP payload.
    Returns list of (record_type, version, payload) tuples.
    """
    records = []
    offset = 0
    while offset + 5 <= len(data):
        rec_type = data[offset]
        version  = struct.unpack_from('!H', data, offset + 1)[0]
        length   = struct.unpack_from('!H', data, offset + 3)[0]

        if rec_type not in (TLS_CHANGE_CIPHER, TLS_ALERT,
                             TLS_HANDSHAKE, TLS_APPLICATION):
            break  # Not TLS
        if version not in (TLS_10, TLS_11, TLS_12, TLS_13):
            break  # Unknown version

        end = offset + 5 + length
        if end > len(data):
            break  # Truncated

        records.append((rec_type, version, data[offset + 5: end]))
        offset = end
    return records


def parse_tls_handshake_messages(record_payload: bytes) -> list[tuple[int, bytes]]:
    """
    Parse handshake messages from a TLS Handshake record payload.
    Returns list of (msg_type, msg_body) tuples.
    """
    messages = []
    offset = 0
    while offset + 4 <= len(record_payload):
        msg_type = record_payload[offset]
        length   = int.from_bytes(record_payload[offset+1:offset+4], 'big')
        end      = offset + 4 + length
        if end > len(record_payload):
            break
        messages.append((msg_type, record_payload[offset+4:end]))
        offset = end
    return messages


def extract_client_certs_from_tls(data: bytes) -> list[bytes]:
    """
    Extract DER-encoded certificates from a TLS Certificate message payload.

    Certificate message body (TLS 1.2):
        CertificateList length (3 bytes)
        For each cert:
            cert_data length (3 bytes)
            cert_data (DER)
    """
    certs = []
    if len(data) < 3:
        return certs

    list_len = int.from_bytes(data[:3], 'big')
    offset = 3
    end = min(3 + list_len, len(data))

    while offset + 3 <= end:
        cert_len = int.from_bytes(data[offset:offset+3], 'big')
        offset += 3
        if offset + cert_len > len(data):
            break
        cert_der = data[offset:offset + cert_len]
        if cert_der and cert_der[0] == 0x30:   # DER SEQUENCE
            certs.append(cert_der)
        offset += cert_len

    return certs


def check_post_handshake_auth(client_hello_body: bytes) -> bool:
    """
    Check if TLS 1.3 ClientHello contains post_handshake_auth extension (0x0031).
    This extension signals the client is willing to present a certificate.
    """
    if len(client_hello_body) < 35:
        return False
    # Skip: legacy_version(2) + random(32) + session_id_len(1) + session_id(N)
    offset = 34
    if offset >= len(client_hello_body):
        return False
    sid_len = client_hello_body[offset]
    offset += 1 + sid_len
    if offset + 2 > len(client_hello_body):
        return False
    # Skip cipher suites
    cs_len = struct.unpack_from('!H', client_hello_body, offset)[0]
    offset += 2 + cs_len
    if offset + 1 > len(client_hello_body):
        return False
    # Skip compression
    comp_len = client_hello_body[offset]
    offset += 1 + comp_len
    if offset + 2 > len(client_hello_body):
        return False
    # Extensions
    ext_total = struct.unpack_from('!H', client_hello_body, offset)[0]
    offset += 2
    ext_end = offset + ext_total
    while offset + 4 <= ext_end:
        ext_type = struct.unpack_from('!H', client_hello_body, offset)[0]
        ext_len  = struct.unpack_from('!H', client_hello_body, offset+2)[0]
        if ext_type == EXT_POST_HANDSHAKE_AUTH:
            return True
        offset += 4 + ext_len
    return False


# ─── mTLS analyzer ────────────────────────────────────────────────────────────

class MTLSAnalyzer:
    """
    Detects mTLS-based C2 implants (primarily Sliver) from PCAP.

    Process each TCP payload containing TLS records. The analyzer maintains
    per-connection state tracking CertificateRequest and Certificate messages.

    Sliver detection is based on four certificate signals:
      1. Hex/UUID Common Name (implant generator output)
      2. Self-signed or unknown CA
      3. No Subject Alternative Names
      4. CA absent from Certificate Transparency logs (checked via ct_logs module)

    Usage:
        analyzer = MTLSAnalyzer()
        for pkt in pcap:
            findings = analyzer.on_tls_data(
                raw=bytes(pkt[TCP].payload),
                src_ip=pkt[IP].src, dst_ip=pkt[IP].dst,
                dst_port=pkt[TCP].dport, timestamp=float(pkt.time)
            )
    """

    def __init__(
        self,
        known_ca_patterns: Optional[list] = None,
        ct_check_enabled:  bool = False,
    ) -> None:
        self.known_ca_patterns = known_ca_patterns or KNOWN_ENTERPRISE_CA_PATTERNS
        self.ct_check_enabled  = ct_check_enabled
        self._sessions:  dict[tuple, MTLSSession] = {}
        self.stats: dict[str, int] = {}

    # ── Public API ─────────────────────────────────────────────────────────────

    def on_tls_data(
        self,
        raw:      bytes,
        src_ip:   str,
        dst_ip:   str,
        dst_port: int,
        timestamp: float = 0.0,
    ) -> list[MTLSFinding]:
        """
        Process a raw TCP payload for TLS handshake messages.
        Returns any mTLS C2 findings triggered.
        """
        if not raw or len(raw) < 5:
            return []

        ts      = timestamp or time.time()
        key     = (src_ip, dst_ip, dst_port)
        session = self._sessions.get(key)
        if session is None:
            session = MTLSSession(
                src_ip=src_ip, dst_ip=dst_ip,
                dst_port=dst_port, timestamp=ts
            )
            self._sessions[key] = session

        findings: list[MTLSFinding] = []

        for rec_type, version, payload in parse_tls_records(raw):
            if rec_type != TLS_HANDSHAKE:
                continue

            if session.tls_version == 0:
                session.tls_version = version

            for msg_type, msg_body in parse_tls_handshake_messages(payload):
                new = self._process_hs_message(session, msg_type, msg_body)
                findings.extend(new)

        return findings

    def active_sessions(self) -> int:
        return len(self._sessions)

    # ── Handshake message dispatch ─────────────────────────────────────────────

    def _process_hs_message(
        self, session: MTLSSession, msg_type: int, body: bytes
    ) -> list[MTLSFinding]:

        if msg_type == HS_CLIENT_HELLO:
            # TLS 1.3: check for post_handshake_auth extension
            if check_post_handshake_auth(body):
                session.post_handshake_auth = True

        elif msg_type == HS_CERT_REQUEST:
            # Server is requesting a client certificate — this is mTLS
            session.cert_requested = True
            log.debug("CertificateRequest from server: %s→%s",
                      session.src_ip, session.dst_ip)

        elif msg_type == HS_CERTIFICATE and session.cert_requested:
            # Client is presenting a certificate in response to server request
            certs = extract_client_certs_from_tls(body)
            if certs:
                parsed = parse_x509_der(certs[0])
                if parsed:
                    session.client_cert = parsed
                    return self._analyze_client_cert(session, parsed)

        return []

    # ── Certificate analysis ───────────────────────────────────────────────────

    def _analyze_client_cert(
        self, session: MTLSSession, cert: ParsedCert
    ) -> list[MTLSFinding]:
        """
        Score the client certificate against Sliver/implant patterns.
        Returns finding if score ≥ 2 indicators.
        """
        if 'MTLS_ANALYZED' in session.findings_emitted:
            return []
        session.findings_emitted.add('MTLS_ANALYZED')

        indicators: list[str] = []
        score = 0

        # ── Signal 1: CN is random hex or UUID (Sliver implant generator) ─────
        cn = cert.subject_cn
        if RE_HEX_CN.match(cn) or RE_UUID_CN.match(cn):
            score += 3
            indicators.append(
                f"Random hex/UUID Common Name: '{cn}' — "
                "Sliver implant generator produces random hex CNs. "
                "Legitimate certs use hostnames, email, or human names."
            )
        elif not RE_HOSTNAME.match(cn) and not RE_EMAIL.match(cn) and len(cn) > 0:
            # CN doesn't look like a hostname or email — suspicious
            score += 1
            indicators.append(f"Non-standard CN format: '{cn}'")

        # ── Signal 2: Self-signed (issuer == subject) ─────────────────────────
        if cert.is_self_signed:
            score += 2
            indicators.append(
                f"Self-signed client certificate (CN='{cn}'). "
                "Enterprise mTLS uses a proper CA hierarchy. "
                "Sliver generates per-implant self-signed certs."
            )

        # ── Signal 3: Unknown CA ───────────────────────────────────────────────
        elif cert.issuer_cn:
            is_known_ca = any(
                pat.search(cert.issuer_cn)
                for pat in self.known_ca_patterns
            )
            if not is_known_ca:
                score += 2
                indicators.append(
                    f"Unknown CA: '{cert.issuer_cn}' — "
                    "not a recognized enterprise or public CA"
                )

        # ── Signal 4: No Subject Alternative Names ─────────────────────────────
        if not cert.has_sans:
            score += 2
            indicators.append(
                "No Subject Alternative Names — "
                "enterprise and legitimate service certs always have SANs. "
                "Machine-generated implant certs often omit them."
            )

        # ── Signal 5: Very fresh cert (new implant deployment) ─────────────────
        age = cert.age_days
        if 0 <= age <= 3:
            score += 2
            indicators.append(
                f"Client cert {age}d old — freshly generated implant certificate"
            )
        elif 4 <= age <= 14:
            score += 1
            indicators.append(f"Client cert {age}d old (recently deployed)")

        # ── Signal 6: Short validity period (Sliver default: 365d) ────────────
        vd = cert.validity_days
        if 360 <= vd <= 370:
            score += 1
            indicators.append(
                f"Certificate validity {vd} days — "
                "Sliver default is exactly 365 days"
            )

        # ── Signal 7: CT log check (optional, requires enrichment) ────────────
        if self.ct_check_enabled and cert.sha256:
            score += self._check_ct_logs(cert, indicators)

        if score < 3:
            return []  # Not enough signals

        # ── Determine severity ─────────────────────────────────────────────────
        # Hex CN alone = HIGH (very distinctive)
        # Hex CN + self-signed + no SANs = CRITICAL (Sliver signature)
        if score >= 7:
            severity   = "CRITICAL"
            ftype      = "MTLS_SLIVER_IMPLANT"
            title_tag  = "Sliver C2 Implant Signature"
        elif score >= 4:
            severity   = "HIGH"
            ftype      = "MTLS_C2_IMPLANT"
            title_tag  = "mTLS C2 Implant Probable"
        else:
            severity   = "MEDIUM"
            ftype      = "MTLS_SUSPICIOUS"
            title_tag  = "Suspicious mTLS Client Certificate"

        description = (
            f"Client certificate presented during mTLS handshake with {score} "
            f"implant indicators. "
            f"CN='{cert.subject_cn}', Issuer='{cert.issuer_cn}', "
            f"age={age}d, self_signed={cert.is_self_signed}, SANs={cert.has_sans}. "
            "Sliver (top C2 framework 2025–2026) uses mTLS on port 443 with "
            "per-implant certificates generated by an operator-controlled CA."
        )

        log.info("mTLS C2 finding: %s→%s score=%d severity=%s CN=%s",
                 session.src_ip, session.dst_ip, score, severity, cn)

        return [MTLSFinding(
            finding_type=ftype,
            severity=severity,
            src_ip=session.src_ip,
            dst_ip=session.dst_ip,
            dst_port=session.dst_port,
            title=f"mTLS {title_tag} — {severity} ({score} indicators)",
            description=description,
            evidence={
                "score":          score,
                "subject_cn":     cert.subject_cn,
                "issuer_cn":      cert.issuer_cn,
                "is_self_signed": cert.is_self_signed,
                "has_sans":       cert.has_sans,
                "cert_age_days":  age,
                "validity_days":  vd,
                "key_type":       cert.key_type,
                "key_bits":       cert.key_bits,
                "sha256":         cert.sha256[:16] + "…",
                "tls_version":    f"0x{session.tls_version:04x}",
                "post_hs_auth":   session.post_handshake_auth,
            },
            indicators=indicators,
            sigma_rule=SIGMA_MTLS_C2,
            technique="T1573.002",
            timestamp=session.timestamp,
        )]

    def _check_ct_logs(self, cert: ParsedCert, indicators: list[str]) -> int:
        """
        Check if the certificate appears in CT logs.
        Returns additional score contribution.
        """
        try:
            from netwatch.enrichment.ct_logs import check_cert_sha256
            result = check_cert_sha256(cert.sha256)
            if not result.found:
                indicators.append(
                    "Certificate SHA-256 not found in Certificate Transparency logs — "
                    "Sliver operator CAs are never submitted to CT logs"
                )
                return 2
        except Exception:
            pass
        return 0


def scan_pcap_for_mtls(
    pcap_path: str,
    analyzer:  Optional[MTLSAnalyzer] = None,
) -> list[MTLSFinding]:
    """
    Scan a PCAP file for mTLS C2 patterns.
    Requires Scapy.
    """
    try:
        from scapy.all import rdpcap, TCP, IP  # type: ignore
    except ImportError:
        log.error("Scapy required: pip install scapy")
        return []

    if analyzer is None:
        analyzer = MTLSAnalyzer()

    TLS_PORTS = {443, 4443, 8443, 9443, 8080, 9090}
    all_findings: list[MTLSFinding] = []

    pkts = rdpcap(pcap_path)
    log.info("mTLS scan: %d packets in %s", len(pkts), pcap_path)

    for pkt in pkts:
        if not (pkt.haslayer(TCP) and pkt.haslayer(IP)):
            continue
        tcp  = pkt[TCP]
        ip   = pkt[IP]
        data = bytes(tcp.payload)
        if not data:
            continue
        if tcp.dport not in TLS_PORTS and tcp.sport not in TLS_PORTS:
            continue

        findings = analyzer.on_tls_data(
            raw=data,
            src_ip=ip.src, dst_ip=ip.dst,
            dst_port=tcp.dport, timestamp=float(pkt.time)
        )
        all_findings.extend(findings)

    log.info("mTLS scan complete: %d findings", len(all_findings))
    return all_findings
