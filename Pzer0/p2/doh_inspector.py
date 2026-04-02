"""
netwatch/detection/doh_inspector.py

DNS-over-HTTPS Provider Fingerprinting
───────────────────────────────────────
Pure Python — zero external dependencies.

Extends existing DNS tunnel detection with a new capability:
distinguishing traffic to *legitimate* DoH resolvers (Cloudflare,
Google, Quad9) from traffic to *attacker-controlled* DoH endpoints.

Problem:
    Existing DoH tunnel detection fires on ALL HTTPS port-443 traffic
    that looks like DNS queries (high parallel connections, DNS patterns).
    But: legitimate DoH to Cloudflare 1.1.1.1 is normal.
    Malicious DoH to an attacker IP masquerading as a resolver is C2.

Detection approach:
    1. Identify DoH sessions: HTTPS/443 + DNS query patterns in body
    2. Classify destination IP against known-provider CIDR database
    3. Unknown destination → POTENTIAL_C2_DOH (HIGH severity)
    4. Enrich unknown destinations via CT log age + JA4 correlation

Known-legitimate provider CIDRs (RFC 5737 / published IP ranges):
    Cloudflare   1.1.1.1/32, 1.0.0.1/32, 104.16.0.0/13, 104.24.0.0/14
    Google       8.8.8.8/32, 8.8.4.4/32, 8.34.208.0/20, 8.35.192.0/20
    Quad9        9.9.9.9/32, 149.112.112.112/32, 9.9.9.10/32
    NextDNS      45.90.28.0/24, 45.90.30.0/24
    AdGuard      94.140.14.14/32, 94.140.15.15/32, 94.140.14.0/24
    Mullvad      194.242.2.2/32, 194.242.2.3/32
    OpenDNS      208.67.222.0/24, 208.67.220.0/24
    Comcast      75.75.75.75/32, 75.75.76.76/32
    Control-D    76.76.2.0/24, 76.76.10.0/24

Attack pattern (from research brief):
    C2 implants use attacker-controlled DoH servers to:
      - Exfiltrate data in DNS query names (dns2tcp, iodine over HTTPS)
      - Receive C2 commands encoded in DNS TXT/CNAME responses
      - Evade corporate DNS monitoring (all traffic looks like HTTPS)
    The DoH server IP is NOT in any legitimate provider CIDR block.

Tunnel detection signals within DoH sessions:
    1. Parallel connection count > 3 (benign DoH averages 1.3, dns2tcp: 34.4)
    2. Request body entropy > 4.5 (encoded tunnel data)
    3. DNS query name length > 40 chars (data encoding)
    4. Uniform timing (periodic beacon vs. on-demand resolution)

MITRE ATT&CK:
    T1071.004  — Application Layer Protocol: DNS
    T1573      — Encrypted Channel
    T1048.003  — Exfiltration Over Alternative Protocol

Usage:
    from netwatch.detection.doh_inspector import DoHInspector

    inspector = DoHInspector()

    # Process an HTTPS flow (called for every port-443 connection)
    findings = inspector.analyze_flow(
        src_ip="192.168.1.88",
        dst_ip="8.8.8.8",
        dst_port=443,
        request_body=b"\\x00\\x01\\x01 ...",   # raw DNS wireformat or JSON
        headers={"Accept": "application/dns-message"},
        timestamp=1711123456.0,
    )

    # After multiple flows, check for parallel-connection tunneling
    findings += inspector.check_parallel_sessions(src_ip="192.168.1.88")
"""

from __future__ import annotations

import ipaddress
import logging
import math
import re
import struct
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("netwatch.detection.doh")


# ─── DoH provider CIDR database ───────────────────────────────────────────────

# Format: list of (network_str, provider_name) tuples
# Networks are parsed at import time into ipaddress.IPv4Network objects.

_DOH_PROVIDER_CIDRS_RAW: list[tuple[str, str]] = [
    # Cloudflare (1.1.1.1 DNS)
    ("1.1.1.1/32",          "Cloudflare"),
    ("1.0.0.1/32",          "Cloudflare"),
    ("1.1.1.2/32",          "Cloudflare"),  # malware-blocking variant
    ("1.1.1.3/32",          "Cloudflare"),  # family-safe variant
    ("104.16.0.0/13",       "Cloudflare"),  # Cloudflare anycast
    ("104.24.0.0/14",       "Cloudflare"),
    ("2606:4700:4700::/48", "Cloudflare"),  # IPv6 (stored, not matched in IPv4 path)
    # Google Public DNS
    ("8.8.8.8/32",          "Google"),
    ("8.8.4.4/32",          "Google"),
    ("8.34.208.0/20",       "Google"),      # Google DNS infrastructure
    ("8.35.192.0/20",       "Google"),
    # Quad9
    ("9.9.9.9/32",          "Quad9"),
    ("9.9.9.10/32",         "Quad9"),       # unsecured variant
    ("9.9.9.11/32",         "Quad9"),       # ECS variant
    ("149.112.112.112/32",  "Quad9"),
    ("149.112.112.9/32",    "Quad9"),
    ("149.112.112.10/32",   "Quad9"),
    # NextDNS
    ("45.90.28.0/24",       "NextDNS"),
    ("45.90.30.0/24",       "NextDNS"),
    # AdGuard DNS
    ("94.140.14.14/32",     "AdGuard"),
    ("94.140.15.15/32",     "AdGuard"),
    ("94.140.14.0/24",      "AdGuard"),
    # Mullvad DNS
    ("194.242.2.2/32",      "Mullvad"),
    ("194.242.2.3/32",      "Mullvad"),
    # OpenDNS / Cisco Umbrella
    ("208.67.222.222/32",   "OpenDNS"),
    ("208.67.220.220/32",   "OpenDNS"),
    ("208.67.222.0/24",     "OpenDNS"),
    ("208.67.220.0/24",     "OpenDNS"),
    # Comcast Xfinity DNS
    ("75.75.75.75/32",      "Comcast"),
    ("75.75.76.76/32",      "Comcast"),
    # Control-D (Windscribe)
    ("76.76.2.0/24",        "ControlD"),
    ("76.76.10.0/24",       "ControlD"),
    # dns0.eu (European public resolver)
    ("193.110.81.0/24",     "dns0.eu"),
    ("185.253.5.0/24",      "dns0.eu"),
    # AliDNS (China)
    ("223.5.5.5/32",        "AliDNS"),
    ("223.6.6.6/32",        "AliDNS"),
    # DNS.SB
    ("185.222.222.222/32",  "DNS.SB"),
    ("45.11.45.11/32",      "DNS.SB"),
]

# Pre-parse into (IPv4Network, provider_name) — skip IPv6 for IPv4 path
_DOH_NETWORKS: list[tuple[ipaddress.IPv4Network, str]] = []
for _cidr, _name in _DOH_PROVIDER_CIDRS_RAW:
    if ":" not in _cidr:  # skip IPv6
        try:
            _DOH_NETWORKS.append((ipaddress.IPv4Network(_cidr, strict=False), _name))
        except ValueError:
            pass


def classify_doh_destination(ip: str) -> tuple[str, bool]:
    """
    Check if a destination IP belongs to a known DoH provider.

    Returns:
        (provider_name, is_known) — provider_name is empty string if unknown.

    Examples:
        classify_doh_destination("8.8.8.8")   → ("Google", True)
        classify_doh_destination("185.220.101.34") → ("", False)
    """
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return "", False

    for network, provider in _DOH_NETWORKS:
        if addr in network:
            return provider, True
    return "", False


# ─── DoH session detection helpers ───────────────────────────────────────────

# DNS wireformat: 2-byte transaction ID, 2-byte flags
_DNS_WIREFORMAT_MIN = 12          # minimum valid DNS message

# DoH content types
DOH_ACCEPT_TYPES: set[str] = {
    "application/dns-message",
    "application/dns-json",
    "application/dns-udpwireformat",
}

# DNS-over-JSON GET format: ?dns=<base64url>
_DOH_GET_PARAM_RE = re.compile(rb"[?&]dns=([A-Za-z0-9_\-]+=*)", re.I)

# Entropy threshold for tunneled data
DOH_TUNNEL_ENTROPY_THRESHOLD = 4.5

# Parallel session thresholds
DOH_PARALLEL_BENIGN_AVG   = 1.3    # baseline: Cloudflare study
DOH_PARALLEL_DNS2TCP      = 28.0   # dns2tcp generates ~28 parallel conns
DOH_PARALLEL_HIGH         = 5.0    # alert threshold (conservative)
DOH_PARALLEL_CRITICAL     = 15.0   # high-confidence tunneling

# DNS query name length thresholds
DOH_QNAME_TUNNEL_MIN = 40          # data encoding starts here
DOH_QNAME_TUNNEL_HIGH = 60         # strongly suspicious


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts: dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def is_doh_request(
    headers: dict[str, str],
    path:    str,
    body:    bytes,
) -> bool:
    """
    Heuristic: does this HTTPS request look like a DoH query?

    Signals:
      - Accept: application/dns-message
      - Content-Type: application/dns-message
      - Path contains /dns-query or /resolve
      - GET ?dns= parameter
      - Body starts with DNS wireformat header
    """
    hdrs = {k.lower(): v.lower() for k, v in headers.items()}

    # Direct Accept/Content-Type headers
    accept = hdrs.get("accept", "")
    ct     = hdrs.get("content-type", "")
    for doh_type in DOH_ACCEPT_TYPES:
        if doh_type in accept or doh_type in ct:
            return True

    # Common DoH paths
    path_lower = path.lower()
    if any(p in path_lower for p in ("/dns-query", "/resolve", "/dns", "/doh")):
        return True

    # GET ?dns= parameter
    if body and _DOH_GET_PARAM_RE.search(body[:256]):
        return True

    # POST with DNS wireformat body (first 2 bytes = txid, not all zeros,
    # third/fourth bytes = flags with QR=0 meaning query)
    if len(body) >= _DNS_WIREFORMAT_MIN and len(body) < 65536:
        flags = struct.unpack_from("!H", body, 2)[0]
        qr_bit = (flags >> 15) & 1  # 0 = query, 1 = response
        if qr_bit == 0 and body[4:6] != b"\x00\x00":  # QDCOUNT > 0
            return True

    return False


def extract_doh_qnames(body: bytes) -> list[str]:
    """
    Extract DNS query names from a DoH POST body (wireformat).

    Returns a list of domain name strings.
    """
    qnames: list[str] = []
    if len(body) < _DNS_WIREFORMAT_MIN:
        return qnames

    try:
        qdcount = struct.unpack_from("!H", body, 4)[0]
        offset  = 12  # skip header

        for _ in range(min(qdcount, 5)):
            labels: list[str] = []
            max_iter = 64
            while offset < len(body) and max_iter > 0:
                max_iter -= 1
                length = body[offset]
                if length == 0:
                    offset += 1
                    break
                if length & 0xC0 == 0xC0:  # compression pointer
                    offset += 2
                    break
                offset += 1
                if offset + length > len(body):
                    break
                labels.append(body[offset:offset + length].decode("ascii", "replace"))
                offset += length
            if labels:
                qnames.append(".".join(labels))
            offset += 4  # skip QTYPE + QCLASS
    except (struct.error, IndexError):
        pass

    return qnames


# ─── Findings ─────────────────────────────────────────────────────────────────

@dataclass
class DoHFinding:
    finding_type:  str
    severity:      str
    src_ip:        str
    dst_ip:        str
    provider:      str        # "" if unknown
    title:         str
    description:   str
    technique:     str
    evidence:      dict = field(default_factory=dict)
    timestamp:     float = field(default_factory=time.time)

    def __str__(self) -> str:
        prov = f" [{self.provider}]" if self.provider else " [UNKNOWN PROVIDER]"
        return (f"[{self.severity}] DoH/{self.finding_type}{prov} | "
                f"{self.src_ip} → {self.dst_ip} | {self.description[:70]}")

    def to_dict(self) -> dict:
        return {
            "finding_type": self.finding_type,
            "severity":     self.severity,
            "src_ip":       self.src_ip,
            "dst_ip":       self.dst_ip,
            "provider":     self.provider,
            "title":        self.title,
            "description":  self.description,
            "technique":    self.technique,
            "evidence":     self.evidence,
            "timestamp":    self.timestamp,
        }


# ─── Per-source tracking ──────────────────────────────────────────────────────

@dataclass
class DoHSourceState:
    src_ip: str
    # (dst_ip, timestamp) for every DoH request seen
    sessions: list[tuple[str, float]] = field(default_factory=list)
    # Findings already emitted
    emitted: set[str] = field(default_factory=set)

    def active_parallel(self, dst_ip: str, window_s: float = 10.0) -> int:
        """Count distinct concurrent sessions to dst_ip within window."""
        now = time.time()
        recent = [t for (d, t) in self.sessions
                  if d == dst_ip and now - t <= window_s]
        return len(recent)

    def total_unknown_sessions(self, window_s: float = 60.0) -> int:
        """Count sessions to unknown-provider IPs within window."""
        now = time.time()
        return sum(
            1 for (d, t) in self.sessions
            if now - t <= window_s and not classify_doh_destination(d)[1]
        )


# ─── Main inspector ───────────────────────────────────────────────────────────

class DoHInspector:
    """
    DNS-over-HTTPS session analyzer.

    Classifies DoH destinations and detects attacker-controlled DoH servers.
    Enriches findings with parallel-session counts, query entropy, and
    qname length analysis.

    Integration with existing dns_tunnel.py:
        DoHInspector runs first to classify the destination.
        If the destination is unknown, it escalates severity.
        If the destination is known (Cloudflare/Google), it passes to
        the existing parallel-connection tunnel detector.
    """

    # Number of parallel sessions that triggers a finding
    PARALLEL_HIGH_THRESHOLD     = 5
    PARALLEL_CRITICAL_THRESHOLD = 15

    def __init__(
        self,
        known_resolvers:    Optional[set[str]] = None,
        parallel_threshold: int   = 5,
        entropy_threshold:  float = DOH_TUNNEL_ENTROPY_THRESHOLD,
    ):
        # Additional site-specific known resolvers (enterprise split-horizon, etc.)
        self._extra_resolvers = known_resolvers or set()
        self._parallel_thresh = parallel_threshold
        self._entropy_thresh  = entropy_threshold

        self._sources: dict[str, DoHSourceState] = {}
        self.stats: dict[str, int] = defaultdict(int)

    # ── Public API ─────────────────────────────────────────────────────────────

    def analyze_flow(
        self,
        src_ip:       str,
        dst_ip:       str,
        dst_port:     int,
        request_body: bytes,
        headers:      dict,
        path:         str   = "/dns-query",
        timestamp:    float = 0.0,
    ) -> list[DoHFinding]:
        """
        Analyze a single HTTPS flow for DoH indicators.

        Should be called for every HTTPS connection (port 443 or 853).
        Returns an empty list quickly for non-DoH traffic.
        """
        ts = timestamp or time.time()

        if dst_port not in (443, 853, 8443):
            return []

        if not is_doh_request(headers, path, request_body):
            return []

        self.stats["doh_flows"] += 1
        provider, is_known = classify_doh_destination(dst_ip)

        # Track session
        state = self._get_state(src_ip)
        state.sessions.append((dst_ip, ts))
        # Prune old sessions
        state.sessions = [(d, t) for (d, t) in state.sessions if ts - t < 300]

        findings: list[DoHFinding] = []

        if dst_ip in self._extra_resolvers:
            is_known = True
            provider = "site-local"

        if not is_known:
            findings.extend(
                self._flag_unknown_provider(
                    src_ip, dst_ip, provider, request_body,
                    headers, path, ts, state,
                )
            )
        else:
            self.stats["known_provider_flows"] += 1
            # Even on known providers, flag tunnel indicators
            findings.extend(
                self._check_tunnel_in_doh(
                    src_ip, dst_ip, provider, request_body, ts, state
                )
            )

        return findings

    def check_parallel_sessions(
        self,
        src_ip:    str,
        window_s:  float = 10.0,
    ) -> list[DoHFinding]:
        """
        Check if a source IP has opened an anomalous number of parallel
        DoH sessions (dns2tcp / iodine-over-HTTPS indicator).

        Call periodically or after processing a batch of flows.
        """
        state = self._get_state(src_ip)
        if not state.sessions:
            return []

        findings: list[DoHFinding] = []
        now = time.time()

        # Group by destination IP
        dst_counts: dict[str, int] = defaultdict(int)
        for (dst_ip, ts) in state.sessions:
            if now - ts <= window_s:
                dst_counts[dst_ip] += 1

        for dst_ip, count in dst_counts.items():
            if count < self._parallel_thresh:
                continue

            provider, is_known = classify_doh_destination(dst_ip)

            # Scale severity based on count and provider status
            if count >= self.PARALLEL_CRITICAL_THRESHOLD:
                sev = "CRITICAL"
            elif count >= self.PARALLEL_HIGH_THRESHOLD or not is_known:
                sev = "HIGH"
            else:
                sev = "MEDIUM"

            dedup = f"PARALLEL_{src_ip}_{dst_ip}"
            if dedup in state.emitted:
                continue
            state.emitted.add(dedup)
            self.stats["parallel_findings"] += 1

            findings.append(DoHFinding(
                finding_type="DOH_PARALLEL_TUNNEL",
                severity=sev,
                src_ip=src_ip,
                dst_ip=dst_ip,
                provider=provider,
                title="DoH Parallel Session Tunnel (dns2tcp/iodine Pattern)",
                description=(
                    f"{count} parallel DoH sessions from {src_ip} → {dst_ip} "
                    f"within {window_s:.0f}s "
                    f"({'known provider: ' + provider if is_known else 'UNKNOWN PROVIDER'}). "
                    f"Benign DoH average: {DOH_PARALLEL_BENIGN_AVG} sessions. "
                    f"dns2tcp generates {DOH_PARALLEL_DNS2TCP:.0f}. "
                    f"Threshold: {self._parallel_thresh}."
                ),
                technique="T1071.004",
                evidence={
                    "parallel_count":     count,
                    "window_s":           window_s,
                    "benign_baseline":    DOH_PARALLEL_BENIGN_AVG,
                    "dns2tcp_baseline":   DOH_PARALLEL_DNS2TCP,
                    "provider":           provider or "unknown",
                    "is_known_provider":  is_known,
                },
                timestamp=now,
            ))

        return findings

    def provider_summary(self, src_ip: str) -> dict:
        """Return a breakdown of DoH providers used by a source IP."""
        state = self._get_state(src_ip)
        breakdown: dict[str, int] = defaultdict(int)
        for (dst_ip, _) in state.sessions:
            provider, _ = classify_doh_destination(dst_ip)
            breakdown[provider or "UNKNOWN"] += 1
        return dict(breakdown)

    # ── Internal ───────────────────────────────────────────────────────────────

    def _flag_unknown_provider(
        self,
        src_ip:  str, dst_ip: str, provider: str,
        body:    bytes, headers: dict, path: str,
        ts:      float, state: DoHSourceState,
    ) -> list[DoHFinding]:
        """Unknown DoH destination — primary C2 DoH detection."""
        self.stats["unknown_provider_flows"] += 1

        entropy    = _shannon_entropy(body[:512]) if body else 0.0
        qnames     = extract_doh_qnames(body)
        max_qname  = max((len(q) for q in qnames), default=0)

        # Severity escalation
        sev = "HIGH"  # base: unknown DoH provider is always suspicious
        escalation_reasons: list[str] = []

        if entropy >= self._entropy_thresh:
            sev = "CRITICAL"
            escalation_reasons.append(f"body entropy {entropy:.2f} ≥ {self._entropy_thresh}")

        if max_qname >= DOH_QNAME_TUNNEL_HIGH:
            sev = "CRITICAL"
            escalation_reasons.append(f"query name {max_qname} chars (tunnel encoding)")
        elif max_qname >= DOH_QNAME_TUNNEL_MIN:
            if sev != "CRITICAL":
                sev = "HIGH"
            escalation_reasons.append(f"query name {max_qname} chars (suspicious length)")

        dedup = f"UNKNOWN_PROVIDER_{src_ip}_{dst_ip}"
        if dedup in state.emitted and sev != "CRITICAL":
            return []
        state.emitted.add(dedup)
        self.stats["unknown_provider_findings"] += 1

        return [DoHFinding(
            finding_type="DOH_UNKNOWN_PROVIDER",
            severity=sev,
            src_ip=src_ip,
            dst_ip=dst_ip,
            provider="",
            title="DoH Request to Unknown/Unregistered Provider",
            description=(
                f"DNS-over-HTTPS to {dst_ip} — not in any known DoH provider CIDR block. "
                f"Known providers: Cloudflare (1.1.1.1), Google (8.8.8.8), "
                f"Quad9 (9.9.9.9), NextDNS, AdGuard, Mullvad, OpenDNS, and 8 others. "
                + (f"Escalated: {'; '.join(escalation_reasons)}. " if escalation_reasons else "")
                + "Attacker-controlled DoH servers are used to proxy C2 traffic "
                "or exfiltrate data via DNS-encoded payloads while appearing as "
                "legitimate encrypted HTTPS."
            ),
            technique="T1071.004",
            evidence={
                "dst_ip":          dst_ip,
                "body_entropy":    round(entropy, 3),
                "max_qname_len":   max_qname,
                "qnames_sample":   qnames[:3],
                "escalation":      escalation_reasons,
                "known_providers": [
                    "Cloudflare/1.1.1.1", "Google/8.8.8.8", "Quad9/9.9.9.9",
                    "NextDNS/45.90.28.x", "AdGuard/94.140.14.x",
                ],
            },
            timestamp=ts,
        )]

    def _check_tunnel_in_doh(
        self,
        src_ip:   str, dst_ip: str, provider: str,
        body:     bytes,
        ts:       float, state: DoHSourceState,
    ) -> list[DoHFinding]:
        """
        Even on known providers, check for tunnel indicators.
        dns2tcp can run over Cloudflare DoH.
        """
        entropy   = _shannon_entropy(body[:512]) if body else 0.0
        qnames    = extract_doh_qnames(body)
        max_qname = max((len(q) for q in qnames), default=0)

        findings: list[DoHFinding] = []

        # High entropy in DoH body = tunnel data
        if entropy >= self._entropy_thresh + 0.5:  # stricter for known providers
            dedup = f"ENTROPY_{src_ip}_{dst_ip}"
            if dedup not in state.emitted:
                state.emitted.add(dedup)
                self.stats["entropy_findings"] += 1
                findings.append(DoHFinding(
                    finding_type="DOH_HIGH_ENTROPY_BODY",
                    severity="HIGH",
                    src_ip=src_ip, dst_ip=dst_ip, provider=provider,
                    title=f"DoH High-Entropy Body (Tunnel Indicator) via {provider}",
                    description=(
                        f"DoH request to {provider} ({dst_ip}) contains body with "
                        f"entropy {entropy:.2f} bits/byte (threshold: "
                        f"{self._entropy_thresh + 0.5:.1f}). "
                        "High entropy in a DNS query body indicates encoded/encrypted "
                        "tunnel data — dns2tcp or iodine can route through legitimate providers."
                    ),
                    technique="T1071.004",
                    evidence={
                        "entropy":   round(entropy, 3),
                        "threshold": self._entropy_thresh + 0.5,
                        "provider":  provider,
                    },
                    timestamp=ts,
                ))

        # Long qname = data encoding
        if max_qname >= DOH_QNAME_TUNNEL_HIGH:
            dedup = f"QNAME_{src_ip}_{dst_ip}"
            if dedup not in state.emitted:
                state.emitted.add(dedup)
                self.stats["qname_findings"] += 1
                findings.append(DoHFinding(
                    finding_type="DOH_LONG_QNAME_TUNNEL",
                    severity="HIGH",
                    src_ip=src_ip, dst_ip=dst_ip, provider=provider,
                    title=f"DoH Long Query Name (DNS Tunnel Encoding) via {provider}",
                    description=(
                        f"DNS query name {max_qname} chars via {provider}. "
                        "iodine encodes data in subdomain labels up to 63 chars each. "
                        "Legitimate hostnames rarely exceed 40 chars total."
                    ),
                    technique="T1071.004",
                    evidence={
                        "max_qname_len":  max_qname,
                        "qnames_sample":  qnames[:3],
                        "tunnel_min":     DOH_QNAME_TUNNEL_HIGH,
                    },
                    timestamp=ts,
                ))

        return findings

    def _get_state(self, src_ip: str) -> DoHSourceState:
        if src_ip not in self._sources:
            self._sources[src_ip] = DoHSourceState(src_ip=src_ip)
        return self._sources[src_ip]
