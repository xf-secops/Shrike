"""
netwatch/detection/dns_rebinding.py
─────────────────────────────────────────────────────────────
DNS Rebinding Attack Detection from PCAP.

DNS rebinding is invisible to every existing PCAP tool because detection
requires correlating two separate DNS responses over time for the same
domain. Wireshark shows both packets; it has no logic to connect them.

Attack phases:
  Phase 1 — Setup:
    Browser visits attacker-controlled domain.
    DNS response: legitimate external IP, TTL intentionally SHORT (< 60s).
    Browser caches this IP, makes normal HTTP requests to it.

  Phase 2 — Rebind:
    TTL expires. Browser re-queries the domain.
    DNS response: NOW returns a private RFC 1918 IP (192.168.x.x etc.).
    Browser STILL trusts the domain (same origin policy).
    Attacker JavaScript can now make requests to internal network resources.

Why this matters:
  - No network-layer authentication required
  - Bypasses firewalls (browser is the attacker's pivot)
  - Devastating against IoT devices with no auth (routers, NAS, cameras)
  - Active exploitation tool: rebind.it, Singularity of Origin

Detection signature (two correlated DNS responses):
  1. Response 1: domain → public IP, TTL < 60s
  2. Response 2: same domain → RFC 1918 / loopback / link-local IP

Additional signals:
  - Very short TTL (≤ 1s) — weaponized rebinding uses TTL=0 or TTL=1
  - Same domain simultaneously resolving to multiple IPs in same response
    (multi-answer rebinding — even faster than two-query approach)
  - Domain is freshly registered (cross-reference CT log age)

MITRE: T1557 (Adversary-in-the-Middle)
CAPEC: 275 (DNS Rebinding)

Usage:
    detector = DNSRebindingDetector()
    # Feed every DNS response packet
    findings = detector.process_dns_response(raw_udp, src_ip, dst_ip, ts)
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

log = logging.getLogger("netwatch.detection.dns_rebinding")

# ─── RFC 1918 + special address ranges ───────────────────────────────────────

PRIVATE_NETWORKS = [
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('127.0.0.0/8'),        # Loopback
    ipaddress.ip_network('169.254.0.0/16'),      # Link-local
    ipaddress.ip_network('::1/128'),             # IPv6 loopback
    ipaddress.ip_network('fc00::/7'),            # IPv6 ULA
    ipaddress.ip_network('fe80::/10'),           # IPv6 link-local
]

# Short TTL thresholds
SHORT_TTL_HARD   = 10    # TTL ≤ 10s = near-certain weaponized rebinding
SHORT_TTL_SOFT   = 60    # TTL ≤ 60s = suspicious (DNS best practice is 300+)
REBIND_WINDOW_S  = 300   # Max seconds between phase-1 and phase-2 resolutions

# Sigma rule
SIGMA_DNS_REBINDING = """title: DNS Rebinding Attack — Public-to-Private IP Resolution Flip
id: netwatch-T1557-dns-rebinding
status: experimental
description: >
  Detects DNS rebinding attacks: a domain first resolves to a public IP
  with a short TTL, then re-resolves to an RFC 1918 private address.
  The browser treats the domain as same-origin and forwards attacker
  JavaScript requests to internal network resources.
author: Netwatch / fevra.dev
date: 2026/03/29
references:
  - https://attack.mitre.org/techniques/T1557/
  - https://capec.mitre.org/data/definitions/275.html
  - https://tools.ietf.org/html/rfc8484
logsource:
  category: network
  product: zeek
detection:
  dns_private_resolution:
    '@type': dns.log
    qtype_name: A
    answers|re: '(^10\\.|^192\\.168\\.|^172\\.(1[6-9]|2[0-9]|3[01])\\.|^127\\.)'
  low_ttl:
    TTLs|lt: 60
  condition: dns_private_resolution and low_ttl
falsepositives:
  - Split-horizon DNS resolving internal addresses to RFC1918
  - Development environments with short TTLs
level: high
tags:
  - attack.credential_access
  - attack.t1557
"""


# ─── Data structures ──────────────────────────────────────────────────────────

@dataclass
class DNSAnswer:
    """One answer record from a DNS response."""
    name:       str
    rtype:      str      # 'A', 'AAAA', 'CNAME'
    ip:         str      # IP address (empty for CNAME)
    ttl:        int
    is_private: bool
    timestamp:  float


@dataclass
class RebindFinding:
    """Detected DNS rebinding event."""
    finding_type:  str
    severity:      str
    domain:        str
    client_ip:     str    # The host that queried (resolver)
    attacker_dns:  str    # DNS server that responded
    phase1_ip:     str
    phase1_ttl:    int
    phase2_ip:     str
    elapsed_s:     float
    technique:     str = "T1557"
    sigma_rule:    str = ""
    notes:         list  = field(default_factory=list)
    timestamp:     float = field(default_factory=time.time)

    def __str__(self) -> str:
        return (f"[{self.severity}] {self.finding_type} | "
                f"{self.domain}: {self.phase1_ip}→{self.phase2_ip} | "
                f"TTL={self.phase1_ttl}s elapsed={self.elapsed_s:.0f}s")

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


# ─── DNS UDP parser (stdlib only) ────────────────────────────────────────────

def _parse_dns_name(data: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    """
    Parse a DNS domain name with pointer compression support.
    Returns (name_string, next_offset).
    """
    if depth > 10:  # Guard against infinite loops
        return "", offset

    labels = []
    original_offset = offset

    while offset < len(data):
        if offset >= len(data):
            break
        length = data[offset]

        if length == 0:
            offset += 1
            break
        elif (length & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                break
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            sub_name, _ = _parse_dns_name(data, ptr, depth + 1)
            if sub_name:
                labels.append(sub_name)
            offset += 2
            break
        else:
            offset += 1
            end = offset + length
            if end > len(data):
                break
            try:
                labels.append(data[offset:end].decode('ascii', 'replace'))
            except Exception:
                labels.append(data[offset:end].hex())
            offset = end

    return '.'.join(labels), offset


def parse_dns_response(data: bytes, timestamp: float = 0.0) -> list[DNSAnswer]:
    """
    Parse a raw DNS UDP payload.
    Returns list of A/AAAA answer records; empty if not a valid response.
    """
    ts = timestamp or time.time()
    if len(data) < 12:
        return []

    try:
        flags    = struct.unpack_from('!H', data, 2)[0]
        qd_count = struct.unpack_from('!H', data, 4)[0]
        an_count = struct.unpack_from('!H', data, 6)[0]

        # Must be a response (QR=1), no error (RCODE=0)
        is_response = bool(flags & 0x8000)
        rcode       = flags & 0x000F
        if not is_response or rcode != 0:
            return []

        offset = 12

        # Skip question section
        for _ in range(min(qd_count, 5)):
            if offset >= len(data):
                return []
            _, offset = _parse_dns_name(data, offset)
            offset += 4  # QTYPE + QCLASS

        # Parse answer section
        answers: list[DNSAnswer] = []
        for _ in range(min(an_count, 20)):
            if offset + 10 > len(data):
                break
            name, offset = _parse_dns_name(data, offset)
            if offset + 10 > len(data):
                break

            rtype, rclass, ttl, rdlen = struct.unpack_from('!HHIH', data, offset)
            offset += 10

            if offset + rdlen > len(data):
                break

            rdata = data[offset:offset + rdlen]
            offset += rdlen

            ip = ""
            rtype_str = ""

            if rtype == 1 and rdlen == 4:       # A record
                rtype_str = 'A'
                try:
                    ip = socket.inet_ntoa(rdata)
                except Exception:
                    continue

            elif rtype == 28 and rdlen == 16:    # AAAA record
                rtype_str = 'AAAA'
                try:
                    ip = socket.inet_ntop(socket.AF_INET6, rdata)
                except Exception:
                    continue

            else:
                continue  # CNAME, MX, etc. — skip

            try:
                addr_obj   = ipaddress.ip_address(ip)
                is_private = any(addr_obj in net for net in PRIVATE_NETWORKS)
            except ValueError:
                continue

            answers.append(DNSAnswer(
                name=name.lower().rstrip('.'),
                rtype=rtype_str,
                ip=ip,
                ttl=ttl,
                is_private=is_private,
                timestamp=ts,
            ))

        return answers

    except Exception as e:
        log.debug("DNS parse error: %s", e)
        return []


def is_private_ip(ip: str) -> bool:
    """Return True if IP is RFC 1918 / loopback / link-local."""
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in PRIVATE_NETWORKS)
    except ValueError:
        return False


# ─── Rebinding detector ───────────────────────────────────────────────────────

class DNSRebindingDetector:
    """
    Stateful DNS rebinding detector.

    Maintains per-(domain, client) resolution history and fires when
    the same domain resolves from a public IP to a private IP within
    the rebinding window.

    Usage:
        detector = DNSRebindingDetector()
        for pkt in dns_packets:
            findings = detector.on_dns_packet(
                data=bytes(pkt[UDP].payload),
                client_ip=pkt[IP].src,   # The resolver / querying host
                dns_server=pkt[IP].dst,   # DNS server that responded
                timestamp=float(pkt.time),
            )
    """

    def __init__(
        self,
        rebind_window_s: float = REBIND_WINDOW_S,
        ttl_threshold:   int   = SHORT_TTL_SOFT,
    ) -> None:
        self.window    = rebind_window_s
        self.ttl_limit = ttl_threshold

        # History: (domain, client_ip) → [DNSAnswer, ...]
        self._history: dict[tuple, list[DNSAnswer]] = defaultdict(list)
        # Track which (domain, client_ip) pairs have fired to deduplicate
        self._fired:   set[tuple] = set()

        self.stats: dict[str, int] = defaultdict(int)

    def on_dns_packet(
        self,
        data:       bytes,
        client_ip:  str = "",
        dns_server: str = "",
        timestamp:  float = 0.0,
    ) -> list[RebindFinding]:
        """
        Process one raw DNS UDP payload.
        Returns list of RebindFinding (usually empty).
        """
        ts      = timestamp or time.time()
        answers = parse_dns_response(data, ts)
        if not answers:
            return []

        self.stats['dns_responses_processed'] += 1
        findings: list[RebindFinding] = []

        for answer in answers:
            self.stats['dns_answers_seen'] += 1
            key = (answer.name, client_ip)

            # Prune stale history beyond the rebind window
            history = self._history[key]
            history = [h for h in history
                       if ts - h.timestamp <= self.window]
            self._history[key] = history

            # Check for single-response multi-IP rebinding
            # (domain returns private + public in same response)
            same_domain_answers = [a for a in answers if a.name == answer.name]
            if len(same_domain_answers) > 1:
                has_public  = any(not a.is_private for a in same_domain_answers)
                has_private = any(a.is_private     for a in same_domain_answers)
                if has_public and has_private and key not in self._fired:
                    self._fired.add(key)
                    pub_ips  = [a.ip for a in same_domain_answers if not a.is_private]
                    priv_ips = [a.ip for a in same_domain_answers if a.is_private]
                    findings.append(self._make_finding(
                        ftype     = 'DNS_REBINDING_MULTI_IP',
                        severity  = 'CRITICAL',
                        domain    = answer.name,
                        client_ip = client_ip,
                        dns_srv   = dns_server,
                        p1_ip     = pub_ips[0],
                        p1_ttl    = answer.ttl,
                        p2_ip     = priv_ips[0],
                        elapsed   = 0.0,
                        ts        = ts,
                        extra_notes=[
                            "Single response contains both public and private IPs",
                            f"Public: {', '.join(pub_ips)} | Private: {', '.join(priv_ips)}",
                            "Fastest rebinding variant — browser processes in one response",
                        ],
                    ))

            # Check for two-phase rebinding across responses
            rebind = self._check_two_phase(answer, history, client_ip, dns_server, ts)
            if rebind:
                findings.extend(rebind)

            # Add to history AFTER checks
            history.append(answer)
            self._history[key] = history

        return findings

    def _check_two_phase(
        self,
        current:    DNSAnswer,
        history:    list[DNSAnswer],
        client_ip:  str,
        dns_server: str,
        ts:         float,
    ) -> list[RebindFinding]:
        """
        Check if the current answer represents a public→private flip
        from a previous response for the same domain.
        """
        if not current.is_private:
            return []   # Only interested when current resolves to private IP

        findings = []
        key = (current.name, client_ip)

        for prev in reversed(history):
            if prev.is_private:
                continue  # Previous was also private — not a rebind

            # We have: prev = public IP, current = private IP
            elapsed = ts - prev.timestamp
            if elapsed > self.window:
                continue   # Too old

            if key in self._fired:
                continue   # Already reported

            # Severity depends on TTL
            if prev.ttl <= SHORT_TTL_HARD:
                severity = 'CRITICAL'
            elif prev.ttl <= SHORT_TTL_SOFT:
                severity = 'HIGH'
            else:
                # Long TTL but still flipped — could be legitimate split-horizon
                severity = 'MEDIUM'

            self._fired.add(key)
            self.stats['rebinding_detected'] += 1

            findings.append(self._make_finding(
                ftype     = 'DNS_REBINDING',
                severity  = severity,
                domain    = current.name,
                client_ip = client_ip,
                dns_srv   = dns_server,
                p1_ip     = prev.ip,
                p1_ttl    = prev.ttl,
                p2_ip     = current.ip,
                elapsed   = elapsed,
                ts        = ts,
            ))
            break

        return findings

    def _make_finding(
        self,
        ftype, severity, domain, client_ip, dns_srv,
        p1_ip, p1_ttl, p2_ip, elapsed, ts,
        extra_notes: Optional[list] = None,
    ) -> RebindFinding:
        notes = [
            f"Domain: {domain}",
            f"Phase 1: {p1_ip} (public), TTL={p1_ttl}s "
            f"{'⚠ weaponized short TTL' if p1_ttl <= SHORT_TTL_HARD else ''}",
            f"Phase 2: {p2_ip} (private RFC 1918) — {elapsed:.0f}s later",
            "Browser now treats private IP as same-origin as attacker domain",
            "Attack targets: IoT devices, router admin panels, internal APIs",
        ]
        if extra_notes:
            notes.extend(extra_notes)
        if p1_ttl <= 1:
            notes.append("TTL=0/1 — maximum-speed rebinding; automated tooling confirmed")

        return RebindFinding(
            finding_type = ftype,
            severity     = severity,
            domain       = domain,
            client_ip    = client_ip,
            attacker_dns = dns_srv,
            phase1_ip    = p1_ip,
            phase1_ttl   = p1_ttl,
            phase2_ip    = p2_ip,
            elapsed_s    = elapsed,
            technique    = "T1557",
            sigma_rule   = SIGMA_DNS_REBINDING,
            notes        = notes,
            timestamp    = ts,
        )

    def get_stats(self) -> dict:
        return dict(self.stats)


def scan_pcap_for_rebinding(
    pcap_path: str,
    detector:  Optional[DNSRebindingDetector] = None,
) -> list[RebindFinding]:
    """Scan a PCAP for DNS rebinding attacks. Requires Scapy."""
    try:
        from scapy.all import rdpcap, UDP, IP, DNS  # type: ignore
    except ImportError:
        log.error("Scapy required: pip install scapy")
        return []

    if detector is None:
        detector = DNSRebindingDetector()

    all_findings: list[RebindFinding] = []
    pkts = rdpcap(pcap_path)

    for pkt in pkts:
        if not (pkt.haslayer(UDP) and pkt.haslayer(IP)):
            continue
        if pkt[UDP].sport != 53:    # Only DNS responses
            continue
        data = bytes(pkt[UDP].payload)
        findings = detector.on_dns_packet(
            data       = data,
            client_ip  = pkt[IP].dst,
            dns_server = pkt[IP].src,
            timestamp  = float(pkt.time),
        )
        all_findings.extend(findings)

    log.info("DNS rebinding scan: %d findings, stats=%s",
             len(all_findings), detector.get_stats())
    return all_findings
