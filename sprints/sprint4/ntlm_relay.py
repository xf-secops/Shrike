"""
netwatch/detection/ntlm_relay.py
─────────────────────────────────────────────────────────────
NTLM Relay Attack Detection from PCAP.

NTLM relay is the most commonly exploited Windows network attack in
enterprise environments. It requires no hash cracking — the attacker
intercepts a live NTLM authentication and immediately forwards it to
a target service. The attacker authenticates as the victim.

Attack flow:
  1. Victim attempts to authenticate to attacker's fake service
     (triggered by LLMNR/NBT-NS poisoning, or direct social engineering)
  2. Attacker receives NTLM Negotiate (Type 1) from victim
  3. Attacker forwards Negotiate to real target (SMB, LDAP, HTTP)
  4. Target returns NTLM Challenge (Type 2) to attacker
  5. Attacker forwards Challenge to victim
  6. Victim computes response and sends NTLM Authenticate (Type 3)
  7. Attacker forwards Authenticate to target — victim is now authenticated

Network signatures:
  - Two NTLM sessions involving the same relay IP within 100ms
  - One session: relay IP is the SERVER (receiving auth from victim)
  - Other session: relay IP is the CLIENT (forwarding to real target)
  - LLMNR responses from unexpected sources (Responder poisoning)
  - NBT-NS responses from unexpected sources

Tools detected: NTLMRelayx (impacket), Responder, Inveigh

MITRE:
  T1557.001 — Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay
  T1557     — Adversary-in-the-Middle

Usage:
    detector = NTLMRelayDetector()

    # Feed all TCP/UDP packets — detector filters relevant protocols
    findings = detector.on_packet(
        src_ip, dst_ip, src_port, dst_port,
        protocol, payload, timestamp
    )
"""

from __future__ import annotations

import logging
import struct
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("netwatch.detection.ntlm_relay")

# ─── NTLM constants ───────────────────────────────────────────────────────────

NTLM_SIGNATURE    = b'NTLMSSP\x00'
NTLM_NEGOTIATE    = 1    # Type 1 — client capabilities
NTLM_CHALLENGE    = 2    # Type 2 — server challenge
NTLM_AUTHENTICATE = 3    # Type 3 — client response (THE credential)

# SMB ports where NTLM relay targets
SMB_PORTS  = {445, 139}
LDAP_PORTS = {389, 636, 3268}
HTTP_PORTS = {80, 443, 8080, 8443}

# LLMNR/NBT-NS
LLMNR_PORT   = 5355
LLMNR_MCAST4 = "224.0.0.252"
LLMNR_MCAST6 = "ff02::1:3"
NBTNS_PORT   = 137
NBTNS_BCAST  = "255.255.255.255"

# Relay timing window — how fast a real relay operates
RELAY_WINDOW_MS  = 150.0   # ms — ntlmrelayx relays in <10ms, but allow 150ms for network

# Sigma rules
SIGMA_NTLM_RELAY = """title: NTLM Relay Attack — Dual Session Detection
id: netwatch-T1557.001-ntlm-relay
status: experimental
description: >
  Detects NTLM relay attacks by identifying a host that both receives NTLM
  authentication (as a server) and immediately initiates NTLM authentication
  (as a client) to a different target within 150ms. This bidirectional auth
  within the relay window is the NTLMRelayx/Responder signature.
author: Netwatch / fevra.dev
date: 2026/03/29
logsource:
  category: network
  product: zeek
detection:
  ntlm_relay_pattern:
    '@type': ntlm.log
    success: true
  condition: ntlm_relay_pattern   # Correlation logic in SIEM
level: critical
tags:
  - attack.credential_access
  - attack.t1557.001
"""

SIGMA_LLMNR_POISON = """title: LLMNR Poisoning — Unexpected Response Source
id: netwatch-T1557.001-llmnr-poisoning
status: experimental
description: >
  LLMNR response from a host that was not the intended target.
  Responder and Inveigh respond to all LLMNR queries to capture
  NTLMv2 hashes from Windows hosts.
author: Netwatch / fevra.dev
date: 2026/03/29
logsource:
  category: network
  product: zeek
detection:
  selection:
    '@type': dns.log
    proto: udp
    id.resp_p: 5355
  filter_legitimate:
    id.resp_h|cidr: '192.168.0.0/16'   # Adjust to known infrastructure
  condition: selection and not filter_legitimate
level: high
tags:
  - attack.t1557.001
"""


# ─── Data structures ──────────────────────────────────────────────────────────

@dataclass
class NTLMSession:
    """Tracks one NTLM authentication exchange."""
    client_ip:   str
    server_ip:   str
    server_port: int
    timestamp:   float
    has_negotiate:    bool = False
    has_challenge:    bool = False
    has_authenticate: bool = False
    protocol:    str = "SMB"   # SMB / LDAP / HTTP

    @property
    def is_complete(self) -> bool:
        return self.has_negotiate and self.has_challenge and self.has_authenticate


@dataclass
class RelayFinding:
    """Detected NTLM relay or poisoning event."""
    finding_type:  str
    severity:      str
    relay_ip:      str        # The attacker IP doing the relay
    victim_ip:     str        # Host that was tricked into authenticating
    target_ip:     str        # Real target the credential was relayed to
    target_port:   int
    relay_latency_ms: float
    technique:     str = "T1557.001"
    notes:         list = field(default_factory=list)
    sigma_rule:    str = ""
    timestamp:     float = field(default_factory=time.time)

    def __str__(self) -> str:
        return (f"[{self.severity}] {self.finding_type} | "
                f"{self.victim_ip} → [{self.relay_ip}] → {self.target_ip} | "
                f"latency={self.relay_latency_ms:.0f}ms")

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


# ─── NTLM message parser ──────────────────────────────────────────────────────

def find_ntlm_in_payload(payload: bytes) -> Optional[tuple[int, bytes]]:
    """
    Search for an NTLM message embedded in a larger payload (e.g. SMB, HTTP).
    Returns (message_type, ntlm_blob) or None.
    """
    idx = payload.find(NTLM_SIGNATURE)
    if idx == -1:
        return None

    blob = payload[idx:]
    if len(blob) < 12:
        return None

    try:
        msg_type = struct.unpack_from('<I', blob, 8)[0]
        if msg_type in (1, 2, 3):
            return msg_type, blob
    except Exception:
        pass
    return None


def parse_ntlm_flags(ntlm_blob: bytes) -> int:
    """Extract NTLM negotiate flags (bytes 12-16 of type 1/3 message)."""
    if len(ntlm_blob) >= 16:
        try:
            return struct.unpack_from('<I', ntlm_blob, 12)[0]
        except Exception:
            pass
    return 0


# ─── Detector ─────────────────────────────────────────────────────────────────

class NTLMRelayDetector:
    """
    Stateful NTLM relay detector.

    Tracks NTLM authentication sessions per (client_ip, server_ip, port) tuple.
    When the same IP appears as both server and client in near-simultaneous
    NTLM exchanges, fires a relay detection.

    Also detects LLMNR/NBT-NS poisoning precursors.

    Usage:
        detector = NTLMRelayDetector()
        for pkt in pcap_tcp_packets:
            findings = detector.on_packet(
                src_ip, dst_ip, src_port, dst_port,
                'TCP', bytes(pkt[TCP].payload), float(pkt.time)
            )
    """

    def __init__(
        self,
        relay_window_ms:           float = RELAY_WINDOW_MS,
        known_infrastructure_ips:  Optional[set[str]] = None,
    ) -> None:
        self.relay_window_s  = relay_window_ms / 1000.0
        self.infra_ips       = known_infrastructure_ips or set()

        # Active NTLM sessions: (client_ip, server_ip, port) → NTLMSession
        self._sessions: dict[tuple, NTLMSession] = {}

        # Timeline: ip → [(timestamp, role='server'|'client', target_ip, port)]
        # role='server' means this IP received an NTLM auth (is being relayed TO)
        # role='client' means this IP sent an NTLM auth (is being relayed FROM)
        self._timeline: dict[str, list] = defaultdict(list)

        # Deduplication
        self._emitted: dict[str, float] = {}
        self._dedup_window = 30.0

        self.stats: dict[str, int] = defaultdict(int)

    # ── Public API ─────────────────────────────────────────────────────────────

    def on_packet(
        self,
        src_ip:   str,
        dst_ip:   str,
        src_port: int,
        dst_port: int,
        protocol: str,
        payload:  bytes,
        timestamp: float = 0.0,
    ) -> list[RelayFinding]:
        """Process one TCP/UDP packet payload."""
        ts       = timestamp or time.time()
        findings: list[RelayFinding] = []

        # ── LLMNR/NBT-NS poisoning detection ──────────────────────────────────
        if dst_port == LLMNR_PORT or dst_port == NBTNS_PORT:
            f = self._check_llmnr_nbtns(src_ip, dst_ip, dst_port, payload, ts)
            if f:
                findings.append(f)
            return findings

        # ── NTLM in SMB, LDAP, HTTP ───────────────────────────────────────────
        if dst_port not in SMB_PORTS | LDAP_PORTS | HTTP_PORTS:
            if src_port not in SMB_PORTS | LDAP_PORTS | HTTP_PORTS:
                return []

        # Determine protocol label
        proto_label = (
            "SMB"  if dst_port in SMB_PORTS  or src_port in SMB_PORTS  else
            "LDAP" if dst_port in LDAP_PORTS or src_port in LDAP_PORTS else
            "HTTP"
        )

        ntlm = find_ntlm_in_payload(payload)
        if not ntlm:
            return []

        msg_type, ntlm_blob = ntlm
        self.stats[f'ntlm_type{msg_type}_seen'] += 1

        # NTLM Type 1 (Negotiate): client → server
        if msg_type == NTLM_NEGOTIATE:
            key = (src_ip, dst_ip, dst_port)
            self._sessions[key] = NTLMSession(
                client_ip=src_ip, server_ip=dst_ip, server_port=dst_port,
                timestamp=ts, has_negotiate=True, protocol=proto_label,
            )

        # NTLM Type 2 (Challenge): server → client
        elif msg_type == NTLM_CHALLENGE:
            key = (dst_ip, src_ip, src_port)
            session = self._sessions.get(key)
            if session:
                session.has_challenge = True

        # NTLM Type 3 (Authenticate): client → server  ← THIS IS THE CREDENTIAL
        elif msg_type == NTLM_AUTHENTICATE:
            key = (src_ip, dst_ip, dst_port)
            session = self._sessions.get(key)
            if session:
                session.has_authenticate = True

                # Record in timeline: dst_ip RECEIVED an authentication
                self._timeline[dst_ip].append({
                    'ts':        ts,
                    'role':      'server',   # received auth
                    'other_ip':  src_ip,     # victim
                    'port':      dst_port,
                    'protocol':  proto_label,
                })

                # Record in timeline: src_ip SENT an authentication
                self._timeline[src_ip].append({
                    'ts':        ts,
                    'role':      'client',   # sent auth
                    'other_ip':  dst_ip,     # target
                    'port':      dst_port,
                    'protocol':  proto_label,
                })

                # Check relay on BOTH src and dst:
                # src_ip just SENT authenticate → may be relaying (check if also received one)
                # dst_ip just RECEIVED authenticate → may have forwarded it (check if also sent one)
                findings.extend(self._check_relay(src_ip, ts))
                findings.extend(self._check_relay(dst_ip, ts))

        return findings

    # ── Relay detection logic ──────────────────────────────────────────────────

    def _check_relay(self, suspect_ip: str, ts: float) -> list[RelayFinding]:
        """
        For a host that just RECEIVED an NTLM Authenticate:
        Did it ALSO recently send NTLM Authenticate to a different host?
        If yes within the relay window → relay attack.
        """
        findings: list[RelayFinding] = []
        timeline  = self._timeline.get(suspect_ip, [])

        # Find recent 'server' events (received auth) for this IP
        recent_server = [
            e for e in timeline
            if e['role'] == 'server'
            and ts - e['ts'] <= self.relay_window_s
        ]

        # Find recent 'client' events (sent auth) for this IP
        recent_client = [
            e for e in timeline
            if e['role'] == 'client'
            and ts - e['ts'] <= self.relay_window_s
        ]

        for srv_event in recent_server:
            for cli_event in recent_client:
                # Must be different targets
                if srv_event['other_ip'] == cli_event['other_ip']:
                    continue

                latency_ms = abs(cli_event['ts'] - srv_event['ts']) * 1000

                # Dedup
                dedup_key = f"RELAY_{suspect_ip}_{cli_event['other_ip']}"
                if not self._should_emit(dedup_key, ts):
                    continue

                self.stats['relay_detected'] += 1

                victim_ip  = srv_event['other_ip']
                target_ip  = cli_event['other_ip']
                target_port = cli_event['port']

                findings.append(RelayFinding(
                    finding_type     = "NTLM_RELAY",
                    severity         = "CRITICAL",
                    relay_ip         = suspect_ip,
                    victim_ip        = victim_ip,
                    target_ip        = target_ip,
                    target_port      = target_port,
                    relay_latency_ms = latency_ms,
                    technique        = "T1557.001",
                    notes = [
                        f"NTLM Relay chain: {victim_ip} → [{suspect_ip}] → {target_ip}:{target_port}",
                        f"Relay latency: {latency_ms:.0f}ms (NTLMRelayx typical: <10ms)",
                        f"Protocol: {cli_event['protocol']}",
                        "Victim's credential relayed without cracking — attacker authenticates as victim",
                        "Typical tool: impacket/ntlmrelayx.py or Responder with relay",
                    ],
                    sigma_rule = SIGMA_NTLM_RELAY,
                    timestamp  = ts,
                ))

        # Prune old timeline entries
        cutoff = ts - self.relay_window_s * 10
        self._timeline[suspect_ip] = [
            e for e in timeline if e['ts'] > cutoff
        ]

        return findings

    # ── LLMNR/NBT-NS poisoning ─────────────────────────────────────────────────

    def _check_llmnr_nbtns(
        self, src_ip: str, dst_ip: str, dst_port: int, payload: bytes, ts: float
    ) -> Optional[RelayFinding]:
        """
        Detect Responder-style LLMNR/NBT-NS poisoning.
        
        Legitimate LLMNR: query to 224.0.0.252:5355, response from the ACTUAL host
        Responder: responds to ALL queries regardless of the queried name
        
        We can detect: high-frequency LLMNR responses from a single source,
        or responses from a source that isn't the queried host.
        """
        # Only care about responses (bit 15 of flags = 1)
        if len(payload) < 4:
            return None

        try:
            flags = struct.unpack_from('!H', payload, 2)[0]
        except Exception:
            return None

        is_response = bool(flags & 0x8000)
        if not is_response:
            return None   # Query — not poisoning

        # A LLMNR response on port 5355 from a host to the multicast group
        # is always a Responder indicator if it comes from an unexpected IP
        if src_ip in self.infra_ips:
            return None

        self.stats['llmnr_response_seen'] += 1

        dedup_key = f"LLMNR_{src_ip}"
        if not self._should_emit(dedup_key, ts):
            return None

        self.stats['llmnr_poison_detected'] += 1

        protocol = "LLMNR" if dst_port == LLMNR_PORT else "NBT-NS"

        return RelayFinding(
            finding_type     = f"{protocol}_POISONING",
            severity         = "HIGH",
            relay_ip         = src_ip,
            victim_ip        = "",
            target_ip        = "",
            target_port      = 0,
            relay_latency_ms = 0.0,
            technique        = "T1557.001",
            notes = [
                f"{protocol} response from non-infrastructure IP: {src_ip}",
                "Responder / Inveigh poisoning — responding to all name queries",
                "All Windows hosts querying this name will send NTLMv2 hashes to attacker",
                "Pair with ntlmrelayx for full relay attack chain",
                "Mitigation: GPO — disable LLMNR (Network > DNS Client > Turn off multicast name resolution)",
            ],
            sigma_rule = SIGMA_LLMNR_POISON,
            timestamp  = ts,
        )

    # ── Helpers ────────────────────────────────────────────────────────────────

    def _should_emit(self, key: str, ts: float) -> bool:
        last = self._emitted.get(key, 0.0)
        if ts - last < self._dedup_window:
            return False
        self._emitted[key] = ts
        return True

    def get_stats(self) -> dict:
        return dict(self.stats)

    def active_sessions(self) -> int:
        return len(self._sessions)
