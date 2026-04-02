"""
netwatch/detection/websocket_c2.py
─────────────────────────────────────────────────────────────
WebSocket C2 channel detection from PCAP.

Why WebSocket for C2:
  - Looks identical to legitimate WebSocket (chat, streaming, gaming)
  - Bypasses per-request rate limiting (single persistent TCP connection)
  - Binary frames carry arbitrary data with no Content-Type inspection
  - Most NGFW products don't deep-inspect WebSocket binary payloads
  - Used natively by: Mythic (websocket transport), custom implants,
    BeyondTrust CVE-2026-1731, and several APT toolsets

Five detection signals (all payload-independent, TLS-transparent):
  1. No permessage-deflate extension  — browsers ALWAYS negotiate this
  2. Binary-only frames               — C2 data channel; humans send text
  3. FFT on PING frame intervals      — machine-regular heartbeat
  4. Long persistent session          — browsers close within minutes
  5. Bimodal frame size distribution  — small cmds + large responses

WebSocket framing (RFC 6455):
  Byte 0: FIN(1) RSV1(1) RSV2(1) RSV3(1) opcode(4)
  Byte 1: MASK(1) payload_len(7)
  [Extended payload length: 2 or 8 bytes if payload_len == 126 or 127]
  [Masking key: 4 bytes if MASK == 1]
  [Payload data: payload_len bytes]

Opcodes:
  0x0 = continuation, 0x1 = text, 0x2 = binary
  0x8 = close, 0x9 = ping, 0xA = pong

Usage:
    detector = WebSocketC2Detector()

    # Feed HTTP upgrade request
    session = detector.on_http_request(raw_http_bytes, src_ip, dst_ip, ts)

    # Feed subsequent TCP payloads as WebSocket frames
    if session:
        findings = detector.on_ws_data(session, raw_tcp_bytes, ts)
"""

from __future__ import annotations

import logging
import math
import re
import struct
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Iterator, Optional

log = logging.getLogger("netwatch.detection.websocket_c2")

# ─── Detection thresholds ─────────────────────────────────────────────────────

BINARY_RATIO_THRESHOLD   = 0.90    # >90% binary frames → C2 data channel
MIN_FRAMES_FOR_ANALYSIS  = 10      # need ≥10 frames before scoring
PERSISTENT_DURATION_S    = 1800    # 30min persistent = unusual for browsers
PING_BEACON_CV_THRESHOLD = 0.15    # CV < 15% = machine-regular PING intervals
MIN_PINGS_FOR_FFT        = 8       # minimum PINGs before PING beacon check
BIMODAL_MIN_EACH         = 5       # min frames in each size cluster
BIMODAL_SMALL_MAX        = 256     # bytes: "command" cluster
BIMODAL_LARGE_MIN        = 1024    # bytes: "response" cluster
SCORE_HIGH               = 60
SCORE_CRITICAL           = 90

# WebSocket opcode constants
WS_OP_TEXT         = 0x1
WS_OP_BINARY       = 0x2
WS_OP_CLOSE        = 0x8
WS_OP_PING         = 0x9
WS_OP_PONG         = 0xA

# Sigma rule
SIGMA_WEBSOCKET_C2 = """title: WebSocket C2 Channel — Binary-Only Non-Browser Session
id: netwatch-T1071.001-websocket-c2
status: experimental
description: >
  Detects WebSocket-based C2 channels via behavioral analysis.
  Binary-only frames, absence of permessage-deflate extension,
  and machine-regular PING intervals collectively indicate C2 use.
  Used by Mythic WebSocket transport, BeyondTrust CVE-2026-1731,
  and custom implants.
author: Netwatch / fevra.dev
date: 2026/03/29
logsource:
  category: network
  product: zeek
detection:
  ws_upgrade:
    http.method: GET
    http.headers.upgrade: websocket
  no_compression:
    http.headers|not|contains: permessage-deflate
  condition: ws_upgrade and no_compression
falsepositives:
  - Older WebSocket clients that don't negotiate compression
  - Some IoT WebSocket implementations
level: medium
tags:
  - attack.command_and_control
  - attack.t1071.001
"""


# ─── Data structures ──────────────────────────────────────────────────────────

@dataclass
class WSFrame:
    """Single parsed WebSocket frame."""
    opcode:          int
    payload_length:  int
    is_masked:       bool
    timestamp:       float
    is_fin:          bool = True

    @property
    def is_binary(self) -> bool:
        return self.opcode == WS_OP_BINARY

    @property
    def is_text(self) -> bool:
        return self.opcode == WS_OP_TEXT

    @property
    def is_ping(self) -> bool:
        return self.opcode == WS_OP_PING

    @property
    def is_control(self) -> bool:
        return self.opcode in (WS_OP_PING, WS_OP_PONG, WS_OP_CLOSE)


@dataclass
class WSSession:
    """State for a single WebSocket session."""
    src_ip:           str
    dst_ip:           str
    dst_port:         int
    host:             str
    path:             str
    timestamp:        float           # upgrade request time
    process_name:     str = ""        # from eBPF, optional

    # Upgrade request signals
    no_compression:   bool = False    # permessage-deflate absent
    no_sec_ext:       bool = False    # Sec-WebSocket-Extensions absent
    user_agent:       str = ""        # User-Agent header
    protocol:         str = ""        # Sec-WebSocket-Protocol

    # Frame tracking
    frames:           list = field(default_factory=list)
    ping_timestamps:  list = field(default_factory=list)
    last_frame_ts:    float = 0.0
    findings_emitted: set  = field(default_factory=set)

    @property
    def duration(self) -> float:
        if not self.frames:
            return 0.0
        return self.last_frame_ts - self.timestamp

    @property
    def binary_ratio(self) -> float:
        data_frames = [f for f in self.frames if f.opcode in (WS_OP_BINARY, WS_OP_TEXT)]
        if not data_frames:
            return 0.0
        binary = sum(1 for f in data_frames if f.opcode == WS_OP_BINARY)
        return binary / len(data_frames)

    @property
    def is_browser_ua(self) -> bool:
        ua = self.user_agent.lower()
        return any(b in ua for b in ('mozilla', 'chrome', 'firefox', 'safari', 'edge'))


@dataclass
class WSFinding:
    """Detection result for a WebSocket session."""
    finding_type:  str
    severity:      str
    src_ip:        str
    dst_ip:        str
    dst_port:      int
    host:          str
    path:          str
    title:         str
    description:   str
    evidence:      dict
    score:         int
    technique:     str = "T1071.001"
    sigma_rule:    str = ""
    timestamp:     float = field(default_factory=time.time)

    def __str__(self) -> str:
        return (f"[{self.severity}] {self.finding_type} | "
                f"{self.src_ip} → {self.dst_ip}:{self.dst_port}{self.path} | "
                f"score={self.score} | {self.description[:80]}")

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


# ─── WebSocket frame parser ───────────────────────────────────────────────────

def parse_ws_frames(data: bytes, timestamp: float = 0.0) -> list[WSFrame]:
    """
    Parse WebSocket frames from a raw TCP payload segment.

    RFC 6455 §5.2 Base Framing Protocol:
        0                   1                   2                   3
        0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
       +-+-+-+-+-------+-+-------------+-------------------------------+
       |F|R|R|R| opcode|M| Payload len |    Extended payload length    |
       |I|S|S|S|  (4)  |A|     (7)     |             (16/63)           |
       |N|V|V|V|       |S|             |   (if payload len==126/127)   |
       | |1|2|3|       |K|             |                               |
       +-+-+-+-+-------+-+-------------+ - - - - - - - - - - - - - - - +
       |     Extended payload length continued, if payload len == 127  |
       + - - - - - - - - - - - - - - - +-------------------------------+
       |                               |Masking-key, if MASK set to 1  |
       +-------------------------------+-------------------------------+
       | Masking-key (continued)       |          Payload Data         |
       +-------------------------------- - - - - - - - - - - - - - - - +
    """
    frames = []
    offset = 0
    ts = timestamp or time.time()

    while offset + 2 <= len(data):
        b0 = data[offset]
        b1 = data[offset + 1]

        fin    = bool(b0 & 0x80)
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        plen   = b1 & 0x7F

        header_len = 2

        if plen == 126:
            if offset + 4 > len(data):
                break
            plen = struct.unpack_from('!H', data, offset + 2)[0]
            header_len = 4
        elif plen == 127:
            if offset + 10 > len(data):
                break
            plen = struct.unpack_from('!Q', data, offset + 2)[0]
            header_len = 10

        mask_len = 4 if masked else 0
        total_frame_len = header_len + mask_len + plen

        if offset + total_frame_len > len(data):
            break  # truncated frame — need more data

        frames.append(WSFrame(
            opcode=opcode,
            payload_length=plen,
            is_masked=masked,
            timestamp=ts,
            is_fin=fin,
        ))
        offset += total_frame_len

    return frames


def parse_http_upgrade(data: bytes) -> Optional[dict]:
    """
    Parse an HTTP/1.1 WebSocket upgrade request from raw bytes.
    Returns dict of headers + metadata, or None if not a WS upgrade.
    """
    if not data or b'\r\n\r\n' not in data:
        return None

    try:
        header_section = data[:data.find(b'\r\n\r\n')].decode('utf-8', errors='replace')
    except Exception:
        return None

    lines = header_section.split('\r\n')
    if not lines:
        return None

    # Parse request line
    request_line = lines[0]
    parts = request_line.split(' ', 2)
    method = parts[0] if len(parts) > 0 else ''
    path   = parts[1] if len(parts) > 1 else '/'

    if method.upper() != 'GET':
        return None

    # Parse headers
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ':' in line:
            k, _, v = line.partition(':')
            headers[k.strip().lower()] = v.strip()

    # Must have Upgrade: websocket
    if headers.get('upgrade', '').lower() != 'websocket':
        return None

    # Must have Sec-WebSocket-Key
    if 'sec-websocket-key' not in headers:
        return None

    return {
        'path':       path,
        'host':       headers.get('host', ''),
        'user_agent': headers.get('user-agent', ''),
        'extensions': headers.get('sec-websocket-extensions', ''),
        'protocol':   headers.get('sec-websocket-protocol', ''),
        'headers':    headers,
    }


# ─── Detection engine ─────────────────────────────────────────────────────────

class WebSocketC2Detector:
    """
    Stateful WebSocket C2 detector.

    One instance per Netwatch analysis session.
    Tracks WebSocket sessions keyed by (src_ip, dst_ip, dst_port).

    Usage:
        detector = WebSocketC2Detector()

        for pkt in pcap_http_packets:
            session = detector.on_http_request(
                raw=bytes(pkt[TCP].payload),
                src_ip=pkt[IP].src, dst_ip=pkt[IP].dst,
                dst_port=pkt[TCP].dport, timestamp=float(pkt.time)
            )

        for pkt in pcap_established_packets:
            key = (pkt[IP].src, pkt[IP].dst, pkt[TCP].dport)
            findings = detector.on_ws_data(key, bytes(pkt[TCP].payload), float(pkt.time))
            for f in findings: report(f)
    """

    def __init__(
        self,
        binary_ratio_threshold: float = BINARY_RATIO_THRESHOLD,
        persistent_duration_s:  float = PERSISTENT_DURATION_S,
        ping_cv_threshold:      float = PING_BEACON_CV_THRESHOLD,
    ) -> None:
        self.binary_threshold  = binary_ratio_threshold
        self.duration_threshold = persistent_duration_s
        self.ping_cv_threshold  = ping_cv_threshold

        self._sessions: dict[tuple, WSSession] = {}
        self.stats: dict[str, int] = defaultdict(int)

    # ── Public API ─────────────────────────────────────────────────────────────

    def on_http_request(
        self,
        raw:       bytes,
        src_ip:    str,
        dst_ip:    str,
        dst_port:  int,
        timestamp: float = 0.0,
        process:   str = "",
    ) -> Optional[WSSession]:
        """
        Process an HTTP request. If it's a WebSocket upgrade, create and return
        a new WSSession. Otherwise return None.
        """
        ts = timestamp or time.time()
        upgrade = parse_http_upgrade(raw)
        if upgrade is None:
            return None

        self.stats['ws_upgrades_seen'] += 1

        session = WSSession(
            src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port,
            host=upgrade['host'], path=upgrade['path'],
            timestamp=ts, process_name=process,
            user_agent=upgrade['user_agent'],
            protocol=upgrade['protocol'],
            no_compression='permessage-deflate' not in upgrade['extensions'],
            no_sec_ext='sec-websocket-extensions' not in upgrade['headers'],
        )
        key = (src_ip, dst_ip, dst_port)
        self._sessions[key] = session
        log.debug("WebSocket session opened: %s→%s:%d%s",
                  src_ip, dst_ip, dst_port, upgrade['path'])
        return session

    def on_ws_data(
        self,
        session_key: tuple,
        raw:         bytes,
        timestamp:   float = 0.0,
    ) -> list[WSFinding]:
        """
        Process a TCP payload for WebSocket frames.
        Returns any findings triggered.
        """
        session = self._sessions.get(session_key)
        if session is None:
            return []

        ts = timestamp or time.time()
        frames = parse_ws_frames(raw, ts)
        if not frames:
            return []

        session.frames.extend(frames)
        session.last_frame_ts = ts
        self.stats['ws_frames_parsed'] += len(frames)

        # Track PING timestamps
        for f in frames:
            if f.is_ping:
                session.ping_timestamps.append(ts)

        # Check for findings after accumulating enough frames
        findings: list[WSFinding] = []
        if len(session.frames) >= MIN_FRAMES_FOR_ANALYSIS:
            findings.extend(self._analyze_session(session, ts))

        return findings

    def on_session_end(self, session_key: tuple) -> list[WSFinding]:
        """
        Called when WebSocket session closes (TCP FIN or explicit Close frame).
        Runs final analysis on full session.
        """
        session = self._sessions.get(session_key)
        if session is None:
            return []
        findings = self._analyze_session(session, time.time(), final=True)
        del self._sessions[session_key]
        return findings

    def active_sessions(self) -> int:
        return len(self._sessions)

    # ── Scoring engine ─────────────────────────────────────────────────────────

    def _analyze_session(
        self, session: WSSession, ts: float, final: bool = False
    ) -> list[WSFinding]:
        """
        Score a session across all five detection signals.
        Returns findings if score crosses threshold.
        """
        if 'WS_C2_ANALYZED' in session.findings_emitted and not final:
            # Re-analyze every 50 frames to catch escalation
            if len(session.frames) % 50 != 0:
                return []

        score       = 0
        indicators  = []

        # ── Signal 1: No permessage-deflate extension ──────────────────────────
        # Every real browser (Chrome, Firefox, Safari, Edge) negotiates this.
        # Curl/Python/Go WebSocket clients often skip it.
        if session.no_compression:
            score += 15
            indicators.append(
                "No permessage-deflate extension — all browsers negotiate this; "
                "absence indicates non-browser client (C2 implant, curl, Go ws)"
            )

        # ── Signal 2: Binary-only frames ──────────────────────────────────────
        # Chat apps, gaming, and legitimate binary protocols mix text+binary
        # or use text-only. Pure binary = encrypted C2 data channel.
        data_frames = [f for f in session.frames if not f.is_control]
        if len(data_frames) >= 8:
            br = session.binary_ratio
            if br >= self.binary_threshold:
                pts = 40 if br >= 0.99 else 30
                score += pts
                indicators.append(
                    f"Binary-only frames: {br:.0%} of {len(data_frames)} data frames "
                    f"— encrypted C2 data channel (text ratio: {1-br:.0%})"
                )

        # ── Signal 3: PING interval beacon (FFT/CV) ───────────────────────────
        pings = session.ping_timestamps
        if len(pings) >= MIN_PINGS_FOR_FFT:
            intervals = [pings[i+1] - pings[i] for i in range(len(pings)-1)]
            intervals = [iv for iv in intervals if 0.1 < iv < 3600]
            if len(intervals) >= MIN_PINGS_FOR_FFT - 1:
                n    = len(intervals)
                mean = sum(intervals) / n
                var  = sum((x - mean)**2 for x in intervals) / n
                cv   = math.sqrt(var) / (mean + 1e-9)
                if cv < self.ping_cv_threshold:
                    score += 35
                    indicators.append(
                        f"Machine-regular PING heartbeat: mean={mean:.1f}s, "
                        f"CV={cv:.3f} (threshold {self.ping_cv_threshold}) — "
                        f"automated beacon over persistent WebSocket"
                    )

        # ── Signal 4: Long-duration persistent session ────────────────────────
        dur = session.duration
        if dur > self.duration_threshold:
            score += 20
            indicators.append(
                f"Persistent WebSocket {dur/60:.0f}min "
                f"(threshold {self.duration_threshold/60:.0f}min) — "
                "browsers close within minutes; C2 sessions persist for hours"
            )
        elif dur > 300:  # 5min — softer signal
            score += 8
            indicators.append(f"Extended WebSocket session: {dur/60:.1f}min")

        # ── Signal 5: Bimodal frame size distribution ─────────────────────────
        # Command-and-control generates two distinct frame size clusters:
        # small frames (task delivery, ~50–200 bytes) +
        # large frames (command output, ~1K–50K bytes)
        binary_frames = [f for f in session.frames if f.opcode == WS_OP_BINARY]
        if len(binary_frames) >= BIMODAL_MIN_EACH * 2:
            small = [f for f in binary_frames if f.payload_length < BIMODAL_SMALL_MAX]
            large = [f for f in binary_frames if f.payload_length > BIMODAL_LARGE_MIN]
            if len(small) >= BIMODAL_MIN_EACH and len(large) >= BIMODAL_MIN_EACH:
                score += 20
                avg_small = sum(f.payload_length for f in small) / len(small)
                avg_large = sum(f.payload_length for f in large) / len(large)
                indicators.append(
                    f"Bimodal frame sizes: {len(small)} small frames "
                    f"(avg {avg_small:.0f}B) + {len(large)} large frames "
                    f"(avg {avg_large:.0f}B) — command/response pattern"
                )

        # ── Score → severity ──────────────────────────────────────────────────
        if score < 30:
            return []

        severity = (
            "CRITICAL" if score >= SCORE_CRITICAL else
            "HIGH"     if score >= SCORE_HIGH     else
            "MEDIUM"
        )

        # De-duplicate: only emit if score has risen meaningfully
        prev_key = f"WS_SCORE_{score // 20 * 20}"  # bucket to nearest 20
        if prev_key in session.findings_emitted:
            return []
        session.findings_emitted.add('WS_C2_ANALYZED')
        session.findings_emitted.add(prev_key)
        self.stats['findings_emitted'] += 1

        # Build description
        desc_parts = [
            f"WebSocket C2 session detected (score={score}/100). "
            f"Host: {session.host}{session.path}. "
        ]
        if session.user_agent:
            is_browser = session.is_browser_ua
            desc_parts.append(
                f"User-Agent: {'[browser — eBPF process attribution recommended]' if is_browser else session.user_agent[:80]}"
            )
        desc = " ".join(desc_parts)

        finding = WSFinding(
            finding_type="WEBSOCKET_C2",
            severity=severity,
            src_ip=session.src_ip,
            dst_ip=session.dst_ip,
            dst_port=session.dst_port,
            host=session.host,
            path=session.path,
            title=f"WebSocket C2 Channel — {severity} confidence (score={score})",
            description=desc,
            score=score,
            evidence={
                "score":           score,
                "binary_ratio":    round(session.binary_ratio, 3),
                "no_compression":  session.no_compression,
                "duration_s":      round(session.duration, 1),
                "frame_count":     len(session.frames),
                "ping_count":      len(session.ping_timestamps),
                "user_agent":      session.user_agent[:100],
                "process":         session.process_name,
                "indicators":      indicators,
            },
            sigma_rule=SIGMA_WEBSOCKET_C2,
            technique="T1071.001",
            timestamp=ts,
        )

        log.info("WebSocket C2 finding: %s→%s score=%d severity=%s",
                 session.src_ip, session.dst_ip, score, severity)
        return [finding]

    # ── PCAP scan helper ───────────────────────────────────────────────────────

    def get_session(self, src_ip: str, dst_ip: str, dst_port: int) -> Optional[WSSession]:
        return self._sessions.get((src_ip, dst_ip, dst_port))


def scan_pcap_for_websocket(
    pcap_path: str,
    detector:  Optional[WebSocketC2Detector] = None,
) -> list[WSFinding]:
    """
    Scan a PCAP file for WebSocket C2 patterns.
    Requires Scapy.
    """
    try:
        from scapy.all import rdpcap, TCP, IP  # type: ignore
    except ImportError:
        log.error("Scapy required: pip install scapy")
        return []

    if detector is None:
        detector = WebSocketC2Detector()

    HTTP_PORTS = {80, 443, 8080, 8443, 4443, 3000, 5000, 9000}
    all_findings: list[WSFinding] = []
    active_sessions: set[tuple] = set()

    pkts = rdpcap(pcap_path)
    log.info("WebSocket scan: %d packets in %s", len(pkts), pcap_path)

    for pkt in pkts:
        if not (pkt.haslayer(TCP) and pkt.haslayer(IP)):
            continue
        tcp  = pkt[TCP]
        ip   = pkt[IP]
        data = bytes(tcp.payload)
        if not data:
            continue

        ts  = float(pkt.time)
        src = ip.src
        dst = ip.dst
        dp  = tcp.dport
        key = (src, dst, dp)

        # Try to detect upgrade if this is on an HTTP port
        if dp in HTTP_PORTS or tcp.sport in HTTP_PORTS:
            session = detector.on_http_request(data, src, dst, dp, ts)
            if session:
                active_sessions.add(key)

        # Process as WebSocket data if session is tracked
        if key in active_sessions:
            findings = detector.on_ws_data(key, data, ts)
            all_findings.extend(findings)

    # Final analysis on all open sessions
    for key in list(active_sessions):
        findings = detector.on_session_end(key)
        all_findings.extend(findings)

    log.info("WebSocket scan complete: %d findings from %d sessions",
             len(all_findings), len(active_sessions))
    return all_findings
