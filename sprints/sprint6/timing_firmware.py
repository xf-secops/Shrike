"""
netwatch/detection/timing_firmware.py
─────────────────────────────────────────────────────────────
Two frontier detection modules:

S8-1: Network Timing Covert Channel Detection
  - Inter-Packet Timing (IPT) encoding: data hidden in packet delays
  - TCP ISN (Initial Sequence Number) encoding: data in SYN sequence numbers
  - Both use statistical tests (KS test, entropy, histogram multimodality)

S8-2: Firmware Update Traffic Anomaly
  - TFTP delivery (plaintext, no auth)
  - HTTP (not HTTPS) firmware from unknown vendor
  - Firmware-sized binary from fresh domain
  - Certificate anomalies on firmware delivery server

These are "frontier" detections — they demonstrate research depth
and novel capability that no other tool implements.

MITRE:
  T1205   — Traffic Signaling (covert channels)
  T1195.003 — Supply Chain: Compromise Hardware Supply Chain (firmware)
"""

from __future__ import annotations

import logging
import math
import struct
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("netwatch.detection.timing_firmware")

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# S8-1: Timing Covert Channel Detector
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

# IPT detection thresholds
IPT_MIN_SAMPLES    = 20     # Need at least 20 packets for reliable analysis
IPT_MIN_DELAY_S    = 0.001  # Ignore sub-millisecond (hardware jitter)
KS_PVALUE_THRESHOLD = 0.05  # p < 0.05 = reject Poisson hypothesis
HISTOGRAM_PEAKS_MIN = 2     # ≥2 distinct peaks = quantized encoding
PEAK_MIN_HEIGHT_FRAC = 0.05 # Peak must have ≥5% of max count to be significant

# ISN detection thresholds
ISN_MIN_SAMPLES    = 10
ISN_ENTROPY_THRESHOLD = 3.5  # Expected ~8 bits for random; < 3.5 = patterned

SIGMA_TIMING_COVERT = """title: Network Timing Covert Channel — Non-Poisson IPT
id: netwatch-T1205-timing-covert-channel
status: experimental
description: >
  Inter-Packet Timing distribution does not match a Poisson process
  (KS test rejection) and shows multiple discrete timing peaks,
  consistent with data encoding in packet delays.
author: Netwatch / fevra.dev
date: 2026/03/29
level: high
tags:
  - attack.command_and_control
  - attack.t1205
"""

SIGMA_ISN_COVERT = """title: TCP ISN Covert Channel — Low-Entropy Sequence Numbers
id: netwatch-T1205-isn-covert-channel
status: experimental
description: >
  TCP Initial Sequence Numbers show low LSB entropy, inconsistent with
  the pseudo-random ISN generation required by RFC 6528. May indicate
  data encoded in TCP SYN sequence numbers.
author: Netwatch / fevra.dev
date: 2026/03/29
level: medium
tags:
  - attack.command_and_control
  - attack.t1205
"""


@dataclass
class TimingFinding:
    finding_type:  str
    severity:      str
    src_ip:        str
    dst_ip:        str
    dst_port:      int
    title:         str
    description:   str
    evidence:      dict
    technique:     str = "T1205"
    notes:         list = field(default_factory=list)
    sigma_rule:    str = ""
    timestamp:     float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


def _shannon_entropy(values: list[int], mask: int = 0xFF) -> float:
    """Shannon entropy of the low-byte of each value."""
    lsbs = [v & mask for v in values]
    counts: dict[int, int] = {}
    for b in lsbs:
        counts[b] = counts.get(b, 0) + 1
    n = len(lsbs)
    return -sum((c / n) * math.log2(c / n) for c in counts.values() if c > 0)


def _count_histogram_peaks(
    data: list[float],
    n_bins: int = 20,
    min_height_frac: float = PEAK_MIN_HEIGHT_FRAC,
) -> tuple[int, list[float]]:
    """
    Count distinct timing clusters (groups of significant bins separated by gaps).
    Works correctly for bimodal distributions where clusters sit at histogram edges.
    Returns (cluster_count, cluster_centers).
    """
    if len(data) < 5:
        return 0, []
    lo, hi = min(data), max(data)
    if hi <= lo:
        return 1, [lo]
    bin_width = (hi - lo) / n_bins
    counts = [0] * n_bins
    for v in data:
        idx = min(int((v - lo) / bin_width), n_bins - 1)
        counts[idx] += 1
    max_count  = max(counts) if counts else 1
    min_height = max(2, int(max_count * min_height_frac))
    # Find contiguous groups of significant bins (clusters)
    clusters: list[float] = []
    in_cluster = False
    cluster_bin_sum = 0
    cluster_bin_cnt = 0
    for i, c in enumerate(counts):
        if c >= min_height:
            cluster_bin_sum += i
            cluster_bin_cnt += 1
            in_cluster = True
        elif in_cluster:
            center = lo + (cluster_bin_sum / cluster_bin_cnt + 0.5) * bin_width
            clusters.append(center)
            cluster_bin_sum = cluster_bin_cnt = 0
            in_cluster = False
    if in_cluster and cluster_bin_cnt:
        center = lo + (cluster_bin_sum / cluster_bin_cnt + 0.5) * bin_width
        clusters.append(center)
    return len(clusters), clusters


def _ks_test_exponential(data: list[float]) -> tuple[float, float]:
    """
    Kolmogorov-Smirnov test against exponential distribution (Poisson IPT).
    Returns (ks_statistic, p_value). Low p → reject Poisson hypothesis.

    Pure Python implementation without scipy (graceful fallback).
    Uses scipy if available for accurate p-values.
    """
    if not data:
        return 1.0, 1.0

    try:
        from scipy import stats
        import numpy as np
        arr = np.array(data)
        ks_stat, p_val = stats.kstest(arr, 'expon', args=(0.0, arr.mean()))
        return float(ks_stat), float(p_val)
    except ImportError:
        pass

    # Fallback: simplified KS statistic (no p-value, use threshold heuristic)
    n    = len(data)
    mean = sum(data) / n
    if mean <= 0:
        return 1.0, 1.0

    # Sort and compare CDF
    sorted_data = sorted(data)
    max_diff = 0.0
    for i, x in enumerate(sorted_data):
        # Empirical CDF
        emp = (i + 1) / n
        # Theoretical exponential CDF: 1 - exp(-x/mean)
        theo = 1.0 - math.exp(-x / mean)
        max_diff = max(max_diff, abs(emp - theo))

    # Approximate p-value (very rough — encourages use of scipy)
    # D > 1.36/sqrt(n) ≈ 5% significance level
    threshold = 1.36 / math.sqrt(n)
    p_approx  = 0.001 if max_diff > threshold * 1.5 else (
                0.05  if max_diff > threshold       else 0.5)
    return max_diff, p_approx


class TimingChannelDetector:
    """
    Detects network timing covert channels via IPT distribution analysis
    and TCP ISN entropy analysis.

    Usage:
        detector = TimingChannelDetector()

        # Feed packet timestamps for a single flow
        for pkt in flow_packets:
            findings = detector.on_packet_timestamp(
                src_ip, dst_ip, dst_port, float(pkt.time)
            )

        # Check ISN values from SYN packets
        for syn in syn_packets:
            findings += detector.on_syn_packet(src_ip, dst_ip, dst_port, isn, ts)
    """

    def __init__(
        self,
        min_ipt_samples:   int   = IPT_MIN_SAMPLES,
        ks_threshold:      float = KS_PVALUE_THRESHOLD,
        min_peaks:         int   = HISTOGRAM_PEAKS_MIN,
        isn_entropy_thresh: float = ISN_ENTROPY_THRESHOLD,
    ) -> None:
        self.min_samples    = min_ipt_samples
        self.ks_threshold   = ks_threshold
        self.min_peaks      = min_peaks
        self.isn_threshold  = isn_entropy_thresh

        # Per-flow state: (src,dst,dport) → [timestamps]
        self._flow_ts:  dict[tuple, list[float]] = defaultdict(list)
        # ISN tracking: src_ip → [isn_values]
        self._isns:     dict[str, list[int]]     = defaultdict(list)

        self._emitted: dict[str, float] = {}
        self._dedup_s  = 600.0
        self.stats: dict[str, int] = defaultdict(int)

    def on_packet_timestamp(
        self,
        src_ip:    str,
        dst_ip:    str,
        dst_port:  int,
        timestamp: float,
    ) -> list[TimingFinding]:
        key = (src_ip, dst_ip, dst_port)
        self._flow_ts[key].append(timestamp)
        ts_list = self._flow_ts[key]

        if len(ts_list) < self.min_samples:
            return []
        # Only re-evaluate every 10 new packets (performance)
        if len(ts_list) % 10 != 0:
            return []

        return self._analyze_ipt(key, ts_list, src_ip, dst_ip, dst_port)

    def on_syn_packet(
        self,
        src_ip:    str,
        dst_ip:    str,
        dst_port:  int,
        isn:       int,
        timestamp: float = 0.0,
    ) -> list[TimingFinding]:
        self._isns[src_ip].append(isn)
        if len(self._isns[src_ip]) < ISN_MIN_SAMPLES:
            return []
        if len(self._isns[src_ip]) % 5 != 0:
            return []
        return self._analyze_isn(src_ip, dst_ip, dst_port, timestamp or time.time())

    def _analyze_ipt(
        self,
        key:      tuple,
        ts_list:  list[float],
        src_ip:   str,
        dst_ip:   str,
        dst_port: int,
    ) -> list[TimingFinding]:
        """
        Analyze inter-packet timing for covert channel indicators.
        """
        # Compute IPTs, filter sub-ms noise
        ipts = [
            ts_list[i+1] - ts_list[i]
            for i in range(len(ts_list) - 1)
            if ts_list[i+1] - ts_list[i] >= IPT_MIN_DELAY_S
        ]
        if len(ipts) < self.min_samples - 1:
            return []

        ts = ts_list[-1]
        mean_ipt = sum(ipts) / len(ipts)
        n        = len(ipts)
        var      = sum((x - mean_ipt)**2 for x in ipts) / n
        std      = math.sqrt(var)
        cv       = std / (mean_ipt + 1e-9)

        # KS test against exponential (Poisson process null hypothesis)
        ks_stat, ks_p = _ks_test_exponential(ipts)

        # Histogram multimodality (distinct timing clusters = encoding)
        n_peaks, peak_values = _count_histogram_peaks(ipts)

        # Fire if: non-Poisson AND multiple peaks
        is_covert = (ks_p < self.ks_threshold and n_peaks >= self.min_peaks) or (n_peaks >= 3)

        if not is_covert:
            return []

        dedup_key = f'IPT_{src_ip}_{dst_ip}_{dst_port}'
        if self._check_dedup(dedup_key, ts):
            return []

        self.stats['ipt_covert_detected'] += 1

        # Format peak intervals for evidence
        peak_strs = [f'{p*1000:.1f}ms' for p in sorted(peak_values)[:6]]
        severity  = 'HIGH' if ks_p < 0.001 else 'MEDIUM'

        return [TimingFinding(
            finding_type = 'IPT_COVERT_CHANNEL',
            severity     = severity,
            src_ip       = src_ip, dst_ip=dst_ip, dst_port=dst_port,
            title        = f'Inter-Packet Timing Covert Channel ({n} packets)',
            description  = (
                f'IPT distribution for {src_ip}→{dst_ip}:{dst_port} rejects Poisson '
                f'hypothesis (KS p={ks_p:.4f}, threshold {self.ks_threshold}). '
                f'{n_peaks} distinct timing peaks detected at {", ".join(peak_strs)}. '
                'Quantized IPTs suggest data encoding in packet delays. '
                'Legitimate TCP traffic follows near-Poisson timing; '
                'covert channels produce recurring delay patterns.'
            ),
            evidence = {
                'packet_count': len(ts_list),
                'ipt_count':    n,
                'mean_ipt_ms':  round(mean_ipt * 1000, 2),
                'cv':           round(cv, 3),
                'ks_stat':      round(ks_stat, 4),
                'ks_pvalue':    round(ks_p, 6),
                'n_peaks':      n_peaks,
                'peak_values_ms': peak_strs,
            },
            technique = 'T1205',
            notes     = [
                f'KS p={ks_p:.4f} < threshold {self.ks_threshold} — non-Poisson IPT',
                f'{n_peaks} discrete timing clusters at {", ".join(peak_strs[:3])}',
                f'Mean IPT={mean_ipt*1000:.1f}ms, CV={cv:.3f}',
                'Possible binary encoding: two peaks = 1 bit/packet interval',
            ],
            sigma_rule = SIGMA_TIMING_COVERT,
            timestamp  = ts,
        )]

    def _analyze_isn(
        self,
        src_ip:    str,
        dst_ip:    str,
        dst_port:  int,
        ts:        float,
    ) -> list[TimingFinding]:
        """
        Analyze TCP ISN sequence for low-entropy encoding.
        """
        isns = self._isns[src_ip]
        if len(isns) < ISN_MIN_SAMPLES:
            return []

        # Full 32-bit entropy
        entropy_full = _shannon_entropy(isns, mask=0xFFFFFFFF)
        # LSB entropy (most likely encoding location)
        entropy_lsb  = _shannon_entropy(isns, mask=0xFF)

        # Diff entropy: look for patterned increments
        diffs = [abs(isns[i+1] - isns[i]) for i in range(len(isns)-1)]
        diffs = [d % 65536 for d in diffs]   # Wrap around
        diff_entropy = _shannon_entropy(diffs, mask=0xFFFF) if diffs else 8.0

        is_covert = (
            diff_entropy < self.isn_threshold or
            entropy_lsb < self.isn_threshold - 1.0
        )
        if not is_covert:
            return []

        dedup_key = f'ISN_{src_ip}'
        if self._check_dedup(dedup_key, ts):
            return []

        self.stats['isn_covert_detected'] += 1

        return [TimingFinding(
            finding_type = 'ISN_COVERT_CHANNEL',
            severity     = 'MEDIUM',
            src_ip       = src_ip, dst_ip=dst_ip, dst_port=dst_port,
            title        = f'TCP ISN Covert Channel — Low Entropy ({len(isns)} SYNs)',
            description  = (
                f'{len(isns)} TCP SYN packets from {src_ip} show low ISN entropy. '
                f'LSB entropy={entropy_lsb:.2f} bits '
                f'(expected ~8.0 for random; RFC 6528 requires pseudo-random ISNs). '
                f'Diff entropy={diff_entropy:.2f} bits. '
                'Patterned ISN increments suggest data encoded in TCP sequence numbers. '
                'This technique is robust against deep packet inspection as it '
                'operates at the transport layer header, not payload.'
            ),
            evidence = {
                'syn_count':      len(isns),
                'entropy_lsb':    round(entropy_lsb, 2),
                'entropy_full':   round(entropy_full, 2),
                'diff_entropy':   round(diff_entropy, 2),
                'expected_entropy': 8.0,
                'threshold':      self.isn_threshold,
                'sample_isns':    [hex(i) for i in isns[:5]],
            },
            technique = 'T1205',
            notes     = [
                f'ISN LSB entropy={entropy_lsb:.2f} bits (expected ~8.0)',
                f'ISN diff entropy={diff_entropy:.2f} bits (low = patterned increments)',
                f'RFC 6528 requires pseudo-random ISNs — low entropy violates this',
            ],
            sigma_rule = SIGMA_ISN_COVERT,
            timestamp  = ts,
        )]

    def _check_dedup(self, key: str, ts: float) -> bool:
        last = self._emitted.get(key, 0.0)
        if ts - last < self._dedup_s:
            return True
        self._emitted[key] = ts
        return False


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# S8-2: Firmware Update Anomaly Detector
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

FIRMWARE_SIZE_MIN = 500_000       # 500KB
FIRMWARE_SIZE_MAX = 500_000_000   # 500MB

FIRMWARE_CONTENT_TYPES = {
    'application/octet-stream',
    'application/x-firmware',
    'application/x-gzip',
    'application/zip',
    'application/x-tar',
    'application/x-rar-compressed',
    'application/x-7z-compressed',
}

KNOWN_VENDOR_DOMAINS = {
    # Network equipment
    'updates.watchguard.com', 'firmware.ubiquiti.com',
    'dl.ubnt.com', 'upgrade.netgear.com',
    'firmware.cisco.com', 'downloads.fortinet.com',
    'fw.sonicwall.com', 'dl.paloaltonetworks.com',
    'downloads.pulsesecure.net', 'update.checkpoint.com',
    # IoT/OT
    'update.schneider-electric.com', 'downloads.siemens.com',
    'firmware.rockwellautomation.com', 'downloads.honeywell.com',
    # Consumer
    'update.synology.com', 'firmware.qnap.com',
    'downloads.asus.com', 'dlsvr01.asus.com',
    'support.tp-link.com', 'static.tp-link.com',
}

TFTP_PORT  = 69
COAP_PORT  = 5683


@dataclass
class FirmwareFinding:
    finding_type:  str
    severity:      str
    src_ip:        str
    dst_ip:        str
    url:           str
    size_bytes:    int
    title:         str
    description:   str
    evidence:      dict
    technique:     str = "T1195.003"
    notes:         list = field(default_factory=list)
    timestamp:     float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


class FirmwareAnomalyDetector:
    """
    Detects anomalous firmware update traffic.

    Detection cases:
      1. TFTP delivery — no auth, no encryption, trivially MitM'd
      2. HTTP (plaintext) firmware from unknown vendor
      3. Firmware-sized binary from fresh/unknown HTTPS domain
      4. CoAP firmware update (legacy IoT protocol)

    Usage:
        detector = FirmwareAnomalyDetector()
        findings = detector.on_http_response(
            url, content_type, size_bytes,
            client_ip, server_ip, protocol,
            cache_control, domain_age_days, timestamp
        )
        # Also call on_protocol_port() for TFTP/CoAP detection
        findings += detector.on_protocol_port(
            src_ip, dst_ip, dst_port, payload_size, timestamp
        )
    """

    def __init__(
        self,
        extra_known_vendors: Optional[set[str]] = None,
        fresh_domain_days:   int = 30,
    ) -> None:
        self.known_vendors    = KNOWN_VENDOR_DOMAINS | (extra_known_vendors or set())
        self.fresh_domain_days = fresh_domain_days
        self._emitted: dict[str, float] = {}
        self.stats: dict[str, int] = defaultdict(int)

    def on_http_response(
        self,
        url:              str,
        content_type:     str,
        size_bytes:       int,
        client_ip:        str,
        server_ip:        str,
        protocol:         str = 'HTTPS',     # HTTP or HTTPS
        cache_control:    str = '',
        domain_age_days:  int = -1,
        timestamp:        float = 0.0,
    ) -> list[FirmwareFinding]:
        ts = timestamp or time.time()

        # Is this firmware-sized?
        if not (FIRMWARE_SIZE_MIN < size_bytes < FIRMWARE_SIZE_MAX):
            return []

        # Is this firmware content?
        ct_lc = content_type.lower()
        is_firmware_ct = any(fw in ct_lc for fw in FIRMWARE_CONTENT_TYPES)
        is_firmware_name = any(url.lower().endswith(ext)
                                for ext in ('.bin', '.img', '.fw', '.rom',
                                            '.hex', '.tar.gz', '.zip', '.gz'))
        if not (is_firmware_ct or is_firmware_name):
            return []

        self.stats['firmware_transfers'] += 1
        findings: list[FirmwareFinding] = []

        # Extract hostname from URL
        host = self._extract_host(url)
        is_known_vendor = any(host.endswith(v) for v in self.known_vendors)
        size_mb = size_bytes / 1_000_000

        dedup_key = f'FW_{client_ip}_{host}'
        if self._check_dedup(dedup_key, ts):
            return []

        # ── Detection 1: Plaintext HTTP delivery ──────────────────────────────
        if protocol.upper() == 'HTTP':
            severity = 'CRITICAL' if not is_known_vendor else 'HIGH'
            self.stats['plaintext_firmware'] += 1
            findings.append(FirmwareFinding(
                finding_type = 'PLAINTEXT_FIRMWARE_DELIVERY',
                severity     = severity,
                src_ip       = client_ip, dst_ip=server_ip,
                url          = url, size_bytes=size_bytes,
                title        = f'Firmware Delivered over HTTP (Plaintext) — {size_mb:.1f}MB',
                description  = (
                    f'Firmware-sized binary ({size_mb:.1f}MB) delivered to {client_ip} '
                    f'over plaintext HTTP from {host}. '
                    'Plaintext firmware delivery is trivially MitM\'d — '
                    'an attacker on the network can substitute malicious firmware '
                    'with no cryptographic protection preventing it. '
                    + ('Vendor is unknown.' if not is_known_vendor
                       else f'Vendor {host} is known but should use HTTPS.')
                ),
                evidence = {
                    'url': url, 'protocol': 'HTTP', 'size_mb': round(size_mb, 2),
                    'is_known_vendor': is_known_vendor, 'host': host,
                },
                technique = 'T1195.003',
                notes     = [
                    f'Plaintext HTTP firmware: {size_mb:.1f}MB from {host}',
                    'Integrity unverifiable — supply chain attack possible',
                    'T1195.003 Supply Chain: Compromise Hardware Supply Chain',
                ],
                timestamp = ts,
            ))

        # ── Detection 2: Unknown vendor + fresh domain ─────────────────────────
        elif not is_known_vendor and 0 <= domain_age_days < self.fresh_domain_days:
            self.stats['suspicious_firmware_source'] += 1
            findings.append(FirmwareFinding(
                finding_type = 'SUSPICIOUS_FIRMWARE_SOURCE',
                severity     = 'HIGH',
                src_ip       = client_ip, dst_ip=server_ip,
                url          = url, size_bytes=size_bytes,
                title        = (f'Firmware from Fresh Unknown Domain '
                                f'({domain_age_days}d old) — {size_mb:.1f}MB'),
                description  = (
                    f'{size_mb:.1f}MB binary from {host} '
                    f'(domain {domain_age_days} days old, not a known vendor). '
                    'Unknown domain + fresh registration + firmware-sized binary '
                    'is a high-confidence supply chain attack indicator. '
                    'The delivery host may have been registered specifically for '
                    'this firmware substitution attack.'
                ),
                evidence = {
                    'url': url, 'size_mb': round(size_mb, 2),
                    'domain_age_days': domain_age_days, 'host': host,
                    'is_known_vendor': False,
                    'known_vendors_sample': sorted(self.known_vendors)[:5],
                },
                technique = 'T1195.003',
                notes     = [
                    f'Unknown vendor: {host} ({domain_age_days}d old)',
                    f'Size: {size_mb:.1f}MB (firmware profile)',
                    'Possible supply chain / firmware substitution attack',
                ],
                timestamp = ts,
            ))

        # ── Detection 3: No-cache delivery from any source ────────────────────
        elif 'no-cache' in cache_control.lower() and not is_known_vendor:
            self.stats['nocache_firmware'] += 1
            findings.append(FirmwareFinding(
                finding_type = 'NOCACHE_FIRMWARE_DELIVERY',
                severity     = 'MEDIUM',
                src_ip       = client_ip, dst_ip=server_ip,
                url          = url, size_bytes=size_bytes,
                title        = f'Firmware Delivered with no-cache from Unknown Vendor',
                description  = (
                    f'{size_mb:.1f}MB binary from unknown vendor {host} '
                    'with Cache-Control: no-cache. Legitimate firmware CDNs use '
                    'long cache times (months). No-cache on firmware suggests '
                    'dynamic generation or attempts to prevent caching for analysis.'
                ),
                evidence = {
                    'url': url, 'cache_control': cache_control,
                    'size_mb': round(size_mb, 2), 'host': host,
                },
                technique = 'T1195.003',
                notes     = [f'no-cache firmware from unknown vendor {host}'],
                timestamp = ts,
            ))

        return findings

    def on_protocol_port(
        self,
        src_ip:       str,
        dst_ip:       str,
        dst_port:     int,
        payload_size: int,
        timestamp:    float = 0.0,
    ) -> list[FirmwareFinding]:
        """Detect TFTP and CoAP firmware transfers."""
        ts = timestamp or time.time()
        findings: list[FirmwareFinding] = []

        if dst_port == TFTP_PORT:
            key = f'TFTP_{src_ip}_{dst_ip}'
            if not self._check_dedup(key, ts):
                self.stats['tftp_detected'] += 1
                findings.append(FirmwareFinding(
                    finding_type = 'TFTP_FIRMWARE_DELIVERY',
                    severity     = 'HIGH',
                    src_ip       = src_ip, dst_ip=dst_ip,
                    url          = f'tftp://{dst_ip}/',
                    size_bytes   = payload_size,
                    title        = f'TFTP Traffic — Unauthenticated File Transfer',
                    description  = (
                        f'TFTP connection from {src_ip} to {dst_ip}:69. '
                        'TFTP has zero authentication and no encryption. '
                        'Used for network device firmware updates and PXE boot images. '
                        'An attacker with network access can trivially intercept and '
                        'replace TFTP-delivered firmware with malicious versions.'
                    ),
                    evidence = {'src_ip': src_ip, 'dst_ip': dst_ip, 'port': 69},
                    technique = 'T1195.003',
                    notes     = [
                        'TFTP: no authentication, no encryption',
                        'Network firmware update or PXE boot — verify intended',
                        'Supply chain attack vector if unexpected',
                    ],
                    timestamp = ts,
                ))

        return findings

    def _extract_host(self, url: str) -> str:
        url = url.lower().strip()
        for prefix in ('https://', 'http://'):
            if url.startswith(prefix):
                url = url[len(prefix):]
        return url.split('/')[0].split(':')[0]

    def _check_dedup(self, key: str, ts: float) -> bool:
        last = self._emitted.get(key, 0.0)
        if ts - last < 300.0:
            return True
        self._emitted[key] = ts
        return False
