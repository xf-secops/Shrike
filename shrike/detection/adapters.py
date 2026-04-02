"""Adapter layer: wraps existing detection modules as BaseDetector subclasses.

Each module was written standalone with its own API. These adapters normalize
them to the BaseDetector interface so the registry can run them uniformly.
"""

from __future__ import annotations

import logging
from shrike.detection.base import BaseDetector
from shrike.models import Finding, Severity, FlowRecord

log = logging.getLogger("shrike.detection.adapters")


class PortScanDetector(BaseDetector):
    """Detect SYN/NULL/XMAS port scans from flow patterns."""
    name = "port_scan"
    description = "Port scan detection (SYN, NULL, XMAS, UDP)"
    mitre_ids = ["T1046"]

    def __init__(self):
        self._connections: dict[str, set[int]] = {}

    def analyze_flow(self, flow: FlowRecord) -> list[Finding]:
        if flow.protocol != "TCP":
            return []
        # Track both directions since flow builder canonicalizes src/dst
        self._connections.setdefault(flow.src_ip, set()).add(flow.dst_port)
        self._connections.setdefault(flow.dst_ip, set()).add(flow.src_port)
        return []

    def finalize(self) -> list[Finding]:
        findings = []
        for src_ip, ports in self._connections.items():
            if len(ports) >= 20:
                findings.append(Finding(
                    detector=self.name,
                    finding_type="PORT_SCAN",
                    severity=Severity.HIGH,
                    src_ip=src_ip,
                    dst_ip="multiple",
                    src_port=0,
                    dst_port=0,
                    protocol="TCP",
                    description=f"Port scan: {len(ports)} unique ports from {src_ip}",
                    evidence={"port_count": len(ports), "sample_ports": sorted(list(ports))[:20]},
                    mitre_ids=self.mitre_ids,
                ))
        return findings


class ExfiltrationDetector(BaseDetector):
    """Detect data exfiltration via upload/download ratio anomaly."""
    name = "exfiltration"
    description = "Data exfiltration volume anomaly detection"
    mitre_ids = ["T1048"]

    def analyze_flow(self, flow: FlowRecord) -> list[Finding]:
        if flow.total_bytes < 100_000:
            return []
        if flow.bytes_rev == 0:
            return []
        upload_ratio = flow.bytes_fwd / max(flow.total_bytes, 1)
        if upload_ratio > 0.85 and flow.bytes_fwd > 500_000:
            return [Finding(
                detector=self.name,
                finding_type="HIGH_UPLOAD_RATIO",
                severity=Severity.HIGH,
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                src_port=flow.src_port,
                dst_port=flow.dst_port,
                protocol=flow.protocol,
                description=f"Potential exfil: {upload_ratio:.0%} upload ratio, {flow.bytes_fwd:,} bytes out",
                evidence={"upload_ratio": round(upload_ratio, 3), "bytes_out": flow.bytes_fwd},
                mitre_ids=self.mitre_ids,
                timestamp=flow.start_time,
            )]
        return []


class BeaconingDetector(BaseDetector):
    """Detect C2 beaconing via inter-arrival time regularity."""
    name = "beaconing"
    description = "C2 beacon detection via timing analysis"
    mitre_ids = ["T1071.001", "T1573"]

    def analyze_flow(self, flow: FlowRecord) -> list[Finding]:
        timestamps = flow.timestamps_fwd
        if len(timestamps) < 5:
            return []

        iats = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
        if not iats:
            return []

        mean_iat = sum(iats) / len(iats)
        if mean_iat == 0:
            return []

        variance = sum((t - mean_iat) ** 2 for t in iats) / len(iats)
        std_iat = variance ** 0.5
        cv = std_iat / mean_iat

        if cv < 0.15 and len(timestamps) >= 10 and mean_iat > 1.0:
            return [Finding(
                detector=self.name,
                finding_type="REGULAR_BEACON",
                severity=Severity.CRITICAL,
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                src_port=flow.src_port,
                dst_port=flow.dst_port,
                protocol=flow.protocol,
                description=f"C2 beacon: {mean_iat:.1f}s interval, CV={cv:.3f} ({len(timestamps)} callbacks)",
                evidence={"mean_interval": round(mean_iat, 2), "cv": round(cv, 4),
                          "callbacks": len(timestamps)},
                mitre_ids=self.mitre_ids,
                timestamp=flow.start_time,
            )]
        return []


def get_all_detectors() -> list[BaseDetector]:
    """Return all available detector instances."""
    return [
        PortScanDetector(),
        ExfiltrationDetector(),
        BeaconingDetector(),
    ]
