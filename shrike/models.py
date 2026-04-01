"""Shared data models for all Shrike modules."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field, asdict
from typing import Optional


class Severity(enum.IntEnum):
    """Finding severity levels, ordered for comparison."""
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class Finding:
    """A single threat detection finding.

    Every detection module returns a list of these.
    The reporter collects them and generates the HTML report.
    """
    detector: str
    finding_type: str
    severity: Severity
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    description: str
    evidence: dict
    mitre_ids: list[str] = field(default_factory=list)
    timestamp: float = 0.0
    flow_id: Optional[str] = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name
        return d


@dataclass
class FlowRecord:
    """A bidirectional network flow (5-tuple aggregation).

    Built by the flow builder from raw packets.
    Passed to detection modules for analysis.
    """
    flow_id: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str  # "TCP", "UDP", "ICMP"
    packets_fwd: int = 0
    packets_rev: int = 0
    bytes_fwd: int = 0
    bytes_rev: int = 0
    start_time: float = 0.0
    end_time: float = 0.0
    payloads_fwd: list[bytes] = field(default_factory=list)
    payloads_rev: list[bytes] = field(default_factory=list)
    timestamps_fwd: list[float] = field(default_factory=list)
    timestamps_rev: list[float] = field(default_factory=list)
    tcp_flags: list[int] = field(default_factory=list)

    @property
    def duration(self) -> float:
        return max(self.end_time - self.start_time, 0.001)

    @property
    def total_bytes(self) -> int:
        return self.bytes_fwd + self.bytes_rev

    @property
    def total_packets(self) -> int:
        return self.packets_fwd + self.packets_rev
