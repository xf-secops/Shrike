"""Base class for all detection modules."""

from __future__ import annotations

import abc
from shrike.models import Finding, FlowRecord


class BaseDetector(abc.ABC):
    """All detectors inherit from this and implement analyze_flow."""

    name: str = "unnamed"
    description: str = ""
    mitre_ids: list[str] = []

    @abc.abstractmethod
    def analyze_flow(self, flow: FlowRecord) -> list[Finding]:
        """Analyze a single flow and return findings."""
        ...

    def analyze_packet(self, packet: dict) -> list[Finding]:
        """Optional: analyze individual packets (for stateful detectors)."""
        return []

    def finalize(self) -> list[Finding]:
        """Optional: return findings after all flows processed (for cross-flow detectors)."""
        return []
