"""Detector registry — discovers and runs all detection modules."""

from __future__ import annotations

import logging
from shrike.detection.base import BaseDetector
from shrike.models import Finding, FlowRecord

log = logging.getLogger("shrike.detection.registry")


class DetectorRegistry:
    """Registers detectors and runs them against flows."""

    def __init__(self):
        self._detectors: list[BaseDetector] = []

    def register(self, detector: BaseDetector) -> None:
        self._detectors.append(detector)
        log.debug("Registered detector: %s", detector.name)

    def analyze(self, flow: FlowRecord) -> list[Finding]:
        findings = []
        for detector in self._detectors:
            try:
                results = detector.analyze_flow(flow)
                findings.extend(results)
            except Exception as e:
                log.error("Detector %s failed on flow %s: %s",
                          detector.name, flow.flow_id, e)
        return findings

    def analyze_packet(self, packet: dict) -> list[Finding]:
        findings = []
        for detector in self._detectors:
            try:
                results = detector.analyze_packet(packet)
                findings.extend(results)
            except Exception:
                pass
        return findings

    def finalize(self) -> list[Finding]:
        findings = []
        for detector in self._detectors:
            try:
                results = detector.finalize()
                findings.extend(results)
            except Exception as e:
                log.error("Detector %s finalize failed: %s", detector.name, e)
        return findings

    @property
    def detector_names(self) -> list[str]:
        return [d.name for d in self._detectors]
