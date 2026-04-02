"""Shrike analysis engine — orchestrates parsing, flow building, and detection."""

from __future__ import annotations

import logging
import time
from pathlib import Path

from shrike.core.parser import PcapParser
from shrike.core.flow_builder import FlowBuilder
from shrike.detection.adapters import get_all_detectors
from shrike.detection.registry import DetectorRegistry
from shrike.models import Finding

log = logging.getLogger("shrike.engine")


class ShrikeEngine:
    """Main analysis engine. Feed it a PCAP, get findings."""

    def __init__(self, pcap_path: str | Path):
        self.pcap_path = Path(pcap_path)
        self.parser = PcapParser(self.pcap_path)
        self.flow_builder = FlowBuilder()
        self.registry = DetectorRegistry()

        for detector in get_all_detectors():
            self.registry.register(detector)

    def analyze(self) -> dict:
        """Run full analysis pipeline. Returns results dict."""
        start = time.time()

        packet_count = 0
        packet_findings: list[Finding] = []

        for pkt in self.parser.parse():
            packet_count += 1
            self.flow_builder.add_packet(pkt)
            pkt_results = self.registry.analyze_packet(pkt)
            packet_findings.extend(pkt_results)

        flows = self.flow_builder.get_flows()
        log.info("Parsed %d packets into %d flows", packet_count, len(flows))

        flow_findings: list[Finding] = []
        for flow in flows:
            results = self.registry.analyze(flow)
            flow_findings.extend(results)

        final_findings = self.registry.finalize()

        all_findings = packet_findings + flow_findings + final_findings
        all_findings.sort(key=lambda f: f.severity, reverse=True)

        elapsed = time.time() - start
        log.info("Analysis complete: %d findings in %.2fs", len(all_findings), elapsed)

        return {
            "pcap_path": str(self.pcap_path),
            "packet_count": packet_count,
            "flow_count": len(flows),
            "findings": all_findings,
            "flows": flows,
            "detectors": self.registry.detector_names,
            "elapsed_seconds": round(elapsed, 3),
        }
