from shrike.detection.base import BaseDetector
from shrike.detection.registry import DetectorRegistry
from shrike.models import Finding, Severity, FlowRecord


class FakeDetector(BaseDetector):
    name = "fake_detector"
    description = "Test detector"
    mitre_ids = ["T9999"]

    def analyze_flow(self, flow: FlowRecord) -> list[Finding]:
        if flow.dst_port == 666:
            return [Finding(
                detector=self.name,
                finding_type="EVIL_PORT",
                severity=Severity.HIGH,
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                src_port=flow.src_port,
                dst_port=flow.dst_port,
                protocol=flow.protocol,
                description="Evil port detected",
                evidence={"port": 666},
                mitre_ids=self.mitre_ids,
                timestamp=flow.start_time,
            )]
        return []


def test_registry_register_and_run():
    registry = DetectorRegistry()
    registry.register(FakeDetector())

    flow = FlowRecord(
        flow_id="test", src_ip="10.0.0.1", dst_ip="10.0.0.2",
        src_port=49152, dst_port=666, protocol="TCP",
        start_time=1.0, end_time=2.0,
    )
    findings = registry.analyze(flow)
    assert len(findings) == 1
    assert findings[0].finding_type == "EVIL_PORT"


def test_registry_no_findings():
    registry = DetectorRegistry()
    registry.register(FakeDetector())

    flow = FlowRecord(
        flow_id="test", src_ip="10.0.0.1", dst_ip="10.0.0.2",
        src_port=49152, dst_port=443, protocol="TCP",
        start_time=1.0, end_time=2.0,
    )
    findings = registry.analyze(flow)
    assert len(findings) == 0
