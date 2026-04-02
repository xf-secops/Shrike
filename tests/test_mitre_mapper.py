from shrike.mitre.mapper import lookup, enrich_findings
from shrike.models import Finding, Severity


def test_lookup_known_technique():
    info = lookup("T1046")
    assert info is not None
    assert info["name"] == "Network Service Discovery"
    assert info["tactic"] == "Discovery"


def test_lookup_unknown_returns_none():
    assert lookup("T9999") is None


def test_enrich_findings_adds_tactics():
    f = Finding(
        detector="test",
        finding_type="TEST",
        severity=Severity.HIGH,
        src_ip="1.2.3.4",
        dst_ip="5.6.7.8",
        src_port=1234,
        dst_port=443,
        protocol="TCP",
        description="test finding",
        evidence={},
        mitre_ids=["T1071.001", "T1573"],
    )
    enrich_findings([f])
    assert "mitre_tactics" in f.evidence
    assert "Command and Control" in f.evidence["mitre_tactics"]
