from shrike.models import Finding, Severity


def test_finding_creation():
    f = Finding(
        detector="http2_c2",
        finding_type="SETTINGS_NON_BROWSER",
        severity=Severity.HIGH,
        src_ip="192.168.1.50",
        dst_ip="10.0.0.5",
        src_port=49152,
        dst_port=443,
        protocol="TCP",
        description="HTTP/2 SETTINGS INITIAL_WINDOW_SIZE=65535 (non-browser default)",
        evidence={"window_size": 65535, "expected": 6291456},
        mitre_ids=["T1071.001"],
        timestamp=1711123456.0,
    )
    assert f.severity == Severity.HIGH
    assert f.detector == "http2_c2"
    assert "T1071.001" in f.mitre_ids


def test_finding_to_dict():
    f = Finding(
        detector="dns_tunnel",
        finding_type="HIGH_ENTROPY_SUBDOMAIN",
        severity=Severity.CRITICAL,
        src_ip="10.0.0.50",
        dst_ip="8.8.8.8",
        src_port=53214,
        dst_port=53,
        protocol="UDP",
        description="DNS query entropy 4.8 (threshold 3.5)",
        evidence={"entropy": 4.8, "domain": "aGVsbG8gd29ybGQ.evil.com"},
        mitre_ids=["T1071.004"],
        timestamp=1711123456.0,
    )
    d = f.to_dict()
    assert d["severity"] == "CRITICAL"
    assert d["detector"] == "dns_tunnel"
    assert isinstance(d["evidence"], dict)


def test_severity_ordering():
    assert Severity.CRITICAL > Severity.HIGH
    assert Severity.HIGH > Severity.MEDIUM
    assert Severity.MEDIUM > Severity.LOW
    assert Severity.LOW > Severity.INFO
