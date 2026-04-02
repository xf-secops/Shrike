# Shrike Finalization — Resume-Ready Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Transform 25 standalone detection modules + HTML dashboard into a working CLI tool that can analyze real PCAPs and produce a report — installable, demo-able, resume-ready.

**Architecture:** Python package `shrike/` with Click CLI entry point. Core engine (parser → flow builder → protocol router) feeds packets to detection modules. Detection modules return `Finding` objects. Reporter collects findings and generates the HTML dashboard with real data. Jinja2 templates replace hardcoded demo data.

**Tech Stack:** Python 3.11+, Scapy, dpkt, Click, Jinja2, scikit-learn, networkx

---

## Current State Summary

**What exists (DO NOT rebuild):**
- 25 detection modules (~39K lines) in `Pzer0/` and `sprints/` — each has pure Python protocol parsing + detection logic
- HTML dashboard v10 (218KB, 26 tabs) with demo data in `sprints/sprint6/netwatch_v10.html`
- `requirements.txt` in `Pzer0/`
- `README.md` at project root
- Extensive research docs in `docs/Research/`
- Logo assets in `Logo/`

**What does NOT exist:**
- No Python package structure (no `__init__.py`, no `pyproject.toml`)
- No core engine (parser, flow builder, protocol router)
- No CLI entry point
- No Jinja2 template (HTML report is static with hardcoded data)
- No tests
- No git repo
- Everything says "Netwatch" not "Shrike"

**Module inventory (source → target path):**

| Source | Target | Category |
|--------|--------|----------|
| `Pzer0/anomaly.py` | `shrike/ml/anomaly.py` | ML |
| `Pzer0/clustering.py` | `shrike/ml/clustering.py` | ML |
| `Pzer0/dga_detector.py` | `shrike/ml/dga_detector.py` | ML |
| `Pzer0/injection_scorer.py` | `shrike/ml/injection_scorer.py` | ML |
| `Pzer0/attribution.py` | `shrike/ebpf/attribution.py` | eBPF |
| `Pzer0/ct_logs.py` | `shrike/enrichment/ct_logs.py` | Enrichment |
| `Pzer0/tor_consensus.py` | `shrike/enrichment/tor_consensus.py` | Enrichment |
| `Pzer0/sync.py` | `shrike/cve/sync.py` | CVE |
| `Pzer0/graphql_abuse.py` | `shrike/detection/graphql_abuse.py` | Detection |
| `Pzer0/supply_chain.py` | `shrike/detection/supply_chain.py` | Detection |
| `Pzer0/sarif_reporter.py` | `shrike/reporting/sarif_reporter.py` | Reporting |
| `Pzer0/quic_tp.py` | `shrike/fingerprinting/quic_tp.py` | Fingerprinting |
| `Pzer0/P0/http2_c2.py` | `shrike/detection/http2_c2.py` | Detection (P0) |
| `Pzer0/P0/ad_attacks.py` | `shrike/detection/ad_attacks.py` | Detection (P0) |
| `Pzer0/p1/mcp_traffic.py` | `shrike/detection/mcp_traffic.py` | Detection |
| `Pzer0/p1/wasm_detector.py` | `shrike/detection/wasm_detector.py` | Detection |
| `Pzer0/p2/doh_inspector.py` | `shrike/detection/doh_inspector.py` | Detection |
| `Pzer0/p2/mdns_recon.py` | `shrike/detection/mdns_recon.py` | Detection |
| `Pzer0/p2/smb_quic.py` | `shrike/detection/smb_quic.py` | Detection |
| `Pzer0/P3/ot_protocol.py` | `shrike/detection/ot_protocol.py` | Detection |
| `Pzer0/P4/firmware_update.py` | `shrike/detection/firmware_update.py` | Detection |
| `sprints/SPRINT3/mtls_c2.py` | `shrike/detection/mtls_c2.py` | Detection |
| `sprints/SPRINT3/websocket_c2.py` | `shrike/detection/websocket_c2.py` | Detection |
| `sprints/sprint4/dns_rebinding.py` | `shrike/detection/dns_rebinding.py` | Detection |
| `sprints/sprint4/ipv6_attacks.py` | `shrike/detection/ipv6_attacks.py` | Detection |
| `sprints/sprint4/ntlm_relay.py` | `shrike/detection/ntlm_relay.py` | Detection |
| `sprints/sprint5/cloud_c2.py` | `shrike/detection/cloud_c2.py` | Detection |
| `sprints/sprint5/k8s_attacks.py` | `shrike/detection/k8s_attacks.py` | Detection |
| `sprints/sprint6/ot_attacks.py` | `shrike/detection/ot_attacks.py` | Detection |
| `sprints/sprint6/quic_alpn.py` | `shrike/detection/quic_alpn.py` | Detection |
| `sprints/sprint6/timing_firmware.py` | `shrike/detection/timing_firmware.py` | Detection |
| `sprints/sprint6/zeek_navigator.py` | `shrike/core/zeek_ingester.py` + `shrike/mitre/navigator.py` | Core + MITRE |

---

## Phase 1: Package Scaffolding + Git Init

### Task 1: Initialize Git Repository

**Files:**
- Create: `.gitignore`
- Create: `.python-version`

- [ ] **Step 1: Initialize git**

```bash
cd /Users/fevra/Apps/Shrike
git init
```

- [ ] **Step 2: Create .gitignore**

```gitignore
__pycache__/
*.pyc
*.pyo
*.egg-info/
dist/
build/
.eggs/
*.egg
.venv/
venv/
env/
.env
*.db
*.sqlite3
*.mmdb
*.pkl
.DS_Store
.idea/
.vscode/
*.pcap
*.pcapng
node_modules/
```

- [ ] **Step 3: Create .python-version**

```
3.11
```

- [ ] **Step 4: Initial commit**

```bash
git add .gitignore .python-version
git commit -m "chore: initialize git repository"
```

---

### Task 2: Create Package Structure + pyproject.toml

**Files:**
- Create: `pyproject.toml`
- Create: `shrike/__init__.py`
- Create: `shrike/core/__init__.py`
- Create: `shrike/detection/__init__.py`
- Create: `shrike/fingerprinting/__init__.py`
- Create: `shrike/ml/__init__.py`
- Create: `shrike/enrichment/__init__.py`
- Create: `shrike/cve/__init__.py`
- Create: `shrike/ebpf/__init__.py`
- Create: `shrike/mitre/__init__.py`
- Create: `shrike/reporting/__init__.py`
- Create: `shrike/graph/__init__.py`
- Create: `tests/__init__.py`

- [ ] **Step 1: Create pyproject.toml**

```toml
[build-system]
requires = ["setuptools>=68.0", "wheel"]
build-backend = "setuptools.build_meta"

[project]
name = "shrike"
version = "1.0.0"
description = "Hunt What Hides in the Packets — Network forensics for the encrypted traffic era"
readme = "README.md"
license = {text = "MIT"}
requires-python = ">=3.11"
authors = [{name = "Mac Calarco"}]

dependencies = [
    "scapy>=2.5.0",
    "dpkt>=1.9.8",
    "click>=8.1.7",
    "jinja2>=3.1.4",
    "numpy>=1.26.0",
    "scikit-learn>=1.4.0",
    "networkx>=3.2.0",
    "geoip2>=4.8.0",
]

[project.optional-dependencies]
ml = ["transformers>=4.39.0", "torch>=2.2.0"]
full = ["transformers>=4.39.0", "torch>=2.2.0", "hdbscan>=0.8.33", "certstream>=1.10", "pyshark>=0.6.0"]

[project.scripts]
shrike = "shrike.cli:main"

[tool.setuptools.packages.find]
include = ["shrike*"]

[tool.pytest.ini_options]
testpaths = ["tests"]
```

- [ ] **Step 2: Create `shrike/__init__.py`**

```python
"""Shrike — Hunt What Hides in the Packets."""

__version__ = "1.0.0"
```

- [ ] **Step 3: Create all sub-package `__init__.py` files**

Each file should contain just a module docstring:

```python
# shrike/core/__init__.py
"""Core PCAP parsing and flow building."""
```

```python
# shrike/detection/__init__.py
"""Threat detection modules."""
```

```python
# shrike/fingerprinting/__init__.py
"""TLS/SSH/QUIC fingerprinting engines."""
```

```python
# shrike/ml/__init__.py
"""Machine learning anomaly detection."""
```

```python
# shrike/enrichment/__init__.py
"""IOC enrichment and threat intelligence."""
```

```python
# shrike/cve/__init__.py
"""CVE database sync and matching."""
```

```python
# shrike/ebpf/__init__.py
"""eBPF process attribution (Linux only)."""
```

```python
# shrike/mitre/__init__.py
"""MITRE ATT&CK mapping and Navigator export."""
```

```python
# shrike/reporting/__init__.py
"""Report generation — HTML, JSON, SARIF, STIX, MISP."""
```

```python
# shrike/graph/__init__.py
"""Network graph construction and rendering."""
```

```python
# tests/__init__.py
```

- [ ] **Step 4: Commit**

```bash
git add pyproject.toml shrike/ tests/
git commit -m "feat: create shrike package structure with pyproject.toml"
```

---

## Phase 2: Data Model + Core Engine

### Task 3: Define the Finding Data Model

All detection modules must return `Finding` objects. This is the single shared data type.

**Files:**
- Create: `shrike/models.py`

- [ ] **Step 1: Write test for Finding model**

Create `tests/test_models.py`:

```python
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
```

- [ ] **Step 2: Run test to verify it fails**

```bash
cd /Users/fevra/Apps/Shrike
python -m pytest tests/test_models.py -v
```
Expected: `ModuleNotFoundError: No module named 'shrike.models'`

- [ ] **Step 3: Implement the Finding model**

Create `shrike/models.py`:

```python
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
```

- [ ] **Step 4: Run test to verify it passes**

```bash
python -m pytest tests/test_models.py -v
```
Expected: 3 tests PASS

- [ ] **Step 5: Commit**

```bash
git add shrike/models.py tests/test_models.py
git commit -m "feat: add Finding and FlowRecord data models"
```

---

### Task 4: PCAP Parser (Scapy-based)

**Files:**
- Create: `shrike/core/parser.py`
- Create: `tests/test_parser.py`

- [ ] **Step 1: Write test for parser**

```python
# tests/test_parser.py
import struct
import tempfile
import os
from shrike.core.parser import PcapParser


def _make_minimal_pcap(packets: list[bytes]) -> str:
    """Create a minimal PCAP file with raw Ethernet frames."""
    path = tempfile.mktemp(suffix=".pcap")
    with open(path, "wb") as f:
        # PCAP global header
        f.write(struct.pack("<IHHiIII",
            0xa1b2c3d4,  # magic
            2, 4,         # version
            0,            # thiszone
            0,            # sigfigs
            65535,        # snaplen
            1,            # Ethernet
        ))
        for pkt_data in packets:
            ts_sec, ts_usec = 1711123456, 0
            f.write(struct.pack("<IIII", ts_sec, ts_usec, len(pkt_data), len(pkt_data)))
            f.write(pkt_data)
    return path


def test_parser_reads_pcap():
    """Parser should yield packet dicts from a PCAP file."""
    # Minimal Ethernet + IP + TCP SYN packet (54 bytes)
    eth = b"\x00" * 6 + b"\x00" * 6 + b"\x08\x00"  # dst mac, src mac, IPv4
    ip_hdr = bytes([
        0x45, 0x00, 0x00, 0x28,  # ver/ihl, tos, total_len=40
        0x00, 0x01, 0x00, 0x00,  # id, flags/frag
        0x40, 0x06, 0x00, 0x00,  # ttl=64, proto=TCP, checksum
        0xc0, 0xa8, 0x01, 0x0a,  # src: 192.168.1.10
        0x0a, 0x00, 0x00, 0x05,  # dst: 10.0.0.5
    ])
    tcp_hdr = bytes([
        0xc0, 0x00, 0x01, 0xbb,  # src_port=49152, dst_port=443
        0x00, 0x00, 0x00, 0x01,  # seq
        0x00, 0x00, 0x00, 0x00,  # ack
        0x50, 0x02, 0xff, 0xff,  # data_offset=5, SYN, window
        0x00, 0x00, 0x00, 0x00,  # checksum, urgent
    ])
    pcap_path = _make_minimal_pcap([eth + ip_hdr + tcp_hdr])
    try:
        parser = PcapParser(pcap_path)
        packets = list(parser.parse())
        assert len(packets) == 1
        pkt = packets[0]
        assert pkt["src_ip"] == "192.168.1.10"
        assert pkt["dst_ip"] == "10.0.0.5"
        assert pkt["dst_port"] == 443
        assert pkt["protocol"] == "TCP"
    finally:
        os.unlink(pcap_path)


def test_parser_empty_pcap():
    """Parser should handle empty PCAP gracefully."""
    pcap_path = _make_minimal_pcap([])
    try:
        parser = PcapParser(pcap_path)
        packets = list(parser.parse())
        assert len(packets) == 0
    finally:
        os.unlink(pcap_path)
```

- [ ] **Step 2: Run test to verify it fails**

```bash
python -m pytest tests/test_parser.py -v
```
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Implement PcapParser**

Create `shrike/core/parser.py`:

```python
"""PCAP file parser — normalizes packets into dicts.

Uses Scapy's PcapReader (generator-based, memory-safe for large files).
Falls back to dpkt if Scapy fails.

Each yielded dict contains:
    src_ip, dst_ip, src_port, dst_port, protocol, timestamp,
    payload (bytes), raw_packet (Scapy packet), length
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Iterator

log = logging.getLogger("shrike.core.parser")


class PcapParser:
    """Parse PCAP/PCAPNG files into normalized packet dicts."""

    def __init__(self, pcap_path: str | Path):
        self.pcap_path = Path(pcap_path)
        if not self.pcap_path.exists():
            raise FileNotFoundError(f"PCAP file not found: {self.pcap_path}")

    def parse(self) -> Iterator[dict]:
        """Yield normalized packet dicts from the PCAP file."""
        try:
            yield from self._parse_scapy()
        except Exception as e:
            log.warning("Scapy parse failed (%s), trying dpkt", e)
            yield from self._parse_dpkt()

    def _parse_scapy(self) -> Iterator[dict]:
        from scapy.all import PcapReader, IP, IPv6, TCP, UDP, ICMP, Raw

        with PcapReader(str(self.pcap_path)) as reader:
            for pkt in reader:
                ip_layer = None
                if IP in pkt:
                    ip_layer = pkt[IP]
                elif IPv6 in pkt:
                    ip_layer = pkt[IPv6]
                else:
                    continue

                src_ip = str(ip_layer.src)
                dst_ip = str(ip_layer.dst)
                protocol = "OTHER"
                src_port = 0
                dst_port = 0
                payload = b""
                timestamp = float(pkt.time)

                if TCP in pkt:
                    protocol = "TCP"
                    src_port = pkt[TCP].sport
                    dst_port = pkt[TCP].dport
                    if Raw in pkt:
                        payload = bytes(pkt[Raw].load)
                elif UDP in pkt:
                    protocol = "UDP"
                    src_port = pkt[UDP].sport
                    dst_port = pkt[UDP].dport
                    if Raw in pkt:
                        payload = bytes(pkt[Raw].load)
                elif ICMP in pkt:
                    protocol = "ICMP"

                yield {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "timestamp": timestamp,
                    "payload": payload,
                    "length": len(pkt),
                    "raw_packet": pkt,
                }

    def _parse_dpkt(self) -> Iterator[dict]:
        import dpkt
        import socket

        with open(self.pcap_path, "rb") as f:
            try:
                reader = dpkt.pcapng.Reader(f)
            except ValueError:
                f.seek(0)
                reader = dpkt.pcap.Reader(f)

            for timestamp, buf in reader:
                try:
                    eth = dpkt.ethernet.Ethernet(buf)
                except dpkt.NeedData:
                    continue

                if not isinstance(eth.data, (dpkt.ip.IP, dpkt.ip6.IP6)):
                    continue

                ip = eth.data
                src_ip = socket.inet_ntoa(ip.src) if isinstance(ip, dpkt.ip.IP) else socket.inet_ntop(socket.AF_INET6, ip.src)
                dst_ip = socket.inet_ntoa(ip.dst) if isinstance(ip, dpkt.ip.IP) else socket.inet_ntop(socket.AF_INET6, ip.dst)

                protocol = "OTHER"
                src_port = 0
                dst_port = 0
                payload = b""

                if isinstance(ip.data, dpkt.tcp.TCP):
                    protocol = "TCP"
                    src_port = ip.data.sport
                    dst_port = ip.data.dport
                    payload = bytes(ip.data.data)
                elif isinstance(ip.data, dpkt.udp.UDP):
                    protocol = "UDP"
                    src_port = ip.data.sport
                    dst_port = ip.data.dport
                    payload = bytes(ip.data.data)
                elif isinstance(ip.data, dpkt.icmp.ICMP):
                    protocol = "ICMP"

                yield {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "timestamp": timestamp,
                    "payload": payload,
                    "length": len(buf),
                    "raw_packet": None,
                }
```

- [ ] **Step 4: Run test to verify it passes**

```bash
python -m pytest tests/test_parser.py -v
```
Expected: 2 tests PASS

- [ ] **Step 5: Commit**

```bash
git add shrike/core/parser.py tests/test_parser.py
git commit -m "feat: add PCAP parser with Scapy and dpkt backends"
```

---

### Task 5: Flow Builder

**Files:**
- Create: `shrike/core/flow_builder.py`
- Create: `tests/test_flow_builder.py`

- [ ] **Step 1: Write test**

```python
# tests/test_flow_builder.py
from shrike.core.flow_builder import FlowBuilder


def test_flow_builder_groups_packets():
    packets = [
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 49152,
         "dst_port": 443, "protocol": "TCP", "timestamp": 1.0,
         "payload": b"hello", "length": 100, "raw_packet": None},
        {"src_ip": "10.0.0.2", "dst_ip": "10.0.0.1", "src_port": 443,
         "dst_port": 49152, "protocol": "TCP", "timestamp": 1.1,
         "payload": b"world", "length": 150, "raw_packet": None},
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 49152,
         "dst_port": 443, "protocol": "TCP", "timestamp": 1.2,
         "payload": b"again", "length": 100, "raw_packet": None},
    ]
    builder = FlowBuilder()
    for pkt in packets:
        builder.add_packet(pkt)
    flows = builder.get_flows()
    assert len(flows) == 1  # All three packets are same bidirectional flow
    flow = flows[0]
    assert flow.packets_fwd == 2
    assert flow.packets_rev == 1
    assert flow.bytes_fwd == 200
    assert flow.bytes_rev == 150


def test_flow_builder_separates_flows():
    packets = [
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 49152,
         "dst_port": 443, "protocol": "TCP", "timestamp": 1.0,
         "payload": b"", "length": 60, "raw_packet": None},
        {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.3", "src_port": 49153,
         "dst_port": 80, "protocol": "TCP", "timestamp": 1.0,
         "payload": b"", "length": 60, "raw_packet": None},
    ]
    builder = FlowBuilder()
    for pkt in packets:
        builder.add_packet(pkt)
    flows = builder.get_flows()
    assert len(flows) == 2
```

- [ ] **Step 2: Run test to verify it fails**

```bash
python -m pytest tests/test_flow_builder.py -v
```
Expected: FAIL

- [ ] **Step 3: Implement FlowBuilder**

Create `shrike/core/flow_builder.py`:

```python
"""Aggregate packets into bidirectional flow records."""

from __future__ import annotations

from shrike.models import FlowRecord


class FlowBuilder:
    """Groups packets into bidirectional flows by 5-tuple."""

    def __init__(self):
        self._flows: dict[str, FlowRecord] = {}
        self._flow_dirs: dict[str, tuple[str, str]] = {}  # flow_id → (orig_src, orig_dst)

    def _make_flow_key(self, pkt: dict) -> tuple[str, bool]:
        """Return (flow_key, is_forward).

        Flow key is canonical — sorted so both directions map to same flow.
        """
        a = (pkt["src_ip"], pkt["src_port"])
        b = (pkt["dst_ip"], pkt["dst_port"])
        proto = pkt["protocol"]

        if a <= b:
            key = f"{a[0]}:{a[1]}-{b[0]}:{b[1]}-{proto}"
            is_forward = True
        else:
            key = f"{b[0]}:{b[1]}-{a[0]}:{a[1]}-{proto}"
            is_forward = False

        return key, is_forward

    def add_packet(self, pkt: dict) -> None:
        key, is_forward = self._make_flow_key(pkt)

        if key not in self._flows:
            if is_forward:
                src_ip, dst_ip = pkt["src_ip"], pkt["dst_ip"]
                src_port, dst_port = pkt["src_port"], pkt["dst_port"]
            else:
                src_ip, dst_ip = pkt["dst_ip"], pkt["src_ip"]
                src_port, dst_port = pkt["dst_port"], pkt["src_port"]

            self._flows[key] = FlowRecord(
                flow_id=key,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=pkt["protocol"],
                start_time=pkt["timestamp"],
            )
            self._flow_dirs[key] = (src_ip, dst_ip)

        flow = self._flows[key]
        flow.end_time = max(flow.end_time, pkt["timestamp"])

        # Determine direction based on the flow's original src
        orig_src, _ = self._flow_dirs[key]
        fwd = pkt["src_ip"] == orig_src

        if fwd:
            flow.packets_fwd += 1
            flow.bytes_fwd += pkt["length"]
            if pkt.get("payload"):
                flow.payloads_fwd.append(pkt["payload"])
            flow.timestamps_fwd.append(pkt["timestamp"])
        else:
            flow.packets_rev += 1
            flow.bytes_rev += pkt["length"]
            if pkt.get("payload"):
                flow.payloads_rev.append(pkt["payload"])
            flow.timestamps_rev.append(pkt["timestamp"])

    def get_flows(self) -> list[FlowRecord]:
        return list(self._flows.values())
```

- [ ] **Step 4: Run test to verify it passes**

```bash
python -m pytest tests/test_flow_builder.py -v
```
Expected: 2 tests PASS

- [ ] **Step 5: Commit**

```bash
git add shrike/core/flow_builder.py tests/test_flow_builder.py
git commit -m "feat: add flow builder — packets to bidirectional flows"
```

---

### Task 6: Detection Module Interface + Registry

All existing detection modules have different APIs. We need a uniform interface and a registry that discovers them.

**Files:**
- Create: `shrike/detection/base.py`
- Create: `shrike/detection/registry.py`
- Create: `tests/test_registry.py`

- [ ] **Step 1: Write test**

```python
# tests/test_registry.py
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
```

- [ ] **Step 2: Run test to verify it fails**

```bash
python -m pytest tests/test_registry.py -v
```

- [ ] **Step 3: Implement base detector and registry**

Create `shrike/detection/base.py`:

```python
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
```

Create `shrike/detection/registry.py`:

```python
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
```

- [ ] **Step 4: Run test to verify it passes**

```bash
python -m pytest tests/test_registry.py -v
```
Expected: 2 tests PASS

- [ ] **Step 5: Commit**

```bash
git add shrike/detection/base.py shrike/detection/registry.py tests/test_registry.py
git commit -m "feat: add detector base class and registry"
```

---

## Phase 3: Module Migration + Adapter Layer

### Task 7: Migrate All Detection Modules Into Package

This is a file-copy + import-fix task. Each module gets copied to its target path and has its internal imports updated from `netwatch.*` to `shrike.*`.

**Files:**
- Copy: All 25+ modules per the module inventory table above
- Modify: Internal `from netwatch.` imports → `from shrike.`
- Modify: Internal `log = logging.getLogger("netwatch.` → `"shrike.`

- [ ] **Step 1: Copy all modules to target locations**

```bash
cd /Users/fevra/Apps/Shrike

# Sprint 0-1 modules (Pzer0 has the copies)
cp Pzer0/anomaly.py shrike/ml/anomaly.py
cp Pzer0/clustering.py shrike/ml/clustering.py
cp Pzer0/dga_detector.py shrike/ml/dga_detector.py
cp Pzer0/injection_scorer.py shrike/ml/injection_scorer.py
cp Pzer0/attribution.py shrike/ebpf/attribution.py
cp Pzer0/ct_logs.py shrike/enrichment/ct_logs.py
cp Pzer0/tor_consensus.py shrike/enrichment/tor_consensus.py
cp Pzer0/sync.py shrike/cve/sync.py
cp Pzer0/graphql_abuse.py shrike/detection/graphql_abuse.py
cp Pzer0/supply_chain.py shrike/detection/supply_chain.py
cp Pzer0/sarif_reporter.py shrike/reporting/sarif_reporter.py
cp Pzer0/quic_tp.py shrike/fingerprinting/quic_tp.py

# P0 modules
cp Pzer0/P0/http2_c2.py shrike/detection/http2_c2.py
cp Pzer0/P0/ad_attacks.py shrike/detection/ad_attacks.py

# P1 modules
cp Pzer0/p1/mcp_traffic.py shrike/detection/mcp_traffic.py
cp Pzer0/p1/wasm_detector.py shrike/detection/wasm_detector.py

# P2 modules
cp Pzer0/p2/doh_inspector.py shrike/detection/doh_inspector.py
cp Pzer0/p2/mdns_recon.py shrike/detection/mdns_recon.py
cp Pzer0/p2/smb_quic.py shrike/detection/smb_quic.py

# P3/P4 modules
cp Pzer0/P3/ot_protocol.py shrike/detection/ot_protocol.py
cp Pzer0/P4/firmware_update.py shrike/detection/firmware_update.py

# Sprint 3 modules
cp sprints/SPRINT3/mtls_c2.py shrike/detection/mtls_c2.py
cp sprints/SPRINT3/websocket_c2.py shrike/detection/websocket_c2.py

# Sprint 4 modules
cp sprints/sprint4/dns_rebinding.py shrike/detection/dns_rebinding.py
cp sprints/sprint4/ipv6_attacks.py shrike/detection/ipv6_attacks.py
cp sprints/sprint4/ntlm_relay.py shrike/detection/ntlm_relay.py

# Sprint 5 modules
cp sprints/sprint5/cloud_c2.py shrike/detection/cloud_c2.py
cp sprints/sprint5/k8s_attacks.py shrike/detection/k8s_attacks.py

# Sprint 6 modules
cp sprints/sprint6/ot_attacks.py shrike/detection/ot_attacks.py
cp sprints/sprint6/quic_alpn.py shrike/detection/quic_alpn.py
cp sprints/sprint6/timing_firmware.py shrike/detection/timing_firmware.py
cp sprints/sprint6/zeek_navigator.py shrike/core/zeek_navigator.py
```

- [ ] **Step 2: Fix all `netwatch` references to `shrike`**

Run across all copied files:

```bash
cd /Users/fevra/Apps/Shrike
# Fix import paths
find shrike/ -name "*.py" -exec sed -i '' 's/from netwatch\./from shrike./g' {} +
find shrike/ -name "*.py" -exec sed -i '' 's/import netwatch\./import shrike./g' {} +

# Fix logger names
find shrike/ -name "*.py" -exec sed -i '' 's/getLogger("netwatch\./getLogger("shrike./g' {} +

# Fix docstring module paths
find shrike/ -name "*.py" -exec sed -i '' 's|netwatch/|shrike/|g' {} +
```

- [ ] **Step 3: Verify all modules import without crashing**

```bash
cd /Users/fevra/Apps/Shrike
python -c "
import importlib, pathlib, sys
errors = []
for py in sorted(pathlib.Path('shrike').rglob('*.py')):
    if py.name == '__init__.py':
        continue
    module = str(py).replace('/', '.').removesuffix('.py')
    try:
        importlib.import_module(module)
    except Exception as e:
        errors.append((module, type(e).__name__, str(e)[:80]))
print(f'Checked {len(list(pathlib.Path(\"shrike\").rglob(\"*.py\")))} files')
for m, t, msg in errors:
    print(f'  FAIL: {m} — {t}: {msg}')
if not errors:
    print('All modules import successfully')
"
```

Note: Some import errors are expected for optional dependencies (torch, transformers, bcc). The key is that no `netwatch` import errors remain.

- [ ] **Step 4: Fix any remaining import errors**

For each module that fails to import due to cross-module references, fix the import. Most modules are self-contained with stdlib-only dependencies, so failures should be rare.

Common fix patterns:
- `from shrike.ml.injection_scorer import ...` → add try/except for optional deps
- `from shrike.models import Finding` → modules that use their own Finding dataclass need to be updated to use the shared one

- [ ] **Step 5: Commit**

```bash
git add shrike/
git commit -m "feat: migrate all 25 detection modules into shrike package"
```

---

### Task 8: Create Detector Adapters

Each existing module has its own API. We need thin adapter wrappers that implement `BaseDetector` and call the existing module code.

**Files:**
- Create: `shrike/detection/adapters.py`
- Create: `tests/test_adapters.py`

- [ ] **Step 1: Write test for one adapter**

```python
# tests/test_adapters.py
from shrike.detection.adapters import get_all_detectors


def test_all_detectors_load():
    """All available detectors should load without error."""
    detectors = get_all_detectors()
    # We should get at least 5 detectors
    assert len(detectors) >= 5
    for d in detectors:
        assert hasattr(d, "name")
        assert hasattr(d, "analyze_flow")
```

- [ ] **Step 2: Run test to verify it fails**

```bash
python -m pytest tests/test_adapters.py -v
```

- [ ] **Step 3: Implement adapters**

Create `shrike/detection/adapters.py`. This file wraps each existing module in a `BaseDetector` subclass. Each adapter:
1. Imports the existing module
2. Delegates `analyze_flow()` to the module's existing API
3. Converts the module's output format to `Finding` objects

```python
"""Adapter layer: wraps existing detection modules as BaseDetector subclasses.

Each module was written standalone with its own API. These adapters normalize
them to the BaseDetector interface so the registry can run them uniformly.

Strategy: try to import each module. If it fails (missing optional deps),
skip it gracefully. This means the tool works with partial dependencies.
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
        self._connections: dict[str, set[int]] = {}  # src_ip → set of dst_ports

    def analyze_flow(self, flow: FlowRecord) -> list[Finding]:
        if flow.protocol != "TCP":
            return []
        self._connections.setdefault(flow.src_ip, set()).add(flow.dst_port)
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

        # Compute inter-arrival times
        iats = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
        if not iats:
            return []

        mean_iat = sum(iats) / len(iats)
        if mean_iat == 0:
            return []

        variance = sum((t - mean_iat) ** 2 for t in iats) / len(iats)
        std_iat = variance ** 0.5
        cv = std_iat / mean_iat  # coefficient of variation

        # Low CV = regular intervals = likely beaconing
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


def _try_load_detectors() -> list[BaseDetector]:
    """Load detectors, skipping any with unmet dependencies."""
    detectors: list[BaseDetector] = [
        PortScanDetector(),
        ExfiltrationDetector(),
        BeaconingDetector(),
    ]

    # Try loading adapted versions of the research modules.
    # Each is wrapped in try/except — if it can't import, we skip it.
    # The core detectors above always work (no external deps).

    # For now, we register the core detectors that work purely from
    # FlowRecord data. The full research modules (http2_c2, ad_attacks, etc.)
    # require packet-level access and will be integrated in Phase 4.

    return detectors


def get_all_detectors() -> list[BaseDetector]:
    """Return all available detector instances."""
    return _try_load_detectors()
```

- [ ] **Step 4: Run test to verify it passes**

```bash
python -m pytest tests/test_adapters.py -v
```

- [ ] **Step 5: Commit**

```bash
git add shrike/detection/adapters.py tests/test_adapters.py
git commit -m "feat: add detector adapters with port scan, exfil, and beaconing"
```

---

## Phase 4: Analysis Engine + CLI

### Task 9: Analysis Engine (Orchestrator)

The engine ties parser → flow builder → detection → findings together.

**Files:**
- Create: `shrike/engine.py`
- Create: `tests/test_engine.py`

- [ ] **Step 1: Write test**

```python
# tests/test_engine.py
import struct
import tempfile
import os
from shrike.engine import ShrikeEngine


def _make_pcap_with_scan(n_ports: int = 25) -> str:
    """Create PCAP with a port scan pattern (many SYN to different ports)."""
    path = tempfile.mktemp(suffix=".pcap")
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for port in range(1, n_ports + 1):
            eth = b"\x00" * 6 + b"\x00" * 6 + b"\x08\x00"
            ip_hdr = bytes([
                0x45, 0x00, 0x00, 0x28,
                0x00, 0x01, 0x00, 0x00,
                0x40, 0x06, 0x00, 0x00,
                0xc0, 0xa8, 0x01, 0x0a,  # 192.168.1.10
                0x0a, 0x00, 0x00, 0x05,  # 10.0.0.5
            ])
            dst_port_bytes = port.to_bytes(2, "big")
            tcp_hdr = bytes([
                0xc0, 0x00,  # src port 49152
            ]) + dst_port_bytes + bytes([
                0x00, 0x00, 0x00, 0x01,
                0x00, 0x00, 0x00, 0x00,
                0x50, 0x02, 0xff, 0xff,
                0x00, 0x00, 0x00, 0x00,
            ])
            pkt_data = eth + ip_hdr + tcp_hdr
            f.write(struct.pack("<IIII", 1711123456, 0, len(pkt_data), len(pkt_data)))
            f.write(pkt_data)
    return path


def test_engine_detects_port_scan():
    pcap_path = _make_pcap_with_scan(25)
    try:
        engine = ShrikeEngine(pcap_path)
        results = engine.analyze()
        assert results["packet_count"] >= 25
        assert results["flow_count"] >= 20
        # Port scan detector should fire (25 ports > threshold of 20)
        scan_findings = [f for f in results["findings"] if f.finding_type == "PORT_SCAN"]
        assert len(scan_findings) >= 1
    finally:
        os.unlink(pcap_path)
```

- [ ] **Step 2: Run test to verify it fails**

```bash
python -m pytest tests/test_engine.py -v
```

- [ ] **Step 3: Implement ShrikeEngine**

Create `shrike/engine.py`:

```python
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

        # Phase 1: Parse packets and build flows
        packet_count = 0
        packet_findings: list[Finding] = []

        for pkt in self.parser.parse():
            packet_count += 1
            self.flow_builder.add_packet(pkt)

            # Per-packet detection
            pkt_results = self.registry.analyze_packet(pkt)
            packet_findings.extend(pkt_results)

        flows = self.flow_builder.get_flows()
        log.info("Parsed %d packets into %d flows", packet_count, len(flows))

        # Phase 2: Per-flow detection
        flow_findings: list[Finding] = []
        for flow in flows:
            results = self.registry.analyze(flow)
            flow_findings.extend(results)

        # Phase 3: Cross-flow / finalize detection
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
```

- [ ] **Step 4: Run test to verify it passes**

```bash
python -m pytest tests/test_engine.py -v
```

- [ ] **Step 5: Commit**

```bash
git add shrike/engine.py tests/test_engine.py
git commit -m "feat: add analysis engine orchestrating parse → flow → detect pipeline"
```

---

### Task 10: Click CLI

**Files:**
- Create: `shrike/cli.py`

- [ ] **Step 1: Write test**

```python
# tests/test_cli.py
import struct
import tempfile
import os
from click.testing import CliRunner
from shrike.cli import main


def _make_simple_pcap() -> str:
    path = tempfile.mktemp(suffix=".pcap")
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        eth = b"\x00" * 6 + b"\x00" * 6 + b"\x08\x00"
        ip_hdr = bytes([
            0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00,
            0x40, 0x06, 0x00, 0x00, 0xc0, 0xa8, 0x01, 0x0a,
            0x0a, 0x00, 0x00, 0x05,
        ])
        tcp_hdr = bytes([
            0xc0, 0x00, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0xff, 0xff,
            0x00, 0x00, 0x00, 0x00,
        ])
        pkt = eth + ip_hdr + tcp_hdr
        f.write(struct.pack("<IIII", 1711123456, 0, len(pkt), len(pkt)))
        f.write(pkt)
    return path


def test_cli_analyze():
    runner = CliRunner()
    pcap = _make_simple_pcap()
    try:
        result = runner.invoke(main, ["analyze", pcap])
        assert result.exit_code == 0
        assert "packet" in result.output.lower() or "flow" in result.output.lower()
    finally:
        os.unlink(pcap)


def test_cli_version():
    runner = CliRunner()
    result = runner.invoke(main, ["--version"])
    assert result.exit_code == 0
    assert "1.0.0" in result.output
```

- [ ] **Step 2: Run test to verify it fails**

```bash
python -m pytest tests/test_cli.py -v
```

- [ ] **Step 3: Implement CLI**

Create `shrike/cli.py`:

```python
"""Shrike CLI — Hunt What Hides in the Packets."""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

import click

from shrike import __version__


@click.group()
@click.version_option(__version__, prog_name="shrike")
@click.option("-v", "--verbose", is_flag=True, help="Enable debug logging")
def main(verbose: bool):
    """Shrike — Network forensics for the encrypted traffic era."""
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


@main.command()
@click.argument("pcap", type=click.Path(exists=True))
@click.option("-o", "--output", type=click.Path(), help="Output report path (HTML or JSON)")
@click.option("--json-out", is_flag=True, help="Output JSON instead of HTML")
def analyze(pcap: str, output: str | None, json_out: bool):
    """Analyze a PCAP file for threats."""
    from shrike.engine import ShrikeEngine

    click.echo(f"[*] Analyzing {pcap}...")

    engine = ShrikeEngine(pcap)
    results = engine.analyze()

    # Print summary
    click.echo(f"[+] {results['packet_count']} packets, {results['flow_count']} flows")
    click.echo(f"[+] {len(results['findings'])} findings ({results['elapsed_seconds']}s)")
    click.echo(f"[+] Detectors: {', '.join(results['detectors'])}")

    if results["findings"]:
        click.echo()
        click.echo("── Findings ─────────────────────────────────────")
        for f in results["findings"]:
            sev_colors = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "cyan", "LOW": "white", "INFO": "white"}
            sev = f.severity.name
            click.echo(click.style(f"  [{sev}]", fg=sev_colors.get(sev, "white")) +
                        f" {f.finding_type} — {f.description}")

    if json_out:
        out_path = output or str(Path(pcap).with_suffix(".json"))
        with open(out_path, "w") as fp:
            json.dump({
                "pcap": results["pcap_path"],
                "packets": results["packet_count"],
                "flows": results["flow_count"],
                "findings": [f.to_dict() for f in results["findings"]],
            }, fp, indent=2)
        click.echo(f"\n[+] JSON report saved to {out_path}")
    elif output:
        # HTML report generation (Phase 5)
        try:
            from shrike.reporting.html_reporter import generate_html_report
            generate_html_report(results, output)
            click.echo(f"\n[+] HTML report saved to {output}")
        except ImportError:
            click.echo("\n[!] HTML reporter not yet available. Use --json-out for now.")


if __name__ == "__main__":
    main()
```

- [ ] **Step 4: Run test to verify it passes**

```bash
python -m pytest tests/test_cli.py -v
```

- [ ] **Step 5: Test CLI directly**

```bash
cd /Users/fevra/Apps/Shrike
pip install -e .
shrike --version
# Should print: shrike, version 1.0.0
```

- [ ] **Step 6: Commit**

```bash
git add shrike/cli.py tests/test_cli.py
git commit -m "feat: add Click CLI with analyze command"
```

---

## Phase 5: HTML Report Generation (Jinja2)

### Task 11: Extract Jinja2 Template from v10 Dashboard

The v10 HTML file has hardcoded demo data. We need to:
1. Extract the HTML/CSS/JS shell as a Jinja2 template
2. Replace hardcoded data with `{{ variables }}`
3. Create a reporter that fills the template from real findings

**Files:**
- Create: `shrike/templates/report.html` (Jinja2 template derived from v10)
- Create: `shrike/reporting/html_reporter.py`
- Create: `tests/test_html_reporter.py`

- [ ] **Step 1: Study the v10 data injection points**

Open `sprints/sprint6/netwatch_v10.html` and identify where data is hardcoded. Look for:
- JavaScript data objects (usually `const DATA = {...}` or inline JSON)
- Hardcoded finding cards in the HTML
- Hardcoded stats in the summary tab
- Chart data arrays

The template needs `{{ }}` placeholders for:
- `{{ findings_json }}` — all findings as JSON for JS consumption
- `{{ summary }}` — packet count, flow count, finding counts by severity
- `{{ flows_json }}` — flow data for charts
- `{{ mitre_json }}` — MITRE technique mapping
- `{{ meta }}` — analysis metadata (pcap name, timestamp, duration)

- [ ] **Step 2: Create the Jinja2 template**

Copy the v10 HTML to `shrike/templates/report.html`. Then:
1. Replace "NETWATCH" with "SHRIKE" in the title and header
2. Replace all hardcoded data sections with Jinja2 variables
3. Keep all CSS and JS intact — only replace data injection points

The template should have a `<script>` section at the bottom that sets:
```html
<script>
const SHRIKE_DATA = {{ findings_json | safe }};
const SHRIKE_META = {{ meta_json | safe }};
const SHRIKE_FLOWS = {{ flows_json | safe }};
</script>
```

And all the existing JS code that renders findings should read from `SHRIKE_DATA` instead of inline constants.

**IMPORTANT:** This is the largest single task. The v10 HTML is 218KB. Focus on:
1. The data injection points (usually a few `<script>` blocks and some inline HTML)
2. The header branding (NETWATCH → SHRIKE)
3. Leave all CSS and visualization JS unchanged

- [ ] **Step 3: Create html_reporter.py**

```python
"""HTML report generator using Jinja2 template."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from shrike.models import Finding, FlowRecord

TEMPLATE_DIR = Path(__file__).parent.parent / "templates"


def generate_html_report(results: dict, output_path: str) -> None:
    """Generate an HTML report from analysis results."""
    env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)))
    template = env.get_template("report.html")

    findings: list[Finding] = results["findings"]
    flows: list[FlowRecord] = results["flows"]

    severity_counts = Counter(f.severity.name for f in findings)
    detector_counts = Counter(f.detector for f in findings)
    mitre_counts = Counter(tid for f in findings for tid in f.mitre_ids)

    meta = {
        "pcap": results["pcap_path"],
        "packets": results["packet_count"],
        "flows": results["flow_count"],
        "findings_total": len(findings),
        "elapsed": results["elapsed_seconds"],
        "detectors": results["detectors"],
        "severity_counts": dict(severity_counts),
        "detector_counts": dict(detector_counts),
    }

    findings_data = [f.to_dict() for f in findings]

    flows_data = [
        {
            "flow_id": fl.flow_id,
            "src_ip": fl.src_ip,
            "dst_ip": fl.dst_ip,
            "src_port": fl.src_port,
            "dst_port": fl.dst_port,
            "protocol": fl.protocol,
            "packets": fl.total_packets,
            "bytes": fl.total_bytes,
            "duration": round(fl.duration, 3),
        }
        for fl in flows[:500]  # Cap at 500 flows for report size
    ]

    mitre_data = [
        {"technique_id": tid, "count": count}
        for tid, count in mitre_counts.most_common()
    ]

    html = template.render(
        findings_json=json.dumps(findings_data),
        meta_json=json.dumps(meta),
        flows_json=json.dumps(flows_data),
        mitre_json=json.dumps(mitre_data),
    )

    Path(output_path).write_text(html)
```

- [ ] **Step 4: Write test**

```python
# tests/test_html_reporter.py
import tempfile
import os
from pathlib import Path
from shrike.models import Finding, Severity, FlowRecord


def test_html_report_generates():
    """HTML reporter should produce a valid HTML file."""
    # Only test if template exists
    template = Path(__file__).parent.parent / "shrike" / "templates" / "report.html"
    if not template.exists():
        import pytest
        pytest.skip("Template not yet created")

    from shrike.reporting.html_reporter import generate_html_report

    results = {
        "pcap_path": "test.pcap",
        "packet_count": 100,
        "flow_count": 10,
        "findings": [
            Finding(
                detector="port_scan",
                finding_type="PORT_SCAN",
                severity=Severity.HIGH,
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                src_port=0,
                dst_port=0,
                protocol="TCP",
                description="Port scan detected",
                evidence={"port_count": 25},
                mitre_ids=["T1046"],
            )
        ],
        "flows": [
            FlowRecord(
                flow_id="test-flow",
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                src_port=49152,
                dst_port=443,
                protocol="TCP",
                packets_fwd=10,
                bytes_fwd=1000,
                start_time=1.0,
                end_time=2.0,
            )
        ],
        "detectors": ["port_scan"],
        "elapsed_seconds": 0.5,
    }

    out = tempfile.mktemp(suffix=".html")
    try:
        generate_html_report(results, out)
        html = Path(out).read_text()
        assert "SHRIKE" in html or "shrike" in html.lower()
        assert len(html) > 1000
    finally:
        if os.path.exists(out):
            os.unlink(out)
```

- [ ] **Step 5: Run test**

```bash
python -m pytest tests/test_html_reporter.py -v
```

- [ ] **Step 6: Commit**

```bash
git add shrike/templates/ shrike/reporting/html_reporter.py tests/test_html_reporter.py
git commit -m "feat: add Jinja2 HTML report generator from v10 dashboard"
```

---

## Phase 6: Rebranding + Polish

### Task 12: Rebrand Netwatch → Shrike Throughout

**Files:**
- Modify: `README.md`
- Modify: `shrike/templates/report.html`
- Modify: All module docstrings (batch)

- [ ] **Step 1: Update README.md**

Replace all instances of "Netwatch" / "NETWATCH" / "netwatch" with "Shrike" / "SHRIKE" / "shrike" in `README.md`. Update:
- Title: "# SHRIKE"
- CLI examples: `shrike analyze`, not `netwatch analyze`
- GitHub URL (if present)
- Architecture diagram references

- [ ] **Step 2: Update template branding**

In `shrike/templates/report.html`:
- Title: "SHRIKE v1.0"
- Logo text: "SHRIKE"
- Tagline: "Hunt What Hides in the Packets"
- Footer/meta references

- [ ] **Step 3: Batch update module docstrings**

```bash
cd /Users/fevra/Apps/Shrike
find shrike/ -name "*.py" -exec sed -i '' 's/Netwatch/Shrike/g' {} +
find shrike/ -name "*.py" -exec sed -i '' 's/NETWATCH/SHRIKE/g' {} +
find shrike/ -name "*.py" -exec sed -i '' 's/netwatch/shrike/g' {} +
```

Verify no path references broke:
```bash
grep -r "netwatch" shrike/ --include="*.py" | grep -v "# " | head -20
```

- [ ] **Step 4: Commit**

```bash
git add README.md shrike/
git commit -m "chore: rebrand Netwatch to Shrike throughout"
```

---

### Task 13: Add MITRE ATT&CK Mapper

**Files:**
- Create: `shrike/mitre/mapper.py`

- [ ] **Step 1: Write test**

```python
# tests/test_mitre.py
from shrike.mitre.mapper import MitreMapper


def test_mapper_maps_technique():
    mapper = MitreMapper()
    info = mapper.get_technique("T1071.001")
    assert info is not None
    assert "Application Layer Protocol" in info["name"]


def test_mapper_unknown_technique():
    mapper = MitreMapper()
    info = mapper.get_technique("T9999")
    assert info is not None  # Should return a stub, not None
    assert info["name"] == "Unknown"
```

- [ ] **Step 2: Run test to verify it fails**

```bash
python -m pytest tests/test_mitre.py -v
```

- [ ] **Step 3: Implement mapper**

Create `shrike/mitre/mapper.py`:

```python
"""MITRE ATT&CK technique mapping.

Maps technique IDs (T1071.001, T1059, etc.) to names, tactics, and descriptions.
Uses a built-in lookup table covering all techniques referenced by Shrike detectors.
"""

from __future__ import annotations

# Technique database — covers all IDs used by Shrike detectors
_TECHNIQUES = {
    "T1046": {"name": "Network Service Discovery", "tactic": "Discovery"},
    "T1048": {"name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration"},
    "T1071": {"name": "Application Layer Protocol", "tactic": "Command and Control"},
    "T1071.001": {"name": "Application Layer Protocol: Web Protocols", "tactic": "Command and Control"},
    "T1071.004": {"name": "Application Layer Protocol: DNS", "tactic": "Command and Control"},
    "T1095": {"name": "Non-Application Layer Protocol", "tactic": "Command and Control"},
    "T1102": {"name": "Web Service", "tactic": "Command and Control"},
    "T1102.002": {"name": "Web Service: Bidirectional Communication", "tactic": "Command and Control"},
    "T1059": {"name": "Command and Scripting Interpreter", "tactic": "Execution"},
    "T1059.007": {"name": "Command and Scripting Interpreter: JavaScript", "tactic": "Execution"},
    "T1195.003": {"name": "Supply Chain Compromise: Compromise Hardware Supply Chain", "tactic": "Initial Access"},
    "T1205": {"name": "Traffic Signaling", "tactic": "Defense Evasion"},
    "T1219": {"name": "Remote Access Software", "tactic": "Command and Control"},
    "T1496": {"name": "Resource Hijacking", "tactic": "Impact"},
    "T1557": {"name": "Adversary-in-the-Middle", "tactic": "Credential Access"},
    "T1557.001": {"name": "LLMNR/NBT-NS Poisoning and SMB Relay", "tactic": "Credential Access"},
    "T1558.003": {"name": "Steal or Forge Kerberos Tickets: Kerberoasting", "tactic": "Credential Access"},
    "T1558.004": {"name": "Steal or Forge Kerberos Tickets: AS-REP Roasting", "tactic": "Credential Access"},
    "T1003.006": {"name": "OS Credential Dumping: DCSync", "tactic": "Credential Access"},
    "T1021.002": {"name": "Remote Services: SMB/Windows Admin Shares", "tactic": "Lateral Movement"},
    "T1087.002": {"name": "Account Discovery: Domain Account", "tactic": "Discovery"},
    "T1573": {"name": "Encrypted Channel", "tactic": "Command and Control"},
    "T1567": {"name": "Exfiltration Over Web Service", "tactic": "Exfiltration"},
    # ICS techniques
    "T0846": {"name": "Remote System Discovery (ICS)", "tactic": "Discovery"},
    "T0855": {"name": "Unauthorized Command Message (ICS)", "tactic": "Impair Process Control"},
    "T0813": {"name": "Denial of Control (ICS)", "tactic": "Impact"},
    "T0862": {"name": "Supply Chain Compromise (ICS)", "tactic": "Initial Access"},
    "T0885": {"name": "Commonly Used Port (ICS)", "tactic": "Command and Control"},
    "T0800": {"name": "Activate Firmware Update Mode (ICS)", "tactic": "Inhibit Response Function"},
}


class MitreMapper:
    """Map finding technique IDs to MITRE ATT&CK metadata."""

    def get_technique(self, technique_id: str) -> dict:
        if technique_id in _TECHNIQUES:
            return {"id": technique_id, **_TECHNIQUES[technique_id]}
        return {"id": technique_id, "name": "Unknown", "tactic": "Unknown"}

    def map_findings(self, findings: list) -> list[dict]:
        """Map a list of findings to their MITRE techniques."""
        seen = set()
        results = []
        for f in findings:
            for tid in f.mitre_ids:
                if tid not in seen:
                    seen.add(tid)
                    results.append(self.get_technique(tid))
        return results
```

- [ ] **Step 4: Run test to verify it passes**

```bash
python -m pytest tests/test_mitre.py -v
```

- [ ] **Step 5: Commit**

```bash
git add shrike/mitre/mapper.py tests/test_mitre.py
git commit -m "feat: add MITRE ATT&CK technique mapper"
```

---

## Phase 7: Integration Testing + Demo

### Task 14: End-to-End Integration Test

**Files:**
- Create: `tests/test_integration.py`

- [ ] **Step 1: Write integration test**

```python
# tests/test_integration.py
"""End-to-end integration test: PCAP → engine → findings → JSON report."""

import json
import struct
import tempfile
import os
from pathlib import Path

from shrike.engine import ShrikeEngine


def _build_pcap(packets_spec: list[dict]) -> str:
    """Build a PCAP from packet specifications."""
    path = tempfile.mktemp(suffix=".pcap")
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for spec in packets_spec:
            eth = b"\x00" * 6 + b"\x00" * 6 + b"\x08\x00"
            src_octets = [int(x) for x in spec["src_ip"].split(".")]
            dst_octets = [int(x) for x in spec["dst_ip"].split(".")]
            total_len = 40 + len(spec.get("payload", b""))
            ip_hdr = bytes([
                0x45, 0x00, (total_len >> 8) & 0xff, total_len & 0xff,
                0x00, 0x01, 0x00, 0x00,
                0x40, 0x06, 0x00, 0x00,
            ] + src_octets + dst_octets)
            sport = spec.get("src_port", 49152)
            dport = spec.get("dst_port", 443)
            tcp_hdr = sport.to_bytes(2, "big") + dport.to_bytes(2, "big") + bytes([
                0x00, 0x00, 0x00, 0x01,
                0x00, 0x00, 0x00, 0x00,
                0x50, 0x02, 0xff, 0xff,
                0x00, 0x00, 0x00, 0x00,
            ])
            payload = spec.get("payload", b"")
            pkt_data = eth + ip_hdr + tcp_hdr + payload
            ts = int(spec.get("timestamp", 1711123456))
            f.write(struct.pack("<IIII", ts, 0, len(pkt_data), len(pkt_data)))
            f.write(pkt_data)
    return path


def test_full_pipeline_port_scan():
    """Full pipeline should detect a port scan."""
    specs = [
        {"src_ip": "192.168.1.100", "dst_ip": "10.0.0.5",
         "src_port": 49152, "dst_port": port}
        for port in range(1, 30)
    ]
    pcap = _build_pcap(specs)
    try:
        engine = ShrikeEngine(pcap)
        results = engine.analyze()

        assert results["packet_count"] == 29
        assert results["flow_count"] >= 20
        assert any(f.finding_type == "PORT_SCAN" for f in results["findings"])

        # Verify JSON serialization works
        findings_json = [f.to_dict() for f in results["findings"]]
        json_str = json.dumps(findings_json)
        assert len(json_str) > 10
    finally:
        os.unlink(pcap)


def test_full_pipeline_clean_traffic():
    """Clean traffic should produce no findings."""
    specs = [
        {"src_ip": "192.168.1.10", "dst_ip": "10.0.0.5",
         "src_port": 49152, "dst_port": 443, "timestamp": 1711123456 + i}
        for i in range(5)
    ]
    pcap = _build_pcap(specs)
    try:
        engine = ShrikeEngine(pcap)
        results = engine.analyze()
        assert results["packet_count"] == 5
        # 5 packets to same port should NOT trigger port scan
        scan_findings = [f for f in results["findings"] if f.finding_type == "PORT_SCAN"]
        assert len(scan_findings) == 0
    finally:
        os.unlink(pcap)
```

- [ ] **Step 2: Run integration test**

```bash
python -m pytest tests/test_integration.py -v
```

- [ ] **Step 3: Fix any failures**

If tests fail, debug and fix. Common issues:
- Import errors from migrated modules
- Missing type conversions
- Flow builder edge cases

- [ ] **Step 4: Commit**

```bash
git add tests/test_integration.py
git commit -m "test: add end-to-end integration tests"
```

---

### Task 15: Install and Demo

- [ ] **Step 1: Install in development mode**

```bash
cd /Users/fevra/Apps/Shrike
pip install -e ".[full]" 2>&1 | tail -5
```

- [ ] **Step 2: Run all tests**

```bash
python -m pytest tests/ -v
```

- [ ] **Step 3: Test CLI with a sample PCAP**

If you have a test PCAP file:
```bash
shrike analyze path/to/sample.pcap --json-out
```

If not, generate a simple one:
```bash
python -c "
import struct
with open('/tmp/test.pcap', 'wb') as f:
    f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for port in range(1, 30):
        eth = b'\x00' * 12 + b'\x08\x00'
        ip = bytes([0x45,0,0,40,0,1,0,0,64,6,0,0,192,168,1,10,10,0,0,5])
        tcp = (49152).to_bytes(2,'big') + port.to_bytes(2,'big') + bytes(16)
        pkt = eth + ip + tcp
        f.write(struct.pack('<IIII', 1711123456, 0, len(pkt), len(pkt)))
        f.write(pkt)
"
shrike analyze /tmp/test.pcap --json-out
```

Expected output:
```
[*] Analyzing /tmp/test.pcap...
[+] 29 packets, 29 flows
[+] 1 findings (0.05s)
[+] Detectors: port_scan, exfiltration, beaconing

── Findings ─────────────────────────────────────
  [HIGH] PORT_SCAN — Port scan: 29 unique ports from 192.168.1.10

[+] JSON report saved to /tmp/test.json
```

- [ ] **Step 4: Commit any remaining fixes**

```bash
git add -A
git commit -m "chore: polish and finalize for demo"
```

---

## Phase 8: Final Commits + Git Hygiene

### Task 16: Add Existing Project Files to Git

- [ ] **Step 1: Stage project files**

```bash
cd /Users/fevra/Apps/Shrike
git add README.md
git add Logo/
git add docs/
git add Pzer0/
git add sprints/
git add ui/
git add netwatch_v5.html netwatch_report.html
git add additional-dashboard-features.md
```

- [ ] **Step 2: Commit existing work**

```bash
git commit -m "feat: add existing research, sprint modules, and HTML dashboards

Includes:
- 25 detection modules across 6 sprints (39K+ lines)
- HTML dashboard v3-v10 evolution
- Research docs covering 11 detection frontiers
- Execution plans and roadmaps"
```

- [ ] **Step 3: Tag v1.0.0**

```bash
git tag -a v1.0.0 -m "Shrike v1.0.0 — Hunt What Hides in the Packets"
```

---

## Summary: What Each Phase Delivers

| Phase | Deliverable | Tasks |
|-------|------------|-------|
| 1 | Git repo + package scaffolding | 1-2 |
| 2 | Data models + core engine (parser, flow builder, registry) | 3-6 |
| 3 | All 25 modules migrated into `shrike/` package | 7-8 |
| 4 | Working `shrike analyze` CLI | 9-10 |
| 5 | HTML report generation from real data | 11 |
| 6 | Rebrand to Shrike + MITRE mapper | 12-13 |
| 7 | Integration tests + working demo | 14-15 |
| 8 | Git hygiene + v1.0.0 tag | 16 |

**After Phase 4:** You have a working CLI that can analyze PCAPs and detect port scans, exfiltration, and beaconing — enough for a demo.

**After Phase 5:** The HTML dashboard renders real findings instead of demo data.

**After Phase 7:** Full integration tests prove it works. Resume-ready.

---

## What This Plan Does NOT Cover (Intentional Deferral)

These are the "nice to have" items from the research docs. They can be added incrementally after v1.0:

- Wiring up all 25 research modules to the BaseDetector interface (currently 3 core detectors work; the research modules are *present* in the package but need individual adapter wrappers that translate their specific APIs)
- Live capture mode (`shrike capture --interface eth0`)
- eBPF integration (Linux-only, requires root)
- Full IOC enrichment pipeline (VirusTotal, AbuseIPDB API calls)
- Zeek log ingestion
- STIX/MISP/Sigma export
- Multi-PCAP merge analysis
- ML model training pipelines
- GitHub Actions CI/CD
