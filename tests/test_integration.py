"""End-to-end integration test: PCAP → engine → findings → HTML report."""

import struct
import tempfile
import os
from pathlib import Path

from click.testing import CliRunner
from shrike.cli import main
from shrike.engine import ShrikeEngine
from shrike.reporting.html_reporter import generate_html_report
from shrike.mitre.mapper import enrich_findings


def _make_scan_pcap(n_ports: int = 25) -> str:
    """Create PCAP with a port scan pattern across many ports."""
    path = tempfile.mktemp(suffix=".pcap")
    with open(path, "wb") as f:
        # PCAP global header
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for port in range(1, n_ports + 1):
            eth = b"\x00" * 6 + b"\x00" * 6 + b"\x08\x00"
            ip_hdr = bytes([
                0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00,
                0x40, 0x06, 0x00, 0x00, 0xc0, 0xa8, 0x01, 0x0a,
                0x0a, 0x00, 0x00, 0x05,
            ])
            dst_port_bytes = port.to_bytes(2, "big")
            tcp_hdr = bytes([0xc0, 0x00]) + dst_port_bytes + bytes([
                0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                0x50, 0x02, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
            ])
            pkt_data = eth + ip_hdr + tcp_hdr
            f.write(struct.pack("<IIII", 1711123456, 0, len(pkt_data), len(pkt_data)))
            f.write(pkt_data)
    return path


def test_full_pipeline():
    """Test the complete pipeline: parse → flows → detect → report."""
    pcap = _make_scan_pcap(25)
    report = tempfile.mktemp(suffix=".html")
    try:
        # 1. Engine analysis
        engine = ShrikeEngine(pcap)
        results = engine.analyze()

        assert results["packet_count"] == 25
        assert results["flow_count"] >= 20
        assert len(results["detectors"]) >= 3

        # 2. Should detect port scan
        scan_findings = [f for f in results["findings"] if f.finding_type == "PORT_SCAN"]
        assert len(scan_findings) >= 1

        # 3. MITRE enrichment
        enrich_findings(results["findings"])
        for f in scan_findings:
            assert "mitre_tactics" in f.evidence
            assert "Discovery" in f.evidence["mitre_tactics"]

        # 4. HTML report generation
        output = generate_html_report(results, report)
        assert output.exists()
        html = output.read_text()
        assert "SHRIKE" in html
        assert "PORT_SCAN" in html or "Port Scan" in html

    finally:
        os.unlink(pcap)
        if os.path.exists(report):
            os.unlink(report)


def test_cli_with_json_output():
    """Test CLI end-to-end with JSON output."""
    pcap = _make_scan_pcap(25)
    json_out = tempfile.mktemp(suffix=".json")
    try:
        runner = CliRunner()
        result = runner.invoke(main, ["analyze", pcap, "--json-out", "-o", json_out])
        assert result.exit_code == 0
        assert "findings" in result.output.lower() or "flow" in result.output.lower()
        assert os.path.exists(json_out)

        import json
        with open(json_out) as f:
            data = json.load(f)
        assert "findings" in data
        assert data["packets"] == 25
    finally:
        os.unlink(pcap)
        if os.path.exists(json_out):
            os.unlink(json_out)


def test_cli_with_html_output():
    """Test CLI end-to-end with HTML report output."""
    pcap = _make_scan_pcap(25)
    html_out = tempfile.mktemp(suffix=".html")
    try:
        runner = CliRunner()
        result = runner.invoke(main, ["analyze", pcap, "-o", html_out])
        assert result.exit_code == 0
        assert os.path.exists(html_out)

        html = Path(html_out).read_text()
        assert "SHRIKE" in html
        assert len(html) > 10000
    finally:
        os.unlink(pcap)
        if os.path.exists(html_out):
            os.unlink(html_out)
