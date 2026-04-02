import struct
import tempfile
import os
from shrike.engine import ShrikeEngine
from shrike.reporting.html_reporter import generate_html_report


def _make_pcap_with_scan(n_ports: int = 25) -> str:
    """Create PCAP with a port scan pattern."""
    path = tempfile.mktemp(suffix=".pcap")
    with open(path, "wb") as f:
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


def test_html_report_generation():
    pcap_path = _make_pcap_with_scan(25)
    report_path = tempfile.mktemp(suffix=".html")
    try:
        engine = ShrikeEngine(pcap_path)
        results = engine.analyze()
        output = generate_html_report(results, report_path)

        assert output.exists()
        html = output.read_text()
        assert "SHRIKE" in html
        assert "const FINDINGS" in html
        assert "const MITRE" in html
        assert len(html) > 10000
    finally:
        os.unlink(pcap_path)
        if os.path.exists(report_path):
            os.unlink(report_path)
