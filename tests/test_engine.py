import struct
import tempfile
import os
from shrike.engine import ShrikeEngine


def _make_pcap_with_scan(n_ports: int = 25) -> str:
    """Create PCAP with a port scan pattern."""
    path = tempfile.mktemp(suffix=".pcap")
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for port in range(1, n_ports + 1):
            eth = b"\x00" * 6 + b"\x00" * 6 + b"\x08\x00"
            ip_hdr = bytes([
                0x45, 0x00, 0x00, 0x28,
                0x00, 0x01, 0x00, 0x00,
                0x40, 0x06, 0x00, 0x00,
                0xc0, 0xa8, 0x01, 0x0a,
                0x0a, 0x00, 0x00, 0x05,
            ])
            dst_port_bytes = port.to_bytes(2, "big")
            tcp_hdr = bytes([
                0xc0, 0x00,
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
        scan_findings = [f for f in results["findings"] if f.finding_type == "PORT_SCAN"]
        assert len(scan_findings) >= 1
    finally:
        os.unlink(pcap_path)
