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
    eth = b"\x00" * 6 + b"\x00" * 6 + b"\x08\x00"
    ip_hdr = bytes([
        0x45, 0x00, 0x00, 0x28,
        0x00, 0x01, 0x00, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0xc0, 0xa8, 0x01, 0x0a,  # 192.168.1.10
        0x0a, 0x00, 0x00, 0x05,  # 10.0.0.5
    ])
    tcp_hdr = bytes([
        0xc0, 0x00, 0x01, 0xbb,  # src=49152, dst=443
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00,
        0x50, 0x02, 0xff, 0xff,
        0x00, 0x00, 0x00, 0x00,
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
