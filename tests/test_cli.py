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
