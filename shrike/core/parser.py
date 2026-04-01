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
