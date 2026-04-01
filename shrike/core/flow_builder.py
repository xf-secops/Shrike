"""Aggregate packets into bidirectional flow records."""

from __future__ import annotations

from shrike.models import FlowRecord


class FlowBuilder:
    """Groups packets into bidirectional flows by 5-tuple."""

    def __init__(self):
        self._flows: dict[str, FlowRecord] = {}
        self._flow_dirs: dict[str, tuple[str, str]] = {}

    def _make_flow_key(self, pkt: dict) -> tuple[str, bool]:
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
