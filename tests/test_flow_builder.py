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
    assert len(flows) == 1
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
