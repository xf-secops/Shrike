"""
netwatch/detection/ot_attacks.py
─────────────────────────────────────────────────────────────
OT/ICS Attack Detection — Modbus TCP + DNP3 Protocol Suite.

Why OT detection from network matters:
  - OT devices (PLCs, RTUs, sensors) run on legacy protocols with
    zero authentication — any packet on the right port can command them
  - Stuxnet, Industroyer/Crashoverride, TRITON all used ICS protocols
  - "IT/OT convergence" means these devices are increasingly reachable
    from enterprise networks after lateral movement

Two protocols covered:

  Modbus TCP (port 502):
    - Most widely deployed OT protocol (40+ years old)
    - Zero authentication by design
    - Function codes: 0x01-0x04 = read, 0x05/0x06/0x0F/0x10 = write
    - Attack: sequential unit ID sweep = device topology recon
    - Attack: write from non-HMI IP = unauthorized process control

  DNP3 (port 20000):
    - Power grid / water / SCADA protocol
    - Application layer function codes: 0x01=READ, 0x03=DIRECT_OP, 0x04=DIR_OP_NR
    - Object Group 12 = Binary Output Command (control breakers/switches)
    - Object Group 41 = Analog Output Command (set setpoints/valves)
    - Attack: control from non-authorized source
    - Attack: unsolicited responses = device spoofing

MITRE ATT&CK for ICS:
  T0846 — Remote System Discovery (Modbus unit ID sweep)
  T0855 — Unauthorized Command Message (write from non-HMI)
  T0813 — Denial of Control (DNP3 control from attacker)
  T0831 — Manipulation of Control (spoofed DNP3 commands)

Usage:
    detector = OTAttackDetector(
        hmi_ips={'10.0.0.10', '10.0.0.11'},  # Engineering stations
        known_rtus={'192.168.100.5', '192.168.100.6'},
    )
    for pkt in ot_packets:
        findings = detector.on_packet(
            src_ip, dst_ip, dst_port, payload, timestamp
        )
"""

from __future__ import annotations

import logging
import struct
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("netwatch.detection.ot")

# ─── Protocol ports ───────────────────────────────────────────────────────────

MODBUS_PORT = 502
DNP3_PORT   = 20000

# ─── Modbus function codes ────────────────────────────────────────────────────

MODBUS_READ_FCS:  set[int] = {0x01, 0x02, 0x03, 0x04}     # Read operations
MODBUS_WRITE_FCS: set[int] = {0x05, 0x06, 0x0F, 0x10}     # Write operations
MODBUS_FC_NAMES: dict[int, str] = {
    0x01: 'Read Coils',
    0x02: 'Read Discrete Inputs',
    0x03: 'Read Holding Registers',
    0x04: 'Read Input Registers',
    0x05: 'Write Single Coil',
    0x06: 'Write Single Register',
    0x0F: 'Write Multiple Coils',
    0x10: 'Write Multiple Registers',
    0x2B: 'Read Device Identification',
}

# Modbus exception response: FC | 0x80
MODBUS_EXCEPTION_MASK = 0x80

# ─── DNP3 constants ───────────────────────────────────────────────────────────

DNP3_MAGIC = b'\x05\x64'    # Data Link Layer start bytes

# Application Layer Function Codes
DNP3_FC_NAMES: dict[int, str] = {
    0x00: 'CONFIRM',
    0x01: 'READ',
    0x02: 'WRITE',
    0x03: 'SELECT',
    0x04: 'OPERATE',
    0x05: 'DIRECT_OPERATE',
    0x06: 'DIRECT_OPERATE_NR',
    0x07: 'IMMED_FREEZE',
    0x08: 'IMMED_FREEZE_NR',
    0x13: 'COLD_RESTART',
    0x14: 'WARM_RESTART',
    0x81: 'RESPONSE',
    0x82: 'UNSOLICITED_RESPONSE',
}

# DNP3 Object Groups that indicate control commands
DNP3_CONTROL_GROUPS: set[int] = {12, 41}   # Binary/Analog Output Command
DNP3_HIGH_VALUE_GROUPS: set[int] = {20, 21, 22, 23, 30, 32}  # Counters/Analogs

# Sigma rules
SIGMA_MODBUS_SWEEP = """title: Modbus Unit ID Sweep — ICS Device Reconnaissance
id: netwatch-T0846-modbus-sweep
status: experimental
description: >
  Sequential Modbus requests to multiple unit IDs from a single source.
  Indicates automated ICS topology discovery — a precursor to targeted
  unauthorized command injection.
author: Netwatch / fevra.dev
date: 2026/03/29
logsource:
  category: network
  product: zeek
detection:
  selection:
    dst_port: 502
  condition: selection  # Correlation logic in SIEM
level: high
tags:
  - attack.ics
  - attack.t0846
"""

SIGMA_MODBUS_WRITE = """title: Unauthorized Modbus Write from Non-HMI Host
id: netwatch-T0855-modbus-write
status: experimental
description: >
  Modbus write function code from a source not in the authorized HMI list.
  In normal OT environments, only engineering workstations and HMI systems
  should send write commands to PLCs.
author: Netwatch / fevra.dev
date: 2026/03/29
logsource:
  category: network
  product: zeek
detection:
  selection:
    dst_port: 502
    modbus.func_code|in: [5, 6, 15, 16]
  filter_hmi:
    src_ip|cidr: '10.0.0.0/24'  # Adjust to HMI subnet
  condition: selection and not filter_hmi
level: critical
tags:
  - attack.ics
  - attack.t0855
"""

SIGMA_DNP3_CONTROL = """title: DNP3 Direct Operate Command from Non-Authorized Source
id: netwatch-T0813-dnp3-control
status: experimental
description: >
  DNP3 application function code Direct Operate (FC=5) or OPERATE (FC=4)
  with Object Group 12 (Binary Output) or 41 (Analog Output) from a source
  not in the authorized RTU/HMI list.
author: Netwatch / fevra.dev
date: 2026/03/29
logsource:
  category: network
  product: zeek
detection:
  selection:
    dst_port: 20000
    dnp3.fc|in: [4, 5, 6]
    dnp3.obj_group|in: [12, 41]
  condition: selection
level: critical
tags:
  - attack.ics
  - attack.t0813
"""


# ─── Data structures ──────────────────────────────────────────────────────────

@dataclass
class ModbusMessage:
    transaction_id: int
    unit_id:        int
    function_code:  int
    is_exception:   bool
    data:           bytes
    src_ip:         str
    timestamp:      float


@dataclass
class DNP3Message:
    src_address:  int   # DNP3 source address
    dst_address:  int   # DNP3 destination address
    app_fc:       int   # Application function code
    obj_groups:   list[int]   # Object groups found in message
    is_unsolicited: bool
    src_ip:       str
    timestamp:    float


@dataclass
class OTFinding:
    finding_type:  str
    severity:      str
    src_ip:        str
    dst_ip:        str
    dst_port:      int
    protocol:      str
    title:         str
    description:   str
    evidence:      dict
    technique:     str
    notes:         list[str]
    sigma_rule:    str = ""
    timestamp:     float = field(default_factory=time.time)

    def __str__(self) -> str:
        return (f"[{self.severity}] {self.finding_type} [{self.protocol}] | "
                f"{self.src_ip} → {self.dst_ip}:{self.dst_port} | "
                f"{self.description[:80]}")

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


# ─── Modbus parser ────────────────────────────────────────────────────────────

def parse_modbus(data: bytes, src_ip: str, ts: float) -> Optional[ModbusMessage]:
    """
    Parse Modbus TCP Application Data Unit.
    MBAP header: transaction_id(2) + protocol_id(2) + length(2) + unit_id(1)
    PDU: function_code(1) + data(N)
    """
    if len(data) < 8:
        return None
    try:
        tx_id   = struct.unpack_from('!H', data, 0)[0]
        proto   = struct.unpack_from('!H', data, 2)[0]
        length  = struct.unpack_from('!H', data, 4)[0]
        unit_id = data[6]
        if proto != 0:   # Must be 0 for Modbus
            return None
        if len(data) < 7 + length - 1:
            return None
        fc           = data[7]
        is_exception = bool(fc & MODBUS_EXCEPTION_MASK)
        actual_fc    = fc & ~MODBUS_EXCEPTION_MASK if is_exception else fc
        pdu_data     = data[8:7 + length]

        return ModbusMessage(
            transaction_id=tx_id, unit_id=unit_id,
            function_code=actual_fc, is_exception=is_exception,
            data=pdu_data, src_ip=src_ip, timestamp=ts,
        )
    except (IndexError, struct.error):
        return None


# ─── DNP3 parser ──────────────────────────────────────────────────────────────

def parse_dnp3(data: bytes, src_ip: str, ts: float) -> Optional[DNP3Message]:
    """
    Parse DNP3 Data Link Layer header and Application Layer function code.
    DNP3 DL header: 0x0564 + length(1) + control(1) + dst(2LE) + src(2LE) + CRC(2)
    Transport Layer: 1 byte (FIR/FIN + sequence)
    Application Layer: control(1) + fc(1) + objects...
    """
    if len(data) < 10:
        return None
    if data[:2] != DNP3_MAGIC:
        return None
    try:
        dl_length  = data[2]
        dl_control = data[3]
        dst_addr   = struct.unpack_from('<H', data, 4)[0]
        src_addr   = struct.unpack_from('<H', data, 6)[0]
        # Skip CRC (2 bytes at offset 8)

        # Transport layer at offset 10
        if len(data) < 12:
            return None
        tl = data[10]

        # Application layer at offset 11
        if len(data) < 13:
            return None
        app_control = data[11]
        app_fc      = data[12]

        is_unsolicited = (app_fc == 0x82)

        # Parse object groups from the application layer
        obj_groups: list[int] = []
        offset = 13
        while offset + 3 <= len(data):
            obj_group  = data[offset]
            obj_var    = data[offset + 1]
            qualifier  = data[offset + 2]
            if obj_group == 0:
                break
            obj_groups.append(obj_group)
            # Skip past this object header + data (simplified — no full parsing)
            # Just look for the object groups we care about
            offset += 4   # Minimum step

        return DNP3Message(
            src_address=src_addr, dst_address=dst_addr,
            app_fc=app_fc, obj_groups=obj_groups,
            is_unsolicited=is_unsolicited,
            src_ip=src_ip, timestamp=ts,
        )
    except (IndexError, struct.error):
        return None


# ─── Main detector ────────────────────────────────────────────────────────────

class OTAttackDetector:
    """
    Detects ICS/OT attacks from Modbus TCP and DNP3 protocol traffic.

    Usage:
        detector = OTAttackDetector(
            hmi_ips={'10.0.0.10'},
            known_rtus={'192.168.100.5'},
        )
        for pkt in ot_network_packets:
            findings = detector.on_packet(
                src_ip, dst_ip, dst_port, payload, timestamp
            )
    """

    def __init__(
        self,
        hmi_ips:     Optional[set[str]] = None,
        known_rtus:  Optional[set[str]] = None,
        sweep_threshold: int = 8,   # Unit IDs to trigger sweep detection
    ) -> None:
        self.hmi_ips       = hmi_ips or set()
        self.known_rtus    = known_rtus or set()
        self.sweep_threshold = sweep_threshold

        # Modbus sweep tracking: src_ip → set of unit_ids seen
        self._modbus_unit_ids:  dict[str, set[int]]   = defaultdict(set)
        self._modbus_req_times: dict[str, list[float]] = defaultdict(list)

        # DNP3 state tracking
        self._dnp3_messages: list[DNP3Message] = []

        self._emitted: dict[str, float] = {}
        self._dedup_s = 120.0
        self.stats: dict[str, int] = defaultdict(int)

    def on_packet(
        self,
        src_ip:    str,
        dst_ip:    str,
        dst_port:  int,
        payload:   bytes,
        timestamp: float = 0.0,
    ) -> list[OTFinding]:
        ts = timestamp or time.time()
        if dst_port == MODBUS_PORT:
            return self._on_modbus(payload, src_ip, dst_ip, ts)
        elif dst_port == DNP3_PORT:
            return self._on_dnp3(payload, src_ip, dst_ip, ts)
        return []

    # ── Modbus detection ───────────────────────────────────────────────────────

    def _on_modbus(
        self, payload: bytes, src_ip: str, dst_ip: str, ts: float
    ) -> list[OTFinding]:
        msg = parse_modbus(payload, src_ip, ts)
        if msg is None:
            return []
        if msg.is_exception:
            return []  # Exception responses — normal operation

        self.stats['modbus_packets'] += 1
        findings: list[OTFinding] = []

        # Track unit IDs and request times for sweep detection
        self._modbus_unit_ids[src_ip].add(msg.unit_id)
        self._modbus_req_times[src_ip].append(ts)

        fc   = msg.function_code
        fc_name = MODBUS_FC_NAMES.get(fc, f'FC=0x{fc:02X}')

        # ── Detection 1: Unit ID sweep ─────────────────────────────────────────
        unit_ids = self._modbus_unit_ids[src_ip]
        req_times = self._modbus_req_times[src_ip]
        # Sweep = many unique unit IDs within a short window
        recent_times = [t for t in req_times if ts - t <= 60.0]
        if (len(unit_ids) >= self.sweep_threshold
                and len(recent_times) >= self.sweep_threshold):
            key = f'MODBUS_SWEEP_{src_ip}'
            if not self._dedup(key, ts):
                self.stats['modbus_sweep'] += 1
                uid_range = f'{min(unit_ids)}–{max(unit_ids)}'
                findings.append(OTFinding(
                    finding_type = 'MODBUS_UNIT_ID_SWEEP',
                    severity     = 'HIGH',
                    src_ip       = src_ip, dst_ip=dst_ip, dst_port=MODBUS_PORT,
                    protocol     = 'Modbus TCP',
                    title        = f'Modbus Unit ID Sweep — {len(unit_ids)} devices',
                    description  = (
                        f'{src_ip} queried {len(unit_ids)} Modbus unit IDs '
                        f'(range {uid_range}) in {len(recent_times)} requests/60s. '
                        'Sequential unit ID scanning = ICS device topology reconnaissance. '
                        'Precursor to targeted unauthorized command injection.'
                    ),
                    evidence     = {
                        'src_ip':    src_ip,
                        'unit_ids':  sorted(unit_ids),
                        'uid_range': uid_range,
                        'req_rate':  len(recent_times),
                    },
                    technique = 'T0846',
                    notes     = [
                        f'Sweep: {len(unit_ids)} unit IDs ({uid_range}) in 60s',
                        'T0846 Remote System Discovery (ICS)',
                        'Precursor to: T0855 Unauthorized Command Message',
                    ],
                    sigma_rule = SIGMA_MODBUS_SWEEP,
                    timestamp  = ts,
                ))

        # ── Detection 2: Write from non-HMI ───────────────────────────────────
        if fc in MODBUS_WRITE_FCS and src_ip not in self.hmi_ips:
            key = f'MODBUS_WRITE_{src_ip}_{msg.unit_id}'
            if not self._dedup(key, ts):
                self.stats['modbus_unauthorized_write'] += 1
                findings.append(OTFinding(
                    finding_type = 'MODBUS_UNAUTHORIZED_WRITE',
                    severity     = 'CRITICAL',
                    src_ip       = src_ip, dst_ip=dst_ip, dst_port=MODBUS_PORT,
                    protocol     = 'Modbus TCP',
                    title        = f'Unauthorized Modbus Write: {fc_name} (Unit {msg.unit_id})',
                    description  = (
                        f'{src_ip} sent Modbus {fc_name} (FC=0x{fc:02X}) to '
                        f'unit ID {msg.unit_id}. '
                        f'Source is not in authorized HMI list ({self.hmi_ips or "none configured"}). '
                        'Unauthorized write commands can damage industrial equipment, '
                        'cause unsafe operating conditions, or trigger emergency shutdowns.'
                    ),
                    evidence     = {
                        'src_ip':      src_ip,
                        'unit_id':     msg.unit_id,
                        'function_code': f'0x{fc:02X} {fc_name}',
                        'is_hmi':      src_ip in self.hmi_ips,
                        'hmi_ips':     list(self.hmi_ips)[:5],
                    },
                    technique = 'T0855',
                    notes     = [
                        f'Write command: {fc_name} (FC=0x{fc:02X}) to Unit {msg.unit_id}',
                        f'Source {src_ip} NOT in HMI allowlist',
                        'T0855 Unauthorized Command Message — physical process impact possible',
                    ],
                    sigma_rule = SIGMA_MODBUS_WRITE,
                    timestamp  = ts,
                ))

        return findings

    # ── DNP3 detection ─────────────────────────────────────────────────────────

    def _on_dnp3(
        self, payload: bytes, src_ip: str, dst_ip: str, ts: float
    ) -> list[OTFinding]:
        msg = parse_dnp3(payload, src_ip, ts)
        if msg is None:
            return []

        self.stats['dnp3_packets'] += 1
        self._dnp3_messages.append(msg)
        findings: list[OTFinding] = []

        fc = msg.app_fc
        fc_name = DNP3_FC_NAMES.get(fc, f'FC=0x{fc:02X}')

        # ── Detection 1: Control command from unauthorized source ──────────────
        control_fcs = {0x03, 0x04, 0x05, 0x06}   # SELECT, OPERATE, DIRECT_OP, DIRECT_OP_NR
        has_control_group = any(g in DNP3_CONTROL_GROUPS for g in msg.obj_groups)

        if fc in control_fcs and src_ip not in self.hmi_ips:
            key = f'DNP3_CTRL_{src_ip}_{msg.dst_address}'
            if not self._dedup(key, ts):
                self.stats['dnp3_unauthorized_control'] += 1
                ctrl_groups = [g for g in msg.obj_groups if g in DNP3_CONTROL_GROUPS]
                group_desc  = ', '.join(
                    f'Group {g} ({"Binary Output" if g == 12 else "Analog Output"})'
                    for g in ctrl_groups
                ) or f'FC={fc_name}'

                findings.append(OTFinding(
                    finding_type = 'DNP3_UNAUTHORIZED_CONTROL',
                    severity     = 'CRITICAL',
                    src_ip       = src_ip, dst_ip=dst_ip, dst_port=DNP3_PORT,
                    protocol     = 'DNP3',
                    title        = f'DNP3 Control Command from Non-Authorized Source',
                    description  = (
                        f'{src_ip} sent DNP3 {fc_name} to RTU/IED address {msg.dst_address}. '
                        f'Objects: {group_desc}. '
                        'Source is not in authorized HMI/SCADA list. '
                        'DNP3 Object Group 12 controls binary outputs (breakers, switches, pumps). '
                        'Unauthorized control can cause physical process disruption or equipment damage.'
                    ),
                    evidence     = {
                        'src_ip':      src_ip,
                        'dst_address': msg.dst_address,
                        'src_address': msg.src_address,
                        'app_fc':      f'0x{fc:02X} {fc_name}',
                        'obj_groups':  msg.obj_groups,
                        'control_groups': ctrl_groups,
                    },
                    technique = 'T0813',
                    notes     = [
                        f'DNP3 {fc_name} to RTU {msg.dst_address} from {src_ip}',
                        f'Control objects: {group_desc}',
                        'T0813 Denial of Control (ICS) — physical process impact possible',
                    ],
                    sigma_rule = SIGMA_DNP3_CONTROL,
                    timestamp  = ts,
                ))

        # ── Detection 2: Unsolicited response (spoofed RTU) ───────────────────
        if msg.is_unsolicited and src_ip not in self.known_rtus:
            key = f'DNP3_UNSOLICITED_{src_ip}'
            if not self._dedup(key, ts):
                self.stats['dnp3_spoofed_rtu'] += 1
                findings.append(OTFinding(
                    finding_type = 'DNP3_SPOOFED_RTU',
                    severity     = 'HIGH',
                    src_ip       = src_ip, dst_ip=dst_ip, dst_port=DNP3_PORT,
                    protocol     = 'DNP3',
                    title        = f'DNP3 Unsolicited Response from Unknown Source {src_ip}',
                    description  = (
                        f'DNP3 Unsolicited Response (FC=0x82) from {src_ip} — '
                        f'not in known RTU list. '
                        'Unsolicited responses are data updates sent by RTUs to SCADA. '
                        'A fake unsolicited response can inject false sensor readings into '
                        'the SCADA historian, causing incorrect automated responses '
                        'or masking a physical attack.'
                    ),
                    evidence     = {
                        'src_ip':      src_ip,
                        'src_address': msg.src_address,
                        'obj_groups':  msg.obj_groups,
                        'known_rtus':  list(self.known_rtus)[:5],
                    },
                    technique = 'T0831',   # Manipulation of Control
                    notes     = [
                        f'Unsolicited Response from {src_ip} (not in known RTU list)',
                        'May be spoofed sensor data injection',
                        'T0831 Manipulation of Control (ICS)',
                    ],
                    timestamp = ts,
                ))

        return findings

    def _dedup(self, key: str, ts: float) -> bool:
        last = self._emitted.get(key, 0.0)
        if ts - last < self._dedup_s:
            return True
        self._emitted[key] = ts
        return False

    def get_stats(self) -> dict:
        return dict(self.stats)
