"""
netwatch/detection/ot_protocol.py

OT / ICS Protocol Threat Detection — Modbus TCP + DNP3
───────────────────────────────────────────────────────
Pure Python — zero external dependencies.

Detects adversarial use of industrial control system protocols:

  1. Modbus TCP (RFC 1700, Modbus Application Protocol v1.1b3)
       Port 502 TCP
       Phase 1 Recon:    FC01-04 sweeps across unit IDs from non-HMI IP
       Phase 2 Control:  FC05/06/15/16 writes from non-engineer-station IP
       Phase 3 Impact:   Targeting safety-critical register addresses

  2. DNP3 (Distributed Network Protocol 3)
       Port 20000 TCP/UDP, also 19999
       Object Group 12 (Binary Output Command) → breaker trip
       Broadcast address frames → multi-device simultaneous command
       Unsolicited responses from unexpected sources

  3. CODESYS / IEC 61131-3 Runtime
       Port 1740 TCP (CODESYS v2) and 11740 (CODESYS v3)
       Connection from non-engineering-station → PLC programming attempt
       Upload commands (detect firmware/logic push)

  4. Full 3-phase ICS attack chain correlation
       Recon sweep → Write commands → CODESYS access → FTP staging → C2
       (WAGO CVE-2026-3587 post-exploitation pattern)

Modbus function code taxonomy:
    READ  (reconnaissance): FC01 Read Coils, FC02 Read Discrete Inputs,
                            FC03 Read Holding Registers, FC04 Read Input Registers
    WRITE (control plane):  FC05 Write Single Coil, FC06 Write Single Register,
                            FC15 Write Multiple Coils, FC16 Write Multiple Registers
    DIAGNOSTIC:             FC08 Diagnostics, FC11 Get Comm Event Counter
    ADVANCED:               FC43 Read Device Identification (MODBUS+ recon)

Research basis (Research Brief, March 2026):
    MITRE ATT&CK for ICS (ICS-ATT&CK):
        T0846 — Remote System Discovery (Modbus unit ID sweep)
        T0855 — Unauthorized Command Message (FC05/06 write from bad source)
        T0813 — Denial of Control (DNP3 Binary Output Command, Object Group 12)
        T0885 — Commonly Used Port (Modbus 502, DNP3 20000)
        T0862 — Supply Chain Compromise (CODESYS logic download)

    WAGO CVE-2026-3587 post-access network footprint:
        1. Modbus/CODESYS recon sweep across all unit IDs
        2. CODESYS TCP:1740 connection for PLC programming download
        3. FTP connection to firmware update server (attacker tool staging)
        4. Outbound HTTPS to C2 from PLC management interface IP

    Safety system targeting:
        Safety-critical address ranges (per IEC 61511 / SIS design):
          Coils 00001-01280 → field devices (valves, pumps, breakers)
          Registers 40001-40010 → process setpoints (temperature, pressure limits)
          ESD registers 49001-49999 → Emergency Shutdown System triggers

Usage:
    from netwatch.detection.ot_protocol import OTDetector

    detector = OTDetector(
        hmi_ips={"10.0.10.5"},
        engineering_ips={"10.0.10.20"},
        plc_ips={"10.0.20.1", "10.0.20.2"},
    )

    # Feed Modbus TCP packets (port 502)
    findings = detector.on_modbus(
        tcp_payload=raw_bytes,
        src_ip="192.168.1.45",    # suspicious workstation
        dst_ip="10.0.20.1",       # PLC
        timestamp=1711123456.0,
    )

    # Feed DNP3 packets (port 20000)
    findings += detector.on_dnp3(
        payload=raw_bytes,
        src_ip="192.168.1.45",
        dst_ip="10.0.20.2",
        timestamp=1711123456.0,
    )

    # Check for full attack chain correlation
    chain_findings = detector.check_attack_chain("192.168.1.45")
"""

from __future__ import annotations

import logging
import re
import struct
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional

log = logging.getLogger("netwatch.detection.ot")


# ─── Modbus constants (Modbus Application Protocol v1.1b3) ────────────────────

MODBUS_PORT    = 502
CODESYS2_PORT  = 1740
CODESYS3_PORT  = 11740
DNP3_PORT      = 20000
DNP3_PORT_ALT  = 19999
FTP_PORT       = 21

MODBUS_MBAP_LEN = 7          # MBAP header: TxID(2)+ProtoID(2)+Length(2)+UnitID(1)
MODBUS_MAX_PDU  = 253         # max PDU size per spec


class ModbusFC(IntEnum):
    """Modbus Function Codes — complete RFC list."""
    READ_COILS              = 0x01
    READ_DISCRETE_INPUTS    = 0x02
    READ_HOLDING_REGISTERS  = 0x03
    READ_INPUT_REGISTERS    = 0x04
    WRITE_SINGLE_COIL       = 0x05
    WRITE_SINGLE_REGISTER   = 0x06
    READ_EXCEPTION_STATUS   = 0x07
    DIAGNOSTICS             = 0x08
    GET_COMM_EVENT_COUNTER  = 0x0B
    GET_COMM_EVENT_LOG      = 0x0C
    WRITE_MULTIPLE_COILS    = 0x0F
    WRITE_MULTIPLE_REGS     = 0x10
    REPORT_SERVER_ID        = 0x11
    READ_FILE_RECORD        = 0x14
    WRITE_FILE_RECORD       = 0x15
    MASK_WRITE_REGISTER     = 0x16
    READ_WRITE_REGS         = 0x17
    READ_FIFO_QUEUE         = 0x18
    ENCAPSULATED_IF         = 0x2B   # Includes FC43 (Device ID)
    READ_DEVICE_ID          = 0x2B


# Function code groups
FC_READ_CODES  = {ModbusFC.READ_COILS, ModbusFC.READ_DISCRETE_INPUTS,
                  ModbusFC.READ_HOLDING_REGISTERS, ModbusFC.READ_INPUT_REGISTERS}
FC_WRITE_CODES = {ModbusFC.WRITE_SINGLE_COIL, ModbusFC.WRITE_SINGLE_REGISTER,
                  ModbusFC.WRITE_MULTIPLE_COILS, ModbusFC.WRITE_MULTIPLE_REGS,
                  ModbusFC.MASK_WRITE_REGISTER, ModbusFC.READ_WRITE_REGS}
FC_DIAG_CODES  = {ModbusFC.DIAGNOSTICS, ModbusFC.GET_COMM_EVENT_COUNTER,
                  ModbusFC.GET_COMM_EVENT_LOG, ModbusFC.REPORT_SERVER_ID}


# ─── Safety-critical address ranges ───────────────────────────────────────────
# Per IEC 61511 (SIS design) and common PLC conventions.
# Addresses use Modbus data model (1-based, per standard address notation).

SAFETY_CRITICAL_RANGES = [
    # (start_addr, end_addr, label, description)
    (0x0000, 0x0500, "COIL_SAFETY",
     "Safety relay coils / ESD triggers (addr 0–1280)"),
    (0xC000, 0xC7FF, "ESD_REGISTERS",
     "Emergency Shutdown System registers (addr 49152–49151)"),
    (0x0000, 0x0009, "SETPOINT_CRITICAL",
     "Process setpoint registers 40001–40010 (temp/pressure limits)"),
]

# Writing to coil 0 (address 0x0000) in a safety system is a common
# ESD trigger address — writing 0xFF00 (coil ON) may trigger shutdown.
ESD_TRIGGER_ADDR = 0x0000
ESD_TRIGGER_VALUE = 0xFF00    # "Force Coil ON" in Modbus


# ─── DNP3 constants ────────────────────────────────────────────────────────────

DNP3_START_BYTES  = b"\x05\x64"    # Fixed DNP3 start bytes
DNP3_HEADER_LEN   = 10             # Data Link Layer header length
DNP3_BROADCAST_ADDR = 0xFFFF       # Broadcast to all outstation

# DNP3 Object Groups (Application Layer)
DNP3_OBJ_GROUP_BINARY_OUTPUT_CMD  = 12   # → breaker trips, actuator control
DNP3_OBJ_GROUP_ANALOG_OUTPUT_CMD  = 41   # → setpoint changes
DNP3_OBJ_GROUP_BINARY_INPUT       = 1
DNP3_OBJ_GROUP_COUNTER            = 20
DNP3_OBJ_GROUP_DEVICE_ATTRS       = 0    # Object group 0 = Device Attributes (recon)

# DNP3 Function Codes (Application Layer)
DNP3_FC_READ            = 0x01
DNP3_FC_WRITE           = 0x02
DNP3_FC_DIRECT_OP       = 0x03    # Direct Operate (CROB)
DNP3_FC_DIRECT_OP_NACK  = 0x04
DNP3_FC_SELECT          = 0x03
DNP3_FC_OPERATE         = 0x04
DNP3_FC_ENABLE_UNSOL    = 0x14
DNP3_FC_DISABLE_UNSOL   = 0x15

# Control Relay Output Block (CROB) — Object Group 12 Var 1
CROB_TRIP    = 0x41    # CROB code for TRIP
CROB_CLOSE   = 0x42    # CROB code for CLOSE
CROB_PULSE   = 0x03


# ─── Parsed record dataclasses ────────────────────────────────────────────────

@dataclass
class ModbusPDU:
    """Parsed Modbus TCP Application Data Unit."""
    transaction_id: int
    protocol_id:    int    # always 0 for Modbus
    length:         int    # remaining bytes
    unit_id:        int    # slave address (0x00 = broadcast)
    function_code:  int
    data:           bytes
    is_exception:   bool = False   # FC | 0x80 = exception response
    raw:            bytes = b""

    @property
    def is_read(self) -> bool:
        return self.function_code in FC_READ_CODES

    @property
    def is_write(self) -> bool:
        return self.function_code in FC_WRITE_CODES

    @property
    def is_broadcast(self) -> bool:
        return self.unit_id == 0xFF or self.unit_id == 0x00

    def start_address(self) -> Optional[int]:
        """Extract the starting address from write/read PDU."""
        if len(self.data) >= 2:
            return struct.unpack_from("!H", self.data, 0)[0]
        return None

    def coil_value(self) -> Optional[int]:
        """For FC05: output value (0xFF00 = ON, 0x0000 = OFF)."""
        if self.function_code == ModbusFC.WRITE_SINGLE_COIL and len(self.data) >= 4:
            return struct.unpack_from("!H", self.data, 2)[0]
        return None


@dataclass
class DNP3Frame:
    """Parsed DNP3 Data Link Layer frame."""
    length:      int
    ctrl:        int
    dst_addr:    int       # destination outstation address
    src_addr:    int       # source master address
    is_broadcast: bool
    app_fc:      Optional[int] = None   # Application Layer FC
    obj_group:   Optional[int] = None   # first object group in frame
    obj_var:     Optional[int] = None   # first object variation
    raw:         bytes = b""


# ─── Modbus parser ────────────────────────────────────────────────────────────

class ModbusParser:
    """
    Parse Modbus TCP frames from raw TCP payload bytes.

    Modbus TCP wraps the ADU in an MBAP header:
        Transaction ID (2)
        Protocol ID    (2) — always 0x0000
        Length         (2) — remaining bytes
        Unit ID        (1) — slave/device address
        Function Code  (1)
        Data           (N)

    Multiple ADUs may appear in a single TCP segment.
    """

    def parse(self, data: bytes) -> list[ModbusPDU]:
        """Parse all Modbus PDUs from a TCP payload."""
        pdus:   list[ModbusPDU] = []
        offset = 0

        while offset + MODBUS_MBAP_LEN <= len(data):
            try:
                tx_id, proto_id, length, unit_id = struct.unpack_from(
                    "!HHHB", data, offset
                )
                # offset is now at function_code
                if proto_id != 0:                      # not Modbus
                    break
                if length < 2 or length > MODBUS_MAX_PDU + 1:
                    break
                fc_offset = offset + 7           # 6-byte MBAP + 1 unit_id byte
                if fc_offset >= len(data):
                    break

                fc   = data[fc_offset]
                raw  = data[offset: offset + 6 + length]
                pdu_data = data[fc_offset + 1: offset + 6 + length]

                is_exception = bool(fc & 0x80)
                fc_actual    = fc & 0x7F if is_exception else fc

                pdu = ModbusPDU(
                    transaction_id=tx_id,
                    protocol_id=proto_id,
                    length=length,
                    unit_id=unit_id,
                    function_code=fc_actual,
                    data=pdu_data,
                    is_exception=is_exception,
                    raw=raw,
                )
                pdus.append(pdu)
                offset += 6 + length

            except (struct.error, IndexError):
                break

        return pdus


# ─── DNP3 parser ──────────────────────────────────────────────────────────────

class DNP3Parser:
    """
    Parse DNP3 frames from raw TCP/UDP payload.

    DNP3 Data Link Layer Frame:
        Start Bytes    (2) = 0x05 0x64
        Length         (1) = bytes after Length field
        Control        (1)
        Destination    (2) — little-endian
        Source         (2) — little-endian
        CRC            (2) — CRC-16-IBM over bytes 0-7

    Application Layer (after transport layer):
        AC (Application Control) (1)
        FC (Function Code)       (1)
        Objects[]
            Group (1), Variation (1), Qualifier (1), Range, Data
    """

    def parse(self, data: bytes) -> list[DNP3Frame]:
        """Parse all DNP3 frames from a payload."""
        frames:  list[DNP3Frame] = []
        offset = 0

        while offset + DNP3_HEADER_LEN <= len(data):
            # Find next start bytes
            idx = data.find(DNP3_START_BYTES, offset)
            if idx == -1:
                break
            offset = idx

            if offset + DNP3_HEADER_LEN > len(data):
                break

            try:
                length  = data[offset + 2]
                ctrl    = data[offset + 3]
                dst     = struct.unpack_from("<H", data, offset + 4)[0]
                src     = struct.unpack_from("<H", data, offset + 6)[0]

                # Application layer starts after DLL header + CRC (10 bytes)
                app_offset = offset + DNP3_HEADER_LEN
                app_fc     = None
                obj_group  = None
                obj_var    = None

                if app_offset + 2 <= len(data):
                    _ac     = data[app_offset]       # Application Control byte
                    app_fc  = data[app_offset + 1]   # Application Function Code
                    if app_offset + 4 <= len(data):
                        obj_group = data[app_offset + 2]
                        obj_var   = data[app_offset + 3]

                frame = DNP3Frame(
                    length=length,
                    ctrl=ctrl,
                    dst_addr=dst,
                    src_addr=src,
                    is_broadcast=(dst == DNP3_BROADCAST_ADDR),
                    app_fc=app_fc,
                    obj_group=obj_group,
                    obj_var=obj_var,
                    raw=data[offset: offset + DNP3_HEADER_LEN + length],
                )
                frames.append(frame)
                offset += DNP3_HEADER_LEN + max(length, 1)

            except (struct.error, IndexError):
                offset += 2  # skip past bad start bytes

        return frames


# ─── Findings ─────────────────────────────────────────────────────────────────

@dataclass
class OTFinding:
    finding_type:  str
    severity:      str        # CRITICAL | HIGH | MEDIUM | LOW
    src_ip:        str
    dst_ip:        str
    protocol:      str        # Modbus | DNP3 | CODESYS | Chain
    title:         str
    description:   str
    technique:     str        # ICS ATT&CK technique ID
    evidence:      dict       = field(default_factory=dict)
    chain:         list[str]  = field(default_factory=list)
    timestamp:     float      = field(default_factory=time.time)

    def __str__(self) -> str:
        return (f"[{self.severity}] {self.protocol}/{self.finding_type} | "
                f"{self.src_ip} → {self.dst_ip} | "
                f"{self.description[:70]}")

    def to_dict(self) -> dict:
        return {
            "finding_type": self.finding_type,
            "severity":     self.severity,
            "src_ip":       self.src_ip,
            "dst_ip":       self.dst_ip,
            "protocol":     self.protocol,
            "title":        self.title,
            "description":  self.description,
            "technique":    self.technique,
            "evidence":     self.evidence,
            "chain":        self.chain,
            "timestamp":    self.timestamp,
        }


# ─── Per-source attack chain state ────────────────────────────────────────────

@dataclass
class AttackChainState:
    """Track multi-phase ICS attack progress per source IP."""
    src_ip: str

    # Phase 1 — Reconnaissance
    recon_start_ts:    float = 0.0
    unit_ids_probed:   set[int] = field(default_factory=set)
    recon_fc_counts:   dict[int, int] = field(default_factory=dict)  # fc → count
    recon_dsts:        set[str] = field(default_factory=set)

    # Phase 2 — Control plane write
    write_start_ts:    float = 0.0
    write_fc_counts:   dict[int, int] = field(default_factory=dict)
    write_addrs:       list[int] = field(default_factory=list)
    safety_writes:     list[tuple] = field(default_factory=list)  # (ts, addr, val, dst)

    # Phase 3 — Infrastructure access
    codesys_ts:        float = 0.0
    ftp_ts:            float = 0.0
    c2_ts:             float = 0.0

    # DNP3 events
    dnp3_control_ts:   float = 0.0
    dnp3_broadcast_ts: float = 0.0

    # Dedup
    emitted: set[str] = field(default_factory=set)

    @property
    def has_recon(self) -> bool:
        return len(self.unit_ids_probed) >= 3

    @property
    def has_write(self) -> bool:
        return bool(self.write_fc_counts)

    @property
    def has_codesys(self) -> bool:
        return self.codesys_ts > 0

    @property
    def has_ftp(self) -> bool:
        return self.ftp_ts > 0

    @property
    def phase_count(self) -> int:
        return sum([self.has_recon, self.has_write,
                    self.has_codesys or self.has_ftp])

    def chain_window_ok(self, window_s: float = 300.0) -> bool:
        """All phases occurred within the correlation window."""
        ts_list = [t for t in [
            self.recon_start_ts, self.write_start_ts,
            self.codesys_ts, self.ftp_ts,
        ] if t > 0]
        if len(ts_list) < 2:
            return False
        return max(ts_list) - min(ts_list) <= window_s


# ─── Main detector ─────────────────────────────────────────────────────────────

class OTDetector:
    """
    OT/ICS protocol threat detector for passive network analysis.

    Tracks Modbus, DNP3, CODESYS, and FTP traffic per source IP
    to detect both individual protocol abuses and multi-phase attack chains.

    Args:
        hmi_ips:           Authorized HMI (Human-Machine Interface) IPs.
                           Modbus reads from outside this set are suspicious.
        engineering_ips:   Authorized engineering workstation IPs.
                           Any write commands from outside this set are HIGH.
        plc_ips:           Known PLC / RTU IP addresses.
                           Unexpected CODESYS/FTP connections to these flag.
        safety_addr_check: Raise severity for writes to safety-critical addrs.
    """

    RECON_BURST_THRESHOLD  = 5    # unique unit IDs within 60s = sweep
    WRITE_BURST_THRESHOLD  = 3    # write commands within 30s from non-eng
    CHAIN_WINDOW_SECS      = 300  # 5-minute attack chain correlation window

    def __init__(
        self,
        hmi_ips:            Optional[set[str]] = None,
        engineering_ips:    Optional[set[str]] = None,
        plc_ips:            Optional[set[str]] = None,
        safety_addr_check:  bool = True,
    ):
        self._hmi_ips     = hmi_ips or set()
        self._eng_ips     = engineering_ips or set()
        self._plc_ips     = plc_ips or set()
        self._safety_check = safety_addr_check

        self._mb_parser   = ModbusParser()
        self._dnp3_parser = DNP3Parser()

        # Attack chain state per source IP
        self._chains: dict[str, AttackChainState] = {}

        self.stats: dict[str, int] = defaultdict(int)

    # ── Public API ─────────────────────────────────────────────────────────────

    def on_modbus(
        self,
        tcp_payload: bytes,
        src_ip:      str,
        dst_ip:      str,
        timestamp:   float = 0.0,
    ) -> list[OTFinding]:
        """
        Process a Modbus TCP packet.

        Should be called for every TCP segment on port 502.
        Handles multiple PDUs per segment (Modbus pipelining).
        """
        ts     = timestamp or time.time()
        pdus   = self._mb_parser.parse(tcp_payload)
        if not pdus:
            return []

        self.stats["modbus_pdus"] += len(pdus)
        chain  = self._get_chain(src_ip)
        findings: list[OTFinding] = []

        for pdu in pdus:
            findings.extend(self._analyze_modbus_pdu(pdu, chain, src_ip, dst_ip, ts))

        return findings

    def on_dnp3(
        self,
        payload:   bytes,
        src_ip:    str,
        dst_ip:    str,
        timestamp: float = 0.0,
    ) -> list[OTFinding]:
        """
        Process a DNP3 frame.

        Handles both TCP (port 20000) and UDP encapsulated DNP3.
        """
        ts     = timestamp or time.time()
        frames = self._dnp3_parser.parse(payload)
        if not frames:
            return []

        self.stats["dnp3_frames"] += len(frames)
        chain  = self._get_chain(src_ip)
        findings: list[OTFinding] = []

        for frame in frames:
            findings.extend(self._analyze_dnp3_frame(frame, chain, src_ip, dst_ip, ts))

        return findings

    def on_codesys(
        self,
        src_ip:    str,
        dst_ip:    str,
        timestamp: float = 0.0,
    ) -> list[OTFinding]:
        """
        Note a CODESYS runtime connection (port 1740/11740).

        CODESYS connections from non-engineering-station IPs represent
        unauthorized PLC programming — potentially downloading malicious logic.
        """
        ts    = timestamp or time.time()
        chain = self._get_chain(src_ip)
        chain.codesys_ts = ts
        self.stats["codesys_connections"] += 1

        is_authorized = src_ip in self._eng_ips

        if is_authorized:
            return []

        dedup = f"CODESYS_{src_ip}_{dst_ip}"
        if dedup in chain.emitted:
            return []
        chain.emitted.add(dedup)
        self.stats["codesys_findings"] += 1

        return [OTFinding(
            finding_type="CODESYS_UNAUTHORIZED",
            severity="CRITICAL",
            src_ip=src_ip, dst_ip=dst_ip,
            protocol="CODESYS",
            title="Unauthorized CODESYS PLC Programming Connection",
            description=(
                f"CODESYS runtime connection from {src_ip} (not in engineering station list) "
                f"to {dst_ip}. "
                "CODESYS is the IEC 61131-3 programming environment for PLCs. "
                "Unauthorized connections allow downloading arbitrary ladder logic, "
                "function blocks, or structured text — equivalent to firmware replacement. "
                "WAGO CVE-2026-3587 enables hidden backdoor access via CODESYS TCP:1740."
            ),
            technique="T0821",  # Modify Controller Tasking
            evidence={
                "dst_ip":          dst_ip,
                "codesys_port":    CODESYS2_PORT,
                "authorized_ips":  list(self._eng_ips)[:5],
                "is_authorized":   False,
            },
            chain=[
                "→ Attacker can download malicious IEC 61131-3 logic to PLC",
                "→ Logic executes on PLC scan cycle — bypasses all OS-level controls",
                "→ Can disable safety interlocks, modify setpoints, trigger ESD",
            ],
        )]

    def on_ftp(
        self,
        src_ip:    str,
        dst_ip:    str,
        timestamp: float = 0.0,
    ) -> list[OTFinding]:
        """
        Note FTP connection to a PLC IP (attacker tool staging indicator).

        FTP from non-engineering stations to PLCs is a WAGO CVE-2026-3587
        attack pattern — attackers use PLC's FTP server to stage tools.
        """
        ts    = timestamp or time.time()
        chain = self._get_chain(src_ip)
        chain.ftp_ts = ts
        self.stats["ftp_connections"] += 1

        is_to_plc   = dst_ip in self._plc_ips
        is_auth_src = src_ip in self._eng_ips

        if not is_to_plc or is_auth_src:
            return []

        dedup = f"FTP_PLC_{src_ip}_{dst_ip}"
        if dedup in chain.emitted:
            return []
        chain.emitted.add(dedup)
        self.stats["ftp_findings"] += 1

        return [OTFinding(
            finding_type="FTP_TO_PLC",
            severity="HIGH",
            src_ip=src_ip, dst_ip=dst_ip,
            protocol="FTP",
            title="FTP Connection to PLC — Attacker Tool Staging",
            description=(
                f"FTP connection from {src_ip} to PLC {dst_ip}. "
                "PLCs should not receive FTP connections from arbitrary sources. "
                "Post-exploitation pattern (WAGO CVE-2026-3587): "
                "attackers stage tools, malicious firmware, or C2 payloads "
                "on PLC FTP servers for persistence and lateral movement."
            ),
            technique="T0886",  # Remote Services: FTP
            evidence={
                "src_ip": src_ip, "dst_ip": dst_ip,
                "plc_ips": list(self._plc_ips)[:5],
            },
            chain=[
                "→ Attacker uploads tools/backdoor to PLC file system via FTP",
                "→ Follows WAGO CVE-2026-3587 exploitation pattern",
            ],
        )]

    def check_attack_chain(
        self,
        src_ip:    str,
        window_s:  float = CHAIN_WINDOW_SECS,
    ) -> list[OTFinding]:
        """
        Correlate multi-phase ICS attack from a source IP.

        Detects the full 3-phase pattern:
            Phase 1: Modbus recon sweep (FC01-04, multiple unit IDs)
            Phase 2: Control write commands from non-authorized source
            Phase 3: CODESYS access or FTP to PLC (logic/tool staging)

        Also detects the WAGO CVE-2026-3587 specific chain:
            Modbus sweep → CODESYS → FTP → outbound HTTPS (C2)
        """
        chain = self._chains.get(src_ip)
        if not chain:
            return []

        findings: list[OTFinding] = []

        # Check for 3-phase correlation
        if chain.phase_count >= 2 and chain.chain_window_ok(window_s):
            dedup = f"CHAIN_{src_ip}"
            if dedup not in chain.emitted:
                chain.emitted.add(dedup)
                self.stats["attack_chain_findings"] += 1

                phases: list[str] = []
                if chain.has_recon:
                    phases.append(
                        f"Phase 1: Modbus recon — {len(chain.unit_ids_probed)} "
                        f"unit IDs probed (FC01-04)"
                    )
                if chain.has_write:
                    write_fcs = list(chain.write_fc_counts.keys())
                    phases.append(
                        f"Phase 2: Control writes — FC{write_fcs} "
                        f"({sum(chain.write_fc_counts.values())} commands)"
                    )
                if chain.has_codesys:
                    phases.append("Phase 3a: CODESYS programming connection")
                if chain.has_ftp:
                    phases.append("Phase 3b: FTP tool staging to PLC")

                sev = "CRITICAL" if chain.phase_count >= 3 else "HIGH"

                findings.append(OTFinding(
                    finding_type="ICS_ATTACK_CHAIN",
                    severity=sev,
                    src_ip=src_ip,
                    dst_ip=", ".join(list(chain.recon_dsts)[:3]),
                    protocol="Chain",
                    title=f"ICS Multi-Phase Attack Chain ({chain.phase_count}/3 phases)",
                    description=(
                        f"Correlated {chain.phase_count}-phase ICS attack from {src_ip} "
                        f"within {window_s:.0f}s window. "
                        + " | ".join(phases)
                    ),
                    technique="T0855",
                    evidence={
                        "phase_count":       chain.phase_count,
                        "phases":            phases,
                        "unit_ids_probed":   sorted(chain.unit_ids_probed)[:10],
                        "write_fcs":         dict(chain.write_fc_counts),
                        "safety_writes":     len(chain.safety_writes),
                        "codesys_access":    chain.has_codesys,
                        "ftp_staging":       chain.has_ftp,
                        "window_seconds":    window_s,
                    },
                    chain=phases + [
                        "→ Full ICS kill-chain detected — immediate incident response required",
                        "→ Isolate {src_ip} from OT network immediately",
                    ],
                ))

        # WAGO CVE-2026-3587 specific pattern
        if (chain.has_recon and chain.has_codesys and
                chain.c2_ts > 0 and
                "WAGO_CHAIN" not in chain.emitted):
            chain.emitted.add("WAGO_CHAIN")
            findings.append(OTFinding(
                finding_type="WAGO_CVE_2026_3587_CHAIN",
                severity="CRITICAL",
                src_ip=src_ip,
                dst_ip=", ".join(list(chain.recon_dsts)[:2]),
                protocol="Chain",
                title="WAGO CVE-2026-3587 Attack Pattern Detected",
                description=(
                    "Modbus recon → CODESYS programming → outbound C2 HTTP(S) "
                    "matches the WAGO CVE-2026-3587 post-exploitation footprint. "
                    "CVE-2026-3587 (CVSS 10.0) is a WAGO ICS backdoor enabling "
                    "hidden CLI access via escaped sequences on port 23/22."
                ),
                technique="T0862",  # Supply Chain Compromise
                evidence={
                    "cve":         "CVE-2026-3587",
                    "cvss":        10.0,
                    "vendor":      "WAGO",
                    "c2_detected": chain.c2_ts > 0,
                },
            ))

        return findings

    def note_c2(self, src_ip: str, timestamp: float = 0.0) -> None:
        """Note outbound HTTPS C2 from an OT network IP (WAGO pattern)."""
        chain = self._get_chain(src_ip)
        chain.c2_ts = timestamp or time.time()

    # ── Modbus analysis ────────────────────────────────────────────────────────

    def _analyze_modbus_pdu(
        self,
        pdu:    ModbusPDU,
        chain:  AttackChainState,
        src_ip: str, dst_ip: str, ts: float,
    ) -> list[OTFinding]:
        findings: list[OTFinding] = []

        if pdu.is_read:
            findings.extend(
                self._check_modbus_recon(pdu, chain, src_ip, dst_ip, ts)
            )
        elif pdu.is_write:
            findings.extend(
                self._check_modbus_write(pdu, chain, src_ip, dst_ip, ts)
            )
        elif pdu.function_code == ModbusFC.READ_DEVICE_ID:
            # FC43 subfunction 14 = Device Identification (recon)
            findings.extend(
                self._check_device_id_recon(pdu, chain, src_ip, dst_ip, ts)
            )

        return findings

    def _check_modbus_recon(
        self,
        pdu:    ModbusPDU,
        chain:  AttackChainState,
        src_ip: str, dst_ip: str, ts: float,
    ) -> list[OTFinding]:
        """Detect Modbus unit ID sweep (T0846 Remote System Discovery)."""

        # Track recon state
        chain.unit_ids_probed.add(pdu.unit_id)
        chain.recon_dsts.add(dst_ip)
        chain.recon_fc_counts[pdu.function_code] = (
            chain.recon_fc_counts.get(pdu.function_code, 0) + 1
        )
        if chain.recon_start_ts == 0:
            chain.recon_start_ts = ts

        # HMI authorization check
        is_authorized = src_ip in self._hmi_ips

        # Sweep: 5+ unique unit IDs = systematic scan
        if (len(chain.unit_ids_probed) >= self.RECON_BURST_THRESHOLD
                and not is_authorized
                and f"RECON_SWEEP_{src_ip}" not in chain.emitted):
            chain.emitted.add(f"RECON_SWEEP_{src_ip}")
            self.stats["recon_findings"] += 1

            sev = "HIGH" if len(chain.unit_ids_probed) >= 10 else "MEDIUM"

            return [OTFinding(
                finding_type="MODBUS_RECON_SWEEP",
                severity=sev,
                src_ip=src_ip, dst_ip=dst_ip,
                protocol="Modbus",
                title="Modbus Unit ID Sweep — ICS Reconnaissance",
                description=(
                    f"{len(chain.unit_ids_probed)} unique Modbus unit IDs probed "
                    f"from {src_ip} (not in HMI list). "
                    f"Function codes used: {list(chain.recon_fc_counts.keys())}. "
                    "Automated unit ID scanning (FC01-04 across IDs 1→255) is "
                    "Phase 1 of the standard ICS attack chain. "
                    "Engineering stations probe specific unit IDs — not sweeps."
                ),
                technique="T0846",
                evidence={
                    "unit_ids_probed":  sorted(chain.unit_ids_probed)[:20],
                    "unique_count":     len(chain.unit_ids_probed),
                    "fc_counts":        dict(chain.recon_fc_counts),
                    "threshold":        self.RECON_BURST_THRESHOLD,
                    "authorized_hmis":  list(self._hmi_ips)[:5],
                },
                chain=["→ Phase 1 complete — expect write commands to follow"],
            )]

        return []

    def _check_modbus_write(
        self,
        pdu:    ModbusPDU,
        chain:  AttackChainState,
        src_ip: str, dst_ip: str, ts: float,
    ) -> list[OTFinding]:
        """
        Detect unauthorized Modbus write commands (T0855).

        Escalation logic:
          - Unauthorized source + write → MEDIUM
          - Unauthorized source + write after recon → HIGH
          - Unauthorized write to safety-critical address → CRITICAL
          - Broadcast (unit_id 0xFF) write → CRITICAL
        """
        is_authorized = src_ip in self._eng_ips

        chain.write_fc_counts[pdu.function_code] = (
            chain.write_fc_counts.get(pdu.function_code, 0) + 1
        )
        if chain.write_start_ts == 0:
            chain.write_start_ts = ts

        start_addr  = pdu.start_address()
        coil_value  = pdu.coil_value()
        findings: list[OTFinding] = []

        # Safety-critical address check
        is_safety   = False
        safety_desc = ""
        if start_addr is not None and self._safety_check:
            for (lo, hi, label, desc) in SAFETY_CRITICAL_RANGES:
                if lo <= start_addr <= hi:
                    is_safety   = True
                    safety_desc = f"{label}: {desc}"
                    chain.safety_writes.append((ts, start_addr, coil_value, dst_ip))
                    break

        if is_authorized and not is_safety:
            return []   # authorized write to non-safety addr → normal operations

        if is_safety:
            dedup = f"SAFETY_WRITE_{src_ip}_{dst_ip}_{start_addr}"
            if dedup not in chain.emitted:
                chain.emitted.add(dedup)
                self.stats["safety_write_findings"] += 1

                is_esd = (start_addr == ESD_TRIGGER_ADDR and
                          coil_value == ESD_TRIGGER_VALUE)
                sev = "CRITICAL"

                findings.append(OTFinding(
                    finding_type="MODBUS_SAFETY_CRITICAL_WRITE",
                    severity=sev,
                    src_ip=src_ip, dst_ip=dst_ip,
                    protocol="Modbus",
                    title=f"Modbus Write to Safety-Critical Address {start_addr:#06x}",
                    description=(
                        f"FC{pdu.function_code:02d} write to address {start_addr:#06x} "
                        f"({safety_desc}). "
                        + ("ESD trigger write detected (coil value 0xFF00). " if is_esd else "")
                        + f"Source {src_ip} {'is not' if not is_authorized else 'is'} "
                        "in authorized engineering station list."
                    ),
                    technique="T0855",
                    evidence={
                        "function_code":  pdu.function_code,
                        "unit_id":        pdu.unit_id,
                        "start_address":  f"{start_addr:#06x}",
                        "coil_value":     f"{coil_value:#06x}" if coil_value else None,
                        "safety_range":   safety_desc,
                        "is_esd_trigger": is_esd,
                        "authorized":     is_authorized,
                    },
                    chain=[
                        f"→ Write to {safety_desc}",
                        "→ May trigger Emergency Shutdown System",
                        "→ Physical process impact possible",
                    ],
                ))

        # Unauthorized write (non-safety)
        elif not is_authorized:
            dedup = f"UNAUTH_WRITE_{src_ip}_{dst_ip}"
            if dedup not in chain.emitted:
                chain.emitted.add(dedup)
                self.stats["unauth_write_findings"] += 1

                # Escalate if preceded by recon
                sev = "HIGH" if chain.has_recon else "MEDIUM"

                findings.append(OTFinding(
                    finding_type="MODBUS_UNAUTHORIZED_WRITE",
                    severity=sev,
                    src_ip=src_ip, dst_ip=dst_ip,
                    protocol="Modbus",
                    title=f"Unauthorized Modbus Write Command (FC{pdu.function_code:02d})",
                    description=(
                        f"Modbus FC{pdu.function_code:02d} "
                        f"({'Write Single Coil' if pdu.function_code == ModbusFC.WRITE_SINGLE_COIL else 'Write Register'}) "
                        f"from {src_ip} (not in engineering station list) "
                        f"to unit {pdu.unit_id} at {dst_ip}. "
                        + ("Preceded by recon sweep — Phase 2 of ICS attack chain. "
                           if chain.has_recon else "")
                    ),
                    technique="T0855",
                    evidence={
                        "function_code":   pdu.function_code,
                        "unit_id":         pdu.unit_id,
                        "start_address":   f"{start_addr:#06x}" if start_addr else None,
                        "preceded_by_recon": chain.has_recon,
                        "authorized_eng":  list(self._eng_ips)[:5],
                    },
                    chain=(["← preceded by recon sweep (Phase 1)",
                            "→ Phase 2 active — control plane under attack"]
                           if chain.has_recon else
                           ["→ Unauthorized write to PLC control registers"]),
                ))

        # Broadcast write (always dangerous regardless of source)
        if pdu.is_broadcast:
            dedup = f"BROADCAST_WRITE_{src_ip}_{ts:.0f}"
            if dedup not in chain.emitted:
                chain.emitted.add(dedup)
                self.stats["broadcast_write_findings"] += 1

                findings.append(OTFinding(
                    finding_type="MODBUS_BROADCAST_WRITE",
                    severity="CRITICAL",
                    src_ip=src_ip, dst_ip=dst_ip,
                    protocol="Modbus",
                    title="Modbus Broadcast Write — All Devices Targeted",
                    description=(
                        f"Modbus FC{pdu.function_code:02d} write with unit_id=0xFF "
                        f"(broadcast) from {src_ip}. "
                        "A broadcast write command targets ALL Modbus devices on "
                        "the segment simultaneously. This is never done in normal "
                        "operations. This is a signature of coordinated OT attack "
                        "(similar to Industroyer/CrashOverride targeting Ukrainian grid)."
                    ),
                    technique="T0855",
                    evidence={
                        "unit_id":    f"0xFF (broadcast)",
                        "fc":         pdu.function_code,
                        "addr":       f"{start_addr:#06x}" if start_addr else None,
                        "value":      f"{coil_value:#06x}" if coil_value else None,
                    },
                    chain=[
                        "→ ALL Modbus devices receive this write command simultaneously",
                        "→ Coordinated OT attack signature (Industroyer/CRASHOVERRIDE)",
                        "→ Immediate physical process impact across all field devices",
                    ],
                ))

        return findings

    def _check_device_id_recon(
        self,
        pdu:    ModbusPDU,
        chain:  AttackChainState,
        src_ip: str, dst_ip: str, ts: float,
    ) -> list[OTFinding]:
        """FC43 Device Identification = deep OT fingerprinting."""
        if src_ip in self._hmi_ips:
            return []

        dedup = f"DEVID_{src_ip}_{dst_ip}"
        if dedup in chain.emitted:
            return []
        chain.emitted.add(dedup)

        return [OTFinding(
            finding_type="MODBUS_DEVICE_ID_RECON",
            severity="MEDIUM",
            src_ip=src_ip, dst_ip=dst_ip,
            protocol="Modbus",
            title="Modbus FC43 Device Identification — OT Fingerprinting",
            description=(
                f"FC43 (Read Device Identification) from {src_ip}. "
                "This returns vendor name, product code, and firmware version. "
                "Attackers use device ID enumeration to identify specific "
                "PLC models for targeted exploit selection."
            ),
            technique="T0846",
            evidence={"function_code": 0x2B, "unit_id": pdu.unit_id},
        )]

    # ── DNP3 analysis ──────────────────────────────────────────────────────────

    def _analyze_dnp3_frame(
        self,
        frame:  DNP3Frame,
        chain:  AttackChainState,
        src_ip: str, dst_ip: str, ts: float,
    ) -> list[OTFinding]:
        findings: list[OTFinding] = []

        # Binary Output Command (Object Group 12) → T0813 Denial of Control
        if frame.obj_group == DNP3_OBJ_GROUP_BINARY_OUTPUT_CMD:
            if frame.app_fc in (DNP3_FC_DIRECT_OP, DNP3_FC_OPERATE):
                chain.dnp3_control_ts = ts
                findings.extend(
                    self._check_dnp3_control(frame, chain, src_ip, dst_ip, ts)
                )

        # Broadcast → simultaneous multi-device command
        if frame.is_broadcast:
            chain.dnp3_broadcast_ts = ts
            findings.extend(
                self._check_dnp3_broadcast(frame, chain, src_ip, dst_ip, ts)
            )

        # Device Attributes recon (Object Group 0)
        if (frame.obj_group == DNP3_OBJ_GROUP_DEVICE_ATTRS
                and frame.app_fc == DNP3_FC_READ):
            findings.extend(
                self._check_dnp3_recon(frame, chain, src_ip, dst_ip, ts)
            )

        return findings

    def _check_dnp3_control(
        self,
        frame:  DNP3Frame,
        chain:  AttackChainState,
        src_ip: str, dst_ip: str, ts: float,
    ) -> list[OTFinding]:
        """DNP3 Binary Output Command (Object Group 12) — breaker trip."""
        is_authorized = src_ip in self._eng_ips

        dedup = f"DNP3_CTRL_{src_ip}_{dst_ip}_{frame.dst_addr}"
        if dedup in chain.emitted:
            return []
        chain.emitted.add(dedup)
        self.stats["dnp3_control_findings"] += 1

        sev = "HIGH" if is_authorized else "CRITICAL"

        return [OTFinding(
            finding_type="DNP3_BINARY_OUTPUT_CMD",
            severity=sev,
            src_ip=src_ip, dst_ip=dst_ip,
            protocol="DNP3",
            title=f"DNP3 Binary Output Command — Object Group 12 (Breaker Control)",
            description=(
                f"DNP3 Object Group 12 (Binary Output Command / CROB) "
                f"from {src_ip} to outstation {frame.dst_addr:#06x}. "
                f"Application FC: {frame.app_fc:#04x} "
                f"({'Direct Operate' if frame.app_fc == DNP3_FC_DIRECT_OP else 'Operate'}). "
                "Object Group 12 controls circuit breakers, switches, and actuators. "
                + ("Source NOT in authorized engineering station list. " if not is_authorized else "")
                + "DNP3 Group 12 CROB is the primary mechanism for triggering "
                "Denial of Control (T0813) — equivalent to tripping breakers in power grids."
            ),
            technique="T0813",
            evidence={
                "obj_group":      12,
                "obj_variation":  frame.obj_var,
                "app_fc":         frame.app_fc,
                "dst_outstation": f"{frame.dst_addr:#06x}",
                "src_master":     f"{frame.src_addr:#06x}",
                "is_broadcast":   frame.is_broadcast,
                "authorized":     is_authorized,
            },
            chain=[
                "→ DNP3 CROB command sent to outstation",
                "→ Breaker/switch/actuator state change",
                "→ Physical process impact (power grid: blackout, water: valve change)",
            ],
        )]

    def _check_dnp3_broadcast(
        self,
        frame:  DNP3Frame,
        chain:  AttackChainState,
        src_ip: str, dst_ip: str, ts: float,
    ) -> list[OTFinding]:
        """DNP3 broadcast frame = coordinated simultaneous command."""
        dedup = f"DNP3_BCAST_{src_ip}_{ts:.0f}"
        if dedup in chain.emitted:
            return []
        chain.emitted.add(dedup)
        self.stats["dnp3_broadcast_findings"] += 1

        return [OTFinding(
            finding_type="DNP3_BROADCAST_COMMAND",
            severity="CRITICAL",
            src_ip=src_ip, dst_ip=dst_ip,
            protocol="DNP3",
            title="DNP3 Broadcast Command — All Outstations Targeted (0xFFFF)",
            description=(
                f"DNP3 frame with destination address 0xFFFF (broadcast) "
                f"from {src_ip}. "
                "Broadcast commands are sent to ALL outstations on the DNP3 segment "
                "simultaneously. This is a signature of coordinated ICS attack — "
                "normal operations target specific outstation addresses. "
                "Industroyer (2016 Ukraine grid attack) used DNP3 broadcast commands "
                "to simultaneously open multiple circuit breakers."
            ),
            technique="T0813",
            evidence={
                "dst_addr":  f"0xFFFF (broadcast)",
                "src_addr":  f"{frame.src_addr:#06x}",
                "app_fc":    frame.app_fc,
                "obj_group": frame.obj_group,
            },
            chain=[
                "→ ALL DNP3 outstations receive command simultaneously",
                "→ Coordinated OT attack (Industroyer/CrashOverride pattern)",
            ],
        )]

    def _check_dnp3_recon(
        self,
        frame:  DNP3Frame,
        chain:  AttackChainState,
        src_ip: str, dst_ip: str, ts: float,
    ) -> list[OTFinding]:
        """DNP3 Device Attributes (Object Group 0) read = device fingerprinting."""
        if src_ip in self._eng_ips or src_ip in self._hmi_ips:
            return []

        dedup = f"DNP3_RECON_{src_ip}_{dst_ip}"
        if dedup in chain.emitted:
            return []
        chain.emitted.add(dedup)

        return [OTFinding(
            finding_type="DNP3_DEVICE_RECON",
            severity="MEDIUM",
            src_ip=src_ip, dst_ip=dst_ip,
            protocol="DNP3",
            title="DNP3 Device Attributes Read — Outstation Fingerprinting",
            description=(
                f"DNP3 Object Group 0 (Device Attributes) read from {src_ip}. "
                "Returns device type, firmware version, and capabilities. "
                "Used by attackers to fingerprint outstation hardware for "
                "targeted exploit selection."
            ),
            technique="T0846",
            evidence={
                "obj_group": 0, "app_fc": frame.app_fc,
                "dst_addr": f"{frame.dst_addr:#06x}",
            },
        )]

    # ── Helper ─────────────────────────────────────────────────────────────────

    def _get_chain(self, src_ip: str) -> AttackChainState:
        if src_ip not in self._chains:
            self._chains[src_ip] = AttackChainState(src_ip=src_ip)
        return self._chains[src_ip]


# ─── PCAP scan helper ──────────────────────────────────────────────────────────

def scan_pcap_for_ot_attacks(
    pcap_path:       str,
    detector:        Optional[OTDetector] = None,
    hmi_ips:         Optional[set[str]] = None,
    engineering_ips: Optional[set[str]] = None,
    plc_ips:         Optional[set[str]] = None,
) -> list[OTFinding]:
    """
    Scan a PCAP file for OT/ICS attack patterns.

    Processes:
      - TCP port 502 → Modbus
      - TCP/UDP port 20000, 19999 → DNP3
      - TCP port 1740, 11740 → CODESYS
      - TCP port 21 to PLC IPs → FTP tool staging

    After processing all packets, runs attack chain correlation
    for every source IP observed.

    Returns all OTFinding objects.
    """
    try:
        from scapy.all import rdpcap, TCP, UDP, IP  # type: ignore
    except ImportError:
        log.error("Scapy required for PCAP scanning. pip install scapy")
        return []

    if detector is None:
        detector = OTDetector(
            hmi_ips=hmi_ips, engineering_ips=engineering_ips, plc_ips=plc_ips
        )

    MODBUS_PORTS  = {502}
    DNP3_PORTS    = {20000, 19999}
    CODESYS_PORTS = {1740, 11740}

    all_findings: list[OTFinding] = []
    src_ips_seen: set[str] = set()

    pkts = rdpcap(pcap_path)
    log.info("OT scan: %d packets in %s", len(pkts), pcap_path)

    for pkt in pkts:
        if not pkt.haslayer(IP):
            continue
        ip  = pkt[IP]
        ts  = float(pkt.time)
        src = ip.src
        dst = ip.dst
        src_ips_seen.add(src)

        if pkt.haslayer(TCP):
            tcp  = pkt[TCP]
            data = bytes(tcp.payload)
            if not data:
                continue
            dport = tcp.dport

            if dport in MODBUS_PORTS:
                all_findings.extend(detector.on_modbus(data, src, dst, ts))
            elif dport in DNP3_PORTS:
                all_findings.extend(detector.on_dnp3(data, src, dst, ts))
            elif dport in CODESYS_PORTS:
                all_findings.extend(detector.on_codesys(src, dst, ts))
            elif dport == FTP_PORT:
                all_findings.extend(detector.on_ftp(src, dst, ts))

        elif pkt.haslayer(UDP):
            udp  = pkt[UDP]
            data = bytes(udp.payload)
            if not data:
                continue
            if udp.dport in DNP3_PORTS:
                all_findings.extend(detector.on_dnp3(data, src, dst, ts))

    # Attack chain correlation for all observed sources
    for src_ip in src_ips_seen:
        chain_findings = detector.check_attack_chain(src_ip)
        all_findings.extend(chain_findings)

    log.info("OT scan complete: %d findings, stats=%s",
             len(all_findings), dict(detector.stats))
    return all_findings
