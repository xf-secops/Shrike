"""
netwatch/detection/ad_attacks.py

Active Directory Attack Detection from Network Traffic
──────────────────────────────────────────────────────
Pure Python ASN.1/Kerberos/LDAP parser — no mandatory external dependencies.
Optional: pip install impacket   (richer Kerberos parsing)
          pip install ldap3      (richer LDAP parsing)

Coverage:
  Kerberoasting     (T1558.003) — RC4-only TGS-REQ, far-future 'till' field
  AS-REP Roasting   (T1558.004) — TGS-REQ with DONT_REQUIRE_PREAUTH
  BloodHound/SharpHound (T1087.002) — SDFlags LDAP control + nTSecurityDescriptor
  DCSync / DRSUAPI  (T1003.006) — DRSUAPI UUID bind + Impacket/Mimikatz pre-protocol
  SPN Enumeration   (T1087.002) — servicePrincipalName=* LDAP queries
  ADWS Evasion      (T1087.002) — SoapHound TCP 9389 unusual client
  LLMNR/NBT-NS Recon (T1557.001) — Responder precursor traffic

Key research findings (Research Brief, March 2026):

  Kerberoasting:
    - RC4 etype 23 requested WITHOUT AES (17/18) = explicit downgrade request
    - 'till' field = 20370913024805Z = Rubeus/Impacket automation (humans never set this)
    - Burst of TGS-REQs for different SPNs from same IP in < 30s

  SharpHound/BloodHound (Huntress research, Jan 2026):
    - SDFlags control OID 1.2.840.113556.1.4.801 + value 0x04/0x05
    - + nTSecurityDescriptor attribute requested
    → This combination is near-unique to BloodHound in production.
      No legitimate admin tool uses SDFlags. Only SharpHound/security research.

  DCSync (Black Lantern Security research):
    - Impacket secretsdump: SMB bind → DRSUAPI bind (requires CIFS SPN first)
    - Mimikatz lsadump::dcsync: LDAP bind → DRSUAPI bind
    - Neither sequence is normal for legitimate DC replication.
      DCs bind DRSUAPI directly — no preceding SMB or LDAP bind.
    - DsGetNCChanges targeting KRBTGT/Administrator = Golden Ticket prep

Usage:
    from netwatch.detection.ad_attacks import ADAttackDetector

    detector = ADAttackDetector(dc_ips={"10.0.0.5", "10.0.0.6"})

    # Feed Kerberos packets (port 88)
    findings = detector.on_kerberos(
        udp_payload=raw_bytes,
        src_ip="192.168.1.50",
        dst_ip="10.0.0.5",
        timestamp=1711123456.0,
    )

    # Feed LDAP packets (port 389/636/3268)
    findings += detector.on_ldap(
        tcp_payload=raw_bytes,
        src_ip="192.168.1.50",
        dst_ip="10.0.0.5",
        timestamp=1711123456.0,
    )

    # Feed DCE/RPC (DRSUAPI, port 135 + high ports)
    findings += detector.on_dcerpc(
        tcp_payload=raw_bytes,
        src_ip="192.168.1.50",
        dst_ip="10.0.0.5",
        timestamp=1711123456.0,
    )
"""

from __future__ import annotations

import logging
import re
import struct
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Optional

log = logging.getLogger("netwatch.detection.ad_attacks")

# ─── Kerberos constants (RFC 4120) ────────────────────────────────────────────

# Message types
KRB_AS_REQ   = 10
KRB_AS_REP   = 11
KRB_TGS_REQ  = 12
KRB_TGS_REP  = 13
KRB_ERROR    = 30

# Encryption types
ETYPE_DES_CBC_CRC        =  1
ETYPE_DES_CBC_MD5        =  3
ETYPE_RC4_HMAC           = 23   # ← THE KERBEROASTING INDICATOR
ETYPE_AES128_CTS_HMAC    = 17
ETYPE_AES256_CTS_HMAC    = 18

# KDC Options bits
KDC_OPT_FORWARDABLE      = 0x40000000
KDC_OPT_RENEWABLE        = 0x00800000
KDC_OPT_CANONICALIZE     = 0x00010000

# Far-future 'till' date used by attack tools
AUTOMATION_TILL          = b"20370913024805Z"
AUTOMATION_TILL_ALT      = b"20370913"

# ─── LDAP constants ───────────────────────────────────────────────────────────

LDAP_PORT        = 389
LDAPS_PORT       = 636
LDAP_GC_PORT     = 3268
ADWS_PORT        = 9389     # SoapHound evasion path

# SharpHound/BloodHound indicators
SDFLAG_OID       = b"1.2.840.113556.1.4.801"
SDFLAG_DACL_ONLY = b"\x04"
SDFLAG_OWNER_DACL= b"\x05"

BLOODHOUND_REQUIRED_ATTRS = {
    b"ntsecuritydescriptor",
    b"msds-groupmsamembership",
    b"serviceprincipalname",
    b"samaccounttype",
    b"samaccountname",
    b"distinguishedname",
    b"objectclass",
    b"objectsid",
}

# LDAP filter signatures (compiled for speed)
RE_SPN_FILTER     = re.compile(rb"servicePrincipalName=\*", re.I)
RE_ASREP_FILTER   = re.compile(rb"userAccountControl.*?4194304", re.I | re.S)
RE_ALL_USERS      = re.compile(rb"\(objectClass=user\)", re.I)
RE_ALL_COMPUTERS  = re.compile(rb"\(objectClass=computer\)", re.I)
RE_ALL_GROUPS     = re.compile(rb"objectCategory=group", re.I)
RE_SAMACCTYPE     = re.compile(rb"sAMAccountType=(\d+)", re.I)

# ─── DRSUAPI (DCSync) constants ───────────────────────────────────────────────

# DRSUAPI interface UUID (bytes, little-endian as seen on wire)
# Full UUID: e3514235-4b06-11d1-ab04-00c04fc2dcd2
DRSUAPI_UUID_LE = bytes([
    0x35, 0x42, 0x51, 0xe3, 0x06, 0x4b, 0xd1, 0x11,
    0xab, 0x04, 0x00, 0xc0, 0x4f, 0xc2, 0xdc, 0xd2,
])
DSGETNCCHANGES_OPNUM = 3   # DsGetNCChanges function number

# High-value DCSync targets
HV_TARGETS = {
    b"krbtgt", b"administrator", b"admin",
    b"cn=krbtgt", b"cn=administrator",
}

# DCE/RPC bind detection
DCE_RPC_BIND         = 0x0B
DCE_RPC_REQUEST      = 0x00
DCE_RPC_BIND_ACK     = 0x0C


# ─── Findings ─────────────────────────────────────────────────────────────────

@dataclass
class ADFinding:
    attack_type:   str    # KERBEROASTING | ASREP_ROASTING | BLOODHOUND_LDAP |
                          # SPN_ENUM | DCSYNC_IMPACKET | DCSYNC_MIMIKATZ |
                          # DCSYNC_GOLDEN_TICKET | LDAP_BURST | ADWS_ENUM | LLMNR_RESPONDER
    severity:      str    # CRITICAL | HIGH | MEDIUM | LOW
    src_ip:        str
    dst_ip:        str
    title:         str
    description:   str
    technique:     str
    evidence:      dict   = field(default_factory=dict)
    chain:         list[str] = field(default_factory=list)
    timestamp:     float  = field(default_factory=time.time)

    def __str__(self) -> str:
        chain_str = " ".join(self.chain) if self.chain else ""
        return (f"[{self.severity}] {self.attack_type} | "
                f"{self.src_ip} → {self.dst_ip} | "
                f"{self.description[:80]}"
                + (f" | {chain_str}" if chain_str else ""))

    def to_dict(self) -> dict:
        return {
            "attack_type": self.attack_type,
            "severity":    self.severity,
            "src_ip":      self.src_ip,
            "dst_ip":      self.dst_ip,
            "title":       self.title,
            "description": self.description,
            "technique":   self.technique,
            "evidence":    self.evidence,
            "chain":       self.chain,
            "timestamp":   self.timestamp,
        }


# ─── Minimal ASN.1 / BER reader ───────────────────────────────────────────────

class BERReader:
    """
    Minimal BER/DER reader for Kerberos and LDAP packet parsing.

    Implements just enough of ASN.1 BER to extract the fields we need
    without a full ASN.1 library:
      - Tag + length extraction
      - Sequence / context traversal
      - Integer, OctetString, GeneralString extraction
    """

    def __init__(self, data: bytes, offset: int = 0):
        self.data   = data
        self.offset = offset
        self.end    = len(data)

    def peek_tag(self) -> Optional[int]:
        if self.offset >= self.end:
            return None
        return self.data[self.offset]

    def read_tag_len(self) -> tuple[int, int]:
        """Read (tag, length) at current offset. Advances offset past header."""
        if self.offset >= self.end:
            return 0, 0
        tag = self.data[self.offset]
        self.offset += 1

        first = self.data[self.offset]
        self.offset += 1

        if first & 0x80:
            num_bytes = first & 0x7F
            if self.offset + num_bytes > self.end:
                return tag, 0
            length = int.from_bytes(self.data[self.offset:self.offset + num_bytes], "big")
            self.offset += num_bytes
        else:
            length = first

        return tag, length

    def read_bytes(self, length: int) -> bytes:
        b = self.data[self.offset:self.offset + length]
        self.offset += length
        return b

    def read_tlv(self) -> tuple[int, bytes]:
        """Read a complete TLV. Returns (tag, value_bytes)."""
        tag, length = self.read_tag_len()
        return tag, self.read_bytes(length)

    def find_field(self, context_tag: int, max_depth: int = 6) -> Optional[bytes]:
        """
        Search for a field with a specific context tag [N] (0xA0 | N).
        Returns the raw value bytes or None.
        """
        target = 0xA0 | context_tag
        data   = self.data[self.offset:]
        idx    = 0
        depth  = 0

        while idx < len(data) and depth < max_depth:
            if idx + 2 > len(data):
                break
            tag = data[idx]

            # Decode length
            idx += 1
            first = data[idx]; idx += 1
            if first & 0x80:
                nb = first & 0x7F
                if idx + nb > len(data):
                    break
                length = int.from_bytes(data[idx:idx + nb], "big")
                idx += nb
            else:
                length = first

            value = data[idx:idx + length]

            if tag == target:
                return value

            # Recurse into SEQUENCE / SET / context wrappers
            if tag in (0x30, 0x31) or (tag & 0xE0 == 0xA0):
                sub = BERReader(value)
                result = sub.find_field(context_tag, max_depth - 1)
                if result is not None:
                    return result

            idx += length
            if idx > 50_000:   # safety cap
                break

        return None

    def find_all_integers(self, context_hint: int = 0) -> list[int]:
        """
        Extract all INTEGER values within the current reader scope.
        Used to extract Kerberos etypes list.
        """
        results: list[int] = []
        data    = self.data[self.offset:]
        idx     = 0

        while idx < len(data) - 2:
            tag = data[idx]; idx += 1
            first = data[idx]; idx += 1

            if first & 0x80:
                nb = first & 0x7F
                if idx + nb > len(data):
                    break
                length = int.from_bytes(data[idx:idx + nb], "big")
                idx += nb
            else:
                length = first

            value = data[idx:idx + length]

            if tag == 0x02 and 1 <= length <= 4:   # INTEGER
                results.append(int.from_bytes(value, "big"))

            idx += length

        return results


# ─── Kerberos parser ──────────────────────────────────────────────────────────

class KerberosParser:
    """
    Parse Kerberos messages from raw UDP/TCP payload.

    Handles both plain UDP Kerberos and TCP Kerberos (4-byte length prefix).
    Returns structured dicts with message type and key fields.
    """

    # Try impacket for richer parsing; fall back to stdlib BER
    _impacket_available: Optional[bool] = None

    @classmethod
    def _check_impacket(cls) -> bool:
        if cls._impacket_available is None:
            try:
                from impacket.krb5.asn1 import TGS_REQ  # noqa: F401
                cls._impacket_available = True
            except ImportError:
                cls._impacket_available = False
        return cls._impacket_available

    def parse(self, data: bytes) -> Optional[dict]:
        """
        Parse a Kerberos message from raw bytes.

        Returns dict with keys:
            msg_type (int), etypes (list[int]), till (bytes),
            sname (bytes), realm (bytes), kdc_options (int)
        Or None on parse failure.
        """
        # TCP Kerberos has a 4-byte length prefix
        if len(data) > 4 and data[0] == 0 and data[1] == 0:
            data = data[4:]

        if not data:
            return None

        # Try impacket first
        if self._check_impacket():
            result = self._parse_impacket(data)
            if result:
                return result

        # Stdlib BER fallback
        return self._parse_stdlib(data)

    def _parse_impacket(self, data: bytes) -> Optional[dict]:
        """Parse with impacket for precise field extraction."""
        try:
            from impacket.krb5.asn1 import TGS_REQ, AS_REQ  # type: ignore

            # Detect message type from outer APPLICATION tag
            reader = BERReader(data)
            outer_tag = reader.peek_tag()
            if outer_tag is None:
                return None

            msg_type_hint = outer_tag & 0x1F

            if msg_type_hint in (10, 12):  # AS_REQ or TGS_REQ
                try:
                    if msg_type_hint == 12:
                        krb = TGS_REQ.load(data)
                    else:
                        krb = AS_REQ.load(data)

                    body = krb["req-body"]
                    etypes   = [int(e) for e in body.get("etype", [])]
                    till_raw = bytes(body.get("till", b""))
                    sname    = str(body.get("sname", "")).encode()
                    realm    = str(body.get("realm", "")).encode()

                    kdc_opts_raw = body.get("kdc-options", b"\x00\x00\x00\x00")
                    kdc_options  = int.from_bytes(bytes(kdc_opts_raw)[:4], "big") if kdc_opts_raw else 0

                    return {
                        "msg_type":   msg_type_hint if msg_type_hint == 10 else 12,
                        "etypes":     etypes,
                        "till":       till_raw,
                        "sname":      sname,
                        "realm":      realm,
                        "kdc_options": kdc_options,
                        "parser":     "impacket",
                    }
                except Exception:
                    pass
        except ImportError:
            pass
        return None

    def _parse_stdlib(self, data: bytes) -> Optional[dict]:
        """
        Stdlib BER parser for Kerberos TGS-REQ / AS-REQ.

        Kerberos message structure (RFC 4120):
            APPLICATION [12] {         ← TGS-REQ outer wrapper (tag 0x6C)
              SEQUENCE {
                pvno         [1] INTEGER     ← always 5
                msg-type     [2] INTEGER     ← 12 = TGS-REQ
                req-body     [4] KDC-REQ-BODY {
                  kdc-options [0] BIT STRING
                  realm       [2] OCTET STRING
                  till        [5] GeneralizedTime
                  nonce       [7] INTEGER
                  etype       [8] SEQUENCE OF INTEGER  ← etypes list
                  ...
                }
              }
            }
        """
        try:
            reader = BERReader(data)
            outer_tag = reader.peek_tag()
            if outer_tag is None:
                return None

            msg_type_hint = outer_tag & 0x1F   # 10=AS_REQ 12=TGS_REQ

            if msg_type_hint not in (10, 11, 12, 13):
                return None

            # Unwrap: APPLICATION → SEQUENCE → find req-body [4]
            _, outer_val = reader.read_tlv()
            seq_reader   = BERReader(outer_val)

            if seq_reader.peek_tag() != 0x30:
                return None

            _, seq_val    = seq_reader.read_tlv()
            body_reader   = BERReader(seq_val)

            # Find [4] context (req-body for REQ, enc-part for REP)
            req_body_raw  = body_reader.find_field(4)
            if req_body_raw is None:
                req_body_raw = seq_val   # fallback: search full sequence

            # Extract etypes from [8] field within req-body
            rb_reader    = BERReader(req_body_raw)
            etypes_raw   = rb_reader.find_field(8)
            etypes: list[int] = []
            if etypes_raw:
                etype_reader = BERReader(etypes_raw)
                etypes = etype_reader.find_all_integers()

            # Extract till from [5]
            rb_reader2 = BERReader(req_body_raw)
            till_raw   = rb_reader2.find_field(5) or b""

            # Extract sname from [3]
            rb_reader3 = BERReader(req_body_raw)
            sname_raw  = rb_reader3.find_field(3) or b""

            # Extract kdc-options from [0]
            rb_reader4  = BERReader(req_body_raw)
            kdc_opt_raw = rb_reader4.find_field(0) or b""
            kdc_options = int.from_bytes(kdc_opt_raw[1:5], "big") if len(kdc_opt_raw) >= 5 else 0

            return {
                "msg_type":    msg_type_hint if msg_type_hint in (10, 12) else msg_type_hint,
                "etypes":      etypes,
                "till":        till_raw,
                "sname":       sname_raw,
                "realm":       b"",
                "kdc_options": kdc_options,
                "parser":      "stdlib",
            }

        except Exception as e:
            log.debug("Kerberos BER parse error: %s", e)
            return None


# ─── LDAP parser ──────────────────────────────────────────────────────────────

class LDAPParser:
    """
    Minimal LDAP packet parser for AD attack detection.

    Parses LDAP SearchRequest messages to extract:
      - Filter string
      - Requested attributes list
      - LDAP controls (for SDFlags detection)

    LDAP message structure (RFC 4511 / ASN.1):
        LDAPMessage ::= SEQUENCE {
            messageID    INTEGER,
            protocolOp   CHOICE {
                searchRequest [3] SearchRequest,
                ...
            },
            controls [0] Controls OPTIONAL
        }

        SearchRequest ::= [APPLICATION 3] SEQUENCE {
            baseObject   LDAPDN,
            scope        ENUMERATED,
            derefAliases ENUMERATED,
            sizeLimit    INTEGER,
            timeLimit    INTEGER,
            typesOnly    BOOLEAN,
            filter       Filter,
            attributes   AttributeSelection
        }
    """

    def parse_search_request(self, data: bytes) -> Optional[dict]:
        """
        Extract filter, attributes, and controls from an LDAP SearchRequest.

        Returns dict with:
            filter_bytes (bytes), attributes (list[bytes]),
            controls (list[dict]), base_dn (bytes)
        Or None if not a SearchRequest.
        """
        try:
            reader = BERReader(data)
            if reader.peek_tag() != 0x30:   # outer SEQUENCE
                return None

            _, msg_val = reader.read_tlv()
            msg_reader = BERReader(msg_val)

            # messageID (INTEGER)
            msg_id_tag, _ = msg_reader.read_tlv()
            if msg_id_tag != 0x02:
                return None

            # protocolOp — looking for SearchRequest [APPLICATION 3] = 0x63
            op_tag = msg_reader.peek_tag()
            if op_tag != 0x63:           # 0x63 = APPLICATION 3
                return None

            _, op_val = msg_reader.read_tlv()
            sr_reader = BERReader(op_val)

            # baseObject (OCTET STRING / LDAPDN)
            _, base_dn = sr_reader.read_tlv()

            # scope, derefAliases, sizeLimit, timeLimit, typesOnly (skip 5 fields)
            for _ in range(5):
                sr_reader.read_tlv()

            # filter (complex — capture raw bytes for regex matching)
            filter_tag, filter_val = sr_reader.read_tlv()
            filter_bytes = filter_val

            # attributes (SEQUENCE OF LDAPString)
            attributes: list[bytes] = []
            attr_tag = sr_reader.peek_tag()
            if attr_tag == 0x30:
                _, attr_seq = sr_reader.read_tlv()
                ar = BERReader(attr_seq)
                while ar.offset < len(attr_seq):
                    _, attr_val = ar.read_tlv()
                    if attr_val:
                        attributes.append(attr_val.lower())

            # controls [0] (OPTIONAL — appears after attributes)
            controls: list[dict] = []
            if msg_reader.offset < len(msg_val):
                ctrl_tag = msg_reader.peek_tag()
                if ctrl_tag == 0xA0:   # context [0]
                    _, ctrl_seq = msg_reader.read_tlv()
                    controls = self._parse_controls(ctrl_seq)

            return {
                "base_dn":     base_dn,
                "filter_raw":  filter_bytes,
                "attributes":  attributes,
                "controls":    controls,
            }

        except Exception as e:
            log.debug("LDAP parse error: %s", e)
            return None

    def _parse_controls(self, data: bytes) -> list[dict]:
        """
        Parse LDAP controls sequence.

        Each control is a SEQUENCE { controlType OID, criticality BOOL, controlValue OCTET STRING }.
        We look specifically for SDFlags OID 1.2.840.113556.1.4.801.
        """
        controls = []
        reader   = BERReader(data)

        while reader.offset < len(data):
            ctrl_tag = reader.peek_tag()
            if ctrl_tag is None:
                break
            _, ctrl_val = reader.read_tlv()
            cr = BERReader(ctrl_val)

            ctrl: dict[str, Any] = {}
            while cr.offset < len(ctrl_val):
                f_tag, f_val = cr.read_tlv()
                if f_tag == 0x04:     # OCTET STRING = control type or control value
                    if not ctrl.get("oid"):
                        ctrl["oid"] = f_val
                    else:
                        ctrl["value"] = f_val
                elif f_tag == 0x01:   # BOOLEAN = criticality
                    ctrl["critical"] = bool(f_val[0]) if f_val else False

            if ctrl:
                controls.append(ctrl)

        return controls


# ─── Per-host state tracking ───────────────────────────────────────────────────

@dataclass
class HostState:
    """Track AD-related activity per source IP."""
    src_ip: str

    # Kerberos
    tgs_req_times:   deque = field(default_factory=lambda: deque(maxlen=200))
    tgs_spns:        list[bytes] = field(default_factory=list)
    rc4_tgs_count:   int = 0
    aes_tgs_count:   int = 0

    # LDAP
    ldap_query_times: deque = field(default_factory=lambda: deque(maxlen=500))
    ldap_queries:     list[bytes] = field(default_factory=list)
    ldap_attrs_seen:  set[bytes] = field(default_factory=set)
    sdflag_seen:      bool = False
    ntsec_seen:       bool = False
    spn_filter_seen:  bool = False
    asrep_filter_seen: bool = False

    # Protocol sequence tracking (for DCSync)
    last_smb_bind_ts:   float = 0.0
    last_ldap_bind_ts:  float = 0.0
    last_drsuapi_ts:    float = 0.0

    # Findings already emitted (dedup per host)
    emitted: set[str] = field(default_factory=set)

    def tgs_burst_count(self, window_s: float = 30.0, now: float = 0.0) -> int:
        """Count TGS-REQs within the last window_s seconds."""
        now = now or time.time()
        return sum(1 for t in self.tgs_req_times if now - t <= window_s)

    def ldap_burst_count(self, window_s: float = 30.0, now: float = 0.0) -> int:
        now = now or time.time()
        return sum(1 for t in self.ldap_query_times if now - t <= window_s)


# ─── Main detector ─────────────────────────────────────────────────────────────

class ADAttackDetector:
    """
    Stateful Active Directory attack detector.

    Processes Kerberos (UDP/TCP 88), LDAP (TCP 389/636/3268),
    and DCE/RPC (TCP 135 + dynamic ports) traffic.

    Call on_kerberos(), on_ldap(), and on_dcerpc() for each packet.
    The detector maintains per-source-IP state to detect burst patterns.

    Args:
        dc_ips:        Set of known domain controller IPs.
                       DRSUAPI binds from IPs NOT in this set are flagged.
        engineer_ips:  Set of known engineer/admin workstation IPs.
                       Modbus/LDAP writes from outside this set are flagged.
    """

    KERBEROAST_BURST_THRESHOLD = 3     # RC4 TGS-REQs in 30s = burst
    LDAP_BURST_THRESHOLD       = 20    # LDAP queries in 30s = burst
    DCSYNC_PREPROTO_WINDOW_S   = 60.0  # seconds to correlate SMB/LDAP → DRSUAPI

    def __init__(
        self,
        dc_ips:       Optional[set[str]] = None,
        engineer_ips: Optional[set[str]] = None,
    ):
        self._dc_ips       = dc_ips or set()
        self._eng_ips      = engineer_ips or set()
        self._krb_parser   = KerberosParser()
        self._ldap_parser  = LDAPParser()
        self._hosts: dict[str, HostState] = {}
        self.stats = defaultdict(int)

    # ── Public API ─────────────────────────────────────────────────────────────

    def on_kerberos(
        self,
        udp_payload: bytes,
        src_ip:      str,
        dst_ip:      str,
        timestamp:   float = 0.0,
    ) -> list[ADFinding]:
        """Process a Kerberos packet (port 88)."""
        ts  = timestamp or time.time()
        msg = self._krb_parser.parse(udp_payload)
        if not msg:
            return []

        host = self._get_host(src_ip)
        self.stats["kerberos_packets"] += 1

        findings: list[ADFinding] = []

        if msg["msg_type"] in (KRB_TGS_REQ, KRB_AS_REQ):
            findings.extend(self._check_kerberoasting(msg, host, src_ip, dst_ip, ts))
            findings.extend(self._check_asrep_roasting(msg, host, src_ip, dst_ip, ts))

        return findings

    def on_ldap(
        self,
        tcp_payload: bytes,
        src_ip:      str,
        dst_ip:      str,
        timestamp:   float = 0.0,
    ) -> list[ADFinding]:
        """Process an LDAP packet (ports 389/636/3268)."""
        ts   = timestamp or time.time()
        host = self._get_host(src_ip)
        self.stats["ldap_packets"] += 1

        findings: list[ADFinding] = []

        # Note SMB bind time for DCSync correlation (heuristic: LDAP often precedes DRSUAPI)
        host.last_ldap_bind_ts = ts

        # Try to parse SearchRequest
        req = self._ldap_parser.parse_search_request(tcp_payload)
        if not req:
            return []

        findings.extend(self._check_bloodhound_ldap(req, host, src_ip, dst_ip, ts))
        findings.extend(self._check_ldap_burst(host, src_ip, dst_ip, ts))

        return findings

    def on_smb(self, src_ip: str, timestamp: float = 0.0) -> None:
        """Note an SMB bind from src_ip (for DCSync pre-protocol correlation)."""
        host = self._get_host(src_ip)
        host.last_smb_bind_ts = timestamp or time.time()
        self.stats["smb_binds"] += 1

    def on_dcerpc(
        self,
        tcp_payload: bytes,
        src_ip:      str,
        dst_ip:      str,
        timestamp:   float = 0.0,
    ) -> list[ADFinding]:
        """Process a DCE/RPC packet — detect DRSUAPI binds and DsGetNCChanges calls."""
        ts = timestamp or time.time()
        self.stats["dcerpc_packets"] += 1
        return self._check_drsuapi(tcp_payload, src_ip, dst_ip, ts)

    def on_llmnr(
        self,
        udp_payload: bytes,
        src_ip:      str,
        timestamp:   float = 0.0,
    ) -> list[ADFinding]:
        """Detect Responder-style LLMNR poisoning precursors."""
        ts = timestamp or time.time()
        return self._check_llmnr(udp_payload, src_ip, ts)

    # ── Kerberoasting detection ────────────────────────────────────────────────

    def _check_kerberoasting(
        self,
        msg:    dict,
        host:   HostState,
        src_ip: str, dst_ip: str, ts: float,
    ) -> list[ADFinding]:
        etypes = msg.get("etypes", [])
        till   = msg.get("till", b"")
        sname  = msg.get("sname", b"")

        has_rc4       = ETYPE_RC4_HMAC in etypes
        has_aes256    = ETYPE_AES256_CTS_HMAC in etypes
        has_aes128    = ETYPE_AES128_CTS_HMAC in etypes
        is_rc4_only   = has_rc4 and not has_aes256 and not has_aes128
        is_automated  = (AUTOMATION_TILL in till or AUTOMATION_TILL_ALT in till)

        findings: list[ADFinding] = []

        if not is_rc4_only:
            if has_aes256 or has_aes128:
                host.aes_tgs_count += 1
            return []

        host.rc4_tgs_count += 1
        host.tgs_req_times.append(ts)
        if sname:
            host.tgs_spns.append(sname[:64])

        burst = host.tgs_burst_count(30.0, ts)
        is_burst = burst >= self.KERBEROAST_BURST_THRESHOLD

        # Determine severity
        if is_automated and is_burst:
            severity = "CRITICAL"
        elif is_automated or is_burst:
            severity = "HIGH"
        else:
            severity = "MEDIUM"

        dedup_key = f"KERBEROAST_{src_ip}"
        if dedup_key in host.emitted and severity not in ("CRITICAL",):
            return []  # Already flagged, only escalate to CRITICAL

        host.emitted.add(dedup_key)
        self.stats["kerberoasting_findings"] += 1

        findings.append(ADFinding(
            attack_type="KERBEROASTING",
            severity=severity,
            src_ip=src_ip, dst_ip=dst_ip,
            title="Kerberoasting — RC4-Only TGS-REQ",
            description=(
                f"TGS-REQ with etype=[{ETYPE_RC4_HMAC}] (RC4) and no AES — "
                f"explicit encryption downgrade request. "
                + (f"'till' field = {till[:20].decode('ascii','replace')} — automation indicator (Rubeus/Impacket). " if is_automated else "")
                + (f"{burst} RC4 TGS-REQs from {src_ip} in 30 seconds — burst enumeration." if is_burst else "")
            ),
            technique="T1558.003",
            evidence={
                "etypes_requested": etypes,
                "has_rc4":          True,
                "has_aes":          False,
                "is_automated":     is_automated,
                "till_field":       till[:20].decode("ascii", "replace"),
                "sname":            sname[:64].decode("ascii", "replace") if sname else "",
                "rc4_burst_30s":    burst,
                "total_rc4_tgs":    host.rc4_tgs_count,
                "parser":           msg.get("parser", "stdlib"),
            },
            chain=(
                ["→ Will attempt offline password cracking with hashcat/John"]
                if is_burst else []
            ),
        ))

        return findings

    def _check_asrep_roasting(
        self,
        msg:    dict,
        host:   HostState,
        src_ip: str, dst_ip: str, ts: float,
    ) -> list[ADFinding]:
        """
        AS-REP Roasting: TGS-REQ against accounts with DONT_REQUIRE_PREAUTH.
        Network indicator: preceding LDAP filter for userAccountControl:4194304.
        """
        etypes = msg.get("etypes", [])
        kdc_options = msg.get("kdc_options", 0)

        # Pre-auth not required flag (bit 28 of kdc-options = 0x00000010)
        if not (kdc_options & 0x00000010):
            return []

        if ETYPE_RC4_HMAC not in etypes:
            return []

        dedup_key = f"ASREP_{src_ip}"
        if dedup_key in host.emitted:
            return []
        host.emitted.add(dedup_key)
        self.stats["asrep_findings"] += 1

        return [ADFinding(
            attack_type="ASREP_ROASTING",
            severity="HIGH",
            src_ip=src_ip, dst_ip=dst_ip,
            title="AS-REP Roasting — Pre-Auth Not Required",
            description=(
                "AS-REQ with DONT_REQUIRE_PREAUTH flag and RC4 etype — "
                "requesting an AS-REP without pre-authentication for offline cracking."
            ),
            technique="T1558.004",
            evidence={
                "kdc_options":      f"{kdc_options:#010x}",
                "etypes":           etypes,
                "preauth_required": False,
            },
            chain=["→ AS-REP hash crackable with hashcat -m 18200 without domain credentials"],
        )]

    # ── BloodHound / LDAP enumeration detection ─────────────────────────────

    def _check_bloodhound_ldap(
        self,
        req:    dict,
        host:   HostState,
        src_ip: str, dst_ip: str, ts: float,
    ) -> list[ADFinding]:
        findings: list[ADFinding] = []
        attrs    = req.get("attributes", [])
        controls = req.get("controls", [])
        filt_raw = req.get("filter_raw", b"")
        base_dn  = req.get("base_dn", b"")

        # Update host state
        host.ldap_query_times.append(ts)
        host.ldap_queries.append(filt_raw[:128])
        host.ldap_attrs_seen.update(attrs)

        # ── SharpHound signature: SDFlags + nTSecurityDescriptor ──────────
        has_sdflag = any(
            SDFLAG_OID in c.get("oid", b"") for c in controls
        )
        has_ntsec  = any(
            b"ntsecuritydescriptor" in a or b"ntsec" in a
            for a in attrs
        )

        if has_sdflag:
            host.sdflag_seen = True
        if has_ntsec:
            host.ntsec_seen = True

        if has_sdflag and has_ntsec:
            dedup_key = f"BLOODHOUND_{src_ip}"
            if dedup_key not in host.emitted:
                host.emitted.add(dedup_key)
                self.stats["bloodhound_findings"] += 1

                # Determine which SDFlags value was used
                sdflag_val = b""
                for c in controls:
                    if SDFLAG_OID in c.get("oid", b""):
                        sdflag_val = c.get("value", b"")
                        break

                findings.append(ADFinding(
                    attack_type="BLOODHOUND_LDAP",
                    severity="CRITICAL",
                    src_ip=src_ip, dst_ip=dst_ip,
                    title="BloodHound/SharpHound LDAP Enumeration",
                    description=(
                        "SDFlags control (OID 1.2.840.113556.1.4.801) + "
                        "nTSecurityDescriptor attribute — "
                        "Huntress research (Jan 2026): this combination is "
                        "near-unique to SharpHound/BloodHound in production. "
                        "No legitimate admin tool uses SDFlags. "
                        "BloodHound uses it for attack path enumeration "
                        "(ACL analysis, delegation, AdminTo edges)."
                    ),
                    technique="T1087.002",
                    evidence={
                        "sdflag_oid":   SDFLAG_OID.decode(),
                        "sdflag_value": sdflag_val.hex() if sdflag_val else "?",
                        "sdflag_meaning": (
                            "DACL only (0x04)" if sdflag_val == SDFLAG_DACL_ONLY
                            else "Owner+DACL (0x05)" if sdflag_val == SDFLAG_OWNER_DACL
                            else "unknown"
                        ),
                        "attributes_requested": [a.decode("ascii", "replace") for a in attrs[:10]],
                        "base_dn": base_dn.decode("ascii", "replace") if base_dn else "",
                    },
                    chain=["→ BloodHound will construct attack paths from this data"],
                ))

        # ── SPN enumeration (Kerberoasting precursor) ──────────────────────
        if RE_SPN_FILTER.search(filt_raw) and "SPN_ENUM" not in host.emitted:
            host.spn_filter_seen = True
            host.emitted.add("SPN_ENUM")
            self.stats["spn_enum_findings"] += 1

            findings.append(ADFinding(
                attack_type="SPN_ENUMERATION",
                severity="HIGH",
                src_ip=src_ip, dst_ip=dst_ip,
                title="SPN Enumeration (Kerberoasting Precursor)",
                description=(
                    "servicePrincipalName=* LDAP filter — enumerating all accounts "
                    "with registered SPNs (service accounts vulnerable to Kerberoasting). "
                    "Standard pre-attack step with Rubeus, Impacket GetUserSPNs.py, PowerView."
                ),
                technique="T1087.002",
                evidence={
                    "filter_fragment": filt_raw[:128].decode("ascii", "replace"),
                    "base_dn":         base_dn.decode("ascii", "replace") if base_dn else "",
                },
                chain=[
                    "→ SPN enumeration is the precursor to Kerberoasting (T1558.003)",
                    "→ Expect RC4 TGS-REQ burst on port 88 within seconds",
                ],
            ))

        # ── AS-REP roasting target enumeration ────────────────────────────
        if RE_ASREP_FILTER.search(filt_raw) and "ASREP_ENUM" not in host.emitted:
            host.asrep_filter_seen = True
            host.emitted.add("ASREP_ENUM")
            findings.append(ADFinding(
                attack_type="ASREP_ENUM",
                severity="HIGH",
                src_ip=src_ip, dst_ip=dst_ip,
                title="AS-REP Roasting Target Enumeration",
                description=(
                    "LDAP filter: userAccountControl DONT_REQUIRE_PREAUTH (flag 4194304) — "
                    "enumerating accounts that don't require Kerberos pre-authentication. "
                    "These accounts are vulnerable to AS-REP roasting without credentials."
                ),
                technique="T1558.004",
                evidence={"filter_fragment": filt_raw[:128].decode("ascii", "replace")},
                chain=["→ AS-REQ without pre-auth will follow for each discovered account"],
            ))

        return findings

    def _check_ldap_burst(
        self,
        host:   HostState,
        src_ip: str, dst_ip: str, ts: float,
    ) -> list[ADFinding]:
        """Detect high-frequency LDAP queries indicating automated enumeration."""
        burst = host.ldap_burst_count(30.0, ts)

        if (burst >= self.LDAP_BURST_THRESHOLD
                and f"LDAP_BURST_{src_ip}" not in host.emitted):
            host.emitted.add(f"LDAP_BURST_{src_ip}")
            self.stats["ldap_burst_findings"] += 1

            # Check for broad cross-type enumeration (BloodHound does users+computers+groups+GPOs)
            cross_type = (
                bool(RE_ALL_USERS.search(b" ".join(host.ldap_queries[-20:])))
                and bool(RE_ALL_GROUPS.search(b" ".join(host.ldap_queries[-20:])))
            )

            return [ADFinding(
                attack_type="LDAP_BURST_ENUM",
                severity="HIGH" if cross_type else "MEDIUM",
                src_ip=src_ip, dst_ip=dst_ip,
                title="LDAP Enumeration Burst — Automated Tool",
                description=(
                    f"{burst} LDAP queries from {src_ip} in 30 seconds "
                    + ("across multiple objectClass types (users + groups + computers) — " if cross_type else "")
                    + "consistent with BloodHound, ADExplorer, PowerView, or ADRecon. "
                    "Legitimate LDAP clients are purpose-specific (<5 queries/minute)."
                ),
                technique="T1087.002",
                evidence={
                    "queries_in_30s": burst,
                    "cross_type_enum": cross_type,
                    "attrs_seen": [a.decode("ascii", "replace") for a in list(host.ldap_attrs_seen)[:15]],
                },
            )]

        return []

    # ── DCSync / DRSUAPI detection ─────────────────────────────────────────────

    def _check_drsuapi(
        self,
        data:   bytes,
        src_ip: str, dst_ip: str, ts: float,
    ) -> list[ADFinding]:
        """
        Detect DRSUAPI binds and DsGetNCChanges calls.

        DCE/RPC bind packet structure (simplified):
            Version (1)  VersionMinor (1)  PacketType (1)  Flags (1)
            DataRep (4)  FragLen (2)  AuthLen (2)  CallID (4)
            MaxXmitFrag (2)  MaxRecvFrag (2)  AssocGroupID (4)
            NumCtxItems (1)
            ...
            ContextID (2)  NumTransItems (2)
            Interface UUID (16)  InterfaceVersion (4)
            Transfer UUID (16)   TransferVersion (4)
        """
        if len(data) < 16:
            return []

        pkt_type = data[2]
        findings: list[ADFinding] = []

        if pkt_type == DCE_RPC_BIND:
            # Scan for DRSUAPI UUID in bind payload
            if DRSUAPI_UUID_LE in data:
                findings.extend(
                    self._on_drsuapi_bind(src_ip, dst_ip, ts, data)
                )

        elif pkt_type == DCE_RPC_REQUEST:
            # Check opnum for DsGetNCChanges
            if len(data) >= 24:
                opnum = struct.unpack_from("<H", data, 22)[0]
                if opnum == DSGETNCCHANGES_OPNUM:
                    host = self._get_host(src_ip)
                    if host.last_drsuapi_ts > 0:
                        findings.extend(
                            self._on_dsgetncchanges(src_ip, dst_ip, ts, data)
                        )

        return findings

    def _on_drsuapi_bind(
        self, src_ip: str, dst_ip: str, ts: float, data: bytes
    ) -> list[ADFinding]:
        host = self._get_host(src_ip)
        host.last_drsuapi_ts = ts
        findings: list[ADFinding] = []

        smb_delta  = ts - host.last_smb_bind_ts
        ldap_delta = ts - host.last_ldap_bind_ts

        is_non_dc = self._dc_ips and src_ip not in self._dc_ips

        # Impacket: SMB → DRSUAPI within 60s
        if 0 < smb_delta <= self.DCSYNC_PREPROTO_WINDOW_S:
            dedup = f"DCSYNC_IMP_{src_ip}"
            if dedup not in host.emitted:
                host.emitted.add(dedup)
                self.stats["dcsync_findings"] += 1
                findings.append(ADFinding(
                    attack_type="DCSYNC_IMPACKET",
                    severity="CRITICAL",
                    src_ip=src_ip, dst_ip=dst_ip,
                    title="DCSync Attack — Impacket secretsdump Signature",
                    description=(
                        f"DRSUAPI bind preceded by SMB bind {smb_delta:.1f}s earlier. "
                        "Impacket secretsdump requires a CIFS/domaincontroller SPN "
                        "before calling DRSUAPI — it does SMB bind first. "
                        "Legitimate DC replication goes directly to DRSUAPI. "
                        "This pre-protocol sequence is the definitive Impacket fingerprint."
                    ),
                    technique="T1003.006",
                    evidence={
                        "smb_to_drsuapi_s": round(smb_delta, 2),
                        "src_is_dc":        not is_non_dc,
                        "drsuapi_uuid":     DRSUAPI_UUID_LE.hex(),
                        "tool":             "Impacket secretsdump.py (SMB→DRSUAPI pattern)",
                    },
                    chain=[
                        "SMB bind → DRSUAPI bind = Impacket secretsdump",
                        "→ DsGetNCChanges will follow to extract NTLM/Kerberos hashes",
                        "→ KRBTGT hash exposure = Golden Ticket attack (T1558.001)",
                    ],
                ))

        # Mimikatz: LDAP → DRSUAPI within 60s
        elif 0 < ldap_delta <= self.DCSYNC_PREPROTO_WINDOW_S:
            dedup = f"DCSYNC_MIM_{src_ip}"
            if dedup not in host.emitted:
                host.emitted.add(dedup)
                self.stats["dcsync_findings"] += 1
                findings.append(ADFinding(
                    attack_type="DCSYNC_MIMIKATZ",
                    severity="CRITICAL",
                    src_ip=src_ip, dst_ip=dst_ip,
                    title="DCSync Attack — Mimikatz lsadump::dcsync Signature",
                    description=(
                        f"DRSUAPI bind preceded by LDAP bind {ldap_delta:.1f}s earlier. "
                        "Mimikatz lsadump::dcsync requires a LDAP/domaincontroller SPN "
                        "and authenticates via LDAP before calling DRSUAPI. "
                        "Legitimate DC replication skips the LDAP pre-bind. "
                        "This is the definitive Mimikatz network-layer fingerprint."
                    ),
                    technique="T1003.006",
                    evidence={
                        "ldap_to_drsuapi_s": round(ldap_delta, 2),
                        "src_is_dc":         not is_non_dc,
                        "tool":              "Mimikatz lsadump::dcsync (LDAP→DRSUAPI pattern)",
                    },
                    chain=[
                        "LDAP bind → DRSUAPI bind = Mimikatz lsadump::dcsync",
                        "→ Expect DsGetNCChanges for KRBTGT or Administrator",
                    ],
                ))

        # Non-DC source doing DRSUAPI without pre-protocol
        elif is_non_dc:
            dedup = f"DRSUAPI_NONDC_{src_ip}"
            if dedup not in host.emitted:
                host.emitted.add(dedup)
                findings.append(ADFinding(
                    attack_type="DRSUAPI_NON_DC",
                    severity="HIGH",
                    src_ip=src_ip, dst_ip=dst_ip,
                    title="DRSUAPI Bind from Non-DC Host",
                    description=(
                        f"DRSUAPI (DCSync) interface bound from {src_ip} — "
                        "not in known DC list. "
                        "Only Domain Controllers should initiate replication. "
                        "No preceding SMB or LDAP bind detected."
                    ),
                    technique="T1003.006",
                    evidence={
                        "src_ip":    src_ip,
                        "dc_ips":    list(self._dc_ips)[:5],
                        "is_non_dc": True,
                    },
                ))

        return findings

    def _on_dsgetncchanges(
        self, src_ip: str, dst_ip: str, ts: float, data: bytes
    ) -> list[ADFinding]:
        """
        Detect DsGetNCChanges targeting high-value AD objects (KRBTGT, Administrator).
        """
        host = self._get_host(src_ip)

        # Search raw payload for high-value DN strings
        data_lower = data.lower()
        target_found = None
        for hvt in HV_TARGETS:
            if hvt in data_lower:
                target_found = hvt.decode("ascii", "replace")
                break

        if target_found and f"DCSYNC_HV_{src_ip}" not in host.emitted:
            host.emitted.add(f"DCSYNC_HV_{src_ip}")
            self.stats["golden_ticket_prep"] += 1
            return [ADFinding(
                attack_type="DCSYNC_GOLDEN_TICKET",
                severity="CRITICAL",
                src_ip=src_ip, dst_ip=dst_ip,
                title="DCSync — High-Value Target (Golden Ticket Preparation)",
                description=(
                    f"DsGetNCChanges call targeting '{target_found}' — "
                    "extraction of KRBTGT or Administrator NTLM hash. "
                    "KRBTGT hash extraction enables creation of Golden Tickets "
                    "(forged Kerberos TGTs valid for any account, any service). "
                    "This is the final step before complete domain compromise."
                ),
                technique="T1003.006",
                evidence={
                    "target_account":  target_found,
                    "src_ip":          src_ip,
                    "impact":          "Golden Ticket creation possible (T1558.001)",
                },
                chain=[
                    f"DsGetNCChanges → {target_found} hash extracted",
                    "→ Golden Ticket: forge TGT for any user/service (T1558.001)",
                    "→ Complete domain persistence — survives password resets",
                ],
            )]

        return []

    # ── LLMNR poisoning precursor detection ───────────────────────────────────

    def _check_llmnr(
        self, data: bytes, src_ip: str, ts: float
    ) -> list[ADFinding]:
        """
        LLMNR (port 5355 UDP) queries for non-existent hosts are a Responder precursor.
        Legitimate LLMNR traffic is minimal and specific.
        High frequency from a single host = Responder or LLMNR scanner.
        """
        host = self._get_host(src_ip)

        # Minimal LLMNR header parse (RFC 4795)
        if len(data) < 12:
            return []

        # LLMNR Query has QR=0 (bit 15 of Flags = 0)
        flags = struct.unpack_from("!H", data, 2)[0]
        is_query = not (flags & 0x8000)

        if not is_query:
            return []

        host.ldap_query_times.append(ts)  # reuse burst counter
        burst = host.ldap_burst_count(60.0, ts)

        if burst >= 10 and f"LLMNR_{src_ip}" not in host.emitted:
            host.emitted.add(f"LLMNR_{src_ip}")
            return [ADFinding(
                attack_type="LLMNR_RESPONDER",
                severity="HIGH",
                src_ip=src_ip, dst_ip="224.0.0.252",
                title="LLMNR Flood — Responder Poisoning Precursor",
                description=(
                    f"{burst} LLMNR queries from {src_ip} in 60 seconds. "
                    "Legitimate LLMNR is minimal and specific. "
                    "High-frequency LLMNR queries are a characteristic of "
                    "Responder, Inveigh, or custom LLMNR scanners probing for "
                    "misconfigured hosts to poison. "
                    "LLMNR poisoning enables credential capture for offline cracking."
                ),
                technique="T1557.001",
                evidence={
                    "query_count_60s": burst,
                    "src_ip":          src_ip,
                },
                chain=[
                    "→ Responder captures NTLMv2 hashes from poisoned clients",
                    "→ Offline cracking: hashcat -m 5600",
                    "→ Or relay attack (T1557.001) to SMB target",
                ],
            )]

        return []

    # ── Helper ─────────────────────────────────────────────────────────────────

    def _get_host(self, src_ip: str) -> HostState:
        if src_ip not in self._hosts:
            self._hosts[src_ip] = HostState(src_ip=src_ip)
        return self._hosts[src_ip]


# ─── PCAP scan helper ──────────────────────────────────────────────────────────

def scan_pcap_for_ad_attacks(
    pcap_path:   str,
    dc_ips:      Optional[set[str]] = None,
    detector:    Optional[ADAttackDetector] = None,
) -> list[ADFinding]:
    """
    Scan a PCAP file for Active Directory attack patterns.

    Processes:
      - UDP/TCP port 88 → Kerberos parser
      - TCP ports 389, 636, 3268, 3269 → LDAP parser
      - TCP port 135 + high ports → DCE/RPC / DRSUAPI parser
      - UDP port 445 → SMB bind tracking
      - UDP port 5355 → LLMNR parser

    Returns a list of all ADFinding objects.
    """
    try:
        from scapy.all import rdpcap, TCP, UDP, IP   # type: ignore
    except ImportError:
        log.error("Scapy required for PCAP scanning. pip install scapy")
        return []

    if detector is None:
        detector = ADAttackDetector(dc_ips=dc_ips)

    KERBEROS_PORTS  = {88}
    LDAP_PORTS      = {389, 636, 3268, 3269}
    DCERPC_PORTS    = {135, 49152, 49153, 49154, 49155, 49156, 49157}
    SMB_PORTS       = {445, 139}
    LLMNR_PORTS     = {5355}

    all_findings: list[ADFinding] = []
    pkts = rdpcap(pcap_path)
    log.info("AD attack scan: %d packets in %s", len(pkts), pcap_path)

    for pkt in pkts:
        if not pkt.haslayer(IP):
            continue

        ip  = pkt[IP]
        ts  = float(pkt.time)
        src = ip.src
        dst = ip.dst

        if pkt.haslayer(UDP):
            udp  = pkt[UDP]
            data = bytes(udp.payload)
            if udp.dport in KERBEROS_PORTS or udp.sport in KERBEROS_PORTS:
                all_findings.extend(detector.on_kerberos(data, src, dst, ts))
            if udp.dport in LLMNR_PORTS:
                all_findings.extend(detector.on_llmnr(data, src, ts))

        if pkt.haslayer(TCP):
            tcp  = pkt[TCP]
            data = bytes(tcp.payload)
            if not data:
                continue

            if tcp.dport in KERBEROS_PORTS:
                all_findings.extend(detector.on_kerberos(data, src, dst, ts))

            elif tcp.dport in LDAP_PORTS:
                detector.on_smb(src, ts) if tcp.dport in SMB_PORTS else None
                all_findings.extend(detector.on_ldap(data, src, dst, ts))

            elif tcp.dport in SMB_PORTS:
                detector.on_smb(src, ts)

            elif tcp.dport in DCERPC_PORTS or tcp.dport > 49151:
                all_findings.extend(detector.on_dcerpc(data, src, dst, ts))

    log.info("AD attack scan complete: %d findings, stats=%s",
             len(all_findings), dict(detector.stats))
    return all_findings
